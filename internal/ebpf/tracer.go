// Package ebpf provides eBPF program loading and management for S3 traffic tracing.
package ebpf

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/perf"
	"github.com/cilium/ebpf/rlimit"
)

// BPF config map keys
const (
	configTargetPID    = 0
	configMinLatencyUs = 1
)

// BPFTracer implements the Tracer interface using cilium/ebpf.
type BPFTracer struct {
	mu sync.RWMutex
	wg sync.WaitGroup

	spec       *ebpf.CollectionSpec
	collection *ebpf.Collection
	reader     *perf.Reader
	execReader *perf.Reader

	links []link.Link
	// goLinks holds the probes of each Go program apart from the rest, by
	// a number of its own, so that they can be removed while s3slower
	// carries on: see AttachGoTLSUprobes.
	goLinks   map[uint64][]link.Link
	nextGoKey uint64

	callback EventCallback
	onDrop   func(reason string, count uint64)
	running  bool
	stopCh   chan struct{}

	// perfBufferKB is the per-CPU size of the events perf ring in KiB.
	// Zero means DefaultPerfBufferKB.
	perfBufferKB int

	attachTime    time.Time
	eventsRecv    uint64
	eventsDrop    uint64
	lastEventTime time.Time
}

// The kernel hands events to s3slower through one perf ring per CPU. A probe
// that finds its CPU's ring full drops the event, so the ring has to absorb
// whatever arrives while the reader is not running: a burst of requests, or
// a moment when the traced workload has every CPU. The memory is allocated
// up front and cannot be swapped: the size times the number of CPUs.
const (
	// DefaultPerfBufferKB is the default per-CPU size of the events perf
	// ring in KiB. An event is about 2.8 KiB, so this holds some 180.
	DefaultPerfBufferKB = 512
	// MinPerfBufferKB still holds a handful of events.
	MinPerfBufferKB = 16
	// MaxPerfBufferKB is far more than a burst needs; larger values are
	// taken to be mistakes, such as a size given in bytes.
	MaxPerfBufferKB = 16 * 1024
)

// PerfBufferBytes returns the size in bytes of each CPU's perf ring for a
// setting in KiB. Zero selects the default. The kernel only takes a power of
// two number of pages, so other sizes are rounded up to the next one.
func PerfBufferBytes(kb int) (int, error) {
	if kb == 0 {
		kb = DefaultPerfBufferKB
	}
	if kb < MinPerfBufferKB || kb > MaxPerfBufferKB {
		return 0, fmt.Errorf("perf buffer of %d KiB per CPU is outside the supported range of %d to %d",
			kb, MinPerfBufferKB, MaxPerfBufferKB)
	}
	size := os.Getpagesize()
	for size < kb*1024 {
		size *= 2
	}
	return size, nil
}

// SetPerfBufferKB sets the per-CPU perf ring size used by Start. Zero
// selects DefaultPerfBufferKB; Start refuses a size PerfBufferBytes does.
func (t *BPFTracer) SetPerfBufferKB(kb int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.perfBufferKB = kb
}

// NewBPFTracer creates a new BPF tracer from embedded BPF program.
func NewBPFTracer() (*BPFTracer, error) {
	// Remove memlock limit for BPF
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("failed to remove memlock limit: %w", err)
	}

	return &BPFTracer{
		links:  make([]link.Link, 0),
		stopCh: make(chan struct{}),
	}, nil
}

// NewBPFTracerFromSpec creates a tracer from a collection spec (for testing).
func NewBPFTracerFromSpec(spec *ebpf.CollectionSpec) (*BPFTracer, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("failed to remove memlock limit: %w", err)
	}

	return &BPFTracer{
		spec:   spec,
		links:  make([]link.Link, 0),
		stopCh: make(chan struct{}),
	}, nil
}

// Load loads the BPF program into the kernel.
func (t *BPFTracer) Load() error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if t.collection != nil {
		return errors.New("tracer already loaded")
	}

	var spec *ebpf.CollectionSpec
	var err error

	if t.spec != nil {
		spec = t.spec
	} else {
		// Load embedded BPF program
		spec, err = loadBPFSpec()
		if err != nil {
			return fmt.Errorf("failed to load BPF spec: %w", err)
		}
	}

	// Load the collection
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return fmt.Errorf("failed to load BPF collection: %w", err)
	}

	t.collection = coll
	return nil
}

// Close unloads the BPF program and releases resources.
func (t *BPFTracer) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()

	// Stop event reading
	if t.running {
		close(t.stopCh)
		t.running = false
	}

	// Close perf readers
	if t.reader != nil {
		t.reader.Close()
		t.reader = nil
	}
	if t.execReader != nil {
		t.execReader.Close()
		t.execReader = nil
	}

	// Detach all probes
	t.closeLinks()

	// Close collection
	if t.collection != nil {
		t.collection.Close()
		t.collection = nil
	}

	return nil
}

// syscallProbes lists where the plain-HTTP programs attach. Each program
// reads the system call's arguments from the registers, so it needs a
// function that takes them directly: ksys_write, __sys_sendto, do_writev
// and their like on kernels from 4.17 on, sys_write, sys_sendto and
// sys_writev before that.
//
// The __x64_sys_* wrappers are deliberately not tried: they take a single
// pt_regs pointer, so a probe there attaches without error and then reads
// garbage for every argument.
var syscallProbes = []struct {
	program  string
	symbols  []string // tried in order
	ret      bool
	required bool // without the write probe no plain-HTTP request is ever seen
}{
	{program: "kprobe_sys_write", symbols: []string{"ksys_write", "sys_write"}, required: true},
	{program: "kprobe_sys_read", symbols: []string{"ksys_read", "sys_read"}},
	{program: "kretprobe_sys_read", symbols: []string{"ksys_read", "sys_read"}, ret: true},
	// Python and curl send and receive with sendto/recvfrom.
	{program: "kprobe_sys_sendto", symbols: []string{"__sys_sendto", "sys_sendto"}},
	{program: "kprobe_sys_recvfrom", symbols: []string{"__sys_recvfrom", "sys_recvfrom"}},
	{program: "kretprobe_sys_recvfrom", symbols: []string{"__sys_recvfrom", "sys_recvfrom"}, ret: true},
	// hyper (the AWS SDK for Rust) and Netty send a request as a vector,
	// headers then body; .NET and Boost.Asio send and receive with
	// sendmsg/recvmsg.
	{program: "kprobe_sys_writev", symbols: []string{"do_writev", "sys_writev"}},
	{program: "kprobe_sys_sendmsg", symbols: []string{"__sys_sendmsg", "sys_sendmsg"}},
	{program: "kprobe_sys_readv", symbols: []string{"do_readv", "sys_readv"}},
	{program: "kretprobe_sys_readv", symbols: []string{"do_readv", "sys_readv"}, ret: true},
	{program: "kprobe_sys_recvmsg", symbols: []string{"__sys_recvmsg", "sys_recvmsg"}},
	{program: "kretprobe_sys_recvmsg", symbols: []string{"__sys_recvmsg", "sys_recvmsg"}, ret: true},
}

// AttachKprobes attaches kprobes for HTTP tracing via syscalls.
func (t *BPFTracer) AttachKprobes() error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if t.collection == nil {
		return errors.New("tracer not loaded")
	}

	for _, p := range syscallProbes {
		prog, ok := t.collection.Programs[p.program]
		if !ok {
			if p.required {
				return fmt.Errorf("%s program not found", p.program)
			}
			continue
		}

		attach := link.Kprobe
		if p.ret {
			attach = link.Kretprobe
		}
		var l link.Link
		var err error
		for _, symbol := range p.symbols {
			if l, err = attach(symbol, prog, nil); err == nil {
				break
			}
		}
		if err != nil {
			if p.required {
				return fmt.Errorf("failed to attach %s to %s: %w", p.program, strings.Join(p.symbols, " or "), err)
			}
			fmt.Fprintf(os.Stderr, "warning: failed to attach %s to %s: %v\n", p.program, strings.Join(p.symbols, " or "), err)
			continue
		}
		t.links = append(t.links, l)
	}

	t.attachTime = time.Now()
	return nil
}

// AttachUprobes attaches uprobes to a TLS library.
func (t *BPFTracer) AttachUprobes(libraryPath string, mode ProbeMode) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if t.collection == nil {
		return errors.New("tracer not loaded")
	}

	// Validate library path
	if err := validateLibraryPath(libraryPath); err != nil {
		return fmt.Errorf("invalid library path: %w", err)
	}

	// Open the executable
	ex, err := link.OpenExecutable(libraryPath)
	if err != nil {
		return fmt.Errorf("failed to open library %s: %w", libraryPath, err)
	}

	type uprobe struct {
		symbol   string
		program  string
		isRet    bool
		optional bool // if true, failure to attach is non-fatal
	}

	var probeNames []uprobe

	switch mode {
	case ProbeModeOpenSSL:
		probeNames = []uprobe{
			{"SSL_write", "uprobe_ssl_write", false, false},
			{"SSL_read", "uprobe_ssl_read", false, false},
			{"SSL_read", "uretprobe_ssl_read", true, false},
			// Modern OpenSSL 3.x / Python 3.10+ uses the _ex variants exclusively.
			// SSL_write_ex has the same entry args (ssl, buf, size) so reuses the write probe.
			// SSL_read_ex returns 1/0 (not byte count) so needs dedicated probes
			// that read the actual count from the 4th param (size_t *readbytes).
			// Optional because older OpenSSL may not export these symbols.
			{"SSL_write_ex", "uprobe_ssl_write", false, true},
			{"SSL_read_ex", "uprobe_ssl_read_ex", false, true},
			{"SSL_read_ex", "uretprobe_ssl_read_ex", true, true},
		}
	case ProbeModeGnuTLS:
		probeNames = []uprobe{
			{"gnutls_record_send", "uprobe_gnutls_send", false, false},
			{"gnutls_record_recv", "uprobe_gnutls_recv", false, false},
			{"gnutls_record_recv", "uretprobe_gnutls_recv", true, false},
		}
	case ProbeModeNSS:
		probeNames = []uprobe{
			{"PR_Write", "uprobe_pr_write", false, false},
			{"PR_Read", "uprobe_pr_read", false, false},
			{"PR_Read", "uretprobe_pr_read", true, false},
		}
	case ProbeModeS2N:
		// s2n_send/s2n_recv have the same arg layout as SSL_write/SSL_read
		// (ctx, buf, size) so we reuse the SSL BPF programs.
		probeNames = []uprobe{
			{"s2n_send", "uprobe_ssl_write", false, false},
			{"s2n_recv", "uprobe_ssl_read", false, false},
			{"s2n_recv", "uretprobe_ssl_read", true, false},
		}
	case ProbeModeGoTLS:
		points, err := analyzeGoTLSBinary(libraryPath)
		if err != nil {
			return fmt.Errorf("cannot trace Go TLS in %s: %w", libraryPath, err)
		}
		links, err := t.attachGoTLS(ex, points)
		if err != nil {
			return err
		}
		t.links = append(t.links, links...)
		return nil
	default:
		return fmt.Errorf("unsupported probe mode: %s", mode)
	}

	for _, p := range probeNames {
		prog, ok := t.collection.Programs[p.program]
		if !ok {
			return fmt.Errorf("program %s not found", p.program)
		}

		var l link.Link
		if p.isRet {
			l, err = ex.Uretprobe(p.symbol, prog, nil)
		} else {
			l, err = ex.Uprobe(p.symbol, prog, nil)
		}
		if err != nil {
			if p.optional {
				continue
			}
			return fmt.Errorf("failed to attach uprobe %s: %w", p.symbol, err)
		}
		t.links = append(t.links, l)
	}

	t.attachTime = time.Now()
	return nil
}

// AttachGoTLSUprobes attaches the Go crypto/tls uprobes to one binary.
//
// Every probe is placed by file offset, never by symbol name, because the
// binary may be stripped. Read's return is caught by a plain uprobe on each
// of its RET instructions: uretprobes crash Go programs, since the runtime
// moves goroutine stacks and with them the return address a uretprobe
// replaced.
//
// The kernel looks binaryPath up once, here, and the probes stay on the file
// it found, so the path may be one that only works for the moment, such as
// /proc/self/fd/N. The function returned removes the probes again.
func (t *BPFTracer) AttachGoTLSUprobes(binaryPath string, points *GoTLSProbePoints) (func(), error) {
	t.mu.Lock()
	defer t.mu.Unlock()

	if t.collection == nil {
		return nil, errors.New("tracer not loaded")
	}

	if err := validateLibraryPath(binaryPath); err != nil {
		return nil, fmt.Errorf("invalid binary path: %w", err)
	}

	ex, err := link.OpenExecutable(binaryPath)
	if err != nil {
		return nil, fmt.Errorf("failed to open binary %s: %w", binaryPath, err)
	}
	links, err := t.attachGoTLS(ex, points)
	if err != nil {
		return nil, err
	}

	if t.goLinks == nil {
		t.goLinks = make(map[uint64][]link.Link)
	}
	key := t.nextGoKey
	t.nextGoKey++
	t.goLinks[key] = links
	return func() { t.detachGoTLS(key) }, nil
}

// detachGoTLS removes the probes of one Go program. It does nothing if they
// are gone already, as they are once the tracer has been closed.
func (t *BPFTracer) detachGoTLS(key uint64) {
	t.mu.Lock()
	links := t.goLinks[key]
	delete(t.goLinks, key)
	t.mu.Unlock()

	// Not under the lock: the kernel can take a while over each one.
	for _, l := range links {
		l.Close()
	}
}

// attachGoTLS places the Go crypto/tls probes in ex and returns them. The
// caller holds t.mu.
func (t *BPFTracer) attachGoTLS(ex *link.Executable, points *GoTLSProbePoints) ([]link.Link, error) {
	probes := []struct {
		program string
		symbol  string // names the probe; Address is what places it
		address uint64
		offsets []uint64
	}{
		{"uprobe_go_tls_write", goTLSWrite, points.Write, []uint64{0}},
		{"uprobe_go_tls_read", goTLSRead, points.Read, []uint64{0}},
		{"uretprobe_go_tls_read", goTLSRead, points.Read, points.ReadReturns},
	}

	// Attach everything or nothing: a Read entry probe without its return
	// probes would only fill the kernel map with reads that never complete.
	var err error
	var attached []link.Link
	for _, p := range probes {
		prog, ok := t.collection.Programs[p.program]
		if !ok {
			err = fmt.Errorf("program %s not found", p.program)
			break
		}
		for _, offset := range p.offsets {
			var l link.Link
			l, err = ex.Uprobe(p.symbol, prog, &link.UprobeOptions{Address: p.address, Offset: offset})
			if err != nil {
				err = fmt.Errorf("failed to attach %s at %s+%#x: %w", p.program, p.symbol, offset, err)
				break
			}
			attached = append(attached, l)
		}
		if err != nil {
			break
		}
	}
	if err != nil {
		for _, l := range attached {
			l.Close()
		}
		return nil, err
	}

	t.attachTime = time.Now()
	return attached, nil
}

// DetachAll detaches all probes.
func (t *BPFTracer) DetachAll() error {
	t.mu.Lock()
	defer t.mu.Unlock()

	t.closeLinks()
	return nil
}

// closeLinks removes every probe. The caller holds t.mu.
func (t *BPFTracer) closeLinks() {
	for _, l := range t.links {
		l.Close()
	}
	t.links = nil
	for _, links := range t.goLinks {
		for _, l := range links {
			l.Close()
		}
	}
	t.goLinks = nil
}

// Start begins reading events from the perf buffer.
func (t *BPFTracer) Start(callback EventCallback) error {
	t.mu.Lock()
	if t.collection == nil {
		t.mu.Unlock()
		return errors.New("tracer not loaded")
	}
	if t.running {
		t.mu.Unlock()
		return errors.New("tracer already running")
	}

	// Get the events map
	eventsMap, ok := t.collection.Maps["events"]
	if !ok {
		t.mu.Unlock()
		return errors.New("events map not found")
	}

	// One ring of this size is allocated for every CPU.
	perCPU, err := PerfBufferBytes(t.perfBufferKB)
	if err != nil {
		t.mu.Unlock()
		return err
	}
	reader, err := perf.NewReader(eventsMap, perCPU)
	if err != nil {
		t.mu.Unlock()
		return fmt.Errorf("failed to create the perf buffer (%d KiB per CPU): %w", perCPU/1024, err)
	}

	// Clean up per-thread tracking state when threads exit (non-fatal if
	// the tracepoint is unavailable; the LRU maps still bound the state).
	if prog, ok := t.collection.Programs["tracepoint_exit"]; ok {
		if tp, err := link.Tracepoint("sched", "sched_process_exit", prog, nil); err != nil {
			fmt.Fprintf(os.Stderr, "warning: thread-exit cleanup unavailable: %v\n", err)
		} else {
			t.links = append(t.links, tp)
		}
	}

	t.reader = reader
	t.callback = callback
	t.running = true
	t.stopCh = make(chan struct{})
	t.mu.Unlock()

	// Start reading events in a goroutine
	t.wg.Add(1)
	go t.readEvents(reader)

	return nil
}

// readEvents reads events from the perf buffer until the reader is closed.
// reader.Read blocks; closing it during Stop() is what unblocks the call
// and returns perf.ErrClosed, so shutdown exits cleanly. Any other error
// logs once and backs off briefly so a wedged ring can't busy-spin a CPU.
// The reader is passed in because Stop() sets t.reader to nil.
func (t *BPFTracer) readEvents(reader *perf.Reader) {
	defer t.wg.Done()
	const readErrBackoff = 100 * time.Millisecond

	// ReadInto reuses one sample buffer; parseRawEvent copies out of it.
	var record perf.Record
	for {
		err := reader.ReadInto(&record)
		if err != nil {
			if errors.Is(err, perf.ErrClosed) {
				return
			}
			fmt.Fprintf(os.Stderr, "perf read error: %v\n", err)
			select {
			case <-t.stopCh:
				return
			case <-time.After(readErrBackoff):
			}
			continue
		}

		if record.LostSamples > 0 {
			t.mu.Lock()
			t.eventsDrop += record.LostSamples
			cb := t.onDrop
			t.mu.Unlock()
			if cb != nil {
				cb("perf_lost", record.LostSamples)
			}
			continue
		}

		event, err := parseRawEvent(record.RawSample)
		if err != nil {
			continue
		}

		t.mu.Lock()
		t.eventsRecv++
		t.lastEventTime = time.Now()
		callback := t.callback
		t.mu.Unlock()

		if callback != nil {
			callback(event)
		}
	}
}

// rawEventWireSize is the number of meaningful bytes in a perf sample:
// struct event_t up to the end of early_resp (the C struct's tail padding
// is not needed).
var rawEventWireSize = int(unsafe.Offsetof(RawEvent{}.EarlyResp)) + len(RawEvent{}.EarlyResp)

// parseRawEvent decodes a perf sample into a RawEvent. It reads fields at
// their fixed offsets rather than via binary.Read, whose per-element
// reflection over the 1.8 KB payload cost ~25µs per event on the
// perf-reader goroutine and caused ring overflows at around 13k requests
// per second.
func parseRawEvent(data []byte) (*RawEvent, error) {
	if len(data) < rawEventWireSize {
		return nil, errors.New("event data too short")
	}

	var e RawEvent
	le := binary.LittleEndian
	e.TimestampUs = le.Uint64(data[unsafe.Offsetof(e.TimestampUs):])
	e.LatencyUs = le.Uint64(data[unsafe.Offsetof(e.LatencyUs):])
	e.PID = le.Uint32(data[unsafe.Offsetof(e.PID):])
	e.TID = le.Uint32(data[unsafe.Offsetof(e.TID):])
	e.FD = le.Uint32(data[unsafe.Offsetof(e.FD):])
	copy(e.Comm[:], data[unsafe.Offsetof(e.Comm):])
	e.ReqSize = le.Uint32(data[unsafe.Offsetof(e.ReqSize):])
	e.RespSize = le.Uint32(data[unsafe.Offsetof(e.RespSize):])
	e.ActualRespBytes = le.Uint32(data[unsafe.Offsetof(e.ActualRespBytes):])
	e.IsPartial = data[unsafe.Offsetof(e.IsPartial)]
	e.ClientType = data[unsafe.Offsetof(e.ClientType)]
	e.EarlyLen = data[unsafe.Offsetof(e.EarlyLen)]
	copy(e.Data[:], data[unsafe.Offsetof(e.Data):])
	copy(e.RespData[:], data[unsafe.Offsetof(e.RespData):])
	copy(e.EarlyResp[:], data[unsafe.Offsetof(e.EarlyResp):])
	return &e, nil
}

// Stop stops reading events and waits for the reader goroutine to exit.
func (t *BPFTracer) Stop() {
	t.mu.Lock()
	if !t.running {
		t.mu.Unlock()
		return
	}

	close(t.stopCh)
	t.running = false

	if t.reader != nil {
		t.reader.Close()
		t.reader = nil
	}
	if t.execReader != nil {
		t.execReader.Close()
		t.execReader = nil
	}
	t.mu.Unlock()

	// Wait for reader goroutines to finish
	t.wg.Wait()
}

// WatchExec attaches a tracepoint on sched_process_exec and calls the
// callback with the PID of each newly exec'd process. This lets the
// pipeline discover Go TLS binaries the instant they start.
func (t *BPFTracer) WatchExec(callback func(pid uint32)) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if t.collection == nil {
		return errors.New("tracer not loaded")
	}

	prog, ok := t.collection.Programs["tracepoint_exec"]
	if !ok {
		return errors.New("tracepoint_exec program not found")
	}

	execMap, ok := t.collection.Maps["exec_events"]
	if !ok {
		return errors.New("exec_events map not found")
	}

	tp, err := link.Tracepoint("sched", "sched_process_exec", prog, nil)
	if err != nil {
		return fmt.Errorf("failed to attach exec tracepoint: %w", err)
	}
	t.links = append(t.links, tp)

	reader, err := perf.NewReader(execMap, os.Getpagesize()*4)
	if err != nil {
		return fmt.Errorf("failed to create exec perf reader: %w", err)
	}
	t.execReader = reader

	t.wg.Add(1)
	go t.readExecEvents(reader, callback)

	return nil
}

// readExecEvents reads exec notifications from the perf buffer. Same
// shutdown model as readEvents — Close() on the reader returns
// perf.ErrClosed and exits the loop cleanly. Non-close errors log once
// and back off so a wedged ring can't busy-spin a CPU.
func (t *BPFTracer) readExecEvents(reader *perf.Reader, callback func(pid uint32)) {
	defer t.wg.Done()
	const readErrBackoff = 100 * time.Millisecond

	for {
		record, err := reader.Read()
		if err != nil {
			if errors.Is(err, perf.ErrClosed) {
				return
			}
			fmt.Fprintf(os.Stderr, "exec perf read error: %v\n", err)
			select {
			case <-t.stopCh:
				return
			case <-time.After(readErrBackoff):
			}
			continue
		}

		if len(record.RawSample) < 4 {
			continue
		}

		pid := binary.LittleEndian.Uint32(record.RawSample[:4])
		callback(pid)
	}
}

// Stats returns current probe statistics.
func (t *BPFTracer) Stats() ProbeStats {
	t.mu.RLock()
	defer t.mu.RUnlock()

	activeProbes := len(t.links)
	for _, links := range t.goLinks {
		activeProbes += len(links)
	}
	return ProbeStats{
		EventsReceived: t.eventsRecv,
		EventsDropped:  t.eventsDrop,
		AttachTime:     t.attachTime,
		LastEventTime:  t.lastEventTime,
		ActiveProbes:   activeProbes,
	}
}

// SetTargetPID sets the target PID filter.
func (t *BPFTracer) SetTargetPID(pid uint32) error {
	return t.setConfig(configTargetPID, uint64(pid))
}

// SetDropCallback registers a callback invoked on every perf-ring loss.
func (t *BPFTracer) SetDropCallback(cb func(reason string, count uint64)) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.onDrop = cb
}

// SetMinLatency sets the minimum latency filter.
func (t *BPFTracer) SetMinLatency(latencyUs uint64) error {
	return t.setConfig(configMinLatencyUs, latencyUs)
}

// setConfig writes a setting to where the BPF programs read it.
func (t *BPFTracer) setConfig(key uint32, value uint64) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if t.collection == nil {
		return errors.New("tracer not loaded")
	}
	configMap := t.collection.Maps["config_map"]
	if configMap == nil {
		return errors.New("config_map not found")
	}
	if err := configMap.Update(key, value, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("failed to write config_map: %w", err)
	}
	return nil
}

// loadBPFSpec loads the embedded BPF program specification.
// This uses the generated code from bpf2go.
func loadBPFSpec() (*ebpf.CollectionSpec, error) {
	return loadBpf()
}

// commToString converts a null-terminated comm buffer to a string.
func commToString(comm []byte) string {
	for i, b := range comm {
		if b == 0 {
			return string(comm[:i])
		}
	}
	return string(comm)
}
