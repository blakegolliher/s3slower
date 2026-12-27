package ebpf

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/perf"
	"github.com/cilium/ebpf/rlimit"

	"github.com/s3slower/s3slower/internal/event"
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

	links []io.Closer
	// goLinks holds the probes of each Go program apart from the rest, by
	// a number of its own, so that they can be removed while s3slower
	// carries on: see AttachGoTLSUprobes.
	goLinks   map[uint64][]io.Closer
	nextGoKey uint64

	callback EventCallback
	onDrop   func(reason string, count uint64)
	running  bool
	stopped  bool
	stopCh   chan struct{} // closed once stopped is set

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
	t.closeReaders()

	// Detach all probes
	t.closeLinks()

	// Close collection
	if t.collection != nil {
		t.collection.Close()
		t.collection = nil
	}

	return nil
}

// AttachKprobes attaches kprobes for HTTP tracing via syscalls.
func (t *BPFTracer) AttachKprobes() error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if t.collection == nil {
		return errors.New("tracer not loaded")
	}
	return t.attach(syscallProbes, func(p probe) (io.Closer, error) {
		prog, err := t.program(p.program)
		if err != nil {
			return nil, err
		}
		attach := link.Kprobe
		if p.ret {
			attach = link.Kretprobe
		}
		var l link.Link
		for _, symbol := range p.symbols {
			if l, err = attach(symbol, prog, nil); err == nil {
				return l, nil
			}
		}
		return nil, err
	})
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

	if mode == ProbeModeGoTLS {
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
	}

	groups := libraryProbes(mode)
	if groups == nil {
		return fmt.Errorf("unsupported probe mode: %s", mode)
	}
	return t.attach(groups, func(p probe) (io.Closer, error) {
		prog, err := t.program(p.program)
		if err != nil {
			return nil, err
		}
		attach := ex.Uprobe
		if p.ret {
			attach = ex.Uretprobe
		}
		return attach(p.symbols[0], prog, nil)
	})
}

// attach attaches groups of probes in addition to what is attached already,
// which a failure leaves as it is. The caller holds t.mu.
func (t *BPFTracer) attach(groups []probeGroup, attach func(probe) (io.Closer, error)) error {
	links, err := attachGroups(groups, attach)
	if err != nil {
		return err
	}
	t.links = append(t.links, links...)
	t.attachTime = time.Now()
	return nil
}

// program returns one of the loaded BPF programs. The caller holds t.mu.
func (t *BPFTracer) program(name string) (*ebpf.Program, error) {
	prog, ok := t.collection.Programs[name]
	if !ok {
		return nil, fmt.Errorf("program %s not found", name)
	}
	return prog, nil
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
		t.goLinks = make(map[uint64][]io.Closer)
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
	closeAll(links)
}

// goProbe is a BPF program at a place in a Go program.
type goProbe struct {
	program string
	symbol  string // names the probe; the address is what places it
	address uint64
	offset  uint64
}

func (p goProbe) String() string {
	return fmt.Sprintf("%s at %s+%#x", p.program, p.symbol, p.offset)
}

// goProbes returns the probes for a Go program that has crypto/tls.
func goProbes(points *GoTLSProbePoints) []goProbe {
	probes := []goProbe{
		{"uprobe_go_tls_write", goTLSWrite, points.Write, 0},
		{"uprobe_go_tls_read", goTLSRead, points.Read, 0},
	}
	for _, offset := range points.ReadReturns {
		probes = append(probes, goProbe{"uretprobe_go_tls_read", goTLSRead, points.Read, offset})
	}
	if points.Close != 0 {
		probes = append(probes, goProbe{"uprobe_go_tls_close", goTLSClose, points.Close, 0})
	}
	return probes
}

// attachGoTLS places the Go crypto/tls probes in ex and returns them. The
// caller holds t.mu.
func (t *BPFTracer) attachGoTLS(ex *link.Executable, points *GoTLSProbePoints) ([]io.Closer, error) {
	attached, err := attachAll(goProbes(points), func(p goProbe) (io.Closer, error) {
		prog, err := t.program(p.program)
		if err != nil {
			return nil, err
		}
		return ex.Uprobe(p.symbol, prog, &link.UprobeOptions{Address: p.address, Offset: p.offset})
	})
	if err != nil {
		return nil, fmt.Errorf("failed to attach %w", err)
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
	closeAll(t.links)
	t.links = nil
	for _, links := range t.goLinks {
		closeAll(links)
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
	if t.stopped {
		t.mu.Unlock()
		return errors.New("tracer was stopped")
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
			event.Messagef("warning: thread-exit cleanup unavailable: %v", err)
		} else {
			t.links = append(t.links, tp)
		}
	}

	t.reader = reader
	t.callback = callback
	t.running = true
	t.mu.Unlock()

	// Start reading events in a goroutine
	t.wg.Add(1)
	go t.readEvents(reader.ReadInto)

	return nil
}

// sparingly prints about something that may go wrong many times a second, at
// most once a minute.
type sparingly struct{ last time.Time }

func (s *sparingly) printf(format string, args ...any) {
	if now := time.Now(); s.last.IsZero() || now.Sub(s.last) >= time.Minute {
		s.last = now
		fmt.Fprintf(os.Stderr, format, args...)
	}
}

// readEvents reads samples from the perf buffer until that is closed, which is
// what ends a read that is waiting when Stop is called. After any other error
// it waits a moment, so that a buffer that keeps failing does not take a CPU,
// and goes on. What it could not make out is counted as dropped.
//
// read is the ReadInto of a perf.Reader. It is passed in because Stop sets
// t.reader to nil.
func (t *BPFTracer) readEvents(read func(*perf.Record) error) {
	defer t.wg.Done()
	const readErrBackoff = 100 * time.Millisecond
	drop := func(reason string, count uint64) {
		t.mu.Lock()
		t.eventsDrop += count
		callback := t.onDrop
		t.mu.Unlock()
		if callback != nil {
			callback(reason, count)
		}
	}

	var failed, malformed sparingly
	// One sample buffer is used again and again; parseRawEvent copies out
	// of it.
	var record perf.Record
	for {
		err := read(&record)
		if err != nil {
			if errors.Is(err, perf.ErrClosed) {
				return
			}
			failed.printf("perf read error: %v\n", err)
			select {
			case <-t.stopCh:
				return
			case <-time.After(readErrBackoff):
			}
			continue
		}

		if record.LostSamples > 0 {
			drop("perf_lost", record.LostSamples)
			continue
		}

		event, err := parseRawEvent(record.RawSample)
		if err != nil {
			malformed.printf("warning: a request could not be read from the kernel: %v\n", err)
			drop("malformed", 1)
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

// parseRawEvent decodes a perf sample into a RawEvent, whose fields are at the
// offsets the C struct has them at (TestRawEventMatchesBPFLayout). It copies
// them one by one. binary.Read looks at every element of the arrays by
// reflection; on the goroutine that empties the ring that was too slow, and
// from about 13,000 requests a second on it overflowed.
func parseRawEvent(data []byte) (*RawEvent, error) {
	if len(data) < rawEventWireSize {
		return nil, fmt.Errorf("a sample of %d bytes, not %d", len(data), rawEventWireSize)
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

// Stop stops reading events, of requests and of programs being started, and
// waits for the callbacks that are under way. The tracer cannot be started
// again after that.
func (t *BPFTracer) Stop() {
	t.mu.Lock()
	t.closeReaders()
	t.mu.Unlock()

	// Wait for reader goroutines to finish
	t.wg.Wait()
}

// closeReaders makes the goroutines that read events end. The caller holds
// t.mu.
func (t *BPFTracer) closeReaders() {
	t.running = false
	if !t.stopped {
		t.stopped = true
		close(t.stopCh)
	}
	if t.reader != nil {
		t.reader.Close()
		t.reader = nil
	}
	if t.execReader != nil {
		t.execReader.Close()
		t.execReader = nil
	}
}

// WatchExec attaches a tracepoint on sched_process_exec and calls onExec with
// the PID of each newly exec'd process. This lets the pipeline discover Go TLS
// binaries the instant they start. onLost is told of the ones that were missed.
func (t *BPFTracer) WatchExec(onExec func(pid uint32), onLost func(count uint64)) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if t.collection == nil {
		return errors.New("tracer not loaded")
	}
	if t.stopped || t.execReader != nil {
		return errors.New("tracer was stopped or is watching already")
	}

	prog, err := t.program("tracepoint_exec")
	if err != nil {
		return err
	}
	execMap, ok := t.collection.Maps["exec_events"]
	if !ok {
		return errors.New("exec_events map not found")
	}

	// The reader first, so that there is somewhere for the first event to go.
	reader, err := perf.NewReader(execMap, os.Getpagesize()*4)
	if err != nil {
		return fmt.Errorf("failed to create exec perf reader: %w", err)
	}
	tp, err := link.Tracepoint("sched", "sched_process_exec", prog, nil)
	if err != nil {
		reader.Close()
		return fmt.Errorf("failed to attach exec tracepoint: %w", err)
	}
	t.links = append(t.links, tp)
	t.execReader = reader

	t.wg.Add(1)
	go func() {
		defer t.wg.Done()
		readExecEvents(reader.Read, t.stopCh, onExec, onLost)
	}()
	return nil
}

// readExecEvents reads exec notifications from the perf buffer. Same
// shutdown model as readEvents — Close() on the reader returns
// perf.ErrClosed and exits the loop cleanly. Non-close errors log once
// and back off so a wedged ring can't busy-spin a CPU.
func readExecEvents(read func() (perf.Record, error), stop <-chan struct{}, onExec func(pid uint32), onLost func(count uint64)) {
	const readErrBackoff = 100 * time.Millisecond

	var failed sparingly
	for {
		record, err := read()
		if err != nil {
			if errors.Is(err, perf.ErrClosed) {
				return
			}
			failed.printf("exec perf read error: %v\n", err)
			select {
			case <-stop:
				return
			case <-time.After(readErrBackoff):
			}
			continue
		}

		if record.LostSamples > 0 {
			onLost(record.LostSamples)
			continue
		}
		if len(record.RawSample) < 4 {
			continue
		}
		onExec(binary.LittleEndian.Uint32(record.RawSample[:4]))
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
