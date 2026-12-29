// Package ebpf attaches probes to system calls, TLS libraries and Go programs,
// and turns what they capture of requests and responses into S3 events.
//
// The BPF programs (bpf/s3slower.c) pair each request with its response and
// measure the time between them. Userspace works out the operation, the status
// and the sizes from the first bytes of both, some of which are estimates.
//
// Pipeline is what the rest of s3slower uses. It finds what to probe, has a
// Tracer attach the programs and read their samples, and passes events on. The
// Tracer is a BPFTracer, or in tests a MockTracer.
//
// The package is for Linux on x86-64.
package ebpf

import (
	"cmp"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/s3slower/s3slower/internal/event"
	httputil "github.com/s3slower/s3slower/internal/http"
)

// DropCallback is invoked whenever an event is dropped either at the
// kernel perf ring (LostSamples > 0) or when the userspace channel is
// full. Runner wires this to the Prometheus events_dropped_total counter.
type DropCallback func(reason string, count uint64)

// Pipeline connects the BPF tracer to the event processor. It is used once:
// Stop closes the channel of events, so a pipeline that was stopped cannot be
// started again.
//
// mu guards the fields from running to minLatencyMs. It may be held while the
// tracer is called, except for Stop, which waits for callbacks that need it.
// The tracer makes its callbacks without holding a lock of its own.
type Pipeline struct {
	tracer    Tracer
	processor *event.EventProcessor
	debug     atomic.Bool

	mu           sync.RWMutex
	running      bool
	used         bool // Start or Stop was called
	onDrop       DropCallback
	targetPID    uint32 // the tracer's filters, once started
	minLatencyMs uint64

	// stopCh ends what the pipeline runs in the background, which Stop then
	// waits for: the look for programs that were missed or are gone, and
	// the removal of probes from ones that were rewritten.
	stopCh   chan struct{}
	stopOnce sync.Once
	work     sync.WaitGroup

	// Configuration
	mode          ProbeMode
	libraryPath   string
	libraryFinder LibraryFinder
	s3Endpoints   httputil.Endpoints

	// procRoot is where the kernel lists the processes of the host: /proc.
	// Tests have a directory of their own there or, to take no notice of what
	// is running on the machine, nothing.
	procRoot string

	// goTraced holds the Go programs with crypto/tls probes on them,
	// goSkipped the files found to need none, and goFailed the programs
	// that could not be given theirs and are to be tried again. So each
	// file is analysed, attached and reported once. See goprograms.go.
	// They have their own lock because they are used under mu (the scan in
	// Start), from the exec watcher's goroutine and from the sweep.
	goMu           sync.Mutex
	goTraced       map[fileKey]*goProgram
	goSkipped      map[fileKey]struct{}
	goFailed       map[fileKey]*goFailure
	unreadableOnce sync.Once

	goTiming      goTiming
	goRescan      chan struct{} // holds a request to look through the processes
	execsMissed   atomic.Uint64
	execsMissedAt sync.Once // the first time, which is reported

	// procNames has the names of processes, for client labels. See
	// processName.
	procMu    sync.Mutex
	procNames map[uint32]procName

	// toldOfExecs is set while a name is dropped as soon as the process runs
	// another program: see onExec.
	toldOfExecs atomic.Bool
}

// procName is what /proc/<pid>/comm had in it, and when.
type procName struct {
	name string
	at   time.Time
}

const (
	// procNameFresh is how long a name is used without another look. A
	// process has another one when it runs another program, or when its number
	// is given to the next process. The notices of program starts tell of
	// both, but the modes for one library do without them.
	procNameFresh = time.Second

	// procNameKept is how long it is used if the process is gone, whose last
	// requests are often reported when it is; but only with those notices. The
	// process may have run another program since the last look at it.
	procNameKept = 30 * time.Second

	procNameCacheMax = 4096
)

// SetDropCallback registers a callback invoked on every dropped event.
// The callback runs on the perf-reader goroutine and must not block or stop
// the pipeline.
func (p *Pipeline) SetDropCallback(cb DropCallback) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.onDrop = cb
	p.tracer.SetDropCallback(cb)
}

func (p *Pipeline) debugf(format string, args ...any) {
	if p.debug.Load() {
		event.Messagef("[DEBUG] [pipeline] "+format, args...)
	}
}

// SetDebug turns the pipeline's debug messages on or off.
func (p *Pipeline) SetDebug(on bool) {
	p.debug.Store(on)
}

// Debug reports whether the pipeline prints debug messages.
func (p *Pipeline) Debug() bool {
	return p.debug.Load()
}

// PipelineConfig holds configuration for the pipeline.
type PipelineConfig struct {
	Mode         ProbeMode
	TargetPID    uint32
	MinLatencyMs uint64
	LibraryPath  string
	BufferSize   int
	Debug        bool

	// PerfBufferKB is the per-CPU perf ring size in KiB; zero selects
	// DefaultPerfBufferKB. See PerfBufferBytes.
	PerfBufferKB int

	// S3Endpoints are the S3 endpoints the operator listed, which may
	// carry the bucket in the hostname. AWS's are known without it.
	S3Endpoints httputil.Endpoints
}

const defaultBufferSize = 100

// NewPipeline creates a new event processing pipeline backed by the real
// eBPF tracer and library finder.
func NewPipeline(config PipelineConfig) (*Pipeline, error) {
	tracer, err := NewBPFTracer()
	if err != nil {
		return nil, fmt.Errorf("failed to create tracer: %w", err)
	}
	tracer.SetPerfBufferKB(config.PerfBufferKB)
	pipeline := newPipeline(tracer, NewLibraryFinder(), config)
	pipeline.procRoot = "/proc"
	return pipeline, nil
}

// NewPipelineWithMock returns a pipeline wired to the mock tracer / finder.
// It never touches the kernel; tests use it.
func NewPipelineWithMock(config PipelineConfig) (*Pipeline, error) {
	return newPipeline(NewMockTracer(), NewMockLibraryFinder(), config), nil
}

// NewPipelineWithTracer returns a pipeline that uses the given tracer and
// library finder, so a test can keep hold of its mock and inject events.
func NewPipelineWithTracer(tracer Tracer, finder LibraryFinder, config PipelineConfig) *Pipeline {
	return newPipeline(tracer, finder, config)
}

func newPipeline(tracer Tracer, finder LibraryFinder, config PipelineConfig) *Pipeline {
	bufferSize := config.BufferSize
	if bufferSize <= 0 {
		bufferSize = defaultBufferSize
	}
	p := &Pipeline{
		tracer:        tracer,
		processor:     event.NewEventProcessor(bufferSize),
		mode:          config.Mode,
		targetPID:     config.TargetPID,
		minLatencyMs:  config.MinLatencyMs,
		libraryPath:   config.LibraryPath,
		libraryFinder: finder,
		s3Endpoints:   config.S3Endpoints,
		stopCh:        make(chan struct{}),
		goTiming:      defaultGoTiming,
		goRescan:      make(chan struct{}, 1),
	}
	p.debug.Store(config.Debug)
	return p
}

// Start initializes and starts the pipeline. A pipeline can be started once:
// it cannot if it is running or was stopped, nor if an earlier Start failed.
func (p *Pipeline) Start() error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.running {
		return fmt.Errorf("pipeline already running")
	}
	if p.used {
		return fmt.Errorf("pipeline cannot be started again")
	}
	p.used = true

	// Load the BPF program
	if err := p.tracer.Load(); err != nil {
		return fmt.Errorf("failed to load tracer: %w", err)
	}

	// Set the filters while no probe is on. Without them s3slower would
	// report more than it was asked to, of processes it was not asked about.
	if err := p.setFilters(p.targetPID, p.minLatencyMs); err != nil {
		p.tracer.Close()
		return err
	}

	// Attach probes based on mode
	if err := p.attachProbes(); err != nil {
		p.tracer.Close()
		return fmt.Errorf("failed to attach probes: %w", err)
	}

	// In auto or gotls mode (without an explicit path), find the Go programs
	// too. Being told of every start comes first: a program that is started
	// while the others are gone through is then found one way or the other.
	findGo := p.mode == ProbeModeAuto || (p.mode == ProbeModeGoTLS && p.libraryPath == "")
	scanEvery := p.goTiming.sweep
	if findGo {
		err := p.tracer.WatchExec(p.onExec, p.onExecLoss)
		p.toldOfExecs.Store(err == nil)
		if err != nil {
			scanEvery = p.goTiming.poll
			event.Messagef("warning: cannot tell when programs are started: %v. Go programs are looked for every %s, "+
				"and those that are gone by then are not traced", err, scanEvery)
		}
		p.scanGoTLS()
	}

	// Start event reading
	if err := p.tracer.Start(p.handleEvent); err != nil {
		// Its callbacks do not need p.mu before they are given events.
		p.tracer.Stop()
		p.work.Wait()
		p.tracer.Close()
		return fmt.Errorf("failed to start tracer: %w", err)
	}
	p.running = true

	if findGo {
		p.work.Add(1)
		go func() {
			defer p.work.Done()
			p.watchGoPrograms(p.stopCh, scanEvery)
		}()
	}
	return nil
}

// setFilters tells the tracer what to capture.
func (p *Pipeline) setFilters(pid uint32, minLatencyMs uint64) error {
	latencyUs, err := LatencyUs(minLatencyMs)
	if err != nil {
		return err
	}
	if err := p.tracer.SetTargetPID(pid); err != nil {
		return fmt.Errorf("failed to set the process filter: %w", err)
	}
	if err := p.tracer.SetMinLatency(latencyUs); err != nil {
		return fmt.Errorf("failed to set the minimum latency: %w", err)
	}
	return nil
}

// LatencyUs converts a minimum latency from milliseconds, as it is set, to
// microseconds, as the BPF programs compare it. It fails if there is no such
// number of microseconds.
func LatencyUs(ms uint64) (uint64, error) {
	const usPerMs = 1000
	if ms > math.MaxUint64/usPerMs {
		return 0, fmt.Errorf("a minimum latency of %d ms is too large", ms)
	}
	return ms * usPerMs, nil
}

// attachOlderOpenSSL attaches to the versions of OpenSSL that are installed
// beside the newest, which the caller attaches to. A program is traced
// through the version it loads, and a host can have programs on two.
func (p *Pipeline) attachOlderOpenSSL(newest string) {
	for _, path := range p.libraryFinder.FindOpenSSLVersions() {
		if path == newest {
			continue
		}
		p.debugf("Also tracing OpenSSL in %s", path)
		if err := p.tracer.AttachUprobes(path, ProbeModeOpenSSL); err != nil {
			event.Messagef("warning: failed to attach %s uprobes to %s: %v", ProbeModeOpenSSL, path, err)
		}
	}
}

// attachProbes attaches the appropriate probes based on mode, except for those
// of Go programs that have to be found first.
func (p *Pipeline) attachProbes() error {
	p.debugf("Attaching probes in mode: %s", p.mode)
	switch p.mode {
	case ProbeModeHTTP:
		return p.tracer.AttachKprobes()

	case ProbeModeOpenSSL, ProbeModeGnuTLS, ProbeModeNSS, ProbeModeS2N:
		libPath := p.libraryPath
		if libPath == "" {
			// Auto-detect library path
			var err error
			switch p.mode {
			case ProbeModeOpenSSL:
				if libPath, err = p.libraryFinder.FindOpenSSL(); err == nil {
					p.attachOlderOpenSSL(libPath)
				}
			case ProbeModeGnuTLS:
				libPath, err = p.libraryFinder.FindGnuTLS()
			case ProbeModeNSS:
				libPath, err = p.libraryFinder.FindNSS()
			case ProbeModeS2N:
				libPath, err = p.libraryFinder.FindS2N()
			}
			if err != nil {
				return fmt.Errorf("failed to find %s library: %w", p.mode, err)
			}
		}
		return p.tracer.AttachUprobes(libPath, p.mode)

	case ProbeModeGoTLS:
		if p.libraryPath != "" {
			return p.tracer.AttachUprobes(p.libraryPath, ProbeModeGoTLS)
		}
		return nil // Start finds the programs

	case ProbeModeAuto:
		// Try to attach all available probes
		// First attach kprobes for HTTP
		if err := p.tracer.AttachKprobes(); err != nil {
			return fmt.Errorf("failed to attach kprobes: %w", err)
		}

		// Then try to attach uprobes for available TLS libraries
		libs := p.libraryFinder.FindAll()
		for mode, path := range libs {
			if err := p.tracer.AttachUprobes(path, mode); err != nil {
				// Log but don't fail - some libraries may not be available
				event.Messagef("warning: failed to attach %s uprobes to %s: %v", mode, path, err)
			}
		}
		if newest, ok := libs[ProbeModeOpenSSL]; ok {
			p.attachOlderOpenSSL(newest)
		}

		// Attach to statically-linked binaries that embed OpenSSL
		for _, binPath := range p.libraryFinder.FindStaticBinaries() {
			p.debugf("Found statically-linked SSL binary: %s", binPath)
			if err := p.tracer.AttachUprobes(binPath, ProbeModeOpenSSL); err != nil {
				event.Messagef("warning: failed to attach uprobes to %s: %v", binPath, err)
			}
		}

		return nil // Start finds the Go programs with crypto/tls

	default:
		return fmt.Errorf("unsupported probe mode: %s", p.mode)
	}
}

// handleEvent makes an event of a sample from the BPF programs, which have paired
// the request with its response and measured the latency. Its time stamp is the
// present. The sizes are at first those of the write that began the request and
// of the reads up to the end of the response's head; ParseFromRaw and
// ParseStatusCode replace them with those of the bodies where the heads tell.
func (p *Pipeline) handleEvent(raw *RawEvent) {
	p.mu.RLock()
	targetPID, onDrop := p.targetPID, p.onDrop
	p.mu.RUnlock()

	// The BPF programs see to this. It is checked again because what is at
	// stake is the requests of a process nobody asked about.
	if targetPID != 0 && raw.PID != targetPID {
		return
	}

	// Convert raw event to S3Event
	s3event := event.NewS3Event()

	s3event.PID = raw.PID
	s3event.TID = raw.TID
	s3event.Comm = commToString(raw.Comm[:])
	s3event.Process = p.processName(raw.PID, raw.TID, s3event.Comm)
	s3event.ClientType = clientName(s3event.Process, s3event.Comm)
	s3event.RequestSize = uint64(raw.ReqSize)
	s3event.ResponseSize = uint64(raw.RespSize)

	// Set latency
	s3event.SetLatency(raw.LatencyUs)

	// The BPF program copies only the bytes each call transferred, so
	// parse just those; the rest of each buffer is stale scratch space.
	s3event.ParseFromRaw(raw.Data[:min(int(raw.ReqSize), len(raw.Data))], p.s3Endpoints)
	if raw.HasReqLength != 0 {
		s3event.RequestSize = raw.ReqLength // the header may be past what is captured
	}
	s3event.ParseStatusCode(raw.RespData[:min(int(raw.RespSize), len(raw.RespData))])
	switch {
	case raw.HasRespLength != 0:
		s3event.SetPayloadSize(raw.RespLength)
	case raw.RespHeadSize != 0 && raw.RespHeadSize < raw.RespSize:
		s3event.SetPayloadSize(uint64(raw.RespSize - raw.RespHeadSize))
	case int(raw.RespSize) > len(raw.RespData) && s3event.ResponseSize == 0 && s3event.StatusCode != 0:
		p.debugf("no payload, or its size is not known: pid=%d connection=%#x read=%d bytes, status %d", raw.PID, raw.FD, raw.RespSize, s3event.StatusCode)
	}

	if raw.AfterUnanswered != 0 {
		p.debugf("no answer to the request before this one was seen on its connection, and this may be it: pid=%d connection=%#x %s %s",
			raw.PID, raw.FD, s3event.Method, s3event.Path)
	}
	if raw.IsPartial != 0 {
		p.debugf("the start of a response was missed: pid=%d connection=%#x read=%d bytes, status unknown", raw.PID, raw.FD, raw.RespSize)
	}

	// Send to processor (non-blocking). If the buffer is full we drop and
	// account for it so the drop is observable, not silent.
	if !p.processor.SendEvent(s3event) && onDrop != nil {
		onDrop(event.DropChannelFull, 1)
	}
}

// processName returns the name of process pid (its main thread's comm),
// falling back to the event's thread name if the process is gone. The BPF
// program records the calling thread's name, and multi-threaded clients
// name their threads (Java "pool-1-thread-7", elbencho "elb-wrk-3"); using
// those as the client label would add one series per thread.
//
// A request of the main thread has the name with it, as it was at the time.
func (p *Pipeline) processName(pid, tid uint32, threadComm string) string {
	now := time.Now()
	p.procMu.Lock()
	defer p.procMu.Unlock()
	c, known := p.procNames[pid]
	if tid == pid && threadComm != "" {
		if known && c.name != threadComm {
			// One of them is of an earlier program, and it may be this.
			delete(p.procNames, pid)
		}
		return threadComm
	}
	if known && now.Sub(c.at) < procNameFresh {
		return c.name
	}
	b, err := os.ReadFile(filepath.Join(cmp.Or(p.procRoot, "/proc"), strconv.FormatUint(uint64(pid), 10), "comm"))
	if err != nil {
		if known && p.toldOfExecs.Load() && now.Sub(c.at) < procNameKept {
			return c.name
		}
		return threadComm
	}
	name := strings.TrimSpace(string(b))
	if p.procNames == nil || len(p.procNames) >= procNameCacheMax {
		p.procNames = make(map[uint32]procName)
	}
	p.procNames[pid] = procName{name: name, at: now}
	return name
}

// forgetProcessName is called when a process runs another program.
func (p *Pipeline) forgetProcessName(pid uint32) {
	p.procMu.Lock()
	defer p.procMu.Unlock()
	delete(p.procNames, pid)
}

// forgetProcessNames is called when some process or other does.
func (p *Pipeline) forgetProcessNames() {
	p.procMu.Lock()
	defer p.procMu.Unlock()
	clear(p.procNames)
}

// clientName returns the client label for an event: the well-known tool
// name when the process or thread name identifies one, otherwise the
// process name itself so unrecognised clients (java, s5cmd, rclone, ...)
// stay distinguishable instead of collapsing into "unknown". The process
// name is checked first because clients may name their threads.
func clientName(process, thread string) string {
	if c := knownClient(process); c != "" {
		return c
	}
	if c := knownClient(thread); c != "" {
		return c
	}
	if process != "" {
		return process
	}
	return "unknown"
}

// knownClient maps a process or thread name to a well-known S3 client, or to
// nothing. The BPF program has names of its own for some, which are not used.
func knownClient(name string) string {
	switch {
	case strings.HasPrefix(name, "warp"):
		return "warp"
	case strings.HasPrefix(name, "elb"):
		return "elbencho"
	case strings.HasPrefix(name, "pyt"):
		return "boto3"
	case strings.HasPrefix(name, "s3c"):
		return "s3cmd"
	case strings.HasPrefix(name, "aws"):
		return "awscli"
	case name == "mc":
		return "mc"
	}
	return ""
}

// Stop stops the pipeline and waits for everything it runs, a callback that is
// under way included. The channel of events is closed after the last of them.
// Calling it again, or on a pipeline that is not running, does nothing.
func (p *Pipeline) Stop() {
	p.stopOnce.Do(func() {
		p.mu.Lock()
		wasRunning := p.running
		p.running = false
		p.used = true
		p.mu.Unlock()
		if !wasRunning {
			return
		}

		// Not under p.mu: tracer.Stop() waits for the reader goroutines,
		// whose callbacks run pipeline code. One that needed the lock would
		// never finish. Once they are done nothing adds to p.work.
		close(p.stopCh)
		p.tracer.Stop()
		p.work.Wait()
		p.tracer.Close() // takes the probes off as well
		p.processor.Close()
	})
}

// Events returns the channel of processed events. It is closed by Stop, once
// nothing sends to it any more.
func (p *Pipeline) Events() <-chan *event.S3Event {
	return p.processor.Events()
}

// Stats returns statistics about the pipeline.
func (p *Pipeline) Stats() PipelineStats {
	tracerStats := p.tracer.Stats()

	p.mu.RLock()
	defer p.mu.RUnlock()
	return PipelineStats{
		TracerStats:  tracerStats,
		Mode:         p.mode,
		TargetPID:    p.targetPID,
		MinLatencyUs: p.minLatencyMs * 1000,
		ExecsMissed:  p.execsMissed.Load(),
		Running:      p.running,
	}
}

// PipelineStats holds statistics about the pipeline.
type PipelineStats struct {
	TracerStats  ProbeStats
	Mode         ProbeMode
	TargetPID    uint32
	MinLatencyUs uint64
	Running      bool

	// ExecsMissed counts the program starts that went unreported. They are
	// not requests, so they are no part of TracerStats.EventsDropped.
	ExecsMissed uint64
}

// SetTargetPID updates the target PID filter of a running pipeline. If it
// fails the filter is what it was.
func (p *Pipeline) SetTargetPID(pid uint32) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if err := p.tracer.SetTargetPID(pid); err != nil {
		return fmt.Errorf("failed to set the process filter: %w", err)
	}
	p.targetPID = pid
	return nil
}

// SetMinLatency updates the minimum latency filter of a running pipeline. If
// it fails the filter is what it was.
func (p *Pipeline) SetMinLatency(latencyMs uint64) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	latencyUs, err := LatencyUs(latencyMs)
	if err != nil {
		return err
	}
	if err := p.tracer.SetMinLatency(latencyUs); err != nil {
		return fmt.Errorf("failed to set the minimum latency: %w", err)
	}
	p.minLatencyMs = latencyMs
	return nil
}
