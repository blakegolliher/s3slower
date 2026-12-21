// Package ebpf provides eBPF program loading and management for S3 traffic tracing.
package ebpf

import (
	"fmt"
	"os"
	"time"
)

// ProbeMode represents the tracing mode.
type ProbeMode string

const (
	// ProbeModeHTTP traces plain HTTP via syscall kprobes.
	ProbeModeHTTP ProbeMode = "http"
	// ProbeModeOpenSSL traces HTTPS via OpenSSL uprobes.
	ProbeModeOpenSSL ProbeMode = "openssl"
	// ProbeModeGnuTLS traces HTTPS via GnuTLS uprobes.
	ProbeModeGnuTLS ProbeMode = "gnutls"
	// ProbeModeNSS traces HTTPS via NSS uprobes.
	ProbeModeNSS ProbeMode = "nss"
	// ProbeModeS2N traces HTTPS via s2n-tls uprobes (AWS CRT).
	ProbeModeS2N ProbeMode = "s2n"
	// ProbeModeGoTLS traces HTTPS via Go crypto/tls uprobes.
	ProbeModeGoTLS ProbeMode = "gotls"
	// ProbeModeAuto automatically detects available TLS libraries.
	ProbeModeAuto ProbeMode = "auto"
)

// ParseProbeMode converts a mode string (e.g. the --mode flag) to a
// ProbeMode. Unknown values return ProbeModeAuto and false.
func ParseProbeMode(s string) (ProbeMode, bool) {
	switch m := ProbeMode(s); m {
	case ProbeModeHTTP, ProbeModeOpenSSL, ProbeModeGnuTLS, ProbeModeNSS,
		ProbeModeS2N, ProbeModeGoTLS, ProbeModeAuto:
		return m, true
	}
	return ProbeModeAuto, false
}

// RawEvent is one request/response pair as the BPF program reports it. Its
// layout mirrors struct event_t in bpf/s3slower.c; TestRawEventMatchesBPFLayout
// fails if the two drift apart.
type RawEvent struct {
	LatencyUs  uint64
	PID        uint32
	TID        uint32
	ReqSize    uint32 // bytes in the write that started the request
	RespSize   uint32 // bytes returned by the read that completed the status line
	ReqLen     uint16 // valid bytes in Data
	RespLen    uint16 // valid bytes in RespData
	ClientType uint8
	_          [3]byte
	Comm       [16]byte
	Data       [1024]byte
	RespData   [768]byte
}

// Request returns the captured head of the HTTP request.
func (e *RawEvent) Request() []byte {
	return e.Data[:min(int(e.ReqLen), len(e.Data))]
}

// Response returns the captured head of the HTTP response.
func (e *RawEvent) Response() []byte {
	return e.RespData[:min(int(e.RespLen), len(e.RespData))]
}

// SetRequest stores b as the captured request head, truncating it to the
// capture size. Used to build events by hand (tests, the mock tracer).
func (e *RawEvent) SetRequest(b []byte) {
	e.ReqLen = uint16(copy(e.Data[:], b))
}

// SetResponse stores b as the captured response head, truncating it to the
// capture size.
func (e *RawEvent) SetResponse(b []byte) {
	e.RespLen = uint16(copy(e.RespData[:], b))
}

// ClientType constants matching BPF program.
const (
	ClientUnknown  uint8 = 0
	ClientWarp     uint8 = 1
	ClientElbencho uint8 = 2
	ClientBoto3    uint8 = 3
	ClientS3cmd    uint8 = 4
	ClientAWSCLI   uint8 = 5
)

// EventCallback is called for each captured event.
type EventCallback func(event *RawEvent)

// ProbeStats holds statistics about probe operation.
type ProbeStats struct {
	EventsReceived uint64
	EventsDropped  uint64
	AttachTime     time.Time
	LastEventTime  time.Time
	ActiveProbes   int
}

// The kernel hands events to s3slower through one ring buffer per CPU. A
// probe that finds its CPU's ring full drops the event, so the ring has to
// absorb whatever arrives while the reader is not running: a burst of
// requests, or a moment when the traced workload has every CPU. The memory
// is allocated up front and is not swappable: the size times the number of
// CPUs.
const (
	// DefaultEventBufferKB is the size of each CPU's ring in KiB. An event
	// is about 1.8 KiB, so this holds some 280 of them.
	DefaultEventBufferKB = 512
	// MinEventBufferKB still holds a handful of events.
	MinEventBufferKB = 16
	// MaxEventBufferKB is far more than a burst needs; larger values are
	// taken to be mistakes, such as a size given in bytes.
	MaxEventBufferKB = 16 * 1024
)

// EventBufferBytes returns the size in bytes of each CPU's ring for a
// setting in KiB. Zero selects the default. The kernel only takes a power of
// two number of pages, so other sizes are rounded up to the next one.
func EventBufferBytes(kb int) (int, error) {
	if kb == 0 {
		kb = DefaultEventBufferKB
	}
	if kb < MinEventBufferKB || kb > MaxEventBufferKB {
		return 0, fmt.Errorf("event buffer of %d KiB per CPU is outside the supported range of %d to %d",
			kb, MinEventBufferKB, MaxEventBufferKB)
	}
	size := os.Getpagesize()
	for size < kb*1024 {
		size *= 2
	}
	return size, nil
}

// Tracer manages eBPF program loading and event collection.
type Tracer interface {
	// Load loads the BPF program into the kernel.
	Load() error

	// Close unloads the BPF program and releases resources.
	Close() error

	// AttachKprobes attaches kprobes for HTTP tracing.
	AttachKprobes() error

	// AttachUprobes attaches uprobes to a TLS library.
	AttachUprobes(libraryPath string, mode ProbeMode) error

	// AttachGoTLSUprobes attaches the Go crypto/tls uprobes to a binary at
	// the probe points analyzeGoTLSBinary found in it.
	AttachGoTLSUprobes(binaryPath string, points *GoTLSProbePoints) error

	// DetachAll detaches all probes.
	DetachAll() error

	// WatchExec attaches a tracepoint on process execution and calls
	// the callback with the PID of each newly started process. Used
	// for dynamic Go TLS binary discovery.
	WatchExec(callback func(pid uint32)) error

	// Start begins reading events from the perf buffer.
	Start(callback EventCallback) error

	// Stop stops reading events.
	Stop()

	// Stats returns current probe statistics.
	Stats() ProbeStats

	// SetTargetPID sets the target PID filter.
	SetTargetPID(pid uint32)

	// SetMinLatency sets the minimum latency filter.
	SetMinLatency(latencyUs uint64)

	// SetDropCallback registers a callback invoked whenever the perf ring
	// reports lost samples. Called from the perf-reader goroutine and must
	// not block.
	SetDropCallback(cb func(reason string, count uint64))
}

// LibraryFinder finds TLS library paths on the system.
type LibraryFinder interface {
	// FindOpenSSL returns the path to libssl.so.
	FindOpenSSL() (string, error)

	// FindGnuTLS returns the path to libgnutls.so.
	FindGnuTLS() (string, error)

	// FindNSS returns the path to libnspr4.so.
	FindNSS() (string, error)

	// FindS2N returns the path to an s2n-tls library (AWS CRT _awscrt.abi3.so or libs2n.so).
	FindS2N() (string, error)

	// FindGoTLS returns paths to Go binaries that may use crypto/tls.
	// Each Go binary needs its own uprobe attachment (not a shared library).
	FindGoTLS() []string

	// FindAll returns all available TLS libraries.
	FindAll() map[ProbeMode]string

	// FindStaticBinaries returns paths to statically-linked executables
	// that contain SSL_write/SSL_read symbols (e.g. elbencho).
	FindStaticBinaries() []string
}
