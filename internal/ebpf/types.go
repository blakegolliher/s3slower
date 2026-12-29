package ebpf

import (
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

// RawEvent represents a raw event from the BPF perf buffer.
type RawEvent struct {
	TimestampUs     uint64
	LatencyUs       uint64
	ReqLength       uint64 // Content-Length of the request, if HasReqLength
	RespLength      uint64 // and of the response, if HasRespLength
	PID             uint32
	TID             uint32 // the thread that sent the request, as is Comm
	FD              uint32
	Comm            [16]byte
	ReqSize         uint32
	RespSize        uint32 // bytes of the response so far, of which RespData has the first
	ActualRespBytes uint32
	RespHeadSize    uint32 // if the head is not all in RespData and what follows it is the payload
	IsPartial       uint8  // the start of the response was not seen, nor its status
	ClientType      uint8
	HasReqLength    uint8 // the head is not all in Data, and has one
	HasRespLength   uint8 // the head is not all in RespData, and has one
	AfterUnanswered uint8 // the last request on the connection had no answer: this may be that
	_               [3]uint8
	RespData        [768]byte
	Data            [2048]byte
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
	// the probe points analyzeGoTLSBinary found in it, and returns a
	// function that removes them again.
	AttachGoTLSUprobes(binaryPath string, points *GoTLSProbePoints) (detach func(), err error)

	// DetachAll detaches all probes.
	DetachAll() error

	// WatchExec attaches a tracepoint on process execution and calls
	// onExec with the PID of each newly started process. Used for dynamic
	// Go TLS binary discovery. onLost is called with the number of starts
	// that went unreported, if the kernel had no room for them. It can be
	// called before Start; the callbacks come from one goroutine, until
	// Stop returns.
	WatchExec(onExec func(pid uint32), onLost func(count uint64)) error

	// Start begins reading events from the perf buffer.
	Start(callback EventCallback) error

	// Stop stops reading events and waits for the callbacks under way. It
	// can be called whether or not Start was.
	Stop()

	// Stats returns current probe statistics.
	Stats() ProbeStats

	// SetTargetPID limits what is captured to one process, or to none in
	// particular if pid is 0. On an error the filter is what it was. The
	// programs have to be loaded, and capture everything until this is
	// called.
	SetTargetPID(pid uint32) error

	// SetMinLatency sets how long a request has to take to be captured. The
	// rest is as for SetTargetPID.
	SetMinLatency(latencyUs uint64) error

	// SetDropCallback registers a callback invoked whenever the perf ring
	// reports lost samples. Called from the perf-reader goroutine and must
	// not block.
	SetDropCallback(cb func(reason string, count uint64))
}

// LibraryFinder finds TLS library paths on the system.
type LibraryFinder interface {
	// FindOpenSSL returns the path to libssl.so: the newest version installed.
	FindOpenSSL() (string, error)

	// FindOpenSSLVersions returns the path of every version of libssl that
	// is installed, newest first; the first is what FindOpenSSL returns.
	FindOpenSSLVersions() []string

	// FindGnuTLS returns the path to libgnutls.so.
	FindGnuTLS() (string, error)

	// FindNSS returns the path to libnspr4.so.
	FindNSS() (string, error)

	// FindS2N returns the path to an s2n-tls library (a copy of the AWS CRT, or libs2n.so).
	FindS2N() (string, error)

	// FindGoTLS returns the paths of installed Go programs that are known
	// S3 tools and may use crypto/tls.
	// Each Go binary needs its own uprobe attachment (not a shared library).
	FindGoTLS() []string

	// FindAll returns all available TLS libraries.
	FindAll() map[ProbeMode]string

	// FindStaticBinaries returns paths to statically-linked executables
	// that contain SSL_write/SSL_read symbols (e.g. elbencho).
	FindStaticBinaries() []string
}
