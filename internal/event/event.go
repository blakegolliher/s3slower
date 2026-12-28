// Package event turns a captured request and the start of its response into
// the event that s3slower reports, and queues events between the goroutine
// that reads them from the kernel and the one that writes them out.
//
// Which response belongs to which request was settled before that, by the BPF
// programs.
package event

import (
	"bytes"
	"time"

	"github.com/s3slower/s3slower/internal/http"
)

// S3Event is one request and its response.
//
// The pipeline sets the process fields, the latency and, as a first estimate,
// the sizes, from what the BPF programs sent. ParseFromRaw then fills in the
// request's side and ParseStatusCode the response's, each of which corrects its
// size.
type S3Event struct {
	// Timestamp is when userspace received the sample. The latency is
	// measured by the probes, so time that a sample spent waiting in the
	// perf ring moves the first and not the second.
	Timestamp time.Time
	LatencyUs uint64
	LatencyMs float64 // the same, set with it by SetLatency

	// Process info
	PID        uint32
	TID        uint32
	Comm       string // name of the thread that made the request
	Process    string // name of the process (its main thread)
	ClientType string // well-known client (awscli, boto3, ...) or Process

	// Request details
	Method string
	// Path is the request target in path-style form, /bucket/key?query,
	// also for a request that had its bucket in the hostname. Of the
	// query only S3's own parameters are kept (http.SanitizeTarget), so
	// that no output can leak the signature of a presigned URL.
	Path      string
	Range     string // Range header of a ranged GET, e.g. "bytes=0-65535"
	Operation http.S3Operation
	Bucket    string
	Endpoint  string

	// Sizes: payload (body) bytes in each direction. Header bytes are not
	// counted. They are what the message's own length says, so an upload
	// the server refused or a download cut short counts in full. Without
	// a length they are estimates: see ParseFromRaw and ParseStatusCode.
	RequestSize  uint64
	ResponseSize uint64

	// StatusCode is 0 if the response's status was not captured.
	StatusCode int
	IsError    bool

	// S3 traffic detection
	IsS3Traffic bool
}

// ClientName returns what to show as the client: ClientType, or the name of
// the thread if that was not set.
func (e *S3Event) ClientName() string {
	if e.ClientType == "" {
		return e.Comm
	}
	return e.ClientType
}

// DisplayBytes returns the one size to show for a request where there is room
// for one: that of the body sent, for an upload, or else that received.
func (e *S3Event) DisplayBytes() uint64 {
	if (e.Method == "PUT" || e.Method == "POST") && e.RequestSize > 0 {
		return e.RequestSize
	}
	return e.ResponseSize
}

// NewS3Event returns an event received now, with nothing else set.
func NewS3Event() *S3Event {
	return &S3Event{
		Timestamp: time.Now(),
	}
}

// ParseFromRaw populates the event from raw HTTP request data. endpoints
// are the S3 endpoints the operator listed; nil is fine.
func (e *S3Event) ParseFromRaw(data []byte, endpoints http.Endpoints) {
	req := http.ParseRequest(data)
	addr := endpoints.Resolve(req.Method, req.Host, req.Path)
	req.Path = addr.Target

	e.Method = req.Method
	e.Path = http.SanitizeTarget(addr.Target)
	e.Range = req.Range

	// RequestSize arrives as the size of the write that carried the
	// request head. Replace it with the body size when known. GET, HEAD
	// and DELETE never carry a body, and a complete header block without
	// a usable Content-Length is counted as having none either. For a
	// truncated PUT/POST head the header may simply be past the capture
	// limit, so keep the write size as a best effort. If all of the write
	// was captured it is the client that sent the head in parts, and none
	// of this one is body.
	switch {
	case req.HasContentLength:
		e.RequestSize = req.ContentLength
	case req.HeadersComplete, req.Method != "PUT" && req.Method != "POST",
		e.RequestSize <= uint64(len(data)):
		e.RequestSize = 0
	}

	e.Operation = http.ClassifyRequest(req)
	e.Bucket, e.Endpoint = addr.Bucket, addr.Endpoint

	// The host settles it when it is known. Other AWS services sign their
	// requests the way S3 does, so the headers cannot tell them apart; and
	// an unsigned read of a public bucket has no such headers at all.
	switch addr.Host {
	case http.HostS3:
		e.IsS3Traffic = true
	case http.HostNotS3:
		e.IsS3Traffic = false
	default:
		e.IsS3Traffic = http.IsLikelyS3Traffic(data)
	}
}

// earlyMax is how many bytes of a response the BPF program keeps of tiny reads.
const earlyMax = 16

// ParseStatusCode extracts the status code and payload size from response
// data, the bytes the response read returned. ResponseSize must already
// hold that read's byte count. early holds the first bytes of the response if
// they came before it in tiny reads (see the BPF program's EARLY_RESP_SIZE),
// or nil. Bytes between early and data are missing if there were more than
// earlyMax of them.
func (e *S3Event) ParseStatusCode(data, early []byte) {
	resp := http.ParseResponse(data)
	headerLen := resp.HeaderLen

	// botocore reads the status line of a response to an Expect:
	// 100-continue upload one byte at a time. When that response is final
	// (403, 503 SlowDown) the response read starts at the header lines and
	// the status is only in early.
	if resp.StatusCode == 0 && len(early) > 0 {
		head := make([]byte, 0, len(early)+2+len(data))
		head = append(head, early...)
		if len(early) >= earlyMax {
			// What is missing ends in the status line, or after it.
			head = append(bytes.TrimRight(head, "\r\n"), "\r\n"...)
		}
		before := len(head)
		if r := http.ParseResponse(append(head, data...)); r.StatusCode >= 200 {
			resp = r
			headerLen = max(0, r.HeaderLen-before)
		}
	}

	e.StatusCode = resp.StatusCode
	e.IsError = resp.StatusCode >= 400

	// A 206 is a ranged read even if the Range header was past the
	// capture limit.
	if resp.StatusCode == 206 && e.Operation == http.OpGetObject {
		e.Operation = http.OpGetObjectRange
	}

	switch {
	case !hasBody(e.Method, resp.StatusCode):
		// Such a response can still have a Content-Length. It describes
		// the object, not anything that was sent.
		e.ResponseSize = 0
	case resp.HasContentLength:
		// The TLS read returns only the first record (e.g. 4096 bytes)
		// of a larger body; Content-Length has the full payload size.
		e.ResponseSize = resp.ContentLength
	case headerLen > 0 && uint64(headerLen) < e.ResponseSize:
		// No length (chunked, or up to the end of the connection): an
		// estimate, the body bytes that arrived with the head.
		e.ResponseSize -= uint64(headerLen)
	default:
		// Nothing says how much of the read was body, or that any was.
		e.ResponseSize = 0
	}
}

// hasBody reports whether a response with this status to a request with this
// method has a body (RFC 9112, 6.3).
func hasBody(method string, status int) bool {
	return method != "HEAD" && status != 204 && status != 304 && (status == 0 || status >= 200)
}

// SetLatency sets the latency in microseconds and calculates milliseconds.
func (e *S3Event) SetLatency(latencyUs uint64) {
	e.LatencyUs = latencyUs
	e.LatencyMs = float64(latencyUs) / 1000.0
}

// Why an event was dropped before it could be reported: the values of the
// label "reason" of s3slower_events_dropped_total.
const (
	DropPerfLost    = "perf_lost"    // the kernel's buffer was full
	DropChannelFull = "channel_full" // the EventProcessor was
	// DropMalformed is for a sample that is not what the BPF programs send.
	// There is no way for that to happen short of a defect.
	DropMalformed = "malformed"
)

// EventProcessor is the buffer between the goroutine that reads events and the
// one that reports them. The sender owns it: only it calls Close, once, after
// its last SendEvent. Sending after that panics.
type EventProcessor struct {
	eventChan chan *S3Event
}

// NewEventProcessor creates a new EventProcessor.
func NewEventProcessor(bufferSize int) *EventProcessor {
	return &EventProcessor{
		eventChan: make(chan *S3Event, bufferSize),
	}
}

// Events returns the channel for processed events. It is closed by Close, and
// the events still in it can be received after that.
func (p *EventProcessor) Events() <-chan *S3Event {
	return p.eventChan
}

// SendEvent puts an event in the channel. It returns false, without waiting,
// if the channel is full.
func (p *EventProcessor) SendEvent(event *S3Event) bool {
	select {
	case p.eventChan <- event:
		return true
	default:
		return false
	}
}

// Close closes the channel.
func (p *EventProcessor) Close() {
	close(p.eventChan)
}
