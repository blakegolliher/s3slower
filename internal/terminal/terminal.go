// Package terminal provides terminal output formatting.
package terminal

import (
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/s3slower/s3slower/internal/event"
	"github.com/s3slower/s3slower/internal/http"
)

// OutputMode represents the output display mode.
type OutputMode int

const (
	OutputModeTable OutputMode = iota
	OutputModeSimple
	OutputModeJSON
	OutputModeTop // refreshing per-operation summary
)

// ParseOutputMode returns the output mode with the given name, as the --output
// flag takes it, and whether there is one.
func ParseOutputMode(name string) (OutputMode, bool) {
	switch name {
	case "table":
		return OutputModeTable, true
	case "simple":
		return OutputModeSimple, true
	case "json":
		return OutputModeJSON, true
	case "top":
		return OutputModeTop, true
	}
	return OutputModeTable, false
}

// Writer handles terminal output.
type Writer struct {
	out           io.Writer
	mode          OutputMode
	maxURLLen     int
	headerPrinted bool

	// torn is set while the output ends in part of a record.
	torn bool

	top     *topView
	topStop chan struct{} // nil before Start
	topDone chan struct{}
	stopTop sync.Once

	stopWait time.Duration // how long Stop waits for a redraw at most
}

// NewWriter creates a new terminal writer.
func NewWriter(out io.Writer, mode OutputMode, maxURLLen int) *Writer {
	if out == nil {
		out = os.Stdout
	}
	if maxURLLen <= 0 {
		maxURLLen = 50
	}
	w := &Writer{
		out:       out,
		mode:      mode,
		maxURLLen: maxURLLen,
		stopWait:  time.Second,
	}
	if mode == OutputModeTop {
		w.top = newTopView()
	}
	return w
}

// Redraws reports whether the output is one view that is drawn again and
// again, as opposed to a line for each event.
func (w *Writer) Redraws() bool { return w.top != nil }

// Start begins periodic redraws for the top view; other modes need no
// background work. They are begun once: after Stop it has no effect, since the
// last redraw may still be held up.
func (w *Writer) Start() {
	if w.top != nil && w.topStop == nil {
		stop, done := make(chan struct{}), make(chan struct{})
		w.topStop, w.topDone = stop, done
		go func() {
			defer close(done)
			w.top.run(w.out, stop)
		}()
	}
}

// Stop ends the redraws started by Start. A redraw that is under way is
// waited for, so that nothing is written once Stop has returned, but only for
// a moment: a terminal that takes nothing (Ctrl-S, or a pipe nobody reads)
// must not keep s3slower from ending.
//
// The redraw that was given up on is written when the terminal takes it, and is
// the last one.
func (w *Writer) Stop() {
	if w.topStop == nil {
		return
	}
	w.stopTop.Do(func() {
		close(w.topStop)
		select {
		case <-w.topDone:
		case <-time.After(w.stopWait):
		}
	})
}

// WriteHeader writes the table header, the first time it is called. The other
// formats have none.
func (w *Writer) WriteHeader() error {
	if w.headerPrinted {
		return nil
	}
	w.headerPrinted = true
	if w.mode != OutputModeTable {
		return nil
	}
	return w.write(tableHeader())
}

// write sends one whole record to the output in a single call, so that a
// failure cannot leave half of what one call wrote mixed with another's. If
// the last record was cut short, this one starts on a line of its own.
func (w *Writer) write(record string) error {
	if w.torn {
		record = "\n" + record
	}
	n, err := io.WriteString(w.out, record)
	w.torn = err != nil && (n > 0 || w.torn)
	return err
}

// Table column widths.
const (
	procWidth     = 10
	bucketWidth   = 20
	endpointWidth = 22
)

func tableHeader() string {
	return fmt.Sprintf("%-12s %-*s %-8s %4s %10s %9s %-*s %-*s %s\n%s\n",
		"TIME", procWidth, "PROC", "OP", "STAT", "BYTES", "LAT(ms)",
		bucketWidth, "BUCKET", endpointWidth, "ENDPOINT", "KEY",
		strings.Repeat("-", 130))
}

// WriteEvent writes a single event. In the top view, which is drawn once a
// second, it returns the error of the last redraw.
func (w *Writer) WriteEvent(e *event.S3Event) error {
	switch w.mode {
	case OutputModeSimple:
		return w.writeSimpleEvent(e)
	case OutputModeJSON:
		return w.writeJSONEvent(e)
	case OutputModeTop:
		return w.top.add(e)
	}
	return w.writeTableEvent(e)
}

func (w *Writer) writeTableEvent(e *event.S3Event) error {
	timeStr := e.Timestamp.Format("15:04:05.000")

	// Escaped before they are cut, so that the columns keep their widths.
	key := truncateLeft(event.Printable(displayKey(e)), w.maxURLLen)
	if e.Range != "" {
		key += " [" + event.Printable(e.Range) + "]"
	}

	operation := abbreviateOp(e.Operation)
	if operation == "" {
		operation = "-"
	}

	status := "-"
	if e.StatusCode > 0 {
		status = fmt.Sprintf("%d", e.StatusCode)
	}

	return w.write(fmt.Sprintf("%-12s %-*s %-8s %4s %10d %9.2f %-*s %-*s %s\n",
		timeStr,
		procWidth, truncateRight(event.Printable(e.ClientName()), procWidth),
		operation,
		status,
		e.DisplayBytes(),
		e.LatencyMs,
		bucketWidth, truncateRight(event.Printable(e.Bucket), bucketWidth),
		endpointWidth, truncateRight(event.Printable(e.Endpoint), endpointWidth),
		key,
	))
}

// displayKey returns the object key for the KEY column: the path after the
// bucket, without the query string (the OP column already says what it
// encoded). Listings show the listed prefix followed by "*".
func displayKey(e *event.S3Event) string {
	path, query, _ := strings.Cut(e.Path, "?")
	key := strings.TrimPrefix(path, "/")
	if e.Bucket != "" && (key == e.Bucket || strings.HasPrefix(key, e.Bucket+"/")) {
		key = strings.TrimPrefix(key[len(e.Bucket):], "/")
	}
	if e.Operation == http.OpListPrefix || e.Operation == http.OpListObjects {
		if v, err := url.ParseQuery(query); err == nil {
			return v.Get("prefix") + "*"
		}
	}
	return key
}

// truncateRight shortens s to at most n characters, marking the cut with
// a trailing "~".
func truncateRight(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return firstRunes(s, n-1) + "~"
}

// truncateLeft shortens s to at most n characters, keeping the end (the
// most specific part of an object key) and marking the cut with "...". In
// three characters or fewer there is no room for the mark beside the key.
func truncateLeft(s string, n int) string {
	const mark = "..."
	length := utf8.RuneCountInString(s)
	if length <= n {
		return s
	}
	if n <= len(mark) {
		return s[len(firstRunes(s, length-max(n, 0))):]
	}
	return mark + s[len(firstRunes(s, length-(n-len(mark)))):]
}

// firstRunes returns the first n characters of s.
func firstRunes(s string, n int) string {
	for i := range s {
		if n <= 0 {
			return s[:i]
		}
		n--
	}
	return s
}

func (w *Writer) writeSimpleEvent(e *event.S3Event) error {
	return w.write(fmt.Sprintf("%s %d %s %s %s %.2fms\n",
		e.Timestamp.Format(time.RFC3339),
		e.PID,
		event.Printable(e.Comm),
		event.Printable(e.Method),
		event.Printable(e.Path),
		e.LatencyMs,
	))
}

// jsonEvent is the JSON representation of an S3 event.
type jsonEvent struct {
	Timestamp    string  `json:"timestamp"`
	PID          uint32  `json:"pid"`
	TID          uint32  `json:"tid"`
	Comm         string  `json:"comm"`
	Process      string  `json:"process,omitempty"`
	Method       string  `json:"method"`
	Operation    string  `json:"operation,omitempty"`
	Bucket       string  `json:"bucket,omitempty"`
	Endpoint     string  `json:"endpoint,omitempty"`
	Path         string  `json:"path"`
	Range        string  `json:"range,omitempty"`
	LatencyMs    float64 `json:"latency_ms"`
	RequestSize  uint64  `json:"request_size"`
	ResponseSize uint64  `json:"response_size"`
	StatusCode   int     `json:"status_code,omitempty"`
	IsError      bool    `json:"is_error,omitempty"`
	ClientType   string  `json:"client_type,omitempty"`
}

func (w *Writer) writeJSONEvent(e *event.S3Event) error {
	je := jsonEvent{
		Timestamp:    e.Timestamp.Format(time.RFC3339Nano),
		PID:          e.PID,
		TID:          e.TID,
		Comm:         e.Comm,
		Process:      e.Process,
		Method:       e.Method,
		Operation:    string(e.Operation),
		Bucket:       e.Bucket,
		Endpoint:     e.Endpoint,
		Path:         e.Path,
		Range:        e.Range,
		LatencyMs:    e.LatencyMs,
		RequestSize:  e.RequestSize,
		ResponseSize: e.ResponseSize,
		StatusCode:   e.StatusCode,
		IsError:      e.IsError,
		ClientType:   e.ClientType,
	}

	data, err := json.Marshal(je)
	if err != nil {
		return err
	}
	return w.write(escapeControls(string(data)) + "\n")
}

// escapeControls returns a JSON text with the control characters from U+007F
// on, which JSON allows in a string, written like the others. There are
// terminals that act on them.
func escapeControls(text string) string {
	if !strings.ContainsFunc(text, unicode.IsControl) {
		return text
	}
	var b strings.Builder
	for _, r := range text {
		if unicode.IsControl(r) {
			fmt.Fprintf(&b, `\u%04x`, r)
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// abbreviateOp returns a shortened (at most 8 characters) operation name
// for display.
func abbreviateOp(op http.S3Operation) string {
	switch op {
	case http.OpGetObject:
		return "GET"
	case http.OpGetObjectRange:
		return "GET_RNG"
	case http.OpPutObject:
		return "PUT"
	case http.OpCopyObject:
		return "COPY"
	case http.OpDeleteObject:
		return "DELETE"
	case http.OpDeleteObjects:
		return "DEL_BULK"
	case http.OpHeadObject:
		return "HEAD"
	case http.OpListObjects:
		return "LIST"
	case http.OpListPrefix:
		return "LIST_PFX"
	case http.OpListBuckets:
		return "LIST_BKT"
	case http.OpMPUCreate:
		return "MPU_INIT"
	case http.OpMPUPart:
		return "MPU_PART"
	case http.OpMPUComplete:
		return "MPU_DONE"
	case http.OpMPUAbort:
		return "MPU_ABRT"
	case http.OpMPUList:
		return "MPU_LIST"
	case http.OpMPUListParts:
		return "MPU_LSTP"
	case http.OpCreateBucket:
		return "CRT_BKT"
	case http.OpDeleteBucket:
		return "DEL_BKT"
	case http.OpHeadBucket:
		return "HEAD_BKT"
	case http.OpBucketConfig:
		return "BKT_CFG"
	case http.OpObjectConfig:
		return "OBJ_CFG"
	default:
		return string(op)
	}
}
