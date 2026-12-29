package runner

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/s3slower/s3slower/internal/event"
	"github.com/s3slower/s3slower/internal/logger"
	"github.com/s3slower/s3slower/internal/metrics"
	"github.com/s3slower/s3slower/internal/terminal"
)

var errDiskFull = errors.New("no space left on device")

// flakyWriter fails while broken is set.
type flakyWriter struct {
	broken atomic.Bool
	lines  int
}

func (w *flakyWriter) Write(p []byte) (int, error) {
	if w.broken.Load() {
		return 0, errDiskFull
	}
	w.lines += strings.Count(string(p), "\n")
	return len(p), nil
}

func s3Event() *event.S3Event {
	return &event.S3Event{Timestamp: time.Now(), Comm: "aws", ClientType: "awscli", Method: "GET",
		Operation: "GET_OBJECT", Bucket: "b", Path: "/b/k", Endpoint: "s3.example.com", IsS3Traffic: true, StatusCode: 200, LatencyMs: 5}
}

func TestOutputHealth(t *testing.T) {
	start := time.Unix(1000, 0)
	var h outputHealth

	assert.Empty(t, h.observe("log", nil, start), "a working output is not worth a message")
	assert.Contains(t, h.observe("log", errDiskFull, start), "no space left on device")
	assert.Empty(t, h.observe("log", errDiskFull, start.Add(time.Hour)), "said once, however long it lasts")
	assert.Contains(t, h.observe("log", nil, start.Add(time.Hour)), "works again; 2 requests are missing")
	assert.Empty(t, h.observe("log", nil, start.Add(time.Hour)))

	// One that fails every other time is announced once a minute, and no
	// request goes uncounted for it.
	h = outputHealth{}
	notices := 0
	for i := range 1000 {
		var err error
		if i%2 == 0 {
			err = errDiskFull
		}
		if h.observe("log", err, start.Add(time.Duration(i)*time.Millisecond)) != "" {
			notices++
		}
	}
	assert.Equal(t, 2, notices, "it fails, it works again")
	assert.Contains(t, h.observe("log", errDiskFull, start.Add(2*time.Minute)), "cannot write")
	assert.Contains(t, h.observe("log", nil, start.Add(2*time.Minute)), "500 requests are missing")
}

// One output failing is said once and takes nothing away from the others.
func TestFailingOutputLeavesTheOthersAlone(t *testing.T) {
	dir := t.TempDir()
	log, err := logger.NewRotatingLogger(logger.Config{Dir: dir})
	require.NoError(t, err)
	m := metrics.New(nil, nil)
	out := &flakyWriter{}
	r := &Runner{logger: log, metrics: m, terminal: terminal.NewWriter(out, terminal.OutputModeJSON, 0)}

	stderr := captureStderr(t, func() {
		require.NoError(t, r.handleEvent(s3Event()))
		out.broken.Store(true)
		for range 3 {
			require.NoError(t, r.handleEvent(s3Event()))
		}
		out.broken.Store(false)
		require.NoError(t, r.handleEvent(s3Event()))

		require.NoError(t, log.Close()) // from here on the log is the one failing
		require.NoError(t, r.handleEvent(s3Event()))
		r.summarizeOutputs()
	})

	notices := strings.Split(strings.TrimSpace(stderr), "\n")
	require.Len(t, notices, 4, stderr)
	assert.Contains(t, notices[0], "cannot write to the terminal output")
	assert.Contains(t, notices[1], "terminal output works again; 3 requests are missing")
	assert.Contains(t, notices[2], "cannot write to the request log")
	assert.Contains(t, notices[3], "still failing at the end; 1 requests are missing")

	assert.Equal(t, 3, out.lines)
	files, err := filepath.Glob(filepath.Join(dir, "*.log"))
	require.NoError(t, err)
	require.Len(t, files, 1)
	content, err := os.ReadFile(files[0])
	require.NoError(t, err)
	assert.Equal(t, 5, strings.Count(string(content), "\n"))
	assert.Equal(t, 6.0, testutil.ToFloat64(m.RequestsTotal.WithLabelValues("awscli", "GET_OBJECT")),
		"every request counted once")
}

// With nowhere left to write there is no use in going on, and the exit status
// has to say so.
func TestRunEndsWhenTheOnlyOutputFails(t *testing.T) {
	cfg := DefaultConfig()
	cfg.EnableLogging = false
	r, err := New(cfg)
	require.NoError(t, err)
	defer r.Close()

	tracer, done, _ := startRunnerTo(t, r, brokenWriter{}, terminal.OutputModeJSON)
	tracer.InjectEvent(s3Request(time.Millisecond, "200 OK"))
	select {
	case err := <-done:
		assert.ErrorIs(t, err, errNoOutput)
		assert.ErrorIs(t, err, errDiskFull)
	case <-time.After(5 * time.Second):
		t.Fatal("Run went on without an output")
	}
}

type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, errDiskFull }

func TestNewFailsWithoutAnyOutput(t *testing.T) {
	notADir := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(notADir, nil, 0o600))
	cfg := DefaultConfig()
	cfg.EnableTerminal = false
	cfg.LogDir = notADir
	_, err := New(cfg)
	assert.ErrorIs(t, err, errNoOutput)
	assert.ErrorContains(t, err, notADir)
}

// A New that fails has let go of what it had opened: the log is free for the
// next instance to continue in or tidy away.
func TestFailedNewReleasesTheLog(t *testing.T) {
	dir := t.TempDir()
	targets := filepath.Join(dir, "targets.yaml")
	require.NoError(t, os.WriteFile(targets, []byte(
		"targets:\n  - id: a\n    match: {type: comm, value: aws}\n    prom_labels: {__name__: x}\n"), 0o600))
	cfg := DefaultConfig()
	cfg.EnablePrometheus = true
	cfg.TargetsPath = targets
	cfg.LogDir = filepath.Join(dir, "logs")

	before := openFiles(t)
	_, err := New(cfg)
	require.ErrorContains(t, err, "prometheus exporter")
	assert.Equal(t, before, openFiles(t), "files left open")
}

// openFiles counts the descriptors this process has on regular files and
// watches; sockets and pipes come and go with the runtime.
func openFiles(t *testing.T) int {
	t.Helper()
	fds, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Skipf("needs Linux procfs: %v", err)
	}
	n := 0
	for _, fd := range fds {
		link, err := os.Readlink("/proc/self/fd/" + fd.Name())
		if err == nil && strings.HasSuffix(link, ".log") {
			n++
		}
	}
	return n
}

func TestCloseReportsTheLogsError(t *testing.T) {
	cfg := DefaultConfig()
	cfg.LogDir = t.TempDir()
	r, err := New(cfg)
	require.NoError(t, err)
	require.NoError(t, r.Close())
	require.NoError(t, r.Close(), "closing again is not an error")

	// A log nothing was written to is removed, which fails if the directory
	// is not to be written to.
	if os.Geteuid() == 0 {
		t.Skip("root may write to any directory")
	}
	cfg.LogDir = t.TempDir()
	r, err = New(cfg)
	require.NoError(t, err)
	logs, err := filepath.Glob(filepath.Join(cfg.LogDir, "*.log"))
	require.NoError(t, err)
	require.Len(t, logs, 1)
	require.NoError(t, os.Chmod(cfg.LogDir, 0o500))
	defer os.Chmod(cfg.LogDir, 0o700)
	assert.ErrorContains(t, r.Close(), logs[0])
}

// The heading is the first thing that cannot be written.
func TestHeadingThatCannotBeWrittenIsReported(t *testing.T) {
	cfg := DefaultConfig()
	cfg.LogDir = t.TempDir()
	r, err := New(cfg)
	require.NoError(t, err)
	defer r.Close()
	r.terminal = terminal.NewWriter(failingWriter{}, terminal.OutputModeTable, 0)
	require.NoError(t, r.logger.Close())
	stderr := captureStderr(t, r.writeHeaders)
	assert.Contains(t, stderr, "cannot write to the terminal output")
	assert.Contains(t, stderr, "cannot write to the request log")
	assert.True(t, r.terminalHealth.failing)
	assert.Zero(t, r.terminalHealth.missed)
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("broken") }

// The top view shows totals. A redraw that failed is made up for by the next,
// so no request is missing from it.
func TestTopViewMissesNoRequests(t *testing.T) {
	h := outputHealth{redrawn: true}
	now := time.Unix(0, 0)
	assert.Equal(t, "warning: cannot write to the terminal output: broken", h.observe(terminalName, errors.New("broken"), now))
	assert.Empty(t, h.observe(terminalName, errors.New("broken"), now))
	assert.Equal(t, "the terminal output works again", h.observe(terminalName, nil, now))
	assert.Zero(t, h.missed)

	r := &Runner{terminal: terminal.NewWriter(&syncBuffer{}, terminal.OutputModeTop, 0)}
	r.writeHeaders()
	assert.True(t, r.terminalHealth.redrawn)
	r.terminal = terminal.NewWriter(&syncBuffer{}, terminal.OutputModeJSON, 0)
	r.writeHeaders()
	assert.False(t, r.terminalHealth.redrawn)
}

// Standard output and standard error are one terminal as a rule, and it may
// take nothing more. With nothing else to print, Run ends in order all the same.
func TestRunEndsOnAStuckTerminal(t *testing.T) {
	read, write, err := os.Pipe()
	require.NoError(t, err)
	defer read.Close()
	saved := os.Stderr
	os.Stderr = write
	defer func() { os.Stderr = saved }()

	cfg := DefaultConfig()
	cfg.EnableLogging = false
	r, err := New(cfg)
	require.NoError(t, err)
	_, done, cancel := startRunnerTo(t, r, write, terminal.OutputModeTop)
	time.Sleep(100 * time.Millisecond) // for the messages at start
	for size := 4096; size > 0; size /= 8 {
		for err = nil; err == nil; { // until there is no room for this many
			require.NoError(t, write.SetWriteDeadline(time.Now().Add(20*time.Millisecond)))
			_, err = write.Write(make([]byte, size))
		}
	}
	require.NoError(t, write.SetWriteDeadline(time.Time{}))
	cancel()
	select {
	case err := <-done:
		assert.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Error("Run has not ended")
		go func() { _, _ = io.Copy(io.Discard, read) }()
		<-done
	}
	// Nothing may still be writing to it when it is closed.
	go func() { _, _ = io.Copy(io.Discard, read) }()
	time.Sleep(50 * time.Millisecond)
	write.Close()
}
