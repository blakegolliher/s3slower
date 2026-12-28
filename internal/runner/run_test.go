package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/s3slower/s3slower/internal/config"
	"github.com/s3slower/s3slower/internal/ebpf"
	"github.com/s3slower/s3slower/internal/terminal"
)

// syncBuffer lets the test read output while Run is still writing it.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) Lines() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.Split(strings.TrimSpace(b.buf.String()), "\n")
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// startRunner runs r with a mock tracer and JSON output captured in the
// returned buffer. stop cancels Run and returns its error.
func startRunner(t *testing.T, r *Runner) (tracer *ebpf.MockTracer, out *syncBuffer, stop func() error) {
	t.Helper()
	return startRunnerWithOutput(t, r, terminal.OutputModeJSON)
}

// startRunnerWithOutput is startRunner with the output format of choice.
func startRunnerWithOutput(t *testing.T, r *Runner, mode terminal.OutputMode) (tracer *ebpf.MockTracer, out *syncBuffer, stop func() error) {
	t.Helper()
	out = &syncBuffer{}
	tracer, done, cancel := startRunnerTo(t, r, out, mode)
	return tracer, out, func() error {
		cancel()
		select {
		case err := <-done:
			return err
		case <-time.After(5 * time.Second):
			t.Fatal("Run did not return after cancel")
			return nil
		}
	}
}

// startRunnerTo runs r with a mock tracer and its terminal output going to
// out. It returns once the pipeline is running; done receives Run's error.
func startRunnerTo(t *testing.T, r *Runner, out io.Writer, mode terminal.OutputMode) (tracer *ebpf.MockTracer, done <-chan error, cancel func()) {
	t.Helper()
	tracer = ebpf.NewMockTracer()
	r.newPipeline = func(cfg ebpf.PipelineConfig) (*ebpf.Pipeline, error) {
		return ebpf.NewPipelineWithTracer(tracer, ebpf.NewMockLibraryFinder(), cfg), nil
	}
	r.terminal = terminal.NewWriter(out, mode, 0)

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	runErr := make(chan error, 1)
	go func() { runErr <- r.Run(ctx) }()

	require.Eventually(t, func() bool {
		r.mu.RLock()
		defer r.mu.RUnlock()
		return r.pipeline != nil
	}, 5*time.Second, 5*time.Millisecond, "Run did not start the pipeline")
	return tracer, runErr, cancel
}

// s3Request builds the event the kernel reports for one S3 request.
func s3Request(latency time.Duration, status string) *ebpf.RawEvent {
	request := "GET /bucket/key HTTP/1.1\r\nHost: s3.example.com\r\nx-amz-date: 20260101T000000Z\r\n\r\n"
	response := "HTTP/1.1 " + status + "\r\nContent-Length: 1024\r\n\r\n"
	raw := &ebpf.RawEvent{
		PID:        4242,
		TID:        4242,
		LatencyUs:  uint64(latency.Microseconds()),
		ClientType: ebpf.ClientBoto3,
		ReqSize:    uint32(len(request)),
		RespSize:   uint32(len(response)),
	}
	copy(raw.Comm[:], "python3")
	copy(raw.Data[:], request)
	copy(raw.RespData[:], response)
	return raw
}

func writeConfig(t *testing.T, path string, minLatencyMs int) {
	t.Helper()
	content := fmt.Sprintf("min_latency_ms: %d\n", minLatencyMs)
	require.NoError(t, os.WriteFile(path, []byte(content), 0644))
}

// Run with a config file, through to shutdown: the path the systemd unit
// takes (`s3slower run --config ...`, then SIGTERM, which ends the context, then
// the deferred Close).
func TestRunWithConfigFileReportsEventsAndShutsDownCleanly(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "s3slower.yaml")
	writeConfig(t, configPath, 0)

	cfg := DefaultConfig()
	cfg.EnableLogging = false
	cfg.ConfigPath = configPath
	r, err := New(cfg)
	require.NoError(t, err)

	tracer, out, stop := startRunner(t, r)

	tracer.InjectEvent(s3Request(250*time.Millisecond, "200 OK"))
	require.Eventually(t, func() bool { return out.Lines()[0] != "" }, 5*time.Second, 5*time.Millisecond,
		"the event never reached the output")

	var got struct {
		Method    string  `json:"method"`
		Operation string  `json:"operation"`
		Bucket    string  `json:"bucket"`
		LatencyMs float64 `json:"latency_ms"`
		Status    int     `json:"status_code"`
		Comm      string  `json:"comm"`
	}
	require.NoError(t, json.Unmarshal([]byte(out.Lines()[0]), &got))
	assert.Equal(t, "GET", got.Method)
	assert.Equal(t, "GET_OBJECT", got.Operation)
	assert.Equal(t, "bucket", got.Bucket)
	assert.Equal(t, 250.0, got.LatencyMs)
	assert.Equal(t, 200, got.Status)
	assert.Equal(t, "python3", got.Comm)

	require.NoError(t, stop())
	// cmd/root.go defers Close after Run returns; with a config file this
	// used to stop the config watcher a second time and panic.
	assert.NotPanics(t, func() { assert.NoError(t, r.Close()) })
	assert.NotPanics(t, func() { assert.NoError(t, r.Close()) }, "Close twice")
	assert.False(t, tracer.IsLoaded(), "tracer released")
}

// Editing min_latency_ms in the config file has to move the filter in the
// tracer, because that is where slow requests are selected.
func TestRunAppliesMinLatencyReloadToTracer(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "s3slower.yaml")
	writeConfig(t, configPath, 5000)

	cfg := DefaultConfig()
	cfg.EnableLogging = false
	cfg.ConfigPath = configPath
	cfg.MinLatencyMs = 5000 // cmd/root.go copies it from the file
	r, err := New(cfg)
	require.NoError(t, err)
	defer r.Close()

	tracer, out, stop := startRunner(t, r)
	assert.Equal(t, uint64(5_000_000), tracer.MinLatency(), "initial filter, in microseconds")

	tracer.InjectEvent(s3Request(20*time.Millisecond, "200 OK"))

	writeConfig(t, configPath, 0)
	require.Eventually(t, func() bool { return tracer.MinLatency() == 0 }, 5*time.Second, 10*time.Millisecond,
		"lowering min_latency_ms in the file did not reach the tracer")

	tracer.InjectEvent(s3Request(30*time.Millisecond, "200 OK"))
	require.Eventually(t, func() bool { return out.Lines()[0] != "" }, 5*time.Second, 5*time.Millisecond,
		"a fast request is still hidden after the filter was cleared")

	lines := out.Lines()
	require.Len(t, lines, 1, "only the request sent after the reload is shown")
	assert.Contains(t, lines[0], `"latency_ms":30`)

	writeConfig(t, configPath, 100)
	require.Eventually(t, func() bool { return tracer.MinLatency() == 100_000 }, 5*time.Second, 10*time.Millisecond,
		"raising min_latency_ms in the file did not reach the tracer")

	require.NoError(t, stop())
}

// A reload that leaves min_latency_ms alone must not replace a value given
// with --min-latency.
func TestReloadKeepsCommandLineMinLatency(t *testing.T) {
	fileCfg := config.DefaultConfig() // min_latency_ms: 0 in the file
	r := &Runner{
		minLatencyMs: 100, // --min-latency 100
		lastAppCfg:   fileCfg,
	}

	edited := *fileCfg
	edited.Debug = true
	r.handleAppConfigChange(&edited)
	assert.Equal(t, uint64(100), r.minLatencyMs, "unrelated edit")

	edited2 := edited
	edited2.MinLatencyMs = 250
	r.handleAppConfigChange(&edited2)
	assert.Equal(t, uint64(250), r.minLatencyMs, "min_latency_ms edited")

	edited3 := edited2
	edited3.MinLatencyMs = 0
	r.handleAppConfigChange(&edited3)
	assert.Equal(t, uint64(0), r.minLatencyMs, "zero clears the filter")
}

// A new minimum that the kernel did not take is not announced, and what the
// tracer, its statistics and the output go by stays the same. Saving the file
// once more tries again.
func TestReloadRetriesAMinLatencyThatFailed(t *testing.T) {
	cfg := DefaultConfig()
	cfg.EnableLogging = false
	cfg.MinLatencyMs = 100
	r, err := New(cfg)
	require.NoError(t, err)
	defer r.Close()
	saved := config.DefaultConfig()
	saved.MinLatencyMs = 100
	r.lastAppCfg = saved
	tracer, out, stop := startRunner(t, r)

	cleared := *saved
	cleared.MinLatencyMs = 0
	tracer.SetFilterError(errors.New("no map"))
	r.handleAppConfigChange(&cleared)
	assert.Equal(t, uint64(100_000), tracer.MinLatency())
	assert.Equal(t, uint64(100_000), r.pipeline.Stats().MinLatencyUs)
	assert.Equal(t, uint64(100), r.MinLatencyMs())
	tracer.InjectEvent(s3Request(20*time.Millisecond, "200 OK"))

	tracer.SetFilterError(nil)
	again := cleared
	r.handleAppConfigChange(&again)
	assert.Equal(t, uint64(0), tracer.MinLatency())
	assert.Equal(t, uint64(0), r.pipeline.Stats().MinLatencyUs)
	assert.Equal(t, uint64(0), r.MinLatencyMs())
	tracer.InjectEvent(s3Request(30*time.Millisecond, "200 OK"))
	require.Eventually(t, func() bool { return out.Lines()[0] != "" }, 5*time.Second, 5*time.Millisecond)
	require.NoError(t, stop())
	require.Len(t, out.Lines(), 1)
	assert.Contains(t, out.Lines()[0], `"latency_ms":30`)
}

// Going back to what the file said before a change that failed is no change,
// so --min-latency stays.
func TestRevertAfterAFailedMinLatency(t *testing.T) {
	tracer := ebpf.NewMockTracer()
	fileCfg := config.DefaultConfig() // 0 in the file
	r := &Runner{lastAppCfg: fileCfg, minLatencyMs: 100}
	r.pipeline = ebpf.NewPipelineWithTracer(tracer, ebpf.NewMockLibraryFinder(), ebpf.PipelineConfig{MinLatencyMs: 100})

	tracer.SetFilterError(errors.New("no map"))
	edited := *fileCfg
	edited.MinLatencyMs = 5
	r.handleAppConfigChange(&edited)
	tracer.SetFilterError(nil)
	reverted := *fileCfg
	r.handleAppConfigChange(&reverted)
	assert.Equal(t, uint64(100), r.MinLatencyMs())
}

// Without a tracer there is nothing to report. Run has to say so instead of
// sitting there showing an empty table.
func TestRunFailsWhenTracerCannotLoad(t *testing.T) {
	cfg := DefaultConfig()
	cfg.EnableLogging = false
	r, err := New(cfg)
	require.NoError(t, err)
	defer r.Close()

	t.Run("pipeline_cannot_be_created", func(t *testing.T) {
		r.newPipeline = func(ebpf.PipelineConfig) (*ebpf.Pipeline, error) {
			return nil, errors.New("operation not permitted")
		}
		err := r.Run(context.Background())
		require.Error(t, err)
		assert.Contains(t, err.Error(), "operation not permitted")
	})

	t.Run("programs_cannot_be_loaded", func(t *testing.T) {
		tracer := ebpf.NewMockTracer()
		tracer.SetLoadError(errors.New("operation not permitted"))
		r.newPipeline = func(cfg ebpf.PipelineConfig) (*ebpf.Pipeline, error) {
			return ebpf.NewPipelineWithTracer(tracer, ebpf.NewMockLibraryFinder(), cfg), nil
		}
		err := r.Run(context.Background())
		require.Error(t, err)
		assert.Contains(t, err.Error(), "operation not permitted")
	})
}

// captureStderr returns what fn writes to standard error.
func captureStderr(t *testing.T, fn func()) string {
	t.Helper()
	read, write, err := os.Pipe()
	require.NoError(t, err)
	saved := os.Stderr
	os.Stderr = write
	defer func() { os.Stderr = saved }()

	done := make(chan string)
	go func() {
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(read)
		done <- buf.String()
	}()
	fn()
	require.NoError(t, write.Close())
	return <-done
}

func TestRunPassesPerfBufferSizeToTracer(t *testing.T) {
	cfg := DefaultConfig()
	cfg.EnableLogging = false
	cfg.PerfBufferKB = 512
	r, err := New(cfg)
	require.NoError(t, err)
	defer r.Close()

	var got ebpf.PipelineConfig
	r.newPipeline = func(cfg ebpf.PipelineConfig) (*ebpf.Pipeline, error) {
		got = cfg
		return nil, errors.New("stop here")
	}
	require.Error(t, r.Run(context.Background()))
	assert.Equal(t, 512, got.PerfBufferKB)
}

// A size the kernel cannot be given has to stop s3slower at start-up, with
// the limits spelled out, rather than surface later as a failed load.
func TestNewRejectsPerfBufferOutOfRange(t *testing.T) {
	for _, kb := range []int{-64, 1, ebpf.MinPerfBufferKB - 1, ebpf.MaxPerfBufferKB + 1, 262144} {
		cfg := DefaultConfig()
		cfg.EnableLogging = false
		cfg.PerfBufferKB = kb
		_, err := New(cfg)
		require.Error(t, err, "%d KiB", kb)
		assert.Contains(t, err.Error(), fmt.Sprintf("%d to %d", ebpf.MinPerfBufferKB, ebpf.MaxPerfBufferKB))
	}
}

// Someone watching the terminal has no other way to learn that requests are
// missing, or which setting cures it. Once is enough: losses come in bursts.
func TestLostEventsAreReportedOnceWithTheSettingToRaise(t *testing.T) {
	cfg := DefaultConfig()
	cfg.EnableLogging = false
	cfg.PerfBufferKB = 128
	r, err := New(cfg)
	require.NoError(t, err)
	defer r.Close()

	stderr := captureStderr(t, func() {
		r.recordDrop("channel_full", 5) // a different cause: a bigger buffer would not help
		r.recordDrop("perf_lost", 0)
	})
	assert.Empty(t, stderr)

	stderr = captureStderr(t, func() {
		r.recordDrop("perf_lost", 3)
		r.recordDrop("perf_lost", 40)
	})
	assert.Equal(t, 1, strings.Count(stderr, "warning:"), stderr)
	assert.Contains(t, stderr, "128 KiB per CPU")
	assert.Contains(t, stderr, "--perf-buffer-kb")
	assert.Contains(t, stderr, "perf_buffer_kb")

	t.Run("names the default when none was set", func(t *testing.T) {
		r := &Runner{}
		stderr := captureStderr(t, func() { r.recordDrop("perf_lost", 1) })
		assert.Contains(t, stderr, fmt.Sprintf("%d KiB per CPU", ebpf.DefaultPerfBufferKB))
	})
}

// The buffer is allocated when the tracer starts, so an edit to the file
// cannot take effect; the operator is told to restart instead of left to
// wonder why nothing changed.
func TestReloadSaysPerfBufferNeedsRestart(t *testing.T) {
	fileCfg := config.DefaultConfig()
	r := &Runner{lastAppCfg: fileCfg}

	edited := *fileCfg
	edited.PerfBufferKB = 1024
	stderr := captureStderr(t, func() { r.handleAppConfigChange(&edited) })
	assert.Contains(t, stderr, "perf_buffer_kb")
	assert.Contains(t, stderr, "restart")

	again := edited
	stderr = captureStderr(t, func() { r.handleAppConfigChange(&again) })
	assert.NotContains(t, stderr, "perf_buffer_kb", "no change, nothing to say")
}
