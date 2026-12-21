package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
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

// startRunner runs r with a mock tracer and JSON output captured in the
// returned buffer. stop cancels Run and returns its error.
func startRunner(t *testing.T, r *Runner) (tracer *ebpf.MockTracer, out *syncBuffer, stop func() error) {
	t.Helper()

	tracer = ebpf.NewMockTracer()
	r.newPipeline = func(cfg ebpf.PipelineConfig) (*ebpf.Pipeline, error) {
		return ebpf.NewPipelineWithTracer(tracer, ebpf.NewMockLibraryFinder(), cfg), nil
	}
	out = &syncBuffer{}
	r.terminal = terminal.NewWriter(out, terminal.OutputModeJSON, 0)

	ctx, cancel := context.WithCancel(context.Background())
	runErr := make(chan error, 1)
	go func() { runErr <- r.Run(ctx) }()

	require.Eventually(t, func() bool {
		r.mu.RLock()
		defer r.mu.RUnlock()
		return r.pipeline != nil
	}, 5*time.Second, 5*time.Millisecond, "Run did not start the pipeline")

	stop = func() error {
		cancel()
		select {
		case err := <-runErr:
			return err
		case <-time.After(5 * time.Second):
			t.Fatal("Run did not return after cancel")
			return nil
		}
	}
	return tracer, out, stop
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
// takes (`s3slower run --config ...`, then SIGTERM, then the deferred Close).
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
	edited3.MinLatencyMs = -5
	r.handleAppConfigChange(&edited3)
	assert.Equal(t, uint64(0), r.minLatencyMs, "a negative value means no filter")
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
