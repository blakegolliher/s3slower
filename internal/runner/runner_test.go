package runner

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/s3slower/s3slower/internal/ebpf"
	"github.com/s3slower/s3slower/internal/event"
	"github.com/s3slower/s3slower/internal/terminal"
)

// TestDefaultConfig tests the DefaultConfig function.
func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()

	assert.Equal(t, "auto", cfg.Mode)
	assert.True(t, cfg.EnableTerminal)
	assert.True(t, cfg.EnableLogging)
	assert.Equal(t, "/var/log/s3slower", cfg.LogDir)
	assert.Equal(t, 100, cfg.LogMaxSizeMB)
	assert.Equal(t, 5, cfg.LogMaxBackups)
	assert.Equal(t, 9000, cfg.PrometheusPort)
	assert.Equal(t, []string{"::"}, cfg.PrometheusHosts)
	assert.False(t, cfg.EnablePrometheus)
}

// TestNewRunner tests creating a new runner.
func TestNewRunner(t *testing.T) {
	t.Run("creates_runner_with_defaults", func(t *testing.T) {
		tmpDir := t.TempDir()
		cfg := DefaultConfig()
		cfg.LogDir = tmpDir
		cfg.EnableLogging = true
		cfg.EnablePrometheus = false

		r, err := New(cfg)
		require.NoError(t, err)
		require.NotNil(t, r)
		defer r.Close()

		assert.NotNil(t, r.terminal)
		assert.NotNil(t, r.logger)
		assert.Nil(t, r.exporter)
	})

	t.Run("creates_runner_without_logging", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.EnableLogging = false

		r, err := New(cfg)
		require.NoError(t, err)
		require.NotNil(t, r)
		defer r.Close()

		assert.NotNil(t, r.terminal)
		assert.Nil(t, r.logger)
	})

	t.Run("creates_runner_without_terminal", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.EnableTerminal = false
		cfg.EnableLogging = false

		r, err := New(cfg)
		require.NoError(t, err)
		require.NotNil(t, r)
		defer r.Close()

		assert.Nil(t, r.terminal)
	})

	t.Run("creates_runner_with_prometheus", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.EnablePrometheus = true
		cfg.EnableLogging = false
		cfg.PrometheusPort = 9999

		r, err := New(cfg)
		require.NoError(t, err)
		require.NotNil(t, r)
		defer r.Close()

		assert.NotNil(t, r.exporter)
		assert.NotNil(t, r.metrics)
	})

	t.Run("handles_invalid_log_directory", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.EnableLogging = true
		file := filepath.Join(t.TempDir(), "file")
		require.NoError(t, os.WriteFile(file, nil, 0o600))
		cfg.LogDir = filepath.Join(file, "logs") // no directory can be made there, not by root either

		r, err := New(cfg)
		require.NoError(t, err, "there are other outputs")
		defer r.Close()
		assert.Nil(t, r.logger)
	})
}

// TestRunnerClose tests closing the runner.
func TestRunnerClose(t *testing.T) {
	tmpDir := t.TempDir()
	cfg := DefaultConfig()
	cfg.LogDir = tmpDir
	cfg.EnableLogging = true

	r, err := New(cfg)
	require.NoError(t, err)

	err = r.Close()
	assert.NoError(t, err)

	// Double close should be safe
	err = r.Close()
	assert.NoError(t, err)
}

// TestHandleEvent tests event handling.
func TestHandleEvent(t *testing.T) {
	t.Run("writes_to_terminal", func(t *testing.T) {
		var buf bytes.Buffer
		r := &Runner{
			config:   DefaultConfig(),
			terminal: terminal.NewWriter(&buf, terminal.OutputModeTable, 50),
		}

		evt := &event.S3Event{
			Timestamp:    time.Now(),
			Method:       "GET",
			Operation:    "GET_OBJECT",
			Bucket:       "my-bucket",
			Endpoint:     "s3.us-east-1",
			ResponseSize: 1024,
			LatencyMs:    50.0,
			Path:         "/my-bucket/key.txt",
			IsS3Traffic:  true,
		}

		r.handleEvent(evt)

		output := buf.String()
		assert.Contains(t, output, "GET")
		assert.Contains(t, output, "my-bucket")
		assert.Contains(t, output, "s3.us-east-1")
	})

	t.Run("writes_to_logger", func(t *testing.T) {
		tmpDir := t.TempDir()
		cfg := DefaultConfig()
		cfg.LogDir = tmpDir
		cfg.EnableLogging = true
		cfg.EnableTerminal = false

		r, err := New(cfg)
		require.NoError(t, err)
		defer r.Close()

		evt := &event.S3Event{
			Timestamp:    time.Now(),
			Method:       "PUT",
			Bucket:       "test-bucket",
			Endpoint:     "minio.local",
			ResponseSize: 2048,
			LatencyMs:    100.0,
			Path:         "/test-bucket/data.json",
			IsS3Traffic:  true,
		}

		r.handleEvent(evt)
		r.logger.Sync()

		// Check log file
		matches, err := filepath.Glob(filepath.Join(tmpDir, "s3slower_*.log"))
		require.NoError(t, err)
		require.GreaterOrEqual(t, len(matches), 1)

		content, err := os.ReadFile(matches[0])
		require.NoError(t, err)

		assert.Contains(t, string(content), "PUT")
		assert.Contains(t, string(content), "test-bucket")
	})

	t.Run("records_metrics", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.EnablePrometheus = true
		cfg.EnableLogging = false
		cfg.EnableTerminal = false

		r, err := New(cfg)
		require.NoError(t, err)
		defer r.Close()

		evt := &event.S3Event{
			Timestamp:    time.Now(),
			PID:          12345,
			Comm:         "aws",
			ClientType:   "awscli",
			Method:       "GET",
			Operation:    "GetObject",
			Bucket:       "metrics-bucket",
			ResponseSize: 1024,
			LatencyMs:    75.0,
			Path:         "/metrics-bucket/file.txt",
			IsS3Traffic:  true,
		}

		// Should not panic
		r.handleEvent(evt)
	})
}

// TestConfigModes tests different configuration modes.
func TestConfigModes(t *testing.T) {
	tests := []struct {
		name string
		mode string
	}{
		{"http", "http"},
		{"openssl", "openssl"},
		{"gnutls", "gnutls"},
		{"nss", "nss"},
		{"auto", "auto"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.Mode = tt.mode
			cfg.EnableLogging = false
			cfg.EnableTerminal = false

			r, err := New(cfg)
			require.NoError(t, err)
			defer r.Close()

			assert.Equal(t, tt.mode, r.config.Mode)
		})
	}
}

// TestConfigFilters tests filter configuration.
func TestConfigFilters(t *testing.T) {
	t.Run("sets_target_pid", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.TargetPID = 12345
		cfg.EnableLogging = false

		r, err := New(cfg)
		require.NoError(t, err)
		defer r.Close()

		assert.Equal(t, uint32(12345), r.config.TargetPID)
	})

	t.Run("sets_min_latency", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.MinLatencyMs = 100
		cfg.EnableLogging = false

		r, err := New(cfg)
		require.NoError(t, err)
		defer r.Close()

		assert.Equal(t, uint64(100), r.config.MinLatencyMs)
	})

	t.Run("sets_watch_processes", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.WatchProcesses = []string{"mc", "warp", "aws"}
		cfg.EnableLogging = false

		r, err := New(cfg)
		require.NoError(t, err)
		defer r.Close()

		assert.Equal(t, []string{"mc", "warp", "aws"}, r.config.WatchProcesses)
	})
}

// TestLoggingConfig tests logging configuration.
func TestLoggingConfig(t *testing.T) {
	t.Run("custom_log_directory", func(t *testing.T) {
		tmpDir := t.TempDir()
		customDir := filepath.Join(tmpDir, "custom_logs")

		cfg := DefaultConfig()
		cfg.LogDir = customDir
		cfg.EnableLogging = true

		r, err := New(cfg)
		require.NoError(t, err)
		defer r.Close()

		// Write an event
		evt := &event.S3Event{
			Timestamp:   time.Now(),
			Method:      "GET",
			Path:        "/bucket/key",
			IsS3Traffic: true,
		}
		r.handleEvent(evt)
		r.logger.Sync()

		// Check log file exists in custom directory
		matches, err := filepath.Glob(filepath.Join(customDir, "s3slower_*.log"))
		require.NoError(t, err)
		assert.GreaterOrEqual(t, len(matches), 1)
	})

	t.Run("custom_log_size", func(t *testing.T) {
		tmpDir := t.TempDir()
		cfg := DefaultConfig()
		cfg.LogDir = tmpDir
		cfg.LogMaxSizeMB = 50

		r, err := New(cfg)
		require.NoError(t, err)
		defer r.Close()

		assert.Equal(t, 50, r.config.LogMaxSizeMB)
	})

	t.Run("custom_max_backups", func(t *testing.T) {
		tmpDir := t.TempDir()
		cfg := DefaultConfig()
		cfg.LogDir = tmpDir
		cfg.LogMaxBackups = 10

		r, err := New(cfg)
		require.NoError(t, err)
		defer r.Close()

		assert.Equal(t, 10, r.config.LogMaxBackups)
	})
}

// TestPrometheusConfig tests Prometheus configuration.
func TestPrometheusConfig(t *testing.T) {
	t.Run("custom_port", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.EnablePrometheus = true
		cfg.PrometheusPort = 8080
		cfg.EnableLogging = false

		r, err := New(cfg)
		require.NoError(t, err)
		defer r.Close()

		assert.Equal(t, 8080, r.config.PrometheusPort)
	})

	t.Run("custom_host", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.EnablePrometheus = true
		cfg.PrometheusHosts = []string{"127.0.0.1"}
		cfg.EnableLogging = false

		r, err := New(cfg)
		require.NoError(t, err)
		defer r.Close()

		assert.Equal(t, []string{"127.0.0.1"}, r.config.PrometheusHosts)
	})
}

// TestDebugMode tests debug mode configuration.
func TestDebugMode(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Debug = true
	cfg.EnableLogging = false

	r, err := New(cfg)
	require.NoError(t, err)
	defer r.Close()

	assert.True(t, r.debug.Load())
}

// BenchmarkHandleEvent benchmarks event handling.
func BenchmarkHandleEvent(b *testing.B) {
	var out lineCounter
	r := &Runner{
		config:   DefaultConfig(),
		terminal: terminal.NewWriter(&out, terminal.OutputModeTable, 50),
	}

	evt := &event.S3Event{
		Timestamp:    time.Now(),
		Method:       "GET",
		Bucket:       "my-bucket",
		Endpoint:     "s3.amazonaws.com",
		ResponseSize: 1024,
		LatencyMs:    50.0,
		Path:         "/my-bucket/key.txt",
		IsS3Traffic:  true,
	}

	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if err := r.handleEvent(evt); err != nil {
			b.Fatal(err)
		}
	}
	b.StopTimer()
	require.Equal(b, b.N, int(out), "requests written")
}

// lineCounter is an output that keeps nothing but the number of its lines.
type lineCounter int

func (c *lineCounter) Write(p []byte) (int, error) {
	*c += lineCounter(bytes.Count(p, []byte("\n")))
	return len(p), nil
}

// TestWatchFilter tests that --watch restricts reported events to the
// named processes or client labels.
func TestWatchFilter(t *testing.T) {
	var buf bytes.Buffer
	cfg := DefaultConfig()
	cfg.EnableLogging = false
	cfg.WatchProcesses = []string{"python3", "a-very-long-process-name"}
	r, err := New(cfg)
	require.NoError(t, err)
	defer r.Close()
	r.terminal = terminal.NewWriter(&buf, terminal.OutputModeSimple, 50)

	send := func(comm, client, path string) {
		r.handleEvent(&event.S3Event{
			Timestamp: time.Now(), Comm: comm, ClientType: client, Method: "GET",
			Operation: "GET_OBJECT", Bucket: "b", Path: path, Endpoint: "s3.example.com", IsS3Traffic: true,
		})
	}
	send("python3", "boto3", "/b/kept-by-comm")
	send("a-very-long-pro", "a-very-long-pro", "/b/kept-truncated")
	send("aws", "awscli", "/b/dropped")

	out := buf.String()
	assert.Contains(t, out, "kept-by-comm")
	assert.Contains(t, out, "kept-truncated")
	assert.NotContains(t, out, "dropped")

	buf.Reset()
	r.watch = map[string]bool{"awscli": true}
	send("aws", "awscli", "/b/kept-by-client-label")
	assert.Contains(t, buf.String(), "kept-by-client-label")

	// A named worker thread matches through the process name.
	buf.Reset()
	r.watch = map[string]bool{"java": true}
	r.handleEvent(&event.S3Event{
		Timestamp: time.Now(), Comm: "pool-1-thread-7", Process: "java", ClientType: "java",
		Method: "GET", Operation: "GET_OBJECT", Bucket: "b", Path: "/b/kept-by-process", Endpoint: "s3.example.com", IsS3Traffic: true,
	})
	assert.Contains(t, buf.String(), "kept-by-process")
}

// TestPrometheusAddrs: every host with the one port, without repeats.
func TestPrometheusAddrs(t *testing.T) {
	cfg := DefaultConfig()
	assert.Equal(t, []string{"[::]:9000"}, prometheusAddrs(cfg))

	cfg.PrometheusPort = 9100
	cfg.PrometheusHosts = []string{"127.0.0.1", "10.0.0.5", "::1", "fd00::5", "127.0.0.1", "metrics.internal"}
	assert.Equal(t, []string{"127.0.0.1:9100", "10.0.0.5:9100", "[::1]:9100", "[fd00::5]:9100", "metrics.internal:9100"},
		prometheusAddrs(cfg))

	cfg.PrometheusHosts = nil
	assert.Equal(t, []string{"[::]:9100"}, prometheusAddrs(cfg))
}

// TestRunFailsWhenTheMetricsPortIsTaken: a port something else holds stops
// s3slower at start, with the address and where to change it, and before
// any probe is attached.
func TestRunFailsWhenTheMetricsPortIsTaken(t *testing.T) {
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer taken.Close()

	cfg := DefaultConfig()
	cfg.EnablePrometheus = true
	cfg.EnableLogging = false
	cfg.EnableTerminal = false
	cfg.PrometheusHosts = []string{"127.0.0.1"}
	cfg.PrometheusPort = taken.Addr().(*net.TCPAddr).Port
	r, err := New(cfg)
	require.NoError(t, err)
	defer r.Close()
	r.newPipeline = func(ebpf.PipelineConfig) (*ebpf.Pipeline, error) {
		t.Error("the tracer was started although the metrics could not be served")
		return nil, errors.New("not reached")
	}

	err = r.Run(context.Background())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "cannot listen on "+taken.Addr().String())
	assert.Contains(t, err.Error(), "prom_exporter_port")
}

// Targets that come through a pipe, as with --targets <(...), are read once.
// Nobody is waited for if it has no other end.
func TestTargetsFromAPipe(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Go can wait for a pipe that is opened like this on Linux only")
	}
	path := filepath.Join(t.TempDir(), "targets")
	require.NoError(t, syscall.Mkfifo(path, 0o600))
	start := func() (*Runner, string) {
		cfg := DefaultConfig()
		cfg.EnableLogging = false
		cfg.TargetsPath = path
		var r *Runner
		stderr := captureStderr(t, func() {
			done := make(chan error, 1)
			go func() {
				var err error
				r, err = New(cfg)
				done <- err
			}()
			select {
			case err := <-done:
				require.NoError(t, err)
			case <-time.After(5 * time.Second):
				t.Fatal("still waiting")
			}
		})
		t.Cleanup(func() { r.Close() })
		return r, stderr
	}

	r, stderr := start()
	assert.Empty(t, r.Targets())
	assert.Equal(t, "warning: no targets came from "+path+"\n", stderr)

	pipe, err := os.OpenFile(path, os.O_RDWR, 0) // both ends, so that it is not waited for
	require.NoError(t, err)
	go func() {
		time.Sleep(20 * time.Millisecond) // the reader is there first
		pipe.WriteString(targetsYAML("aws", "ops"))
		pipe.Close()
	}()
	r, stderr = start()
	require.Len(t, r.Targets(), 1)
	assert.Equal(t, "own", r.Targets()[0].ID)
	assert.Empty(t, stderr)
	assert.Nil(t, r.configWatcher)
}
