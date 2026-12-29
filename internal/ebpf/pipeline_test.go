package ebpf

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestPipelineConfig tests pipeline configuration.
func TestPipelineConfig(t *testing.T) {
	t.Run("creates_config_with_defaults", func(t *testing.T) {
		config := PipelineConfig{
			Mode: ProbeModeHTTP,
		}

		assert.Equal(t, ProbeModeHTTP, config.Mode)
		assert.Equal(t, uint32(0), config.TargetPID)
		assert.Equal(t, uint64(0), config.MinLatencyMs)
		assert.Empty(t, config.LibraryPath)
	})

	t.Run("creates_config_with_all_options", func(t *testing.T) {
		config := PipelineConfig{
			Mode:         ProbeModeOpenSSL,
			TargetPID:    12345,
			MinLatencyMs: 100,
			LibraryPath:  "/usr/lib/libssl.so.3",
			BufferSize:   500,
		}

		assert.Equal(t, ProbeModeOpenSSL, config.Mode)
		assert.Equal(t, uint32(12345), config.TargetPID)
		assert.Equal(t, uint64(100), config.MinLatencyMs)
		assert.Equal(t, "/usr/lib/libssl.so.3", config.LibraryPath)
		assert.Equal(t, 500, config.BufferSize)
	})
}

// TestNewPipelineWithMock tests creating a pipeline with mock tracer.
func TestNewPipelineWithMock(t *testing.T) {
	t.Run("creates_pipeline", func(t *testing.T) {
		config := PipelineConfig{
			Mode:       ProbeModeHTTP,
			BufferSize: 100,
		}

		pipeline, err := NewPipelineWithMock(config)
		assert.NoError(t, err)
		assert.NotNil(t, pipeline)
	})

	t.Run("converts_latency_to_microseconds", func(t *testing.T) {
		config := PipelineConfig{
			Mode:         ProbeModeHTTP,
			MinLatencyMs: 100, // 100ms
		}

		pipeline, err := NewPipelineWithMock(config)
		assert.NoError(t, err)
		assert.Equal(t, uint64(100000), pipeline.Stats().MinLatencyUs) // 100ms = 100000us
	})
}

// TestPipelineStart tests starting the pipeline.
func TestPipelineStart(t *testing.T) {
	t.Run("starts_http_mode", func(t *testing.T) {
		config := PipelineConfig{
			Mode: ProbeModeHTTP,
		}

		pipeline, err := NewPipelineWithMock(config)
		assert.NoError(t, err)

		err = pipeline.Start()
		assert.NoError(t, err)
		defer pipeline.Stop()

		assert.True(t, pipeline.running)
	})

	t.Run("starts_openssl_mode", func(t *testing.T) {
		config := PipelineConfig{
			Mode:        ProbeModeOpenSSL,
			LibraryPath: "/usr/lib/libssl.so", // Mock doesn't validate path
		}

		pipeline, err := NewPipelineWithMock(config)
		assert.NoError(t, err)

		// Set up mock library finder to return our path
		if finder, ok := pipeline.libraryFinder.(*MockLibraryFinder); ok {
			finder.SetOpenSSLPath("/usr/lib/libssl.so", nil)
		}

		err = pipeline.Start()
		assert.NoError(t, err)
		defer pipeline.Stop()

		assert.True(t, pipeline.running)
	})

	t.Run("fails_when_already_running", func(t *testing.T) {
		config := PipelineConfig{
			Mode: ProbeModeHTTP,
		}

		pipeline, err := NewPipelineWithMock(config)
		assert.NoError(t, err)

		err = pipeline.Start()
		assert.NoError(t, err)
		defer pipeline.Stop()

		err = pipeline.Start()
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "already running")
	})
}

// TestPipelineStop tests stopping the pipeline.
func TestPipelineStop(t *testing.T) {
	t.Run("stops_running_pipeline", func(t *testing.T) {
		config := PipelineConfig{
			Mode: ProbeModeHTTP,
		}

		pipeline, err := NewPipelineWithMock(config)
		assert.NoError(t, err)

		err = pipeline.Start()
		assert.NoError(t, err)

		pipeline.Stop()
		assert.False(t, pipeline.running)
	})

	t.Run("handles_stop_when_not_running", func(t *testing.T) {
		config := PipelineConfig{
			Mode: ProbeModeHTTP,
		}

		pipeline, err := NewPipelineWithMock(config)
		assert.NoError(t, err)

		// Should not panic
		pipeline.Stop()
		assert.False(t, pipeline.running)
	})

	t.Run("does_not_deadlock_with_exec_callback_in_flight", func(t *testing.T) {
		tracer := &execOnStopTracer{MockTracer: NewMockTracer()}
		pipeline := newPipeline(tracer, NewMockLibraryFinder(), PipelineConfig{Mode: ProbeModeAuto})
		require.NoError(t, pipeline.Start())
		require.NotNil(t, tracer.onExec)

		stopped := make(chan struct{})
		go func() {
			pipeline.Stop()
			close(stopped)
		}()
		select {
		case <-stopped:
		case <-time.After(5 * time.Second):
			t.Fatal("Stop() deadlocked waiting for the exec callback")
		}
	})
}

// execOnStopTracer mimics BPFTracer.Stop(), which waits for the exec
// reader goroutine: an exec notification that arrives during shutdown
// runs the pipeline's onExec callback while Stop() is waiting.
type execOnStopTracer struct {
	*MockTracer
	onExec func(pid uint32)
}

func (m *execOnStopTracer) WatchExec(cb func(pid uint32), _ func(uint64)) error {
	m.onExec = cb
	return nil
}

func (m *execOnStopTracer) Stop() {
	done := make(chan struct{})
	go func() {
		defer close(done)
		m.onExec(uint32(os.Getpid()))
	}()
	<-done
	m.MockTracer.Stop()
}

// TestPipelineEvents tests event processing.
func TestPipelineEvents(t *testing.T) {
	t.Run("receives_events", func(t *testing.T) {
		config := PipelineConfig{
			Mode:       ProbeModeHTTP,
			BufferSize: 10,
		}

		pipeline, err := NewPipelineWithMock(config)
		assert.NoError(t, err)

		err = pipeline.Start()
		assert.NoError(t, err)
		defer pipeline.Stop()

		// Get the mock tracer
		mockTracer := pipeline.tracer.(*MockTracer)

		// Inject an event
		rawEvent := &RawEvent{
			PID:       12345,
			TID:       12345,
			FD:        3,
			LatencyUs: 5000,
			ReqSize:   1024,
			RespSize:  2048,
		}
		copy(rawEvent.Comm[:], "aws")
		copy(rawEvent.Data[:], "GET /bucket/key HTTP/1.1")

		mockTracer.InjectEvent(rawEvent)

		// Wait for event
		select {
		case event := <-pipeline.Events():
			assert.Equal(t, uint32(12345), event.PID)
			assert.Equal(t, "aws", event.Comm)
			assert.Equal(t, 5.0, event.LatencyMs)
		case <-time.After(100 * time.Millisecond):
			t.Fatal("expected event not received")
		}
	})
}

// TestPipelineStats tests statistics reporting.
func TestPipelineStats(t *testing.T) {
	t.Run("returns_stats", func(t *testing.T) {
		config := PipelineConfig{
			Mode:         ProbeModeHTTP,
			TargetPID:    12345,
			MinLatencyMs: 100,
		}

		pipeline, err := NewPipelineWithMock(config)
		assert.NoError(t, err)

		err = pipeline.Start()
		assert.NoError(t, err)
		defer pipeline.Stop()

		stats := pipeline.Stats()
		assert.Equal(t, ProbeModeHTTP, stats.Mode)
		assert.Equal(t, uint32(12345), stats.TargetPID)
		assert.Equal(t, uint64(100000), stats.MinLatencyUs)
		assert.True(t, stats.Running)
	})
}

// TestPipelineFilters tests dynamic filter updates.
func TestPipelineFilters(t *testing.T) {
	t.Run("updates_target_pid", func(t *testing.T) {
		config := PipelineConfig{
			Mode: ProbeModeHTTP,
		}

		pipeline, err := NewPipelineWithMock(config)
		assert.NoError(t, err)

		err = pipeline.Start()
		assert.NoError(t, err)
		defer pipeline.Stop()

		require.NoError(t, pipeline.SetTargetPID(12345))

		stats := pipeline.Stats()
		assert.Equal(t, uint32(12345), stats.TargetPID)
	})

	t.Run("updates_min_latency", func(t *testing.T) {
		config := PipelineConfig{
			Mode: ProbeModeHTTP,
		}

		pipeline, err := NewPipelineWithMock(config)
		assert.NoError(t, err)

		err = pipeline.Start()
		assert.NoError(t, err)
		defer pipeline.Stop()

		require.NoError(t, pipeline.SetMinLatency(200)) // 200ms

		stats := pipeline.Stats()
		assert.Equal(t, uint64(200000), stats.MinLatencyUs) // 200ms = 200000us
	})
}

// TestPipelineAutoMode tests auto probe mode.
func TestPipelineAutoMode(t *testing.T) {
	t.Run("attaches_all_available_probes", func(t *testing.T) {
		config := PipelineConfig{
			Mode: ProbeModeAuto,
		}

		pipeline, err := NewPipelineWithMock(config)
		assert.NoError(t, err)

		// Set up mock library finder
		if finder, ok := pipeline.libraryFinder.(*MockLibraryFinder); ok {
			finder.SetOpenSSLPath("/usr/lib/libssl.so", nil)
		}

		err = pipeline.Start()
		assert.NoError(t, err)
		defer pipeline.Stop()

		// Should have attached both kprobes and uprobes
		mockTracer := pipeline.tracer.(*MockTracer)
		probes := mockTracer.AttachedProbes()

		// Should have kprobes
		assert.Contains(t, probes, "sys_read")
		assert.Contains(t, probes, "sys_write")

		// Should have SSL uprobes
		assert.Contains(t, probes, "SSL_read")
		assert.Contains(t, probes, "SSL_write")
	})
}

// A host can have programs on two versions of OpenSSL at once: Fedora 45
// builds curl and Python against OpenSSL 4 and Node.js against OpenSSL 3.
// Each is traced through the version it loads, so every version installed
// gets probes, in auto mode and when OpenSSL is asked for by name. A
// library that is named with --library is the only one.
func TestPipelineTracesEveryOpenSSLVersion(t *testing.T) {
	const newest, older = "/usr/lib64/libssl.so.4", "/usr/lib64/libssl.so.3"

	for _, tc := range []struct {
		name   string
		config PipelineConfig
		want   []string
	}{
		{"auto", PipelineConfig{Mode: ProbeModeAuto}, []string{newest, older}},
		{"openssl", PipelineConfig{Mode: ProbeModeOpenSSL}, []string{older, newest}},
		{"named_library", PipelineConfig{Mode: ProbeModeOpenSSL, LibraryPath: "/opt/app/libssl.so.3"}, []string{"/opt/app/libssl.so.3"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pipeline, err := NewPipelineWithMock(tc.config)
			require.NoError(t, err)
			finder := pipeline.libraryFinder.(*MockLibraryFinder)
			finder.SetOpenSSLPath(newest, nil)
			finder.SetOlderOpenSSLPaths(older)

			require.NoError(t, pipeline.Start())
			defer pipeline.Stop()

			assert.ElementsMatch(t, tc.want, pipeline.tracer.(*MockTracer).AttachedLibraries())
		})
	}

	t.Run("one_version", func(t *testing.T) {
		pipeline, err := NewPipelineWithMock(PipelineConfig{Mode: ProbeModeAuto})
		require.NoError(t, err)
		pipeline.libraryFinder.(*MockLibraryFinder).SetOpenSSLPath(older, nil)

		require.NoError(t, pipeline.Start())
		defer pipeline.Stop()

		assert.Equal(t, []string{older}, pipeline.tracer.(*MockTracer).AttachedLibraries())
	})
}

// TestClientName tests client label derivation.
func TestClientName(t *testing.T) {
	tests := []struct {
		name, process, thread, want string
	}{
		{"unknown_uses_process", "java", "pool-1-thread-7", "java"},
		{"nothing_known", "", "", "unknown"},
		{"warp", "warp", "warp", "warp"},
		{"mc", "mc", "mc", "mc"},
		{"elbencho_named_threads", "elbencho", "elb-wrk-3", "elbencho"},
		{"boto3_named_threads", "python3", "ThreadPoolExecu", "boto3"},
		{"thread_identifies_client", "", "elb-wrk-0", "elbencho"},
		{"s3cmd", "s3cmd", "s3cmd", "s3cmd"},
		{"awscli", "aws", "aws", "awscli"},
		{"not_mc_prefix", "mcp-server", "mcp-server", "mcp-server"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, clientName(tt.process, tt.thread))
		})
	}
}

// TestProcessName tests that client labels use the process name, not the
// calling thread's name, and fall back to the thread name for gone PIDs.
func TestProcessName(t *testing.T) {
	p, _ := NewPipelineWithMock(PipelineConfig{})

	self, err := os.ReadFile("/proc/self/comm")
	require.NoError(t, err)
	want := strings.TrimSpace(string(self))
	pid := uint32(os.Getpid())

	assert.Equal(t, want, p.processName(pid, pid+1, "worker-thread-7"))
	assert.Equal(t, want, p.processName(pid, pid+2, "worker-thread-8"), "cached")
	assert.Equal(t, "thread-name", p.processName(1<<30, 1<<30+1, "thread-name"), "no such pid")
}

// namedProcesses is a /proc with the names of processes.
type namedProcesses string

func (d namedProcesses) set(t *testing.T, pid uint32, name string) {
	t.Helper()
	dir := filepath.Join(string(d), fmt.Sprint(pid))
	require.NoError(t, os.MkdirAll(dir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "comm"), []byte(name+"\n"), 0o644))
}

// A process that runs another program is known by the new name at once, whoever
// says so first: the notice, that some notice was lost, or a request of its
// main thread. The last is what there is in the modes that get no notices.
func TestProcessNameAfterExec(t *testing.T) {
	const pid, worker = 100, 101
	for _, tc := range []struct {
		name string
		mode ProbeMode
		told func(p *Pipeline, tracer *MockTracer)
	}{
		{"notice", ProbeModeAuto, func(_ *Pipeline, tracer *MockTracer) { tracer.InjectExec(pid) }},
		{"notice_was_lost", ProbeModeAuto, func(_ *Pipeline, tracer *MockTracer) { tracer.InjectExecLoss(1) }},
		{"request_of_the_main_thread", ProbeModeHTTP, func(p *Pipeline, _ *MockTracer) {
			assert.Equal(t, "sleep", p.processName(pid, pid, "sleep"))
		}},
		{"nobody", ProbeModeHTTP, func(p *Pipeline, _ *MockTracer) {
			assert.Equal(t, "sh", p.processName(pid, worker, "pool-1"), "not read for each request")
			p.procNames[pid] = procName{name: "sh", at: time.Now().Add(-procNameFresh)}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tracer := NewMockTracer()
			p := NewPipelineWithTracer(tracer, NewMockLibraryFinder(), PipelineConfig{Mode: tc.mode})
			processes := namedProcesses(t.TempDir())
			p.procRoot = string(processes)
			require.NoError(t, p.Start())
			defer p.Stop()

			processes.set(t, pid, "sh")
			require.Equal(t, "sh", p.processName(pid, worker, "pool-1"))
			processes.set(t, pid, "sleep") // the same process, another program
			tc.told(p, tracer)
			for thread := range uint32(3) {
				assert.Equal(t, "sleep", p.processName(pid, worker+thread, "pool-1"))
			}
			assert.Equal(t, "sleep", p.processName(pid, pid, "sleep"))
		})
	}
}

// The request of the program before is reported late, when the process runs the
// next one. It has the name of the program that made it, and the later requests
// have theirs.
func TestProcessNameOfALateRequest(t *testing.T) {
	const pid, worker = 100, 101
	p, _ := NewPipelineWithMock(PipelineConfig{})
	processes := namedProcesses(t.TempDir())
	p.procRoot = string(processes)
	processes.set(t, pid, "sleep")
	require.Equal(t, "sleep", p.processName(pid, worker, "pool-1"))
	assert.Equal(t, "sh", p.processName(pid, pid, "sh"))
	assert.Equal(t, "sleep", p.processName(pid, worker, "pool-1"))
}

// The last requests of a process are often reported when it is gone. The name it
// had is used if there would have been a notice of another program in its place.
// Without notices the process may have run one since, and the thread's name is
// what is certain.
func TestProcessNameOfOneThatIsGone(t *testing.T) {
	const pid, worker = 100, 101
	for _, tc := range []struct {
		name string
		mode ProbeMode
		fail error // of the notices
		want string
	}{
		{"with_notices", ProbeModeAuto, nil, "java"},
		{"without_notices", ProbeModeHTTP, nil, "pool-1"},
		{"notices_failed", ProbeModeAuto, errors.New("no tracepoint"), "pool-1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tracer := NewMockTracer()
			tracer.SetExecError(tc.fail)
			p := NewPipelineWithTracer(tracer, NewMockLibraryFinder(), PipelineConfig{Mode: tc.mode})
			processes := namedProcesses(t.TempDir())
			p.procRoot = string(processes)
			captureStderr(t, func() { require.NoError(t, p.Start()) })
			defer p.Stop()

			processes.set(t, pid, "java")
			require.Equal(t, "java", p.processName(pid, worker, "pool-1"))
			require.NoError(t, os.RemoveAll(filepath.Join(string(processes), fmt.Sprint(pid))))
			assert.Equal(t, "java", p.processName(pid, worker, "pool-1"), "just looked at")
			p.procNames[pid] = procName{name: "java", at: time.Now().Add(-2 * procNameFresh)}
			assert.Equal(t, tc.want, p.processName(pid, worker, "pool-1"))
			p.procNames[pid] = procName{name: "java", at: time.Now().Add(-procNameKept)}
			assert.Equal(t, "pool-1", p.processName(pid, worker, "pool-1"), "too long ago to be the same process")
		})
	}
}

// benchmarkPipeline starts a pipeline and returns what gives it one request, as
// the BPF programs report it, and a count of those it dropped.
func benchmarkPipeline(b *testing.B) (p *Pipeline, inject func(), dropped *atomic.Uint64) {
	b.Helper()
	tracer := NewMockTracer()
	p = NewPipelineWithTracer(tracer, NewMockLibraryFinder(), PipelineConfig{Mode: ProbeModeHTTP, BufferSize: 1000})
	dropped = new(atomic.Uint64)
	p.SetDropCallback(func(_ string, n uint64) { dropped.Add(n) })
	require.NoError(b, p.Start())
	b.Cleanup(p.Stop)

	const request = "GET /bucket/key HTTP/1.1\r\nHost: 10.0.0.1:9000\r\nx-amz-date: 20260101T000000Z\r\n\r\n"
	const response = "HTTP/1.1 200 OK\r\nContent-Length: 1048576\r\n\r\n"
	raw := &RawEvent{PID: 12345, LatencyUs: 5000, ReqSize: uint32(len(request)), RespSize: uint32(len(response))}
	copy(raw.Data[:], request)
	copy(raw.RespData[:], response)
	b.ReportAllocs()
	b.ResetTimer()
	return p, func() { tracer.InjectEvent(raw) }, dropped
}

// BenchmarkPipelineEvent measures a request from the tracer's callback to the
// channel's reader. Each is read, and has to have been parsed.
func BenchmarkPipelineEvent(b *testing.B) {
	p, inject, dropped := benchmarkPipeline(b)
	for range b.N {
		inject()
		if e := <-p.Events(); e.Bucket != "bucket" || e.StatusCode != 200 || e.ResponseSize != 1<<20 {
			b.Fatalf("not the request that was sent: %+v", e)
		}
	}
	b.StopTimer()
	require.Zero(b, dropped.Load())
}

// BenchmarkPipelineOverload measures the same when nobody reads: what a
// request costs that is dropped and counted.
func BenchmarkPipelineOverload(b *testing.B) {
	p, inject, dropped := benchmarkPipeline(b)
	for range b.N {
		inject()
	}
	b.StopTimer()
	require.Equal(b, uint64(b.N), dropped.Load()+uint64(len(p.Events())))
}
