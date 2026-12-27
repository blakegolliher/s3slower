package runner

import (
	"context"
	"errors"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/s3slower/s3slower/internal/ebpf"
	"github.com/s3slower/s3slower/internal/metrics"
)

// metricsRunner returns a runner that serves its metrics on a free port.
func metricsRunner(t *testing.T) *Runner {
	t.Helper()
	cfg := DefaultConfig()
	cfg.EnableLogging = false
	cfg.EnablePrometheus = true
	cfg.PrometheusHosts = []string{"127.0.0.1"}
	cfg.PrometheusPort = 0
	r, err := New(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { r.Close() })
	return r
}

func requireFree(t *testing.T, addr string) {
	t.Helper()
	l, err := net.Listen("tcp", addr)
	require.NoError(t, err, "the metrics port was not released")
	l.Close()
}

// The metrics are served for as long as Run runs, and their port is free as
// soon as it has returned.
func TestMetricsAreServedWhileRunning(t *testing.T) {
	r := metricsRunner(t)
	_, _, stop := startRunner(t, r)
	addr := r.exporter.Addrs()[0]
	response, err := http.Get("http://" + addr + "/metrics")
	require.NoError(t, err)
	response.Body.Close()
	assert.Equal(t, http.StatusOK, response.StatusCode)
	require.NoError(t, stop())
	requireFree(t, addr)
}

// A tracer that does not start takes the metrics port with it.
func TestMetricsPortIsReleasedWhenTheTracerFails(t *testing.T) {
	r := metricsRunner(t)
	var addr string
	r.newPipeline = func(ebpf.PipelineConfig) (*ebpf.Pipeline, error) {
		addr = r.exporter.Addrs()[0]
		return nil, errors.New("operation not permitted")
	}
	require.Error(t, r.Run(context.Background()))
	require.NotEqual(t, "127.0.0.1:0", addr)
	requireFree(t, addr)
}

// Losing the metrics while tracing ends Run with the reason. It was printed,
// and s3slower went on without them.
func TestRunFailsWhenTheMetricsAreLost(t *testing.T) {
	r := metricsRunner(t)
	tracer := ebpf.NewMockTracer()
	var addr string
	r.newPipeline = func(cfg ebpf.PipelineConfig) (*ebpf.Pipeline, error) {
		// Someone else serves first, so that Run's own attempt fails.
		addr = r.exporter.Addrs()[0]
		go r.exporter.Serve()
		require.Eventually(t, func() bool {
			response, err := http.Get("http://" + addr + "/health")
			if err != nil {
				return false
			}
			response.Body.Close()
			return true
		}, 5*time.Second, time.Millisecond)
		return ebpf.NewPipelineWithTracer(tracer, ebpf.NewMockLibraryFinder(), cfg), nil
	}
	done := make(chan error, 1)
	go func() { done <- r.Run(context.Background()) }()
	select {
	case err := <-done:
		require.ErrorContains(t, err, "prometheus exporter has stopped")
	case <-time.After(5 * time.Second):
		t.Fatal("Run went on without the metrics")
	}
	assert.False(t, tracer.IsLoaded())
	requireFree(t, addr)
}

// The goroutine that serves may get to run only when all is over. It must not
// listen again then.
func TestServerThatStartsLate(t *testing.T) {
	exporter, err := metrics.NewExporter([]string{"127.0.0.1:0"}, nil, nil)
	require.NoError(t, err)
	require.NoError(t, exporter.Listen())
	r := &Runner{exporter: exporter}
	require.NoError(t, r.Close())
	select {
	case err := <-r.startPrometheusServer():
		t.Fatalf("a late start is no failure: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	assert.Equal(t, "127.0.0.1:0", exporter.Addrs()[0], "nothing is bound")
}
