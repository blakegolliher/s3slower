// Package metrics provides Prometheus metrics tests.
package metrics

import (
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestNew tests the New function.
func TestNew(t *testing.T) {
	t.Run("creates_metrics_with_core_labels", func(t *testing.T) {
		m := New(nil, nil)

		assert.NotNil(t, m.RequestsTotal)
		assert.NotNil(t, m.RequestErrorsTotal)
		assert.NotNil(t, m.RequestDurationMs)
		assert.NotNil(t, m.RequestBytesTotal)
		assert.NotNil(t, m.ResponseBytesTotal)
		assert.NotNil(t, m.EventsDroppedTotal)
	})

	t.Run("creates_metrics_with_optional_and_extra_labels", func(t *testing.T) {
		m := New([]string{"bucket", "endpoint"}, []string{"client", "env"})
		assert.NotNil(t, m.RequestsTotal)
	})
}

// TestRegister tests the Register function.
func TestRegister(t *testing.T) {
	t.Run("registers_with_registry", func(t *testing.T) {
		reg := prometheus.NewRegistry()
		m := New([]string{"bucket", "endpoint"}, nil)

		require.NoError(t, m.Register(reg))

		m.RecordRequest(prometheus.Labels{
			"comm":         "aws",
			"s3_operation": "GET_OBJECT",
			"bucket":       "test-bucket",
			"endpoint":     "http://localhost:9000",
		}, 100.0, 1024, 2048, false, 200)

		mfs, err := reg.Gather()
		require.NoError(t, err)
		assert.NotEmpty(t, mfs)
	})

	t.Run("fails_on_duplicate_registration", func(t *testing.T) {
		reg := prometheus.NewRegistry()
		m := New(nil, nil)

		require.NoError(t, m.Register(reg))
		assert.Error(t, m.Register(reg))
	})
}

// TestRecordRequest tests the RecordRequest function.
func TestRecordRequest(t *testing.T) {
	t.Run("records_with_only_core_labels", func(t *testing.T) {
		m := New(nil, nil)
		labels := prometheus.Labels{
			"comm":         "aws",
			"s3_operation": "GET_OBJECT",
		}

		m.RecordRequest(labels, 100.5, 1024, 2048, false, 200)

		counter, err := m.RequestsTotal.GetMetricWith(labels)
		require.NoError(t, err)
		assert.NotNil(t, counter)
	})

	t.Run("records_with_optional_labels", func(t *testing.T) {
		m := New([]string{"bucket", "endpoint"}, nil)
		labels := prometheus.Labels{
			"comm":         "aws",
			"s3_operation": "GET_OBJECT",
			"bucket":       "test-bucket",
			"endpoint":     "10.0.0.1",
		}

		m.RecordRequest(labels, 500.0, 0, 0, true, 503)

		counter, err := m.RequestErrorsTotal.GetMetricWith(labels)
		require.NoError(t, err)
		assert.NotNil(t, counter)
	})

	t.Run("response_status_omits_bucket_when_disabled", func(t *testing.T) {
		m := New(nil, nil)
		labels := prometheus.Labels{
			"comm":         "aws",
			"s3_operation": "GET_OBJECT",
		}
		m.RecordRequest(labels, 10, 0, 0, false, 200)

		counter, err := m.ResponseStatusTotal.GetMetricWith(prometheus.Labels{
			"status_code":  "200",
			"s3_operation": "GET_OBJECT",
		})
		require.NoError(t, err)
		assert.NotNil(t, counter)
	})
}

// TestRecordDrop tests the RecordDrop function.
func TestRecordDrop(t *testing.T) {
	m := New(nil, nil)

	m.RecordDrop(DropReasonPerfLost, 3)
	m.RecordDrop(DropReasonChannelFull, 7)
	// A zero count must not touch the counter.
	m.RecordDrop(DropReasonPerfLost, 0)

	assertCounter := func(reason string, want float64) {
		t.Helper()
		var out dto.Metric
		require.NoError(t, m.EventsDroppedTotal.WithLabelValues(reason).Write(&out))
		assert.Equal(t, want, out.GetCounter().GetValue())
	}
	assertCounter(DropReasonPerfLost, 3)
	assertCounter(DropReasonChannelFull, 7)
}

// TestExporter tests the Exporter struct.
func TestExporter(t *testing.T) {
	t.Run("creates_exporter", func(t *testing.T) {
		exp, err := NewExporter([]string{":9000"}, nil, nil)
		require.NoError(t, err)
		assert.NotNil(t, exp)
		assert.NotNil(t, exp.Metrics())
		assert.Equal(t, []string{":9000"}, exp.Addrs())
	})

	t.Run("creates_exporter_with_labels", func(t *testing.T) {
		exp, err := NewExporter([]string{":9000"}, []string{"bucket"}, []string{"client", "env"})
		require.NoError(t, err)
		assert.NotNil(t, exp)
	})
}

// TestLabelConstants pins the label set used by the exporter.
func TestLabelConstants(t *testing.T) {
	assert.Equal(t, []string{"comm", "s3_operation"}, CoreLabels)
	assert.Equal(t, []string{"bucket", "endpoint"}, OptionalLabels)
	assert.True(t, IsOptionalLabel("bucket"))
	assert.True(t, IsOptionalLabel("endpoint"))
	assert.False(t, IsOptionalLabel("hostname"))
}

// Benchmark tests
func BenchmarkRecordRequest(b *testing.B) {
	m := New([]string{"bucket", "endpoint"}, nil)
	labels := prometheus.Labels{
		"comm":         "aws",
		"s3_operation": "GET_OBJECT",
		"bucket":       "test-bucket",
		"endpoint":     "http://localhost:9000",
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		m.RecordRequest(labels, float64(i%1000), 1024, 2048, false, 200)
	}
}

// TestRecordRequest_ExtraBucketLabel tests that an extra label named like
// an optional label (bucket, not opted in) does not leak into the status
// metric, whose label set lacks it: client_golang would panic.
func TestRecordRequest_ExtraBucketLabel(t *testing.T) {
	m := New(nil, []string{"bucket"})
	labels := prometheus.Labels{"comm": "aws", "s3_operation": "GET_OBJECT", "bucket": "from-target"}
	assert.NotPanics(t, func() { m.RecordRequest(labels, 1, 0, 0, false, 200) })

	withBucket := New([]string{"bucket"}, nil)
	withBucket.RecordRequest(prometheus.Labels{"comm": "aws", "s3_operation": "GET_OBJECT", "bucket": "b"}, 1, 0, 0, false, 404)
	_, err := withBucket.ResponseStatusTotal.GetMetricWith(prometheus.Labels{"status_code": "404", "s3_operation": "GET_OBJECT", "bucket": "b"})
	assert.NoError(t, err)
}

func TestIsReservedLabel(t *testing.T) {
	for _, n := range []string{"comm", "s3_operation", "bucket", "endpoint", "status_code"} {
		assert.True(t, IsReservedLabel(n), n)
	}
	assert.False(t, IsReservedLabel("team"))
}

// get fetches a path from an exporter address and returns the status.
func get(t *testing.T, addr, path string) int {
	t.Helper()
	resp, err := http.Get("http://" + addr + path)
	require.NoError(t, err)
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

// TestExporterListensOnSeveralAddresses: every address given is bound and
// answers, and Stop releases them all.
func TestExporterListensOnSeveralAddresses(t *testing.T) {
	addrs := []string{"127.0.0.1:0", "127.0.0.1:0"}
	if l, err := net.Listen("tcp", "[::1]:0"); err == nil {
		l.Close()
		addrs = append(addrs, "[::1]:0")
	}
	exp, err := NewExporter(addrs, nil, nil)
	require.NoError(t, err)
	require.NoError(t, exp.Listen())
	bound := exp.Addrs()
	require.Len(t, bound, len(addrs))

	served := make(chan error, 1)
	go func() { served <- exp.Serve() }()
	for _, addr := range bound {
		assert.Equal(t, http.StatusOK, get(t, addr, "/metrics"), addr)
		assert.Equal(t, http.StatusOK, get(t, addr, "/health"), addr)
	}

	require.NoError(t, exp.Stop())
	select {
	case err := <-served:
		assert.NoError(t, err, "stopping is not an error")
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return after Stop")
	}
	for _, addr := range bound {
		_, err := http.Get("http://" + addr + "/metrics")
		assert.Error(t, err, "%s still answers after Stop", addr)
	}
}

// TestExporterListenIsAllOrNothing: an address that is taken is named in
// the error, and the addresses bound before it are given back.
func TestExporterListenIsAllOrNothing(t *testing.T) {
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer taken.Close()
	free, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	freeAddr := free.Addr().String()
	free.Close()

	exp, err := NewExporter([]string{freeAddr, taken.Addr().String()}, nil, nil)
	require.NoError(t, err)
	err = exp.Listen()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "cannot listen on "+taken.Addr().String())

	again, err := net.Listen("tcp", freeAddr)
	require.NoError(t, err, "the address bound before the failure was not released")
	again.Close()

	assert.Error(t, exp.Serve(), "nothing is listening")
}

func TestExporterNeedsAnAddress(t *testing.T) {
	_, err := NewExporter(nil, nil, nil)
	assert.Error(t, err)
}
