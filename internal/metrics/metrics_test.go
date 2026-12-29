package metrics

import (
	"errors"
	"io"
	"maps"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/s3slower/s3slower/internal/event"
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

// gather returns the samples of a metrics instance as "name{labels}" with
// their values, a histogram as its _count and _sum, less the counters of
// dropped events. A series that was only looked up, and never recorded, shows
// as one with the value 0.
func gather(t *testing.T, m *Metrics) map[string]float64 {
	t.Helper()
	samples := gatherAll(t, m)
	maps.DeleteFunc(samples, func(name string, _ float64) bool {
		return strings.HasPrefix(name, "s3slower_events_dropped_total")
	})
	return samples
}

func gatherAll(t *testing.T, m *Metrics) map[string]float64 {
	t.Helper()
	reg := prometheus.NewRegistry()
	require.NoError(t, m.Register(reg))
	families, err := reg.Gather()
	require.NoError(t, err)
	samples := map[string]float64{}
	for _, family := range families {
		for _, metric := range family.Metric {
			var labels []string
			for _, l := range metric.Label {
				labels = append(labels, l.GetName()+"="+l.GetValue())
			}
			set := "{" + strings.Join(labels, ",") + "}"
			if h := metric.GetHistogram(); h != nil {
				samples[family.GetName()+"_count"+set] = float64(h.GetSampleCount())
				samples[family.GetName()+"_sum"+set] = h.GetSampleSum()
			} else {
				samples[family.GetName()+set] = metric.GetCounter().GetValue()
			}
		}
	}
	return samples
}

// TestRecordRequest holds everything that is exported for a request, so that
// a series too many is as much of a failure as one that is missing.
func TestRecordRequest(t *testing.T) {
	t.Run("core_labels", func(t *testing.T) {
		m := New(nil, nil)
		labels := prometheus.Labels{"comm": "aws", "s3_operation": "GET_OBJECT"}
		m.RecordRequest(labels, 100.5, 1024, 2048, false, 200)
		m.RecordRequest(labels, 9.5, 0, 6<<30, false, 206)

		const set = "{comm=aws,s3_operation=GET_OBJECT}"
		assert.Equal(t, map[string]float64{
			"s3slower_requests_total" + set:                                           2,
			"s3slower_request_errors_total" + set:                                     0,
			"s3slower_request_duration_ms_count" + set:                                2,
			"s3slower_request_duration_ms_sum" + set:                                  110,
			"s3slower_request_bytes_total" + set:                                      1024,
			"s3slower_response_bytes_total" + set:                                     2048 + 6<<30,
			"s3slower_response_status_total{s3_operation=GET_OBJECT,status_code=200}": 1,
			"s3slower_response_status_total{s3_operation=GET_OBJECT,status_code=206}": 1,
		}, gather(t, m), "the errors are there from the first request, or the first error would be no increase")
	})

	t.Run("optional_and_extra_labels_and_an_error", func(t *testing.T) {
		m := New([]string{"bucket", "endpoint"}, []string{"team"})
		m.RecordRequest(prometheus.Labels{
			"comm": "aws", "s3_operation": "PUT_OBJECT",
			"bucket": "b", "endpoint": "10.0.0.1", "team": "",
		}, 500, 7, 0, true, 503)

		const set = "{bucket=b,comm=aws,endpoint=10.0.0.1,s3_operation=PUT_OBJECT,team=}"
		assert.Equal(t, map[string]float64{
			"s3slower_requests_total" + set:                                                    1,
			"s3slower_request_errors_total" + set:                                              1,
			"s3slower_request_duration_ms_count" + set:                                         1,
			"s3slower_request_duration_ms_sum" + set:                                           500,
			"s3slower_request_bytes_total" + set:                                               7,
			"s3slower_response_bytes_total" + set:                                              0,
			"s3slower_response_status_total{bucket=b,s3_operation=PUT_OBJECT,status_code=503}": 1,
		}, gather(t, m))
	})

	t.Run("unknown_status", func(t *testing.T) {
		m := New(nil, nil)
		m.RecordRequest(prometheus.Labels{"comm": "aws", "s3_operation": "GET_OBJECT"}, 1, 0, 0, false, 0)
		for name := range gather(t, m) {
			assert.NotContains(t, name, "status")
		}
	})
}

// A label value is readable text whatever the client has put there. The
// client library takes nothing that is not UTF-8, and leaves an escape
// character for the terminal of whoever looks at the page.
func TestRecordRequestWithInvalidText(t *testing.T) {
	m := New([]string{"bucket", "endpoint"}, nil)
	labels := prometheus.Labels{
		"comm": "worker\xe2", "s3_operation": "GET_OBJECT", "bucket": "\x1b[2J\n", "endpoint": "ключ",
	}
	assert.NotPanics(t, func() { m.RecordRequest(labels, 1, 0, 0, false, 200) })
	assert.Equal(t, "worker\xe2", labels["comm"], "the caller's map is left as it was")
	assert.Equal(t, 1.0, gather(t, m)[`s3slower_requests_total{bucket=\x1b[2J\n,comm=worker\xe2,endpoint=ключ,s3_operation=GET_OBJECT}`])
}

// Anybody can start a program under any name, and every name is a series of
// some twenty-five lines that is there until s3slower ends.
func TestLabelSetsAreBounded(t *testing.T) {
	r, w, err := os.Pipe()
	require.NoError(t, err)
	stderr := os.Stderr
	os.Stderr = w
	defer func() { os.Stderr = stderr }()

	m := New([]string{"bucket"}, []string{"team"})
	m.maxLabelSets = 3
	record := func(comm, bucket, operation, team string) {
		m.RecordRequest(prometheus.Labels{"comm": comm, "bucket": bucket, "s3_operation": operation, "team": team}, 1, 0, 0, false, 200)
	}
	for i := range 50 {
		record("client"+strconv.Itoa(i), "b"+strconv.Itoa(i), "GET_OBJECT", "")
	}
	record("client50", "b", "PUT_OBJECT", "") // what is bounded anyway is kept
	record("client51", "b", "PUT_OBJECT", "a")
	record("client1", "b1", "GET_OBJECT", "") // and so is one that is known

	requests, statuses := map[string]float64{}, map[string]float64{}
	for name, value := range gather(t, m) {
		if set, ok := strings.CutPrefix(name, "s3slower_requests_total"); ok {
			requests[set] = value
		}
		if set, ok := strings.CutPrefix(name, "s3slower_response_status_total"); ok {
			statuses[set] = value
		}
	}
	assert.Equal(t, map[string]float64{
		"{bucket=b0,comm=client0,s3_operation=GET_OBJECT,team=}":   1,
		"{bucket=b1,comm=client1,s3_operation=GET_OBJECT,team=}":   2,
		"{bucket=b2,comm=client2,s3_operation=GET_OBJECT,team=}":   1,
		"{bucket=other,comm=other,s3_operation=GET_OBJECT,team=}":  47,
		"{bucket=other,comm=other,s3_operation=PUT_OBJECT,team=}":  1,
		"{bucket=other,comm=other,s3_operation=PUT_OBJECT,team=a}": 1,
	}, requests)
	assert.Equal(t, map[string]float64{
		"{bucket=b0,s3_operation=GET_OBJECT,status_code=200}":    1,
		"{bucket=b1,s3_operation=GET_OBJECT,status_code=200}":    2,
		"{bucket=b2,s3_operation=GET_OBJECT,status_code=200}":    1,
		"{bucket=other,s3_operation=GET_OBJECT,status_code=200}": 47,
		"{bucket=other,s3_operation=PUT_OBJECT,status_code=200}": 2,
	}, statuses)

	require.NoError(t, w.Close())
	said, err := io.ReadAll(r)
	require.NoError(t, err)
	assert.Equal(t, 1, strings.Count(string(said), "\n"), "%s", said)
	assert.Contains(t, string(said), `"other"`)
	assert.Contains(t, string(said), "still add sets", "it is not a limit on everything")
}

// The limit is for what others choose. The values of the targets' labels are the
// operator's, and are kept past it, each with its own set for every operation.
// Every value that a targets file has had stays until s3slower ends, so one
// that gets a new value with each reload adds sets without a limit. That is
// deliberate, and in the README.
func TestTargetLabelsAreKeptPastTheLimit(t *testing.T) {
	stderr := os.Stderr
	null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	require.NoError(t, err)
	os.Stderr = null
	defer func() { os.Stderr = stderr; null.Close() }()

	m := New(nil, []string{"team"})
	m.maxLabelSets = 2
	record := func(comm, operation, team string) {
		m.RecordRequest(prometheus.Labels{"comm": comm, "s3_operation": operation, "team": team}, 1, 0, 0, false, 200)
	}
	record("aws", "GET_OBJECT", "t0")
	record("aws", "PUT_OBJECT", "t0")
	const reloads = 100
	for reload := 1; reload <= reloads; reload++ {
		for client := range 20 { // new ones all the time
			team := "t" + strconv.Itoa(reload)
			record("client"+strconv.Itoa(reload*client), "GET_OBJECT", team)
			record("client"+strconv.Itoa(reload*client), "PUT_OBJECT", team)
		}
	}
	record("aws", "GET_OBJECT", "t0") // the values of before again
	record("client", "GET_OBJECT", "t1")

	sets := map[string]float64{}
	for name, value := range gather(t, m) {
		if set, ok := strings.CutPrefix(name, "s3slower_requests_total"); ok {
			sets[set] = value
		}
	}
	assert.Len(t, sets, 2+2*reloads, "one for each operation and value, however many clients")
	assert.Equal(t, 2.0, sets["{comm=aws,s3_operation=GET_OBJECT,team=t0}"])
	assert.Equal(t, 21.0, sets["{comm=other,s3_operation=GET_OBJECT,team=t1}"])
	assert.Equal(t, 20.0, sets["{comm=other,s3_operation=PUT_OBJECT,team=t100}"])
}

// Prometheus sees no increase in a counter that begins with its first event.
func TestDropsAreCountedFromZero(t *testing.T) {
	samples := gatherAll(t, New(nil, nil))
	assert.Equal(t, map[string]float64{
		"s3slower_events_dropped_total{reason=perf_lost}":    0,
		"s3slower_events_dropped_total{reason=channel_full}": 0,
		"s3slower_events_dropped_total{reason=malformed}":    0,
	}, samples)
}

// Each scrape gathers everything anew. Those of many at once are refused, and
// not all kept in memory.
func TestScrapesAtOnceAreBounded(t *testing.T) {
	exp, err := NewExporter([]string{"127.0.0.1:0"}, nil, nil)
	require.NoError(t, err)
	hold := make(chan struct{})
	require.NoError(t, exp.registry.Register(prometheus.NewGaugeFunc(
		prometheus.GaugeOpts{Name: "slow"}, func() float64 { <-hold; return 0 })))
	require.NoError(t, exp.Listen())
	go func() { _ = exp.Serve() }()
	defer exp.Stop()

	statuses := make(chan int, 3*maxScrapes)
	client := http.Client{Timeout: 5 * time.Second}
	for range 3 * maxScrapes {
		go func() {
			resp, err := client.Get("http://" + exp.Addrs()[0] + "/metrics")
			if err != nil {
				statuses <- 0
				return
			}
			defer resp.Body.Close()
			statuses <- resp.StatusCode
		}()
	}
	for range 2 * maxScrapes { // these do not wait for the others
		assert.Equal(t, http.StatusServiceUnavailable, <-statuses)
	}
	close(hold)
	for range maxScrapes {
		assert.Equal(t, http.StatusOK, <-statuses)
	}
}

// What would only panic at the first request is refused at start instead.
func TestNewExporterChecksLabels(t *testing.T) {
	for name, tc := range map[string]struct{ optional, extra []string }{
		"histogram_bucket":  {nil, []string{"le"}},
		"core":              {nil, []string{"comm"}},
		"status":            {nil, []string{"status_code"}},
		"optional_as_extra": {nil, []string{"bucket"}},
		"repeated":          {nil, []string{"team", "team"}},
		"repeated_optional": {[]string{"bucket", "bucket"}, nil},
		"unknown_optional":  {[]string{"key"}, nil},
		"not_a_label_name":  {nil, []string{"__team"}},
	} {
		_, err := NewExporter([]string{"127.0.0.1:0"}, tc.optional, tc.extra)
		assert.Error(t, err, name)
	}
}

// TestRecordDrop tests the RecordDrop function.
func TestRecordDrop(t *testing.T) {
	m := New(nil, nil)

	m.RecordDrop(event.DropPerfLost, 3)
	m.RecordDrop(event.DropChannelFull, 7)
	// A zero count must not touch the counter.
	m.RecordDrop(event.DropPerfLost, 0)

	assertCounter := func(reason string, want float64) {
		t.Helper()
		var out dto.Metric
		require.NoError(t, m.EventsDroppedTotal.WithLabelValues(reason).Write(&out))
		assert.Equal(t, want, out.GetCounter().GetValue())
	}
	assertCounter(event.DropPerfLost, 3)
	assertCounter(event.DropChannelFull, 7)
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
	for _, n := range []string{"comm", "s3_operation", "bucket", "endpoint", "status_code", "le"} {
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

// 0.0.0.0 is every interface with IPv4 only, :: every interface with both, as
// s3slower.yaml says.
func TestExporterWildcards(t *testing.T) {
	listen := func(addr string) (port string) {
		exp, err := NewExporter([]string{addr}, nil, nil)
		require.NoError(t, err)
		require.NoError(t, exp.Listen())
		t.Cleanup(func() { exp.Stop() })
		go exp.Serve()
		_, port, err = net.SplitHostPort(exp.Addrs()[0])
		require.NoError(t, err)
		return port
	}
	hasIPv6 := false
	if l, err := net.Listen("tcp", "[::1]:0"); err == nil {
		l.Close()
		hasIPv6 = true
	}

	port := listen("0.0.0.0:0")
	assert.Equal(t, http.StatusOK, get(t, "127.0.0.1:"+port, "/health"))
	_, err := net.Dial("tcp", "[::1]:"+port)
	assert.Error(t, err, "0.0.0.0 was served over IPv6")

	if hasIPv6 {
		port = listen("[::]:0")
		assert.Equal(t, http.StatusOK, get(t, "127.0.0.1:"+port, "/health"))
		assert.Equal(t, http.StatusOK, get(t, "[::1]:"+port, "/health"))
	}
}

// Whichever of Serve and Stop comes first, nothing is listened on after Stop,
// and the port can be used at once.
func TestExporterStopIsFinal(t *testing.T) {
	for name, serve := range map[string]bool{"never_served": false, "served": true} {
		t.Run(name, func(t *testing.T) {
			exp, err := NewExporter([]string{"127.0.0.1:0"}, nil, nil)
			require.NoError(t, err)
			require.NoError(t, exp.Listen())
			addr := exp.Addrs()[0]
			served := make(chan error, 1)
			if serve {
				go func() { served <- exp.Serve() }()
				assert.Equal(t, http.StatusOK, get(t, addr, "/health"))
				assert.ErrorContains(t, exp.Serve(), "already")
			}
			require.NoError(t, exp.Stop())
			require.NoError(t, exp.Stop())

			l, err := net.Listen("tcp", addr)
			require.NoError(t, err, "the port was not released")
			l.Close()
			if serve {
				assert.NoError(t, <-served)
			}
			assert.NoError(t, exp.Serve(), "a Serve that comes late is not an error")
			assert.Error(t, exp.Listen())
			assert.Equal(t, []string{"127.0.0.1:0"}, exp.Addrs())
		})
	}
}

// Serve and Stop at the same time. This is for the race detector, and for the
// moment between binding a port and serving on it.
func TestExporterStopDuringServe(t *testing.T) {
	for range 50 {
		exp, err := NewExporter([]string{"127.0.0.1:0", "127.0.0.1:0"}, nil, nil)
		require.NoError(t, err)
		require.NoError(t, exp.Listen())
		served := make(chan error, 1)
		go func() { served <- exp.Serve() }()
		require.NoError(t, exp.Stop())
		require.NoError(t, <-served)
	}
}

// brokenListener fails to accept connections, as one does whose file
// descriptor went away.
type brokenListener struct{ net.Listener }

func (brokenListener) Accept() (net.Conn, error) { return nil, errors.New("broken") }

// One address that fails ends them all, with its error.
func TestExporterFailsAsAWhole(t *testing.T) {
	exp, err := NewExporter([]string{"127.0.0.1:0", "127.0.0.1:0"}, nil, nil)
	require.NoError(t, err)
	require.NoError(t, exp.Listen())
	addrs := exp.Addrs()
	exp.listeners[1] = brokenListener{exp.listeners[1]}
	assert.ErrorContains(t, exp.Serve(), "broken")
	for _, addr := range addrs {
		_, err := net.Dial("tcp", addr)
		assert.Error(t, err)
	}
}

func TestExporterNeedsAnAddress(t *testing.T) {
	_, err := NewExporter(nil, nil, nil)
	assert.Error(t, err)
}

// The other spelling of 0.0.0.0 is IPv4 only as well.
func TestMappedIPv4AddressIsIPv4(t *testing.T) {
	for addr, want := range map[string]string{
		"0.0.0.0:0": "tcp4", "[::ffff:0.0.0.0]:0": "tcp4", "[::ffff:127.0.0.1]:0": "tcp4",
		"[::]:0": "tcp", "[::1]:0": "tcp", "localhost:0": "tcp",
	} {
		assert.Equal(t, want, network(addr), addr)
	}
	exp, err := NewExporter([]string{"[::ffff:127.0.0.1]:0"}, nil, nil)
	require.NoError(t, err)
	require.NoError(t, exp.Listen())
	assert.True(t, strings.HasPrefix(exp.Addrs()[0], "127.0.0.1:"), exp.Addrs()[0])
	require.NoError(t, exp.Stop())
}
