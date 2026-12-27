// Package metrics provides Prometheus metrics collection and export.
package metrics

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Metrics holds all Prometheus metrics for s3slower.
type Metrics struct {
	RequestsTotal       *prometheus.CounterVec
	RequestErrorsTotal  *prometheus.CounterVec
	RequestDurationMs   *prometheus.HistogramVec
	RequestBytesTotal   *prometheus.CounterVec
	ResponseBytesTotal  *prometheus.CounterVec
	ResponseStatusTotal *prometheus.CounterVec
	EventsDroppedTotal  *prometheus.CounterVec

	// statusHasBucket records whether ResponseStatusTotal carries the
	// bucket label (only when bucket is an enabled optional label).
	statusHasBucket bool
}

// DropReason values for the events_dropped_total metric.
const (
	// DropReasonPerfLost — the kernel ring buffer overflowed and lost
	// samples before userspace could drain them.
	DropReasonPerfLost = "perf_lost"
	// DropReasonChannelFull — the userspace pipeline channel was full and
	// the event was discarded rather than block the perf reader.
	DropReasonChannelFull = "channel_full"

	// DropReasonMalformed is for a sample that is not what the BPF programs
	// send. There is no way for that to happen short of a defect.
	DropReasonMalformed = "malformed"
)

// LatencyBucketsMs are the request-duration histogram bounds. They start
// below a millisecond so fast all-flash small-object latency gets real
// resolution, and run to a minute for large multipart parts on slow links.
var LatencyBucketsMs = []float64{
	0.25, 0.5, 1, 2, 3, 5, 7.5, 10, 15, 25, 50, 75, 100,
	250, 500, 1000, 2500, 5000, 10000, 30000, 60000,
}

// CoreLabels are the always-on labels applied to every request metric.
// Kept deliberately low-cardinality; anything unbounded goes in
// OptionalLabels and must be enabled explicitly via metrics.labels.
var CoreLabels = []string{"comm", "s3_operation"}

// OptionalLabels are labels that Prometheus operators may opt into. They
// are documented as high-cardinality and disabled by default.
var OptionalLabels = []string{"bucket", "endpoint"}

// IsReservedLabel reports whether name is used by s3slower's own metrics
// (core, optional or status labels, and the "le" of a histogram's buckets)
// and so cannot be a target prom_label.
func IsReservedLabel(name string) bool {
	return name == "status_code" || name == "le" ||
		slices.Contains(CoreLabels, name) || IsOptionalLabel(name)
}

// IsOptionalLabel returns true if name is a recognised optional label.
func IsOptionalLabel(name string) bool {
	return slices.Contains(OptionalLabels, name)
}

// validateLabels checks the labels to be added to the core ones. The client
// library accepts some that it only panics over at the first observation.
func validateLabels(optionalLabels, extraLabels []string) error {
	seen := make(map[string]bool)
	for _, name := range optionalLabels {
		if !IsOptionalLabel(name) {
			return fmt.Errorf("unknown optional label %q (valid: %v)", name, OptionalLabels)
		}
		if seen[name] {
			return fmt.Errorf("label %q is given twice", name)
		}
		seen[name] = true
	}
	for _, name := range extraLabels {
		if IsReservedLabel(name) {
			return fmt.Errorf("label %q is reserved", name)
		}
		if seen[name] {
			return fmt.Errorf("label %q is given twice", name)
		}
		seen[name] = true
	}
	return nil
}

// responseStatusLabels returns the label set for ResponseStatusTotal.
// The metric is intentionally narrow (status_code and s3_operation) so it
// stays cheap even when bucket is opted out; if bucket IS enabled we add
// it to keep pre-existing bucket-scoped alerting queries working.
func responseStatusLabels(optionalLabels []string) []string {
	labels := []string{"status_code", "s3_operation"}
	for _, l := range optionalLabels {
		if l == "bucket" {
			labels = append(labels, "bucket")
		}
	}
	return labels
}

// New creates a new Metrics instance with all counters/gauges/histograms.
// The label set is CoreLabels + optionalLabels (which must be a subset
// of OptionalLabels) + extraLabels (target-supplied prom_labels keys).
func New(optionalLabels, extraLabels []string) *Metrics {
	statusLabels := responseStatusLabels(optionalLabels)
	labels := make([]string, 0, len(CoreLabels)+len(optionalLabels)+len(extraLabels))
	labels = append(labels, CoreLabels...)
	labels = append(labels, optionalLabels...)
	labels = append(labels, extraLabels...)

	m := &Metrics{
		RequestsTotal: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "s3slower_requests_total",
				Help: "Total number of S3 requests",
			},
			labels,
		),
		RequestErrorsTotal: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "s3slower_request_errors_total",
				Help: "Total number of S3 request errors",
			},
			labels,
		),
		RequestDurationMs: prometheus.NewHistogramVec(
			prometheus.HistogramOpts{
				Name:    "s3slower_request_duration_ms",
				Help:    "Request duration in milliseconds",
				Buckets: LatencyBucketsMs,
			},
			labels,
		),
		RequestBytesTotal: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "s3slower_request_bytes_total",
				Help: "Total request bytes",
			},
			labels,
		),
		ResponseBytesTotal: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "s3slower_response_bytes_total",
				Help: "Total response bytes",
			},
			labels,
		),
		ResponseStatusTotal: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "s3slower_response_status_total",
				Help: "Total S3 responses by HTTP status code and operation (and bucket, if enabled)",
			},
			statusLabels,
		),
		EventsDroppedTotal: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "s3slower_events_dropped_total",
				Help: "Total events dropped before reaching the exporter, by reason",
			},
			[]string{"reason"},
		),
		statusHasBucket: len(statusLabels) > 2,
	}

	return m
}

// Register registers all metrics with the given registry.
func (m *Metrics) Register(reg prometheus.Registerer) error {
	collectors := []prometheus.Collector{
		m.RequestsTotal,
		m.RequestErrorsTotal,
		m.RequestDurationMs,
		m.RequestBytesTotal,
		m.ResponseBytesTotal,
		m.ResponseStatusTotal,
		m.EventsDroppedTotal,
	}

	for _, c := range collectors {
		if err := reg.Register(c); err != nil {
			return err
		}
	}

	return nil
}

// RecordDrop increments the events_dropped_total counter for a reason.
// Reasons should come from the DropReason* constants for stability.
func (m *Metrics) RecordDrop(reason string, count uint64) {
	if count == 0 {
		return
	}
	m.EventsDroppedTotal.WithLabelValues(reason).Add(float64(count))
}

// RecordRequest records a single S3 request. The `labels` map must
// contain every label the request vectors were registered with;
// RecordRequest derives ResponseStatusTotal's narrower label set from it.
//
// The sizes are unsigned because a counter panics when it is told to go down.
func (m *Metrics) RecordRequest(labels prometheus.Labels, durationMs float64, reqBytes, respBytes uint64, isError bool, statusCode int) {
	labels = validText(labels)
	m.RequestsTotal.With(labels).Inc()
	m.RequestDurationMs.With(labels).Observe(durationMs)
	m.RequestBytesTotal.With(labels).Add(float64(reqBytes))
	m.ResponseBytesTotal.With(labels).Add(float64(respBytes))

	if isError {
		m.RequestErrorsTotal.With(labels).Inc()
	}

	if statusCode > 0 {
		statusLabels := prometheus.Labels{
			"status_code":  strconv.Itoa(statusCode),
			"s3_operation": labels["s3_operation"],
		}
		if m.statusHasBucket {
			statusLabels["bucket"] = labels["bucket"]
		}
		m.ResponseStatusTotal.With(statusLabels).Inc()
	}
}

// validText returns labels with values that are valid UTF-8, as the client
// library insists on. They come from process names, which the kernel cuts at
// 15 bytes whatever is there, and from requests, which can hold anything.
func validText(labels prometheus.Labels) prometheus.Labels {
	var fixed prometheus.Labels // the caller's map is not ours to change
	for name, value := range labels {
		if utf8.ValidString(value) {
			continue
		}
		if fixed == nil {
			fixed = maps.Clone(labels)
		}
		fixed[name] = strings.ToValidUTF8(value, "\uFFFD")
	}
	if fixed == nil {
		return labels
	}
	return fixed
}

// Exporter serves the metrics over HTTP, on one address or several. It is used
// once: Listen, then Serve, then Stop, which is final. Stop may come at any
// time, also before the goroutine that is to call Serve has got to it.
type Exporter struct {
	metrics  *Metrics
	registry *prometheus.Registry
	addrs    []string

	mu        sync.Mutex
	listeners []net.Listener
	servers   []*http.Server // set once by Serve
	stopped   bool
	serving   sync.WaitGroup
}

// NewExporter creates a Prometheus exporter for the given host:port
// addresses. Nothing is listened on until Listen.
func NewExporter(addrs []string, optionalLabels, extraLabels []string) (*Exporter, error) {
	if len(addrs) == 0 {
		return nil, errors.New("no address to serve the metrics on")
	}
	if err := validateLabels(optionalLabels, extraLabels); err != nil {
		return nil, err
	}
	reg := prometheus.NewRegistry()
	metrics := New(optionalLabels, extraLabels)
	if err := metrics.Register(reg); err != nil {
		return nil, fmt.Errorf("failed to register metrics: %w", err)
	}

	return &Exporter{
		metrics:  metrics,
		registry: reg,
		addrs:    append([]string(nil), addrs...),
	}, nil
}

// Metrics returns the metrics instance.
func (e *Exporter) Metrics() *Metrics {
	return e.metrics
}

// network returns the network to listen on for an address. On "tcp", 0.0.0.0
// would be every interface with IPv6 as well, as :: is.
func network(addr string) string {
	if host, _, err := net.SplitHostPort(addr); err == nil {
		if ip, err := netip.ParseAddr(host); err == nil && ip.Unmap().Is4() {
			return "tcp4"
		}
	}
	return "tcp"
}

// Listen binds every address, or none: if one cannot be bound the others
// are released and the error names it. It is separate from Serve so that
// a port already in use is found before tracing starts, not afterwards in
// a goroutine nobody is waiting for.
func (e *Exporter) Listen() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.stopped {
		return errors.New("metrics exporter has been stopped")
	}
	if len(e.listeners) > 0 {
		return nil
	}
	var listeners []net.Listener
	for _, addr := range e.addrs {
		l, err := net.Listen(network(addr), addr)
		if err != nil {
			for _, open := range listeners {
				open.Close()
			}
			return fmt.Errorf("cannot listen on %s: %w", addr, err)
		}
		listeners = append(listeners, l)
	}
	e.listeners = listeners
	return nil
}

// Addrs returns the addresses being listened on, as bound: with the port
// the system chose where 0 was asked for. Before Listen, and after Stop, it
// is the addresses as given.
func (e *Exporter) Addrs() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.listeners) == 0 {
		return append([]string(nil), e.addrs...)
	}
	addrs := make([]string, 0, len(e.listeners))
	for _, l := range e.listeners {
		addrs = append(addrs, l.Addr().String())
	}
	return addrs
}

// Serve answers requests on every address Listen bound, until Stop. It
// returns nil after Stop, also if that came first, and the first error
// otherwise.
func (e *Exporter) Serve() error {
	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.HandlerFor(e.registry, promhttp.HandlerOpts{}))
	mux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "OK") // who asked may be gone
	})

	e.mu.Lock()
	switch {
	case e.stopped:
		e.mu.Unlock()
		return nil
	case len(e.listeners) == 0:
		e.mu.Unlock()
		return errors.New("metrics exporter is not listening")
	case e.servers != nil:
		e.mu.Unlock()
		return errors.New("metrics exporter is serving already")
	}
	listeners := e.listeners
	servers := make([]*http.Server, len(listeners))
	for i := range listeners {
		servers[i] = &http.Server{
			Handler:      mux,
			ReadTimeout:  10 * time.Second,
			WriteTimeout: 10 * time.Second,
		}
	}
	e.servers = servers
	e.serving.Add(len(listeners))
	e.mu.Unlock()

	errs := make(chan error, len(listeners))
	for i, l := range listeners {
		go func(server *http.Server, l net.Listener) {
			defer e.serving.Done()
			errs <- server.Serve(l)
		}(servers[i], l)
	}
	var first error
	for range listeners {
		if err := <-errs; !errors.Is(err, http.ErrServerClosed) && first == nil {
			first = err
			// One address failing takes the others down with it: an
			// exporter that answers on half of what was asked for is
			// harder to notice than one that does not answer.
			_ = e.Stop() // first is the reason
		}
	}
	return first
}

// Stop stops serving, for good, releases every address and waits until
// nothing listens any more. Calling it again does nothing.
func (e *Exporter) Stop() error {
	e.mu.Lock()
	servers, listeners := e.servers, e.listeners
	e.listeners = nil
	e.stopped = true
	e.mu.Unlock()

	// The servers first, so that they know the end of their listeners for
	// what it is. A server closes its own, but not one it has yet to be
	// given or never will be.
	var first error
	for _, server := range servers {
		if err := server.Close(); err != nil && first == nil {
			first = err
		}
	}
	for _, l := range listeners {
		if err := l.Close(); err != nil && !errors.Is(err, net.ErrClosed) && first == nil {
			first = err
		}
	}
	e.serving.Wait()
	return first
}
