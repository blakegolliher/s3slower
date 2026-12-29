// Package metrics provides Prometheus metrics collection and export.
package metrics

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/s3slower/s3slower/internal/event"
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

	labelNames []string // of the metrics that are kept for each request
	// statusHasBucket records whether ResponseStatusTotal carries the
	// bucket label (only when bucket is an enabled optional label).
	statusHasBucket bool

	mu           sync.Mutex
	sets         map[string]*labelSet // by their values, joined
	maxLabelSets int
	full         bool // maxLabelSets was reached, and that was said
}

// labelSet is what is kept for the requests that have the same labels.
type labelSet struct {
	requests, errors, requestBytes, responseBytes prometheus.Counter

	duration prometheus.Observer
	bucket   string // the value of that label, if there is one
}

// defaultMaxLabelSets is how many different sets of labels there can be before
// new values of unboundedLabels are no longer kept. Each takes some 3 kB of
// memory, and as much of every scrape. Clients are told apart by the names of
// their processes, which anybody can choose.
const defaultMaxLabelSets = 10000

// otherValue takes the place of the values of unboundedLabels in what comes
// after maxLabelSets has been reached. Operations, and the labels of targets,
// are as many as they are, and still add sets then.
const otherValue = "other"

var unboundedLabels = []string{"comm", "bucket", "endpoint"}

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

// New creates the metrics. The label set of those that are kept for each
// request is CoreLabels + optionalLabels (which must be a subset of
// OptionalLabels) + extraLabels (target-supplied prom_labels keys).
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
		labelNames:      labels,
		statusHasBucket: len(statusLabels) > 2,
		sets:            make(map[string]*labelSet),
		maxLabelSets:    defaultMaxLabelSets,
	}

	// A counter that begins with its first event shows no increase then.
	for _, reason := range []string{event.DropPerfLost, event.DropChannelFull, event.DropMalformed} {
		m.EventsDroppedTotal.WithLabelValues(reason)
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

// RecordDrop counts events that were dropped, for one of the reasons in the
// event package.
func (m *Metrics) RecordDrop(reason string, count uint64) {
	m.EventsDroppedTotal.WithLabelValues(reason).Add(float64(count))
}

// RecordRequest records a single S3 request. A label that labels does not have
// is empty, and one that the metrics do not have is left out.
//
// The sizes are unsigned because a counter panics when it is told to go down.
func (m *Metrics) RecordRequest(labels prometheus.Labels, durationMs float64, reqBytes, respBytes uint64, isError bool, statusCode int) {
	set := m.labelSet(labels)
	set.requests.Inc()
	set.duration.Observe(durationMs)
	set.requestBytes.Add(float64(reqBytes))
	set.responseBytes.Add(float64(respBytes))
	if isError {
		set.errors.Inc()
	}

	if statusCode > 0 {
		values := []string{strconv.Itoa(statusCode), labels["s3_operation"]}
		if m.statusHasBucket {
			values = append(values, set.bucket)
		}
		m.ResponseStatusTotal.WithLabelValues(values...).Inc()
	}
}

// labelSet returns what is kept for requests with these labels.
func (m *Metrics) labelSet(labels prometheus.Labels) *labelSet {
	values := make([]string, len(m.labelNames))
	for i, name := range m.labelNames {
		// The client library takes UTF-8 only.
		values[i] = event.Printable(labels[name])
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	key := strings.Join(values, "\xff") // which is in no UTF-8 text
	if set, ok := m.sets[key]; ok {
		return set
	}
	if len(m.sets) >= m.maxLabelSets {
		if !m.full {
			m.full = true
			event.Messagef("warning: the metrics have %d different sets of labels. "+
				"Clients that are new from here on, and buckets and endpoints where those labels are on, are counted as %q. "+
				"New operations and new values of the targets' labels still add sets",
				len(m.sets), otherValue)
		}
		for i, name := range m.labelNames {
			if slices.Contains(unboundedLabels, name) {
				values[i] = otherValue
			}
		}
		key = strings.Join(values, "\xff")
		if set, ok := m.sets[key]; ok {
			return set
		}
	}
	set := &labelSet{
		requests:      m.RequestsTotal.WithLabelValues(values...),
		errors:        m.RequestErrorsTotal.WithLabelValues(values...),
		requestBytes:  m.RequestBytesTotal.WithLabelValues(values...),
		responseBytes: m.ResponseBytesTotal.WithLabelValues(values...),
		duration:      m.RequestDurationMs.WithLabelValues(values...),
	}
	if i := slices.Index(m.labelNames, "bucket"); i != -1 {
		set.bucket = values[i]
	}
	m.sets[key] = set
	return set
}
