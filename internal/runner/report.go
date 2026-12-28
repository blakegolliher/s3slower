package runner

import (
	"fmt"
	"net/netip"
	"os"
	"slices"

	"github.com/s3slower/s3slower/internal/ebpf"
	"github.com/s3slower/s3slower/internal/event"
	httputil "github.com/s3slower/s3slower/internal/http"
	"github.com/s3slower/s3slower/internal/metrics"
)

// handleEvent reports a request, unless a filter leaves it out. It returns an
// error only when no output can be written any more.
func (r *Runner) handleEvent(evt *event.S3Event) error {
	r.debugf("Event: pid=%d method=%s op=%s bucket=%s endpoint=%s s3=%v latency=%.2fms",
		evt.PID, evt.Method, evt.Operation, evt.Bucket, evt.Endpoint, evt.IsS3Traffic, evt.LatencyMs)

	if len(r.watch) > 0 && !r.watch[evt.Comm] && !r.watch[evt.Process] && !r.watch[evt.ClientType] {
		return nil
	}

	// Something other than HTTP, or not a request for S3 in any respect.
	if evt.Bucket == "" && evt.Operation == "UNKNOWN" && !evt.IsS3Traffic {
		return nil
	}

	// Check against current min latency filter (from hot-reload)
	minLatency := r.MinLatencyMs()
	if minLatency > 0 && evt.LatencyMs < float64(minLatency) {
		return nil
	}

	// The BPF programs report every HTTP request there is, also those of
	// Prometheus, Grafana, OpenTelemetry, dnf and health checks.
	if !r.isLikelyS3Event(evt) {
		return nil
	}

	return r.report(evt)
}

// recordMetrics adds a request to the Prometheus metrics.
func (r *Runner) recordMetrics(evt *event.S3Event) {
	labels := map[string]string{
		"comm":         evt.ClientType,
		"s3_operation": string(evt.Operation),
	}
	for _, k := range r.optionalLabelKeys {
		switch k {
		case "bucket":
			labels["bucket"] = evt.Bucket
		case "endpoint":
			labels["endpoint"] = evt.Endpoint
		}
	}

	// Pre-fill every registered extra-label key so the call to
	// CounterVec.With below never panics with cardinality mismatch.
	// Events from PIDs not in targetLabels (startup race, non-target
	// traffic that slips past isLikelyS3Event, or a target without
	// its own prom_labels) get empty strings for the missing keys.
	r.mu.RLock()
	perPID := r.targetLabels[evt.PID]
	for _, k := range r.extraLabelKeys {
		if v, ok := perPID[k]; ok {
			labels[k] = v
		} else {
			labels[k] = ""
		}
	}
	r.mu.RUnlock()

	r.metrics.RecordRequest(
		labels,
		evt.LatencyMs,
		evt.RequestSize,
		evt.ResponseSize,
		evt.IsError,
		evt.StatusCode,
	)
}

// hostServices are addresses that lead to services of the host a program runs
// on, besides those that are link-local: instance metadata over IPv6 on EC2,
// and the agent of an Azure machine.
var hostServices = []netip.Prefix{
	netip.MustParsePrefix("fd00:ec2::/32"),
	netip.MustParsePrefix("168.63.129.16/32"),
}

// mayBeStorage reports whether an S3 server of somebody's own can be at addr.
func mayBeStorage(addr netip.Addr) bool {
	if addr.IsLoopback() || addr.IsUnspecified() || addr.IsLinkLocalUnicast() {
		return false
	}
	return !slices.ContainsFunc(hostServices, func(p netip.Prefix) bool { return p.Contains(addr) })
}

// isLikelyS3Event tells requests for S3 from other HTTP.
//
// The first 2048 bytes of a request are captured. If those have the host of an
// S3 endpoint, or the headers S3 clients send, the event says so already
// (event.S3Event.IsS3Traffic); requests to other AWS services, which are signed
// the same way, were told by their host. What is left has neither: unsigned
// reads of a public bucket on a host that is not known to be S3, a request
// whose headers go beyond the capture, and everything that is not S3. Of these,
// one that has the form of an S3 operation is taken for one if it goes to
// another machine by IP address, as requests to S3 storage of one's own often
// do and those to package mirrors and web services hardly ever.
func (r *Runner) isLikelyS3Event(evt *event.S3Event) bool {
	// Without its host, which was beyond the capture, the bucket of a request
	// is not known either.
	if evt.Endpoint == "" {
		return false
	}
	if evt.IsS3Traffic {
		return true
	}
	// Not the form of an S3 operation, as in POST /v1/metrics.
	if evt.Operation == "UNKNOWN" {
		return false
	}
	// Prometheus, Grafana and health checks on this machine.
	if r.isLocalEndpoint(evt.Endpoint) {
		return false
	}
	addr, ok := httputil.ParseIPAddress(evt.Endpoint)
	return ok && mayBeStorage(addr)
}

// recordDrop is told about every event that was lost before it could be
// reported. It counts them for Prometheus and, the first time the kernel
// perf buffer overflows, says which setting to raise: without that, someone
// watching the terminal has no way to know requests are missing.
func (r *Runner) recordDrop(reason string, count uint64) {
	if r.metrics != nil {
		r.metrics.RecordDrop(reason, count)
	}
	if reason != metrics.DropReasonPerfLost || count == 0 {
		return
	}
	r.lostWarning.Do(func() {
		size := r.config.PerfBufferKB
		if size == 0 {
			size = ebpf.DefaultPerfBufferKB
		}
		fmt.Fprintf(os.Stderr, "warning: some requests are not being reported: the kernel perf buffer "+
			"(%d KiB per CPU) filled up faster than it was read. Raise --perf-buffer-kb or perf_buffer_kb "+
			"and restart. This is shown once; %s counts every lost event.\n",
			size, "s3slower_events_dropped_total")
	})
}
