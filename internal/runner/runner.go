// Package runner provides the main execution loop for s3slower.
package runner

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/signal"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/s3slower/s3slower/internal/config"
	"github.com/s3slower/s3slower/internal/ebpf"
	"github.com/s3slower/s3slower/internal/event"
	httputil "github.com/s3slower/s3slower/internal/http"
	"github.com/s3slower/s3slower/internal/logger"
	"github.com/s3slower/s3slower/internal/metrics"
	"github.com/s3slower/s3slower/internal/terminal"
	"github.com/s3slower/s3slower/internal/watcher"
)

// Config holds runner configuration.
type Config struct {
	// Probe settings
	Mode         string // auto, http, openssl, gnutls, nss, s2n, gotls
	TargetPID    uint32
	MinLatencyMs uint64
	LibraryPath  string

	// Output settings
	EnableTerminal   bool
	EnablePrometheus bool
	EnableLogging    bool
	PrometheusPort   int
	PrometheusHosts  []string // addresses to serve the metrics on; all with PrometheusPort
	LogDir           string
	LogPrefix        string // Log file basename prefix; empty defaults to "s3slower".
	LogMaxSizeMB     int
	LogMaxBackups    int
	OutputFormat     string // "table", "simple", "json", "top"

	// Screen settings
	TableFormat  bool
	MaxURLLength int

	// Watch settings: when set, only events from these process names
	// (or client labels such as "boto3") are reported.
	WatchProcesses []string

	// PerfBufferKB is the per-CPU perf ring size in KiB; zero selects
	// ebpf.DefaultPerfBufferKB.
	PerfBufferKB int

	// Config file paths for hot-reload
	ConfigPath  string
	TargetsPath string

	// MetricsOptionalLabels lists high-cardinality Prometheus labels
	// (bucket, endpoint) that operators have opted into. Empty by default.
	MetricsOptionalLabels []string

	// S3Endpoints are hostnames of S3 endpoints that clients also reach
	// as <bucket>.<endpoint> (virtual-hosted style). Without them a
	// request to a host other than AWS's is read as path-style.
	S3Endpoints []string

	// Debug
	Debug bool
}

// DefaultConfig returns default configuration.
func DefaultConfig() Config {
	return Config{
		Mode:            "auto",
		EnableTerminal:  true,
		EnableLogging:   true,
		LogDir:          "/var/log/s3slower",
		LogMaxSizeMB:    100,
		LogMaxBackups:   5,
		PrometheusPort:  9000,
		PrometheusHosts: []string{"::"},
		OutputFormat:    "table",
		TableFormat:     true,
		MaxURLLength:    50,
	}
}

// Runner manages the s3slower execution.
type Runner struct {
	config   Config
	pipeline *ebpf.Pipeline
	// newPipeline builds the tracing pipeline in Run. Tests replace it to
	// run without the kernel.
	newPipeline   func(ebpf.PipelineConfig) (*ebpf.Pipeline, error)
	terminal      *terminal.Writer
	logger        *logger.RotatingLogger
	exporter      *metrics.Exporter
	metrics       *metrics.Metrics
	configWatcher *config.ConfigWatcher

	// Used by the event loop only.
	terminalHealth outputHealth
	logHealth      outputHealth

	targetWatcher *watcher.TargetWatcher

	// s3Endpoints is Config.S3Endpoints, cleaned up.
	s3Endpoints httputil.Endpoints

	// Mutex for config updates
	mu           sync.RWMutex
	targets      []config.TargetConfig
	minLatencyMs uint64

	// targetLabels maps PIDs to their target's Prometheus labels
	targetLabels map[uint32]map[string]string

	// watch holds the --watch names (truncated to the kernel's 15-char
	// comm limit), matched against the thread name, process name and
	// client label. Empty means report every process.
	watch map[string]bool

	// lastAppCfg is the most recently applied app config, kept so reloads
	// can warn about changes to settings that only take effect at startup.
	lastAppCfg *config.AppConfig

	// lostWarning makes the hint about a full perf buffer appear once.
	lostWarning sync.Once

	// optionalLabelKeys is the set of high-cardinality labels (bucket,
	// endpoint) the operator has opted into via config.metrics.labels.
	// Frozen at Runner creation because the Prometheus vectors are
	// registered once with this schema.
	optionalLabelKeys []string

	// extraLabelKeys is the union of all per-target prom_labels keys.
	// It mirrors the label set registered with the Prometheus vectors, so
	// handleEvent can pre-fill every key (with "" when absent) and avoid
	// a cardinality-mismatch panic inside client_golang.
	extraLabelKeys []string

	// localAddrs is the set of IPs and hostnames that identify this machine,
	// used to filter out self-directed HTTP traffic (Grafana, Prometheus,
	// etc.). It is populated eagerly with fast, DNS-free lookups (loopback,
	// interface IPs, hostname) and augmented in the background with
	// reverse-DNS names, so slow resolvers don't stall startup.
	localAddrsMu sync.RWMutex
	localAddrs   map[string]bool
}

// New creates a new runner. It opens the request log and watches the config
// files; Close releases them, whether or not Run was called. If New fails it
// has released them itself.
func New(cfg Config) (_ *Runner, err error) {
	if _, err := ebpf.PerfBufferBytes(cfg.PerfBufferKB); err != nil {
		return nil, err
	}

	hn, hostErr := os.Hostname()
	if hostErr != nil {
		fmt.Fprintf(os.Stderr, "warning: failed to read hostname: %v\n", hostErr)
	}
	r := &Runner{
		config:       cfg,
		newPipeline:  ebpf.NewPipeline,
		minLatencyMs: cfg.MinLatencyMs,
		localAddrs:   collectLocalAddrsFast(hn),
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, r.Close())
		}
	}()
	go r.resolveLocalAddrsBackground()

	var rejected []string
	r.s3Endpoints, rejected = httputil.NewEndpoints(cfg.S3Endpoints)
	for _, name := range rejected {
		fmt.Fprintf(os.Stderr, "warning: s3_endpoints: ignoring %q: it has to be a hostname, such as s3.example.com\n", name)
	}

	// Set up terminal output
	if cfg.EnableTerminal {
		outputMode := terminal.OutputModeTable
		switch cfg.OutputFormat {
		case "json":
			outputMode = terminal.OutputModeJSON
		case "simple":
			outputMode = terminal.OutputModeSimple
		case "top":
			outputMode = terminal.OutputModeTop
		default:
			if !cfg.TableFormat {
				outputMode = terminal.OutputModeSimple
			}
		}
		r.terminal = terminal.NewWriter(os.Stdout, outputMode, cfg.MaxURLLength)
	}

	// Set up file logging
	if cfg.EnableLogging {
		prefix := cfg.LogPrefix
		if prefix == "" {
			prefix = "s3slower"
		}
		logCfg := logger.Config{
			Dir:        cfg.LogDir,
			Prefix:     prefix,
			MaxSizeMB:  cfg.LogMaxSizeMB,
			MaxBackups: cfg.LogMaxBackups,
		}
		l, err := logger.NewRotatingLogger(logCfg)
		switch {
		case err == nil:
			r.logger = l
		case r.terminal == nil && !cfg.EnablePrometheus:
			return nil, fmt.Errorf("%w: %s: %w", errNoOutput, logName, err)
		default:
			fmt.Fprintf(os.Stderr, "warning: no %s will be written: %v\n", logName, err)
		}
	}

	// Set up config watcher for hot-reload
	if cfg.ConfigPath != "" || cfg.TargetsPath != "" {
		cw, err := config.NewConfigWatcher(cfg.ConfigPath, cfg.TargetsPath)
		if err != nil {
			// Non-fatal: warn and continue without hot-reload
			fmt.Fprintf(os.Stderr, "warning: failed to create config watcher: %v\n", err)
		} else {
			r.configWatcher = cw

			// Set up callbacks
			cw.OnAppConfigChange(r.handleAppConfigChange)
			cw.OnTargetsChange(r.handleTargetsChange)
			r.lastAppCfg = cw.AppConfig()

			// Load initial targets
			if targets := cw.Targets(); targets != nil {
				r.targets = targets
			}
		}
	}

	// Convert --watch process names into target configs and the event filter
	if len(cfg.WatchProcesses) > 0 {
		r.watch = make(map[string]bool)
		for _, proc := range cfg.WatchProcesses {
			proc = strings.TrimSpace(proc)
			if proc == "" {
				continue
			}
			r.watch[truncateComm(proc)] = true
			r.targets = append(r.targets, config.TargetConfig{
				ID:         "watch-" + proc,
				MatchType:  config.MatchTypeComm,
				MatchValue: proc,
			})
		}
	}

	// Set up Prometheus metrics (after targets are loaded for label collection).
	// The extra-label union is captured on the Runner so handleEvent can
	// pre-fill the same keys the vectors were registered with. Note: the union
	// is frozen here; targets added later via hot-reload cannot introduce new
	// label keys because the vectors themselves are registered once.
	if cfg.EnablePrometheus {
		r.optionalLabelKeys = validateOptionalLabels(cfg.MetricsOptionalLabels)
		r.extraLabelKeys = filterReservedLabels(config.CollectExtraLabelKeys(r.targets))
		exporter, err := metrics.NewExporter(prometheusAddrs(cfg), r.optionalLabelKeys, r.extraLabelKeys)
		if err != nil {
			return nil, fmt.Errorf("failed to create prometheus exporter: %w", err)
		}
		r.exporter = exporter
		r.metrics = r.exporter.Metrics()
	}

	// Set up target watcher for process monitoring
	if len(r.targets) > 0 {
		r.targetWatcher = watcher.NewTargetWatcher(r.targets, r.onProcessAttach)
		r.targetWatcher.SetDetachCallback(r.onProcessDetach)
	}

	return r, nil
}

// onProcessAttach is called when a matching process is found by the target watcher.
// Probes are attached globally (not per-process). The watcher provides process
// identification for Prometheus label enrichment and PID-based filtering.
func (r *Runner) onProcessAttach(pid int, comm string, target *config.TargetConfig) {
	r.debugf("Matched process: pid=%d comm=%s target=%s",
		pid, comm, target.ID)

	fmt.Fprintf(os.Stderr, "Detected S3 client: %s (PID %d, target: %s)\n",
		comm, pid, target.ID)

	// Store the target association for label enrichment
	if len(target.PromLabels) > 0 {
		r.mu.Lock()
		if r.targetLabels == nil {
			r.targetLabels = make(map[uint32]map[string]string)
		}
		r.targetLabels[uint32(pid)] = target.PromLabels
		r.mu.Unlock()
	}
}

// onProcessDetach is invoked by the target watcher's CleanupExited path when
// a PID is no longer present in /proc. It releases any per-PID label entry so
// the map does not grow unbounded and recycled PIDs do not inherit stale
// Prometheus labels from a prior process.
func (r *Runner) onProcessDetach(pid int) {
	r.mu.Lock()
	delete(r.targetLabels, uint32(pid))
	r.mu.Unlock()
	r.debugf("Detached: pid=%d", pid)
}

// handleAppConfigChange is called when the app config file changes.
// Only min_latency_ms and debug take effect at runtime; everything else
// (prometheus, file, screen, pid) is wired up once at startup, so changes
// there get an explicit "restart required" warning instead of silence.
func (r *Runner) handleAppConfigChange(cfg *config.AppConfig) {
	r.mu.Lock()
	defer r.mu.Unlock()

	// React to an edit of min_latency_ms in the file, not to a difference
	// between the file and the running value: --min-latency on the command
	// line has to survive a reload that changed some other setting. Zero is
	// a valid new value and clears the filter.
	if prev := r.lastAppCfg; prev == nil || prev.MinLatencyMs != cfg.MinLatencyMs {
		newLatency := uint64(max(cfg.MinLatencyMs, 0))
		if newLatency != r.minLatencyMs {
			r.minLatencyMs = newLatency
			// The filter runs in the kernel, so the running tracer has to
			// be told; remembering the number here is not enough.
			if r.pipeline != nil {
				r.pipeline.SetMinLatency(newLatency)
			}
			fmt.Fprintf(os.Stderr, "Updated min latency to %dms\n", newLatency)
		}
	}

	if cfg.Debug != r.config.Debug {
		r.config.Debug = cfg.Debug
		fmt.Fprintf(os.Stderr, "Debug mode: %v\n", cfg.Debug)
	}

	// Warn about changes that cannot be hot-reloaded.
	if prev := r.lastAppCfg; prev != nil {
		warnStatic := func(section string) {
			fmt.Fprintf(os.Stderr, "warning: %s settings changed in config file; restart s3slower to apply\n", section)
		}
		if !reflect.DeepEqual(prev.Prometheus, cfg.Prometheus) {
			warnStatic("prometheus")
		}
		if prev.File != cfg.File {
			warnStatic("file")
		}
		if prev.Screen != cfg.Screen {
			warnStatic("screen")
		}
		if prev.PerfBufferKB != cfg.PerfBufferKB {
			warnStatic("perf_buffer_kb")
		}
		if prev.PID != cfg.PID {
			warnStatic("pid")
		}
	}
	r.lastAppCfg = cfg
}

// handleTargetsChange is called when the targets config file changes.
func (r *Runner) handleTargetsChange(targets []config.TargetConfig) {
	r.mu.Lock()
	r.targets = targets
	tw := r.targetWatcher
	r.mu.Unlock()

	fmt.Fprintf(os.Stderr, "Updated targets: %d configured\n", len(targets))

	// Print target IDs for visibility
	for _, t := range targets {
		fmt.Fprintf(os.Stderr, "  - %s (match: %s=%s)\n",
			t.ID, t.MatchType, t.MatchValue)
	}

	// Update the target watcher with new targets
	if tw != nil {
		tw.UpdateTargets(targets)
	} else if len(targets) > 0 {
		// Create a new target watcher if we didn't have one
		r.mu.Lock()
		r.targetWatcher = watcher.NewTargetWatcher(targets, r.onProcessAttach)
		r.targetWatcher.SetDetachCallback(r.onProcessDetach)
		r.targetWatcher.Start()
		r.mu.Unlock()
	}
}

// Targets returns the current target configurations.
func (r *Runner) Targets() []config.TargetConfig {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.targets
}

// MinLatencyMs returns the current minimum latency filter.
func (r *Runner) MinLatencyMs() uint64 {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.minLatencyMs
}

// prometheusAddrs returns the host:port addresses the metrics are served
// on: every configured host with the one port, without repeats.
func prometheusAddrs(cfg Config) []string {
	hosts := cfg.PrometheusHosts
	if len(hosts) == 0 {
		hosts = []string{"::"}
	}
	addrs := make([]string, 0, len(hosts))
	seen := make(map[string]bool, len(hosts))
	for _, host := range hosts {
		// A literal IPv6 address may be written with its brackets.
		host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
		addr := net.JoinHostPort(host, strconv.Itoa(cfg.PrometheusPort))
		if !seen[addr] {
			seen[addr] = true
			addrs = append(addrs, addr)
		}
	}
	return addrs
}

// Run starts the tracer and runs until interrupted.
func (r *Runner) Run(ctx context.Context) error {
	// Take the metrics addresses first. A port that something else holds
	// is a setting to correct, and is better found here than after the
	// probes are in, by a goroutine that could only print it.
	if r.config.EnablePrometheus && r.exporter != nil {
		if err := r.exporter.Listen(); err != nil {
			return fmt.Errorf("prometheus exporter: %w (set prometheus.prom_exporter_host and "+
				"prom_exporter_port in the config file, or --host and --port)", err)
		}
	}

	// Start target watcher for process detection
	if r.targetWatcher != nil {
		if err := r.targetWatcher.Start(); err != nil {
			fmt.Fprintf(os.Stderr, "warning: failed to start target watcher: %v\n", err)
		} else {
			defer r.targetWatcher.Stop()
			fmt.Fprintf(os.Stderr, "Watching for %d target processes\n", len(r.targets))
		}
	}

	// Convert mode string to ProbeMode
	mode, known := ebpf.ParseProbeMode(r.config.Mode)
	if !known && r.config.Mode != "" {
		fmt.Fprintf(os.Stderr, "warning: unknown probe mode %q, using auto\n", r.config.Mode)
	}

	// Create pipeline configuration
	pipelineCfg := ebpf.PipelineConfig{
		Mode:         mode,
		TargetPID:    r.config.TargetPID,
		MinLatencyMs: r.config.MinLatencyMs,
		LibraryPath:  r.config.LibraryPath,
		BufferSize:   1000,
		Debug:        r.config.Debug,
		PerfBufferKB: r.config.PerfBufferKB,
		S3Endpoints:  r.s3Endpoints,
	}

	// Without the tracer there is nothing to show, so failing to load it is
	// an error rather than something to carry on from.
	pipeline, err := r.newPipeline(pipelineCfg)
	if err != nil {
		return tracerUnavailable(err)
	}
	pipeline.SetDropCallback(r.recordDrop)
	r.debugf("Pipeline created with mode=%s targetPID=%d minLatencyMs=%d",
		mode, r.config.TargetPID, r.config.MinLatencyMs)
	if perCPU, err := ebpf.PerfBufferBytes(r.config.PerfBufferKB); err == nil {
		r.debugf("Perf buffer: %d KiB per CPU, %d KiB for %d CPUs",
			perCPU/1024, perCPU/1024*runtime.NumCPU(), runtime.NumCPU())
	}

	// Start the pipeline
	if err := pipeline.Start(); err != nil {
		return tracerUnavailable(err)
	}
	defer pipeline.Stop()
	r.mu.Lock()
	r.pipeline = pipeline
	r.mu.Unlock()
	r.debugf("Pipeline started, reading events from perf buffer")

	// Start the config watcher only now, so a reload always finds the
	// running pipeline. Edits made since the file was first read are not
	// lost: the file has been watched since New and they are still queued.
	if r.configWatcher != nil {
		r.configWatcher.Start()
		defer r.configWatcher.Stop()
	}

	// Print startup message
	fmt.Fprintln(os.Stderr, "s3slower tracer started")
	fmt.Fprintf(os.Stderr, "  Mode: %s\n", mode)
	if r.config.TargetPID > 0 {
		fmt.Fprintf(os.Stderr, "  Target PID: %d\n", r.config.TargetPID)
	}
	if r.config.MinLatencyMs > 0 {
		fmt.Fprintf(os.Stderr, "  Min latency: %dms\n", r.config.MinLatencyMs)
	}
	if r.logger != nil {
		fmt.Fprintf(os.Stderr, "  Logging to: %s\n", r.config.LogDir)
	}
	fmt.Fprintln(os.Stderr)

	r.writeHeaders()
	defer r.summarizeOutputs()
	if r.terminal != nil {
		r.terminal.Start()
		defer r.terminal.Stop()
	}

	// Start Prometheus server if enabled
	if r.config.EnablePrometheus && r.metrics != nil {
		go r.startPrometheusServer()
	}

	if r.config.Debug {
		stats := pipeline.Stats()
		r.debugf("Active probes: %d", stats.TracerStats.ActiveProbes)
		r.debugf("Target watcher: %v (%d targets)", r.targetWatcher != nil, len(r.targets))
		r.debugf("Terminal: %v, Logger: %v, Prometheus: %v",
			r.terminal != nil, r.logger != nil, r.exporter != nil)
	}

	// Start periodic cleanup of stale PIDs and in-flight requests
	cleanupTicker := time.NewTicker(30 * time.Second)
	defer cleanupTicker.Stop()

	// Set up signal handling
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	// Main event loop
	for {
		select {
		case <-ctx.Done():
			fmt.Fprintln(os.Stderr, "\nShutting down...")
			return nil

		case <-sigCh:
			fmt.Fprintln(os.Stderr, "\nReceived interrupt, shutting down...")
			return nil

		case <-cleanupTicker.C:
			r.mu.RLock()
			tw := r.targetWatcher
			r.mu.RUnlock()
			if tw != nil {
				tw.CleanupExited()
				r.debugf("Cleanup: %d attached PIDs", len(tw.GetAttached()))
			}

		case evt, ok := <-pipeline.Events():
			if !ok {
				return nil
			}
			if err := r.handleEvent(evt); err != nil {
				return err
			}
		}
	}
}

// handleEvent reports a request, unless a filter leaves it out. It returns an
// error only when no output can be written any more.
func (r *Runner) handleEvent(evt *event.S3Event) error {
	r.debugf("Event: pid=%d method=%s op=%s bucket=%s endpoint=%s s3=%v latency=%.2fms",
		evt.PID, evt.Method, evt.Operation, evt.Bucket, evt.Endpoint, evt.IsS3Traffic, evt.LatencyMs)

	if len(r.watch) > 0 && !r.watch[evt.Comm] && !r.watch[evt.Process] && !r.watch[evt.ClientType] {
		return nil
	}

	// Skip clearly non-HTTP traffic (no method, no bucket, no S3 markers)
	if evt.Bucket == "" && evt.Operation == "UNKNOWN" && !evt.IsS3Traffic {
		return nil
	}

	// Check against current min latency filter (from hot-reload)
	minLatency := r.MinLatencyMs()
	if minLatency > 0 && evt.LatencyMs < float64(minLatency) {
		return nil
	}

	// Filter non-S3 traffic. The BPF captures ALL HTTP traffic system-wide
	// including Prometheus scrapes, Grafana queries, OTel pushes, dnf, health checks.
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
		int64(evt.RequestSize),
		int64(evt.ResponseSize),
		evt.IsError,
		evt.StatusCode,
	)
}

// startPrometheusServer starts the Prometheus HTTP server.
func (r *Runner) startPrometheusServer() {
	if r.exporter == nil {
		return
	}
	fmt.Fprintf(os.Stderr, "Prometheus metrics on %s\n", strings.Join(r.exporter.Addrs(), ", "))
	if err := r.exporter.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "Prometheus server error: %v\n", err)
	}
}

// isLikelyS3Event determines if an event is real S3 traffic vs internal HTTP noise.
// With a 512-byte BPF capture buffer, x-amz-* headers are visible for all known
// S3 clients. Traffic without these markers is almost certainly non-S3 HTTP.
func (r *Runner) isLikelyS3Event(evt *event.S3Event) bool {
	// x-amz-* or AWS4-HMAC-SHA256 headers found = definitely S3
	if evt.IsS3Traffic {
		return true
	}
	// UNKNOWN operation = parser couldn't map to any S3 op (e.g., OTel POST /v1/metrics)
	if evt.Operation == "UNKNOWN" {
		return false
	}
	// Known S3 operation but no x-amz headers in buffer.
	// Could be S3 with extremely long headers pushing x-amz past 512 bytes,
	// or non-S3 HTTP whose path happens to look like an S3 operation
	// (e.g., GET /rocky/... from dnf, GET /api/... from Grafana).
	if evt.Endpoint == "" {
		return false
	}
	// Reject traffic to this machine (Prometheus, Grafana, health checks)
	if r.isLocalEndpoint(evt.Endpoint) {
		return false
	}
	// Without S3 markers, only trust requests to IP-addressed endpoints.
	// On-prem S3 endpoints use IPs (e.g., 192.0.2.10); non-S3 noise
	// targets DNS hostnames (mirrors.rit.edu, pypi.org, etc.).
	return httputil.IsIPAddress(evt.Endpoint)
}

// filterReservedLabels drops target prom_labels keys that collide with
// s3slower's own label names; registering them would either duplicate a
// label or give the status metric a label it was not registered with.
func filterReservedLabels(keys []string) []string {
	out := keys[:0]
	for _, k := range keys {
		if metrics.IsReservedLabel(k) {
			fmt.Fprintf(os.Stderr, "warning: targets prom_labels: ignoring reserved label %q\n", k)
			continue
		}
		out = append(out, k)
	}
	return out
}

// truncateComm limits a process name to the 15 characters the kernel
// keeps in task->comm, so --watch names longer than that still match.
func truncateComm(name string) string {
	const maxComm = 15
	if len(name) > maxComm {
		return name[:maxComm]
	}
	return name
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

// tracerUnavailable explains a failure to load or attach the eBPF programs.
func tracerUnavailable(err error) error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("cannot start the eBPF tracer: %w\ns3slower loads eBPF programs into the kernel and has to run as root (try sudo)", err)
	}
	return fmt.Errorf("cannot start the eBPF tracer: %w", err)
}

// validateOptionalLabels returns the subset of requested labels that are
// known optional labels. Unknown values are logged and dropped so a typo
// in the config file doesn't produce a mismatched Prometheus schema.
func validateOptionalLabels(requested []string) []string {
	if len(requested) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(requested))
	out := make([]string, 0, len(requested))
	for _, name := range requested {
		if seen[name] {
			continue
		}
		if !metrics.IsOptionalLabel(name) {
			fmt.Fprintf(os.Stderr, "warning: metrics.labels: ignoring unknown label %q (valid: %v)\n",
				name, metrics.OptionalLabels)
			continue
		}
		seen[name] = true
		out = append(out, name)
	}
	return out
}

// collectLocalAddrsFast returns the set of self-identifying addresses that
// can be gathered without hitting DNS: loopback, the resolved hostname, and
// every interface IP. Reverse-DNS names are added later by
// resolveLocalAddrsBackground so a slow resolver never delays startup.
func collectLocalAddrsFast(hostname string) map[string]bool {
	addrs := map[string]bool{
		"127.0.0.1": true,
		"::1":       true,
		"localhost": true,
	}
	if hostname != "" {
		addrs[hostname] = true
	}
	if ifaces, err := net.InterfaceAddrs(); err == nil {
		for _, a := range ifaces {
			if ipNet, ok := a.(*net.IPNet); ok {
				addrs[ipNet.IP.String()] = true
			}
		}
	}
	return addrs
}

// resolveLocalAddrsBackground augments r.localAddrs with reverse-DNS names
// for every local IP (e.g. 192.0.2.10 -> host1.example.com).
// Called once from New in its own goroutine; safe to skip failures.
func (r *Runner) resolveLocalAddrsBackground() {
	r.localAddrsMu.RLock()
	ips := make([]string, 0, len(r.localAddrs))
	for a := range r.localAddrs {
		ips = append(ips, a)
	}
	r.localAddrsMu.RUnlock()

	for _, ip := range ips {
		names, err := net.LookupAddr(ip)
		if err != nil {
			continue
		}
		r.localAddrsMu.Lock()
		for _, name := range names {
			r.localAddrs[strings.TrimSuffix(name, ".")] = true
		}
		r.localAddrsMu.Unlock()
	}
}

// isLocalEndpoint checks if an endpoint (host or host:port) belongs to
// this machine. Uses net.SplitHostPort so IPv6 literals like "[::1]:9000",
// "::1", and "fe80::1" are handled correctly — collectLocalAddrsFast
// stores unbracketed forms, so a naive strings.LastIndex(":") split
// misses every IPv6 case.
func (r *Runner) isLocalEndpoint(endpoint string) bool {
	host := endpoint
	if h, _, err := net.SplitHostPort(endpoint); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	r.localAddrsMu.RLock()
	defer r.localAddrsMu.RUnlock()
	return r.localAddrs[host]
}

// debugf prints a debug message if debug mode is enabled.
func (r *Runner) debugf(format string, args ...interface{}) {
	if r.config.Debug {
		fmt.Fprintf(os.Stderr, "[DEBUG] "+format+"\n", args...)
	}
}

// Close releases everything New acquired. Calling it again does nothing. The
// error is that of the request log, whose last lines may not be on disk.
func (r *Runner) Close() error {
	if r.exporter != nil {
		r.exporter.Stop()
	}
	if r.targetWatcher != nil {
		r.targetWatcher.Stop()
	}
	if r.configWatcher != nil {
		r.configWatcher.Stop()
	}
	if r.pipeline != nil {
		r.pipeline.Stop()
	}
	if r.logger != nil {
		if err := errors.Join(r.logger.Sync(), r.logger.Close()); err != nil {
			return fmt.Errorf("%s: %w", logName, err)
		}
	}
	return nil
}
