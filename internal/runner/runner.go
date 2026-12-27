// Package runner provides the main execution loop for s3slower.
package runner

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/signal"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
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
	LogOwnBackups    bool   // see logger.Config.OwnBackupsOnly
	OutputFormat     string // a name terminal.ParseOutputMode knows; empty selects "table"
	MaxURLLength     int

	// Watch settings: when set, only events from these process names
	// (or client labels such as "boto3") are reported.
	WatchProcesses []string

	// PerfBufferKB is the per-CPU perf ring size in KiB; zero selects
	// ebpf.DefaultPerfBufferKB.
	PerfBufferKB int

	// Config file paths for hot-reload
	ConfigPath  string
	TargetsPath string

	// FileSettings is what ConfigPath held when this Config was made from
	// it. The file may have been saved since; Run then applies the
	// difference as it does for any later change. Nil means that the file
	// has not been read before.
	FileSettings *config.AppConfig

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
		MaxURLLength:    50,
	}
}

// Runner manages the s3slower execution.
//
// config and what New sets up from it do not change afterwards. What a reload
// of a config file can change is debug, which is atomic, and the fields under
// mu. mu is never held while the target watcher or the pipeline is called:
// both wait for goroutines that call back into the Runner.
type Runner struct {
	config Config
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

	// targetWatcher finds the processes that targets are about. New creates
	// it if there can be any, Run starts it and Close stops it; a reload
	// only gives it other targets. It is nil if there is no targets file and
	// no --watch.
	targetWatcher *watcher.TargetWatcher

	// watchTargets are the targets made from --watch. They stay whatever
	// the targets file says.
	watchTargets []config.TargetConfig

	// s3Endpoints is Config.S3Endpoints, cleaned up.
	s3Endpoints httputil.Endpoints

	// debug is whether debug messages are printed.
	debug atomic.Bool

	mu           sync.RWMutex
	pipeline     *ebpf.Pipeline        // set once it has started
	targets      []config.TargetConfig // from the file, then watchTargets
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

	// newLabelsWarned holds the prom_labels keys that a reload brought and
	// that were reported as needing a restart. Used by reloads only.
	newLabelsWarned map[string]bool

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

	// background is what New started that Close has to wait for, after
	// stopBackground has told it to finish.
	background     sync.WaitGroup
	stopBackground context.CancelFunc
}

// New creates a new runner. It opens the request log and watches the config
// files; Close releases them, whether or not Run was called. If New fails it
// has released them itself.
func New(cfg Config) (_ *Runner, err error) {
	if _, err := ebpf.PerfBufferBytes(cfg.PerfBufferKB); err != nil {
		return nil, err
	}
	if _, err := ebpf.LatencyUs(cfg.MinLatencyMs); err != nil {
		return nil, err
	}
	if cfg.Mode == "" {
		cfg.Mode = string(ebpf.ProbeModeAuto)
	}
	if _, ok := ebpf.ParseProbeMode(cfg.Mode); !ok {
		return nil, fmt.Errorf("unknown probe mode %q", cfg.Mode)
	}
	if cfg.OutputFormat == "" {
		cfg.OutputFormat = "table"
	}
	outputMode, ok := terminal.ParseOutputMode(cfg.OutputFormat)
	if !ok {
		return nil, fmt.Errorf("unknown output format %q", cfg.OutputFormat)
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
	r.debug.Store(cfg.Debug)
	defer func() {
		if err != nil {
			err = errors.Join(err, r.Close())
		}
	}()
	background, cancel := context.WithCancel(context.Background())
	r.stopBackground = cancel
	r.background.Add(1)
	go func() {
		defer r.background.Done()
		r.resolveLocalAddrs(background)
	}()

	var rejected []string
	r.s3Endpoints, rejected = httputil.NewEndpoints(cfg.S3Endpoints)
	for _, name := range rejected {
		fmt.Fprintf(os.Stderr, "warning: s3_endpoints: ignoring %q: it has to be a hostname, such as s3.example.com\n", name)
	}

	// Set up terminal output
	if cfg.EnableTerminal {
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

			OwnBackupsOnly: cfg.LogOwnBackups,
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

	// Set up config watcher for hot-reload. What the caller has read from a
	// pipe, as with --config <(...), cannot be read again.
	configPath := cfg.ConfigPath
	if info, err := os.Stat(configPath); err == nil && !info.Mode().IsRegular() && cfg.FileSettings != nil {
		configPath = ""
	}
	if configPath != "" || cfg.TargetsPath != "" {
		cw, err := config.NewConfigWatcher(configPath, cfg.TargetsPath)
		if err != nil {
			// Not fatal: it is used once it has been corrected.
			fmt.Fprintf(os.Stderr, "warning: going on without a config file: %v\n", err)
		}
		r.configWatcher = cw
		cw.OnAppConfigChange(r.handleAppConfigChange)
		cw.OnTargetsChange(r.handleTargetsChange)
		r.lastAppCfg = cmp.Or(cfg.FileSettings, cw.AppConfig())
		r.targets = cw.Targets()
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
			r.watchTargets = append(r.watchTargets, config.TargetConfig{
				ID:         "watch-" + proc,
				MatchType:  config.MatchTypeComm,
				MatchValue: proc,
			})
		}
		r.targets = slices.Concat(r.targets, r.watchTargets)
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

	// Set up target watcher for process monitoring. A targets file without
	// any gets one too, for the targets a reload may bring; it does nothing
	// until then.
	if len(r.targets) > 0 || (r.configWatcher != nil && cfg.TargetsPath != "") {
		r.targetWatcher = watcher.NewTargetWatcher(r.targets, r.onProcessAttach)
		r.targetWatcher.SetDetachCallback(r.onProcessDetach)
	}

	return r, nil
}

// onProcessAttach is called when a matching process is found by the target
// watcher, and again when a reload gives the process another target.
// Probes are attached globally (not per-process). The watcher provides process
// identification for Prometheus label enrichment and PID-based filtering.
func (r *Runner) onProcessAttach(pid int, comm string, target *config.TargetConfig) {
	r.debugf("Matched process: pid=%d comm=%s target=%s",
		pid, comm, target.ID)

	event.Messagef("Detected S3 client: %s (PID %d, target: %s)",
		comm, pid, target.ID)

	// Store the target association for label enrichment. The process may
	// have labels of the target it had before.
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(target.PromLabels) == 0 {
		delete(r.targetLabels, uint32(pid))
		return
	}
	if r.targetLabels == nil {
		r.targetLabels = make(map[uint32]map[string]string)
	}
	r.targetLabels[uint32(pid)] = target.PromLabels
}

// onProcessDetach is called by the target watcher when a process is gone or
// no longer matches any target. It releases any per-PID label entry so the
// map does not grow unbounded and recycled PIDs do not inherit stale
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
//
// It reacts to an edit of a setting in the file, not to a difference between
// the file and the running value: --min-latency and --debug on the command
// line have to survive a reload that changed some other setting.
//
// Reloads come one at a time, from the config watcher.
func (r *Runner) handleAppConfigChange(cfg *config.AppConfig) {
	r.mu.RLock()
	prev, pipeline := r.lastAppCfg, r.pipeline
	r.mu.RUnlock()
	applied := *cfg

	// Zero is a valid new value and clears the filter.
	if prev == nil || prev.MinLatencyMs != cfg.MinLatencyMs {
		if err := r.setMinLatency(pipeline, uint64(cfg.MinLatencyMs)); err != nil {
			fmt.Fprintf(os.Stderr, "warning: min_latency_ms is still %d: %v. Save the config file again to retry\n",
				r.MinLatencyMs(), err)
			// So that the same number is an edit the next time as well.
			applied.MinLatencyMs = -1
			if prev != nil {
				applied.MinLatencyMs = prev.MinLatencyMs
			}
		}
	}

	if (prev == nil || prev.Debug != cfg.Debug) && r.debug.Swap(cfg.Debug) != cfg.Debug {
		if pipeline != nil {
			pipeline.SetDebug(cfg.Debug)
		}
		fmt.Fprintf(os.Stderr, "Debug mode: %v\n", cfg.Debug)
	}

	// Warn about changes that cannot be hot-reloaded.
	if prev != nil {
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
		if !reflect.DeepEqual(prev.Metrics, cfg.Metrics) {
			warnStatic("metrics")
		}
		if !slices.Equal(prev.S3Endpoints, cfg.S3Endpoints) {
			warnStatic("s3_endpoints")
		}
	}

	r.mu.Lock()
	r.lastAppCfg = &applied
	r.mu.Unlock()
}

// setMinLatency changes the minimum latency. The filter runs in the kernel, so
// the running tracer comes first: were it to fail after the number had been
// changed here, s3slower would announce one filter and use another.
func (r *Runner) setMinLatency(pipeline *ebpf.Pipeline, ms uint64) error {
	if ms == r.MinLatencyMs() {
		return nil
	}
	if pipeline != nil {
		if err := pipeline.SetMinLatency(ms); err != nil {
			return err
		}
	}
	r.mu.Lock()
	r.minLatencyMs = ms
	r.mu.Unlock()
	fmt.Fprintf(os.Stderr, "Updated min latency to %dms\n", ms)
	return nil
}

// handleTargetsChange is called when the targets config file changes. The
// targets made from --watch stay.
func (r *Runner) handleTargetsChange(targets []config.TargetConfig) {
	all := slices.Concat(targets, r.watchTargets)
	r.mu.Lock()
	r.targets = all
	r.mu.Unlock()

	fmt.Fprintf(os.Stderr, "Updated targets: %d configured\n", len(targets))

	// Print target IDs for visibility
	for _, t := range targets {
		fmt.Fprintf(os.Stderr, "  - %s (match: %s=%s)\n",
			t.ID, t.MatchType, t.MatchValue)
	}

	r.warnNewLabels(targets)

	if r.targetWatcher != nil {
		r.targetWatcher.UpdateTargets(all)
	}
}

// warnNewLabels reports, once each, the prom_labels keys that the metrics were
// not registered with at start and therefore cannot have now.
func (r *Runner) warnNewLabels(targets []config.TargetConfig) {
	if r.metrics == nil {
		return
	}
	for _, key := range config.CollectExtraLabelKeys(targets) {
		if slices.Contains(r.extraLabelKeys, key) || r.newLabelsWarned[key] {
			continue
		}
		if r.newLabelsWarned == nil {
			r.newLabelsWarned = make(map[string]bool)
		}
		r.newLabelsWarned[key] = true
		if metrics.IsReservedLabel(key) {
			fmt.Fprintf(os.Stderr, "warning: targets prom_labels: ignoring reserved label %q\n", key)
			continue
		}
		fmt.Fprintf(os.Stderr, "warning: targets prom_labels: label %q is new; restart s3slower to have it in the metrics\n", key)
	}
}

// Targets returns the current target configurations: those of the targets
// file, then those made from --watch.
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
		// That an address could not be let go of makes no difference any more.
		defer func() { _ = r.exporter.Stop() }()
	}

	// Start target watcher for process detection
	if r.targetWatcher != nil {
		if err := r.targetWatcher.Start(); err != nil {
			fmt.Fprintf(os.Stderr, "warning: failed to look for target processes: %v\n", err)
		} else if n := len(r.Targets()); n > 0 {
			fmt.Fprintf(os.Stderr, "Watching for %d target processes\n", n)
		}
		defer r.targetWatcher.Stop()
	}

	mode, _ := ebpf.ParseProbeMode(r.config.Mode) // New has checked it

	// Create pipeline configuration
	pipelineCfg := ebpf.PipelineConfig{
		Mode:         mode,
		TargetPID:    r.config.TargetPID,
		MinLatencyMs: r.config.MinLatencyMs,
		LibraryPath:  r.config.LibraryPath,
		BufferSize:   1000,
		Debug:        r.debug.Load(),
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
	if ctx.Err() != nil {
		return nil // attaching takes a while; nothing has been said yet
	}
	r.mu.Lock()
	r.pipeline = pipeline
	r.mu.Unlock()
	r.debugf("Pipeline started, reading events from perf buffer")

	// Start the config watcher only now, so a reload always finds the
	// running pipeline. Edits made since the file was first read are not
	// lost: the file has been watched since New and they are still queued.
	if r.configWatcher != nil {
		if latest := r.configWatcher.AppConfig(); latest != nil && !reflect.DeepEqual(latest, r.lastAppCfg) {
			r.handleAppConfigChange(latest)
		}
		r.configWatcher.Start()
		defer r.configWatcher.Stop()
	}

	// Print startup message
	fmt.Fprintln(os.Stderr, "s3slower tracer started")
	fmt.Fprintf(os.Stderr, "  Mode: %s\n", mode)
	if r.config.TargetPID > 0 {
		fmt.Fprintf(os.Stderr, "  Target PID: %d\n", r.config.TargetPID)
	}
	if ms := r.MinLatencyMs(); ms > 0 {
		fmt.Fprintf(os.Stderr, "  Min latency: %dms\n", ms)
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

	var metricsServer <-chan error // never ready if there is none
	if r.config.EnablePrometheus && r.exporter != nil {
		metricsServer = r.startPrometheusServer()
	}

	if r.debug.Load() {
		stats := pipeline.Stats()
		r.debugf("Active probes: %d", stats.TracerStats.ActiveProbes)
		r.debugf("Target watcher: %v (%d targets)", r.targetWatcher != nil, len(r.Targets()))
		r.debugf("Terminal: %v, Logger: %v, Prometheus: %v",
			r.terminal != nil, r.logger != nil, r.exporter != nil)
	}

	// Forget processes that have ended. Requests that were never answered need
	// no such care: the kernel map they are in drops the oldest when it is full.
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

		case err := <-metricsServer:
			// Someone relies on the metrics. That they are gone has to
			// show, as it does if they cannot be served at start.
			return fmt.Errorf("the prometheus exporter has stopped: %w", err)

		case <-cleanupTicker.C:
			if r.targetWatcher != nil {
				r.targetWatcher.CleanupExited()
				r.debugf("Cleanup: %d attached PIDs", len(r.targetWatcher.GetAttached()))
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

// startPrometheusServer serves the metrics on the addresses that are listened
// on, until the exporter is stopped. If it stops for another reason, the
// channel it returns receives that.
func (r *Runner) startPrometheusServer() <-chan error {
	fmt.Fprintf(os.Stderr, "Prometheus metrics on %s\n", strings.Join(r.exporter.Addrs(), ", "))
	failed := make(chan error, 1)
	go func() {
		if err := r.exporter.Serve(); err != nil {
			failed <- err
		}
	}()
	return failed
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
	if evt.IsS3Traffic {
		return true
	}
	// Not the form of an S3 operation, as in POST /v1/metrics.
	if evt.Operation == "UNKNOWN" {
		return false
	}
	if evt.Endpoint == "" {
		return false
	}
	// Prometheus, Grafana and health checks on this machine.
	if r.isLocalEndpoint(evt.Endpoint) {
		return false
	}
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
// resolveLocalAddrs so a slow resolver never delays startup.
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

// resolveLocalAddrs augments r.localAddrs with reverse-DNS names for every
// local IP (e.g. 192.0.2.10 -> host1.example.com), until ctx is canceled.
// Called once from New in its own goroutine; safe to skip failures.
func (r *Runner) resolveLocalAddrs(ctx context.Context) {
	r.localAddrsMu.RLock()
	ips := make([]string, 0, len(r.localAddrs))
	for a := range r.localAddrs {
		ips = append(ips, a)
	}
	r.localAddrsMu.RUnlock()

	for _, ip := range ips {
		names, err := net.DefaultResolver.LookupAddr(ctx, ip)
		if ctx.Err() != nil {
			return
		}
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
	if r.debug.Load() {
		event.Messagef("[DEBUG] "+format, args...)
	}
}

// Close releases everything New acquired and waits for what it started. It
// must not be called before Run, if that was called, has returned. Calling it
// again does nothing. The error is that of the request log, whose last lines
// may not be on disk.
func (r *Runner) Close() error {
	if r.stopBackground != nil {
		r.stopBackground()
	}
	r.background.Wait()
	if r.exporter != nil {
		_ = r.exporter.Stop()
	}
	// The config watcher first: it hands targets to the other.
	if r.configWatcher != nil {
		r.configWatcher.Stop()
	}
	if r.targetWatcher != nil {
		r.targetWatcher.Stop()
	}
	if r.logger != nil {
		if err := errors.Join(r.logger.Sync(), r.logger.Close()); err != nil {
			return fmt.Errorf("%s: %w", logName, err)
		}
	}
	return nil
}
