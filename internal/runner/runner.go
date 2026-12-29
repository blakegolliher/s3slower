// Package runner provides the main execution loop for s3slower.
package runner

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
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

	if cfg.FileSettings != nil {
		warnUnknownSettings(cfg.FileSettings)
	}

	// Set up config watcher for hot-reload. What the caller has read from a
	// pipe, as with --config <(...), cannot be read again.
	configPath, targetsPath := cfg.ConfigPath, cfg.TargetsPath
	if cfg.FileSettings != nil && isPipe(configPath) {
		configPath = ""
	}
	if isPipe(targetsPath) {
		targets, err := config.LoadTargets(targetsPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "warning: not used: targets file: %v\n", err)
		} else if len(targets) == 0 {
			fmt.Fprintf(os.Stderr, "warning: no targets came from %s\n", targetsPath)
		}
		r.targets, targetsPath = targets, ""
	}
	if configPath != "" || targetsPath != "" {
		cw, err := config.NewConfigWatcher(configPath, targetsPath)
		if err != nil {
			// Not fatal: it is used once it has been corrected.
			fmt.Fprintf(os.Stderr, "warning: not used until it has been corrected: %v\n", err)
		}
		r.configWatcher = cw
		cw.OnAppConfigChange(r.handleAppConfigChange)
		cw.OnTargetsChange(r.handleTargetsChange)
		r.lastAppCfg = cmp.Or(cfg.FileSettings, cw.AppConfig())
		if targetsPath != "" {
			r.targets = cw.Targets()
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

// Run starts the tracer and runs until ctx ends, which is no error, or
// something fails. It cannot return while a write to the terminal is stuck: who
// ends ctx has to see to that.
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

	// Start polling after the pipeline is ready. The first poll compares the
	// files with the startup snapshots.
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

	// Main event loop
	for {
		select {
		case <-ctx.Done():
			lastWords("\nShutting down...")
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

// lastWords prints a message at the end, for which it takes a second at most:
// if the terminal takes nothing any more and nothing else is being printed,
// s3slower can still end in order.
func lastWords(message string) {
	printed := make(chan struct{})
	go func() {
		defer close(printed)
		fmt.Fprintln(os.Stderr, message)
	}()
	select {
	case <-printed:
	case <-time.After(time.Second):
	}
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

// isPipe reports whether a pipe is at path, or another thing that can be read
// but has no content of its own.
func isPipe(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.Mode().IsRegular() && !info.IsDir()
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

// debugf prints a debug message if debug mode is enabled.
func (r *Runner) debugf(format string, args ...any) {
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
		_ = r.exporter.Stop() // Run has done it, or nothing was served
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
