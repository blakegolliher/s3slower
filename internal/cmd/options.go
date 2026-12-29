package cmd

import (
	"cmp"
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/s3slower/s3slower/internal/config"
	"github.com/s3slower/s3slower/internal/ebpf"
	"github.com/s3slower/s3slower/internal/runner"
	"github.com/s3slower/s3slower/internal/terminal"
)

// options holds the values of the command line flags of run and attach. Each
// command has the flags it registers; the others keep their zero value and
// are never reported as given.
type options struct {
	// given reports whether a flag was on the command line.
	given func(flag string) bool

	// run and attach
	mode         string
	minLatency   uint64
	logDir       string
	noLog        bool
	perfBufferKB int
	s3Endpoints  []string

	// run
	configFile   string
	targetsFile  string
	prometheus   bool
	port         int
	host         string
	libraryPath  string
	watchProcs   []string
	logMaxSizeMB int
	debug        bool
	outputFormat string

	// attach
	pid int
}

// addTracingFlags registers the flags that run and attach have in common.
func (o *options) addTracingFlags(cmd *cobra.Command) {
	flags := cmd.Flags()
	o.given = flags.Changed
	flags.StringVar(&o.mode, "mode", "auto", "Probe mode: auto, http, openssl, gnutls, nss, s2n, gotls")
	flags.Uint64Var(&o.minLatency, "min-latency", 0, "Minimum latency in ms to report")
	flags.StringVar(&o.logDir, "log-dir", "/var/log/s3slower", "Log directory")
	flags.BoolVar(&o.noLog, "no-log", false, "Disable file logging")
	flags.IntVar(&o.perfBufferKB, "perf-buffer-kb", ebpf.DefaultPerfBufferKB,
		fmt.Sprintf("Per-CPU perf ring size in KiB (%d-%d, rounded up to a power of two); "+
			"raise it if events are being lost", ebpf.MinPerfBufferKB, ebpf.MaxPerfBufferKB))
	flags.StringSliceVar(&o.s3Endpoints, "s3-endpoints", nil,
		"S3 endpoints that are also reached as <bucket>.<endpoint> (e.g., s3.example.com); AWS needs none")
}

// addRunFlags registers the flags that only run has.
func (o *options) addRunFlags(cmd *cobra.Command) {
	flags := cmd.Flags()
	flags.StringVarP(&o.configFile, "config", "C", "", "Path to config file")
	flags.StringVarP(&o.targetsFile, "targets", "T", "", "Path to targets file (hot-reloaded)")
	flags.BoolVar(&o.prometheus, "prometheus", false, "Enable Prometheus exporter")
	flags.IntVarP(&o.port, "port", "p", 9000, "Prometheus exporter port")
	flags.StringVar(&o.host, "host", "::", "Address(es) to serve Prometheus metrics on, separated by commas")
	flags.StringVar(&o.libraryPath, "library", "", "Path to TLS library or Go binary (for gotls/openssl/gnutls/nss/s2n modes)")
	flags.StringSliceVar(&o.watchProcs, "watch", nil, "Only report these process names or client labels (e.g., python3,aws,boto3)")
	flags.IntVar(&o.logMaxSizeMB, "log-max-size", 100, "Max log size in MB before rotation")
	flags.BoolVar(&o.debug, "debug", false, "Enable debug output")
	flags.StringVar(&o.outputFormat, "output", "table", "Output format: table, simple, json, top (live per-operation summary), none")
}

// addAttachFlags registers the flags that only attach has.
func (o *options) addAttachFlags(cmd *cobra.Command) {
	cmd.Flags().IntVar(&o.pid, "pid", 0, "Process ID to attach to")
}

// resolve works out what to run with: the defaults, over them what the config
// file says, and over that the flags that were given. file is nil if there is
// no config file. It reads nothing itself.
func (o *options) resolve(file *config.AppConfig) (runner.Config, error) {
	cfg := runner.DefaultConfig()
	if file != nil {
		applyFile(&cfg, file)
	} else {
		// The logs that are there are most likely the service's, whose
		// config file may say to keep more of them.
		cfg.LogOwnBackups = true
	}
	cfg.ConfigPath = o.configFile
	cfg.TargetsPath = o.targetsFile
	if err := o.applyFlags(&cfg); err != nil {
		return runner.Config{}, err
	}
	return cfg, nil
}

// applyFile applies the settings of the config file.
func applyFile(cfg *runner.Config, file *config.AppConfig) {
	cfg.FileSettings = file
	cfg.MinLatencyMs = uint64(file.MinLatencyMs)
	cfg.TargetPID = uint32(file.PID)
	cfg.PerfBufferKB = file.PerfBufferKB
	cfg.Debug = file.Debug
	cfg.S3Endpoints = file.S3Endpoints

	if file.Prometheus.Port > 0 {
		cfg.PrometheusPort = file.Prometheus.Port
		cfg.EnablePrometheus = file.Prometheus.Configured
	}
	if len(file.Prometheus.Host) > 0 {
		cfg.PrometheusHosts = file.Prometheus.Host
	}
	// Optional Prometheus labels (bucket, endpoint) are off by default to
	// keep cardinality bounded; the operator opts in via metrics.labels.
	cfg.MetricsOptionalLabels = file.Metrics.Labels

	if !file.Screen.TableFormat {
		cfg.OutputFormat = "simple"
	}
	cfg.MaxURLLength = file.Screen.MaxURLLength

	if file.File.SamplesPath != "" {
		cfg.LogDir, cfg.LogPrefix = splitSamplesPath(file.File.SamplesPath)
	}
	if file.File.MaxSizeMB > 0 {
		cfg.LogMaxSizeMB = file.File.MaxSizeMB
	}
	if file.File.MaxBackups > 0 {
		cfg.LogMaxBackups = file.File.MaxBackups
	}
}

// splitSamplesPath gets the directory and the prefix of the log files from
// samples_path. The extension is not part of the prefix: each file gets its
// own after a timestamp. The prefix is empty, which selects the default, if
// the path does not name a file.
func splitSamplesPath(path string) (dir, prefix string) {
	base := filepath.Base(path)
	prefix = strings.TrimSuffix(base, filepath.Ext(base))
	if prefix == "." || prefix == "/" {
		prefix = ""
	}
	return filepath.Dir(path), prefix
}

// watchedNames returns the names in what --watch was given, without the spaces
// around them and without empty ones.
func watchedNames(given []string) []string {
	var names []string
	for _, name := range given {
		if name = strings.TrimSpace(name); name != "" {
			names = append(names, name)
		}
	}
	return names
}

// applyFlags applies the flags that were given and checks their values.
func (o *options) applyFlags(cfg *runner.Config) error {
	if o.given("output") {
		if o.outputFormat == "none" {
			cfg.EnableTerminal = false
		} else if _, ok := terminal.ParseOutputMode(o.outputFormat); ok {
			cfg.OutputFormat = o.outputFormat
		} else {
			return fmt.Errorf("invalid --output %q (valid: table, simple, json, top, none)", o.outputFormat)
		}
	}
	if o.given("mode") {
		if _, ok := ebpf.ParseProbeMode(o.mode); !ok {
			return fmt.Errorf("invalid --mode %q (valid: auto, http, openssl, gnutls, nss, s2n, gotls)", o.mode)
		}
		cfg.Mode = o.mode
	}
	if o.given("library") {
		cfg.LibraryPath = o.libraryPath
	}
	if o.given("pid") {
		if o.pid <= 0 || o.pid > config.MaxPID {
			return fmt.Errorf("invalid --pid %d: it has to be a process ID (1 to %d)", o.pid, config.MaxPID)
		}
		cfg.TargetPID = uint32(o.pid)
	}
	if o.given("min-latency") {
		if _, err := ebpf.LatencyUs(o.minLatency); err != nil {
			return fmt.Errorf("invalid --min-latency: %w", err)
		}
		cfg.MinLatencyMs = o.minLatency
	}
	if o.given("watch") {
		names := watchedNames(o.watchProcs)
		if len(names) == 0 {
			// As with a variable that is not set. It must not end up as
			// every process.
			return fmt.Errorf("invalid --watch %q: it has no name in it (leave it out to report every process)",
				strings.Join(o.watchProcs, ","))
		}
		cfg.WatchProcesses = names
	}
	if o.given("perf-buffer-kb") {
		cfg.PerfBufferKB = o.perfBufferKB
	}
	if o.given("s3-endpoints") {
		cfg.S3Endpoints = o.s3Endpoints
	}
	if o.given("debug") {
		cfg.Debug = o.debug
	}

	if o.given("prometheus") {
		cfg.EnablePrometheus = o.prometheus
	}
	if o.given("port") {
		if o.port < 0 || o.port > math.MaxUint16 {
			return fmt.Errorf("invalid --port %d (valid: 0 to %d)", o.port, math.MaxUint16)
		}
		cfg.PrometheusPort = o.port
	}
	if o.given("host") {
		hosts, err := config.ParseHosts(o.host)
		if err != nil {
			return fmt.Errorf("invalid --host: %w", err)
		}
		cfg.PrometheusHosts = hosts
	}

	cfg.EnableLogging = !o.noLog
	if o.given("log-dir") {
		cfg.LogDir = cmp.Or(o.logDir, runner.DefaultConfig().LogDir)
	}
	if o.given("log-max-size") {
		if o.logMaxSizeMB < 1 || o.logMaxSizeMB > config.MaxLogSizeMB {
			return fmt.Errorf("invalid --log-max-size %d (valid: 1 to %d)", o.logMaxSizeMB, config.MaxLogSizeMB)
		}
		cfg.LogMaxSizeMB = o.logMaxSizeMB
	}

	if !cfg.EnableTerminal && !cfg.EnableLogging && !cfg.EnablePrometheus {
		return errors.New("nowhere to report requests to: --output none and --no-log need --prometheus")
	}
	return nil
}
