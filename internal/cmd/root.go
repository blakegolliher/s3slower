// Package cmd provides the CLI commands for s3slower.
package cmd

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/s3slower/s3slower/internal/config"
	"github.com/s3slower/s3slower/internal/ebpf"
	"github.com/s3slower/s3slower/internal/runner"
)

// NewRootCommand creates the root command for s3slower.
func NewRootCommand(version, commit, buildDate string) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "s3slower",
		Short: "S3 latency tracer using eBPF",
		Long: `S3Slower is an eBPF-based monitoring tool that traces S3 client-side
latency without requiring SDK instrumentation. It monitors HTTP/S3 traffic
from any S3 client application and exports metrics via Prometheus or
displays them on the terminal.

Examples:
  # Run with terminal output
  s3slower run

  # Run with Prometheus exporter on port 9000
  s3slower run --prometheus --port 9000

  # Attach to specific process
  s3slower attach --pid 12345

  # Filter by minimum latency
  s3slower run --min-latency 100`,
		Version: version,
		// main prints the error; without this cobra prints it a second time.
		SilenceErrors: true,
	}

	// Add subcommands
	cmd.AddCommand(newRunCommand())
	cmd.AddCommand(newAttachCommand())
	cmd.AddCommand(newVersionCommand(version, commit, buildDate))

	return cmd
}

func newVersionCommand(version, commit, buildDate string) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print version information",
		Run: func(cmd *cobra.Command, args []string) {
			cmd.Printf("s3slower %s\n", version)
			cmd.Printf("  commit:  %s\n", commit)
			cmd.Printf("  built:   %s\n", buildDate)
		},
	}
}

func newRunCommand() *cobra.Command {
	var (
		configFile   string
		targetsFile  string
		prometheus   bool
		port         int
		host         string
		minLatency   uint64
		mode         string
		libraryPath  string
		watchProcs   []string
		logDir       string
		logMaxSizeMB int
		noLog        bool
		debug        bool
		outputFormat string
		perfBufferKB int
		s3Endpoints  []string
	)

	cmd := &cobra.Command{
		Use:   "run",
		Short: "Run s3slower tracer",
		Long: `Run the s3slower tracer in foreground mode.

By default, output is displayed on the terminal and logged to /var/log/s3slower/.
Use --prometheus to also start the Prometheus metrics exporter.

When running as a systemd service, the --prometheus flag should be used
to enable metrics collection.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			// The flags parsed, so a failure from here on is not a usage
			// mistake and the flag list would only bury the message.
			cmd.SilenceUsage = true

			cfg := runner.DefaultConfig()

			// Load config file if provided
			if configFile != "" {
				appCfg, err := config.LoadAppConfig(configFile)
				if err != nil {
					return fmt.Errorf("failed to load config: %w", err)
				}

				// Apply config file settings (can be overridden by CLI flags)
				if appCfg.MinLatencyMs > 0 {
					cfg.MinLatencyMs = uint64(appCfg.MinLatencyMs)
				}
				if appCfg.PID > 0 {
					cfg.TargetPID = uint32(appCfg.PID)
				}
				cfg.PerfBufferKB = appCfg.PerfBufferKB
				cfg.Debug = appCfg.Debug

				// Prometheus settings from config
				if appCfg.Prometheus.Port > 0 {
					cfg.PrometheusPort = appCfg.Prometheus.Port
					cfg.EnablePrometheus = true
				}
				if len(appCfg.Prometheus.Host) > 0 {
					cfg.PrometheusHosts = appCfg.Prometheus.Host
				}

				// Apply screen settings from config file
				cfg.TableFormat = appCfg.Screen.TableFormat
				cfg.MaxURLLength = appCfg.Screen.MaxURLLength

				// Apply file driver settings from config file.
				// samples_path encodes both the directory and the log file
				// basename (the extension is treated as the rotation suffix
				// and stripped). Empty / degenerate basenames fall back to
				// the default prefix "s3slower" set by the runner.
				if appCfg.File.SamplesPath != "" {
					cfg.LogDir = filepath.Dir(appCfg.File.SamplesPath)
					base := filepath.Base(appCfg.File.SamplesPath)
					if ext := filepath.Ext(base); ext != "" {
						base = strings.TrimSuffix(base, ext)
					}
					if base != "" && base != "." && base != "/" {
						cfg.LogPrefix = base
					}
				}
				if appCfg.File.MaxSizeMB > 0 {
					cfg.LogMaxSizeMB = appCfg.File.MaxSizeMB
				}
				if appCfg.File.MaxBackups > 0 {
					cfg.LogMaxBackups = appCfg.File.MaxBackups
				}

				// Optional Prometheus labels (bucket, endpoint) are off by
				// default to keep cardinality bounded; the operator opts
				// in via metrics.labels.
				cfg.MetricsOptionalLabels = appCfg.Metrics.Labels
				cfg.S3Endpoints = appCfg.S3Endpoints
			}

			// Apply CLI flags (override config file)
			if cmd.Flags().Changed("output") {
				switch outputFormat {
				case "table", "simple", "json", "top":
				default:
					return fmt.Errorf("invalid --output %q (valid: table, simple, json, top)", outputFormat)
				}
				cfg.OutputFormat = outputFormat
			}
			if cmd.Flags().Changed("mode") {
				if _, ok := ebpf.ParseProbeMode(mode); !ok {
					return fmt.Errorf("invalid --mode %q (valid: auto, http, openssl, gnutls, nss, s2n, gotls)", mode)
				}
				cfg.Mode = mode
			}
			if cmd.Flags().Changed("library") {
				cfg.LibraryPath = libraryPath
			}
			if cmd.Flags().Changed("min-latency") {
				cfg.MinLatencyMs = minLatency
			}
			if cmd.Flags().Changed("prometheus") {
				cfg.EnablePrometheus = prometheus
			}
			if cmd.Flags().Changed("port") {
				cfg.PrometheusPort = port
			}
			if cmd.Flags().Changed("host") {
				cfg.PrometheusHosts = config.SplitHosts(host)
			}
			if cmd.Flags().Changed("watch") {
				cfg.WatchProcesses = watchProcs
			}
			if cmd.Flags().Changed("debug") {
				cfg.Debug = debug
			}
			if cmd.Flags().Changed("perf-buffer-kb") {
				cfg.PerfBufferKB = perfBufferKB
			}
			if cmd.Flags().Changed("s3-endpoints") {
				cfg.S3Endpoints = s3Endpoints
			}

			// Logging settings
			if noLog {
				cfg.EnableLogging = false
			} else {
				cfg.EnableLogging = true
				if cmd.Flags().Changed("log-dir") {
					cfg.LogDir = logDir
				}
				if cmd.Flags().Changed("log-max-size") {
					cfg.LogMaxSizeMB = logMaxSizeMB
				}
			}

			// Set config paths for hot-reload
			cfg.ConfigPath = configFile
			cfg.TargetsPath = targetsFile

			return trace(context.Background(), cfg)
		},
	}

	cmd.Flags().StringVarP(&configFile, "config", "C", "", "Path to config file")
	cmd.Flags().StringVarP(&targetsFile, "targets", "T", "", "Path to targets file (hot-reloaded)")
	cmd.Flags().BoolVar(&prometheus, "prometheus", false, "Enable Prometheus exporter")
	cmd.Flags().IntVarP(&port, "port", "p", 9000, "Prometheus exporter port")
	cmd.Flags().StringVar(&host, "host", "::", "Address(es) to serve Prometheus metrics on, separated by commas")
	cmd.Flags().Uint64Var(&minLatency, "min-latency", 0, "Minimum latency in ms to report")
	cmd.Flags().StringVar(&mode, "mode", "auto", "Probe mode: auto, http, openssl, gnutls, nss, s2n, gotls")
	cmd.Flags().StringVar(&libraryPath, "library", "", "Path to TLS library or Go binary (for gotls/openssl/gnutls/nss/s2n modes)")
	cmd.Flags().StringSliceVar(&watchProcs, "watch", nil, "Only report these process names or client labels (e.g., python3,aws,boto3)")
	cmd.Flags().StringVar(&logDir, "log-dir", "/var/log/s3slower", "Log directory")
	cmd.Flags().IntVar(&logMaxSizeMB, "log-max-size", 100, "Max log size in MB before rotation")
	cmd.Flags().BoolVar(&noLog, "no-log", false, "Disable file logging")
	cmd.Flags().BoolVar(&debug, "debug", false, "Enable debug output")
	cmd.Flags().StringVar(&outputFormat, "output", "table", "Output format: table, simple, json, top (live per-operation summary)")
	cmd.Flags().IntVar(&perfBufferKB, "perf-buffer-kb", ebpf.DefaultPerfBufferKB,
		fmt.Sprintf("Per-CPU perf ring size in KiB (%d-%d, rounded up to a power of two); "+
			"raise it if events are being lost", ebpf.MinPerfBufferKB, ebpf.MaxPerfBufferKB))
	cmd.Flags().StringSliceVar(&s3Endpoints, "s3-endpoints", nil,
		"S3 endpoints that are also reached as <bucket>.<endpoint> (e.g., s3.example.com); AWS needs none")

	return cmd
}

func newAttachCommand() *cobra.Command {
	var (
		pid        int
		mode       string
		minLatency uint64
		logDir     string
		noLog      bool
		perfBufKB  int
		endpoints  []string
	)

	cmd := &cobra.Command{
		Use:   "attach",
		Short: "Attach to a specific process",
		Long: `Attach the tracer to a specific process by PID.

This is useful for debugging or monitoring a single application.
The tracer will automatically detect the TLS library used.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if pid <= 0 || pid > config.MaxPID {
				return fmt.Errorf("--pid is required and must be a process ID (1 to %d)", config.MaxPID)
			}
			cmd.SilenceUsage = true

			cfg := runner.DefaultConfig()
			if _, ok := ebpf.ParseProbeMode(mode); !ok {
				return fmt.Errorf("invalid --mode %q (valid: auto, http, openssl, gnutls, nss, s2n, gotls)", mode)
			}
			cfg.Mode = mode
			cfg.TargetPID = uint32(pid)
			cfg.MinLatencyMs = minLatency
			cfg.EnablePrometheus = false
			cfg.PerfBufferKB = perfBufKB
			cfg.S3Endpoints = endpoints

			if noLog {
				cfg.EnableLogging = false
			} else if logDir != "" {
				cfg.LogDir = logDir
			}

			return trace(context.Background(), cfg)
		},
	}

	cmd.Flags().IntVar(&pid, "pid", 0, "Process ID to attach to")
	cmd.Flags().StringVar(&mode, "mode", "auto", "Probe mode: auto, openssl, gnutls, nss, s2n, gotls, http")
	cmd.Flags().Uint64Var(&minLatency, "min-latency", 0, "Minimum latency in ms to report")
	cmd.Flags().StringVar(&logDir, "log-dir", "/var/log/s3slower", "Log directory")
	cmd.Flags().BoolVar(&noLog, "no-log", false, "Disable file logging")
	cmd.Flags().IntVar(&perfBufKB, "perf-buffer-kb", ebpf.DefaultPerfBufferKB,
		fmt.Sprintf("Per-CPU perf ring size in KiB (%d-%d, rounded up to a power of two)", ebpf.MinPerfBufferKB, ebpf.MaxPerfBufferKB))
	cmd.Flags().StringSliceVar(&endpoints, "s3-endpoints", nil,
		"S3 endpoints that are also reached as <bucket>.<endpoint> (e.g., s3.example.com); AWS needs none")

	return cmd
}

// trace runs the tracer until it is interrupted or fails.
func trace(ctx context.Context, cfg runner.Config) (err error) {
	r, err := runner.New(cfg)
	if err != nil {
		return fmt.Errorf("failed to create runner: %w", err)
	}
	defer func() { err = errors.Join(err, r.Close()) }()
	return r.Run(ctx)
}
