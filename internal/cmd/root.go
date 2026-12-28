// Package cmd provides the CLI commands for s3slower.
package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/s3slower/s3slower/internal/config"
	"github.com/s3slower/s3slower/internal/runner"
)

// traceFunc runs the tracer until it is interrupted or fails.
type traceFunc func(ctx context.Context, cfg runner.Config) error

// NewRootCommand creates the root command for s3slower.
func NewRootCommand(version, commit, buildDate string) *cobra.Command {
	return newRootCommand(trace, version, commit, buildDate)
}

// newRootCommand is NewRootCommand with the function that run and attach end
// in, which tests replace.
func newRootCommand(trace traceFunc, version, commit, buildDate string) *cobra.Command {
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
	cmd.AddCommand(newRunCommand(trace))
	cmd.AddCommand(newAttachCommand(trace))
	cmd.AddCommand(newVersionCommand(version, commit, buildDate))

	return cmd
}

func newVersionCommand(version, commit, buildDate string) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print version information",
		Args:  cobra.NoArgs,
		Run: func(cmd *cobra.Command, args []string) {
			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "s3slower %s\n", version)
			fmt.Fprintf(out, "  commit:  %s\n", commit)
			fmt.Fprintf(out, "  built:   %s\n", buildDate)
		},
	}
}

func newRunCommand(trace traceFunc) *cobra.Command {
	var opts options
	cmd := &cobra.Command{
		Use:   "run",
		Short: "Run s3slower tracer",
		Long: `Run the s3slower tracer in foreground mode.

By default, output is displayed on the terminal and logged to /var/log/s3slower/.
Use --prometheus to also start the Prometheus metrics exporter.

When running as a systemd service, the --prometheus flag should be used
to enable metrics collection.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			// The flags parsed, so a failure from here on is not a usage
			// mistake and the flag list would only bury the message.
			cmd.SilenceUsage = true

			var file *config.AppConfig
			if opts.configFile != "" {
				var err error
				if file, err = config.LoadAppConfig(opts.configFile); err != nil {
					return fmt.Errorf("config file: %w", err)
				}
			}
			cfg, err := opts.resolve(file)
			if err != nil {
				return err
			}
			if !cfg.EnablePrometheus && (opts.given("port") || opts.given("host")) {
				cmd.PrintErrln("warning: --port and --host do nothing without --prometheus")
			}
			return trace(cmd.Context(), cfg)
		},
	}
	opts.addTracingFlags(cmd)
	opts.addRunFlags(cmd)
	return cmd
}

func newAttachCommand(trace traceFunc) *cobra.Command {
	var opts options
	cmd := &cobra.Command{
		Use:   "attach",
		Short: "Attach to a specific process",
		Long: `Attach the tracer to a specific process by PID.

This is useful for debugging or monitoring a single application.
The tracer will automatically detect the TLS library used.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if !cmd.Flags().Changed("pid") {
				return errors.New("--pid is required")
			}
			cmd.SilenceUsage = true

			cfg, err := opts.resolve(nil)
			if err != nil {
				return err
			}
			return trace(cmd.Context(), cfg)
		},
	}
	opts.addTracingFlags(cmd)
	opts.addAttachFlags(cmd)
	return cmd
}

// trace runs the tracer until it is interrupted or fails.
func trace(ctx context.Context, cfg runner.Config) error {
	return untilInterrupted(ctx, endWait, func(ctx context.Context) (err error) {
		r, err := runner.New(cfg)
		if err != nil {
			return fmt.Errorf("failed to create runner: %w", err)
		}
		defer func() { err = errors.Join(err, r.Close()) }()
		return r.Run(ctx)
	})
}

// endWait is how long s3slower has to end in order once it is told to. The
// kernel takes about 40 ms to remove a probe, so with many Go programs being
// traced (18 s for 40 of them) nothing is wrong when it takes long. It is less
// than systemd waits (TimeoutStopSec in the unit).
const endWait = time.Minute

// sameSignal is for how long after a signal another is taken for the same one.
// timeout(1), for example, sends it to the process and to the group it is in.
const sameSignal = 500 * time.Millisecond

// untilInterrupted runs f with a context that SIGINT and SIGTERM end. After
// one of them the process has at most wait left, and a second ends it at once.
//
// There is nothing gentler for a terminal that takes no output (stopped with
// Ctrl-S, or a pipe nobody reads): a write to it cannot be called off, and the
// one that is stuck may be any that s3slower makes, a request's line or a
// message, here or on the way out. The kernel takes the probes away with the
// process, and what the request log was given is in its file.
func untilInterrupted(ctx context.Context, wait time.Duration, f func(context.Context) error) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	ended := make(chan struct{})
	defer close(ended)

	// They are not left to what the system does with them: SIGINT is ignored
	// in what a script has started in the background.
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		select {
		case <-ended:
			signal.Stop(signals)
			return
		case <-signals:
		}
		told := time.Now()
		cancel()
		timeUp := time.After(wait)
		for {
			select {
			case <-signals:
				if time.Since(told) > sameSignal {
					os.Exit(1)
				}
			case <-timeUp:
				go fmt.Fprintf(os.Stderr, "s3slower could not end in order in %v\n", wait)
				time.Sleep(100 * time.Millisecond) // standard error may be stuck, too
				os.Exit(1)
			}
		}
	}()
	return f(ctx)
}
