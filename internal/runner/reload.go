package runner

import (
	"fmt"
	"os"
	"reflect"
	"slices"

	"github.com/s3slower/s3slower/internal/config"
	"github.com/s3slower/s3slower/internal/ebpf"
	"github.com/s3slower/s3slower/internal/metrics"
)

// handleAppConfigChange is called when the app config file changes.
// Only min_latency_ms and debug take effect at runtime; everything else is
// wired up once at startup, so a change of it gets an explicit "restart
// required" warning instead of silence. A new setting needs one, too.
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

	if prev == nil || !slices.Equal(prev.Unknown, cfg.Unknown) {
		warnUnknownSettings(cfg)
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
			if r.terminal == nil {
				fmt.Fprintln(os.Stderr, "warning: screen settings changed in config file; they do nothing with --output none")
			} else {
				warnStatic("screen")
			}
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

func warnUnknownSettings(cfg *config.AppConfig) {
	for _, what := range cfg.Unknown {
		fmt.Fprintf(os.Stderr, "warning: config file: %s\n", what)
	}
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
