package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNewConfigWatcher(t *testing.T) {
	// Create temp directory
	tempDir := t.TempDir()

	// Create a config file
	configPath := filepath.Join(tempDir, "s3slower.yaml")
	configContent := `
interval: 5
min_latency_ms: 100
debug: true
prometheus:
  prom_exporter_host: "0.0.0.0"
  prom_exporter_port: 9000
`
	if err := os.WriteFile(configPath, []byte(configContent), 0644); err != nil {
		t.Fatalf("Failed to write config file: %v", err)
	}

	// Create a targets file
	targetsPath := filepath.Join(tempDir, "targets.yaml")
	targetsContent := `
targets:
  - id: mc
    match:
      type: comm
      value: mc
    mode: openssl
`
	if err := os.WriteFile(targetsPath, []byte(targetsContent), 0644); err != nil {
		t.Fatalf("Failed to write targets file: %v", err)
	}

	// Create watcher
	cw, err := NewConfigWatcher(configPath, targetsPath)
	if err != nil {
		t.Fatalf("Failed to create config watcher: %v", err)
	}
	cw.Start()
	defer cw.Stop()

	// Check initial config
	cfg := cw.AppConfig()
	if cfg == nil {
		t.Fatal("Expected app config, got nil")
	}
	if cfg.MinLatencyMs != 100 {
		t.Errorf("Expected MinLatencyMs=100, got %d", cfg.MinLatencyMs)
	}
	if cfg.Debug != true {
		t.Error("Expected Debug=true")
	}

	// Check initial targets
	targets := cw.Targets()
	if len(targets) != 1 {
		t.Fatalf("Expected 1 target, got %d", len(targets))
	}
	if targets[0].ID != "mc" {
		t.Errorf("Expected target ID 'mc', got '%s'", targets[0].ID)
	}
}

// startWatcher watches the given files and returns what the callbacks get.
func startWatcher(t *testing.T, configPath, targetsPath string) (*ConfigWatcher, <-chan *AppConfig, <-chan []TargetConfig) {
	t.Helper()
	cw, err := NewConfigWatcher(configPath, targetsPath)
	if err != nil {
		t.Fatalf("NewConfigWatcher: %v", err)
	}
	if err := cw.WatchError(); err != nil {
		t.Fatalf("not watching: %v", err)
	}
	configs, targets := make(chan *AppConfig, 100), make(chan []TargetConfig, 100)
	cw.OnAppConfigChange(func(c *AppConfig) { configs <- c })
	cw.OnTargetsChange(func(ts []TargetConfig) { targets <- ts })
	cw.Start()
	t.Cleanup(cw.Stop)
	return cw, configs, targets
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
}

// next returns the next value a callback got.
func next[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(5 * time.Second):
		t.Fatal("no reload")
		panic("unreachable")
	}
}

// none checks that no callback is made for a change that has settled.
func none[T any](t *testing.T, ch <-chan T) {
	t.Helper()
	select {
	case v := <-ch:
		t.Fatalf("unexpected reload: %+v", v)
	case <-time.After(3 * settleTime):
	}
}

// The first value a callback gets for a save is that of the saved file. It
// used to be, now and then, that of the file while it was empty.
func TestConfigWatcher_ReloadOnChange(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s3slower.yaml")
	writeFile(t, path, "min_latency_ms: 100\n")
	cw, configs, _ := startWatcher(t, path, "")

	writeFile(t, path, "min_latency_ms: 200\n")
	if got := next(t, configs).MinLatencyMs; got != 200 {
		t.Errorf("Expected MinLatencyMs=200, got %d", got)
	}
	if got := cw.AppConfig().MinLatencyMs; got != 200 {
		t.Errorf("AppConfig has MinLatencyMs=%d", got)
	}

	writeFile(t, path, "min_latency_ms: 0\n")
	if got := next(t, configs).MinLatencyMs; got != 0 {
		t.Errorf("an explicit 0 gave %d", got)
	}
}

func TestConfigWatcher_TargetsReload(t *testing.T) {
	const one = "targets:\n  - id: mc\n    match: {type: comm, value: mc}\n    mode: openssl\n"
	const two = one + "  - id: warp\n    match: {type: comm, value: warp}\n"
	path := filepath.Join(t.TempDir(), "targets.yaml")
	writeFile(t, path, one)
	_, _, targets := startWatcher(t, "", path)

	writeFile(t, path, two)
	if got := next(t, targets); len(got) != 2 {
		t.Errorf("Expected 2 targets, got %d", len(got))
	}
	writeFile(t, path, "targets: []\n")
	if got := next(t, targets); len(got) != 0 {
		t.Errorf("targets: [] gave %d targets", len(got))
	}
}

// The ways a save looks from outside: in parts, and as a new file that takes
// the old one's place.
func TestConfigWatcher_WaysOfSaving(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "s3slower.yaml")
	writeFile(t, path, "min_latency_ms: 100\n")
	_, configs, _ := startWatcher(t, path, "")

	t.Run("in_parts", func(t *testing.T) {
		f, err := os.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		// Valid YAML at every step, and wrong at every one but the last.
		for _, part := range []string{"min_latency_ms: 3", "0", "0\n", "debug: true\n"} {
			if _, err := f.WriteString(part); err != nil {
				t.Fatal(err)
			}
			time.Sleep(settleTime / 5)
		}
		f.Close()
		if got := next(t, configs); got.MinLatencyMs != 300 || !got.Debug {
			t.Errorf("first reload got %d, %v", got.MinLatencyMs, got.Debug)
		}
		none(t, configs)
	})

	t.Run("replaced", func(t *testing.T) {
		other := filepath.Join(dir, ".s3slower.yaml.swp")
		writeFile(t, other, "min_latency_ms: 400\n")
		if err := os.Rename(other, path); err != nil {
			t.Fatal(err)
		}
		if got := next(t, configs).MinLatencyMs; got != 400 {
			t.Errorf("got %d", got)
		}
		writeFile(t, path, "min_latency_ms: 500\n")
		if got := next(t, configs).MinLatencyMs; got != 500 {
			t.Errorf("a change of the new file gave %d", got)
		}
	})
}

// A file that cannot be used leaves the settings alone, and nobody is called.
func TestConfigWatcher_UnusableFileIsIgnored(t *testing.T) {
	dir := t.TempDir()
	config, targets := filepath.Join(dir, "s3slower.yaml"), filepath.Join(dir, "targets.yaml")
	writeFile(t, config, "min_latency_ms: 100\n")
	writeFile(t, targets, "targets:\n  - id: mc\n    match: {type: comm, value: mc}\n")
	cw, _, _ := startWatcher(t, config, targets)
	cw.OnAppConfigChange(func(*AppConfig) { t.Error("app config callback") })
	cw.OnTargetsChange(func([]TargetConfig) { t.Error("targets callback") })

	for _, content := range []string{"", "\n \n", "# only a comment\n", "---\n", "{{{invalid yaml"} {
		writeFile(t, config, content)
		writeFile(t, targets, content)
		cw.reloadAppConfig()
		cw.reloadTargets()
		if got := cw.AppConfig().MinLatencyMs; got != 100 {
			t.Errorf("%q changed min_latency_ms to %d", content, got)
		}
		if got := len(cw.Targets()); got != 1 {
			t.Errorf("%q left %d targets", content, got)
		}
	}
}

func TestConfigWatcher_ExplicitReset(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s3slower.yaml")
	writeFile(t, path, "min_latency_ms: 100\ndebug: true\n")
	cw, configs, _ := startWatcher(t, path, "")
	writeFile(t, path, "{}\n")
	next(t, configs)
	if got := cw.AppConfig(); got.MinLatencyMs != 0 || got.Debug {
		t.Errorf("{} left %+v", got)
	}
}

// A change made after the files were read and before Start is not lost.
func TestConfigWatcher_ChangeBeforeStart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s3slower.yaml")
	writeFile(t, path, "min_latency_ms: 100\n")
	cw, err := NewConfigWatcher(path, "")
	if err != nil {
		t.Fatal(err)
	}
	defer cw.Stop()
	configs := make(chan *AppConfig, 10)
	cw.OnAppConfigChange(func(c *AppConfig) { configs <- c })
	writeFile(t, path, "min_latency_ms: 200\n")
	cw.Start()
	if got := next(t, configs).MinLatencyMs; got != 200 {
		t.Errorf("got %d", got)
	}
}

// A file that can be read and not watched still counts. Its directory here can
// be passed through and not listed, which is what a watch needs.
func TestConfigWatcher_UnwatchableDirectory(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root may watch any directory")
	}
	dir := filepath.Join(t.TempDir(), "private")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "targets.yaml")
	writeFile(t, path, "targets:\n  - id: mc\n    match: {type: comm, value: mc}\n")
	if err := os.Chmod(dir, 0100); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(dir, 0700) })

	cw, err := NewConfigWatcher("", path)
	if err != nil {
		t.Fatalf("the targets were readable: %v", err)
	}
	defer cw.Stop()
	if len(cw.Targets()) != 1 {
		t.Errorf("got %d targets", len(cw.Targets()))
	}
	if err := cw.WatchError(); err == nil || !strings.Contains(err.Error(), dir) {
		t.Errorf("WatchError() = %v, want one that names %s", err, dir)
	}
	cw.Start()
}

func TestNewConfigWatcher_NoConfigPath(t *testing.T) {
	// Should work with empty paths
	cw, err := NewConfigWatcher("", "")
	if err != nil {
		t.Fatalf("Failed to create config watcher with empty paths: %v", err)
	}
	defer cw.Stop()

	// Should return nil config
	if cw.AppConfig() != nil {
		t.Error("Expected nil app config for empty path")
	}

	// Should return nil targets
	if cw.Targets() != nil {
		t.Error("Expected nil targets for empty path")
	}
}

func TestNewConfigWatcher_InvalidConfigPath(t *testing.T) {
	// Should fail with non-existent config file
	_, err := NewConfigWatcher("/nonexistent/path/config.yaml", "")
	if err == nil {
		t.Error("Expected error for non-existent config file")
	}
}

// Shutdown reaches Stop twice (once from Run, once from Close), and Close can
// run on a watcher that was never started. Neither may panic or hang.
func TestConfigWatcherStopIsIdempotent(t *testing.T) {
	newWatcher := func(t *testing.T) *ConfigWatcher {
		configPath := filepath.Join(t.TempDir(), "s3slower.yaml")
		if err := os.WriteFile(configPath, []byte("min_latency_ms: 1\n"), 0644); err != nil {
			t.Fatalf("Failed to write config file: %v", err)
		}
		cw, err := NewConfigWatcher(configPath, "")
		if err != nil {
			t.Fatalf("NewConfigWatcher: %v", err)
		}
		return cw
	}
	stopTwice := func(t *testing.T, cw *ConfigWatcher) {
		done := make(chan struct{})
		go func() {
			defer close(done)
			cw.Stop()
			cw.Stop()
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("Stop did not return")
		}
	}

	t.Run("after_start", func(t *testing.T) {
		cw := newWatcher(t)
		cw.Start()
		stopTwice(t, cw)
	})

	t.Run("never_started", func(t *testing.T) {
		stopTwice(t, newWatcher(t))
	})
}
