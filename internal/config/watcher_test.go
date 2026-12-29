package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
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
	case <-time.After(3 * lookInterval):
	}
}

// The first value a callback gets for a save is that of the saved file. It
// used to be, now and then, that of the file while it was empty.
func TestConfigWatcher_ReloadOnChange(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
			time.Sleep(lookInterval / 5)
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
	t.Parallel()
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
		cw.reloadAppConfig(look(config))
		cw.reloadTargets(look(targets))
		if got := cw.AppConfig().MinLatencyMs; got != 100 {
			t.Errorf("%q changed min_latency_ms to %d", content, got)
		}
		if got := len(cw.Targets()); got != 1 {
			t.Errorf("%q left %d targets", content, got)
		}
	}
}

func TestConfigWatcher_ExplicitReset(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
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

// The two files can be in one directory that is spelled in two ways.
func TestConfigWatcher_OneDirectoryTwoPaths(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	targetsPath := filepath.Join(dir, "targets.yaml")
	writeFile(t, "s3slower.yaml", "min_latency_ms: 100\n")
	writeFile(t, targetsPath, "targets: []\n")
	_, configs, targets := startWatcher(t, "s3slower.yaml", targetsPath)
	writeFile(t, targetsPath, "targets:\n  - id: mc\n    match: {type: comm, value: mc}\n")
	if got := next(t, targets); len(got) != 1 {
		t.Errorf("got %d targets", len(got))
	}
	writeFile(t, "s3slower.yaml", "min_latency_ms: 200\n")
	if got := next(t, configs).MinLatencyMs; got != 200 {
		t.Errorf("got %d", got)
	}
}

// What is at a path can change without an event for its name.
func TestConfigWatcher_ChangeBehindThePath(t *testing.T) {
	t.Parallel()
	must := func(t *testing.T, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	version := func(t *testing.T, dir string, ms string) {
		must(t, os.Mkdir(dir, 0755))
		writeFile(t, filepath.Join(dir, "s3slower.yaml"), "min_latency_ms: "+ms+"\n")
	}
	for name, setUp := range map[string]func(t *testing.T, dir string) (path string, change func()){
		// Kubernetes puts the next version of a ConfigMap beside the last
		// and then turns one link around.
		"config_map": func(t *testing.T, dir string) (string, func()) {
			version(t, filepath.Join(dir, "..1"), "100")
			must(t, os.Symlink("..1", filepath.Join(dir, "..data")))
			path := filepath.Join(dir, "s3slower.yaml")
			must(t, os.Symlink("..data/s3slower.yaml", path))
			return path, func() {
				version(t, filepath.Join(dir, "..2"), "200")
				must(t, os.Symlink("..2", filepath.Join(dir, "..data_tmp")))
				must(t, os.Rename(filepath.Join(dir, "..data_tmp"), filepath.Join(dir, "..data")))
			}
		},
		"link_to_a_file_elsewhere": func(t *testing.T, dir string) (string, func()) {
			real := filepath.Join(t.TempDir(), "real.yaml")
			writeFile(t, real, "min_latency_ms: 100\n")
			path := filepath.Join(dir, "s3slower.yaml")
			must(t, os.Symlink(real, path))
			return path, func() { writeFile(t, real, "min_latency_ms: 200\n") }
		},
		"directory_replaced": func(t *testing.T, dir string) (string, func()) {
			etc := filepath.Join(dir, "etc")
			version(t, etc, "100")
			return filepath.Join(etc, "s3slower.yaml"), func() {
				must(t, os.Rename(etc, etc+".old"))
				version(t, etc, "200")
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			path, change := setUp(t, t.TempDir())
			_, configs, _ := startWatcher(t, path, "")
			change()
			if got := next(t, configs).MinLatencyMs; got != 200 {
				t.Errorf("got %d", got)
			}
			none(t, configs)
		})
	}
}

// A file that is never left alone is still read now and then.
func TestConfigWatcher_ConstantSaving(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "s3slower.yaml")
	writeFile(t, path, "min_latency_ms: 0\n")
	_, configs, _ := startWatcher(t, path, "")
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		for i := 1; ; i++ {
			next := path + ".new"
			os.WriteFile(next, []byte(fmt.Sprintf("min_latency_ms: %d\n", i)), 0644)
			os.Rename(next, path)
			select {
			case <-stop:
				return
			case <-time.After(lookInterval / 5):
			}
		}
	}()
	defer func() { close(stop); <-stopped }()
	if got := next(t, configs).MinLatencyMs; got == 0 {
		t.Error("got the old settings")
	}
}

// A file that is not usable at the start does not keep the other from being
// used, and is itself used once it has been corrected.
func TestConfigWatcher_CorrectedAfterTheStart(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	configPath, targetsPath := filepath.Join(dir, "s3slower.yaml"), filepath.Join(dir, "targets.yaml")
	writeFile(t, configPath, "min_latency_ms: 100\n")
	writeFile(t, targetsPath, "{{{invalid yaml")
	cw, err := NewConfigWatcher(configPath, targetsPath)
	if err == nil || !strings.Contains(err.Error(), targetsPath) {
		t.Fatalf("got %v, want an error that names %s", err, targetsPath)
	}
	defer cw.Stop()
	if got := cw.AppConfig(); got == nil || got.MinLatencyMs != 100 {
		t.Errorf("the other file gave %+v", got)
	}
	targets := make(chan []TargetConfig, 10)
	cw.OnTargetsChange(func(ts []TargetConfig) { targets <- ts })
	cw.Start()
	none(t, targets)
	writeFile(t, targetsPath, "targets:\n  - id: mc\n    match: {type: comm, value: mc}\n")
	if got := next(t, targets); len(got) != 1 {
		t.Errorf("got %d targets", len(got))
	}
}

// A file that is removed leaves the settings in force, and is read again when
// it comes back, be it as it was.
func TestConfigWatcher_FileGoneForAWhile(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "s3slower.yaml")
	writeFile(t, path, "min_latency_ms: 100\n")
	cw, configs, _ := startWatcher(t, path, "")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	none(t, configs)
	if got := cw.AppConfig().MinLatencyMs; got != 100 {
		t.Errorf("got %d", got)
	}
	writeFile(t, path, "min_latency_ms: 100\n")
	next(t, configs)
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

// A file that is empty at the start is no error. It says nothing about the
// settings, which the caller may have read before it was emptied.
func TestNewConfigWatcher_EmptyFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s3slower.yaml")
	writeFile(t, path, "# nothing yet\n")
	cw, err := NewConfigWatcher(path, "")
	if err != nil {
		t.Fatal(err)
	}
	defer cw.Stop()
	if got := cw.AppConfig(); got != nil {
		t.Errorf("got %+v", got)
	}
}

// What takes the place of a watched file need not be a file. Opening a pipe
// waits for somebody to write to it, and Stop then waited with it.
func TestConfigWatcher_PipeInPlaceOfTheFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	config, targets := filepath.Join(dir, "s3slower.yaml"), filepath.Join(dir, "targets.yaml")
	writeFile(t, config, "min_latency_ms: 5\n")
	writeFile(t, targets, oneTarget)
	cw, configs, lists := startWatcher(t, config, targets)

	for _, path := range []string{config, targets} {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Mkfifo(path, 0o600); err != nil {
			t.Fatal(err)
		}
		// Opening the end to write to fails while nobody reads.
		for end := time.Now().Add(4 * lookInterval); time.Now().Before(end); time.Sleep(time.Millisecond) {
			if w, err := os.OpenFile(path, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
				w.Close()
				t.Fatalf("the watcher has opened the pipe at %s", path)
			}
		}
	}
	if got := cw.AppConfig().MinLatencyMs; got != 5 {
		t.Errorf("min_latency_ms is %d", got)
	}
	if got := len(cw.Targets()); got != 1 {
		t.Errorf("%d targets", got)
	}

	// Files again.
	for _, path := range []string{config, targets} {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	writeFile(t, config, "min_latency_ms: 6\n")
	writeFile(t, targets, "targets: []\n")
	if got := next(t, configs).MinLatencyMs; got != 6 {
		t.Errorf("min_latency_ms is %d", got)
	}
	if got := next(t, lists); len(got) != 0 {
		t.Errorf("%d targets", len(got))
	}
}

// A start does not wait for a pipe either.
func TestNewConfigWatcher_Pipe(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s3slower.yaml")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	failed := make(chan error, 1)
	go func() {
		_, err := NewConfigWatcher(path, path)
		failed <- err
	}()
	select {
	case err := <-failed:
		if err == nil || strings.Count(err.Error(), path) != 2 {
			t.Errorf("got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("still waiting")
	}
}

// What was looked at is what is used. The file may be another one a moment
// later, and that is then the next change.
func TestConfigWatcher_UsesWhatItLookedAt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "both.yaml")
	writeFile(t, path, "min_latency_ms: 1\n"+oneTarget)
	cw, err := NewConfigWatcher(path, path)
	if err != nil {
		t.Fatal(err)
	}
	defer cw.Stop()
	writeFile(t, path, "min_latency_ms: 2\ntargets: []\n")
	seen := look(path)
	writeFile(t, path, "min_latency_ms: 3\n"+oneTarget)
	cw.reloadAppConfig(seen)
	cw.reloadTargets(seen)
	if got := cw.AppConfig().MinLatencyMs; got != 2 {
		t.Errorf("min_latency_ms is %d, not that of the version that was seen", got)
	}
	if got := len(cw.Targets()); got != 0 {
		t.Errorf("%d targets, not those of the version that was seen", got)
	}
}

const oneTarget = "targets:\n  - id: mc\n    match: {type: comm, value: mc}\n"

// "targets:" with nothing after it is what a list looks like while it is
// written. Only one that says it is empty clears the list.
func TestConfigWatcher_TargetsWithoutAList(t *testing.T) {
	t.Parallel()
	for name, content := range map[string]string{
		"nothing": "targets:\n", "null": "targets: null\n", "tilde": "targets: ~\n",
		"comments": "targets:\n  # - id: mc\n", "no_file_to_speak_of": "\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "targets.yaml")
			writeFile(t, path, oneTarget)
			cw, _, targets := startWatcher(t, "", path)
			writeFile(t, path, content)
			none(t, targets)
			if got := len(cw.Targets()); got != 1 {
				t.Errorf("%d targets", got)
			}
			writeFile(t, path, oneTarget+"  - id: aws\n    match: {type: comm, value: aws}\n")
			if got := len(next(t, targets)); got != 2 {
				t.Errorf("%d targets after the next save", got)
			}
			writeFile(t, path, "targets: []\n")
			if got := len(next(t, targets)); got != 0 {
				t.Errorf("%d targets after they were cleared", got)
			}

			// At a start there is nothing to keep, and nothing wrong.
			writeFile(t, path, content)
			cw, err := NewConfigWatcher("", path)
			if err != nil || len(cw.Targets()) != 0 {
				t.Errorf("at a start: %v, %d targets", err, len(cw.Targets()))
			}
			cw.Stop()
		})
	}
}

// A setting that is refused leaves those in force that were, all of them.
func TestConfigWatcher_FractionIsRefused(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "s3slower.yaml")
	writeFile(t, path, "pid: 42\nmin_latency_ms: 100\n")
	cw, configs, _ := startWatcher(t, path, "")
	writeFile(t, path, "pid: 0.5\nmin_latency_ms: 7\n")
	none(t, configs)
	if got := cw.AppConfig(); got.PID != 42 || got.MinLatencyMs != 100 {
		t.Errorf("pid %d, min_latency_ms %d", got.PID, got.MinLatencyMs)
	}
	writeFile(t, path, "pid: 42\nmin_latency_ms: 7\n")
	if got := next(t, configs).MinLatencyMs; got != 7 {
		t.Errorf("min_latency_ms is %d after the next save", got)
	}
}
