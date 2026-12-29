package runner

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/s3slower/s3slower/internal/config"
	"github.com/s3slower/s3slower/internal/ebpf"
	"github.com/s3slower/s3slower/internal/event"
	"github.com/s3slower/s3slower/internal/metrics"
	"github.com/s3slower/s3slower/internal/terminal"
)

// ownComm is the name of the process the test runs in, which is the one
// process there is sure to be for a target to match.
func ownComm(t *testing.T) string {
	t.Helper()
	name, err := os.ReadFile("/proc/self/comm")
	if err != nil {
		t.Skipf("needs /proc: %v", err)
	}
	return strings.TrimSpace(string(name))
}

// replaceFile saves a file as many editors do: a new one takes its place.
func replaceFile(t *testing.T, path, content string) {
	t.Helper()
	require.NoError(t, os.WriteFile(path+".new", []byte(content), 0o644))
	require.NoError(t, os.Rename(path+".new", path))
}

func targetsYAML(comm, team string) string {
	return fmt.Sprintf("targets:\n  - id: own\n    match: {type: comm, value: %q}\n    prom_labels: {team: %q}\n", comm, team)
}

// requestsByTeam returns s3slower_requests_total for each value of the label.
func requestsByTeam(t *testing.T, reg *prometheus.Registry) map[string]float64 {
	t.Helper()
	families, err := reg.Gather()
	assert.NoError(t, err) // require would end the goroutine of an Eventually
	teams := map[string]float64{}
	for _, f := range families {
		if f.GetName() != "s3slower_requests_total" {
			continue
		}
		for _, m := range f.Metric {
			for _, l := range m.Label {
				if l.GetName() == "team" {
					teams[l.GetValue()] += m.GetCounter().GetValue()
				}
			}
		}
	}
	return teams
}

// The labels of a process that keeps running follow the targets file, and
// --watch goes on selecting the same requests whatever is in it.
func TestTargetReloadReachesSamplesOfARunningProcess(t *testing.T) {
	comm := ownComm(t)
	path := filepath.Join(t.TempDir(), "targets.yaml")
	replaceFile(t, path, targetsYAML(comm, "a"))

	cfg := DefaultConfig()
	cfg.EnableLogging = false
	cfg.TargetsPath = path
	cfg.WatchProcesses = []string{"python3"}
	r, err := New(cfg)
	require.NoError(t, err)
	defer r.Close()
	r.extraLabelKeys = []string{"team"}
	r.metrics = metrics.New(nil, r.extraLabelKeys)
	reg := prometheus.NewRegistry()
	require.NoError(t, r.metrics.Register(reg))
	tracer, _, stop := startRunner(t, r)

	own := s3Request(time.Millisecond, "200 OK") // its thread is python3's
	own.PID = uint32(os.Getpid())
	other := s3Request(time.Millisecond, "200 OK")
	other.PID = 1 << 30
	copy(other.Comm[:], "not-watched")

	last := map[string]float64{}
	for _, step := range []struct{ content, team string }{
		{"", "a"},
		{targetsYAML(comm, "b"), "b"},
		{targetsYAML(comm+"-not", "b"), ""},
		{targetsYAML(comm, "c"), "c"},
		{"targets: []\n", ""},
	} {
		if step.content != "" {
			replaceFile(t, path, step.content)
		}
		require.Eventually(t, func() bool {
			tracer.InjectEvent(own)
			now := requestsByTeam(t, reg)
			return now[step.team] > last[step.team]
		}, 5*time.Second, 5*time.Millisecond, "no request was counted for team %q", step.team)

		// From here on it is this team's only.
		before := requestsByTeam(t, reg)
		for range 20 {
			tracer.InjectEvent(own)
			tracer.InjectEvent(other)
		}
		require.Eventually(t, func() bool {
			return requestsByTeam(t, reg)[step.team] >= before[step.team]+20
		}, 5*time.Second, time.Millisecond)
		last = requestsByTeam(t, reg)
		for team, n := range last {
			if team != step.team {
				assert.Equal(t, before[team], n, "a request went to team %q after the change to %q", team, step.team)
			}
		}
		assert.Equal(t, "watch-python3", r.Targets()[len(r.Targets())-1].ID, "--watch is not the file's to change")
	}

	total := 0.0
	for _, n := range last {
		total += n
	}
	require.NoError(t, stop())
	assert.Equal(t, uint64(total), countOfComm(t, reg, "boto3"), "only the watched client's requests are counted")
}

// countOfComm counts the requests of one client, and fails if there are any
// of another.
func countOfComm(t *testing.T, reg *prometheus.Registry, comm string) uint64 {
	t.Helper()
	families, err := reg.Gather()
	require.NoError(t, err)
	var n uint64
	for _, f := range families {
		if f.GetName() != "s3slower_requests_total" {
			continue
		}
		for _, m := range f.Metric {
			for _, l := range m.Label {
				if l.GetName() == "comm" {
					require.NotEqual(t, "not-watched", l.GetValue())
				}
			}
			n += uint64(m.GetCounter().GetValue())
		}
	}
	return n
}

// The first targets may come with a reload. The labels they bring cannot be
// added to metrics that are registered already, which is said once.
func TestFirstTargetsComeWithAReload(t *testing.T) {
	comm := ownComm(t)
	path := filepath.Join(t.TempDir(), "targets.yaml")
	replaceFile(t, path, "targets: []\n")
	cfg := DefaultConfig()
	cfg.EnableLogging = false
	cfg.TargetsPath = path
	r, err := New(cfg)
	require.NoError(t, err)
	defer r.Close()
	r.metrics = metrics.New(nil, nil)
	_, _, stop := startRunner(t, r)

	replaceFile(t, path, targetsYAML(comm, "a"))
	require.Eventually(t, func() bool { return r.targetWatcher.GetAttached()[os.Getpid()] }, 5*time.Second, 5*time.Millisecond)
	require.NoError(t, stop())

	targets := []config.TargetConfig{{ID: "x", MatchType: config.MatchTypeComm, MatchValue: "x",
		PromLabels: map[string]string{"site": "s", "le": "1"}}}
	stderr := captureStderr(t, func() {
		r.handleTargetsChange(targets)
		r.handleTargetsChange(targets)
	})
	assert.Equal(t, 1, strings.Count(stderr, `label "site" is new; restart`), stderr)
	assert.Equal(t, 1, strings.Count(stderr, `reserved label "le"`), stderr)
}

// A targets file with a mistake in it at the start does not cost the reloads:
// neither its own, once it is corrected, nor those of the config file.
func TestTargetsFileCorrectedAfterTheStart(t *testing.T) {
	dir := t.TempDir()
	targets, settings := filepath.Join(dir, "targets.yaml"), filepath.Join(dir, "s3slower.yaml")
	replaceFile(t, targets, "targets: [\n")
	writeConfig(t, settings, 100)
	cfg := DefaultConfig()
	cfg.EnableLogging = false
	cfg.ConfigPath, cfg.TargetsPath, cfg.MinLatencyMs = settings, targets, 100
	var r *Runner
	var err error
	stderr := captureStderr(t, func() { r, err = New(cfg) })
	require.NoError(t, err)
	defer r.Close()
	assert.Contains(t, stderr, "targets file: "+targets+": ")
	assert.NotContains(t, stderr, "config file")
	tracer, _, stop := startRunner(t, r)

	replaceFile(t, targets, targetsYAML(ownComm(t), "a"))
	writeConfig(t, settings, 250)
	require.Eventually(t, func() bool {
		return r.targetWatcher.GetAttached()[os.Getpid()] && tracer.MinLatency() == 250_000
	}, 5*time.Second, 5*time.Millisecond)
	require.NoError(t, stop())
}

// A target that has no labels takes away those of the one before.
func TestTargetWithoutLabelsReplacesOneWithLabels(t *testing.T) {
	r := &Runner{}
	r.onProcessAttach(7, "aws", &config.TargetConfig{PromLabels: map[string]string{"team": "a"}})
	require.Equal(t, "a", r.targetLabels[7]["team"])
	r.onProcessAttach(7, "aws", &config.TargetConfig{ID: "plain"})
	assert.Empty(t, r.targetLabels)
}

// --debug has to survive a reload that changed something else, just as
// --min-latency does, and an edit of debug has to reach the pipeline.
func TestDebugReload(t *testing.T) {
	fileCfg := config.DefaultConfig() // debug: false in the file
	r := &Runner{lastAppCfg: fileCfg}
	r.debug.Store(true) // --debug
	var err error
	r.pipeline, err = ebpf.NewPipelineWithMock(ebpf.PipelineConfig{Debug: true})
	require.NoError(t, err)

	edited := *fileCfg
	edited.MinLatencyMs = 5
	r.handleAppConfigChange(&edited)
	assert.True(t, r.debug.Load(), "unrelated edit")

	on := edited
	on.Debug = true
	r.handleAppConfigChange(&on)
	assert.True(t, r.debug.Load())

	off := edited
	r.handleAppConfigChange(&off)
	assert.False(t, r.debug.Load(), "debug edited")
	assert.False(t, r.pipeline.Debug())
}

// Events go on being reported while the settings change. This is for the race
// detector.
func TestSettingsChangeWhileEventsArrive(t *testing.T) {
	cfg := DefaultConfig()
	cfg.EnableLogging = false
	r, err := New(cfg)
	require.NoError(t, err)
	defer r.Close()

	captureStderr(t, func() {
		tracer, _, stop := startRunner(t, r)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			for i := range 100 {
				r.handleAppConfigChange(&config.AppConfig{Debug: i%2 == 0, MinLatencyMs: i % 3})
			}
		}()
		go func() {
			defer wg.Done()
			for range 100 {
				tracer.InjectEvent(s3Request(time.Second, "200 OK"))
				r.debugf("event")
				r.pipeline.Stats()
			}
		}()
		wg.Wait()
		require.NoError(t, stop())
	})
}

// A Run that is canceled before it has started returns, with everything it
// started taken down again.
func TestRunCanceledDuringStartup(t *testing.T) {
	cfg := DefaultConfig()
	cfg.EnableLogging = false
	cfg.WatchProcesses = []string{"aws"}
	r, err := New(cfg)
	require.NoError(t, err)
	tracer := ebpf.NewMockTracer()
	ctx, cancel := context.WithCancel(context.Background())
	r.newPipeline = func(cfg ebpf.PipelineConfig) (*ebpf.Pipeline, error) {
		cancel()
		return ebpf.NewPipelineWithTracer(tracer, ebpf.NewMockLibraryFinder(), cfg), nil
	}
	r.terminal = terminal.NewWriter(&syncBuffer{}, terminal.OutputModeJSON, 0)

	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return")
	}
	assert.False(t, tracer.IsLoaded())
	require.NoError(t, r.Close())
}

// A config file that is saved between being read for the settings and being
// watched is not one that nobody has seen.
func TestConfigSavedBeforeItWasWatched(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s3slower.yaml")
	writeConfig(t, path, 100)
	read, err := config.LoadAppConfig(path)
	require.NoError(t, err)
	writeConfig(t, path, 250)

	cfg := DefaultConfig()
	cfg.EnableLogging = false
	cfg.ConfigPath, cfg.FileSettings, cfg.MinLatencyMs = path, read, 100
	r, err := New(cfg)
	require.NoError(t, err)
	defer r.Close()
	tracer, _, stop := startRunner(t, r)
	require.Eventually(t, func() bool { return tracer.MinLatency() == 250_000 }, 5*time.Second, time.Millisecond)
	require.NoError(t, stop())
}

func TestNewRefusesUnknownNames(t *testing.T) {
	for _, change := range []func(*Config){
		func(c *Config) { c.Mode = "tls" },
		func(c *Config) { c.OutputFormat = "yaml" },
		func(c *Config) { c.MinLatencyMs = 1 << 63 },
	} {
		cfg := DefaultConfig()
		cfg.EnableLogging = false
		change(&cfg)
		_, err := New(cfg)
		assert.Error(t, err)
	}
	r, err := New(Config{}) // none given is no mistake
	require.NoError(t, err)
	require.NoError(t, r.Close())
}

// A reload says of each setting that it cannot apply.
func TestReloadNamesSettingsThatNeedARestart(t *testing.T) {
	for section, change := range map[string]func(*config.AppConfig){
		"prometheus":     func(c *config.AppConfig) { c.Prometheus.Port = 9001 },
		"file":           func(c *config.AppConfig) { c.File.MaxBackups++ },
		"screen":         func(c *config.AppConfig) { c.Screen.MaxURLLength++ },
		"perf_buffer_kb": func(c *config.AppConfig) { c.PerfBufferKB = 1024 },
		"pid":            func(c *config.AppConfig) { c.PID = 7 },
		"metrics":        func(c *config.AppConfig) { c.Metrics.Labels = []string{"bucket"} },
		"s3_endpoints":   func(c *config.AppConfig) { c.S3Endpoints = []string{"s3.example.com"} },
	} {
		r := &Runner{lastAppCfg: &config.AppConfig{}, terminal: terminal.NewWriter(io.Discard, terminal.OutputModeTable, 50)}
		edited := config.AppConfig{}
		change(&edited)
		stderr := captureStderr(t, func() { r.handleAppConfigChange(&edited) })
		assert.Equal(t, "warning: "+section+" settings changed in config file; restart s3slower to apply\n", stderr)
		assert.Empty(t, captureStderr(t, func() { r.handleAppConfigChange(&edited) }), "the same file again")
	}
}

// With --output none, as the service has it, a restart would not help.
func TestReloadOfScreenWithoutOutput(t *testing.T) {
	r := &Runner{lastAppCfg: &config.AppConfig{}}
	edited := config.AppConfig{Screen: config.ScreenConfig{MaxURLLength: 80}}
	stderr := captureStderr(t, func() { r.handleAppConfigChange(&edited) })
	assert.Equal(t, "warning: screen settings changed in config file; they do nothing with --output none\n", stderr)
}

// A setting that there is none of is named at the start, and when an edit
// brings another.
func TestUnknownSettingsAreNamed(t *testing.T) {
	const port, foo = "line 1: field port is not a setting", "line 2: field foo is not a setting"
	cfg := DefaultConfig()
	cfg.EnableLogging = false
	cfg.FileSettings = &config.AppConfig{Unknown: []string{port}}
	var r *Runner
	stderr := captureStderr(t, func() {
		var err error
		r, err = New(cfg)
		require.NoError(t, err)
	})
	defer r.Close()
	assert.Equal(t, "warning: config file: "+port+"\n", stderr)

	r.lastAppCfg = cfg.FileSettings
	same, more := *cfg.FileSettings, config.AppConfig{Unknown: []string{port, foo}}
	assert.Empty(t, captureStderr(t, func() { r.handleAppConfigChange(&same) }))
	assert.Contains(t, captureStderr(t, func() { r.handleAppConfigChange(&more) }), foo)
}

// The file was edited between the two times it is read.
func TestStartupNamesTheFilterInForce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s3slower.yaml")
	require.NoError(t, os.WriteFile(path, []byte("min_latency_ms: 100\n"), 0o644))
	first, err := config.LoadAppConfig(path)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, []byte("min_latency_ms: 5\n"), 0o644))

	cfg := DefaultConfig()
	cfg.EnableLogging = false
	cfg.ConfigPath, cfg.FileSettings, cfg.MinLatencyMs = path, first, 100
	stderr := captureStderr(t, func() {
		r, err := New(cfg)
		require.NoError(t, err)
		defer r.Close()
		tracer, _, stop := startRunner(t, r)
		require.NoError(t, stop())
		assert.Equal(t, uint64(5000), tracer.MinLatency())
	})
	assert.Contains(t, stderr, "Min latency: 5ms")
	assert.NotContains(t, stderr, "Min latency: 100ms")
}

// --config <(...) is a pipe. It has been read by now and is empty, which says
// nothing about the settings that were in it.
func TestConfigFromAPipe(t *testing.T) {
	read, write, err := os.Pipe()
	require.NoError(t, err)
	defer read.Close()
	require.NoError(t, write.Close())
	targets := filepath.Join(t.TempDir(), "targets.yaml")
	require.NoError(t, os.WriteFile(targets, []byte("targets: []\n"), 0o644))

	for _, targetsPath := range []string{"", targets} {
		cfg := DefaultConfig()
		cfg.EnableLogging = false
		cfg.ConfigPath, cfg.TargetsPath = fmt.Sprintf("/dev/fd/%d", read.Fd()), targetsPath
		cfg.FileSettings, cfg.MinLatencyMs = &config.AppConfig{MinLatencyMs: 7}, 7
		stderr := captureStderr(t, func() {
			r, err := New(cfg)
			require.NoError(t, err)
			defer r.Close()
			tracer, _, stop := startRunner(t, r)
			require.NoError(t, stop())
			assert.Equal(t, uint64(7000), tracer.MinLatency())
		})
		assert.NotContains(t, stderr, "warning")
	}
}

// Any user can start a program with a name like this.
func TestMessagesShowNamesAsText(t *testing.T) {
	const name = "x\x1b[2J\ny"
	stderr := captureStderr(t, func() {
		r := &Runner{}
		r.debug.Store(true)
		r.onProcessAttach(7, name, &config.TargetConfig{ID: "t"})
		_ = r.handleEvent(&event.S3Event{Method: "GET", Bucket: name, Endpoint: name, Operation: "GET_OBJECT", IsS3Traffic: true})
	})
	assert.Contains(t, stderr, `Detected S3 client: x\x1b[2J\ny (PID 7, target: t)`)
	assert.NotContains(t, stderr, "\x1b")
	assert.Equal(t, 3, strings.Count(stderr, "\n"), stderr)
}

// The file is being saved when it is read for the second time, and is empty at
// that moment. The settings that were read first stay.
func TestConfigFileEmptyWhenReadAgain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s3slower.yaml")
	require.NoError(t, os.WriteFile(path, nil, 0o644))
	cfg := DefaultConfig()
	cfg.EnableLogging = false
	cfg.ConfigPath, cfg.FileSettings, cfg.MinLatencyMs = path, &config.AppConfig{MinLatencyMs: 100}, 100
	stderr := captureStderr(t, func() {
		r, err := New(cfg)
		require.NoError(t, err)
		defer r.Close()
		tracer, _, stop := startRunner(t, r)
		assert.Equal(t, uint64(100_000), tracer.MinLatency())
		require.NoError(t, os.WriteFile(path, []byte("min_latency_ms: 7\n"), 0o644))
		require.Eventually(t, func() bool { return tracer.MinLatency() == 7000 }, 5*time.Second, 10*time.Millisecond)
		require.NoError(t, stop())
	})
	assert.NotContains(t, stderr, "Updated min latency to 0ms")
}
