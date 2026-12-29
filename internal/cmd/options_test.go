package cmd

import (
	"bytes"
	"context"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/s3slower/s3slower/internal/ebpf"
	"github.com/s3slower/s3slower/internal/runner"
)

// execute runs the command line with the tracer replaced, and returns the
// settings the tracer would have run with, or the error. yaml is the content
// of the config file, which there is none of if it is empty.
func execute(t *testing.T, yaml string, args ...string) (runner.Config, error) {
	t.Helper()
	var got runner.Config
	called := false
	root := newRootCommand(func(_ context.Context, cfg runner.Config) error {
		got, called = cfg, true
		return nil
	}, "1.2.3", "abc", "today")
	if yaml != "" {
		path := filepath.Join(t.TempDir(), "s3slower.yaml")
		require.NoError(t, os.WriteFile(path, []byte(yaml), 0o600))
		args = append(args, "--config", path)
	}
	root.SetArgs(args)
	root.SetOut(&bytes.Buffer{})
	root.SetErr(&bytes.Buffer{})
	err := root.Execute()
	assert.Equal(t, err == nil, called, "the tracer runs if and only if the command line is right")
	return got, err
}

// Each case is what differs from the defaults.
func TestSettingsFromFileAndFlags(t *testing.T) {
	fromFile := func(change func(*runner.Config)) func(*runner.Config) {
		return func(c *runner.Config) {
			c.LogPrefix = "s3slower" // from the default samples_path
			if change != nil {
				change(c)
			}
		}
	}
	for _, tc := range []struct {
		name string
		yaml string
		args []string
		want func(*runner.Config)
	}{
		{name: "nothing", want: func(*runner.Config) {}},
		{name: "every_flag",
			args: []string{"--mode", "http", "--min-latency", "5", "--log-dir", "/l", "--perf-buffer-kb", "64",
				"--s3-endpoints", "a.example,b.example", "--targets", "/t.yaml", "--prometheus", "-p", "9100",
				"--host", "127.0.0.1, 10.0.0.5", "--library", "/lib", "--watch", "aws,mc", "--log-max-size", "7",
				"--debug", "--output", "json"},
			want: func(c *runner.Config) {
				c.Mode, c.MinLatencyMs, c.LogDir, c.PerfBufferKB = "http", 5, "/l", 64
				c.S3Endpoints, c.TargetsPath = []string{"a.example", "b.example"}, "/t.yaml"
				c.EnablePrometheus, c.PrometheusPort, c.PrometheusHosts = true, 9100, []string{"127.0.0.1", "10.0.0.5"}
				c.LibraryPath, c.WatchProcesses, c.LogMaxSizeMB = "/lib", []string{"aws", "mc"}, 7
				c.Debug, c.OutputFormat = true, "json"
			}},
		{name: "names_to_watch", args: []string{"--watch", " aws , ,mc,", "--watch", "", "--watch", "s3 tool"},
			want: func(c *runner.Config) { c.WatchProcesses = []string{"aws", "mc", "s3 tool"} }},
		{name: "no_log", args: []string{"--no-log"}, want: func(c *runner.Config) { c.EnableLogging = false }},
		{name: "log_only", args: []string{"--output", "none"}, want: func(c *runner.Config) { c.EnableTerminal = false }},
		{name: "metrics_only", args: []string{"--output", "none", "--no-log", "--prometheus"},
			want: func(c *runner.Config) { c.EnableTerminal, c.EnableLogging, c.EnablePrometheus = false, false, true }},
		{name: "port_alone_serves_nothing", args: []string{"--port", "9100"},
			want: func(c *runner.Config) { c.PrometheusPort = 9100 }},

		{name: "file_without_settings", yaml: "{}", want: fromFile(nil)},
		{name: "file_that_does_not_mention_prometheus", yaml: "debug: true",
			want: fromFile(func(c *runner.Config) { c.Debug = true })},
		{name: "every_setting",
			yaml: `
min_latency_ms: 5
pid: 42
debug: true
perf_buffer_kb: 64
s3_endpoints: [a.example]
prometheus: {prom_exporter_host: ["127.0.0.1", "::1"], prom_exporter_port: 9100}
metrics: {labels: [bucket, endpoint]}
file: {samples_path: /data/s3/requests.log, max_backups: 2, max_size_mb: 3}
screen: {table_format: false, max_url_length: 80}
`,
			want: fromFile(func(c *runner.Config) {
				c.MinLatencyMs, c.TargetPID, c.Debug, c.PerfBufferKB = 5, 42, true, 64
				c.S3Endpoints, c.EnablePrometheus = []string{"a.example"}, true
				c.PrometheusHosts, c.PrometheusPort = []string{"127.0.0.1", "::1"}, 9100
				c.MetricsOptionalLabels = []string{"bucket", "endpoint"}
				c.LogDir, c.LogPrefix, c.LogMaxBackups, c.LogMaxSizeMB = "/data/s3", "requests", 2, 3
				c.OutputFormat, c.MaxURLLength = "simple", 80
			})},
		{name: "part_of_a_section", yaml: "file: {max_size_mb: 3}",
			want: fromFile(func(c *runner.Config) { c.LogMaxSizeMB = 3 })},
		{name: "port_0_serves_nothing", yaml: "prometheus: {prom_exporter_port: 0}",
			want: fromFile(nil)},
		{name: "empty_prometheus_section", yaml: "prometheus:\n  # prom_exporter_port: 9100\n",
			want: fromFile(func(c *runner.Config) { c.EnablePrometheus = true })},
		{name: "prometheus_address_only", yaml: "prometheus: {prom_exporter_host: 127.0.0.1}",
			want: fromFile(func(c *runner.Config) { c.EnablePrometheus, c.PrometheusHosts = true, []string{"127.0.0.1"} })},
		{name: "prometheus_port_only", yaml: "prometheus: {prom_exporter_port: 9100}",
			want: fromFile(func(c *runner.Config) { c.EnablePrometheus, c.PrometheusPort = true, 9100 })},
		{name: "flag_enables_what_the_file_leaves_out", yaml: "debug: true", args: []string{"--prometheus"},
			want: fromFile(func(c *runner.Config) { c.Debug, c.EnablePrometheus = true, true })},
		{name: "zeros_in_the_file", yaml: "{min_latency_ms: 0, pid: 0, file: {samples_path: '', max_backups: 0, max_size_mb: 0}}",
			want: fromFile(func(c *runner.Config) { c.LogPrefix = "" })},

		{name: "flags_go_over_the_file",
			yaml: "{min_latency_ms: 100, debug: true, perf_buffer_kb: 64, s3_endpoints: [a.example], prometheus: {prom_exporter_port: 9000}, file: {samples_path: /data/x.log, max_size_mb: 3}}",
			args: []string{"--min-latency", "0", "--debug=false", "--prometheus=false", "--perf-buffer-kb", "128",
				"--s3-endpoints", "b.example", "--log-dir", "/l", "--log-max-size", "9"},
			want: fromFile(func(c *runner.Config) {
				c.PerfBufferKB, c.S3Endpoints = 128, []string{"b.example"}
				c.LogDir, c.LogPrefix, c.LogMaxSizeMB = "/l", "x", 9
			})},
		{name: "empty_log_dir_is_the_default", yaml: "file: {samples_path: /data/x.log}", args: []string{"--log-dir", ""},
			want: fromFile(func(c *runner.Config) { c.LogPrefix = "x" })},
		{name: "output_goes_over_table_format", yaml: "screen: {table_format: false}", args: []string{"--output", "table"},
			want: fromFile(func(c *runner.Config) { c.MaxURLLength = 50 })},
		{name: "prometheus_without_a_port_in_the_file", yaml: "prometheus: {prom_exporter_port: 0}", args: []string{"--prometheus"},
			want: fromFile(func(c *runner.Config) { c.EnablePrometheus = true })},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := execute(t, tc.yaml, append([]string{"run"}, tc.args...)...)
			require.NoError(t, err)
			assert.Equal(t, tc.yaml != "", got.ConfigPath != "")
			assert.Equal(t, tc.yaml != "", got.FileSettings != nil)
			got.ConfigPath, got.FileSettings = "", nil

			want := runner.DefaultConfig()
			// Without a config file the logs in the directory are most likely
			// the service's, which may have been told to keep more of them.
			want.LogOwnBackups = tc.yaml == ""
			tc.want(&want)
			assert.Equal(t, want, got)
		})
	}
}

// The flags that run and attach share mean the same for both.
func TestRunAndAttachAgree(t *testing.T) {
	for _, args := range [][]string{
		{}, {"--mode", "openssl"}, {"--min-latency", "7"}, {"--log-dir", "/l"}, {"--log-dir", ""}, {"--no-log"},
		{"--no-log", "--log-dir", "/l"}, {"--perf-buffer-kb", "64"}, {"--s3-endpoints", "a.example,b.example"},
	} {
		run, err := execute(t, "", append([]string{"run"}, args...)...)
		require.NoError(t, err, args)
		attach, err := execute(t, "", append([]string{"attach", "--pid", "42"}, args...)...)
		require.NoError(t, err, args)
		assert.Equal(t, uint32(42), attach.TargetPID)
		assert.True(t, attach.LogOwnBackups)
		attach.TargetPID = 0
		assert.Equal(t, run, attach, args)
	}
}

func TestCommandLinesThatAreRefused(t *testing.T) {
	tooLong := strconv.FormatUint(math.MaxUint64/1000+1, 10)
	for _, tc := range []struct {
		yaml string
		args []string
		want string
	}{
		{args: []string{"run", "extra"}, want: "extra"},
		{args: []string{"attach", "--pid", "1", "2"}, want: `"2"`},
		{args: []string{"version", "extra"}, want: "extra"},
		{args: []string{"trace"}, want: "trace"},
		{args: []string{"run", "--mode", "tls"}, want: `invalid --mode "tls" (valid: auto, http,`},
		{args: []string{"attach", "--pid", "1", "--mode", ""}, want: `invalid --mode ""`},
		{args: []string{"run", "--output", "yaml"}, want: `invalid --output "yaml" (valid: table,`},
		{args: []string{"run", "--port", "65536"}, want: "invalid --port 65536"},
		{args: []string{"run", "--port", "-1"}, want: "invalid --port -1"},
		{args: []string{"run", "--host", ""}, want: "invalid --host"},
		{args: []string{"run", "--host", ","}, want: "invalid --host"},
		{args: []string{"run", "--host", "[::1"}, want: "invalid --host"},
		{yaml: "prometheus: {prom_exporter_host: ''}", args: []string{"run"}, want: "prom_exporter_host"},
		{args: []string{"run", "--min-latency", "-1"}, want: "min-latency"},
		{args: []string{"run", "--watch", ""}, want: `invalid --watch ""`},
		{args: []string{"run", "--watch", "  "}, want: "invalid --watch"},
		{args: []string{"run", "--watch", ","}, want: "invalid --watch"},
		{args: []string{"run", "--watch", " , ", "--watch", ""}, want: "invalid --watch"},
		{yaml: "debug: true\npid: 0.5", args: []string{"run"}, want: "line 2: pid: 0.5 is not a whole number"},
		{args: []string{"run", "--min-latency", tooLong}, want: "invalid --min-latency: a minimum latency of"},
		{args: []string{"attach"}, want: "--pid is required"},
		{args: []string{"attach", "--pid", "0"}, want: "invalid --pid 0"},
		{args: []string{"attach", "--pid", "-5"}, want: "invalid --pid -5"},
		{args: []string{"attach", "--pid", "4294967296"}, want: "invalid --pid 4294967296"},
		{yaml: "pid: 4294967296", args: []string{"run"}, want: "s3slower.yaml: pid"},
		{yaml: "{{{", args: []string{"run"}, want: "config file: /"},
		{args: []string{"run", "--log-max-size", "0"}, want: "invalid --log-max-size 0 (valid: 1 to 1048576)"},
		{args: []string{"run", "--log-max-size", "-5"}, want: "invalid --log-max-size -5"},
		{args: []string{"run", "--log-max-size", "9000000000000"}, want: "invalid --log-max-size 9000000000000"},
		{yaml: "file: {max_size_mb: -1}", args: []string{"run"}, want: "file.max_size_mb: -1"},
		{yaml: "file: {max_size_mb: 9000000000000}", args: []string{"run"}, want: "file.max_size_mb: 9000000000000"},
		{yaml: "file: {max_backups: -1}", args: []string{"run"}, want: "file.max_backups: -1"},
		{args: []string{"run", "--output", "none", "--no-log"}, want: "nowhere to report requests to"},
		{args: []string{"attach", "--pid", "1", "--output", "none"}, want: "unknown flag"},
		{args: []string{"run", "--config", "/nonexistent.yaml"}, want: "/nonexistent.yaml"},
	} {
		_, err := execute(t, tc.yaml, tc.args...)
		if assert.Error(t, err, tc.args) {
			assert.Contains(t, err.Error(), tc.want, tc.args)
		}
	}
}

// A port or an address without the exporter is a mistake that would otherwise
// show only when something tries to scrape it.
func TestExporterFlagsWithoutTheExporter(t *testing.T) {
	const warning = "warning: --port and --host do nothing without --prometheus"
	for _, tc := range []struct {
		yaml string
		args []string
		warn bool
	}{
		{args: []string{"run", "--port", "9100"}, warn: true},
		{args: []string{"run", "--host", "127.0.0.1"}, warn: true},
		{args: []string{"run", "--port", "9100", "--prometheus"}},
		{args: []string{"run", "--port", "9100"}, yaml: "prometheus: {prom_exporter_port: 9000}"},
		{args: []string{"run"}},
	} {
		var stderr bytes.Buffer
		root := newRootCommand(func(context.Context, runner.Config) error { return nil }, "", "", "")
		if tc.yaml != "" {
			path := filepath.Join(t.TempDir(), "s3slower.yaml")
			require.NoError(t, os.WriteFile(path, []byte(tc.yaml), 0o600))
			tc.args = append(tc.args, "--config", path)
		}
		root.SetArgs(tc.args)
		root.SetErr(&stderr)
		require.NoError(t, root.Execute())
		assert.Equal(t, tc.warn, strings.Contains(stderr.String(), warning), "%v: %q", tc.args, &stderr)
	}
}

// The modes and formats that the flags take are ones the runner knows.
func TestAdvertisedNamesAreAccepted(t *testing.T) {
	for _, mode := range []string{"auto", "http", "openssl", "gnutls", "nss", "s2n", "gotls"} {
		cfg, err := execute(t, "", "run", "--mode", mode)
		require.NoError(t, err)
		assert.Equal(t, mode, cfg.Mode)
	}
	for _, output := range []string{"table", "simple", "json", "top"} {
		cfg, err := execute(t, "", "run", "--output", output)
		require.NoError(t, err)
		assert.Equal(t, output, cfg.OutputFormat)
	}
}

func TestLogNameFromSamplesPath(t *testing.T) {
	for path, want := range map[string][2]string{
		"/var/log/s3slower/s3slower.log": {"/var/log/s3slower", "s3slower"},
		"/data/requests.2026.log":        {"/data", "requests.2026"},
		"requests":                       {".", "requests"},
		"/data/.log":                     {"/data", ""},
		"/":                              {"/", ""},
		".":                              {".", ""},
	} {
		dir, prefix := splitSamplesPath(path)
		assert.Equal(t, want, [2]string{dir, prefix}, path)
	}
}

// The context of the command reaches the tracer, and its error comes back.
func TestTracerGetsTheContextAndGivesTheError(t *testing.T) {
	type key struct{}
	failure := errors.New("no tracer")
	for _, args := range [][]string{{"run"}, {"attach", "--pid", "1"}} {
		root := newRootCommand(func(ctx context.Context, _ runner.Config) error {
			assert.Equal(t, "value", ctx.Value(key{}))
			return failure
		}, "", "", "")
		root.SetArgs(args)
		var out bytes.Buffer
		root.SetOut(&out)
		root.SetErr(&out)
		assert.ErrorIs(t, root.ExecuteContext(context.WithValue(context.Background(), key{}, "value")), failure)
		assert.Empty(t, out.String(), "main prints the error, and the flags were right")
	}
}

func TestFlagDefaultsAreTheRunners(t *testing.T) {
	run, _, err := newRootCommand(nil, "", "", "").Find([]string{"run"})
	require.NoError(t, err)
	want := runner.DefaultConfig()
	for name, value := range map[string]string{
		"mode": want.Mode, "output": want.OutputFormat, "log-dir": want.LogDir,
		"port": strconv.Itoa(want.PrometheusPort), "host": want.PrometheusHosts[0],
		"log-max-size": strconv.Itoa(want.LogMaxSizeMB), "perf-buffer-kb": strconv.Itoa(ebpf.DefaultPerfBufferKB),
	} {
		assert.Equal(t, value, run.Flag(name).DefValue, name)
	}
}
