package config

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestValidateMatchType tests the ValidateMatchType function.
func TestValidateMatchType(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected bool
	}{
		// Valid match types
		{name: "valid_comm", input: "comm", expected: true},
		{name: "valid_exe_basename", input: "exe_basename", expected: true},
		{name: "valid_cmdline_substring", input: "cmdline_substring", expected: true},

		// Invalid match types
		{name: "invalid_type", input: "invalid", expected: false},
		{name: "empty_string", input: "", expected: false},
		{name: "case_sensitive_COMM", input: "COMM", expected: false},
		{name: "case_sensitive_Comm", input: "Comm", expected: false},
		{name: "partial_match", input: "com", expected: false},
		{name: "whitespace", input: " comm ", expected: false},
		{name: "typo", input: "comn", expected: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := ValidateMatchType(tt.input)
			assert.Equal(t, tt.expected, result)
		})
	}
}

// TestTargetConfig tests the TargetConfig struct.
func TestTargetConfig(t *testing.T) {
	t.Run("create_basic", func(t *testing.T) {
		config := TargetConfig{
			ID:         "test-target",
			MatchType:  MatchTypeComm,
			MatchValue: "python3",
		}

		assert.Equal(t, "test-target", config.ID)
		assert.Equal(t, MatchTypeComm, config.MatchType)
		assert.Equal(t, "python3", config.MatchValue)
		assert.Empty(t, config.PromLabels)
	})

	t.Run("create_with_labels", func(t *testing.T) {
		config := TargetConfig{
			ID:         "boto3",
			MatchType:  MatchTypeCmdlineSubstring,
			MatchValue: "boto3",
			PromLabels: map[string]string{"client": "boto3", "env": "production"},
		}

		assert.Equal(t, map[string]string{"client": "boto3", "env": "production"}, config.PromLabels)
	})

	t.Run("default_labels_empty", func(t *testing.T) {
		config := TargetConfig{
			ID:         "test",
			MatchType:  MatchTypeComm,
			MatchValue: "test",
		}

		assert.Empty(t, config.PromLabels)
		assert.Nil(t, config.PromLabels)
	})
}

// TestLoadTargets tests the LoadTargets function.
func TestLoadTargets(t *testing.T) {
	t.Run("load_valid_config", func(t *testing.T) {
		tmpDir := t.TempDir()
		configPath := filepath.Join(tmpDir, "targets.yml")

		content := `
targets:
  - id: aws-cli
    match:
      type: comm
      value: aws
    mode: openssl
    prom_labels:
      client: aws-cli
      env: test

  - id: boto3
    match:
      type: cmdline_substring
      value: boto3
    mode: openssl
    prom_labels:
      client: boto3

  - id: curl
    match:
      type: exe_basename
      value: curl
    mode: http
`
		require.NoError(t, os.WriteFile(configPath, []byte(content), 0644))

		targets, err := LoadTargets(configPath)
		require.NoError(t, err)
		require.Len(t, targets, 3)

		// Check first target (aws-cli)
		assert.Equal(t, "aws-cli", targets[0].ID)
		assert.Equal(t, MatchTypeComm, targets[0].MatchType)
		assert.Equal(t, "aws", targets[0].MatchValue)
		assert.Equal(t, map[string]string{"client": "aws-cli", "env": "test"}, targets[0].PromLabels)

		// Check second target (boto3)
		assert.Equal(t, "boto3", targets[1].ID)
		assert.Equal(t, MatchTypeCmdlineSubstring, targets[1].MatchType)
		assert.Equal(t, "boto3", targets[1].MatchValue)

		// Check third target (curl)
		assert.Equal(t, "curl", targets[2].ID)
		assert.Equal(t, MatchTypeExeBasename, targets[2].MatchType)
		assert.Equal(t, "curl", targets[2].MatchValue)
	})

	t.Run("file_not_found", func(t *testing.T) {
		_, err := LoadTargets("/nonexistent/path/config.yml")
		assert.Error(t, err)
		assert.EqualError(t, err, "open /nonexistent/path/config.yml: no such file or directory")
	})

	t.Run("empty_path", func(t *testing.T) {
		_, err := LoadTargets("")
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "empty config path")
	})

	t.Run("invalid_yaml_structure_list", func(t *testing.T) {
		tmpDir := t.TempDir()
		configPath := filepath.Join(tmpDir, "invalid.yml")

		content := `- item1
- item2
`
		require.NoError(t, os.WriteFile(configPath, []byte(content), 0644))

		_, err := LoadTargets(configPath)
		assert.Error(t, err)
		// YAML parsing fails for list at root level
		assert.Contains(t, err.Error(), "failed to parse YAML")
	})

	t.Run("missing_targets_key", func(t *testing.T) {
		tmpDir := t.TempDir()
		configPath := filepath.Join(tmpDir, "no_targets.yml")

		content := `other_key: value`
		require.NoError(t, os.WriteFile(configPath, []byte(content), 0644))

		_, err := LoadTargets(configPath)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "missing 'targets' key")
	})

	t.Run("missing_id", func(t *testing.T) {
		tmpDir := t.TempDir()
		configPath := filepath.Join(tmpDir, "missing_id.yml")

		content := `
targets:
  - match:
      type: comm
      value: test
    mode: openssl
`
		require.NoError(t, os.WriteFile(configPath, []byte(content), 0644))

		_, err := LoadTargets(configPath)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "missing 'id'")
	})

	t.Run("missing_match", func(t *testing.T) {
		tmpDir := t.TempDir()
		configPath := filepath.Join(tmpDir, "missing_match.yml")

		content := `
targets:
  - id: test
    mode: openssl
`
		require.NoError(t, os.WriteFile(configPath, []byte(content), 0644))

		_, err := LoadTargets(configPath)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "missing 'match.type' or 'match.value'")
	})

	t.Run("invalid_match_type", func(t *testing.T) {
		tmpDir := t.TempDir()
		configPath := filepath.Join(tmpDir, "invalid_match_type.yml")

		content := `
targets:
  - id: test
    match:
      type: invalid_type
      value: test
    mode: openssl
`
		require.NoError(t, os.WriteFile(configPath, []byte(content), 0644))

		_, err := LoadTargets(configPath)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "invalid match type")
	})

	t.Run("empty_targets_list", func(t *testing.T) {
		tmpDir := t.TempDir()
		configPath := filepath.Join(tmpDir, "empty_targets.yml")

		content := `targets: []`
		require.NoError(t, os.WriteFile(configPath, []byte(content), 0644))

		targets, err := LoadTargets(configPath)
		require.NoError(t, err)
		assert.Empty(t, targets)
	})

	t.Run("prom_labels_various_types", func(t *testing.T) {
		tmpDir := t.TempDir()
		configPath := filepath.Join(tmpDir, "various_labels.yml")

		content := `
targets:
  - id: test
    match:
      type: comm
      value: test
    mode: openssl
    prom_labels:
      string_val: hello
      int_val: 42
      bool_val: true
`
		require.NoError(t, os.WriteFile(configPath, []byte(content), 0644))

		targets, err := LoadTargets(configPath)
		require.NoError(t, err)
		require.Len(t, targets, 1)

		assert.Equal(t, "hello", targets[0].PromLabels["string_val"])
		assert.Equal(t, "42", targets[0].PromLabels["int_val"])
		assert.Equal(t, "true", targets[0].PromLabels["bool_val"])
	})
}

// TestCollectExtraLabelKeys tests the CollectExtraLabelKeys function.
func TestCollectExtraLabelKeys(t *testing.T) {
	t.Run("empty_targets", func(t *testing.T) {
		result := CollectExtraLabelKeys(nil)
		assert.Empty(t, result)
	})

	t.Run("no_labels", func(t *testing.T) {
		targets := []TargetConfig{
			{ID: "t1", MatchType: MatchTypeComm, MatchValue: "a"},
			{ID: "t2", MatchType: MatchTypeComm, MatchValue: "b"},
		}

		result := CollectExtraLabelKeys(targets)
		assert.Empty(t, result)
	})

	t.Run("single_target_single_label", func(t *testing.T) {
		targets := []TargetConfig{
			{
				ID:         "t1",
				MatchType:  MatchTypeComm,
				MatchValue: "a",
				PromLabels: map[string]string{"client": "boto3"},
			},
		}

		result := CollectExtraLabelKeys(targets)
		assert.Equal(t, []string{"client"}, result)
	})

	t.Run("multiple_targets_overlapping_labels", func(t *testing.T) {
		targets := []TargetConfig{
			{
				ID:         "t1",
				MatchType:  MatchTypeComm,
				MatchValue: "a",
				PromLabels: map[string]string{"client": "boto3", "env": "prod"},
			},
			{
				ID:         "t2",
				MatchType:  MatchTypeComm,
				MatchValue: "b",
				PromLabels: map[string]string{"client": "aws-cli", "region": "us-west-2"},
			},
		}

		result := CollectExtraLabelKeys(targets)
		// Should be sorted and deduplicated
		assert.Equal(t, []string{"client", "env", "region"}, result)
	})

	t.Run("sorted_output", func(t *testing.T) {
		targets := []TargetConfig{
			{
				ID:         "t1",
				MatchType:  MatchTypeComm,
				MatchValue: "a",
				PromLabels: map[string]string{"zebra": "z", "apple": "a", "mango": "m"},
			},
		}

		result := CollectExtraLabelKeys(targets)
		assert.Equal(t, []string{"apple", "mango", "zebra"}, result)
	})
}

// TestLoadAppConfig tests the LoadAppConfig function.
func TestLoadAppConfig(t *testing.T) {
	t.Run("default_config_when_empty_path", func(t *testing.T) {
		config, err := LoadAppConfig("")
		require.NoError(t, err)

		assert.Equal(t, 0, config.MinLatencyMs)
		assert.False(t, config.Debug)
		assert.Zero(t, config.PerfBufferKB, "left out means the built-in default")
		assert.Equal(t, Hosts{"::"}, config.Prometheus.Host)
		assert.Equal(t, 9000, config.Prometheus.Port)
	})

	t.Run("load_custom_config", func(t *testing.T) {
		tmpDir := t.TempDir()
		configPath := filepath.Join(tmpDir, "config.yml")

		content := `
min_latency_ms: 100
debug: true
perf_buffer_kb: 1024
s3_endpoints:
  - s3.example.com
  - objects.example.org:9000
prometheus:
  prom_exporter_host: "0.0.0.0"
  prom_exporter_port: 9090
screen:
  table_format: false
  max_url_length: 100
`
		require.NoError(t, os.WriteFile(configPath, []byte(content), 0644))

		config, err := LoadAppConfig(configPath)
		require.NoError(t, err)

		assert.Equal(t, 100, config.MinLatencyMs)
		assert.Equal(t, 1024, config.PerfBufferKB)
		assert.Equal(t, []string{"s3.example.com", "objects.example.org:9000"}, config.S3Endpoints)
		assert.True(t, config.Debug)
		assert.Equal(t, Hosts{"0.0.0.0"}, config.Prometheus.Host)
		assert.Equal(t, 9090, config.Prometheus.Port)
		assert.False(t, config.Screen.TableFormat)
		assert.Equal(t, 100, config.Screen.MaxURLLength)
	})
}

// TestDefaultConfig tests the DefaultConfig function.
func TestDefaultConfig(t *testing.T) {
	config := DefaultConfig()

	assert.Equal(t, 0, config.MinLatencyMs)
	assert.Equal(t, 0, config.PID)
	assert.Empty(t, config.S3Endpoints)
	assert.False(t, config.Debug)
	assert.Equal(t, Hosts{"::"}, config.Prometheus.Host)
	assert.Equal(t, 9000, config.Prometheus.Port)
	assert.True(t, config.Screen.TableFormat)
	assert.Equal(t, 50, config.Screen.MaxURLLength)
}

// TestPrometheusHosts: the exporter's host is one address, several
// separated by commas, or a list.
func TestPrometheusHosts(t *testing.T) {
	tests := []struct {
		name string
		yaml string
		want Hosts
	}{
		{"one_address", `prom_exporter_host: "127.0.0.1"`, Hosts{"127.0.0.1"}},
		{"every_interface", `prom_exporter_host: "::"`, Hosts{"::"}},
		{"separated_by_commas", `prom_exporter_host: "127.0.0.1, 10.0.0.5"`, Hosts{"127.0.0.1", "10.0.0.5"}},
		{"flow_list", `prom_exporter_host: ["127.0.0.1", "::1"]`, Hosts{"127.0.0.1", "::1"}},
		{"block_list", "prom_exporter_host:\n    - 127.0.0.1\n    - 10.0.0.5", Hosts{"127.0.0.1", "10.0.0.5"}},
		{"not_given", `prom_exporter_port: 9100`, Hosts{"::"}},
		{"in_brackets", `prom_exporter_host: "[::1]"`, Hosts{"::1"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "s3slower.yaml")
			require.NoError(t, os.WriteFile(path, []byte("prometheus:\n  "+tt.yaml+"\n"), 0644))
			cfg, err := LoadAppConfig(path)
			require.NoError(t, err)
			assert.Equal(t, tt.want, cfg.Prometheus.Host)
		})
	}

	t.Run("a_mapping_is_refused", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "s3slower.yaml")
		require.NoError(t, os.WriteFile(path, []byte("prometheus:\n  prom_exporter_host:\n    eth0: true\n"), 0644))
		_, err := LoadAppConfig(path)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "prom_exporter_host")
	})

	// An address that is none is an error, not every interface.
	for _, content := range []string{
		``, `null`, `~`, `""`, `" , "`, `[]`, `["", ","]`, `"[::1"`, `"::1]"`, `["127.0.0.1", "[::1"]`, `"[127.0.0.1]"`, `"[]"`,
		`"127.0.0.1:9100"`, `"[::1]:9100"`, `"http://127.0.0.1"`, `"::g"`,
	} {
		_, err := parseAppConfig([]byte("prometheus: {prom_exporter_host: " + content + "}"))
		if assert.Error(t, err, content) {
			assert.Contains(t, err.Error(), "prom_exporter_host", content)
		}
	}

	for in, want := range map[string]Hosts{
		" :: ,127.0.0.1,, ":           {"::", "127.0.0.1"},
		"[fd00::5],metrics.internal":  {"fd00::5", "metrics.internal"},
		"fe80::1%eth0,::ffff:1.2.3.4": {"fe80::1%eth0", "::ffff:1.2.3.4"},
	} {
		got, err := ParseHosts(in)
		require.NoError(t, err, in)
		assert.Equal(t, want, got)
	}
}

// A file asks for the exporter by having a section for it, whatever is in that.
func TestPrometheusSectionIsNoticed(t *testing.T) {
	for content, want := range map[string]PrometheusConfig{
		"debug: true\n": {Host: Hosts{"::"}, Port: 9000},
		"prometheus:\n": {Host: Hosts{"::"}, Port: 9000, Configured: true},
		"prometheus:\n  # prom_exporter_port: 9100\n": {Host: Hosts{"::"}, Port: 9000, Configured: true},
		"# prometheus:\n":                                 {Host: Hosts{"::"}, Port: 9000},
		"prometheus: {}":                                  {Host: Hosts{"::"}, Port: 9000, Configured: true},
		"prometheus: {prom_exporter_port: 9100}":          {Host: Hosts{"::"}, Port: 9100, Configured: true},
		"prometheus: {prom_exporter_host: 127.0.0.1}":     {Host: Hosts{"127.0.0.1"}, Port: 9000, Configured: true},
		"prometheus: {prom_exporter_host: [10.0.0.5, a]}": {Host: Hosts{"10.0.0.5", "a"}, Port: 9000, Configured: true},
	} {
		got, err := parseAppConfig([]byte(content))
		require.NoError(t, err, content)
		assert.Equal(t, want, got.Prometheus, content)
	}
}

// A value that cannot be meant is refused, at start and in a reload, where it
// used to be ignored or taken for another.
func TestImpossibleValuesAreRefused(t *testing.T) {
	for content, name := range map[string]string{
		"min_latency_ms: -1\n":                         "min_latency_ms",
		"pid: -1\n":                                    "pid",
		"pid: 4294967296\n":                            "pid", // 0 in 32 bits: every process
		"pid: 2147483648\n":                            "pid",
		"prometheus: {prom_exporter_port: -1}\n":       "prom_exporter_port",
		"prometheus: {prom_exporter_port: 65536}\n":    "prom_exporter_port",
		"min_latency_ms: 99999999999999999999999\n":    "min_latency_ms",
		"prometheus: {prom_exporter_port: \"http\"}\n": "http",
	} {
		_, err := parseAppConfig([]byte(content))
		if assert.Error(t, err, content) && name != "min_latency_ms" {
			assert.Contains(t, err.Error(), name, content)
		}
	}
	for _, content := range []string{
		"min_latency_ms: 0\npid: 0\n", "pid: 1\n", "pid: 2147483647\n",
		"prometheus: {prom_exporter_port: 0}\n", "prometheus: {prom_exporter_port: 65535}\n",
	} {
		_, err := parseAppConfig([]byte(content))
		assert.NoError(t, err, content)
	}
}

// A misspelled setting has its default, which looks like it is not working.
func TestUnknownSettings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s3slower.yaml")
	for content, want := range map[string][]string{
		"prometheus: {port: 9100}\ndebug: true\nfoo: 1\n": {
			"line 1: field port is not a setting", "line 3: field foo is not a setting",
		},
		"min_latency_ms: 5\nfile: {max_backups: 2}\n": nil,
		"# nothing\n": nil,
		"":            nil,
	} {
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
		cfg, err := LoadAppConfig(path)
		require.NoError(t, err, "s3slower starts all the same: %q", content)
		assert.Equal(t, want, cfg.Unknown, "%q", content)
	}

	// The file that is shipped has none, also with the examples in it.
	shipped, err := os.ReadFile("../../s3slower.yaml")
	require.NoError(t, err)
	cfg, err := parseAppConfig(shipped)
	require.NoError(t, err)
	assert.Empty(t, cfg.Unknown)
	examples := regexp.MustCompile(`(?m)^# ( *- [a-z0-9.]+| *[a-z_0-9]+:(?: \d+)?)$`).ReplaceAll(shipped, []byte("$1"))
	cfg, err = parseAppConfig(examples)
	require.NoError(t, err, "%s", examples)
	assert.Empty(t, cfg.Unknown)
	assert.Equal(t, []string{"bucket", "endpoint"}, cfg.Metrics.Labels)
	assert.Equal(t, []string{"s3.example.com"}, cfg.S3Endpoints)
	assert.Equal(t, 1234, cfg.PID)
}

// Each setting that is a whole number refuses a fraction, which YAML would cut
// off: "pid: 0.5" had every process traced. The settings are found by their
// type, so a new one is covered.
func TestFractionsAreRefused(t *testing.T) {
	load := func(content string) error {
		path := filepath.Join(t.TempDir(), "s3slower.yaml")
		require.NoError(t, os.WriteFile(path, []byte(content), 0o644))
		_, err := LoadAppConfig(path)
		return err
	}
	settings := 0
	check := func(section, name string) {
		settings++
		setting, before, indent := name, "debug: true\n", ""
		if section != "" {
			setting, before, indent = section+"."+name, "debug: true\n"+section+":\n", "  "
		}
		line := strings.Count(before, "\n") + 1
		for _, value := range []string{"0.5", "-0.5", "1.9", "9000.9", "1e-3", "!!float 1.5", "&x 1.5"} {
			err := load(before + indent + name + ": " + value + "\n")
			require.Error(t, err, "%s: %s", setting, value)
			assert.Contains(t, err.Error(), fmt.Sprintf("line %d: %s: ", line, setting))
		}
		for _, value := range []string{"0", "1", "0x10", "2.0", "1e3", ""} {
			assert.NoError(t, load(before+indent+name+": "+value+"\n"), "%s: %q", setting, value)
		}
	}
	name := func(f reflect.StructField) string {
		tag, _, _ := strings.Cut(f.Tag.Get("yaml"), ",")
		return tag
	}
	for _, f := range reflect.VisibleFields(reflect.TypeFor[AppConfig]()) {
		switch f.Type.Kind() {
		case reflect.Int:
			check("", name(f))
		case reflect.Struct:
			for _, inner := range reflect.VisibleFields(f.Type) {
				if inner.Type.Kind() == reflect.Int {
					check(name(f), name(inner))
				}
			}
		}
	}
	assert.Equal(t, 7, settings)

	err := load("min_latency_ms: 0.5\npid: 1.5\n")
	assert.ErrorContains(t, err, "line 1: min_latency_ms: 0.5")
	assert.ErrorContains(t, err, "line 2: pid: 1.5", "both are named")
	assert.ErrorContains(t, load("x: &half 0.5\npid: *half\n"), "line 2: pid: 0.5")
	assert.ErrorContains(t, load("x: &x {prom_exporter_port: 0.5}\nprometheus:\n  <<: *x\n"), "prometheus.prom_exporter_port: 0.5")
	assert.Error(t, load("screen: {max_url_length: -.inf}"))
	assert.NoError(t, load("interval: 0.5\nfile: {samples_path: 1.5}\n"), "no whole numbers")
}
