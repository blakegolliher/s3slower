// Package config handles YAML configuration loading and validation.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"net/netip"
	"os"
	"sort"
	"strings"
	"syscall"

	"gopkg.in/yaml.v3"
)

// MatchType represents the type of process matching.
type MatchType string

const (
	MatchTypeComm             MatchType = "comm"
	MatchTypeExeBasename      MatchType = "exe_basename"
	MatchTypeCmdlineSubstring MatchType = "cmdline_substring"
)

// ValidateMatchType checks if a match type is valid.
func ValidateMatchType(mt string) bool {
	switch MatchType(mt) {
	case MatchTypeComm, MatchTypeExeBasename, MatchTypeCmdlineSubstring:
		return true
	}
	return false
}

// TargetConfig represents a single target configuration. Probes attach
// globally (not per-target); targets exist to identify processes and enrich
// their Prometheus metrics with prom_labels. A legacy per-target `mode` key
// is silently ignored.
type TargetConfig struct {
	ID         string            `yaml:"id"`
	MatchType  MatchType         `yaml:"-"`
	MatchValue string            `yaml:"-"`
	PromLabels map[string]string `yaml:"prom_labels,omitempty"`
}

// targetConfigYAML is the YAML representation of a target.
type targetConfigYAML struct {
	ID    string `yaml:"id"`
	Match struct {
		Type  string `yaml:"type"`
		Value string `yaml:"value"`
	} `yaml:"match"`
	PromLabels map[string]string `yaml:"prom_labels,omitempty"`
}

// targetsFileYAML is the YAML representation of a targets file.
type targetsFileYAML struct {
	Targets []targetConfigYAML `yaml:"targets"`
}

// errEmptyFile is returned for a file without any YAML content: nothing, or
// nothing but blank lines, comments and document markers.
var errEmptyFile = errors.New("the file is empty")

// errNoList is returned for "targets:" without anything after it. That is what
// the file looks like while the list is written, and does not say that there
// are to be none, as "targets: []" does.
var errNoList = errors.New("'targets' has no list")

// LoadTargets loads target configurations from a YAML file, none if it has no
// list of them. It can be a pipe, and is empty then if nobody writes to it:
// that is not waited for. An error names the file.
func LoadTargets(path string) ([]TargetConfig, error) {
	if path == "" {
		return nil, fmt.Errorf("empty config path")
	}

	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, err
	}
	targets, err := parseTargets(data)
	if err != nil && !errors.Is(err, errNoList) {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return targets, nil
}

func parseTargets(data []byte) ([]TargetConfig, error) {
	var file targetsFileYAML
	if err := yaml.Unmarshal(data, &file); err != nil {
		return nil, fmt.Errorf("failed to parse YAML: %w", err)
	}

	// Handle case where file is not a proper structure
	if file.Targets == nil {
		// Try to see if it's a list at root level
		var raw any
		if err := yaml.Unmarshal(data, &raw); err != nil {
			return nil, fmt.Errorf("failed to parse YAML: %w", err)
		}

		// If it's a slice, it's invalid
		if _, ok := raw.([]any); ok {
			return nil, fmt.Errorf("invalid config: expected object with 'targets' key, got list")
		}

		// If it's a map without targets key
		if m, ok := raw.(map[string]any); ok {
			if _, hasTargets := m["targets"]; !hasTargets {
				return nil, fmt.Errorf("invalid config: missing 'targets' key")
			}
			return nil, errNoList
		}
	}

	targets := make([]TargetConfig, 0, len(file.Targets))
	for i, t := range file.Targets {
		if t.ID == "" {
			return nil, fmt.Errorf("target %d: missing 'id'", i)
		}

		if t.Match.Type == "" || t.Match.Value == "" {
			return nil, fmt.Errorf("target %q: missing 'match.type' or 'match.value'", t.ID)
		}

		if !ValidateMatchType(t.Match.Type) {
			return nil, fmt.Errorf("target %q: invalid match type %q", t.ID, t.Match.Type)
		}

		promLabels := make(map[string]string, len(t.PromLabels)) // not nil, also without labels
		maps.Copy(promLabels, t.PromLabels)

		targets = append(targets, TargetConfig{
			ID:         t.ID,
			MatchType:  MatchType(t.Match.Type),
			MatchValue: t.Match.Value,
			PromLabels: promLabels,
		})
	}

	return targets, nil
}

// CollectExtraLabelKeys collects all unique label keys from targets.
func CollectExtraLabelKeys(targets []TargetConfig) []string {
	keys := make(map[string]bool)
	for _, t := range targets {
		for k := range t.PromLabels {
			keys[k] = true
		}
	}

	result := make([]string, 0, len(keys))
	for k := range keys {
		result = append(result, k)
	}
	sort.Strings(result)
	return result
}

// AppConfig represents the main application configuration.
type AppConfig struct {
	// MinLatencyMs is how long a request has to take to be reported. Zero
	// reports them all.
	MinLatencyMs int `yaml:"min_latency_ms"`
	// PID is the one process to trace. Zero, or leaving it out, traces all.
	PID   int  `yaml:"pid,omitempty"`
	Debug bool `yaml:"debug"`
	// PerfBufferKB is the size in KiB of each CPU's kernel perf ring.
	// Zero, or leaving it out, keeps the built-in default.
	PerfBufferKB int `yaml:"perf_buffer_kb,omitempty"`
	// S3Endpoints are hostnames of S3 endpoints that clients also reach
	// as <bucket>.<endpoint>. AWS's endpoints need not be listed.
	S3Endpoints []string         `yaml:"s3_endpoints,omitempty"`
	Prometheus  PrometheusConfig `yaml:"prometheus"`
	Metrics     MetricsConfig    `yaml:"metrics"`
	File        FileConfig       `yaml:"file"`
	Screen      ScreenConfig     `yaml:"screen"`

	// Unknown says of each setting in the file that there is none of that
	// name, and in which line it is.
	Unknown []string `yaml:"-"`
}

// PrometheusConfig holds Prometheus exporter settings.
type PrometheusConfig struct {
	Host Hosts `yaml:"prom_exporter_host"`
	Port int   `yaml:"prom_exporter_port"`

	// Configured is set if the file has a prometheus section, also one
	// with nothing in it. Host and Port have their defaults either way,
	// and do not tell a file that asks for the exporter from one that does
	// not mention it.
	Configured bool `yaml:"-"`
}

// Hosts are the addresses the Prometheus exporter listens on. In the
// config file that is one address, several separated by commas, or a list:
//
//	prom_exporter_host: "127.0.0.1"
//	prom_exporter_host: "127.0.0.1,10.0.0.5"
//	prom_exporter_host: ["127.0.0.1", "10.0.0.5"]
type Hosts []string

// ParseHosts reads addresses separated by commas, as --host takes them. It
// fails if there is none: an address that was given and is not one must not
// end up as the default, which is every interface.
func ParseHosts(s string) (Hosts, error) {
	var hosts Hosts
	for _, item := range strings.Split(s, ",") {
		if item = strings.TrimSpace(item); item == "" {
			continue
		}
		host, err := parseHost(item)
		if err != nil {
			return nil, err
		}
		hosts = append(hosts, host)
	}
	if len(hosts) == 0 {
		return nil, fmt.Errorf("%q has no address in it", s)
	}
	return hosts, nil
}

// parseHost checks one address: a hostname, an IPv4 address, or an IPv6
// address, which may be in brackets and is returned without them.
func parseHost(s string) (string, error) {
	host := s
	if strings.ContainsAny(s, "[]") {
		host = strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")
		if len(host) != len(s)-2 || !strings.Contains(host, ":") {
			return "", fmt.Errorf("%q is not an address: brackets go around an IPv6 address", s)
		}
	}
	if strings.Contains(host, ":") {
		if _, err := netip.ParseAddr(host); err != nil {
			return "", fmt.Errorf("%q is not an address (the port is a setting of its own)", s)
		}
	}
	return host, nil
}

// UnmarshalYAML accepts a string or a list of strings.
func (h *Hosts) UnmarshalYAML(value *yaml.Node) error {
	switch value.Kind {
	case yaml.ScalarNode:
		hosts, err := ParseHosts(value.Value)
		if err != nil {
			return fmt.Errorf("line %d: prom_exporter_host: %w", value.Line, err)
		}
		*h = hosts
		return nil
	case yaml.SequenceNode:
		var items []string
		if err := value.Decode(&items); err != nil {
			return err
		}
		hosts, err := ParseHosts(strings.Join(items, ","))
		if err != nil {
			return fmt.Errorf("line %d: prom_exporter_host: %w", value.Line, err)
		}
		*h = hosts
		return nil
	}
	return fmt.Errorf("line %d: prom_exporter_host is an address or a list of addresses", value.Line)
}

// MetricsConfig controls the Prometheus metric label set. The label set
// is deliberately narrow by default (comm + s3_operation) to keep
// cardinality bounded. High-cardinality labels are opt-in via Labels.
type MetricsConfig struct {
	// Labels is the list of optional labels to enable, in addition to the
	// always-on core (comm, s3_operation). Recognised values: "bucket",
	// "endpoint". Unknown values are ignored with a warning.
	Labels []string `yaml:"labels"`
}

// FileConfig holds file driver (rotating log) settings.
type FileConfig struct {
	SamplesPath string `yaml:"samples_path"`
	MaxBackups  int    `yaml:"max_backups"`
	MaxSizeMB   int    `yaml:"max_size_mb"`
}

// ScreenConfig holds screen output settings.
type ScreenConfig struct {
	TableFormat  bool `yaml:"table_format"`
	MaxURLLength int  `yaml:"max_url_length"`
}

// LoadAppConfig loads application configuration from a YAML file. An error
// names the file.
func LoadAppConfig(path string) (*AppConfig, error) {
	if path == "" {
		return DefaultConfig(), nil
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	config, err := parseAppConfig(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return config, nil
}

func parseAppConfig(data []byte) (*AppConfig, error) {
	config := DefaultConfig()
	if err := yaml.Unmarshal(data, config); err != nil {
		return nil, fmt.Errorf("failed to parse YAML: %w", err)
	}
	if err := refuseFractions(data); err != nil {
		return nil, err
	}
	// A section whose settings are all commented out is a null to YAML and
	// changes nothing in config, but it is there.
	var sections struct{ Prometheus yaml.Node }
	if err := yaml.Unmarshal(data, &sections); err != nil {
		return nil, fmt.Errorf("failed to parse YAML: %w", err)
	}
	config.Prometheus.Configured = !sections.Prometheus.IsZero()
	config.Unknown = unknownSettings(data)
	if err := config.validate(); err != nil {
		return nil, err
	}
	return config, nil
}

// refuseFractions returns an error that names each whole number that is given as
// something else. YAML cuts off what is after the point, and with "pid: 0.5"
// every process would be traced.
func refuseFractions(data []byte) error {
	// These have their line, and a node stands for whatever is there.
	var file struct {
		MinLatencyMs yaml.Node `yaml:"min_latency_ms"`
		PID          yaml.Node `yaml:"pid"`
		PerfBufferKB yaml.Node `yaml:"perf_buffer_kb"`
		Prometheus   struct {
			Port yaml.Node `yaml:"prom_exporter_port"`
		} `yaml:"prometheus"`
		File struct {
			MaxBackups yaml.Node `yaml:"max_backups"`
			MaxSizeMB  yaml.Node `yaml:"max_size_mb"`
		} `yaml:"file"`
		Screen struct {
			MaxURLLength yaml.Node `yaml:"max_url_length"`
		} `yaml:"screen"`
	}
	if err := yaml.Unmarshal(data, &file); err != nil {
		return fmt.Errorf("failed to parse YAML: %w", err)
	}
	var problems []error
	for _, setting := range []struct {
		name  string
		value yaml.Node
	}{
		{"min_latency_ms", file.MinLatencyMs},
		{"pid", file.PID},
		{"perf_buffer_kb", file.PerfBufferKB},
		{"prometheus.prom_exporter_port", file.Prometheus.Port},
		{"file.max_backups", file.File.MaxBackups},
		{"file.max_size_mb", file.File.MaxSizeMB},
		{"screen.max_url_length", file.Screen.MaxURLLength},
	} {
		value := &setting.value
		if value.Kind == yaml.AliasNode {
			value = value.Alias
		}
		if value.ShortTag() != "!!float" {
			continue
		}
		var number float64
		if err := value.Decode(&number); err != nil || number != math.Trunc(number) || math.IsInf(number, 0) {
			problems = append(problems, fmt.Errorf("line %d: %s: %s is not a whole number",
				setting.value.Line, setting.name, value.Value))
		}
	}
	return errors.Join(problems...)
}

// unknownSettings returns what AppConfig.Unknown is for a file that parses.
func unknownSettings(data []byte) []string {
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	var mistakes *yaml.TypeError
	if !errors.As(decoder.Decode(DefaultConfig()), &mistakes) {
		return nil
	}
	var unknown []string
	for _, mistake := range mistakes.Errors {
		// "line 3: field port not found in type config.PrometheusConfig"
		what, _, _ := strings.Cut(mistake, " not found in type ")
		unknown = append(unknown, what+" is not a setting")
	}
	return unknown
}

// MaxLogSizeMB is the largest size a log can be given, 1 TiB.
const MaxLogSizeMB = 1 << 20

// MaxPID is the largest process ID there can be: the kernel's type for one is
// a signed 32-bit number.
const MaxPID = math.MaxInt32

// validate refuses values that would otherwise be ignored or turned into
// others. A negative PID, say, would trace every process.
func (c *AppConfig) validate() error {
	if c.MinLatencyMs < 0 {
		return fmt.Errorf("min_latency_ms: %d is negative (0 reports every request)", c.MinLatencyMs)
	}
	if c.PID < 0 || c.PID > MaxPID {
		return fmt.Errorf("pid: %d is not a process ID (leave it out, or 0, to trace every process)", c.PID)
	}
	// Leaving the address out keeps the default, so this is one without a
	// value. It must not be taken for every interface.
	if len(c.Prometheus.Host) == 0 {
		return errors.New("prom_exporter_host: no address is given (leave the setting out to serve on every interface)")
	}
	if c.Prometheus.Port < 0 || c.Prometheus.Port > math.MaxUint16 {
		return fmt.Errorf("prom_exporter_port: %d is not a port", c.Prometheus.Port)
	}
	if c.File.MaxSizeMB < 0 || c.File.MaxSizeMB > MaxLogSizeMB {
		return fmt.Errorf("file.max_size_mb: %d is not a size (1 to %d, or 0 for the default)", c.File.MaxSizeMB, MaxLogSizeMB)
	}
	if c.File.MaxBackups < 0 {
		return fmt.Errorf("file.max_backups: %d is negative (0 is the default)", c.File.MaxBackups)
	}
	return nil
}

// isEmpty reports whether there is no YAML content in a file: see errEmptyFile.
func isEmpty(data []byte) (bool, error) {
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return false, fmt.Errorf("failed to parse YAML: %w", err)
	}
	return document.IsZero() || len(document.Content) == 1 && document.Content[0].Tag == "!!null", nil
}

// DefaultConfig returns the default application configuration.
func DefaultConfig() *AppConfig {
	return &AppConfig{
		MinLatencyMs: 0,
		Debug:        false,
		Prometheus: PrometheusConfig{
			Host: Hosts{"::"},
			Port: 9000,
		},
		File: FileConfig{
			SamplesPath: "/var/log/s3slower/s3slower.log",
			MaxBackups:  5,
			MaxSizeMB:   100,
		},
		Screen: ScreenConfig{
			TableFormat:  true,
			MaxURLLength: 50,
		},
	}
}
