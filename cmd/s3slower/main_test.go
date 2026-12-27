package main

import (
	"bytes"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// asMain makes the test binary behave as s3slower.
const asMain = "S3SLOWER_TEST_MAIN"

func TestMain(m *testing.M) {
	if os.Getenv(asMain) != "" {
		main()
		return
	}
	os.Exit(m.Run())
}

func s3slower(t *testing.T, args ...string) (stdout, stderr string, exitCode int) {
	t.Helper()
	cmd := exec.Command(os.Args[0], args...)
	cmd.Env = append(os.Environ(), asMain+"=1")
	var out, errs bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errs
	if err := cmd.Run(); err != nil {
		require.IsType(t, &exec.ExitError{}, err)
	}
	return out.String(), errs.String(), cmd.ProcessState.ExitCode()
}

func TestVersion(t *testing.T) {
	for _, args := range [][]string{{"version"}, {"--version"}} {
		stdout, stderr, code := s3slower(t, args...)
		assert.Zero(t, code)
		assert.Contains(t, stdout, version)
		assert.Empty(t, stderr)
	}
}

// Every mistake ends in exit status 1 and is reported once.
func TestMistakesAreReportedOnce(t *testing.T) {
	for _, tc := range []struct {
		args  []string
		want  string
		usage bool
	}{
		{[]string{"run", "--mode", "tls"}, `invalid --mode "tls"`, false},
		{[]string{"run", "--config", "/nonexistent.yaml"}, "/nonexistent.yaml", false},
		{[]string{"run", "--perf-buffer-kb", "1"}, "perf buffer of 1 KiB", false},
		{[]string{"run", "--no-such-flag"}, "no-such-flag", true},
		{[]string{"run", "extra"}, `unknown command "extra"`, true},
		{[]string{"attach"}, "--pid is required", true},
	} {
		stdout, stderr, code := s3slower(t, tc.args...)
		assert.Equal(t, 1, code, tc.args)
		assert.Equal(t, 1, strings.Count(stderr, tc.want), "%v: %s", tc.args, stderr)
		assert.Equal(t, 1, strings.Count(stderr, "Error:"), "%v: %s", tc.args, stderr)
		assert.Equal(t, tc.usage, strings.Contains(stdout+stderr, "Usage:"), tc.args)
	}
}
