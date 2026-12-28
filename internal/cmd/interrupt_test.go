package cmd

import (
	"bufio"
	"bytes"
	"context"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// What the child of TestEndsWhenInterrupted does, and how long it is given to
// end once it was told to.
const (
	childDoes = "S3SLOWER_TEST_DOES"
	childWait = "S3SLOWER_TEST_WAIT"
)

func TestInterruptedChild(t *testing.T) {
	wait, err := time.ParseDuration(os.Getenv(childWait))
	if err != nil {
		t.Skip("run by TestEndsWhenInterrupted")
	}
	does := os.Getenv(childDoes)
	err = untilInterrupted(context.Background(), wait, func(ctx context.Context) error {
		_, _ = os.Stdout.WriteString("ready\n")
		switch does {
		case "end in order":
			<-ctx.Done()
			time.Sleep(300 * time.Millisecond) // the probes are being removed
		case "print to a stuck terminal":
			for {
				if _, err := os.Stdout.Write(make([]byte, 4096)); err != nil {
					return err
				}
			}
		}
		return nil
	})
	require.NoError(t, err)
	if does == "end by itself" {
		time.Sleep(3 * wait) // no one is waiting for it
	}
}

// s3slower ends when it is told to, whatever becomes of its output.
func TestEndsWhenInterrupted(t *testing.T) {
	const long = time.Minute
	for name, tc := range map[string]struct {
		does    string
		wait    time.Duration
		signal  syscall.Signal
		times   int           // that it is sent
		every   time.Duration // between them
		ignored bool          // SIGINT is, at the start
		want    string
	}{
		"SIGTERM": {"end in order", long, syscall.SIGTERM, 1, 0, false, "exit status 0"},
		"Ctrl-C":  {"end in order", long, syscall.SIGINT, 1, 0, false, "exit status 0"},
		// As timeout(1) does: to the process, and to its group.
		"one that comes twice":   {"end in order", long, syscall.SIGTERM, 2, 20 * time.Millisecond, false, "exit status 0"},
		"stuck":                  {"print to a stuck terminal", 500 * time.Millisecond, syscall.SIGTERM, 1, 0, false, "exit status 1"},
		"stuck, Ctrl-C twice":    {"print to a stuck terminal", long, syscall.SIGINT, 2, time.Second, false, "exit status 1"},
		"stuck, in a background": {"print to a stuck terminal", long, syscall.SIGINT, 2, time.Second, true, "exit status 1"},
		"not told to":            {"end by itself", 300 * time.Millisecond, 0, 0, 0, false, "exit status 0"},
	} {
		t.Run(name, func(t *testing.T) {
			child := exec.Command(os.Args[0], "-test.run=^TestInterruptedChild$")
			if tc.ignored { // as a shell does for what a script starts with &
				child = exec.Command("sh", "-c", `trap "" INT; exec "$0" "$@"`, child.Path, child.Args[1])
			}
			child.Env = append(os.Environ(), childDoes+"="+tc.does, childWait+"="+tc.wait.String())
			var said bytes.Buffer
			child.Stderr = &said
			out, err := child.StdoutPipe()
			require.NoError(t, err)
			require.NoError(t, child.Start())
			defer func() { _ = child.Process.Kill() }()
			line, err := bufio.NewReader(out).ReadString('\n')
			require.NoError(t, err)
			require.Equal(t, "ready\n", line)
			time.Sleep(100 * time.Millisecond) // for the pipe to be full

			ended := make(chan string, 1)
			told := time.Now()
			go func() {
				_ = child.Wait()
				ended <- child.ProcessState.String()
			}()
			for i := range tc.times {
				if i > 0 {
					time.Sleep(tc.every)
				}
				_ = child.Process.Signal(tc.signal)
			}
			select {
			case state := <-ended:
				assert.Equal(t, tc.want, state)
			case <-time.After(10 * time.Second):
				t.Fatal("it has not ended")
			}
			if name == "stuck" {
				assert.GreaterOrEqual(t, time.Since(told), tc.wait, "it has that long to end in order")
				assert.Contains(t, said.String(), "could not end in order")
			}
		})
	}
}

// The service's requests are in its log. In the journal they would be a second
// time, for whoever may read that.
func TestServicePrintsNoRequests(t *testing.T) {
	unit, err := os.ReadFile("../../systemd/s3slower.service")
	require.NoError(t, err)
	start := regexp.MustCompile(`(?m)^ExecStart=/usr/bin/s3slower (.*) --config /etc/s3slower/s3slower\.yaml$`).FindSubmatch(unit)
	require.NotNil(t, start)
	shipped, err := os.ReadFile("../../s3slower.yaml")
	require.NoError(t, err)

	cfg, err := execute(t, string(shipped), strings.Fields(string(start[1]))...)
	require.NoError(t, err)
	assert.False(t, cfg.EnableTerminal, "prints requests")
	assert.True(t, cfg.EnableLogging, "writes the request log")
	assert.True(t, cfg.EnablePrometheus, "serves the metrics")
}

// Were systemd to wait for less, it would kill what is ending in order.
func TestSystemdWaitsLonger(t *testing.T) {
	unit, err := os.ReadFile("../../systemd/s3slower.service")
	require.NoError(t, err)
	stop := regexp.MustCompile(`(?m)^TimeoutStopSec=(\d+)$`).FindSubmatch(unit)
	require.NotNil(t, stop)
	seconds, err := strconv.Atoi(string(stop[1]))
	require.NoError(t, err)
	assert.Less(t, endWait, time.Duration(seconds)*time.Second)
}
