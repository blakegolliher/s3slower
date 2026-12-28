package cmd

import (
	"bufio"
	"context"
	"os"
	"os/exec"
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
		does   string
		wait   time.Duration
		signal syscall.Signal
		again  bool // the signal is sent until the child has ended
		want   string
	}{
		"SIGTERM":       {"end in order", long, syscall.SIGTERM, false, "exit status 0"},
		"Ctrl-C":        {"end in order", long, syscall.SIGINT, false, "exit status 0"},
		"stuck":         {"print to a stuck terminal", 500 * time.Millisecond, syscall.SIGTERM, false, "exit status 1"},
		"stuck, twice":  {"print to a stuck terminal", long, syscall.SIGINT, true, "signal: interrupt"},
		"not a request": {"end by itself", 300 * time.Millisecond, 0, false, "exit status 0"},
	} {
		t.Run(name, func(t *testing.T) {
			child := exec.Command(os.Args[0], "-test.run=^TestInterruptedChild$")
			child.Env = append(os.Environ(), childDoes+"="+tc.does, childWait+"="+tc.wait.String())
			out, err := child.StdoutPipe()
			require.NoError(t, err)
			require.NoError(t, child.Start())
			defer func() { _ = child.Process.Kill() }()
			line, err := bufio.NewReader(out).ReadString('\n')
			require.NoError(t, err)
			require.Equal(t, "ready\n", line)
			time.Sleep(100 * time.Millisecond) // for the pipe to be full

			ended := make(chan *os.ProcessState, 1)
			go func() {
				state, _ := child.Process.Wait()
				ended <- state
			}()
			tell := func() {
				if tc.signal != 0 {
					_ = child.Process.Signal(tc.signal)
				}
			}
			told := time.Now()
			tell()
			for time.Since(told) < 10*time.Second {
				select {
				case state := <-ended:
					assert.Equal(t, tc.want, state.String())
					if tc.want == "exit status 1" {
						assert.GreaterOrEqual(t, time.Since(told), tc.wait, "it has that long to end in order")
					}
					return
				case <-time.After(50 * time.Millisecond):
					if tc.again {
						tell()
					}
				}
			}
			t.Fatal("it has not ended")
		})
	}
}
