package main

import (
	"bufio"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The program itself, with its probes in the kernel: it ends when it is told
// to, with a request on its output that nobody reads, too.
func TestLiveEnd(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root: make test-privileged")
	}
	s3 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "hello")
	}))
	defer s3.Close()
	request := func() {
		r, err := http.NewRequest(http.MethodGet, s3.URL+"/bucket/key", nil)
		require.NoError(t, err)
		r.Header.Set("X-Amz-Date", "20260101T000000Z")
		response, err := http.DefaultClient.Do(r)
		require.NoError(t, err)
		_, _ = io.Copy(io.Discard, response.Body)
		response.Body.Close()
	}
	for name, tc := range map[string]struct {
		stuck bool
		want  string
	}{
		"in_order": {false, "exit status 0"},
		"stuck":    {true, "exit status 1"},
	} {
		t.Run(name, func(t *testing.T) {
			child := exec.Command(os.Args[0], "attach", "--no-log", "--pid", strconv.Itoa(os.Getpid()))
			child.Env = append(os.Environ(), asMain+"=1")
			out, err := child.StdoutPipe()
			require.NoError(t, err)
			said, err := child.StderrPipe()
			require.NoError(t, err)
			require.NoError(t, child.Start())
			defer func() { _ = child.Process.Kill() }()
			// The reads below have no other limit: they end with the child.
			defer time.AfterFunc(time.Minute, func() { _ = child.Process.Kill() }).Stop()
			messages := bufio.NewReader(said)
			for line := ""; !strings.Contains(line, "tracer started"); {
				line, err = messages.ReadString('\n')
				require.NoError(t, err)
			}
			go func() { _, _ = io.Copy(io.Discard, messages) }()

			request()
			table := bufio.NewReader(out)
			for line := ""; !strings.HasSuffix(line, " key\n"); {
				line, err = table.ReadString('\n')
				require.NoError(t, err)
			}
			if tc.stuck {
				for range 1500 { // more than a pipe takes
					request()
				}
				time.Sleep(200 * time.Millisecond)
			}

			ended := make(chan string, 1)
			require.NoError(t, child.Process.Signal(syscall.SIGTERM))
			go func() {
				state, _ := child.Process.Wait()
				ended <- state.String()
			}()
			if tc.stuck {
				select {
				case state := <-ended:
					t.Fatalf("it was not stuck: %s", state)
				case <-time.After(5 * time.Second):
				}
				require.NoError(t, child.Process.Signal(syscall.SIGTERM))
			}
			select {
			case state := <-ended:
				assert.Equal(t, tc.want, state)
			case <-time.After(20 * time.Second):
				t.Fatal("it has not ended")
			}
		})
	}
}
