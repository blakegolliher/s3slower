package ebpf

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const busyClientEnv = "S3SLOWER_BUSY_CLIENT"

// busyRequest is a request that has the number of its client all over it.
func busyRequest(client int) string {
	mark := fmt.Sprintf("%05d-", client)
	return "GET /b/" + strings.Repeat(mark, 200) + " HTTP/1.1\r\nHost: 10.1.2.3\r\nX-Amz-Date: 1\r\n\r\n"
}

// TestBusyClient is not a test but a client of TestLiveBusy, together with its
// server: it sends requests as fast as it can until its input ends.
func TestBusyClient(t *testing.T) {
	client, err := strconv.Atoi(os.Getenv(busyClientEnv))
	if err != nil {
		t.Skip("TestLiveBusy runs this")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	cert, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	near, far := net.Pipe()
	request := busyRequest(client)
	response := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n", client)
	go func() {
		c := tls.Server(far, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{cert}, PrivateKey: key}}})
		buf := make([]byte, len(request))
		for {
			if _, err := io.ReadFull(c, buf); err != nil {
				return
			}
			if _, err := io.WriteString(c, response); err != nil {
				return
			}
		}
	}()
	c := tls.Client(near, &tls.Config{InsecureSkipVerify: true})
	require.NoError(t, c.Handshake())
	in := bufio.NewReader(os.Stdin)
	_, err = in.ReadString('\n')
	require.NoError(t, err)
	ended := make(chan struct{})
	go func() {
		_, _ = in.ReadString('\n')
		close(ended)
	}()
	buf := make([]byte, 4096)
	for {
		select {
		case <-ended:
			return
		default:
		}
		_, err := io.WriteString(c, request)
		require.NoError(t, err)
		_, err = c.Read(buf)
		require.NoError(t, err)
	}
}

// With more clients than CPUs, one is often interrupted by another, also where
// it is in the middle of a probe if the kernel is built to allow that.
func TestLiveBusy(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("putting probes on takes root")
	}
	self, err := os.Executable()
	require.NoError(t, err)
	p, err := NewPipeline(PipelineConfig{Mode: ProbeModeGoTLS, LibraryPath: self, BufferSize: 1 << 16, PerfBufferKB: 16384})
	require.NoError(t, err)
	require.NoError(t, p.Start())
	defer p.Stop()

	clients := min(8*runtime.NumCPU(), 128)
	var inputs []io.WriteCloser
	for i := range clients {
		cmd := exec.Command(self, "-test.run=^TestBusyClient$")
		cmd.Env = append(os.Environ(), fmt.Sprintf("%s=%d", busyClientEnv, 10001+i), "GOMAXPROCS=1")
		cmd.Stderr = os.Stderr
		in, err := cmd.StdinPipe()
		require.NoError(t, err)
		require.NoError(t, cmd.Start())
		defer cmd.Wait()
		defer in.Close()
		inputs = append(inputs, in)
	}
	for _, in := range inputs {
		_, err := io.WriteString(in, "go\n")
		require.NoError(t, err)
	}
	seen, mixed := 0, 0
	for end := time.After(8 * time.Second); ; {
		select {
		case e := <-p.Events():
			seen++
			mark := fmt.Sprintf("%05d-", e.ResponseSize)
			if e.Path != "/b/"+strings.Repeat(mark, 200) {
				if mixed++; mixed <= 5 {
					t.Logf("a request of client %d was reported as %.80s", e.ResponseSize, e.Path)
				}
			}
			continue
		case <-end:
		}
		break
	}
	t.Logf("%d clients on %d CPUs: %d requests, %d of them mixed up", clients, runtime.NumCPU(), seen, mixed)
	assert.Zero(t, mixed)
	assert.NotZero(t, seen)
}
