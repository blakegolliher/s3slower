package ebpf

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/s3slower/s3slower/internal/event"
)

// These tests put the probes on and watch real clients on this machine. Only
// the clients started here are reported. They take root:
//
//	go test -exec sudo -run TestLive -v ./internal/ebpf

const (
	uploadTime = 60 * time.Millisecond // what the server takes over an upload
	partTime   = 20 * time.Millisecond // and from one part of a response to the next
)

// liveScenario is an upload: how the server answers it, and how the client
// reads that.
type liveScenario struct {
	name     string
	waits    bool     // the client sends the body after an interim response
	early    []string // what the server sends once it has the head, in parts
	late     []string // and what once it has the body, uploadTime later
	readSize int
	status   int
	head     string // of the upload if it is not putHead, and its body then
	body     string
}

var liveScenarios = []liveScenario{
	{"interim_apart", true, []string{interim}, []string{final}, 4096, 200, "", ""},
	{"interim_with_the_final", false, nil, []string{interim + noContent}, 4096, 204, "", ""},
	{"interim_with_half_the_status_line", false, nil, []string{interim + "HTTP/1.1 2", "04 No Content\r\n\r\n"}, 4096, 204, "", ""},
	{"early_hints", true, []string{earlyHints(172)}, []string{final}, 4096, 200, "", ""},
	{"early_hints_in_parts", true, []string{earlyHints(300)[:100], earlyHints(300)[100:]}, []string{final}, 4096, 200, "", ""},
	{"rejected_before_the_upload", true, []string{rejection}, nil, 4096, 403, "", ""},
	{"byte_by_byte", true, []string{interim}, []string{noContent}, 1, 204, "", ""},
	{"cut_in_the_status_line", true, []string{interim}, []string{final[:9], final[9:]}, 4096, 200, "", ""},
	{"cut_after_the_status_line", true, []string{interim}, []string{final[:17], final[17:]}, 4096, 200, "", ""},
	{"cut_everywhere", false, nil, []string{final[:3], final[3:12], final[12:30], final[30:45], final[45:]}, 4096, 200, "", ""},
	{"request_as_the_body", true, []string{interim}, []string{final}, 4096, 200, longUpload, getHead},
}

// longUpload is a head of which the end is not captured. With another path it
// has another length, but no less than this.
var longUpload = strings.Replace(strings.Replace(putHead, "Content-Length: 40", fmt.Sprintf("Content-Length: %d", len(getHead)), 1),
	"Expect:", "x-amz-meta-a: "+strings.Repeat("x", 2000)+"\r\nExpect:", 1)

// parts returns the head and the body of the upload.
func (s liveScenario) parts() (head, body string) {
	if s.head == "" {
		s.head, s.body = putHead, uploadBody
	}
	return strings.Replace(s.head, "/b/k ", "/b/"+s.name+" ", 1), s.body
}

// serve answers the requests on a connection: uploads as the scenario named by
// the last part of their path says, others with final. That of /b/slow comes
// late, and that of /b/split in two parts.
func serve(c net.Conn) {
	defer c.Close()
	in := bufio.NewReader(c)
	head := func() (string, bool) {
		var b strings.Builder
		for !strings.HasSuffix(b.String(), "\r\n\r\n") {
			line, err := in.ReadString('\n')
			if err != nil {
				return "", false
			}
			b.WriteString(line)
		}
		return b.String(), true
	}
	send := func(parts []string) {
		for i, part := range parts {
			if i > 0 {
				time.Sleep(partTime) // so that they are read apart
			}
			io.WriteString(c, part)
		}
	}
	for {
		request, ok := head()
		if !ok {
			return
		}
		if !strings.HasPrefix(request, "PUT") {
			switch {
			case strings.Contains(request, "/b/slow "):
				time.Sleep(2 * partTime)
				send([]string{final})
			case strings.Contains(request, "/b/split "):
				send([]string{final[:9], final[9:20], final[20:]})
			default:
				send([]string{final})
			}
			continue
		}
		for _, s := range liveScenarios {
			if !strings.Contains(request, "/b/"+s.name+" ") {
				continue
			}
			send(s.early)
			if s.late != nil {
				_, body := s.parts()
				if _, err := io.CopyN(io.Discard, in, int64(len(body))); err != nil {
					return
				}
				time.Sleep(uploadTime)
				send(s.late)
			}
		}
	}
}

// listen starts a server and returns its address.
func listen(t *testing.T, secure bool) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { l.Close() })
	address := l.Addr().String()
	if secure {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		template := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
		cert, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
		require.NoError(t, err)
		l = tls.NewListener(l, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{cert}, PrivateKey: key}}})
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go serve(c)
		}
	}()
	return address
}

// liveClient is a client in a process of its own, which does as it is told on
// its standard input. s3slower does not trace Go's TLS in its own process.
type liveClient struct {
	in  io.Writer
	out *bufio.Reader
}

// pythonSource is a client whose TLS is OpenSSL's.
const pythonSource = `
import socket, ssl, sys
host, port = sys.argv[1].split(":")
s = None
for line in sys.stdin:
    op, arg = line.split()
    if op == "connect":
        if s:
            s.close()
        s = None
        s = socket.create_connection((host, int(port)))
        if arg == "true":
            s = ssl._create_unverified_context().wrap_socket(s)
        print("ok", flush=True)
    elif op == "send":
        s.sendall(bytes.fromhex(arg))
        print("ok", flush=True)
    else:
        print("got", s.recv(int(arg)).hex(), flush=True)
`

const goClientEnv = "S3SLOWER_LIVE_CLIENT"

// TestGoClient is not a test but the same client in Go, run by TestLive.
func TestGoClient(t *testing.T) {
	address := os.Getenv(goClientEnv)
	if address == "" {
		t.Skip("TestLive runs this")
	}
	var c net.Conn
	for in := bufio.NewScanner(os.Stdin); in.Scan(); {
		op, arg, _ := strings.Cut(in.Text(), " ")
		var err error
		answer := "ok"
		switch op {
		case "connect":
			if c != nil {
				c.Close()
			}
			if arg == "true" {
				c, err = tls.Dial("tcp", address, &tls.Config{InsecureSkipVerify: true})
			} else {
				c, err = net.Dial("tcp", address)
			}
		case "send":
			var data []byte
			if data, err = hex.DecodeString(arg); err == nil {
				_, err = c.Write(data)
			}
		default:
			size, _ := strconv.Atoi(arg)
			buf := make([]byte, size)
			var n int
			n, err = c.Read(buf)
			answer = "got " + hex.EncodeToString(buf[:n])
		}
		require.NoError(t, err)
		fmt.Println(answer)
	}
}

func startClient(t *testing.T, python bool, address string) (client liveClient, pid int) {
	t.Helper()
	self, err := os.Executable()
	require.NoError(t, err)
	cmd := exec.Command(self, "-test.run=^TestGoClient$")
	cmd.Env = append(os.Environ(), goClientEnv+"="+address)
	if python {
		cmd = exec.Command("python3", "-c", pythonSource, address)
	}
	cmd.Stderr = os.Stderr
	in, err := cmd.StdinPipe()
	require.NoError(t, err)
	out, err := cmd.StdoutPipe()
	require.NoError(t, err)
	if err := cmd.Start(); err != nil {
		t.Skip("the client could not be started: ", err)
	}
	t.Cleanup(func() { in.Close(); cmd.Wait() })
	return liveClient{in, bufio.NewReader(out)}, cmd.Process.Pid
}

func (c liveClient) do(op string, arg any) (string, error) {
	if _, err := fmt.Fprintln(c.in, op, arg); err != nil {
		return "", err
	}
	line, err := c.out.ReadString('\n')
	return strings.TrimSpace(strings.TrimPrefix(line, "got")), err
}

func (c liveClient) Write(p []byte) (int, error) {
	_, err := c.do("send", hex.EncodeToString(p))
	return len(p), err
}

func (c liveClient) Read(p []byte) (int, error) {
	answer, err := c.do("read", len(p))
	if err != nil {
		return 0, err
	}
	data, err := hex.DecodeString(answer)
	if err == nil && len(data) == 0 {
		return 0, io.EOF
	}
	return copy(p, data), err
}

// readResponse reads up to the end of a response's head, or with final of the
// first that is not interim, and returns what it read.
func readResponse(t *testing.T, c io.Reader, got []byte, size int, final bool) []byte {
	t.Helper()
	buf := make([]byte, size)
	for {
		for rest := got; ; {
			head, after, whole := bytes.Cut(rest, []byte("\r\n\r\n"))
			if !whole {
				break
			}
			if !final || !bytes.HasPrefix(head, []byte("HTTP/1.1 1")) {
				return got
			}
			rest = after
		}
		n, err := c.Read(buf)
		require.NoError(t, err, "after %q", got)
		got = append(got, buf[:n]...)
	}
}

func TestLive(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("putting probes on takes root")
	}
	clients := []struct {
		name   string
		secure bool
		python bool
	}{
		{"http", false, false},
		{"http_from_python", false, true},
		{"openssl", true, true},
		{"go_tls", true, false},
	}
	for _, client := range clients {
		t.Run(client.name, func(t *testing.T) {
			c, pid := startClient(t, client.python, listen(t, client.secure))
			p, err := NewPipeline(PipelineConfig{Mode: ProbeModeAuto, TargetPID: uint32(pid)})
			require.NoError(t, err)
			p.SetDropCallback(func(reason string, n uint64) { t.Errorf("%d events dropped: %s", n, reason) })
			require.NoError(t, p.Start())
			defer p.Stop()

			next := func() *event.S3Event {
				select {
				case e := <-p.Events():
					return e
				case <-time.After(3 * time.Second):
					require.Fail(t, "the request was not reported")
					return nil
				}
			}
			connect := func() {
				_, err := c.do("connect", client.secure)
				require.NoError(t, err)
			}
			send := func(path string) {
				_, err := io.WriteString(c, strings.Replace(getHead, "/b/other", path, 1))
				require.NoError(t, err)
				readResponse(t, c, nil, 4096, true)
			}
			get := func() {
				send("/b/other")
				e := next()
				assert.Equal(t, "/b/other", e.Path, "the next request")
				assert.Equal(t, 200, e.StatusCode)
			}
			connect()
			for _, s := range liveScenarios {
				t.Run(s.name, func(t *testing.T) {
					head, body := s.parts()
					began := time.Now()
					_, err := io.WriteString(c, head)
					require.NoError(t, err)
					var got []byte
					if s.waits {
						got = readResponse(t, c, got, s.readSize, false)
					}
					if s.late != nil {
						_, err = io.WriteString(c, body)
						require.NoError(t, err)
						readResponse(t, c, got, s.readSize, true)
					}
					took := time.Since(began)

					e := next()
					assert.Equal(t, "/b/"+s.name, e.Path)
					assert.Equal(t, "PUT_OBJECT", string(e.Operation))
					assert.Equal(t, s.status, e.StatusCode)
					latency := time.Duration(e.LatencyUs) * time.Microsecond
					assert.Equal(t, uint64(len(body)), e.RequestSize)
					if s.status != 204 {
						assert.Equal(t, uint64(len("payload")), e.ResponseSize)
					}
					assert.LessOrEqual(t, latency, took)
					if s.late != nil {
						assert.GreaterOrEqual(t, latency, uploadTime, "the upload is part of the request")
						rest := time.Duration(len(s.late)-1) * partTime
						assert.LessOrEqual(t, latency, took-rest, "what follows the first byte is not")
					}
					t.Logf("%s %d in %v, the client counted %v", e.Operation, e.StatusCode, latency, took)
					get()
				})
			}

			// The least latency goes by the first byte.
			require.NoError(t, p.SetMinLatency(uint64(partTime.Milliseconds())))
			for range 5 {
				send("/b/split")
				send("/b/slow")
				e := next()
				assert.Equal(t, "/b/slow", e.Path)
				assert.GreaterOrEqual(t, e.LatencyMs, float64(2*partTime.Milliseconds()))
			}
			require.NoError(t, p.SetMinLatency(0))

			// The new connection has the file descriptor of the one before,
			// and may have its address.
			_, err = io.WriteString(c, strings.Replace(putHead, "/b/k ", "/b/given_up ", 1)+uploadBody[:20])
			require.NoError(t, err)
			connect()
			get()
			time.Sleep(100 * time.Millisecond)
			assert.Empty(t, p.Events(), "requests reported twice")
		})
	}
}

// receive is a system call that takes in bytes, as a client makes it.
type receive struct {
	name string
	call func(fd int, p []byte) (int, error)
}

var receives = []receive{
	{"read", syscall.Read},
	{"recvfrom", func(fd int, p []byte) (int, error) {
		n, _, err := syscall.Recvfrom(fd, p, 0)
		return n, err
	}},
	{"readv", func(fd int, p []byte) (int, error) {
		vec := syscall.Iovec{Base: &p[0]}
		vec.SetLen(len(p))
		n, _, errno := syscall.Syscall(syscall.SYS_READV, uintptr(fd), uintptr(unsafe.Pointer(&vec)), 1)
		if errno != 0 {
			return 0, errno
		}
		return int(n), nil
	}},
	{"recvmsg", func(fd int, p []byte) (int, error) {
		n, _, _, _, err := syscall.Recvmsg(fd, p, nil, 0)
		return n, err
	}},
}

// possibleCPUs is how many CPUs the kernel is prepared for.
func possibleCPUs(t *testing.T) int {
	t.Helper()
	list, err := os.ReadFile("/sys/devices/system/cpu/possible")
	require.NoError(t, err)
	_, last, _ := strings.Cut(strings.TrimSpace(string(list)), "-")
	n, _ := strconv.Atoi(last)
	return n + 1
}

// A thread that waits for input is in the middle of its call for as long as it
// waits. However many there are on the host, responses are not missed.
func TestLiveManyThreadsWaiting(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("putting probes on takes root")
	}
	p, err := NewPipeline(PipelineConfig{Mode: ProbeModeHTTP, TargetPID: uint32(os.Getpid())})
	require.NoError(t, err)
	require.NoError(t, p.Start())
	defer p.Stop()
	address := listen(t, false)

	for _, receive := range receives {
		t.Run(receive.name, func(t *testing.T) {
			// A kretprobe follows 2 calls for each CPU, and at least 10.
			for range 2*possibleCPUs(t) + 20 {
				pair, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
				require.NoError(t, err)
				done := make(chan struct{})
				go func() {
					defer close(done)
					_, _ = receive.call(pair[0], make([]byte, 1))
				}()
				defer func() {
					syscall.Close(pair[1])
					<-done
					syscall.Close(pair[0])
				}()
			}
			time.Sleep(200 * time.Millisecond) // for them all to wait

			c, err := net.Dial("tcp", address)
			require.NoError(t, err)
			defer c.Close()
			f, err := c.(*net.TCPConn).File() // blocks, and is not Go's to read
			require.NoError(t, err)
			defer f.Close()
			fd := int(f.Fd())
			const requests = 5
			for range requests {
				_, err = syscall.Write(fd, []byte(getHead))
				require.NoError(t, err)
				buf := make([]byte, 4096)
				n, err := receive.call(fd, buf)
				require.NoError(t, err)
				require.Equal(t, final, string(buf[:n]))
			}
			for i := range requests {
				select {
				case e := <-p.Events():
					assert.Equal(t, 200, e.StatusCode)
				case <-time.After(2 * time.Second):
					t.Fatalf("%d of %d requests were reported", i, requests)
				}
			}
		})
	}
	time.Sleep(100 * time.Millisecond)
	assert.Empty(t, p.Events(), "requests reported twice")
}

// A read that was waiting before the request was sent, by another thread, is
// not looked at: s3slower follows reads on connections with a request, and not
// every read of every process. The request is missed. This is known, and in the
// README. No other request may be taken for it, nor its response for another's.
func TestLiveReadThatWasWaiting(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("putting probes on takes root")
	}
	p, err := NewPipeline(PipelineConfig{Mode: ProbeModeHTTP, TargetPID: uint32(os.Getpid())})
	require.NoError(t, err)
	require.NoError(t, p.Start())
	defer p.Stop()
	address := listen(t, false)

	for _, receive := range receives {
		t.Run(receive.name, func(t *testing.T) {
			c, err := net.Dial("tcp", address)
			require.NoError(t, err)
			defer c.Close()
			f, err := c.(*net.TCPConn).File() // blocks, and is not Go's to read
			require.NoError(t, err)
			defer f.Close()
			fd := int(f.Fd())
			request := func(path string) {
				_, err := syscall.Write(fd, []byte(strings.Replace(getHead, "/b/other", path, 1)))
				assert.NoError(t, err)
			}
			read := func() {
				buf := make([]byte, 4096)
				n, err := receive.call(fd, buf)
				assert.NoError(t, err)
				assert.Equal(t, final, string(buf[:n]))
			}
			for range 3 {
				done := make(chan struct{})
				go func() { defer close(done); read() }()
				time.Sleep(50 * time.Millisecond) // for it to wait
				request("/b/missed")
				<-done

				request("/b/seen")
				read()
				select {
				case e := <-p.Events():
					assert.Equal(t, "/b/seen", e.Path)
					assert.Equal(t, 200, e.StatusCode)
					assert.Less(t, e.LatencyMs, 50.0, "the time of the one that was missed")
				case <-time.After(2 * time.Second):
					t.Fatal("the request was not reported")
				}
			}
		})
	}
	time.Sleep(100 * time.Millisecond)
	assert.Empty(t, p.Events())
}

// code32 is 32-bit machine code.
type code32 []byte

// call makes a system call the way 32-bit programs do. The registers of its
// other arguments are 0 from the start of the program.
func (c *code32) call(number, b, cx, d uint32) {
	for _, mov := range []struct {
		op    byte
		value uint32
	}{{0xb8, number}, {0xbb, b}, {0xb9, cx}, {0xba, d}} {
		*c = binary.LittleEndian.AppendUint32(append(*c, mov.op), mov.value)
	}
	*c = append(*c, 0xcd, 0x80) // int 0x80
}

// store writes a value to memory.
func (c *code32) store(address, value uint32) {
	*c = binary.LittleEndian.AppendUint32(append(*c, 0xc7, 0x05), address)
	*c = binary.LittleEndian.AppendUint32(*c, value)
}

const (
	base32   = 0x10000 // where a program32 is in memory
	buffer32 = 0x20000 // and where it has room for a response
	args32   = 0x21000 // and for the arguments of socketcall
)

// program32 returns a 32-bit program that waits for the end of its standard
// input, sends a request on file descriptor 3 and takes in the response.
func program32(t *testing.T, receive func(*code32)) []byte {
	t.Helper()
	const exit, read, write = 1, 3, 4
	header := elf.Header32{
		Type: uint16(elf.ET_EXEC), Machine: uint16(elf.EM_386), Version: 1,
		Phoff: uint32(binary.Size(elf.Header32{})), Phnum: 1,
		Ehsize: uint16(binary.Size(elf.Header32{})), Phentsize: uint16(binary.Size(elf.Prog32{})),
	}
	copy(header.Ident[:], elf.ELFMAG)
	header.Ident[elf.EI_CLASS] = byte(elf.ELFCLASS32)
	header.Ident[elf.EI_DATA] = byte(elf.ELFDATA2LSB)
	header.Ident[elf.EI_VERSION] = byte(elf.EV_CURRENT)
	request := base32 + uint32(binary.Size(header)+binary.Size(elf.Prog32{}))
	header.Entry = request + uint32(len(getHead))

	var code code32
	code.call(read, 0, buffer32, 1)
	code.call(write, 3, request, uint32(len(getHead)))
	receive(&code)
	code.call(exit, 0, 0, 0)

	var out bytes.Buffer
	for _, part := range []any{header, elf.Prog32{
		Type: uint32(elf.PT_LOAD), Vaddr: base32, Paddr: base32, Align: 0x1000,
		Filesz: header.Entry - base32 + uint32(len(code)), Memsz: args32 + 0x1000 - base32,
		Flags: uint32(elf.PF_R | elf.PF_W | elf.PF_X),
	}, []byte(getHead), []byte(code)} {
		require.NoError(t, binary.Write(&out, binary.LittleEndian, part))
	}
	return out.Bytes()
}

// The kernel's tracepoints do not tell of the system calls of 32-bit programs.
func TestLive32Bit(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("putting probes on takes root")
	}
	address := listen(t, false)
	for name, receive := range map[string]func(*code32){
		"read":     func(c *code32) { c.call(3, 3, buffer32, 4096) },
		"recvfrom": func(c *code32) { c.call(371, 3, buffer32, 4096) },
		"socketcall": func(c *code32) { // what recv does in most C libraries
			c.store(args32, 3)
			c.store(args32+4, buffer32)
			c.store(args32+8, 4096)
			c.call(102, 10, args32, 0)
		},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "client32")
			require.NoError(t, os.WriteFile(path, program32(t, receive), 0o700))
			c, err := net.Dial("tcp", address)
			require.NoError(t, err)
			defer c.Close()
			f, err := c.(*net.TCPConn).File()
			require.NoError(t, err)
			defer f.Close()

			cmd := exec.Command(path)
			cmd.ExtraFiles = []*os.File{f}
			start, err := cmd.StdinPipe()
			require.NoError(t, err)
			if err := cmd.Start(); err != nil {
				t.Skip("no 32-bit programs here: ", err)
			}
			p, err := NewPipeline(PipelineConfig{Mode: ProbeModeHTTP, TargetPID: uint32(cmd.Process.Pid)})
			require.NoError(t, err)
			require.NoError(t, p.Start())
			defer p.Stop()
			start.Close()
			require.NoError(t, cmd.Wait())
			select {
			case e := <-p.Events():
				assert.Equal(t, "/b/other", e.Path)
				assert.Equal(t, 200, e.StatusCode)
			case <-time.After(2 * time.Second):
				t.Fatal("the request was not reported")
			}
		})
	}
}
