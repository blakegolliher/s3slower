package ebpf

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/s3slower/s3slower/internal/event"
)

// The BPF programs decide which reads and writes make a request before any Go
// code sees it. These tests run them as an ordinary program: see
// testdata/host/host.c. What it reports goes through the pipeline, so that
// what is tested is what the user gets.

// host is the BPF programs, called as the kernel would.
type host struct {
	t        *testing.T
	in       io.Writer
	out      *bufio.Reader
	pipeline *Pipeline
	raw      []*RawEvent
}

func newHost(t *testing.T) *host {
	t.Helper()
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Skip("a C compiler is needed to build the BPF programs for this machine")
	}
	path := filepath.Join(t.TempDir(), "host")
	output, err := exec.Command(cc, "-std=gnu11", "-w", "-O1", "-g", "-Itestdata/host", "-Ibpf",
		"-o", path, "testdata/host/host.c").CombinedOutput()
	require.NoError(t, err, "%s", output)

	cmd := exec.Command(path)
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	require.NoError(t, err)
	stdout, err := cmd.StdoutPipe()
	require.NoError(t, err)
	require.NoError(t, cmd.Start())
	t.Cleanup(func() {
		stdin.Close()
		assert.NoError(t, cmd.Wait())
	})
	return &host{
		t: t, in: stdin, out: bufio.NewReaderSize(stdout, 1<<16),
		pipeline: newPipeline(NewMockTracer(), NewMockLibraryFinder(), PipelineConfig{BufferSize: 100}),
	}
}

// do has the host carry out a command and returns the requests it reported.
func (h *host) do(format string, args ...any) []*event.S3Event {
	h.t.Helper()
	command := fmt.Sprintf(format, args...)
	_, err := fmt.Fprintln(h.in, command)
	require.NoError(h.t, err)
	for {
		line, err := h.out.ReadString('\n')
		require.NoError(h.t, err, "after %.80s", command)
		kind, rest, _ := strings.Cut(strings.TrimSpace(line), " ")
		switch kind {
		case "ok":
			var events []*event.S3Event
			for len(h.pipeline.Events()) > 0 {
				events = append(events, <-h.pipeline.Events())
			}
			return events
		case "event":
			data, err := hex.DecodeString(rest)
			require.NoError(h.t, err)
			raw, err := parseRawEvent(data)
			require.NoError(h.t, err)
			h.raw = append(h.raw, raw)
			h.pipeline.handleEvent(raw)
		case "fault":
			h.t.Errorf("read past the end of what the process passed: %s, after %.80s", rest, command)
		default:
			h.t.Fatalf("unexpected answer %q to %.80s", line, command)
		}
	}
}

// transport is a way for a client to use a connection: the calls it makes.
type transport struct {
	name       string
	send, recv string
	renew      string // the call that tells a new connection from the last one
}

var transports = []transport{
	{"http", "write", "read", "connect"},
	{"http_sendto", "sendto", "recvfrom", "connect"},
	{"http_vectors", "writev", "readv", "connect"},
	{"http_messages", "sendmsg", "recvmsg", "connect"},
	{"http_of_32_bits", "sendto", "recvfrom_32", "connect"},
	{"openssl", "ssl_write", "ssl_read", "tls_free"},
	{"openssl_ex", "ssl_write", "ssl_read_ex", "tls_free"},
	{"gnutls", "gnutls_send", "gnutls_recv", "tls_free"},
	{"nss", "pr_write", "pr_read", "tls_free"},
	{"go", "go_write", "go_read", "go_close"},
}

// conn is a connection of a client.
type conn struct {
	*host
	transport
	id uint64
}

func toHex(parts []string) string {
	encoded := make([]string, len(parts))
	for i, part := range parts {
		encoded[i] = hex.EncodeToString([]byte(part))
	}
	return strings.Join(encoded, ",")
}

const testPID = 4242

// write sends data. More than one part is a vector.
func (c conn) write(parts ...string) []*event.S3Event {
	c.t.Helper()
	return c.do("%s %d 1 %d %s", c.send, testPID, c.id, toHex(parts))
}

func (c conn) read(data string) []*event.S3Event {
	c.t.Helper()
	if c.recv == "go_read" {
		// With the connection's own goroutine. Two programs make it one.
		c.do("go_read_enter %d 77 %d", testPID, c.id)
		return c.do("go_read_return %d 77 %d %s", testPID, c.id, toHex([]string{data}))
	}
	return c.do("%s %d 1 %d %s", c.recv, testPID, c.id, toHex([]string{data}))
}

func (h *host) at(us int) { h.do("time %d", us) }

// eachTransport runs a test for each way of using a connection.
func eachTransport(t *testing.T, test func(t *testing.T, c conn)) {
	t.Helper()
	h := newHost(t)
	for i, l := range transports {
		t.Run(l.name, func(t *testing.T) {
			on := *h
			on.t = t
			on.at(0)
			test(t, conn{&on, l, uint64(10 + i)})
			on.at(1_000_000)
			assert.Empty(t, on.pending(), "requests left without an answer")
		})
	}
}

// pending returns the number of pending requests, as text; none is empty.
func (h *host) pending() string {
	_, err := fmt.Fprintln(h.in, "pending")
	require.NoError(h.t, err)
	line, err := h.out.ReadString('\n')
	require.NoError(h.t, err)
	ok, err := h.out.ReadString('\n')
	require.NoError(h.t, err)
	require.Equal(h.t, "ok\n", ok)
	return strings.TrimPrefix(strings.TrimSpace(line), "pending 0")
}

// summary is what a test wants to know of a request.
type summary struct {
	Operation string
	Status    int
	Latency   time.Duration
	Received  uint64
}

func summaries(events []*event.S3Event) []summary {
	var out []summary
	for _, e := range events {
		out = append(out, summary{string(e.Operation), e.StatusCode, time.Duration(e.LatencyUs) * time.Microsecond, e.ResponseSize})
	}
	return out
}

func statuses(events []*event.S3Event) []int {
	var out []int
	for _, e := range events {
		out = append(out, e.StatusCode)
	}
	return out
}

const (
	putHead    = "PUT /b/k HTTP/1.1\r\nHost: 10.0.0.1:9000\r\nx-amz-date: 20260101T000000Z\r\nContent-Length: 40\r\nExpect: 100-continue\r\n\r\n"
	getHead    = "GET /b/other HTTP/1.1\r\nHost: 10.0.0.1:9000\r\nx-amz-date: 20260101T000000Z\r\n\r\n"
	interim    = "HTTP/1.1 100 Continue\r\n\r\n"
	final      = "HTTP/1.1 200 OK\r\nETag: \"x\"\r\nContent-Length: 7\r\n\r\npayload"
	noContent  = "HTTP/1.1 204 No Content\r\n\r\n"
	rejection  = "HTTP/1.1 403 Forbidden\r\nContent-Length: 7\r\n\r\npayload"
	uploadBody = "0123456789012345678901234567890123456789"
)

// earlyHints is an interim response of a given size.
func earlyHints(size int) string {
	const start, end = "HTTP/1.1 103 Early Hints\r\nLink: </", ">; rel=preload\r\n\r\n"
	return start + strings.Repeat("x", size-len(start)-len(end)) + end
}

// followedByAGet checks that the next request on the connection is reported
// for itself.
func followedByAGet(t *testing.T, c conn) {
	t.Helper()
	c.at(500_000)
	assert.Empty(t, c.write(getHead))
	c.at(500_300)
	assert.Equal(t, []summary{{"GET_OBJECT", 200, 300 * time.Microsecond, 7}}, summaries(c.read(final)), "the next request")
}

// However the interim and the final response arrive, one request is reported,
// with the status of the final one and the time until it came.
func TestInterimResponses(t *testing.T) {
	eachTransport(t, func(t *testing.T, c conn) {
		upload := func(t *testing.T, reads []string, want summary) {
			t.Helper()
			c.at(1000)
			assert.Empty(t, c.write(putHead))
			c.at(1100)
			for _, read := range reads[:len(reads)-1] {
				require.Empty(t, summaries(c.read(read)), "%.60q does not have the final response", read)
			}
			assert.Empty(t, c.write(uploadBody))
			c.at(9000)
			assert.Equal(t, []summary{want}, summaries(c.read(reads[len(reads)-1])))
			followedByAGet(t, c)
		}
		put := func(status int, size uint64) summary {
			return summary{"PUT_OBJECT", status, 8 * time.Millisecond, size}
		}

		t.Run("apart", func(t *testing.T) { upload(t, []string{interim, final}, put(200, 7)) })
		t.Run("in_one_read", func(t *testing.T) { upload(t, []string{interim + final}, put(200, 7)) })
		t.Run("in_one_short_read", func(t *testing.T) { upload(t, []string{interim + noContent}, put(204, 0)) })
		t.Run("several", func(t *testing.T) {
			upload(t, []string{interim + earlyHints(200), earlyHints(90) + earlyHints(91) + final}, put(200, 7))
		})
		t.Run("rejected_before_the_upload", func(t *testing.T) { upload(t, []string{rejection}, put(403, 7)) })
		for _, size := range []int{60, 127, 128, 129, 172, 767, 768, 769, 3000} {
			t.Run(fmt.Sprintf("early_hints_of_%d", size), func(t *testing.T) {
				upload(t, []string{earlyHints(size), final}, put(200, 7))
				upload(t, []string{earlyHints(size) + final}, put(200, 7))
				upload(t, []string{earlyHints(size) + noContent}, put(204, 0))
			})
		}
	})
}

// A response may be cut anywhere between two reads. The status comes out all
// the same.
func TestResponseCutAnywhere(t *testing.T) {
	eachTransport(t, func(t *testing.T, c conn) {
		stream := interim + final
		for cut := 1; cut < len(stream); cut++ {
			c.at(1000)
			c.write(putHead)
			c.at(3000)
			events := append(c.read(stream[:cut]), c.read(stream[cut:])...)
			require.Len(t, events, 1, "cut at %d", cut)
			assert.Equal(t, "PUT_OBJECT", string(events[0].Operation))
			assert.Equal(t, uint64(2000), events[0].LatencyUs)
			assert.Equal(t, 200, events[0].StatusCode, "cut at %d", cut)
			followedByAGet(t, c)
		}
	})
}

// The name that a request has is that of the thread that sent it, and so is the
// number. Another one may read the response.
func TestThreadOfARequest(t *testing.T) {
	h := newHost(t)
	for _, l := range transports[:9] {
		h.do("%s %d 21 5 %s", l.send, testPID, toHex([]string{getHead}))
		events := h.do("%s %d 22 5 %s", l.recv, testPID, toHex([]string{final}))
		require.Len(t, events, 1, l.name)
		assert.Equal(t, uint32(testPID), events[0].PID)
		assert.Equal(t, uint32(21), events[0].TID)
	}
}

// botocore reads the line of a response to Expect: 100-continue a byte at a
// time. Others read all of a response's head that way.
func TestResponseReadByteByByte(t *testing.T) {
	eachTransport(t, func(t *testing.T, c conn) {
		slowly := func(s string) (events []*event.S3Event) {
			for i := range len(s) {
				events = append(events, c.read(s[i:i+1])...)
			}
			return events
		}
		start := func() { c.at(1000); c.write(putHead); c.at(2000) }

		start()
		assert.Empty(t, slowly(interim))
		assert.Equal(t, []summary{{"PUT_OBJECT", 200, time.Millisecond, 7}}, summaries(c.read(final)))

		const line = "HTTP/1.1 403 Forbidden\r\n"
		start()
		assert.Empty(t, slowly(line))
		assert.Equal(t, []summary{{"PUT_OBJECT", 403, time.Millisecond, 7}}, summaries(c.read(strings.TrimPrefix(rejection, line))))

		start()
		assert.Empty(t, slowly(interim+line))
		assert.Equal(t, []summary{{"PUT_OBJECT", 403, time.Millisecond, 7}}, summaries(c.read(strings.TrimPrefix(rejection, line))))

		start()
		assert.Equal(t, []summary{{"PUT_OBJECT", 204, time.Millisecond, 0}}, summaries(slowly(interim+noContent)))
		followedByAGet(t, c)
	})
}

// A client can look at bytes before it takes them (MSG_PEEK).
func TestResponsePeekedAt(t *testing.T) {
	eachTransport(t, func(t *testing.T, c conn) {
		for _, peek := range []int{1, 5, 9, 12, 20} {
			c.at(1000)
			c.write(putHead)
			c.read(interim[:peek])
			assert.Empty(t, c.read(interim), "peeked at %d", peek)
			c.at(3000)
			assert.Equal(t, []summary{{"PUT_OBJECT", 200, 2 * time.Millisecond, 7}}, summaries(c.read(final)), "peeked at %d", peek)
		}
	})
}

// Where the start of a response was missed there is no status to be had. The
// request is reported without one.
func TestResponseWithoutItsStart(t *testing.T) {
	eachTransport(t, func(t *testing.T, c conn) {
		c.at(1000)
		c.write(putHead)
		c.at(2000)
		assert.Equal(t, []summary{{"PUT_OBJECT", 0, time.Millisecond, 0}}, summaries(c.read("Content-Type: text/plain\r\n\r\nabc")))
		assert.Equal(t, uint8(1), c.raw[len(c.raw)-1].IsPartial)

		c.write(putHead)
		assert.Empty(t, c.read(interim[:10]+strings.Repeat("x", 30_000))) // no end within what is searched
		require.Len(t, c.read(strings.Repeat("y", 100)), 1)
		assert.Equal(t, uint8(1), c.raw[len(c.raw)-1].IsPartial)

		c.write(putHead)
		assert.Empty(t, c.read("a few bytes"))
		assert.Equal(t, []int{0}, statuses(c.read("and more from the middle of a body")))
		assert.Equal(t, uint8(1), c.raw[len(c.raw)-1].IsPartial)
		followedByAGet(t, c)
		assert.Equal(t, uint8(0), c.raw[len(c.raw)-1].IsPartial)
	})
}

// The body of an upload can begin like a request, in any of its writes. It is
// the upload that is reported, from when it began.
func TestBodyThatLooksLikeARequest(t *testing.T) {
	eachTransport(t, func(t *testing.T, c conn) {
		for _, body := range []string{
			"HEADER: this is not a request, really!!\n",
			"GET /this HTTP/1.1\r\nis: the body\r\n\r\n....",
			"PUT /this HTTP/1.1\r\nis: the body\r\n\r\n....",
		} {
			require.Len(t, body, 40)
			c.at(1000)
			c.write(putHead)
			c.at(2000)
			c.write(body[:20])
			c.at(3000)
			c.write(body[20:])
			c.at(5000)
			assert.Equal(t, []summary{{"PUT_OBJECT", 200, 4 * time.Millisecond, 7}}, summaries(c.read(final)), body)
			followedByAGet(t, c)
		}
	})
}

// What does not begin like a request, up to its target, is not one.
func TestNotARequest(t *testing.T) {
	eachTransport(t, func(t *testing.T, c conn) {
		for _, data := range []string{
			"G", "GET", "GET ", "GET x", "GETS /", "HEADER: 1", "HEAD: /", "POSTER /b", "PUTS /", "DELETED /", "DELETE", "DELETE ", "HTTP/1.1 200 OK\r\n",
		} {
			c.write(data)
			assert.Empty(t, c.pending(), data)
		}
		for _, data := range []string{"GET /", "PUT /b", "HEAD /b", "POST /b?delete", "DELETE /b/k", "GET http://h/b/k"} {
			c.write(data)
			assert.Equal(t, "pending 1", c.pending(), data)
			require.Len(t, c.read(final), 1)
		}
	})
}

// A request whose response was not seen gives way to the next one on the
// connection.
func TestRequestAfterAMissedResponse(t *testing.T) {
	eachTransport(t, func(t *testing.T, c conn) {
		for _, missed := range [][]string{
			{getHead},
			{strings.Replace(getHead, "GET", "DELETE", 1)},
			{strings.Replace(getHead, "GET", "HEAD", 1)},
			{putHead, uploadBody},                                                   // sent to its end
			{putHead + uploadBody},                                                  // the same, at once
			{strings.Replace(putHead, "Content-Length: 40", "content-length:0", 1)}, // no body
			{strings.Replace(putHead, "Content-Length: 40", "Transfer-Encoding: chunked", 1), "5\r\nabcde\r\n0\r\n\r\n"},
		} {
			c.at(1000)
			for _, data := range missed {
				c.write(data)
			}
			followedByAGet(t, c)
		}
	})
}

// An upload that was given up leaves its connection's number, or address, to
// the next one. What is sent on that is not the rest of the upload.
func TestRequestOnANewConnection(t *testing.T) {
	eachTransport(t, func(t *testing.T, c conn) {
		c.at(1000)
		c.write(putHead)
		c.write(uploadBody[:20])
		c.do("%s %d 1 %d", c.renew, testPID, c.id)
		assert.Empty(t, c.pending())
		followedByAGet(t, c)
	})
}

// A vector can hold the head and the body, or part of it.
func TestVectorWithTheBody(t *testing.T) {
	h := newHost(t)
	for _, l := range transports[2:4] {
		c := conn{h, l, 5}
		c.at(1000)
		c.write(putHead, uploadBody[:10], uploadBody[10:])
		followedByAGet(t, c) // the body is complete

		c.at(1000)
		c.write(putHead, uploadBody[:10])
		c.write("GET /the/rest/of/the/body HTTP")
		c.at(2000)
		assert.Equal(t, []summary{{"PUT_OBJECT", 200, time.Millisecond, 7}}, summaries(c.read(final)))

		// The body in a vector of its own, all of whose buffers count.
		c.at(1000)
		c.write(putHead)
		c.write(uploadBody[:10], uploadBody[10:20], uploadBody[20:])
		followedByAGet(t, c)

		// The first of them may be empty.
		c.at(1000)
		c.write(putHead)
		c.write("", uploadBody)
		followedByAGet(t, c)

		// More buffers than are looked at.
		c.at(1000)
		c.write(append([]string{putHead}, strings.Split(uploadBody[:10], "")...)...)
		followedByAGet(t, c)
	}
}

// A read whose first buffer is empty is passed over: where the response went
// is not known. The request stays for the next read.
func TestReadIntoAnEmptyFirstBuffer(t *testing.T) {
	h := newHost(t)
	for _, l := range transports[2:4] {
		c := conn{h, l, 5}
		c.at(1000)
		c.write(getHead)
		c.at(2000)
		assert.Empty(t, c.do("%s %d 1 %d %s", c.recv, testPID, c.id, toHex([]string{"", final})))
		assert.Equal(t, "pending 1", c.pending())
		c.at(3000)
		assert.Equal(t, []summary{{"GET_OBJECT", 200, 2 * time.Millisecond, 7}}, summaries(c.read(final)))
	}
}

// Part of a body can be sent by sendfile, which is given no bytes to look at.
func TestBodySentByTheKernel(t *testing.T) {
	h := newHost(t)
	c := conn{h, transports[0], 5}
	sendfile := func(count int) { c.do("sendfile %d 1 %d %d", testPID, c.id, count) }
	sendfile(1000) // not for a request
	assert.Empty(t, c.pending())

	c.at(1000)
	c.write(putHead)
	sendfile(40)
	followedByAGet(t, c) // the response to the upload was missed

	c.at(1000)
	c.write(putHead)
	sendfile(10)
	c.write("GET /the/rest/of/the/body HTTP")
	c.at(2000)
	assert.Equal(t, []summary{{"PUT_OBJECT", 200, time.Millisecond, 7}}, summaries(c.read(final)))
}

// A client that has not read for a while finds all that came in one read.
func TestManyInterimResponses(t *testing.T) {
	eachTransport(t, func(t *testing.T, c conn) {
		for _, n := range []int{1, 2, 3, 7, 8, 9, 20, 31} {
			c.at(1000)
			c.write(putHead + uploadBody)
			c.at(2000)
			assert.Equal(t, []summary{{"PUT_OBJECT", 200, time.Millisecond, 7}}, summaries(c.read(strings.Repeat(interim, n)+final)), "%d", n)
			followedByAGet(t, c)
		}
	})
}

// The rest of an interim response was missed. The next read has a response
// from its start.
func TestResponseAfterAGap(t *testing.T) {
	eachTransport(t, func(t *testing.T, c conn) {
		c.at(1000)
		c.write(putHead)
		assert.Empty(t, c.read(interim[:20]))
		c.at(3000)
		assert.Equal(t, []summary{{"PUT_OBJECT", 200, 2 * time.Millisecond, 7}}, summaries(c.read(final)))
		followedByAGet(t, c)
	})
}

// Lines may end in LF alone.
func TestLinesWithoutCR(t *testing.T) {
	eachTransport(t, func(t *testing.T, c conn) {
		lf := func(s string) string { return strings.ReplaceAll(s, "\r\n", "\n") }
		c.at(1000)
		c.write(lf(putHead))
		c.write("GET /this HTTP/1.1\nis: the body\n\n.......")
		assert.Empty(t, c.read(lf(interim)))
		c.at(2000)
		assert.Equal(t, []summary{{"PUT_OBJECT", 200, time.Millisecond, 7}}, summaries(c.read(lf(interim+final))))

		c.at(1000)
		c.write(lf(putHead))
		c.write(uploadBody)
		followedByAGet(t, c)
	})
}

// Connections and processes do not get into each other's way.
func TestConnectionsAreKeptApart(t *testing.T) {
	h := newHost(t)
	for _, l := range transports {
		if l.recv == "go_read" {
			continue
		}
		for pid := 1; pid <= 2; pid++ {
			for id := 5; id <= 7; id++ {
				h.at(pid*100 + id)
				h.do("%s %d 1 %d %s", l.send, pid, id, toHex([]string{strings.Replace(getHead, "other", fmt.Sprintf("%d-%d", pid, id), 1)}))
			}
		}
		h.at(1000)
		for pid := 2; pid >= 1; pid-- {
			for id := 5; id <= 7; id++ {
				events := h.do("%s %d 1 %d %s", l.recv, pid, id, toHex([]string{final}))
				require.Len(t, events, 1)
				assert.Equal(t, fmt.Sprintf("/b/%d-%d", pid, id), events[0].Path)
				assert.Equal(t, uint64(1000-pid*100-id), events[0].LatencyUs)
			}
		}
	}
}

// A failed read answers nothing, and the filters hold.
func TestReadsThatDoNotCount(t *testing.T) {
	eachTransport(t, func(t *testing.T, c conn) {
		c.at(1000)
		c.write(getHead)
		if c.recv != "go_read" {
			for _, failure := range []int{-1, -11} {
				assert.Empty(t, c.do("%s %d 1 %d %d", c.recv, testPID, c.id, failure))
			}
		}
		c.do("config %d %d", configMinLatencyUs, 5000)
		c.at(2000)
		assert.Empty(t, c.read(final), "faster than the least latency")
		c.do("config %d 0", configMinLatencyUs)

		c.do("config %d %d", configTargetPID, testPID+1)
		c.write(getHead)
		assert.Empty(t, c.pending(), "of another process")
		c.do("config %d 0", configTargetPID)
	})
}

// The handle of a TLS connection is an address. Two of them can differ in the
// upper half only, and one can be the number of a file descriptor.
func TestConnectionIdentity(t *testing.T) {
	h := newHost(t)
	at := 0
	pathOf := func(tr transport, id uint64) string { return fmt.Sprintf("/b/%s-%x", tr.name, id) }
	var all []conn
	for _, tr := range transports {
		switch tr.name {
		case "http", "openssl", "go":
			all = append(all, conn{h, tr, 0x30})
		}
	}
	// openssl and go share one kind of handle, so theirs differ.
	all[2].id = 0x7000_0000_0040
	for _, c := range append([]conn(nil), all[1:]...) {
		for _, upper := range []uint64{0x1_0000_0000, 0x5555_0000_0000} {
			c.id += upper
			all = append(all, c)
		}
	}
	for _, c := range all {
		at += 100
		c.at(at)
		c.write(strings.Replace(getHead, "/b/other", pathOf(c.transport, c.id), 1))
	}
	assert.Equal(t, fmt.Sprintf("pending %d", len(all)), h.pending())
	for i, c := range all {
		c.at(10_000)
		events := c.read(final)
		require.Len(t, events, 1, pathOf(c.transport, c.id))
		assert.Equal(t, pathOf(c.transport, c.id), events[0].Path)
		assert.Equal(t, uint64(10_000-100*(i+1)), events[0].LatencyUs)
	}
}

// The return of a call is not always seen: preadv2 can come by where readv
// begins and returns elsewhere, and so does the readv of a 32-bit program. What
// it was to receive is then not what the next call on the thread has brought.
func TestReadWithoutItsReturn(t *testing.T) {
	for name, next := range map[string]string{
		"a_read_of_standard_input":      "read %d 1 0 %s",
		"a_vector_of_standard_input":    "readv %d 1 0 %s",
		"a_read_of_a_file":              "read %d 1 9 %s",
		"a_message_on_another_socket":   "recvmsg %d 1 9 %s",
		"the_next_send_of_32_bits":      "sendto_32 %d 1 9 %s",
		"a_return_without_its_entrance": "leave_recvfrom %d 1 0 %s",
	} {
		t.Run(name, func(t *testing.T) {
			h := newHost(t)
			h.at(1000)
			h.do("write %d 1 5 %s", testPID, toHex([]string{getHead}))
			h.do("enter_readv %d 1 5", testPID)
			assert.Empty(t, h.do(next, testPID, toHex([]string{final})), "what fd 5 was not sent")
			h.at(3000)
			events := h.do("read %d 1 5 %s", testPID, toHex([]string{final}))
			assert.Equal(t, []summary{{"GET_OBJECT", 200, 2 * time.Millisecond, 7}}, summaries(events))
			assert.Empty(t, h.pending())
		})
	}
}

// A plain read inside a TLS read leaves that alone.
func TestReadInsideATLSRead(t *testing.T) {
	const handle, fd = 0x7f0000001000, 9
	ciphertext := toHex([]string{"\x17\x03\x03\x00\x60" + strings.Repeat(".", 96)})
	h := newHost(t)
	h.at(1000)
	h.do("ssl_write %d 1 %d %s", testPID, handle, toHex([]string{getHead}))
	h.do("enter_ssl_read %d 1 %d", testPID, handle)
	for _, fd := range []int{fd, 0} {
		assert.Empty(t, h.do("read %d 1 %d %s", testPID, fd, ciphertext))
		assert.Empty(t, h.do("read %d 1 %d -11", testPID, fd))
	}
	h.at(3000)
	events := h.do("leave_ssl_read %d 1 %d %s", testPID, handle, toHex([]string{final}))
	assert.Equal(t, []summary{{"GET_OBJECT", 200, 2 * time.Millisecond, 7}}, summaries(events))
	assert.Empty(t, h.pending())
}

// A client that gives up on a request closes the connection. What is opened
// next gets its number.
func TestRequestOnAClosedConnection(t *testing.T) {
	h := newHost(t)
	h.do("write %d 1 5 %s", testPID, toHex([]string{getHead}))
	h.do("close %d 1 6", testPID)
	assert.Equal(t, "pending 1", h.pending(), "another file was closed")
	h.do("close %d 1 5", testPID)
	assert.Empty(t, h.pending())
	h.at(60_000_000)
	assert.Empty(t, h.do("read %d 1 5 %s", testPID, toHex([]string{strings.Repeat("the contents of a file. ", 40)})))
}
