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
	{"openssl_ex", "ssl_write_ex", "ssl_read_ex", "tls_free"},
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

// writeTaking sends data with a write that takes only n bytes of it, or fails if
// n is negative.
func (c conn) writeTaking(n int, parts ...string) []*event.S3Event {
	c.t.Helper()
	return c.do("%s:%d %d 1 %d %s", c.send, n, testPID, c.id, toHex(parts))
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

// end is a read that finds the connection ended.
func (c conn) end() []*event.S3Event {
	c.t.Helper()
	if c.recv == "go_read" {
		c.do("go_read_enter %d 77 %d", testPID, c.id)
		return c.do("go_read_return %d 77 %d -0", testPID, c.id)
	}
	return c.do("%s %d 1 %d -0", c.recv, testPID, c.id)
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

// The head of a response can be longer than what is kept of it. The size of the
// payload is what it says, wherever that is and however it was read.
func TestLongResponseHead(t *testing.T) {
	const kept = len(RawEvent{}.RespData)
	const line, length = "HTTP/1.1 200 OK\r\n", "Content-Length: 7\r\n"
	fill := func(n int) string { // a header of n bytes
		const name = "x-amz-meta-a: "
		return name + strings.Repeat("x", n-len(name)-2) + "\r\n"
	}
	eachTransport(t, func(t *testing.T, c conn) {
		check := func(name, method, response string, headEnd int, want summary) {
			t.Helper()
			for _, cut := range []int{0, 1, 100, kept - 1, kept, kept + 1, kept + 50, headEnd - 20, headEnd - 3, headEnd - 1} {
				if cut >= headEnd {
					continue
				}
				name := fmt.Sprintf("%s, cut at %d", name, cut)
				c.at(1000)
				c.write(strings.Replace(getHead, "GET", method, 1))
				c.at(3000)
				if cut > 0 {
					require.Empty(t, c.read(response[:cut]), name)
					c.at(9000)
				}
				require.Equal(t, []summary{want}, summaries(c.read(response[cut:])), name)
			}
			followedByAGet(t, c)
		}
		get := summary{"GET_OBJECT", 200, 2 * time.Millisecond, 7}
		of := func(size uint64) summary { s := get; s.Received = size; return s }
		for lengthAt := kept - 3; lengthAt < kept+25; lengthAt++ { // where its line ends
			head := line + fill(lengthAt-len(line)-len(length)) + length + "\r\n"
			check(fmt.Sprintf("length at %d", lengthAt), "GET", head+"payload", len(head), get)
		}
		for _, size := range []int{900, 2100, 8000} {
			filled := line + fill(size/2) + fill(size/2)
			for name, tc := range map[string]struct {
				end, body string
				want      summary
			}{
				"length":         {length, "payload", get},
				"small_letters":  {"content-length:7\r\n", "payload", get},
				"large":          {"Content-Length: 5368709120\r\n", "payload", of(5 << 30)},
				"none":           {"", "payload", of(7)}, // as much of it as was read
				"two_lengths":    {length + "Content-Length: 8\r\n", "payload", of(7)},
				"chunked":        {"Transfer-Encoding: chunked\r\n", "7\r\npayload\r\n0\r\n\r\n", of(0)}, // not known
				"both":           {length + "Transfer-Encoding: chunked\r\n", "7\r\npayload\r\n0\r\n\r\n", of(0)},
				"no_body":        {"Content-Length: 0\r\n", "", of(0)},
				"looks_like_one": {"x-content-length: 5\r\n" + length, "Content-Length: 9\r\n\r\n", get},
			} {
				if name == "none" || name == "two_lengths" {
					// What is read later is not waited for.
					tc.body = "payload"
				}
				head := filled + tc.end + "\r\n"
				check(fmt.Sprintf("%s of %d", name, size), "GET", head+tc.body, len(head), tc.want)
			}
			// The length is that of the object, and nothing was sent.
			head := filled + length + "\r\n"
			check("HEAD", "HEAD", head, len(head), summary{"HEAD_OBJECT", 200, 2 * time.Millisecond, 0})
		}

		// Behind an interim response.
		c.at(1000)
		c.write(getHead)
		c.at(3000)
		assert.Equal(t, []summary{get}, summaries(c.read(interim+line+fill(1000)+length+"\r\npayload")))
	})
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

// A response may be cut anywhere between two reads, and the rest of it can take
// its time. One request is reported, with what the whole response says and the
// time until its first byte:
//
//	 1 ms  the request is sent
//	 3 ms  the first part of the response is read
//	10 ms  the rest is
//
// The final response begins with the first part or, if that ends in the interim
// one or right behind it, with the rest.
func TestResponseCutAnywhere(t *testing.T) {
	bodyless := "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
	for name, response := range map[string]struct {
		before, final string
		status        int
		received      uint64
	}{
		"200":           {"", final, 200, 7},
		"200_after_100": {interim, final, 200, 7},
		"200_after_103": {earlyHints(60), final, 200, 7},
		"200_empty":     {"", bodyless, 200, 0},
		"204":           {"", noContent, 204, 0},
		"204_after_100": {interim, noContent, 204, 0},
		"403_after_100": {interim, rejection, 403, 7},
	} {
		t.Run(name, func(t *testing.T) {
			eachTransport(t, func(t *testing.T, c conn) {
				stream := response.before + response.final
				headEnd := len(response.before) + strings.Index(response.final, "\r\n\r\n") + 4
				for cut := 1; cut <= len(stream); cut++ {
					c.at(1000)
					c.write(putHead)
					c.at(3000)
					first := c.read(stream[:cut])
					c.at(10_000)
					var rest []*event.S3Event
					if cut < len(stream) {
						rest = c.read(stream[cut:])
					}
					want := summary{"PUT_OBJECT", response.status, 2 * time.Millisecond, response.received}
					if cut <= len(response.before) {
						want.Latency = 9 * time.Millisecond
					}
					// The body is not waited for.
					if cut >= headEnd {
						assert.Equal(t, []summary{want}, summaries(first), "cut at %d", cut)
						assert.Empty(t, summaries(rest), "cut at %d", cut)
					} else {
						assert.Empty(t, summaries(first), "cut at %d", cut)
						assert.Equal(t, []summary{want}, summaries(rest), "cut at %d", cut)
					}
					followedByAGet(t, c)
				}
			})
		})
	}
}

// The least latency is compared with the time until the first byte as well:
// that the rest took longer does not make a request a slow one.
func TestLeastLatencyOfASplitResponse(t *testing.T) {
	eachTransport(t, func(t *testing.T, c conn) {
		c.do("config %d %d", configMinLatencyUs, 5000)
		defer c.do("config %d 0", configMinLatencyUs)
		for _, cut := range []int{1, 9, 12, 17, 40, len(final)} {
			for _, tc := range []struct {
				firstByte int // ms after the request
				want      []summary
			}{
				{1, nil},
				{4, nil},
				{5, []summary{{"GET_OBJECT", 200, 5 * time.Millisecond, 7}}},
				{6, []summary{{"GET_OBJECT", 200, 6 * time.Millisecond, 7}}},
			} {
				c.at(1000)
				c.write(getHead)
				c.at(1000 + tc.firstByte*1000)
				events := c.read(final[:cut])
				c.at(100_000)
				if cut < len(final) {
					events = append(events, c.read(final[cut:])...)
				}
				assert.Equal(t, tc.want, summaries(events), "cut at %d, first byte after %d ms", cut, tc.firstByte)
				assert.Empty(t, c.pending())
			}
		}
	})
}

// The head of a response does not have to come to its end. What has come of it
// is reported, once, when nothing more can.
func TestResponseHeadWithoutItsEnd(t *testing.T) {
	const line, length = "HTTP/1.1 200 OK\r\n", "Content-Length: 7\r\n"
	eachTransport(t, func(t *testing.T, c conn) {
		begin := func(parts ...string) {
			t.Helper()
			c.at(1000)
			c.write(getHead)
			c.at(3000)
			for _, part := range parts {
				assert.Empty(t, c.read(part))
				c.at(8000)
			}
		}
		read := []summary{{"GET_OBJECT", 200, 2 * time.Millisecond, 7}}
		unknownLength := []summary{{"GET_OBJECT", 200, 2 * time.Millisecond, 0}}
		renew := func() []*event.S3Event { return c.do("%s %d 1 %d", c.renew, testPID, c.id) }

		t.Run("connection_is_closed", func(t *testing.T) {
			begin(line, length)
			assert.Equal(t, read, summaries(renew()))
			begin(line[:12])
			assert.Equal(t, unknownLength, summaries(renew()))
			assert.Empty(t, renew(), "again")
		})
		t.Run("end_of_input", func(t *testing.T) {
			if c.recv == "ssl_read_ex" || c.recv == "go_read" {
				t.Skip("what the function returns does not tell the end from a failure")
			}
			begin(line, length)
			assert.Equal(t, read, summaries(c.end()))
			begin(line[:11])
			assert.Empty(t, c.end(), "no status")
			assert.Empty(t, renew())
			begin()
			assert.Empty(t, c.end(), "no response")
			assert.Empty(t, renew())
		})
		t.Run("next_request", func(t *testing.T) {
			begin(line, length)
			c.at(500_000)
			assert.Equal(t, read, summaries(c.write(getHead)))
			c.at(500_300)
			assert.Equal(t, []summary{{"GET_OBJECT", 200, 300 * time.Microsecond, 7}}, summaries(c.read(final)))
		})
		t.Run("too_long", func(t *testing.T) {
			// The client was still reading a head of which only so much is kept.
			long := line + length + strings.Repeat("x-amz-meta-a: 0123456789\r\n", 100)
			begin(long[:300], long[300:767], long[767:800], long[800:])
			assert.Equal(t, read, summaries(renew()))
			begin(strings.Replace(long, length, "", 1))
			assert.Equal(t, unknownLength, summaries(renew()))
			// One that is longer than any is not followed for ever.
			begin()
			var events []*event.S3Event
			for range 40 {
				events = append(events, c.read(strings.Replace(long, length, "", 1))...)
			}
			assert.Equal(t, unknownLength, summaries(events))
		})
		t.Run("no_status", func(t *testing.T) {
			begin(line[:11])
			assert.Empty(t, renew())
			begin(interim[:20])
			assert.Empty(t, renew(), "an interim response is none")
		})
		followedByAGet(t, c)
	})
}

// Read of a TLS connection in Go returns no bytes both at the end and when its
// deadline has passed, after which the client can go on reading. The end shows
// when the connection is closed, or used for the next request.
func TestGoReadPastItsDeadline(t *testing.T) {
	h := newHost(t)
	c := conn{h, transports[len(transports)-1], 5}
	require.Equal(t, "go_read", c.recv)
	want := []summary{{"GET_OBJECT", 200, time.Millisecond, 7}}
	for cut := range strings.Index(final, "payload") {
		c.at(1000)
		c.write(getHead)
		c.at(2000)
		if cut > 0 {
			assert.Empty(t, c.read(final[:cut]))
		}
		assert.Empty(t, c.end(), "cut at %d", cut)
		assert.Empty(t, c.end(), "cut at %d", cut)
		if cut > 0 {
			c.at(9000)
		}
		assert.Equal(t, want, summaries(c.read(final[cut:])), "cut at %d", cut)
	}

	const line = "HTTP/1.1 200 OK\r\nContent-Length: 7\r\n"
	for _, next := range []func() []*event.S3Event{
		func() []*event.S3Event { return c.do("go_close %d 1 %d", testPID, c.id) },
		func() []*event.S3Event { return c.write(getHead) },
	} {
		c.at(1000)
		c.write(getHead)
		c.at(2000)
		c.read(line)
		assert.Empty(t, c.end())
		c.at(9000)
		assert.Equal(t, want, summaries(next()))
	}
}

// A read of no bytes returns 0 as well, and is not the end.
func TestReadOfNothing(t *testing.T) {
	h := newHost(t)
	for _, l := range transports[:5] {
		c := conn{h, l, 5}
		c.at(1000)
		c.write(getHead)
		c.at(3000)
		assert.Empty(t, c.read(final[:20]))
		assert.Empty(t, c.do("%s %d 1 %d", c.recv, testPID, c.id))
		assert.Equal(t, []summary{{"GET_OBJECT", 200, 2 * time.Millisecond, 7}}, summaries(c.read(final[20:])))
	}
}

// A read can put a response into several buffers, cut wherever they end.
func TestResponseHeadInSeveralBuffers(t *testing.T) {
	h := newHost(t)
	for _, l := range transports[2:4] {
		c := conn{h, l, 5}
		into := func(parts ...string) []*event.S3Event {
			return c.do("%s %d 1 %d %s", c.recv, testPID, c.id, toHex(parts))
		}
		start := func() { c.at(1000); c.write(getHead); c.at(3000) }
		head, body, _ := strings.Cut(final, "payload")
		body = "payload" + body
		want := []summary{{"GET_OBJECT", 200, 2 * time.Millisecond, 7}}

		start()
		assert.Equal(t, want, summaries(into(head, body)))
		for cut := range len(head) {
			start()
			assert.Equal(t, want, summaries(into(final[:cut], final[cut:])), "cut at %d", cut)
			start()
			assert.Equal(t, want, summaries(into(earlyHints(60)+final[:cut], "", final[cut:])), "cut at %d", cut)
		}

		// The status of the object is none of the response's.
		notFound := "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"
		start()
		events := into(earlyHints(60), fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n", len(notFound)))
		events = append(events, c.read(notFound)...)
		assert.Equal(t, []summary{{"GET_OBJECT", 200, 2 * time.Millisecond, uint64(len(notFound))}}, summaries(events))

		// More buffers than are looked at. What is in the last ones, and with it
		// what comes next, is not known.
		start()
		events = into(append(strings.Split(final[:9], ""), final[9:])...)
		events = append(events, c.read(notFound)...)
		assert.Equal(t, []summary{{"GET_OBJECT", 0, 2 * time.Millisecond, 0}}, summaries(events))
		assert.Equal(t, uint8(1), c.raw[len(c.raw)-1].IsPartial)
		assert.Empty(t, h.pending())
	}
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

// A client can look at bytes before it takes them (MSG_PEEK), and see the same
// ones again. The response has come when it first sees some of it.
func TestResponsePeekedAt(t *testing.T) {
	h := newHost(t)
	for _, l := range transports[:5] {
		if l.recv != "recvfrom" && l.recv != "recvmsg" {
			continue // they have no such flag
		}
		c := conn{h, l, 5}
		peek := func(data string) {
			t.Helper()
			assert.Empty(t, c.do("peek_%s %d 1 %d %s", c.recv, testPID, c.id, toHex([]string{data})))
		}
		for _, n := range []int{1, 5, 9, 12, 20} {
			c.at(1000)
			c.write(putHead)
			peek(interim[:n])
			assert.Empty(t, c.read(interim), "peeked at %d", n)
			c.at(3000)
			assert.Equal(t, []summary{{"PUT_OBJECT", 200, 2 * time.Millisecond, 7}}, summaries(c.read(final)), "peeked at %d", n)

			c.at(1000)
			c.write(getHead)
			c.at(2000)
			peek(final[:n])
			c.at(9000)
			assert.Equal(t, []summary{{"GET_OBJECT", 200, time.Millisecond, 7}}, summaries(c.read(final)), "peeked at %d", n)
		}

		// Before each of many small reads.
		c.at(1000)
		c.write(putHead)
		var events []*event.S3Event
		for i, stream := 0, interim+final; i < len(stream); i += 5 {
			c.at(2000 + i)
			peek(stream[i:])
			events = append(events, c.read(stream[i:min(i+5, len(stream))])...)
		}
		// The first byte of the final response is the first of a read.
		require.Zero(t, len(interim)%5)
		assert.Equal(t, []summary{{"PUT_OBJECT", 200, time.Millisecond + time.Duration(len(interim))*time.Microsecond, 7}}, summaries(events))
		assert.Empty(t, h.pending())
	}
}

// A header can have a value that looks like a status line, and be cut in front
// of it.
func TestStatusLineInAHeader(t *testing.T) {
	const line = "HTTP/1.1 200 OK\r\n"
	eachTransport(t, func(t *testing.T, c conn) {
		for _, tc := range []struct{ name, before, rest string }{
			{"another_status", line + "Content-Length: 7\r\nX-Amz-Meta-Was: ", "HTTP/1.1 400 Bad Request\r\n\r\n"},
			{"the_same_status", line + "Content-Length: 7\r\nX-Amz-Meta-Was: ", "HTTP/1.1 200 OK\r\n\r\n"},
			{"no_status", line + "Via: ", "HTTP/1.1 cache\r\nContent-Length: 7\r\n\r\n"},
			{"interim", "HTTP/1.1 103 Early Hints\r\nVia: ", "HTTP/1.1 503 (cache)\r\n\r\n" + line + "Content-Length: 7\r\n\r\n"},
			{"interim_without_a_status", "HTTP/1.1 103 Early Hints\r\nVia: ", "HTTP/1.1 cache\r\n\r\n" + line + "Content-Length: 7\r\n\r\n"},
		} {
			c.at(1000)
			c.write(getHead)
			c.at(2000)
			assert.Empty(t, c.read(tc.before), tc.name)
			assert.Equal(t, []summary{{"GET_OBJECT", 200, time.Millisecond, 7}}, summaries(c.read(tc.rest)), tc.name)
			assert.Empty(t, c.read("payload"))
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

		// No end within what is searched. Of what follows it is not known
		// what it is.
		c.at(3000)
		c.write(putHead)
		c.at(5000)
		assert.Equal(t, []summary{{"PUT_OBJECT", 0, 2 * time.Millisecond, 0}}, summaries(c.read(interim[:10]+strings.Repeat("x", 30_000))))
		assert.Equal(t, uint8(1), c.raw[len(c.raw)-1].IsPartial)
		assert.Empty(t, c.read(rejection))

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

// longPut is the head of an upload of bodySize bytes with a size of its own.
// Content-Length ends lengthAt bytes from its start.
func longPut(t *testing.T, size, lengthAt, bodySize int) string {
	t.Helper()
	const start = "PUT /b/k HTTP/1.1\r\nHost: 10.0.0.1:9000\r\nExpect: 100-continue\r\nx-amz-date: 20260101T000000Z\r\n"
	field := fmt.Sprintf("Content-Length: %d", bodySize)
	fill := func(n int) string { // a header of n bytes, with its end
		if n == 0 {
			return ""
		}
		const name = "x-amz-meta-a: "
		require.Greater(t, n, len(name)+2)
		return name + strings.Repeat("x", n-len(name)-2) + "\r\n"
	}
	head := start + fill(lengthAt-len(start)-len(field)) + field + "\r\n"
	head += fill(size-len(head)-2) + "\r\n"
	require.Len(t, head, size)
	return head
}

// The head of an upload can be longer than what is captured of it. The body is
// still told from the next request, for as long as the length says.
func TestBodyAfterALongHead(t *testing.T) {
	const captured = len(RawEvent{}.Data)
	eachTransport(t, func(t *testing.T, c conn) {
		put := func(size uint64) summary { return summary{"PUT_OBJECT", 200, 4 * time.Millisecond, size} }
		for _, tc := range []struct {
			name           string
			size, lengthAt int
		}{
			{"all_captured_but_one", captured - 1, 200},
			{"all_captured", captured, 200},
			{"end_is_cut", captured + 1, 200},
			{"end_is_cut_in_the_middle", captured + 2, 200},
			{"end_is_not_captured", captured + 4, 200},
			{"longer", captured + 75, 200},
			{"much_longer", 3 * captured, 200},
			{"length_at_the_end_of_the_capture", captured + 200, captured - 1},
			{"length_is_the_end_of_the_capture", captured + 200, captured},
			{"last_digit_is_cut", captured + 200, captured + 1},
		} {
			body := getHead // a request that is an object like any other
			head := longPut(t, tc.size, tc.lengthAt, len(body))

			c.at(1000)
			c.write(head)
			c.at(1500)
			assert.Empty(t, c.read(interim), tc.name)
			c.at(2000)
			assert.Empty(t, c.write(body), tc.name)
			c.at(5000)
			events := c.read(final)
			assert.Equal(t, []summary{put(7)}, summaries(events), tc.name)
			if len(events) == 1 {
				assert.Equal(t, "/b/k", events[0].Path, tc.name)
				assert.True(t, events[0].IsS3Traffic, tc.name)
				assert.Equal(t, uint64(len(body)), events[0].RequestSize, tc.name)
			}
			followedByAGet(t, c)

			// Such a request comes in the middle of the body.
			c.at(1000)
			c.write(longPut(t, tc.size, tc.lengthAt, 3*len(body)))
			for range 3 {
				assert.Empty(t, c.write(body), tc.name)
			}
			c.at(5000)
			assert.Equal(t, []summary{put(7)}, summaries(c.read(final)), tc.name)
			followedByAGet(t, c)

			// It is refused before the body is sent, which it then is not, as
			// the client has said (Expect).
			c.at(1000)
			c.write(head)
			c.at(5000)
			assert.Equal(t, []summary{{"PUT_OBJECT", 403, 4 * time.Millisecond, 7}}, summaries(c.read(rejection)), tc.name)
			followedByAGet(t, c)

			// The response was missed. The next request is one.
			c.at(1000)
			c.write(head)
			c.write(body)
			followedByAGet(t, c)
			c.at(1000)
			c.write(head + strings.Repeat("x", len(body)))
			followedByAGet(t, c)
			c.at(1000)
			c.write(longPut(t, tc.size, tc.lengthAt, 0))
			followedByAGet(t, c)
		}

		// The head in parts, the first of which is all that is captured. What
		// is there of it counts.
		head := longPut(t, 1000, 200, len(getHead))
		c.at(1000)
		c.write(head[:990])
		assert.Empty(t, c.write(getHead)) // sooner than it could be the next
		c.at(5000)
		assert.Len(t, c.read(final), 1)
	})
}

// A client can write the head of a request in any number of parts. Where it ends,
// and what length it gives, are found all the same. (What the request is for is
// told by the first part alone.)
func TestRequestHeadCutAnywhere(t *testing.T) {
	const captured = len(RawEvent{}.Data)
	eachTransport(t, func(t *testing.T, c conn) {
		body := getHead // looks like the next request
		upload := func(name string, parts ...string) {
			t.Helper()
			c.at(1000)
			for _, part := range parts {
				require.Empty(t, c.write(part), name)
			}
			require.Empty(t, c.write(body), name)
			c.at(5000)
			require.Equal(t, []summary{{"PUT_OBJECT", 200, 4 * time.Millisecond, 7}}, summaries(c.read(final)), name)
			// The response is missed: the next request comes when all is sent, and
			// not one write sooner.
			for _, part := range append(parts, body) {
				require.Empty(t, c.write(part), name)
			}
			followedByAGet(t, c)
		}
		head := longPut(t, 400, 300, len(body))
		line := strings.Index(head, "\n") + 1
		for cut := line; cut < len(head); cut++ {
			upload(fmt.Sprintf("cut at %d", cut), head[:cut], head[cut:])
		}
		upload("byte by byte", append([]string{head[:line]}, strings.Split(head[line:], "")...)...)
		long := longPut(t, captured+600, captured+300, len(body))
		for _, cut := range []int{100, captured - 1, captured, captured + 1, captured + 290, captured + 299, captured + 300, len(long) - 3, len(long) - 1} {
			upload(fmt.Sprintf("long, cut at %d", cut), long[:cut], long[cut:])
		}
	})
}

// What a head says of the length of its body in another way than usual counts,
// and if it is not clear what it says the next request is not taken for the body.
func TestLengthOfAnUpload(t *testing.T) {
	eachTransport(t, func(t *testing.T, c conn) {
		for headers, known := range map[string]bool{
			"content-length:102\r\n":                                    true,
			"CONTENT-LENGTH: \t 102 \r\n":                               true,
			"Content-Length: 102\n":                                     true,
			"X-Content-Length: 5\r\nContent-Length: 102\r\n":            true,
			"x-a: Content-Length: 5\r\nContent-Length: 102\r\nb: 7\r\n": true,
			"Content-Lengths: 5\r\nContent-Length: 000102\r\n":          true,
			"Content-Length: 102\r\nContent-Length: 5\r\n":              false,
			"Content-Length: 102, 102\r\n":                              false,
			"Content-Length: -102\r\n":                                  false,
			"Content-Length:\r\n":                                       false,
			"Content-Length: 102\r\nTransfer-Encoding: chunked\r\n":     false,
			"transfer-encoding:chunked\r\nContent-Length: 102\r\n":      false,
			"Host: x\r\n": false,
		} {
			body := getHead + strings.Repeat(".", 102-len(getHead))
			c.at(1000)
			c.write("PUT /b/k HTTP/1.1\r\nx-amz-date: 20260101T000000Z\r\n" + headers + "\r\n")
			c.write(body)
			c.at(5000)
			events := c.read(final)
			require.Len(t, events, 1)
			if known {
				assert.Equal(t, "/b/k", events[0].Path, headers)
			} else {
				assert.Equal(t, "/b/other", events[0].Path, headers)
			}
			assert.Empty(t, c.pending(), headers)
		}
	})
}

// A write can take less than it is given, or nothing. The client then writes the
// rest, or tries again, and none of it is counted twice.
func TestWriteThatTakesLess(t *testing.T) {
	eachTransport(t, func(t *testing.T, c conn) {
		body := getHead + getHead
		data := strings.Replace(putHead, "Content-Length: 40", fmt.Sprintf("Content-Length: %d", len(body)), 1) + body
		head := len(data) - len(body)
		put := []summary{{"PUT_OBJECT", 200, 4 * time.Millisecond, 7}}
		for _, answered := range []bool{true, false} {
			finish := func(name string) {
				t.Helper()
				if answered {
					c.at(5000)
					require.Equal(t, put, summaries(c.read(final)), name)
				}
				followedByAGet(t, c)
			}
			for taken := 1; taken < len(data); taken++ {
				name := fmt.Sprintf("takes %d of %d", taken, len(data))
				c.at(1000)
				require.Empty(t, c.writeTaking(taken, data), name)
				require.Empty(t, c.writeTaking(-11, data[taken:]), name)
				require.Empty(t, c.write(data[taken:]), name)
				finish(name)
			}

			// The body by itself, whose halves look like requests.
			c.at(1000)
			c.write(data[:head])
			c.writeTaking(-1, body)
			c.writeTaking(len(getHead), body)
			c.writeTaking(-1, getHead)
			c.writeTaking(-1, getHead)
			c.write(getHead)
			finish("body")
		}

		// None of the request was taken: it is sent when it is. But a TLS library
		// has to be given the same again, as it may have sent part of a record.
		begun := 1000
		if c.renew != "connect" {
			begun = 100
		}
		for _, data := range []string{data, getHead} {
			c.at(100)
			c.writeTaking(-1, data)
			c.at(500)
			c.writeTaking(-1, data)
			c.at(1000)
			c.write(data)
			c.at(5000)
			events := c.read(final)
			require.Len(t, events, 1)
			assert.Equal(t, uint64(5000-begun), events[0].LatencyUs)
			assert.Zero(t, c.raw[len(c.raw)-1].AfterUnanswered)
			followedByAGet(t, c)
		}

		// The client gives it up.
		c.writeTaking(-1, data)
		followedByAGet(t, c)
	})
}

// If a write is not seen to return it has taken all, as most do.
func TestWriteWithoutItsReturn(t *testing.T) {
	eachTransport(t, func(t *testing.T, c conn) {
		if c.send == "go_write" {
			t.Skip("see TestGoWriteThatBeginsAgain")
		}
		write := func(data string) {
			t.Helper()
			assert.Empty(t, c.do("%s:? %d 1 %d %s", c.send, testPID, c.id, toHex([]string{data})))
		}
		body := getHead[:20] + getHead[:20]
		c.at(1000)
		write(putHead)
		write(body[:20])
		write(body[20:])
		c.at(5000)
		assert.Equal(t, []summary{{"PUT_OBJECT", 200, 4 * time.Millisecond, 7}}, summaries(c.read(final)))

		write(putHead)
		write(body)
		followedByAGet(t, c)
		write(putHead + body)
		followedByAGet(t, c)
	})
}

// The memory of a process cannot be looked at for some microseconds while the
// kernel splits a huge page, wherever a program is at the time. That must not
// change anything of what is reported.
func TestMemoryThatIsBeingSplit(t *testing.T) {
	long := "HTTP/1.1 200 OK\r\nx-a: " + strings.Repeat("x", 1000) + "\r\nContent-Length: 7\r\n\r\npayload"
	body := getHead + getHead // whose halves look like requests
	head := longPut(t, 2500, 2400, len(body))
	eachTransport(t, func(t *testing.T, c conn) {
		for _, tries := range []int{1, 40} {
			split := func() { c.do("unreadable %d", tries) }
			for _, response := range []string{final, long} {
				for _, parts := range [][]string{{getHead}, {head, getHead, getHead}, {head + body}, {head[:2100], head[2100:], body}} {
					for _, answered := range []bool{true, false} {
						for at, part := range parts {
							c.at(1000 + at)
							split()
							require.Empty(t, c.write(part))
						}
						if !answered {
							split()
							followedByAGet(t, c)
							continue
						}
						c.at(4000)
						split()
						events := c.read(interim + response[:30])
						c.at(5000)
						split()
						events = append(events, c.read(response[30:])...)
						want := summary{"PUT_OBJECT", 200, 3 * time.Millisecond, 7}
						if len(parts) == 1 && parts[0] == getHead {
							want.Operation = "GET_OBJECT"
						}
						require.Equal(t, []summary{want}, summaries(events))
						require.Empty(t, c.pending())
					}
				}
			}
		}
		c.do("unreadable 0")
	})
}

// What a program writes can be in memory that is not there before the kernel
// looks for it: a file that is mapped, say. It counts all the same.
func TestWriteOfMemoryThatIsNotThere(t *testing.T) {
	h := newHost(t)
	c := conn{h, transports[0], 5}
	require.Equal(t, "write", c.send)
	for _, taken := range []int{-14, 1, 100, 102} {
		body := getHead
		c.at(1000)
		c.write(longPut(t, 300, 200, len(body)))
		c.do("unreadable 1")
		c.writeTaking(min(taken, len(body)), body)
		if taken < len(body) {
			c.write(body[max(taken, 0):])
		}
		followedByAGet(t, c)
	}
	// One that failed was no request.
	c.do("unreadable 1")
	c.writeTaking(-14, getHead)
	assert.Empty(t, c.pending())
}

// A Go function that needs a larger stack begins again when it has it. That is
// one write, for the head and for the body.
func TestGoWriteThatBeginsAgain(t *testing.T) {
	h := newHost(t)
	c := conn{h, transports[len(transports)-1], 5}
	require.Equal(t, "go_write", c.send)
	write := func(data string) {
		t.Helper()
		encoded := toHex([]string{data})
		assert.Empty(t, c.do("go_write_enter %d 1 %d %s", testPID, c.id, encoded))
		assert.Empty(t, c.do("go_write_enter %d 1 %d %s", testPID, c.id, encoded))
		assert.Empty(t, c.do("go_write_return %d 1 %d %s", testPID, c.id, encoded))
	}
	write(getHead)
	c.read(final)
	assert.Zero(t, c.raw[0].AfterUnanswered)
	body := getHead[:20]
	for _, answered := range []bool{true, false} {
		c.at(1000)
		write(putHead)
		write(body)
		write(body)
		if answered {
			c.at(5000)
			assert.Equal(t, []summary{{"PUT_OBJECT", 200, 4 * time.Millisecond, 7}}, summaries(c.read(final)))
		}
		followedByAGet(t, c)
	}
}

// An upload can be refused while the client is sending it, which may then go on:
// the rest is no request, whatever it looks like, nor is what a server says next
// an answer to one.
func TestUploadRefusedEarly(t *testing.T) {
	eachTransport(t, func(t *testing.T, c conn) {
		head := strings.Replace(putHead, "Expect: 100-continue\r\n", "", 1)
		body := getHead[:20] + getHead[:20]
		refused := []summary{{"PUT_OBJECT", 403, time.Millisecond, 7}}
		for sent := 0; sent < len(body); sent += 10 {
			c.at(1000)
			c.write(head + body[:sent])
			c.at(2000)
			assert.Equal(t, refused, summaries(c.read(rejection)), "after %d", sent)
			for at := sent; at < len(body); at += 10 {
				assert.Empty(t, c.write(body[at:at+10]), "after %d", sent)
				assert.Empty(t, c.read(rejection), "after %d", sent)
			}
			followedByAGet(t, c)

			// Or it closes the connection.
			c.at(1000)
			c.write(head + body[:sent])
			c.at(2000)
			assert.Equal(t, refused, summaries(c.read(rejection)), "after %d", sent)
			assert.Empty(t, c.do("%s %d 1 %d", c.renew, testPID, c.id))
			assert.Empty(t, c.pending())
			followedByAGet(t, c)
		}

		// All was sent, or the client waits for an answer before it sends the body.
		for _, data := range []string{head + body, putHead} {
			c.at(1000)
			c.write(data)
			c.at(2000)
			assert.Equal(t, refused, summaries(c.read(rejection)))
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

// Of two requests that are under way on a connection only the second is followed.
// The first may have been answered, and that missed, or not yet (pipelining):
// there is no telling whose the next response is, so the event says so.
func TestRequestAfterAnUnansweredOne(t *testing.T) {
	eachTransport(t, func(t *testing.T, c conn) {
		last := func(events []*event.S3Event) uint8 {
			t.Helper()
			require.Len(t, events, 1)
			return c.raw[len(c.raw)-1].AfterUnanswered
		}
		for _, first := range []string{getHead, putHead + uploadBody} {
			c.write(getHead)
			assert.Zero(t, last(c.read(final)))
			c.write(first)
			c.write(getHead)
			assert.Equal(t, uint8(1), last(c.read(final)))
			c.write(getHead)
			assert.Zero(t, last(c.read(final)), "that one was answered")
		}

		// The first was never sent, or its connection is closed, or it has an
		// answer, or part of one.
		for _, data := range []string{getHead, putHead} {
			c.writeTaking(-1, data)
			c.write(data)
			assert.Zero(t, last(c.read(final)))
		}
		c.write(getHead)
		c.do("%s %d 1 %d", c.renew, testPID, c.id)
		c.write(getHead)
		assert.Zero(t, last(c.read(final)))
		c.write(getHead)
		c.read(final[:30])
		assert.Zero(t, last(c.write(getHead)))
		assert.Zero(t, last(c.read(final)))
		c.write(putHead + uploadBody[:10])
		assert.Zero(t, last(c.read(rejection)))
		c.write(uploadBody[10:])
		c.write(getHead)
		assert.Zero(t, last(c.read(final)))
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

		// More buffers than are looked at. How much the call took is known.
		many := append([]string{putHead}, strings.Split(uploadBody[:14], "")...)
		c.at(1000)
		c.write(many...)
		c.write(getHead[:26])
		c.at(2000)
		assert.Equal(t, []summary{{"PUT_OBJECT", 200, time.Millisecond, 7}}, summaries(c.read(final)))
		c.at(1000)
		c.write(many...)
		c.write(uploadBody[14:])
		followedByAGet(t, c)

		// If that is not seen, this can be the next request.
		c.at(1000)
		c.do("%s:? %d 1 %d %s", c.send, testPID, c.id, toHex(many))
		followedByAGet(t, c)
	}
}

// The first buffers of a read may be empty.
func TestReadIntoAnEmptyFirstBuffer(t *testing.T) {
	h := newHost(t)
	for _, l := range transports[2:4] {
		c := conn{h, l, 5}
		c.at(1000)
		c.write(getHead)
		c.at(2000)
		assert.Equal(t, []summary{{"GET_OBJECT", 200, time.Millisecond, 7}},
			summaries(c.do("%s %d 1 %d %s", c.recv, testPID, c.id, toHex([]string{"", "", final}))))
		assert.Empty(t, c.pending())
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

// The rest of an interim response was missed, and the next read has a response
// from its start. That can be told where no header can have such a value: in the
// status line, which is all that 100 Continue has, and behind the end of a line.
func TestResponseAfterAGap(t *testing.T) {
	eachTransport(t, func(t *testing.T, c conn) {
		for _, before := range []string{
			interim[:12], interim[:20], interim[:21], interim[:22], interim[:23],
			"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n",
		} {
			c.at(1000)
			c.write(putHead)
			assert.Empty(t, c.read(before), "%q", before)
			c.at(3000)
			assert.Equal(t, []summary{{"PUT_OBJECT", 200, 2 * time.Millisecond, 7}}, summaries(c.read(final)), "%q", before)
			followedByAGet(t, c)
		}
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

// A read that waits when another thread sends the request was entered while
// there was none, and is not followed. The request is missed: see
// TestLiveReadThatWasWaiting. The next one is not mistaken for it. In Go
// programs all reads of TLS connections are followed, since there it is the
// rule.
func TestReadThatWasWaiting(t *testing.T) {
	eachTransport(t, func(t *testing.T, c conn) {
		if c.recv == "go_read" {
			c.do("go_read_enter %d 77 %d", testPID, c.id)
			c.at(1000)
			c.write(getHead)
			c.at(2000)
			events := c.do("go_read_return %d 77 %d %s", testPID, c.id, toHex([]string{final}))
			assert.Equal(t, []summary{{"GET_OBJECT", 200, time.Millisecond, 7}}, summaries(events))
			return
		}
		if c.recv == "ssl_read_ex" || c.recv == "recvmsg" {
			t.Skip("the test cannot take these calls in two halves")
		}
		c.do("enter_%s %d 17 %d", c.recv, testPID, c.id)
		c.at(1000)
		c.write(getHead)
		c.at(2000)
		assert.Empty(t, c.do("leave_%s %d 17 %d %s", c.recv, testPID, c.id, toHex([]string{final})))
		assert.Equal(t, "pending 1", c.pending())
		followedByAGet(t, c)
	})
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

// The writes that a TLS library makes do not count for what it was given.
func TestWriteInsideATLSWrite(t *testing.T) {
	const handle, fd = 0x7f0000001000, 9
	h := newHost(t)
	body := getHead[:20] + getHead[:20]
	ciphertext := toHex([]string{"\x17\x03\x03\x00\x60" + strings.Repeat(".", 96)})
	for _, answered := range []bool{true, false} {
		h.at(1000)
		for _, data := range []string{putHead, body[:20], body[20:]} {
			h.do("enter_ssl_write %d 1 %d %s", testPID, handle, toHex([]string{data}))
			h.do("write:50 %d 1 %d %s", testPID, fd, ciphertext)
			h.do("write:-11 %d 1 %d %s", testPID, fd, ciphertext)
			h.do("read %d 1 %d -11", testPID, fd)
			h.do("leave_ssl_write %d 1 %d %s", testPID, handle, toHex([]string{data}))
		}
		c := conn{h, transports[5], handle}
		if answered {
			h.at(3000)
			assert.Equal(t, []summary{{"PUT_OBJECT", 200, 2 * time.Millisecond, 7}}, summaries(c.read(final)))
		}
		followedByAGet(t, c)
	}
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

// A read can go on after its connection was closed, and return what came on it
// when the file descriptor is that of another one. That is no answer to a
// request on the new connection.
func TestReadOfAnEarlierConnection(t *testing.T) {
	h := newHost(t)
	for _, call := range []string{"read", "recvfrom", "readv"} {
		for name, late := range map[string]string{"response": rejection, "first_byte": rejection[:1], "end": ""} {
			t.Run(call+"_"+name, func(t *testing.T) {
				h.at(1000)
				h.do("write %d 1 7 %s", testPID, toHex([]string{strings.Replace(getHead, "other", "old", 1)}))
				h.do("enter_%s %d 2 7", call, testPID)
				h.do("close %d 1 7", testPID)
				h.do("connect %d 1 7", testPID)
				h.at(2000)
				h.do("write %d 1 7 %s", testPID, toHex([]string{strings.Replace(getHead, "other", "new", 1)}))
				h.at(3000)
				assert.Empty(t, h.do("leave_%s %d 2 7 %s", call, testPID, toHex([]string{late})))
				h.at(8000)
				events := h.do("read %d 1 7 %s", testPID, toHex([]string{final}))
				require.Equal(t, []summary{{"GET_OBJECT", 200, 6 * time.Millisecond, 7}}, summaries(events))
				assert.Equal(t, "/b/new", events[0].Path)
				assert.Empty(t, h.pending())
			})
		}
	}
}

// One thread can close a connection while another one is reporting the request
// that was on it. It is reported once, and what is done about it does not touch
// the next request, which may be there already.
func TestCloseWhileARequestIsReported(t *testing.T) {
	eachTransport(t, func(t *testing.T, c conn) {
		want := []summary{{"GET_OBJECT", 200, time.Millisecond, 7}}
		renew := fmt.Sprintf("%s %d 2 %d", c.renew, testPID, c.id)
		cut := strings.Index(final, "payload") - 2
		for _, followed := range []bool{false, true} {
			// The other thread finds the response complete.
			c.at(1000)
			c.write(getHead)
			c.at(2000)
			c.do("during %s", renew)
			if followed {
				c.do("during %s %d 2 %d %s", c.send, testPID, c.id, toHex([]string{getHead}))
			}
			assert.Equal(t, want, summaries(c.read(final)))
			if followed {
				c.at(3000)
				assert.Equal(t, want, summaries(c.read(final)), "the request on the next connection")
			}
			assert.Empty(t, c.pending())
		}

		// The connection is closed in the middle of the head, and the thread
		// that was reading it reports the end of it, or the rest.
		c.at(1000)
		c.write(getHead)
		c.at(2000)
		assert.Empty(t, c.read(final[:cut]))
		if c.recv == "go_read" {
			c.do("during go_read_enter %d 77 %d", testPID, c.id)
			c.do("during go_read_return %d 77 %d %s", testPID, c.id, toHex([]string{final[cut:]}))
		} else {
			c.do("during %s %d 3 %d %s", c.recv, testPID, c.id, toHex([]string{final[cut:]}))
		}
		assert.Equal(t, want, summaries(c.do("%s", renew)))
	})
}
