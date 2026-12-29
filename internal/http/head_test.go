package http

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

// A capture that ends in the middle of the headers has not shown their end,
// and a field cut short says nothing.
func TestIncompleteHead(t *testing.T) {
	const head = "PUT /bucket/key HTTP/1.1\r\nHost: store.example\r\n"

	r := ParseRequest([]byte(head))
	assert.False(t, r.HeadersComplete, "one CRLF ends a field, not the head")
	assert.True(t, ParseRequest([]byte(head+"\r\n")).HeadersComplete)

	r = ParseRequest([]byte(head + "Content-Length: 12"))
	assert.False(t, r.HasContentLength, "could be 12 or 1234")

	r = ParseRequest([]byte(head + "Content-Length: 321\r\nx-amz-decoded-content-length: 1"))
	assert.True(t, r.HasContentLength)
	assert.Equal(t, uint64(321), r.ContentLength, "a cut decoded length does not replace a whole one")

	resp := ParseResponse([]byte("HTTP/1.1 200 OK\r\nContent-Length: 12"))
	assert.Equal(t, 200, resp.StatusCode)
	assert.False(t, resp.HasContentLength)
}

func TestContentLengthValues(t *testing.T) {
	for _, tc := range []struct {
		name, fields string
		want         uint64
		known        bool
	}{
		{"zero", "Content-Length: 0\r\n", 0, true},
		{"over_4_gib", "Content-Length: 5497558138880\r\n", 5497558138880, true},
		{"largest", "Content-Length: 9223372036854775807\r\n", 9223372036854775807, true},
		{"overflow", "Content-Length: 9223372036854775808\r\n", 0, false},
		{"far_overflow", "Content-Length: 99999999999999999999999\r\n", 0, false},
		{"negative", "Content-Length: -1\r\n", 0, false},
		{"plus_sign", "Content-Length: +5\r\n", 0, false},
		{"hex", "Content-Length: 0x10\r\n", 0, false},
		{"underscore", "Content-Length: 1_000\r\n", 0, false},
		{"empty", "Content-Length: \r\n", 0, false},
		{"list", "Content-Length: 5, 5\r\n", 0, false},
		{"repeated", "Content-Length: 5\r\nContent-Length: 5\r\n", 5, true},
		{"conflicting", "Content-Length: 5\r\nContent-Length: 6\r\n", 0, false},
		{"malformed_then_valid", "Content-Length: -1\r\nContent-Length: 6\r\n", 0, false},
		{"none", "Host: h\r\n", 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := ParseRequest([]byte("PUT /b/k HTTP/1.1\r\n" + tc.fields + "\r\n"))
			assert.Equal(t, tc.known, req.HasContentLength, "request")
			assert.Equal(t, tc.want, req.ContentLength, "request")

			resp := ParseResponse([]byte("HTTP/1.1 200 OK\r\n" + tc.fields + "\r\n"))
			assert.Equal(t, tc.known, resp.HasContentLength, "response")
			assert.Equal(t, tc.want, resp.ContentLength, "response")

			decoded := strings.ReplaceAll(tc.fields, "Content-Length", "x-amz-decoded-content-length")
			req = ParseRequest([]byte("PUT /b/k HTTP/1.1\r\nContent-Length: 77\r\n" + decoded + "\r\n"))
			assert.True(t, req.HasContentLength, "decoded")
			if tc.known {
				assert.Equal(t, tc.want, req.ContentLength, "a usable decoded length wins")
			} else {
				assert.Equal(t, uint64(77), req.ContentLength, "an unusable one leaves the wire length")
			}
		})
	}
}

func TestStatusLine(t *testing.T) {
	for line, want := range map[string]int{
		"HTTP/1.1 200 OK":         200,
		"HTTP/1.0 599 ?":          599,
		"HTTP/1.1 200":            200, // cut after the code, which is whole
		"HTTP/1.1 404 ":           404,
		"HTTP/1.1 20":             0,
		"HTTP/1.1 2":              0,
		"HTTP/1.1 ":               0,
		"HTTP/1.1 600":            0,
		"HTTP/1.1 099":            0,
		"HTTP/1.1 777666":         0,
		"HTTP/1.1 2000 OK":        0,
		"HTTP/1.1 200x":           0,
		"HTTP/1.1 -20 OK":         0,
		"HTTP/1.1  200 OK":        0,
		"HTTP/11 200 OK":          0,
		"xHTTP/1.1 200 OK":        0,
		"HTTP/1.1\t200 OK":        0,
		"HTTP/1.1 200 OK\nX: y":   200,
		"HTTP/1.1 2\r\n00 OK":     0,
		"HTTP/1.1 503 Slow\r\nX-": 503,
	} {
		assert.Equal(t, want, ParseResponse([]byte(line)).StatusCode, "%q", line)
	}
}

func TestRequestLine(t *testing.T) {
	for _, tc := range []struct {
		raw, method, path string
	}{
		{"GET /b/k HTTP/1.1\r\n\r\n", "GET", "/b/k"},
		{"GET http://s3.example.com/b/k HTTP/1.1\r\n\r\n", "GET", "/b/k"},
		{"GET https://s3.example.com HTTP/1.1\r\n\r\n", "GET", "/"},
		{"GET httpx HTTP/1.1\r\n\r\n", "", ""},
		{"PUT /b/a key HTTP/1.1\r\n\r\n", "PUT", "/b/a key"}, // wrong, and still a request

		// Whole lines that are not a request line.
		{"GET /b/k\r\nHost: h\r\n\r\n", "", ""},
		{"GET /b/k SPDY/3\r\n\r\n", "", ""},
		{"GET  HTTP/1.1\r\n\r\n", "", ""},
		{"GET HTTP/1.1\r\n\r\n", "", ""},
		{"HEADER /b/k: x HTTP/1.1y\r\n\r\n", "", ""},
		{"get /b/k HTTP/1.1\r\n\r\n", "", ""},
		{" GET /b/k HTTP/1.1\r\n\r\n", "", ""},
		{"GET k HTTP/1.1\r\n\r\n", "", ""},

		// A line longer than the capture is used as far as it goes. The
		// last parameter's name is only known to be whole if a "=" follows.
		{"GET /b/a-very-long-k", "GET", "/b/a-very-long-k"},
		{"GET /b/k?versionId=3&uploa", "GET", "/b/k?versionId=3"},
		{"GET /b/k?uploa", "GET", "/b/k"},
		{"GET /b/k?versionId=3&uploadId=ab", "GET", "/b/k?versionId=3&uploadId=ab"},
		{"GET /b?uploads HT", "GET", "/b?uploads"},
		{"GET ", "", ""},
		{"GE", "", ""},
	} {
		r := ParseRequest([]byte(tc.raw))
		assert.Equal(t, tc.method, r.Method, "%q", tc.raw)
		assert.Equal(t, tc.path, r.Path, "%q", tc.raw)
	}
}

// The target of a request through a proxy has the host in front, and may have
// a password before that.
func TestTargetWithAHost(t *testing.T) {
	for target, want := range map[string]Request{
		"http://h:9000/b/k?acl":    {Host: "h:9000", Path: "/b/k?acl"},
		"https://h?list-type=2":    {Host: "h", Path: "/?list-type=2"},
		"http://user:pass@h/b/k@2": {Host: "h", Path: "/b/k@2"},
		"http://[::1]:9000/b":      {Host: "[::1]:9000", Path: "/b"},
		"http://":                  {Path: "/"},
	} {
		want.Method, want.HeadersComplete = "GET", true
		assert.Equal(t, want, ParseRequest([]byte("GET "+target+" HTTP/1.1\r\n\r\n")), target)
		want.Host = "front"
		assert.Equal(t, want, ParseRequest([]byte("GET "+target+" HTTP/1.1\r\nHost: front\r\n\r\n")), target)
	}
	// Where the capture ends within the name, it is not known.
	assert.Empty(t, ParseRequest([]byte("GET http://s3.exam")).Host)
}

// What a body contains is not the head's business.
func TestBodyIsNotReadAsHeaders(t *testing.T) {
	const body = "Content-Length: 5\r\nx-amz-copy-source: /b/k\r\nHost: evil\r\nX-Amz-Date: x\r\n\r\n"

	head := "PUT /b/k HTTP/1.1\r\nHost: h\r\n\r\n"
	r := ParseRequest([]byte(head + body))
	assert.Equal(t, "h", r.Host)
	assert.False(t, r.HasContentLength)
	assert.False(t, r.CopySource)
	assert.False(t, IsLikelyS3Traffic([]byte(head+body)))

	resp := ParseResponse([]byte("HTTP/1.1 200 OK\r\nETag: x\r\n\r\n" + body))
	assert.False(t, resp.HasContentLength)
}

func TestIsLikelyS3Traffic(t *testing.T) {
	for head, want := range map[string]bool{
		"GET /b/k HTTP/1.1\r\nX-AMZ-Date: 1\r\n\r\n":                          true,
		"GET /b/k HTTP/1.1\r\nAuthorization: AWS4-HMAC-SHA256 C=1\r\n\r\n":    true,
		"GET /b/k?X-Amz-Signature=1 HTTP/1.1\r\nHost: h\r\n\r\n":              true,
		"GET /b/k HTTP/1.1\r\nHost: h\r\nx-amz-secur":                         true, // cut, but long enough to tell
		"GET /b/k HTTP/1.1\r\nHost: h\r\n\r\n":                                false,
		"GET /b/k HTTP/1.1\r\nHost: h\r\n\r\nx-amz-date AWS4-HMAC-SHA256\r\n": false,
	} {
		assert.Equal(t, want, IsLikelyS3Traffic([]byte(head)), "%q", head)
	}
}

// Interim heads are passed over, however many there are, and a final one that
// has not all arrived is not mistaken for them.
func TestInterimResponses(t *testing.T) {
	const (
		cont  = "HTTP/1.1 100 Continue\r\n\r\n"
		hints = "HTTP/1.1 103 Early Hints\r\nLink: </a>\r\nContent-Length: 9\r\n\r\n"
		final = "HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\n"
	)
	r := ParseResponse([]byte(cont + hints + final + "payload"))
	assert.Equal(t, Response{StatusCode: 200, ContentLength: 7, HasContentLength: true,
		HeaderLen: len(cont + hints + final)}, r)

	assert.Equal(t, 0, ParseResponse([]byte(cont+"HTTP/1.1 20")).StatusCode)
	assert.Equal(t, 0, ParseResponse([]byte(cont+"HT")).StatusCode)
	assert.Equal(t, 100, ParseResponse([]byte(cont)).StatusCode)
}

func TestTransferEncodingOverridesLength(t *testing.T) {
	r := ParseResponse([]byte("HTTP/1.1 200 OK\r\nContent-Length: 7\r\nTransfer-Encoding: chunked\r\n\r\n"))
	assert.False(t, r.HasContentLength)
	assert.NotZero(t, r.HeaderLen)
}

func TestKeysMadeOfSlashes(t *testing.T) {
	for _, tc := range []struct {
		method, target string
		want           S3Operation
	}{
		{"GET", "/b//", OpGetObject},
		{"PUT", "/b//", OpPutObject},
		{"DELETE", "/b//", OpDeleteObject},
		{"HEAD", "/b//", OpHeadObject},
		{"GET", "/b//dir/", OpGetObject},
		{"PUT", "/b//?tagging", OpObjectConfig},
		{"GET", "/b/", OpListObjects},
		{"DELETE", "/b/", OpDeleteBucket},
	} {
		assert.Equal(t, tc.want, DetectS3Operation(tc.method, tc.target), "%s %s", tc.method, tc.target)
	}
}

// Newer SDKs add the operation's name to every request. It changes nothing
// about what the request is, and is kept when the target is written down.
func TestOperationNameParameter(t *testing.T) {
	for _, tc := range []struct{ method, target, name string }{
		{"PUT", "/b", "CreateBucket"},
		{"DELETE", "/b", "DeleteBucket"},
		{"GET", "/b", "ListObjects"},
		{"HEAD", "/b", "HeadBucket"},
		{"GET", "/", "ListBuckets"},
		{"GET", "/b?location", "GetBucketLocation"},
		{"GET", "/b?list-type=2", "ListObjectsV2"},
		{"GET", "/b/k", "GetObject"},
		{"PUT", "/b/k", "PutObject"},
		{"PUT", "/b/k?partNumber=1&uploadId=a", "UploadPart"},
	} {
		sep := "?"
		if strings.Contains(tc.target, "?") {
			sep = "&"
		}
		named := tc.target + sep + "x-id=" + tc.name
		assert.Equal(t, DetectS3Operation(tc.method, tc.target), DetectS3Operation(tc.method, named), named)
		assert.Equal(t, named, SanitizeTarget(named))
	}
}

// Cut a message anywhere and what is reported of it is either what the whole
// message says or that it is not known. It is never something else.
func TestEveryCutOfARequest(t *testing.T) {
	const raw = "PUT /bucket/key?partNumber=12&uploadId=abcdef HTTP/1.1\r\nHost: s3.example.com\r\n" +
		"x-amz-date: 20260101T000000Z\r\nContent-Length: 1234567\r\nx-amz-decoded-content-length: 1230000\r\n\r\nbody"
	whole := ParseRequest([]byte(raw))
	wire := strings.Index(raw, "x-amz-decoded")
	for i := range len(raw) + 1 {
		r := ParseRequest([]byte(raw[:i]))
		if r.Method != "" {
			assert.Equal(t, whole.Method, r.Method, "cut at %d", i)
			assert.True(t, strings.HasPrefix(whole.Path, r.Path), "cut at %d: %q", i, r.Path)
		}
		assert.Contains(t, []string{"", whole.Host}, r.Host, "cut at %d", i)
		switch {
		case r.ContentLength == whole.ContentLength:
		case i >= wire:
			assert.Equal(t, uint64(1234567), r.ContentLength, "cut at %d", i)
		default:
			assert.False(t, r.HasContentLength, "cut at %d: %d", i, r.ContentLength)
		}
		assert.Equal(t, i >= len(raw)-len("body"), r.HeadersComplete, "cut at %d", i)
	}
}

func TestEveryCutOfAResponse(t *testing.T) {
	const interim = "HTTP/1.1 100 Continue\r\n\r\n"
	const raw = interim + "HTTP/1.1 206 Partial Content\r\nx-amz-id-2: " +
		"0123456789012345678901234567890123456789\r\nContent-Length: 1234567\r\n\r\nbody"
	for i := range len(raw) + 1 {
		r := ParseResponse([]byte(raw[:i]))
		if i <= len(interim) {
			assert.Contains(t, []int{0, 100}, r.StatusCode, "cut at %d", i)
		} else {
			assert.Contains(t, []int{0, 206}, r.StatusCode, "cut at %d", i)
		}
		if r.HasContentLength {
			assert.Equal(t, uint64(1234567), r.ContentLength, "cut at %d", i)
		}
		if i > len(interim) && r.HeaderLen != 0 {
			assert.Equal(t, len(raw)-len("body"), r.HeaderLen, "cut at %d", i)
		}
	}
}

// FuzzParse holds the parsers to what their callers rely on for any input.
func FuzzParse(f *testing.F) {
	f.Add([]byte("PUT /b/k?uploads HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n\r\nhello"))
	f.Add([]byte("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"))
	f.Add([]byte("HTTP/1.1 204"))
	f.Add([]byte("\r\n\r\n"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		req := ParseRequest(raw)
		if (req.Method == "") != (req.Path == "") {
			t.Errorf("method %q with path %q", req.Method, req.Path)
		}
		resp := ParseResponse(raw)
		if s := resp.StatusCode; s != 0 && (s < 100 || s > 599) {
			t.Errorf("status %d", s)
		}
		if resp.HeaderLen < 0 || resp.HeaderLen > len(raw) {
			t.Errorf("head of %d bytes in %d", resp.HeaderLen, len(raw))
		}
		for _, n := range []uint64{req.ContentLength, resp.ContentLength} {
			if n > maxContentLength {
				t.Errorf("length %d", n)
			}
		}
	})
}

// Servers take a line that ends in LF alone. What follows it is not part of
// the request line, and must not be reported as if it were the key.
func TestBareLineFeeds(t *testing.T) {
	r := ParseRequest([]byte("GET /b/k HTTP/1.1\nHost: 10.0.0.1\nx-amz-security-token: SECRET\nRange: bytes=0-1\n\nbody: x\n"))
	assert.Equal(t, Request{Method: "GET", Path: "/b/k", Host: "10.0.0.1", Range: "bytes=0-1", HeadersComplete: true}, r)

	mixed := ParseRequest([]byte("PUT /b HTTP/1.1\r\nHost: h\nContent-Length: 12\r\n\nContent-Length: 99\r\n\r\n"))
	assert.Equal(t, Request{Method: "PUT", Path: "/b", Host: "h", ContentLength: 12, HasContentLength: true, HeadersComplete: true}, mixed)

	resp := ParseResponse([]byte("HTTP/1.1 200 OK\nContent-Length: 5\n\nhello"))
	assert.Equal(t, Response{StatusCode: 200, ContentLength: 5, HasContentLength: true, HeaderLen: 35}, resp)

	for _, raw := range []string{
		"GET /b/k\n2026-01-01 | forged HTTP/1.1\r\n\r\n",
		"GET /b/k\rforged HTTP/1.1\r\n\r\n",
		"GET /b/\x1b[2J HTTP/1.1\r\n\r\n",
		"GET /b/k\x7f HTTP/1.1\r\n",
	} {
		assert.Equal(t, Request{}, ParseRequest([]byte(raw)), "%q", raw)
	}
}

func TestIdentityIsNoTransferEncoding(t *testing.T) {
	for encoding, known := range map[string]bool{"identity": true, "Identity": true, "chunked": false, "gzip, chunked": false} {
		r := ParseResponse([]byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: " + encoding + "\r\nContent-Length: 1000000\r\n\r\n"))
		assert.Equal(t, known, r.HasContentLength, encoding)
	}
}

// What frames the chunks of a body is none of it (RFC 9112, 7.1).
func TestChunkedPayload(t *testing.T) {
	for _, tc := range []struct {
		name, captured string
		arrived        uint64
		want           uint64
	}{
		{"empty", "0\r\n\r\n", 5, 0},
		{"empty_with_a_trailer", "0\r\nx-amz-checksum-crc32: abc=\r\n\r\n", 34, 0},
		{"one", "7\r\npayload\r\n0\r\n\r\n", 17, 7},
		{"several", "3\r\npay\r\n4\r\nload\r\n0\r\n\r\n", 22, 7},
		{"in_hexadecimal", "00Ab\r\n" + strings.Repeat("x", 0xab) + "\r\n0\r\n\r\n", 0xab + 13, 0xab},
		{"with_an_extension", "7;chunk-signature=0a1b\r\npayload\r\n0\r\n\r\n", 39, 7},
		{"lines_without_cr", "7\npayload\n0\n\n", 13, 7},
		{"looks_like_an_end", "5\r\n0\r\n\r\n\r\n0\r\n\r\n", 15, 5},
		{"none_has_arrived", "", 0, 0},
		{"size_is_cut", "10", 2, 0},
		{"data_is_cut", "1000\r\npay", 9, 3},
		{"next_size_is_cut", "3\r\npay\r\n4", 9, 3},
		{"cut_behind_the_data", "3\r\npay", 6, 3},

		// More has arrived than was captured. What frames it is not known past
		// the chunk that the capture ends in.
		{"chunk_goes_on", "1000\r\npay", 2000, 1994},
		{"chunk_ended_somewhere", "10\r\npay", 2000, 16},

		{"no_size", "body\r\n", 6, 0},
		{"negative_size", "-1\r\nbody", 8, 0},
		{"size_past_any", "ffffffffffffffffff\r\nbody", 24, 0},
		{"largest_size", "7fffffffffffffff\r\nbody", 22, 4},
		{"not_ended_where_it_says", "3\r\npayload\r\n", 12, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, ChunkedPayload([]byte(tc.captured), tc.arrived))
		})
	}
}
