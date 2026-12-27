package event

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/s3slower/s3slower/internal/http"
)

// TestS3Event tests the S3Event struct.
func TestS3Event(t *testing.T) {
	t.Run("creates_new_event", func(t *testing.T) {
		event := NewS3Event()

		assert.NotNil(t, event)
		assert.False(t, event.Timestamp.IsZero())
	})
}

// TestParseFromRaw tests the ParseFromRaw method.
func TestParseFromRaw(t *testing.T) {
	tests := []struct {
		name          string
		data          []byte
		wantMethod    string
		wantPath      string
		wantOperation http.S3Operation
		wantBucket    string
	}{
		{
			name:          "get_object_request",
			data:          []byte("GET /mybucket/mykey.txt HTTP/1.1\r\nHost: s3.amazonaws.com\r\n\r\n"),
			wantMethod:    "GET",
			wantPath:      "/mybucket/mykey.txt",
			wantOperation: http.OpGetObject,
			wantBucket:    "mybucket",
		},
		{
			name:          "put_object_request",
			data:          []byte("PUT /mybucket/mykey.txt HTTP/1.1\r\nHost: s3.amazonaws.com\r\nContent-Length: 1024\r\n\r\n"),
			wantMethod:    "PUT",
			wantPath:      "/mybucket/mykey.txt",
			wantOperation: http.OpPutObject,
			wantBucket:    "mybucket",
		},
		{
			name:          "list_objects_request",
			data:          []byte("GET /mybucket?list-type=2&prefix=foo/ HTTP/1.1\r\nHost: s3.amazonaws.com\r\n\r\n"),
			wantMethod:    "GET",
			wantPath:      "/mybucket?list-type=2&prefix=foo/",
			wantOperation: http.OpListPrefix,
			wantBucket:    "mybucket",
		},
		{
			name:          "multipart_create_request",
			data:          []byte("POST /mybucket/mykey?uploads HTTP/1.1\r\nHost: s3.amazonaws.com\r\n\r\n"),
			wantMethod:    "POST",
			wantPath:      "/mybucket/mykey?uploads",
			wantOperation: http.OpMPUCreate,
			wantBucket:    "mybucket",
		},
		{
			name:          "delete_object_request",
			data:          []byte("DELETE /mybucket/mykey.txt HTTP/1.1\r\nHost: s3.amazonaws.com\r\n\r\n"),
			wantMethod:    "DELETE",
			wantPath:      "/mybucket/mykey.txt",
			wantOperation: http.OpDeleteObject,
			wantBucket:    "mybucket",
		},
		{
			name:          "empty_data",
			data:          []byte{},
			wantMethod:    "",
			wantPath:      "",
			wantOperation: http.OpUnknown,
			wantBucket:    "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			event := NewS3Event()
			event.ParseFromRaw(tt.data, nil)

			assert.Equal(t, tt.wantMethod, event.Method)
			assert.Equal(t, tt.wantPath, event.Path)
			assert.Equal(t, tt.wantOperation, event.Operation)
			assert.Equal(t, tt.wantBucket, event.Bucket)
		})
	}
}

// TestParseStatusCode tests the ParseStatusCode method.
func TestParseStatusCode(t *testing.T) {
	tests := []struct {
		name        string
		data        []byte
		wantStatus  int
		wantIsError bool
	}{
		{
			name:        "200_ok",
			data:        []byte("HTTP/1.1 200 OK\r\n\r\n"),
			wantStatus:  200,
			wantIsError: false,
		},
		{
			name:        "201_created",
			data:        []byte("HTTP/1.1 201 Created\r\n\r\n"),
			wantStatus:  201,
			wantIsError: false,
		},
		{
			name:        "204_no_content",
			data:        []byte("HTTP/1.1 204 No Content\r\n\r\n"),
			wantStatus:  204,
			wantIsError: false,
		},
		{
			name:        "400_bad_request",
			data:        []byte("HTTP/1.1 400 Bad Request\r\n\r\n"),
			wantStatus:  400,
			wantIsError: true,
		},
		{
			name:        "403_forbidden",
			data:        []byte("HTTP/1.1 403 Forbidden\r\n\r\n"),
			wantStatus:  403,
			wantIsError: true,
		},
		{
			name:        "404_not_found",
			data:        []byte("HTTP/1.1 404 Not Found\r\n\r\n"),
			wantStatus:  404,
			wantIsError: true,
		},
		{
			name:        "500_internal_error",
			data:        []byte("HTTP/1.1 500 Internal Server Error\r\n\r\n"),
			wantStatus:  500,
			wantIsError: true,
		},
		{
			name:        "empty_data",
			data:        []byte{},
			wantStatus:  0,
			wantIsError: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			event := NewS3Event()
			event.ParseStatusCode(tt.data, nil)

			assert.Equal(t, tt.wantStatus, event.StatusCode)
			assert.Equal(t, tt.wantIsError, event.IsError)
		})
	}
}

// TestSetLatency tests the SetLatency method.
func TestSetLatency(t *testing.T) {
	tests := []struct {
		name      string
		latencyUs uint64
		wantMs    float64
	}{
		{name: "zero", latencyUs: 0, wantMs: 0},
		{name: "1ms", latencyUs: 1000, wantMs: 1.0},
		{name: "100ms", latencyUs: 100000, wantMs: 100.0},
		{name: "1.5ms", latencyUs: 1500, wantMs: 1.5},
		{name: "500us", latencyUs: 500, wantMs: 0.5},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			event := NewS3Event()
			event.SetLatency(tt.latencyUs)

			assert.Equal(t, tt.latencyUs, event.LatencyUs)
			assert.Equal(t, tt.wantMs, event.LatencyMs)
		})
	}
}

// TestEventProcessor tests the EventProcessor struct.
func TestEventProcessor(t *testing.T) {
	t.Run("creates_processor", func(t *testing.T) {
		p := NewEventProcessor(100)

		assert.NotNil(t, p)
		assert.NotNil(t, p.Events())
	})

	t.Run("send_event", func(t *testing.T) {
		p := NewEventProcessor(100)

		evt := NewS3Event()
		evt.Method = "GET"
		evt.LatencyMs = 50.0

		ok := p.SendEvent(evt)
		assert.True(t, ok)

		select {
		case received := <-p.Events():
			assert.Equal(t, "GET", received.Method)
		case <-time.After(100 * time.Millisecond):
			t.Fatal("expected event not received")
		}
	})

	t.Run("send_event_full_channel", func(t *testing.T) {
		p := NewEventProcessor(1) // buffer size 1

		evt1 := NewS3Event()
		evt1.Method = "GET"
		ok := p.SendEvent(evt1)
		assert.True(t, ok)

		// Channel is now full
		evt2 := NewS3Event()
		evt2.Method = "PUT"
		ok = p.SendEvent(evt2)
		assert.False(t, ok) // Should drop
	})

	t.Run("close", func(t *testing.T) {
		p := NewEventProcessor(100)
		p.Close()

		// Channel should be closed
		_, ok := <-p.Events()
		assert.False(t, ok)
	})
}

// BenchmarkParseFromRaw benchmarks event parsing.
func BenchmarkParseFromRaw(b *testing.B) {
	data := []byte("GET /mybucket/mykey.txt HTTP/1.1\r\nHost: s3.amazonaws.com\r\nContent-Length: 1024\r\n\r\n")

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		event := NewS3Event()
		event.ParseFromRaw(data, nil)
	}
}

// TestPayloadSizesAndRange tests body-byte accounting and ranged-read
// classification across request and response parsing.
func TestPayloadSizesAndRange(t *testing.T) {
	const headWrite = 760 // size of the write that carried the request head

	newEvent := func(req string, respRead uint64, resp string) *S3Event {
		e := NewS3Event()
		e.RequestSize = headWrite
		e.ResponseSize = respRead
		e.ParseFromRaw([]byte(req), nil)
		e.ParseStatusCode([]byte(resp), nil)
		return e
	}

	t.Run("get_without_body_reports_zero_request_bytes", func(t *testing.T) {
		e := newEvent("GET /b/k HTTP/1.1\r\nHost: h\r\n\r\n", 4096,
			"HTTP/1.1 200 OK\r\nContent-Length: 1048576\r\n\r\n")
		assert.Equal(t, uint64(0), e.RequestSize)
		assert.Equal(t, uint64(1048576), e.ResponseSize)
		assert.Equal(t, http.OpGetObject, e.Operation)
	})

	t.Run("put_uses_content_length", func(t *testing.T) {
		e := newEvent("PUT /b/k HTTP/1.1\r\nContent-Length: 300000\r\n\r\n", 277,
			"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
		assert.Equal(t, uint64(300000), e.RequestSize)
		assert.Equal(t, uint64(0), e.ResponseSize)
	})

	t.Run("truncated_head_keeps_write_size", func(t *testing.T) {
		e := newEvent("PUT /b/k HTTP/1.1\r\nHost: h\r\nAuthorization: AWS4", 0, "")
		assert.Equal(t, uint64(headWrite), e.RequestSize)
	})

	t.Run("range_header_marks_ranged_get", func(t *testing.T) {
		e := newEvent("GET /b/k HTTP/1.1\r\nRange: bytes=0-65535\r\n\r\n", 4096,
			"HTTP/1.1 206 Partial Content\r\nContent-Length: 65536\r\n\r\n")
		assert.Equal(t, http.OpGetObjectRange, e.Operation)
		assert.Equal(t, "bytes=0-65535", e.Range)
		assert.Equal(t, uint64(65536), e.ResponseSize)
	})

	t.Run("206_marks_ranged_get_without_header", func(t *testing.T) {
		e := newEvent("GET /b/k HTTP/1.1\r\nHost: h\r\n\r\n", 4096,
			"HTTP/1.1 206 Partial Content\r\nContent-Length: 1024\r\n\r\n")
		assert.Equal(t, http.OpGetObjectRange, e.Operation)
	})

	t.Run("head_has_no_body", func(t *testing.T) {
		e := newEvent("HEAD /b/k HTTP/1.1\r\nHost: h\r\n\r\n", 430,
			"HTTP/1.1 200 OK\r\nContent-Length: 1048576\r\n\r\n")
		assert.Equal(t, uint64(0), e.ResponseSize)
	})

	t.Run("204_without_content_length_has_no_body", func(t *testing.T) {
		resp := "HTTP/1.1 204 No Content\r\nx-amz-request-id: abc\r\n\r\n"
		e := newEvent("DELETE /b/k HTTP/1.1\r\nHost: h\r\n\r\n", uint64(len(resp)), resp)
		assert.Equal(t, uint64(0), e.ResponseSize)
	})
}

// TestParseStatusCode_EarlyBytes tests recovering the status of a response
// whose status line the client read byte by byte.
func TestParseStatusCode_EarlyBytes(t *testing.T) {
	headers := "x-amz-request-id: 1\r\nContent-Length: 243\r\n\r\n<?xml"

	t.Run("final_status_from_early_bytes", func(t *testing.T) {
		e := NewS3Event()
		e.Method = "PUT"
		e.ResponseSize = uint64(len(headers))
		e.ParseStatusCode([]byte(headers), []byte("HTTP/1.1 503 Slo"))
		assert.Equal(t, 503, e.StatusCode)
		assert.True(t, e.IsError)
		assert.Equal(t, uint64(243), e.ResponseSize)
	})

	t.Run("interim_100_in_early_bytes_ignored", func(t *testing.T) {
		e := NewS3Event()
		e.ParseStatusCode([]byte(headers), []byte("HTTP/1.1 100 Con"))
		assert.Equal(t, 0, e.StatusCode)
	})

	t.Run("final_read_wins_over_early_bytes", func(t *testing.T) {
		e := NewS3Event()
		e.ParseStatusCode([]byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"), []byte("HTTP/1.1 100 Con"))
		assert.Equal(t, 200, e.StatusCode)
	})
}

// TestParseFromRaw_TruncatedBodilessHead tests that a GET whose head was
// cut off at the capture limit still reports zero request bytes.
func TestParseFromRaw_TruncatedBodilessHead(t *testing.T) {
	e := NewS3Event()
	e.RequestSize = 2048
	e.ParseFromRaw([]byte("GET /b/k HTTP/1.1\r\nX-Amz-Security-Token: AAAA"), nil)
	assert.Equal(t, uint64(0), e.RequestSize)

	e = NewS3Event()
	e.ParseFromRaw([]byte("PUT /b/k HTTP/1.1\r\nContent-Length: 6000000000\r\n\r\n"), nil)
	assert.Equal(t, uint64(6000000000), e.RequestSize, "sizes above 4 GiB do not wrap")
}

// A request with its bucket in the hostname is reported like the same
// request with the bucket in the path.
func TestParseFromRaw_BucketInHostname(t *testing.T) {
	tests := []struct {
		name          string
		endpoints     []string
		request       string
		wantOperation http.S3Operation
		wantBucket    string
		wantEndpoint  string
		wantPath      string
	}{
		{
			name:          "aws_put_of_a_top_level_key",
			request:       "PUT /report.csv HTTP/1.1\r\nHost: my-bucket.s3.us-east-1.amazonaws.com\r\nContent-Length: 10\r\n\r\n",
			wantOperation: http.OpPutObject,
			wantBucket:    "my-bucket",
			wantEndpoint:  "s3.us-east-1.amazonaws.com",
			wantPath:      "/my-bucket/report.csv",
		},
		{
			name:          "aws_ranged_get",
			request:       "GET /logs/2026/app.log HTTP/1.1\r\nHost: my-bucket.s3.amazonaws.com\r\nRange: bytes=0-99\r\n\r\n",
			wantOperation: http.OpGetObjectRange,
			wantBucket:    "my-bucket",
			wantEndpoint:  "s3.amazonaws.com",
			wantPath:      "/my-bucket/logs/2026/app.log",
		},
		{
			name:          "aws_listing",
			request:       "GET /?list-type=2&prefix=logs%2F HTTP/1.1\r\nHost: my-bucket.s3.us-east-1.amazonaws.com\r\n\r\n",
			wantOperation: http.OpListPrefix,
			wantBucket:    "my-bucket",
			wantEndpoint:  "s3.us-east-1.amazonaws.com",
			wantPath:      "/my-bucket/?list-type=2&prefix=logs%2F",
		},
		{
			name:          "aws_copy",
			request:       "PUT /copy.csv HTTP/1.1\r\nHost: my-bucket.s3.us-east-1.amazonaws.com\r\nx-amz-copy-source: /other/report.csv\r\n\r\n",
			wantOperation: http.OpCopyObject,
			wantBucket:    "my-bucket",
			wantEndpoint:  "s3.us-east-1.amazonaws.com",
			wantPath:      "/my-bucket/copy.csv",
		},
		{
			name:          "aws_path_style",
			request:       "DELETE /my-bucket/report.csv HTTP/1.1\r\nHost: s3.us-east-1.amazonaws.com\r\n\r\n",
			wantOperation: http.OpDeleteObject,
			wantBucket:    "my-bucket",
			wantEndpoint:  "s3.us-east-1.amazonaws.com",
			wantPath:      "/my-bucket/report.csv",
		},
		{
			name:          "listed_endpoint",
			endpoints:     []string{"s3.example.com"},
			request:       "HEAD /a.jpg HTTP/1.1\r\nHost: photos.s3.example.com:9000\r\n\r\n",
			wantOperation: http.OpHeadObject,
			wantBucket:    "photos",
			wantEndpoint:  "s3.example.com:9000",
			wantPath:      "/photos/a.jpg",
		},
		{
			name:          "the_same_host_not_listed_is_path_style",
			request:       "HEAD /a/b.jpg HTTP/1.1\r\nHost: photos.s3.example.com:9000\r\n\r\n",
			wantOperation: http.OpHeadObject,
			wantBucket:    "a",
			wantEndpoint:  "photos.s3.example.com:9000",
			wantPath:      "/a/b.jpg",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			endpoints, _ := http.NewEndpoints(tt.endpoints)
			e := NewS3Event()

			e.ParseFromRaw([]byte(tt.request), endpoints)

			assert.Equal(t, tt.wantOperation, e.Operation)
			assert.Equal(t, tt.wantBucket, e.Bucket)
			assert.Equal(t, tt.wantEndpoint, e.Endpoint)
			assert.Equal(t, tt.wantPath, e.Path)
		})
	}
}

// What a presigned URL adds to the query string is a credential, and it
// must not get as far as the event, which every output is written from.
func TestParseFromRaw_KeepsNoCredentialFromTheQuery(t *testing.T) {
	const secret = "fe5f80f77d5fa3beca038a248ff027d0445342fe2855ddc963176630326f1024"
	request := "GET /report.csv?versionId=3HL4kqtJ&X-Amz-Algorithm=AWS4-HMAC-SHA256" +
		"&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20260101%2Fus-east-1%2Fs3%2Faws4_request" +
		"&X-Amz-Date=20260101T000000Z&X-Amz-Expires=600&X-Amz-SignedHeaders=host" +
		"&X-Amz-Security-Token=FwoGZXIvYXdzEXAMPLE&X-Amz-Signature=" + secret + " HTTP/1.1\r\n" +
		"Host: my-bucket.s3.us-east-1.amazonaws.com\r\n\r\n"
	e := NewS3Event()

	e.ParseFromRaw([]byte(request), nil)

	assert.Equal(t, "/my-bucket/report.csv?versionId=3HL4kqtJ", e.Path)
	assert.Equal(t, http.OpGetObject, e.Operation)
	assert.True(t, e.IsS3Traffic)
	for _, field := range []string{e.Path, e.Bucket, e.Endpoint, e.Range, e.Method} {
		assert.NotContains(t, field, secret)
		assert.NotContains(t, field, "AKIAIOSFODNN7EXAMPLE")
		assert.NotContains(t, field, "FwoGZXIvYXdzEXAMPLE")
	}
}

// Whether a request is S3 is the host's to say when the host is known, and
// the headers' otherwise.
func TestParseFromRaw_IsS3Traffic(t *testing.T) {
	tests := []struct {
		name      string
		endpoints []string
		request   string
		want      bool
	}{
		{
			name:    "aws_s3_unsigned_read_of_a_public_bucket",
			request: "GET /data/file.nc HTTP/1.1\r\nHost: public-data.s3.amazonaws.com\r\nUser-Agent: curl/8.0\r\n\r\n",
			want:    true,
		},
		{
			name:    "aws_s3_signed",
			request: "GET /data/file.nc HTTP/1.1\r\nHost: my-bucket.s3.amazonaws.com\r\nx-amz-date: 20260101T000000Z\r\n\r\n",
			want:    true,
		},
		{
			name: "aws_dynamodb_signed_the_same_way",
			request: "POST / HTTP/1.1\r\nHost: dynamodb.us-east-1.amazonaws.com\r\nX-Amz-Target: DynamoDB_20120810.GetItem\r\n" +
				"Authorization: AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20260101/us-east-1/dynamodb/aws4_request\r\n\r\n",
			want: false,
		},
		{
			name:    "aws_lambda",
			request: "POST /2015-03-31/functions/f/invocations HTTP/1.1\r\nHost: lambda.us-east-1.amazonaws.com\r\nX-Amz-Date: 20260101T000000Z\r\n\r\n",
			want:    false,
		},
		{
			name: "s3_server_behind_an_aws_load_balancer_signed",
			request: "PUT /my-bucket/report.csv HTTP/1.1\r\nHost: minio-1234567890.us-east-1.elb.amazonaws.com\r\n" +
				"Authorization: AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20260101/us-east-1/s3/aws4_request\r\n\r\n",
			want: true,
		},
		{
			name:    "web_server_behind_an_aws_load_balancer",
			request: "GET /index.html HTTP/1.1\r\nHost: web-1234567890.us-east-1.elb.amazonaws.com\r\nUser-Agent: curl/8.0\r\n\r\n",
			want:    false,
		},
		{
			name:      "listed_endpoint_unsigned",
			endpoints: []string{"s3.example.com"},
			request:   "GET /a.jpg HTTP/1.1\r\nHost: photos.s3.example.com\r\n\r\n",
			want:      true,
		},
		{
			name:    "unknown_host_signed",
			request: "GET /bucket/key HTTP/1.1\r\nHost: main.lab.example.com\r\nx-amz-content-sha256: UNSIGNED-PAYLOAD\r\n\r\n",
			want:    true,
		},
		{
			name:    "unknown_host_unsigned",
			request: "GET /rocky/9/BaseOS/repomd.xml HTTP/1.1\r\nHost: mirror.example.org\r\n\r\n",
			want:    false,
		},
		{
			name:    "unknown_host_presigned",
			request: "GET /bucket/key?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=fe5f80f7 HTTP/1.1\r\nHost: main.lab.example.com\r\n\r\n",
			want:    true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			endpoints, _ := http.NewEndpoints(tt.endpoints)
			e := NewS3Event()

			e.ParseFromRaw([]byte(tt.request), endpoints)

			assert.Equal(t, tt.want, e.IsS3Traffic)
		})
	}
}

// These responses have no body whatever their Content-Length says: it is the
// size of the object the request was about.
func TestResponsesWithoutABody(t *testing.T) {
	for _, tc := range []struct {
		method, status string
		want           uint64
	}{
		{"GET", "304 Not Modified", 0},
		{"GET", "204 No Content", 0},
		{"GET", "100 Continue", 0},
		{"HEAD", "200 OK", 0},
		{"HEAD", "404 Not Found", 0},
		{"GET", "200 OK", 1 << 30},
		{"GET", "206 Partial Content", 1 << 30},
		{"GET", "404 Not Found", 1 << 30},
	} {
		e := S3Event{Method: tc.method}
		raw := []byte("HTTP/1.1 " + tc.status + "\r\nContent-Length: 1073741824\r\n\r\n")
		e.ResponseSize = uint64(len(raw))
		e.ParseStatusCode(raw, nil)
		assert.Equal(t, tc.want, e.ResponseSize, "%s %s", tc.method, tc.status)
	}
}

// Without a length that can be relied on, header bytes must not pass for
// payload.
func TestResponseSizeWithoutALength(t *testing.T) {
	const read = 4096
	for _, tc := range []struct {
		name, data string
		want       uint64
	}{
		{"body_after_the_head", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nbody", read - 47},
		{"head_cut_short", "HTTP/1.1 200 OK\r\nx-amz-id-2: abc", 0},
		{"length_cut_short", "HTTP/1.1 200 OK\r\nContent-Length: 12", 0},
		{"negative_length", "HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n", read - 39},
		{"not_a_response", "\x17\x03\x03 not http", 0},
		{"unknown_status", "HTTP/1.1 777 ?\r\nContent-Length: 5\r\n\r\n", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := S3Event{Method: "GET", ResponseSize: read}
			e.ParseStatusCode([]byte(tc.data), nil)
			assert.Equal(t, tc.want, e.ResponseSize)
		})
	}
}

// An upload of a body that mentions S3's headers is not a request to S3.
func TestBodyDoesNotMakeARequestS3(t *testing.T) {
	e := NewS3Event()
	e.ParseFromRaw([]byte("PUT /b/k HTTP/1.1\r\nHost: svc.example.com\r\nContent-Length: 10\r\n\r\nX-Amz-Date"), nil)
	assert.False(t, e.IsS3Traffic)
	assert.Equal(t, uint64(10), e.RequestSize)
}

// The cost of an event is that of its head, however much body was captured
// with it and whatever is in it.
func BenchmarkParseFromRawWithBody(b *testing.B) {
	head := "PUT /bucket/report.csv HTTP/1.1\r\nHost: s3.lab.example\r\nContent-Length: 2048\r\nx-amz-date: sample\r\n\r\n"
	for _, tc := range []struct{ name, body string }{
		{"head_only", ""}, {"text", "x"}, {"line_breaks", "\r\n"},
	} {
		b.Run(tc.name, func(b *testing.B) {
			data := []byte(head)
			if tc.body != "" {
				data = append(data, strings.Repeat(tc.body, (2048-len(head))/len(tc.body))...)
			}
			var e S3Event
			b.ReportAllocs()
			for b.Loop() {
				e.ParseFromRaw(data, nil)
			}
			if e.RequestSize != 2048 || !e.IsS3Traffic {
				b.Fatal("the request was not parsed")
			}
		})
	}
}

// A client may write its head in parts. A first part without the length is
// all head; a write that was cut off by the capture limit may not be.
func TestRequestSizeOfAPartialHead(t *testing.T) {
	head := []byte("PUT /b/k HTTP/1.1\r\nHost: 10.0.0.1:9000\r\n")
	for write, want := range map[uint64]uint64{uint64(len(head)): 0, 100_000: 100_000} {
		e := S3Event{RequestSize: write}
		e.ParseFromRaw(head, nil)
		assert.Equal(t, want, e.RequestSize)
	}
}

// All of a short status line fits in the early bytes, with its end or without
// the last byte of that.
func TestEarlyBytesWithTheWholeStatusLine(t *testing.T) {
	data := []byte("Content-Length: 243\r\n\r\n<Error>")
	for _, early := range []string{"HTTP/1.1 403 \r\n", "HTTP/1.1 403 No\r\n", "HTTP/1.1 403 Not\r", "HTTP/1.1 403 For"} {
		e := S3Event{Method: "PUT", ResponseSize: uint64(len(data))}
		e.ParseStatusCode(data, []byte(early))
		assert.Equal(t, 403, e.StatusCode, "%q", early)
		assert.Equal(t, uint64(243), e.ResponseSize, "%q", early)
	}
}

// While there is room for more early bytes none are missing: what was read next
// goes on where they end.
func TestStatusLineCutBetweenReads(t *testing.T) {
	const response = "HTTP/1.1 403 Forbidden\r\nContent-Length: 243\r\n\r\n<Error>"
	for cut := 1; cut < earlyMax; cut++ {
		data := response[cut:]
		e := S3Event{Method: "PUT", ResponseSize: uint64(len(data))}
		e.ParseStatusCode([]byte(data), []byte(response[:cut]))
		assert.Equal(t, 403, e.StatusCode, "cut at %d", cut)
		assert.Equal(t, uint64(243), e.ResponseSize, "cut at %d", cut)
	}
}

func TestDisplayBytes(t *testing.T) {
	for method, want := range map[string]uint64{"PUT": 7, "POST": 7, "GET": 9, "HEAD": 9, "DELETE": 9} {
		assert.Equal(t, want, (&S3Event{Method: method, RequestSize: 7, ResponseSize: 9}).DisplayBytes(), method)
	}
	copied := S3Event{Method: "PUT", ResponseSize: 9}
	assert.Equal(t, uint64(9), copied.DisplayBytes(), "an upload without a body, such as a copy")
}

func TestClientName(t *testing.T) {
	assert.Equal(t, "boto3", (&S3Event{ClientType: "boto3", Comm: "python3"}).ClientName())
	assert.Equal(t, "python3", (&S3Event{Comm: "python3"}).ClientName())
}
