package runner

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/s3slower/s3slower/internal/ebpf"
	"github.com/s3slower/s3slower/internal/terminal"
)

// rawRequest builds the event the kernel reports for a request head.
func rawRequest(head string) *ebpf.RawEvent {
	response := "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
	raw := &ebpf.RawEvent{
		PID:       4242,
		TID:       4242,
		LatencyUs: 1000,
		ReqSize:   uint32(len(head)),
		RespSize:  uint32(len(response)),
	}
	copy(raw.Comm[:], "client")
	copy(raw.Data[:], head)
	copy(raw.RespData[:], response)
	return raw
}

type reported struct {
	Operation string `json:"operation"`
	Bucket    string `json:"bucket"`
	Endpoint  string `json:"endpoint"`
	Path      string `json:"path"`
}

// report runs the requests through a runner, from the tracer's event to
// the JSON output and the log file, and returns what came out of each.
func report(t *testing.T, cfg Config, heads ...string) (lines []reported, logged string) {
	t.Helper()
	cfg.EnableLogging = true
	cfg.LogDir = t.TempDir()
	r, err := New(cfg)
	require.NoError(t, err)

	tracer, out, stop := startRunner(t, r)
	for _, head := range heads {
		tracer.InjectEvent(rawRequest(head))
	}
	// The marker is a request every configuration reports; when it is
	// out, the ones before it have been reported or dropped.
	tracer.InjectEvent(rawRequest("GET /marker/end HTTP/1.1\r\nHost: 192.0.2.1\r\n\r\n"))
	require.Eventually(t, func() bool {
		all := out.Lines()
		return len(all) > 0 && json.Unmarshal([]byte(all[len(all)-1]), &reported{}) == nil &&
			strings.Contains(all[len(all)-1], `"bucket":"marker"`)
	}, 5*time.Second, 5*time.Millisecond, "the marker never reached the output")
	require.NoError(t, stop())
	require.NoError(t, r.Close())

	all := out.Lines()
	for _, line := range all[:len(all)-1] {
		var got reported
		require.NoError(t, json.Unmarshal([]byte(line), &got))
		lines = append(lines, got)
	}
	files, err := filepath.Glob(filepath.Join(cfg.LogDir, "s3slower_*.log"))
	require.NoError(t, err)
	require.Len(t, files, 1)
	content, err := os.ReadFile(files[0])
	require.NoError(t, err)
	return lines, string(content)
}

// What an AWS SDK sends to AWS, and what an unsigned client sends to a
// public bucket, come out as object operations on the bucket in the
// hostname; a call to another AWS service does not come out at all.
func TestRunReportsRequestsToAWS(t *testing.T) {
	lines, logged := report(t, DefaultConfig(),
		"PUT /report.csv HTTP/1.1\r\nHost: my-bucket.s3.us-east-1.amazonaws.com\r\nx-amz-date: 20260101T000000Z\r\nContent-Length: 0\r\n\r\n",
		"POST / HTTP/1.1\r\nHost: dynamodb.us-east-1.amazonaws.com\r\nX-Amz-Target: DynamoDB_20120810.GetItem\r\nx-amz-date: 20260101T000000Z\r\n\r\n",
		"GET /2015-03-31/functions HTTP/1.1\r\nHost: lambda.us-east-1.amazonaws.com\r\nx-amz-date: 20260101T000000Z\r\n\r\n",
		"GET /data/2026/file.nc HTTP/1.1\r\nHost: public-data.s3.amazonaws.com\r\nUser-Agent: curl/8.0\r\n\r\n",
		"GET /?list-type=2&prefix=data%2F HTTP/1.1\r\nHost: public-data.s3.amazonaws.com\r\nUser-Agent: curl/8.0\r\n\r\n",
	)

	assert.Equal(t, []reported{
		{Operation: "PUT_OBJECT", Bucket: "my-bucket", Endpoint: "s3.us-east-1.amazonaws.com", Path: "/my-bucket/report.csv"},
		{Operation: "GET_OBJECT", Bucket: "public-data", Endpoint: "s3.amazonaws.com", Path: "/public-data/data/2026/file.nc"},
		{Operation: "LIST_PREFIX", Bucket: "public-data", Endpoint: "s3.amazonaws.com", Path: "/public-data/?list-type=2&prefix=data%2F"},
	}, lines)
	assert.Contains(t, logged, "| PUT_OBJECT       |  200 | PUT    | my-bucket ")
	assert.Contains(t, logged, "| /my-bucket/report.csv\n")
	assert.NotContains(t, logged, "dynamodb")
	assert.NotContains(t, logged, "lambda")
}

// An S3 server of one's own behind an AWS load balancer, or on an EC2
// instance reached by its public name, has a hostname in AWS's domain.
// Its signed requests are reported as those to any other host are, and
// what else such a host serves is not.
func TestRunReportsS3ServersBehindAWSHostnames(t *testing.T) {
	lines, logged := report(t, DefaultConfig(),
		"PUT /my-bucket/report.csv HTTP/1.1\r\nHost: minio-1234567890.us-east-1.elb.amazonaws.com\r\nx-amz-date: 20260101T000000Z\r\nContent-Length: 0\r\n\r\n",
		"GET /my-bucket/report.csv HTTP/1.1\r\nHost: ec2-203-0-113-25.us-west-2.compute.amazonaws.com:9000\r\nx-amz-date: 20260101T000000Z\r\n\r\n",
		"GET /index.html HTTP/1.1\r\nHost: web-1234567890.us-east-1.elb.amazonaws.com\r\nUser-Agent: curl/8.0\r\n\r\n",
		"POST / HTTP/1.1\r\nHost: elasticloadbalancing.us-east-1.amazonaws.com\r\nx-amz-date: 20260101T000000Z\r\n\r\n",
	)

	assert.Equal(t, []reported{
		{Operation: "PUT_OBJECT", Bucket: "my-bucket", Endpoint: "minio-1234567890.us-east-1.elb.amazonaws.com", Path: "/my-bucket/report.csv"},
		{Operation: "GET_OBJECT", Bucket: "my-bucket", Endpoint: "ec2-203-0-113-25.us-west-2.compute.amazonaws.com:9000", Path: "/my-bucket/report.csv"},
	}, lines)
	assert.NotContains(t, logged, "index.html")
	assert.NotContains(t, logged, "elasticloadbalancing")
}

// An unsigned request to an IP address can be one for S3 storage of one's own.
// Some addresses are no such thing on any host: every program on a machine in
// a cloud asks for its credentials there.
func TestRunReportsNoServicesOfTheHost(t *testing.T) {
	var heads []string
	for _, host := range []string{
		"169.254.169.254", "169.254.170.2", "169.254.170.23", "[fd00:ec2::254]", "[fe80::1]", // instance and container metadata
		"[::ffff:169.254.169.254]", "168.63.129.16", "[::ffff:168.63.129.16]", // Azure's agent
		"127.0.0.53", "127.0.0.1:9090", "[::1]:9090", "0.0.0.0:8080", "[::]:8080",
	} {
		heads = append(heads, "GET /latest/meta-data/iam/security-credentials/role HTTP/1.1\r\nHost: "+host+"\r\n\r\n")
	}
	heads = append(heads,
		"GET /bucket/key HTTP/1.1\r\nHost: 10.1.2.3:9000\r\n\r\n",
		"GET /bucket/key HTTP/1.1\r\nHost: [fd12:3456::7]:9000\r\n\r\n",
		// A client that signs its requests means S3, wherever it is.
		"GET /bucket/key HTTP/1.1\r\nHost: 169.254.1.2\r\nx-amz-date: 20260101T000000Z\r\n\r\n",
	)
	lines, _ := report(t, DefaultConfig(), heads...)
	assert.Equal(t, []reported{
		{Operation: "GET_OBJECT", Bucket: "bucket", Endpoint: "10.1.2.3:9000", Path: "/bucket/key"},
		{Operation: "GET_OBJECT", Bucket: "bucket", Endpoint: "[fd12:3456::7]:9000", Path: "/bucket/key"},
		{Operation: "GET_OBJECT", Bucket: "bucket", Endpoint: "169.254.1.2", Path: "/bucket/key"},
	}, lines)
}

// Without its Host header there is no telling which bucket a request is for:
// for one in the hostname the first part of the key would be taken.
func TestRunLeavesOutRequestsWithoutAHost(t *testing.T) {
	line := "GET /" + strings.Repeat("k", 1000) + "?X-Amz-Security-Token=" + strings.Repeat("t", 1500) + " HTTP/1.1\r\n"
	lines, _ := report(t, DefaultConfig(),
		line+"Host: photos.s3.amazonaws.com\r\n\r\n",
		"GET /b/k HTTP/1.1\r\nx-amz-date: 20260101T000000Z\r\n\r\n",
	)
	assert.Empty(t, lines)
}

// A client that goes through an HTTP proxy names the server in the target too.
func TestRunReportsRequestsThroughAProxy(t *testing.T) {
	const signed = "x-amz-date: 20260101T000000Z\r\n\r\n"
	lines, _ := report(t, DefaultConfig(),
		"GET http://photos.s3.amazonaws.com/2026/a.jpg HTTP/1.1\r\nHost: photos.s3.amazonaws.com\r\n"+signed,
		"GET http://s3.example.com:9000/photos/a.jpg HTTP/1.1\r\nHost: s3.example.com:9000\r\n"+signed,
		"GET http://s3.example.com:9000/photos/a.jpg HTTP/1.1\r\n"+signed,
		"GET http://10.1.2.3?list-type=2 HTTP/1.1\r\nHost: 10.1.2.3\r\n"+signed,
	)
	assert.Equal(t, []reported{
		{Operation: "GET_OBJECT", Bucket: "photos", Endpoint: "s3.amazonaws.com", Path: "/photos/2026/a.jpg"},
		{Operation: "GET_OBJECT", Bucket: "photos", Endpoint: "s3.example.com:9000", Path: "/photos/a.jpg"},
		{Operation: "GET_OBJECT", Bucket: "photos", Endpoint: "s3.example.com:9000", Path: "/photos/a.jpg"},
		{Operation: "LIST_PREFIX", Endpoint: "10.1.2.3", Path: "/?list-type=2"},
	}, lines)
}

// An endpoint of one's own carries the bucket in its hostname only if it
// is listed; a host that is not is read as path-style, as before.
func TestRunReportsRequestsToListedEndpoints(t *testing.T) {
	heads := []string{
		"GET /2024/a.jpg HTTP/1.1\r\nHost: photos.s3.example.com:9000\r\nx-amz-date: 20260101T000000Z\r\n\r\n",
		"GET /photos/2024/a.jpg HTTP/1.1\r\nHost: s3.example.com:9000\r\nx-amz-date: 20260101T000000Z\r\n\r\n",
		"DELETE /a.jpg HTTP/1.1\r\nHost: photos.s3.example.com:9000\r\n\r\n",
	}

	cfg := DefaultConfig()
	cfg.S3Endpoints = []string{"https://S3.Example.com:9000"}
	lines, _ := report(t, cfg, heads...)
	assert.Equal(t, []reported{
		{Operation: "GET_OBJECT", Bucket: "photos", Endpoint: "s3.example.com:9000", Path: "/photos/2024/a.jpg"},
		{Operation: "GET_OBJECT", Bucket: "photos", Endpoint: "s3.example.com:9000", Path: "/photos/2024/a.jpg"},
		{Operation: "DELETE_OBJECT", Bucket: "photos", Endpoint: "s3.example.com:9000", Path: "/photos/a.jpg"},
	}, lines)

	lines, _ = report(t, DefaultConfig(), heads...)
	assert.Equal(t, []reported{
		{Operation: "GET_OBJECT", Bucket: "2024", Endpoint: "photos.s3.example.com:9000", Path: "/2024/a.jpg"},
		{Operation: "GET_OBJECT", Bucket: "photos", Endpoint: "s3.example.com:9000", Path: "/photos/2024/a.jpg"},
		// The unsigned request to a host that is not known is not taken for S3.
	}, lines)
}

// The signature of a presigned URL reaches neither the output nor the log.
func TestRunWritesNoPresignedSignature(t *testing.T) {
	const signature = "fe5f80f77d5fa3beca038a248ff027d0445342fe2855ddc963176630326f1024"
	query := "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20260101%2Fus-east-1%2Fs3%2Faws4_request" +
		"&X-Amz-Date=20260101T000000Z&X-Amz-Expires=600&X-Amz-SignedHeaders=host" +
		"&X-Amz-Security-Token=FwoGZXIvYXdzEXAMPLE&X-Amz-Signature=" + signature

	formats := map[string]terminal.OutputMode{
		"json": terminal.OutputModeJSON, "simple": terminal.OutputModeSimple, "table": terminal.OutputModeTable,
	}
	for name, format := range formats {
		t.Run(name, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.EnableLogging = true
			cfg.LogDir = t.TempDir()
			r, err := New(cfg)
			require.NoError(t, err)
			tracer, out, stop := startRunnerWithOutput(t, r, format)

			tracer.InjectEvent(rawRequest("GET /bucket/dir/key.txt?" + query + " HTTP/1.1\r\nHost: 10.1.2.3\r\n\r\n"))
			tracer.InjectEvent(rawRequest("PUT /big.bin?partNumber=7&uploadId=VXBsb2Fk&" + query + " HTTP/1.1\r\nHost: my-bucket.s3.amazonaws.com\r\n\r\n"))
			require.Eventually(t, func() bool { return strings.Contains(out.String(), "big.bin") }, 5*time.Second, 5*time.Millisecond,
				"the requests never reached the output")
			require.NoError(t, stop())
			require.NoError(t, r.Close())

			files, err := filepath.Glob(filepath.Join(cfg.LogDir, "s3slower_*.log"))
			require.NoError(t, err)
			require.Len(t, files, 1)
			logged, err := os.ReadFile(files[0])
			require.NoError(t, err)

			assert.Contains(t, string(logged), "| /bucket/dir/key.txt\n")
			assert.Contains(t, string(logged), "| /my-bucket/big.bin?partNumber=7&uploadId=VXBsb2Fk\n")
			for _, written := range []string{out.String(), string(logged)} {
				assert.Contains(t, written, "key.txt")
				for _, secret := range []string{signature, "AKIAIOSFODNN7EXAMPLE", "FwoGZXIvYXdzEXAMPLE", "X-Amz-"} {
					assert.NotContains(t, written, secret)
				}
			}
		})
	}
}

// A hostname is all an entry of s3_endpoints can be; anything else is
// named in a warning and the rest is used.
func TestNewWarnsAboutEndpointsItCannotUse(t *testing.T) {
	stderr := captureStderr(t, func() {
		cfg := DefaultConfig()
		cfg.EnableLogging = false
		cfg.S3Endpoints = []string{"s3.example.com", "10.0.0.1:9000", "two words"}
		r, err := New(cfg)
		require.NoError(t, err)
		defer r.Close()
		assert.Equal(t, []string{"s3.example.com"}, []string(r.s3Endpoints))
	})

	assert.Contains(t, stderr, `s3_endpoints: ignoring "10.0.0.1:9000"`)
	assert.Contains(t, stderr, `s3_endpoints: ignoring "two words"`)
	assert.NotContains(t, stderr, `ignoring "s3.example.com"`)
}
