package terminal

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/s3slower/s3slower/internal/event"
	"github.com/s3slower/s3slower/internal/http"
)

// TestNewWriter tests the NewWriter function.
func TestNewWriter(t *testing.T) {
	t.Run("creates_with_defaults", func(t *testing.T) {
		w := NewWriter(nil, OutputModeTable, 0)

		assert.NotNil(t, w)
		assert.Equal(t, 50, w.maxURLLen)
	})

	t.Run("respects_custom_max_url_len", func(t *testing.T) {
		var buf bytes.Buffer
		w := NewWriter(&buf, OutputModeTable, 100)

		assert.Equal(t, 100, w.maxURLLen)
	})
}

// TestWriteHeader tests the WriteHeader method.
func TestWriteHeader(t *testing.T) {
	t.Run("table_mode_writes_header", func(t *testing.T) {
		var buf bytes.Buffer
		w := NewWriter(&buf, OutputModeTable, 50)

		w.WriteHeader()

		output := buf.String()
		assert.Contains(t, output, "TIME")
		assert.Contains(t, output, "PROC")
		assert.Contains(t, output, "OP")
		assert.Contains(t, output, "STAT")
		assert.Contains(t, output, "BUCKET")
		assert.Contains(t, output, "ENDPOINT")
		assert.Contains(t, output, "BYTES")
		assert.Contains(t, output, "LAT(ms)")
		assert.Contains(t, output, "KEY")
	})

	t.Run("header_only_written_once", func(t *testing.T) {
		var buf bytes.Buffer
		w := NewWriter(&buf, OutputModeTable, 50)

		w.WriteHeader()
		firstLen := buf.Len()

		w.WriteHeader()
		secondLen := buf.Len()

		assert.Equal(t, firstLen, secondLen)
	})

	t.Run("simple_mode_no_header", func(t *testing.T) {
		var buf bytes.Buffer
		w := NewWriter(&buf, OutputModeSimple, 50)

		w.WriteHeader()

		assert.Empty(t, buf.String())
	})
}

// TestWriteEvent tests the WriteEvent method.
func TestWriteEvent(t *testing.T) {
	makeTestEvent := func() *event.S3Event {
		return &event.S3Event{
			Timestamp:    time.Date(2024, 1, 15, 10, 30, 45, 123000000, time.UTC),
			PID:          12345,
			Comm:         "aws",
			ClientType:   "aws-cli",
			Method:       "GET",
			Operation:    http.OpGetObject,
			Bucket:       "mybucket",
			LatencyMs:    123.45,
			StatusCode:   200,
			ResponseSize: 1024,
		}
	}

	t.Run("table_mode", func(t *testing.T) {
		var buf bytes.Buffer
		w := NewWriter(&buf, OutputModeTable, 50)

		e := makeTestEvent()
		e.Path = "/mybucket/data/mykey.json"
		e.Endpoint = "s3.us-east-1"
		w.WriteEvent(e)

		output := buf.String()
		assert.Contains(t, output, "10:30:45")
		assert.Contains(t, output, "GET")
		assert.Contains(t, output, "mybucket")
		assert.Contains(t, output, "s3.us-east-1")
		assert.Contains(t, output, "1024")
		assert.Contains(t, output, "123.45")
		assert.Contains(t, output, " 200 ")
		assert.Contains(t, output, "aws-cli")
		assert.Contains(t, output, "data/mykey.json")
	})

	t.Run("table_mode_ranged_get", func(t *testing.T) {
		var buf bytes.Buffer
		w := NewWriter(&buf, OutputModeTable, 50)

		e := makeTestEvent()
		e.Operation = http.OpGetObjectRange
		e.Path = "/mybucket/shard-0001.tar"
		e.Range = "bytes=0-65535"
		e.StatusCode = 206
		w.WriteEvent(e)

		output := buf.String()
		assert.Contains(t, output, "GET_RNG")
		assert.Contains(t, output, " 206 ")
		assert.Contains(t, output, "shard-0001.tar [bytes=0-65535]")
	})

	t.Run("table_mode_truncates_long_keys_from_left", func(t *testing.T) {
		var buf bytes.Buffer
		w := NewWriter(&buf, OutputModeTable, 20)

		e := makeTestEvent()
		e.Path = "/mybucket/very/deep/prefix/for/training/shard-0001.tar"
		w.WriteEvent(e)

		output := buf.String()
		assert.Contains(t, output, "...ng/shard-0001.tar")
		assert.NotContains(t, output, "very/deep")
	})

	t.Run("table_mode_bucket_query_key", func(t *testing.T) {
		var buf bytes.Buffer
		w := NewWriter(&buf, OutputModeTable, 50)

		e := makeTestEvent()
		e.Method = "POST"
		e.Operation = http.OpDeleteObjects
		e.Path = "/mybucket?delete"
		e.RequestSize = 4096
		w.WriteEvent(e)

		output := buf.String()
		assert.Contains(t, output, "DEL_BULK")
		assert.NotContains(t, output, "delete")
		assert.Contains(t, output, "4096")
	})

	t.Run("table_mode_key_column", func(t *testing.T) {
		cases := []struct {
			op   http.S3Operation
			path string
			want string
		}{
			{http.OpMPUPart, "/mybucket/ckpt/step-1.pt?uploadId=123&partNumber=4", "ckpt/step-1.pt"},
			{http.OpListPrefix, "/mybucket?list-type=2&prefix=train%2Fshards%2F&delimiter=%2F", "train/shards/*"},
			{http.OpListObjects, "/mybucket/", "*"},
			{http.OpGetObject, "/mybucket/a/b.tar", "a/b.tar"},
		}
		for _, c := range cases {
			e := makeTestEvent()
			e.Operation, e.Path = c.op, c.path
			assert.Equal(t, c.want, displayKey(e), c.path)
		}
	})

	t.Run("simple_mode", func(t *testing.T) {
		var buf bytes.Buffer
		w := NewWriter(&buf, OutputModeSimple, 50)

		e := makeTestEvent()
		e.Path = "/mybucket/mykey"
		w.WriteEvent(e)

		output := buf.String()
		assert.Contains(t, output, "12345")
		assert.Contains(t, output, "aws")
		assert.Contains(t, output, "GET")
		assert.Contains(t, output, "123.45ms")
	})

	t.Run("json_mode", func(t *testing.T) {
		var buf bytes.Buffer
		w := NewWriter(&buf, OutputModeJSON, 50)

		e := makeTestEvent()
		e.Path = "/mybucket/mykey"
		w.WriteEvent(e)

		output := buf.String()
		assert.Contains(t, output, `"pid":12345`)
		assert.Contains(t, output, `"comm":"aws"`)
		assert.Contains(t, output, `"method":"GET"`)
		assert.Contains(t, output, `"latency_ms":123.45`)
		assert.Contains(t, output, `"status_code":200`)
		assert.NotContains(t, output, `"range"`)

		buf.Reset()
		e.Range = "bytes=-8192"
		w.WriteEvent(e)
		assert.Contains(t, buf.String(), `"range":"bytes=-8192"`)
	})
}

// TestAbbreviateOp checks every operation fits the 8-character OP column.
func TestAbbreviateOp(t *testing.T) {
	ops := []http.S3Operation{
		http.OpGetObject, http.OpGetObjectRange, http.OpPutObject, http.OpCopyObject,
		http.OpDeleteObject, http.OpDeleteObjects, http.OpHeadObject, http.OpListObjects,
		http.OpListPrefix, http.OpListBuckets, http.OpMPUCreate, http.OpMPUPart,
		http.OpMPUComplete, http.OpMPUAbort, http.OpMPUList, http.OpMPUListParts,
		http.OpCreateBucket, http.OpDeleteBucket, http.OpHeadBucket, http.OpBucketConfig,
		http.OpObjectConfig, http.OpUnknown,
	}
	seen := map[string]http.S3Operation{}
	for _, op := range ops {
		abbr := abbreviateOp(op)
		assert.LessOrEqual(t, len(abbr), 8, "%s -> %s", op, abbr)
		if prev, dup := seen[abbr]; dup {
			t.Errorf("%s and %s both abbreviate to %s", prev, op, abbr)
		}
		seen[abbr] = op
	}
}

// TestOutputModes tests the output mode constants.
func TestOutputModes(t *testing.T) {
	assert.Equal(t, OutputMode(0), OutputModeTable)
	assert.Equal(t, OutputMode(1), OutputModeSimple)
	assert.Equal(t, OutputMode(2), OutputModeJSON)
}

// The KEY column of a request that had its bucket in the hostname: the
// whole path is the key, also when it starts with the bucket's name.
func TestDisplayKeyOfVirtualHostedRequests(t *testing.T) {
	cases := []struct {
		request string
		want    string
	}{
		{"GET /a/b.tar HTTP/1.1\r\nHost: logs.s3.us-east-1.amazonaws.com\r\n\r\n", "a/b.tar"},
		{"GET /logs/b.tar HTTP/1.1\r\nHost: logs.s3.us-east-1.amazonaws.com\r\n\r\n", "logs/b.tar"},
		{"GET /logs HTTP/1.1\r\nHost: logs.s3.us-east-1.amazonaws.com\r\n\r\n", "logs"},
		{"GET /?list-type=2&prefix=train%2F HTTP/1.1\r\nHost: logs.s3.us-east-1.amazonaws.com\r\n\r\n", "train/*"},
		{"GET / HTTP/1.1\r\nHost: logs.s3.us-east-1.amazonaws.com\r\n\r\n", "*"},
		{"PUT /ckpt/step-1.pt?partNumber=4&uploadId=123&X-Amz-Signature=fe5f HTTP/1.1\r\nHost: logs.s3.amazonaws.com\r\n\r\n", "ckpt/step-1.pt"},
		// The same key, bucket in the path.
		{"GET /logs/logs/b.tar HTTP/1.1\r\nHost: s3.us-east-1.amazonaws.com\r\n\r\n", "logs/b.tar"},
	}
	for _, c := range cases {
		e := event.NewS3Event()
		e.ParseFromRaw([]byte(c.request), nil)

		assert.Equal(t, "logs", e.Bucket, c.request)
		assert.Equal(t, c.want, displayKey(e), c.request)
	}
}

// One request is one line, whatever it says, and none of it reaches the
// terminal as anything but text.
func TestOneLinePerEvent(t *testing.T) {
	hostile := &event.S3Event{
		Comm: "a\nb", ClientType: "x\x1b[2J", Method: "GET\n", Operation: http.OpListPrefix,
		Bucket: "b\r\nc", Endpoint: "h\x07", Range: "bytes=0-1\n",
		Path: "/b\r\nc?prefix=train%0Apart%1B%5B2J%FF",
	}
	before := *hostile
	for _, mode := range []OutputMode{OutputModeTable, OutputModeSimple, OutputModeJSON} {
		var buf bytes.Buffer
		require.NoError(t, NewWriter(&buf, mode, 80).WriteEvent(hostile))
		line, rest, _ := strings.Cut(buf.String(), "\n")
		assert.Empty(t, rest, "mode %d", mode)
		for _, r := range line {
			assert.True(t, unicode.IsPrint(r), "mode %d wrote %q", mode, r)
		}
		if mode == OutputModeTable {
			assert.Contains(t, line, `train\npart\x1b[2J\xff*`)
		}
		if mode == OutputModeJSON {
			var got struct{ Comm, Bucket string }
			require.NoError(t, json.Unmarshal([]byte(line), &got))
			assert.Equal(t, "a\nb", got.Comm, "JSON has its own escapes and gives the value back")
			assert.Equal(t, "b\r\nc", got.Bucket)
		}
	}
	assert.Equal(t, before, *hostile)

	v := newTopView()
	v.add(hostile)
	v.tick()
	assert.NotContains(t, v.render(time.Now()), "\x1b")
}

func TestTruncate(t *testing.T) {
	for _, tc := range []struct {
		s           string
		n           int
		left, right string
	}{
		{"abcdef", 6, "abcdef", "abcdef"},
		{"abcdef", 5, "...ef", "abcd~"},
		{"abcdef", 4, "...f", "abc~"},
		{"abcdef", 3, "def", "ab~"},
		{"abcdef", 2, "ef", "a~"},
		{"abcdef", 1, "f", "~"},
		{"abc汉", 4, "abc汉", "abc汉"},
		{"abc汉字", 4, "...字", "abc~"},
		{"汉字汉字汉", 4, "...汉", "汉字汉~"},
		{"", 1, "", ""},
	} {
		assert.Equal(t, tc.left, truncateLeft(tc.s, tc.n), "left %q %d", tc.s, tc.n)
		assert.Equal(t, tc.right, truncateRight(tc.s, tc.n), "right %q %d", tc.s, tc.n)
	}
}

// shortWriter takes some bytes of one record and nothing of the next.
type shortWriter struct {
	got   bytes.Buffer
	takes []int // of each write; all of it once they are used up
}

func (s *shortWriter) Write(p []byte) (int, error) {
	if len(s.takes) == 0 {
		return s.got.Write(p)
	}
	n := s.takes[0]
	s.takes = s.takes[1:]
	s.got.Write(p[:n])
	return n, io.ErrShortWrite
}

func TestShortWriteDoesNotJoinLines(t *testing.T) {
	out := &shortWriter{takes: []int{5, 0}}
	w := NewWriter(out, OutputModeSimple, 0)
	e := &event.S3Event{Path: "/k"}
	assert.Error(t, w.WriteEvent(e))
	assert.Error(t, w.WriteEvent(e))
	require.NoError(t, w.WriteEvent(e))
	require.NoError(t, w.WriteEvent(e))
	lines := strings.Split(strings.TrimSuffix(out.got.String(), "\n"), "\n")
	require.Len(t, lines, 3)
	assert.Len(t, lines[0], 5)
	assert.Equal(t, lines[1], lines[2])
}

// The top view has no write of its own for an event. It passes on that the
// last redraw failed, until one works.
func TestTopViewReportsAFailedRedraw(t *testing.T) {
	v := newTopView()
	assert.NoError(t, v.add(&event.S3Event{}))
	v.outErr = io.ErrShortWrite
	assert.ErrorIs(t, v.add(&event.S3Event{}), io.ErrShortWrite)
}

// JSON takes a terminal's 8-bit control characters as they are: U+009B does
// what the escape character and a bracket do.
func TestJSONHasNoControlCharacters(t *testing.T) {
	var out bytes.Buffer
	key := "/b/a\u009b2J\x7f\x1b[2J\u0080é\u00a0\u4f60"
	require.NoError(t, NewWriter(&out, OutputModeJSON, 0).WriteEvent(&event.S3Event{Path: key, Method: "GET"}))
	line := strings.TrimSuffix(out.String(), "\n")
	assert.False(t, strings.ContainsFunc(line, unicode.IsControl), "%q", line)
	assert.Contains(t, line, `\u009b2J\u007f`)
	assert.Contains(t, line, "é\u00a0\u4f60")

	var decoded map[string]any
	require.NoError(t, json.Unmarshal([]byte(line), &decoded))
	assert.Equal(t, key, decoded["path"], "it is still the same key")
}
