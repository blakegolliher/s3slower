// Package terminal provides terminal output tests.
package terminal

import (
	"bytes"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/s3slower/s3slower/internal/event"
	"github.com/s3slower/s3slower/internal/http"
)

// TestNewWriter tests the NewWriter function.
func TestNewWriter(t *testing.T) {
	t.Run("defaults_to_stdout", func(t *testing.T) {
		w := NewWriter(nil, OutputModeTable)

		assert.Equal(t, os.Stdout, w.out)
	})
}

// TestWriteHeader tests the WriteHeader method.
func TestWriteHeader(t *testing.T) {
	t.Run("table_mode_writes_header", func(t *testing.T) {
		var buf bytes.Buffer
		w := NewWriter(&buf, OutputModeTable)

		w.WriteHeader()

		output := buf.String()
		assert.Contains(t, output, "TIME")
		assert.Contains(t, output, "METHOD")
		assert.Contains(t, output, "BUCKET")
		assert.Contains(t, output, "ENDPOINT")
		assert.Contains(t, output, "BYTES")
		assert.Contains(t, output, "LAT(ms)")
		assert.Contains(t, output, "KEY")
	})

	t.Run("header_only_written_once", func(t *testing.T) {
		var buf bytes.Buffer
		w := NewWriter(&buf, OutputModeTable)

		w.WriteHeader()
		firstLen := buf.Len()

		w.WriteHeader()
		secondLen := buf.Len()

		assert.Equal(t, firstLen, secondLen)
	})

	t.Run("simple_mode_no_header", func(t *testing.T) {
		var buf bytes.Buffer
		w := NewWriter(&buf, OutputModeSimple)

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
		w := NewWriter(&buf, OutputModeTable)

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
	})

	t.Run("simple_mode", func(t *testing.T) {
		var buf bytes.Buffer
		w := NewWriter(&buf, OutputModeSimple)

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
		w := NewWriter(&buf, OutputModeJSON)

		e := makeTestEvent()
		e.Path = "/mybucket/mykey"
		w.WriteEvent(e)

		output := buf.String()
		assert.Contains(t, output, `"pid":12345`)
		assert.Contains(t, output, `"comm":"aws"`)
		assert.Contains(t, output, `"method":"GET"`)
		assert.Contains(t, output, `"latency_ms":123.45`)
		assert.Contains(t, output, `"status_code":200`)
	})
}

// TestOutputModes tests the output mode constants.
func TestOutputModes(t *testing.T) {
	assert.Equal(t, OutputMode(0), OutputModeTable)
	assert.Equal(t, OutputMode(1), OutputModeSimple)
	assert.Equal(t, OutputMode(2), OutputModeJSON)
}
