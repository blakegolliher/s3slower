package runner

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/s3slower/s3slower/internal/event"
	"github.com/s3slower/s3slower/internal/metrics"
)

func TestOnProcessDetachRemovesLabels(t *testing.T) {
	r := &Runner{
		targetLabels: map[uint32]map[string]string{
			100: {"env": "prod"},
			200: {"env": "dev"},
		},
	}

	r.onProcessDetach(100)

	r.mu.RLock()
	_, has100 := r.targetLabels[100]
	_, has200 := r.targetLabels[200]
	r.mu.RUnlock()

	assert.False(t, has100, "pid 100 should be removed from targetLabels")
	assert.True(t, has200, "pid 200 should remain in targetLabels")
}

// Every metric has the labels of all targets. A request of a process that is
// no target, or of one whose target sets only some of them, has the others
// empty: leaving any out makes CounterVec.With panic.
func TestHandleEventPrefillsExtraLabels(t *testing.T) {
	optional := []string{"bucket", "endpoint"}
	extra := []string{"client", "env"}
	m := metrics.New(optional, extra)

	r := &Runner{
		config:            DefaultConfig(),
		metrics:           m,
		optionalLabelKeys: optional,
		extraLabelKeys:    extra,
	}

	evt := &event.S3Event{
		PID:         99999, // not in targetLabels
		Method:      "GET",
		Operation:   "GetObject",
		ClientType:  "curl",
		Bucket:      "b",
		Endpoint:    "10.0.0.1:443",
		IsS3Traffic: true,
		LatencyMs:   10,
	}

	assert.NotPanics(t, func() { r.handleEvent(evt) })
}

// TestHandleEventMergesPartialExtraLabels covers a related case: the PID is
// present in targetLabels but carries only a subset of the registered union.
// The fix must fill the absent keys with "" rather than leaving them unset.
func TestHandleEventMergesPartialExtraLabels(t *testing.T) {
	optional := []string{"bucket", "endpoint"}
	extra := []string{"client", "env"}
	m := metrics.New(optional, extra)

	r := &Runner{
		config:            DefaultConfig(),
		metrics:           m,
		optionalLabelKeys: optional,
		extraLabelKeys:    extra,
		targetLabels: map[uint32]map[string]string{
			4242: {"client": "awscli"}, // no "env"
		},
	}

	evt := &event.S3Event{
		PID:         4242,
		Method:      "GET",
		Operation:   "GetObject",
		ClientType:  "awscli",
		Bucket:      "b",
		Endpoint:    "10.0.0.1:443",
		IsS3Traffic: true,
		LatencyMs:   10,
	}

	assert.NotPanics(t, func() { r.handleEvent(evt) })
}

// TestReservedTargetLabelsDoNotPanic covers a target prom_label named like
// a built-in label (here bucket, which is not opted in).
func TestReservedTargetLabelsDoNotPanic(t *testing.T) {
	assert.Equal(t, []string{"team"}, filterReservedLabels([]string{"bucket", "comm", "team"}))

	cfg := DefaultConfig()
	cfg.EnablePrometheus = true
	cfg.EnableLogging = false
	cfg.EnableTerminal = false
	cfg.PrometheusPort = 0
	r, err := New(cfg)
	require.NoError(t, err)
	defer r.Close()
	r.extraLabelKeys = filterReservedLabels([]string{"bucket"})
	r.targetLabels = map[uint32]map[string]string{7: {"bucket": "from-target"}}

	assert.NotPanics(t, func() {
		r.handleEvent(&event.S3Event{PID: 7, Comm: "aws", ClientType: "awscli", Method: "GET",
			Operation: "GET_OBJECT", Bucket: "b", Path: "/b/k", Endpoint: "s3.example.com", IsS3Traffic: true, StatusCode: 200})
	})
}
