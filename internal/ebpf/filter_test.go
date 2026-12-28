package ebpf

import (
	"errors"
	"math"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Without its filters s3slower would capture the requests of every process on
// the host, so it does not get as far as a probe.
func TestNoProbesWithoutFilters(t *testing.T) {
	for _, mode := range []ProbeMode{ProbeModeAuto, ProbeModeHTTP, ProbeModeOpenSSL, ProbeModeGoTLS} {
		tracer := &attachRecorder{MockTracer: NewMockTracer()}
		tracer.SetFilterError(errors.New("no map"))
		p := newPipeline(tracer, NewMockLibraryFinder(), PipelineConfig{Mode: mode, TargetPID: 42})
		require.ErrorContains(t, p.Start(), "no map", mode)
		assert.Zero(t, tracer.attaches, mode)
		assert.False(t, tracer.IsLoaded(), "the programs are unloaded again")
	}

	tracer := &attachRecorder{MockTracer: NewMockTracer()}
	p := newPipeline(tracer, NewMockLibraryFinder(), PipelineConfig{Mode: ProbeModeHTTP, MinLatencyMs: math.MaxUint64 / 999})
	require.ErrorContains(t, p.Start(), "too large")
	assert.Zero(t, tracer.attaches)
}

// attachRecorder counts the attempts to put a probe on anything, which the
// mock forgets when it is closed.
type attachRecorder struct {
	*MockTracer
	attaches int
}

func (a *attachRecorder) AttachKprobes() error {
	a.attaches++
	return a.MockTracer.AttachKprobes()
}

func (a *attachRecorder) AttachUprobes(path string, mode ProbeMode) error {
	a.attaches++
	return a.MockTracer.AttachUprobes(path, mode)
}

func (a *attachRecorder) AttachGoTLSUprobes(path string, points *GoTLSProbePoints) (func(), error) {
	a.attaches++
	return a.MockTracer.AttachGoTLSUprobes(path, points)
}

// A change that fails leaves everything as it was, and can be tried again.
func TestFilterChangeThatFails(t *testing.T) {
	tracer := NewMockTracer()
	p := newPipeline(tracer, NewMockLibraryFinder(), PipelineConfig{Mode: ProbeModeHTTP, TargetPID: 42, MinLatencyMs: 100})
	require.NoError(t, p.Start())
	defer p.Stop()

	check := func(pid uint32, latencyMs uint64) {
		t.Helper()
		assert.Equal(t, pid, tracer.TargetPID())
		assert.Equal(t, pid, p.Stats().TargetPID)
		assert.Equal(t, latencyMs*1000, tracer.MinLatency())
		assert.Equal(t, latencyMs*1000, p.Stats().MinLatencyUs)
	}
	tracer.SetFilterError(errors.New("no map"))
	assert.ErrorContains(t, p.SetMinLatency(0), "no map")
	assert.ErrorContains(t, p.SetTargetPID(0), "no map")
	check(42, 100)

	tracer.SetFilterError(nil)
	assert.Error(t, p.SetMinLatency(math.MaxUint64/1000+1))
	check(42, 100)
	assert.NoError(t, p.SetMinLatency(0))
	assert.NoError(t, p.SetTargetPID(7))
	check(7, 0)
}

func TestLatencyUs(t *testing.T) {
	for ms, want := range map[uint64]uint64{0: 0, 1: 1000, math.MaxUint64 / 1000: math.MaxUint64 / 1000 * 1000} {
		got, err := LatencyUs(ms)
		require.NoError(t, err)
		assert.Equal(t, want, got)
	}
	for _, ms := range []uint64{math.MaxUint64/1000 + 1, math.MaxUint64} {
		_, err := LatencyUs(ms)
		assert.Error(t, err, ms)
	}
}

// The ways in which the settings may not reach the BPF programs. None of them
// needs the kernel to be seen.
func TestTracerReportsSettingsItCannotWrite(t *testing.T) {
	set := func(tr *BPFTracer) []error { return []error{tr.SetTargetPID(42), tr.SetMinLatency(5)} }

	for _, err := range set(&BPFTracer{}) {
		assert.ErrorContains(t, err, "not loaded")
	}
	for _, err := range set(&BPFTracer{collection: &ebpf.Collection{}}) {
		assert.ErrorContains(t, err, "config_map not found")
	}
	unusable := &ebpf.Collection{Maps: map[string]*ebpf.Map{"config_map": {}}}
	for _, err := range set(&BPFTracer{collection: unusable}) {
		assert.ErrorContains(t, err, "failed to write config_map")
	}
}

// An event of another process does not get past the pipeline even if the
// kernel's filter let it through.
func TestPipelineChecksTheProcessAgain(t *testing.T) {
	p := newPipeline(NewMockTracer(), NewMockLibraryFinder(), PipelineConfig{Mode: ProbeModeHTTP, TargetPID: 42})
	require.NoError(t, p.Start())
	defer p.Stop()
	p.handleEvent(&RawEvent{PID: 43})
	p.handleEvent(&RawEvent{PID: 42})
	require.Len(t, p.Events(), 1)
	assert.Equal(t, uint32(42), (<-p.Events()).PID)
}
