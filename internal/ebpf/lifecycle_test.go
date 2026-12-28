package ebpf

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func startMockPipeline(t *testing.T, bufferSize int) (*Pipeline, *MockTracer) {
	t.Helper()
	tracer := NewMockTracer()
	p := newPipeline(tracer, NewMockLibraryFinder(), PipelineConfig{Mode: ProbeModeHTTP, BufferSize: bufferSize})
	require.NoError(t, p.Start())
	t.Cleanup(p.Stop)
	return p, tracer
}

// The channel of events is closed when a pipeline stops, so it cannot be used
// again. It used to start and to panic at the first event.
func TestPipelineIsUsedOnce(t *testing.T) {
	p, _ := startMockPipeline(t, 1)
	p.Stop()
	require.ErrorContains(t, p.Start(), "cannot be started again")
	p.Stop()

	never, err := NewPipelineWithMock(PipelineConfig{Mode: ProbeModeHTTP})
	require.NoError(t, err)
	never.Stop()
	assert.Error(t, never.Start(), "stopped before it was started")

	// What it had attached would be taken for attached the second time.
	failed, err := NewPipelineWithMock(PipelineConfig{Mode: ProbeModeOpenSSL, LibraryPath: "/nonexistent/libssl.so.3"})
	require.NoError(t, err)
	failed.tracer.(*MockTracer).SetFilterError(errors.New("no map"))
	require.ErrorContains(t, failed.Start(), "no map")
	failed.tracer.(*MockTracer).SetFilterError(nil)
	require.ErrorContains(t, failed.Start(), "cannot be started again")
}

// Stop waits for the event that is being delivered, for each of its callers,
// and closes the channel only then. What is in the channel can still be read.
func TestStopWaitsForTheLastCallback(t *testing.T) {
	p, tracer := startMockPipeline(t, 1)
	entered, release := make(chan struct{}), make(chan struct{})
	p.SetDropCallback(func(string, uint64) {
		close(entered)
		<-release
	})
	tracer.InjectEvent(&RawEvent{PID: 1})    // fills the channel
	go tracer.InjectEvent(&RawEvent{PID: 2}) // dropped: the callback blocks
	<-entered

	var stops sync.WaitGroup
	stopped := make(chan struct{})
	for range 2 {
		stops.Add(1)
		go func() {
			defer stops.Done()
			p.Stop()
			select {
			case <-release:
			default:
				t.Error("Stop returned during a callback")
			}
		}()
	}
	go func() { stops.Wait(); close(stopped) }()
	time.Sleep(20 * time.Millisecond)
	close(release)
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("Stop did not return")
	}

	evt, ok := <-p.Events()
	require.True(t, ok)
	assert.Equal(t, uint32(1), evt.PID)
	_, ok = <-p.Events()
	assert.False(t, ok, "closed")
}

// Settings and statistics can be used from any goroutine while events arrive.
// This is for the race detector.
func TestPipelineSettingsAreSynchronized(t *testing.T) {
	p, tracer := startMockPipeline(t, 1)
	var wg sync.WaitGroup
	for _, use := range []func(i int){
		func(i int) { assert.NoError(t, p.SetMinLatency(uint64(i%2))) },
		func(i int) { assert.NoError(t, p.SetTargetPID(uint32(i%2))) },
		func(i int) { p.SetDebug(i%2 == 0); p.debugf("") },
		func(int) { p.SetDropCallback(func(string, uint64) {}) },
		func(int) { p.Stats() },
		func(int) { tracer.InjectEvent(&RawEvent{PID: 1, LatencyUs: 5000}) },
	} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 200 {
				use(i)
			}
		}()
	}
	wg.Wait()
	assert.Equal(t, uint64(1000), p.Stats().MinLatencyUs)
}
