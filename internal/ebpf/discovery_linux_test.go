package ebpf

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// discovery is a pipeline that finds programs in a /proc of the test's making.
type discovery struct {
	*Pipeline
	t       *testing.T
	tracer  *discoveryTracer
	finder  *countingFinder
	program string
}

// discoveryTracer counts the attempts to give a program its probes, and can do
// something at the moment the notices of program starts begin.
type discoveryTracer struct {
	*countingTracer
	attempts atomic.Int32
	onWatch  func()
}

func (d *discoveryTracer) AttachGoTLSUprobes(path string, points *GoTLSProbePoints) (func(), error) {
	d.attempts.Add(1)
	return d.countingTracer.AttachGoTLSUprobes(path, points)
}

func (d *discoveryTracer) WatchExec(onExec func(uint32), onLost func(uint64)) error {
	if d.onWatch != nil {
		d.onWatch()
	}
	return d.countingTracer.WatchExec(onExec, onLost)
}

// countingFinder counts the times the programs were looked for.
type countingFinder struct {
	*MockLibraryFinder
	scans atomic.Int32
}

func (f *countingFinder) FindGoTLS() []string {
	f.scans.Add(1)
	return f.MockLibraryFinder.FindGoTLS()
}

func newDiscovery(t *testing.T, timing goTiming) *discovery {
	t.Helper()
	tracer := &discoveryTracer{countingTracer: &countingTracer{MockTracer: NewMockTracer()}}
	finder := &countingFinder{MockLibraryFinder: NewMockLibraryFinder()}
	p := newPipeline(tracer, finder, PipelineConfig{Mode: ProbeModeGoTLS})
	p.procRoot = t.TempDir()
	p.goTiming = timing
	t.Cleanup(p.Stop)
	return &discovery{p, t, tracer, finder, buildGo(t, tlsClientSource, false, "-ldflags=-s -w")}
}

// run lists a process that runs the program.
func (d *discovery) run(pid int) {
	dir := filepath.Join(d.procRoot, fmt.Sprint(pid))
	require.NoError(d.t, os.Mkdir(dir, 0o755))
	require.NoError(d.t, os.Symlink(d.program, filepath.Join(dir, "exe")))
}

// never is for what a test does not want to happen by itself.
const never = time.Hour

// A program that is started while s3slower starts is either in the list of
// processes or reported as started. If the list came first it could be neither.
func TestProgramStartedWhileStartingUp(t *testing.T) {
	d := newDiscovery(t, goTiming{sweep: never, poll: never, spacing: time.Millisecond, retry: never})
	d.tracer.onWatch = func() { d.run(100) } // not reported, since no one is told yet
	require.NoError(t, d.Start())
	assert.Equal(t, 1, d.tracer.attached())

	// Found both ways, and by several processes at once.
	d.run(101)
	var wg sync.WaitGroup
	for range 10 {
		wg.Add(2)
		go func() { defer wg.Done(); d.tracer.InjectExec(100) }()
		go func() { defer wg.Done(); d.tracer.InjectExec(101) }()
	}
	wg.Wait()
	assert.Equal(t, 1, d.tracer.attached())
}

// Program starts that were missed are made up for, and are not counted as lost
// requests.
func TestMissedProgramStarts(t *testing.T) {
	d := newDiscovery(t, goTiming{sweep: never, poll: never, spacing: time.Millisecond, retry: never})
	d.SetDropCallback(func(reason string, _ uint64) { t.Errorf("counted as dropped: %s", reason) })
	stderr := captureStderr(t, func() {
		require.NoError(t, d.Start())
		require.Zero(t, d.tracer.attached())
		d.run(100)
		d.tracer.InjectExecLoss(3)
		d.tracer.InjectExecLoss(4)
		require.Eventually(t, func() bool { return d.tracer.attached() == 1 }, 5*time.Second, time.Millisecond)
	})
	assert.Equal(t, uint64(7), d.Stats().ExecsMissed)
	assert.Zero(t, d.Stats().TracerStats.EventsDropped)
	assert.Equal(t, 1, strings.Count(stderr, "warning:"), stderr)
}

// The loss of a notice is itself only noticed with the next one. If there is
// none, the regular look finds the program.
func TestProgramWithoutANoticeIsFoundInTime(t *testing.T) {
	d := newDiscovery(t, goTiming{sweep: 10 * time.Millisecond, poll: never, spacing: time.Millisecond, retry: never})
	require.NoError(t, d.Start())
	d.run(100)
	require.Eventually(t, func() bool { return d.tracer.attached() == 1 }, 5*time.Second, time.Millisecond)
}

func TestProgramsAreFoundWithoutNotices(t *testing.T) {
	d := newDiscovery(t, goTiming{sweep: never, poll: 10 * time.Millisecond, spacing: time.Millisecond, retry: never})
	d.tracer.SetExecError(syscall.EPERM)
	stderr := captureStderr(t, func() { require.NoError(t, d.Start()) })
	assert.Contains(t, stderr, "looked for every 10ms")
	d.run(100)
	require.Eventually(t, func() bool { return d.tracer.attached() == 1 }, 5*time.Second, time.Millisecond)
}

// However many notices are lost, the processes are not gone through all the
// time.
func TestLooksAreSpaced(t *testing.T) {
	const spacing, period = 20 * time.Millisecond, 300 * time.Millisecond
	d := newDiscovery(t, goTiming{sweep: never, poll: never, spacing: spacing, retry: never})
	captureStderr(t, func() {
		require.NoError(t, d.Start())
		start := time.Now()
		for time.Since(start) < period {
			d.tracer.InjectExecLoss(1)
		}
		most := int32(time.Since(start)/spacing) + 2 // and the one of Start
		assert.LessOrEqual(t, d.finder.scans.Load(), most)
		assert.Greater(t, d.finder.scans.Load(), int32(2))
	})
}

// A failure that may pass is tried again, by itself and less and less often.
func TestFailedProgramIsTriedAgain(t *testing.T) {
	d := newDiscovery(t, goTiming{sweep: never, poll: never, spacing: time.Microsecond, retry: 2 * time.Millisecond})
	d.run(100)
	d.tracer.SetUprobeError(syscall.ENOMEM)
	stderr := captureStderr(t, func() {
		require.NoError(t, d.Start())
		require.Eventually(t, func() bool { return d.tracer.attempts.Load() >= 3 }, 5*time.Second, time.Millisecond)
		d.tracer.SetUprobeError(nil)
		require.Eventually(t, func() bool { return d.tracer.attached() == 1 }, 5*time.Second, time.Millisecond)
	})
	assert.Equal(t, 1, strings.Count(stderr, "warning:"), stderr)
	assert.Contains(t, stderr, "not traced for now: "+syscall.ENOMEM.Error())
	assert.Contains(t, stderr, "are traced now")
	d.goMu.Lock()
	defer d.goMu.Unlock()
	assert.Empty(t, d.goFailed)
	assert.Empty(t, d.goSkipped)
}

// One that does not pass is given up on, with a word to that effect.
func TestProgramIsGivenUpOn(t *testing.T) {
	d := newDiscovery(t, goTiming{sweep: never, poll: never, spacing: time.Microsecond, retry: 100 * time.Microsecond})
	d.run(100)
	d.tracer.SetUprobeError(syscall.ENOMEM)
	skipped := func() int {
		d.goMu.Lock()
		defer d.goMu.Unlock()
		return len(d.goSkipped)
	}
	stderr := captureStderr(t, func() {
		require.NoError(t, d.Start())
		require.Eventually(t, func() bool { return skipped() == 1 }, 5*time.Second, time.Millisecond)
	})
	assert.Equal(t, 1, strings.Count(stderr, "will not be traced: "), stderr)
	assert.Equal(t, 2, strings.Count(stderr, "warning:"), stderr)
	for range 5 {
		d.tracer.InjectExec(100)
	}
	assert.Equal(t, int32(maxGoAttempts), d.tracer.attempts.Load())
}

// Before its time has come, a program is not tried again by being started.
func TestStartsDoNotHurryARetry(t *testing.T) {
	d := newDiscovery(t, goTiming{sweep: never, poll: never, spacing: time.Microsecond, retry: never})
	d.run(100)
	d.tracer.SetUprobeError(syscall.ENOMEM)
	captureStderr(t, func() { require.NoError(t, d.Start()) })
	for range 5 {
		d.tracer.InjectExec(100)
	}
	assert.Equal(t, int32(1), d.tracer.attempts.Load())
}

// A file that cannot be read at the moment is not one without Go in it.
func TestUnreadableIsNotNoGo(t *testing.T) {
	loop := filepath.Join(t.TempDir(), "loop")
	require.NoError(t, os.Symlink(loop, loop))
	_, err := analyzeGoTLSBinary(loop)
	assert.ErrorIs(t, err, syscall.ELOOP)
	assert.NotErrorIs(t, err, errNoGoTLS)
}
