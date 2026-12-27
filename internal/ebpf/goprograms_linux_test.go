package ebpf

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// waitingTLSSource is a program that uses crypto/tls and stays until its
// standard input is closed: a process for the tests to find.
const waitingTLSSource = `package main

import (
	"crypto/tls"
	"io"
	"os"
)

func main() {
	if len(os.Args) > 1 {
		conn, err := tls.Dial("tcp", os.Args[1], nil)
		if err != nil {
			os.Exit(1)
		}
		buf := make([]byte, 16)
		conn.Write(buf)
		conn.Read(buf)
	}
	io.Copy(io.Discard, os.Stdin)
}
`

// countingTracer is the mock tracer, counting the Go programs given probes
// and the ones that had them removed.
type countingTracer struct {
	*MockTracer
	attachCount atomic.Int32
	detachCount atomic.Int32
}

func (c *countingTracer) AttachGoTLSUprobes(path string, points *GoTLSProbePoints) (func(), error) {
	detach, err := c.MockTracer.AttachGoTLSUprobes(path, points)
	if err != nil {
		return nil, err
	}
	c.attachCount.Add(1)
	return func() {
		detach()
		c.detachCount.Add(1)
	}, nil
}

func (c *countingTracer) attached() int { return int(c.attachCount.Load()) }
func (c *countingTracer) detached() int { return int(c.detachCount.Load()) }

// probeNames returns the probes that are on.
func (c *countingTracer) probeNames() []string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return append([]string{}, c.probes...)
}

// newProcPipeline returns a pipeline on a mock tracer that finds programs
// through the real /proc.
func newProcPipeline(t *testing.T) (*Pipeline, *countingTracer) {
	t.Helper()
	tracer := &countingTracer{MockTracer: NewMockTracer()}
	require.NoError(t, tracer.Load())
	pipeline := newPipeline(tracer, NewMockLibraryFinder(), PipelineConfig{Mode: ProbeModeAuto})
	pipeline.procRoot = "/proc"
	return pipeline, tracer
}

// startWaiting runs the program at path and returns its process ID and a
// function that ends it.
func startWaiting(t *testing.T, path string) (uint32, func()) {
	t.Helper()
	cmd := exec.Command(path)
	stdin, err := cmd.StdinPipe()
	require.NoError(t, err)
	require.NoError(t, cmd.Start())
	stopped := false
	stop := func() {
		if stopped {
			return
		}
		stopped = true
		stdin.Close()
		_ = cmd.Wait()
	}
	t.Cleanup(stop)
	return uint32(cmd.Process.Pid), stop
}

func copyFile(t *testing.T, from, to string) {
	t.Helper()
	data, err := os.ReadFile(from)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(to, data, 0o755))
}

// A program is found through the process running it, so it does not matter
// that its path leads nowhere: here the file has been deleted, as a path
// inside a container or under a hidden /tmp leads nowhere for s3slower.
func TestTraceProcessDoesNotNeedThePath(t *testing.T) {
	program := buildGo(t, waitingTLSSource, false, "-ldflags=-s -w")
	first, _ := startWaiting(t, program)
	second, _ := startWaiting(t, program)
	require.NoError(t, os.Remove(program))

	pipeline, tracer := newProcPipeline(t)
	pipeline.traceProcess(first)
	assert.Equal(t, []string{goTLSWrite, goTLSRead}, tracer.probeNames())

	pipeline.traceProcess(second)
	pipeline.traceProcess(first)
	assert.Equal(t, 1, tracer.attached(), "one file gets one set of probes, however many processes run it")
}

func TestTraceProcessIgnoresOtherPrograms(t *testing.T) {
	pipeline, tracer := newProcPipeline(t)

	sleeper := exec.Command("sleep", "30")
	require.NoError(t, sleeper.Start())
	t.Cleanup(func() {
		_ = sleeper.Process.Kill()
		_ = sleeper.Wait()
	})
	pipeline.traceProcess(uint32(sleeper.Process.Pid))

	// A process that is gone, and one that never was.
	gone := exec.Command("true")
	require.NoError(t, gone.Run())
	pipeline.traceProcess(uint32(gone.Process.Pid))
	pipeline.traceProcess(0)

	assert.Zero(t, tracer.attached())
}

// A pipeline on mocks has no /proc, and must not go by the programs that
// happen to be running where it is tested.
func TestMockPipelineIgnoresTheHostsProcesses(t *testing.T) {
	program := buildGo(t, waitingTLSSource, false, "-ldflags=-s -w")
	pid, _ := startWaiting(t, program)

	tracer := &countingTracer{MockTracer: NewMockTracer()}
	require.NoError(t, tracer.Load())
	pipeline := newPipeline(tracer, NewMockLibraryFinder(), PipelineConfig{Mode: ProbeModeAuto})

	pipeline.traceProcess(pid)
	pipeline.scanGoTLS()
	assert.Zero(t, tracer.attached())
}

func TestScanGoTLSFindsRunningAndInstalledPrograms(t *testing.T) {
	running := buildGo(t, waitingTLSSource, false, "-ldflags=-s -w")
	installed := buildGo(t, tlsClientSource, false, "-ldflags=-s -w")
	pid, _ := startWaiting(t, running)

	// A third program, to stand where s3slower's own process is listed.
	own := filepath.Join(t.TempDir(), "own")
	copyFile(t, running, own)
	ownPID, _ := startWaiting(t, own)

	tracer := &countingTracer{MockTracer: NewMockTracer()}
	require.NoError(t, tracer.Load())
	finder := NewMockLibraryFinder()
	finder.SetGoTLSPaths([]string{installed})
	pipeline := newPipeline(tracer, finder, PipelineConfig{Mode: ProbeModeAuto})

	// A /proc with two processes in it, so that the result does not
	// depend on what else is running here.
	proc := t.TempDir()
	for listed, actual := range map[int]uint32{4242: pid, os.Getpid(): ownPID} {
		dir := filepath.Join(proc, fmt.Sprint(listed))
		require.NoError(t, os.Mkdir(dir, 0o755))
		require.NoError(t, os.Symlink(fmt.Sprintf("/proc/%d/exe", actual), filepath.Join(dir, "exe")))
	}
	require.NoError(t, os.Mkdir(filepath.Join(proc, "sys"), 0o755))
	pipeline.procRoot = proc

	pipeline.scanGoTLS()
	assert.Equal(t, 2, tracer.attached(), "the installed program and the running one, not s3slower's own process")

	pipeline.goMu.Lock()
	defer pipeline.goMu.Unlock()
	var names []string
	for _, prog := range pipeline.goTraced {
		names = append(names, prog.name)
	}
	assert.Contains(t, names, installed)
}

// The probes of a program that is no longer at its path stay on while a
// process is running it and come off after that; those of a program that is
// still at its path stay on, though nothing is running it.
func TestReleaseUnusedGoPrograms(t *testing.T) {
	deleted := buildGo(t, waitingTLSSource, false, "-ldflags=-s -w")
	installed := buildGo(t, tlsClientSource, false, "-ldflags=-s -w")
	pid, stop := startWaiting(t, deleted)
	require.NoError(t, os.Remove(deleted))

	pipeline, tracer := newProcPipeline(t)
	pipeline.traceGoBinary(installed)
	pipeline.traceProcess(pid)
	require.Equal(t, 2, tracer.attached())

	// Kept open to stand for a later process starting the same program.
	exe, err := os.Open(pipeline.exeLink(pid))
	require.NoError(t, err)
	defer exe.Close()

	for i := 0; i < 3; i++ {
		pipeline.releaseUnusedGoPrograms()
	}
	assert.Zero(t, tracer.detached(), "a process is running the deleted program")

	stop()
	pipeline.releaseUnusedGoPrograms()
	assert.Zero(t, tracer.detached(), "found unused once: it may be between two runs")

	// It is started again before the next sweep.
	pipeline.traceFile(exe, deleted)
	assert.Equal(t, 2, tracer.attached(), "it still had its probes")
	pipeline.releaseUnusedGoPrograms()
	assert.Zero(t, tracer.detached(), "the count started over")

	pipeline.releaseUnusedGoPrograms()
	assert.Equal(t, 1, tracer.detached(), "found unused twice in a row")
	assert.Equal(t, []string{goTLSWrite, goTLSRead}, tracer.probeNames(), "the installed program keeps its probes")

	for i := 0; i < 3; i++ {
		pipeline.releaseUnusedGoPrograms()
	}
	assert.Equal(t, 1, tracer.detached())

	// And if it is started after all, it is traced again.
	pipeline.traceFile(exe, deleted)
	assert.Equal(t, 3, tracer.attached())
}

// A program rebuilt at the same path is another file. It gets probes of its
// own, and the old file loses its probes once nothing runs it.
func TestRebuiltProgramIsTracedAgain(t *testing.T) {
	built := buildGo(t, tlsClientSource, false, "-ldflags=-s -w")
	path := filepath.Join(t.TempDir(), "tool")
	copyFile(t, built, path)

	pipeline, tracer := newProcPipeline(t)
	pipeline.traceGoBinary(path)
	require.Equal(t, 1, tracer.attached())

	replacement := path + ".new"
	copyFile(t, built, replacement)
	require.NoError(t, os.Rename(replacement, path))

	pipeline.traceGoBinary(path)
	assert.Equal(t, 2, tracer.attached(), "the new file needs its own probes")
	assert.Zero(t, tracer.detached())

	pipeline.releaseUnusedGoPrograms()
	pipeline.releaseUnusedGoPrograms()
	assert.Equal(t, 1, tracer.detached(), "the replaced file is at no path and nothing runs it")
	assert.Equal(t, []string{goTLSWrite, goTLSRead}, tracer.probeNames())
}

// A program rewritten in place is the same file with other code in it. The
// probes it has are where the old code was, so they come off as soon as it
// is started again, without waiting for a sweep.
func TestRewrittenProgramGetsNewProbes(t *testing.T) {
	built := buildGo(t, tlsClientSource, false, "-ldflags=-s -w")
	path := filepath.Join(t.TempDir(), "tool")
	copyFile(t, built, path)

	pipeline, tracer := newProcPipeline(t)
	pipeline.traceGoBinary(path)
	require.Equal(t, 1, tracer.attached())

	before, err := os.Stat(path)
	require.NoError(t, err)
	data, err := os.ReadFile(built)
	require.NoError(t, err)
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_TRUNC, 0)
	require.NoError(t, err)
	_, err = file.Write(data)
	require.NoError(t, err)
	require.NoError(t, file.Close())
	later := before.ModTime().Add(time.Hour)
	require.NoError(t, os.Chtimes(path, later, later))
	after, err := os.Stat(path)
	require.NoError(t, err)
	require.True(t, os.SameFile(before, after), "the test has to rewrite the file, not replace it")

	pipeline.traceGoBinary(path)
	assert.Equal(t, 2, tracer.attached())
	// The old probes are removed in the background, once the new are on.
	assert.Eventually(t, func() bool { return tracer.detached() == 1 }, 5*time.Second, 5*time.Millisecond,
		"the probes at the old offsets have to go")
	assert.Equal(t, []string{goTLSWrite, goTLSRead}, tracer.probeNames())

	pipeline.releaseUnusedGoPrograms()
	pipeline.releaseUnusedGoPrograms()
	assert.Equal(t, 1, tracer.detached(), "the rewritten program is at its path")
}

// Probes that are being removed in the background are waited for when the
// pipeline stops: the tracer they belong to is closed right after.
func TestStopWaitsForProbesBeingRemoved(t *testing.T) {
	built := buildGo(t, tlsClientSource, false, "-ldflags=-s -w")
	path := filepath.Join(t.TempDir(), "tool")
	copyFile(t, built, path)

	tracer := &countingTracer{MockTracer: NewMockTracer()}
	pipeline := newPipeline(tracer, NewMockLibraryFinder(), PipelineConfig{Mode: ProbeModeAuto})
	require.NoError(t, pipeline.Start())
	pipeline.traceGoBinary(path)
	require.Equal(t, 1, tracer.attached())
	release := make(chan struct{})
	for _, prog := range pipeline.goTraced {
		detach := prog.detach
		prog.detach = func() { <-release; detach() }
	}
	later := time.Now().Add(time.Hour)
	require.NoError(t, os.Chtimes(path, later, later))
	pipeline.traceGoBinary(path)
	require.Equal(t, 2, tracer.attached())

	time.AfterFunc(20*time.Millisecond, func() { close(release) })
	pipeline.Stop()
	assert.Equal(t, 1, tracer.detached())
}

// A program whose modification time changes while a process runs it is still
// the program that process is running.
func TestTouchedProgramKeepsItsProbesWhileRunning(t *testing.T) {
	program := buildGo(t, waitingTLSSource, false, "-ldflags=-s -w")
	pid, _ := startWaiting(t, program)

	pipeline, tracer := newProcPipeline(t)
	pipeline.traceProcess(pid)
	require.Equal(t, 1, tracer.attached())

	later := time.Now().Add(time.Hour)
	require.NoError(t, os.Chtimes(program, later, later))
	for i := 0; i < 3; i++ {
		pipeline.releaseUnusedGoPrograms()
	}
	assert.Zero(t, tracer.detached())
}

func TestUnreadableProgramIsReportedOnce(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read every file")
	}
	program := buildGo(t, waitingTLSSource, false, "-ldflags=-s -w")
	pid, _ := startWaiting(t, program)
	require.NoError(t, os.Chmod(program, 0))

	pipeline, tracer := newProcPipeline(t)
	stderr := captureStderr(t, func() {
		pipeline.traceProcess(pid)
		pipeline.traceProcess(pid)
	})
	assert.Zero(t, tracer.attached())
	assert.Equal(t, 1, bytes.Count([]byte(stderr), []byte("warning:")), stderr)
	assert.Contains(t, stderr, "cannot read "+program+" (permission denied)")
	assert.Contains(t, stderr, "CAP_DAC_READ_SEARCH")
}

// captureStderr returns what fn writes to standard error.
func captureStderr(t *testing.T, fn func()) string {
	t.Helper()
	read, write, err := os.Pipe()
	require.NoError(t, err)
	saved := os.Stderr
	os.Stderr = write
	defer func() { os.Stderr = saved }()

	done := make(chan string)
	go func() {
		data, _ := io.ReadAll(read)
		done <- string(data)
	}()
	fn()
	require.NoError(t, write.Close())
	return <-done
}

func TestFileKey(t *testing.T) {
	const ext4Magic = 0xef53
	stat := func(dev, ino uint64, size, mtime int64) *syscall.Stat_t {
		return &syscall.Stat_t{Dev: dev, Ino: ino, Size: size, Mtim: syscall.Timespec{Sec: mtime}}
	}

	// One image file seen through the overlay mounts of two containers.
	inFirst := newFileKey(stat(50, 1234, 8<<20, 1700000000), overlayfsMagic)
	inSecond := newFileKey(stat(53, 1234, 8<<20, 1700000000), overlayfsMagic)
	assert.Equal(t, inFirst, inSecond, "the probes are on the one file under both overlays")
	assert.NotEqual(t, inFirst, newFileKey(stat(53, 1234, 9<<20, 1700000000), overlayfsMagic),
		"another image's file that happens to have the same inode number")

	// Anywhere else the device is part of what a file is.
	onFirst := newFileKey(stat(50, 1234, 8<<20, 1700000000), ext4Magic)
	onSecond := newFileKey(stat(53, 1234, 8<<20, 1700000000), ext4Magic)
	assert.NotEqual(t, onFirst, onSecond)
	assert.NotEqual(t, onFirst, inFirst)

	// A later state of the same file: another key, the same file.
	rewritten := newFileKey(stat(50, 1234, 9<<20, 1700000600), ext4Magic)
	assert.NotEqual(t, onFirst, rewritten)
	assert.Equal(t, onFirst.file(), rewritten.file())
	assert.NotEqual(t, onFirst.file(), onSecond.file())
	assert.Equal(t, inFirst, inFirst.file(), "a file on an overlay is known by all of its key")
}

func TestSkippedFilesAreBounded(t *testing.T) {
	pipeline, _ := newProcPipeline(t)
	pipeline.goMu.Lock()
	defer pipeline.goMu.Unlock()
	for i := 0; i < maxGoSkipped*2+1; i++ {
		pipeline.skipGoFile(fileKey{ino: uint64(i)})
		require.LessOrEqual(t, len(pipeline.goSkipped), maxGoSkipped)
	}
	_, latest := pipeline.goSkipped[fileKey{ino: maxGoSkipped * 2}]
	assert.True(t, latest)
}

// Any user can give a program such a name.
func TestMessagesShowProgramNamesAsText(t *testing.T) {
	p := newPipeline(NewMockTracer(), NewMockLibraryFinder(), PipelineConfig{Mode: ProbeModeAuto, Debug: true})
	p.goTiming.retry = time.Hour
	stderr := captureStderr(t, func() {
		p.goMu.Lock()
		defer p.goMu.Unlock()
		p.retryGoFile(fileKey{}, "/tmp/x\x1b[2J\ny", errors.New("no"))
		p.retryGoFile(fileKey{}, "/tmp/x\x1b[2J\ny", errors.New("no"))
	})
	assert.Contains(t, stderr, `HTTPS requests from /tmp/x\x1b[2J\ny are not traced for now`)
	assert.NotContains(t, stderr, "\x1b")
	assert.Equal(t, 2, strings.Count(stderr, "\n"), stderr)
}

// A program that cannot be read now may be read later. A directory stands for
// it here: reading that is an error of the system's, not of what is in it.
func TestUnreadableProgramIsTriedAgain(t *testing.T) {
	p, tracer := newProcPipeline(t)
	p.goTiming.retry = time.Hour
	dir, err := os.Open(t.TempDir())
	require.NoError(t, err)
	defer dir.Close()
	stderr := captureStderr(t, func() { p.traceFile(dir, "/bin/program") })
	assert.Contains(t, stderr, "HTTPS requests from /bin/program are not traced for now")
	assert.Len(t, p.goFailed, 1)
	assert.Empty(t, p.goSkipped)
	assert.Zero(t, tracer.attached())
}
