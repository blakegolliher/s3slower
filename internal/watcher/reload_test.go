package watcher

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/s3slower/s3slower/internal/config"
)

// fakeProc is a /proc of the test's making.
type fakeProc struct {
	t    *testing.T
	root string
}

func newFakeProc(t *testing.T) fakeProc {
	t.Helper()
	// Files that are not processes, as the real one has.
	p := fakeProc{t, t.TempDir()}
	require.NoError(t, os.WriteFile(filepath.Join(p.root, "12"), nil, 0o600))
	require.NoError(t, os.Mkdir(filepath.Join(p.root, "sys"), 0o700))
	return p
}

// run makes process pid one that was started at start and runs exe with args.
func (p fakeProc) run(pid int, start uint64, exe string, args string) {
	p.t.Helper()
	dir := filepath.Join(p.root, fmt.Sprint(pid))
	require.NoError(p.t, os.MkdirAll(dir, 0o700))
	comm := filepath.Base(exe)
	if len(comm) > 15 {
		comm = comm[:15]
	}
	write := func(name, data string) {
		require.NoError(p.t, os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600))
	}
	write("comm", comm+"\n")
	write("cmdline", exe+"\x00"+args+"\x00")
	// A name with a parenthesis and spaces in it is what makes this file
	// awkward to read.
	write("stat", fmt.Sprintf("%d (a) R 1) S 1 1 1 0 -1 4194560 1 0 0 0 0 0 0 0 20 0 1 0 %d 1000 1", pid, start))
	os.Remove(filepath.Join(dir, "exe"))
	require.NoError(p.t, os.Symlink(exe, filepath.Join(dir, "exe")))
}

// die makes a process one that has ended and is still listed.
func (p fakeProc) die(pid int, start uint64) {
	p.t.Helper()
	dir := filepath.Join(p.root, fmt.Sprint(pid))
	require.NoError(p.t, os.Remove(filepath.Join(dir, "exe")))
	require.NoError(p.t, os.WriteFile(filepath.Join(dir, "cmdline"), nil, 0o600))
	require.NoError(p.t, os.WriteFile(filepath.Join(dir, "stat"),
		fmt.Appendf(nil, "%d (a) R 1) Z 1 1 1 0 -1 4194560 1 0 0 0 0 0 0 0 20 0 1 0 %d 0 0", pid, start), 0o600))
}

func (p fakeProc) exit(pid int) {
	p.t.Helper()
	require.NoError(p.t, os.RemoveAll(filepath.Join(p.root, fmt.Sprint(pid))))
}

// recorder keeps what the callbacks said, as the runner does.
type recorder struct {
	mu    sync.Mutex
	teams map[int]string
	log   []string
}

func (r *recorder) attach(pid int, _ string, target *config.TargetConfig) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.teams[pid] = target.PromLabels["team"]
	r.log = append(r.log, fmt.Sprintf("+%d %s", pid, target.PromLabels["team"]))
}

func (r *recorder) detach(pid int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.teams, pid)
	r.log = append(r.log, fmt.Sprintf("-%d", pid))
}

func (r *recorder) take() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	log := r.log
	r.log = nil
	return log
}

func rule(match config.MatchType, value, team string) config.TargetConfig {
	return config.TargetConfig{ID: team, MatchType: match, MatchValue: value, PromLabels: map[string]string{"team": team}}
}

func newTestWatcher(p fakeProc, rules ...config.TargetConfig) (*TargetWatcher, *recorder) {
	r := &recorder{teams: map[int]string{}}
	w := NewTargetWatcher(rules, r.attach)
	w.SetDetachCallback(r.detach)
	w.proc = procFS(p.root)
	return w, r
}

func TestScanMatchesEachWay(t *testing.T) {
	proc := newFakeProc(t)
	proc.run(100, 1, "/usr/bin/aws", "s3 ls")
	proc.run(101, 1, "/opt/tools/a-very-long-program-name", "")
	proc.run(102, 1, "/usr/bin/python3", "-c import boto3")
	proc.run(103, 1, "/usr/bin/sleep", "60")
	w, r := newTestWatcher(proc,
		rule(config.MatchTypeComm, "aws", "a"),
		rule(config.MatchTypeExeBasename, "a-very-long-program-name", "b"),
		rule(config.MatchTypeCmdlineSubstring, "import boto3", "c"),
		rule(config.MatchTypeCmdlineSubstring, "python3", "later"),
	)
	require.NoError(t, w.scan())
	assert.Equal(t, map[int]string{100: "a", 101: "b", 102: "c"}, r.teams, "the first rule that matches")

	r.take()
	require.NoError(t, w.scan())
	assert.Empty(t, r.take(), "nothing has changed")
}

// A process that is running when its rule changes gets the new labels, and
// loses them when the rule goes.
func TestReloadReachesRunningProcesses(t *testing.T) {
	proc := newFakeProc(t)
	proc.run(100, 1, "/usr/bin/aws", "")
	proc.run(200, 1, "/usr/bin/mc", "")
	w, r := newTestWatcher(proc, rule(config.MatchTypeComm, "aws", "a"), rule(config.MatchTypeComm, "mc", "m"))
	require.NoError(t, w.scan())
	r.take()

	w.UpdateTargets([]config.TargetConfig{rule(config.MatchTypeComm, "aws", "b"), rule(config.MatchTypeComm, "mc", "m")})
	require.NoError(t, w.scan())
	assert.Equal(t, []string{"+100 b"}, r.take(), "only the process whose rule changed")

	w.UpdateTargets([]config.TargetConfig{rule(config.MatchTypeExeBasename, "mc", "first"), rule(config.MatchTypeComm, "mc", "m")})
	require.NoError(t, w.scan())
	assert.Equal(t, map[int]string{200: "first"}, r.teams)
	assert.False(t, w.GetAttached()[100])

	w.UpdateTargets(nil)
	require.NoError(t, w.scan())
	assert.Empty(t, r.teams)
	assert.Empty(t, w.GetAttached())
}

// Requests of a process that has just exited may still be on their way, so
// its labels stay until the caller has the exited ones cleaned up, unless the
// rules they came from have changed.
func TestExitedProcesses(t *testing.T) {
	proc := newFakeProc(t)
	proc.run(100, 1, "/usr/bin/aws", "")
	proc.run(101, 1, "/usr/bin/aws", "")
	w, r := newTestWatcher(proc, rule(config.MatchTypeComm, "aws", "a"))
	require.NoError(t, w.scan())

	proc.exit(100)
	require.NoError(t, w.scan())
	assert.Equal(t, map[int]string{100: "a", 101: "a"}, r.teams)
	w.CleanupExited()
	assert.Equal(t, map[int]string{101: "a"}, r.teams)

	proc.exit(101)
	w.UpdateTargets([]config.TargetConfig{rule(config.MatchTypeComm, "aws", "b")})
	require.NoError(t, w.scan())
	assert.Empty(t, r.teams)
}

// An upgrade puts a new file in the place of a running program's.
func TestReplacedProgramFile(t *testing.T) {
	proc := newFakeProc(t)
	proc.run(100, 1, "/opt/tools/a-very-long-program-name", "")
	w, r := newTestWatcher(proc, rule(config.MatchTypeExeBasename, "a-very-long-program-name", "a"))
	require.NoError(t, w.scan())
	proc.run(100, 1, "/opt/tools/a-very-long-program-name (deleted)", "")
	require.NoError(t, w.scan())
	assert.Equal(t, []string{"+100 a"}, r.take())
}

// Of a process whose main thread has ended the arguments and the program file
// cannot be read any more. It keeps its target until it is cleaned up, unless
// the target is gone.
func TestZombieKeepsItsTarget(t *testing.T) {
	proc := newFakeProc(t)
	proc.run(100, 1, "/opt/tools/a-very-long-program-name", "")
	proc.run(101, 1, "/usr/bin/python3", "-c import boto3")
	rules := []config.TargetConfig{
		rule(config.MatchTypeExeBasename, "a-very-long-program-name", "a"),
		rule(config.MatchTypeCmdlineSubstring, "import boto3", "b"),
		rule(config.MatchTypeComm, "python3", "later"),
	}
	w, r := newTestWatcher(proc, rules...)
	require.NoError(t, w.scan())
	r.take()

	proc.die(100, 1)
	proc.die(101, 1)
	require.NoError(t, w.scan())
	w.CleanupExited()
	w.UpdateTargets(rules[:]) // read again without a change
	require.NoError(t, w.scan())
	assert.Empty(t, r.take())

	w.UpdateTargets(rules[1:])
	require.NoError(t, w.scan())
	assert.Equal(t, []string{"-100"}, r.take())
	proc.exit(101)
	w.CleanupExited()
	assert.Equal(t, []string{"-101"}, r.take())
}

// A PID is given out again once its process is gone. The new process is not
// the old one, whatever its name is.
func TestReusedPID(t *testing.T) {
	proc := newFakeProc(t)
	proc.run(100, 1, "/usr/bin/aws", "")
	w, r := newTestWatcher(proc, rule(config.MatchTypeComm, "aws", "a"), rule(config.MatchTypeComm, "mc", "m"))
	require.NoError(t, w.scan())
	r.take()

	proc.run(100, 2, "/usr/bin/aws", "")
	require.NoError(t, w.scan())
	assert.Equal(t, []string{"-100", "+100 a"}, r.take())

	proc.run(100, 3, "/usr/bin/sleep", "")
	w.CleanupExited()
	assert.Equal(t, []string{"-100"}, r.take(), "also when no scan came in between")
}

// An exec makes another program of a process and leaves it its PID and its
// start time.
func TestExecUnderTheSamePID(t *testing.T) {
	proc := newFakeProc(t)
	proc.run(100, 1, "/usr/bin/bash", "wrapper.sh")
	w, r := newTestWatcher(proc, rule(config.MatchTypeComm, "aws", "a"), rule(config.MatchTypeComm, "mc", "m"))
	require.NoError(t, w.scan())
	assert.Empty(t, r.take())

	proc.run(100, 1, "/usr/bin/aws", "")
	require.NoError(t, w.scan())
	proc.run(100, 1, "/usr/bin/mc", "")
	require.NoError(t, w.scan())
	proc.run(100, 1, "/usr/bin/sleep", "")
	require.NoError(t, w.scan())
	assert.Equal(t, []string{"+100 a", "+100 m", "-100"}, r.take())
}

// The callbacks may ask the watcher what is attached and give it new targets.
func TestCallbacksMayUseTheWatcher(t *testing.T) {
	proc := newFakeProc(t)
	proc.run(100, 1, "/usr/bin/aws", "")
	var w *TargetWatcher
	var attached map[int]bool
	w = NewTargetWatcher([]config.TargetConfig{rule(config.MatchTypeComm, "aws", "a")},
		func(int, string, *config.TargetConfig) {
			attached = w.GetAttached()
			w.UpdateTargets(nil)
		})
	w.proc = procFS(proc.root)
	detached := 0
	w.SetDetachCallback(func(int) { w.GetAttached(); detached++ })

	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = w.scan()
		_ = w.scan()
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("a callback that used the watcher never returned")
	}
	assert.True(t, attached[100])
	assert.Equal(t, 1, detached)
}

// UpdateTargets does not wait for the next tick, or for a scan with the old
// targets, and what that scan finds does not outlive it.
func TestUpdateDuringAScan(t *testing.T) {
	proc := newFakeProc(t)
	proc.run(100, 1, "/usr/bin/aws", "")
	proc.run(101, 1, "/usr/bin/aws", "")
	entered, release := make(chan struct{}), make(chan struct{})
	r := &recorder{teams: map[int]string{}}
	var once sync.Once
	w := NewTargetWatcher(nil, func(pid int, comm string, target *config.TargetConfig) {
		once.Do(func() { close(entered); <-release })
		r.attach(pid, comm, target)
	})
	w.SetDetachCallback(r.detach)
	w.proc = procFS(proc.root)
	require.NoError(t, w.Start())
	defer w.Stop()

	w.UpdateTargets([]config.TargetConfig{rule(config.MatchTypeComm, "aws", "old")})
	<-entered
	w.UpdateTargets([]config.TargetConfig{rule(config.MatchTypeComm, "aws", "new")}) // must not block
	close(release)

	require.Eventually(t, func() bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		return r.teams[100] == "new" && r.teams[101] == "new"
	}, scanInterval/2, time.Millisecond, "the update waited for a tick")
	assert.LessOrEqual(t, countOf(r.take(), "old"), 1, "the scan went on with targets that had been replaced")
}

func countOf(log []string, team string) int {
	n := 0
	for _, line := range log {
		if len(line) > len(team) && line[len(line)-len(team):] == team {
			n++
		}
	}
	return n
}

// Nothing is called back once Stop has returned, and it waits for a callback
// that is under way.
func TestStopWaitsForTheScan(t *testing.T) {
	proc := newFakeProc(t)
	proc.run(100, 1, "/usr/bin/aws", "")
	entered, release := make(chan struct{}), make(chan struct{})
	w := NewTargetWatcher(nil, func(int, string, *config.TargetConfig) { close(entered); <-release })
	w.proc = procFS(proc.root)
	require.NoError(t, w.Start())
	w.UpdateTargets([]config.TargetConfig{rule(config.MatchTypeComm, "aws", "a")})
	<-entered

	stopped := make(chan struct{})
	for range 2 {
		go func() { w.Stop(); w.Stop(); stopped <- struct{}{} }()
	}
	select {
	case <-stopped:
		t.Fatal("Stop returned during a callback")
	case <-time.After(20 * time.Millisecond):
	}
	close(release)
	for range 2 {
		select {
		case <-stopped:
		case <-time.After(5 * time.Second):
			t.Fatal("Stop did not return")
		}
	}
}

// Without targets the process list is not even read.
func TestIdleWithoutTargets(t *testing.T) {
	w, _ := newTestWatcher(fakeProc{t, "/nonexistent"})
	require.NoError(t, w.Start())
	w.Stop()
	w.UpdateTargets([]config.TargetConfig{rule(config.MatchTypeComm, "aws", "a")})
	assert.Error(t, w.Start())
	w.Stop()
}
