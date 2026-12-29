package logger

import (
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/s3slower/s3slower/internal/event"
)

// writeFile puts a file with the given mode and age in dir.
func writeFile(t *testing.T, dir, name string, mode os.FileMode, modTime time.Time) string {
	t.Helper()
	path := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(path, []byte("keep"), 0o600))
	require.NoError(t, os.Chmod(path, mode))
	require.NoError(t, os.Chtimes(path, modTime, modTime))
	return path
}

// newTestLogger returns a logger in dir that reports its maintenance
// problems to the returned slice.
func newTestLogger(t *testing.T, dir, prefix string, backups int) (*RotatingLogger, *[]string) {
	t.Helper()
	problems := &[]string{}
	l, err := NewRotatingLogger(Config{
		Dir: dir, Prefix: prefix, MaxBackups: backups,
		Logf: func(format string, args ...any) { *problems = append(*problems, fmt.Sprintf(format, args...)) },
	})
	require.NoError(t, err)
	t.Cleanup(func() { l.Close() })
	return l, problems
}

// rotateTimes makes the logger rotate n times.
func rotateTimes(t *testing.T, l *RotatingLogger, n int) {
	t.Helper()
	l.maxSize = 1
	require.NoError(t, l.WriteEvent(event.NewS3Event()))
	for range n {
		require.NoError(t, l.WriteEvent(event.NewS3Event()))
	}
}

func names(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

func TestOwnsName(t *testing.T) {
	for _, tc := range []struct {
		prefix, name string
		want         bool
	}{
		{"test", "test_2026-01-02_03-04-05.log", true},
		{"test", "test_2026-01-02_03-04-05.1.log", true},
		{"test", "test_2026-01-02_03-04-05.999.log", true},
		{"te[s]t*", "te[s]t*_2026-01-02_03-04-05.log", true},
		{"a_b", "a_b_2026-01-02_03-04-05.log", true},

		{"test", "test_notes.log", false},
		{"test", "test_.log", false},
		{"test", "test.log", false},
		{"test", "test_2026-01-02_03-04-05", false},
		{"test", "test_2026-01-02_03-04-05.txt", false},
		{"test", "test_2026-01-02_03-04-05.log.gz", false},
		{"test", "test_2026-01-02.log", false},
		{"test", "test_2026-13-02_03-04-05.log", false},
		{"test", "test_2026-01-02_3-04-05.log", false},
		{"test", "test_2026-01-02_03-04-05.0.log", false},
		{"test", "test_2026-01-02_03-04-05.01.log", false},
		{"test", "test_2026-01-02_03-04-05.1000.log", false},
		{"test", "test_2026-01-02_03-04-05.-1.log", false},
		{"test", "test_2026-01-02_03-04-05..log", false},
		{"test", "test_2026-01-02_03-04-05.old.log", false},
		// Another program's prefix that starts with this one.
		{"test", "test_app_2026-01-02_03-04-05.log", false},
		{"te[s]t", "test_2026-01-02_03-04-05.log", false},
	} {
		assert.Equal(t, tc.want, ownsName(tc.prefix, tc.name), "prefix %q, name %q", tc.prefix, tc.name)
	}
}

// A log directory may be shared. Whatever is in it that this logger did not
// write keeps its mode and its place.
func TestRetentionLeavesOtherFilesAlone(t *testing.T) {
	dir, outside := t.TempDir(), t.TempDir()
	old := time.Unix(100, 0)
	others := []string{
		writeFile(t, dir, "test_notes.log", 0o644, old),
		writeFile(t, dir, "test_app_2026-01-02_03-04-05.log", 0o644, old),
		writeFile(t, dir, "test_2026-01-02_03-04-05.old.log", 0o644, old),
	}
	target := writeFile(t, outside, "target", 0o644, old)
	link := filepath.Join(dir, "test_2026-01-02_03-04-05.log")
	require.NoError(t, os.Symlink(target, link))
	subdir := filepath.Join(dir, "test_2026-01-02_03-04-06.log")
	require.NoError(t, os.Mkdir(subdir, 0o755))

	l, problems := newTestLogger(t, dir, "test", 1)
	rotateTimes(t, l, 3)

	for _, path := range append(others, target) {
		info, err := os.Stat(path)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o644), info.Mode().Perm(), path)
	}
	assert.FileExists(t, link)
	assert.DirExists(t, subdir)
	assert.Empty(t, *problems)
}

// The characters of a glob pattern mean themselves in a directory or prefix.
func TestRetentionTakesNamesLiterally(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "logs[1]*")
	require.NoError(t, os.Mkdir(dir, 0o755))
	old := time.Unix(100, 0)
	other := writeFile(t, dir, "test_2026-01-02_03-04-05.log", 0o644, old)
	own := writeFile(t, dir, "te[s]t_2026-01-02_03-04-05.log", 0o644, old)

	l, _ := newTestLogger(t, dir, "te[s]t", 1)
	info, err := os.Stat(own)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o640), info.Mode().Perm(), "a log of this prefix is tightened")

	rotateTimes(t, l, 2)
	assert.NoFileExists(t, own)
	info, err = os.Stat(other)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o644), info.Mode().Perm())
}

// MaxBackups counts closed files, whether a rotation or a restart closed
// them, and the oldest go first.
func TestRetentionCountsClosedFiles(t *testing.T) {
	dir := t.TempDir()
	for i := range 5 {
		writeFile(t, dir, fmt.Sprintf("test_2026-01-0%d_00-00-00.log", i+1), 0o640, time.Unix(int64(100+i), 0))
	}

	l, problems := newTestLogger(t, dir, "test", 2)
	require.NoError(t, l.WriteEvent(event.NewS3Event()))
	active := filepath.Base(l.currentFile.Name())
	assert.ElementsMatch(t, []string{
		"test_2026-01-04_00-00-00.log", "test_2026-01-05_00-00-00.log", active,
	}, names(t, dir), "after a restart")

	l.maxSize = 1
	require.NoError(t, l.WriteEvent(event.NewS3Event()))
	assert.ElementsMatch(t, []string{
		"test_2026-01-05_00-00-00.log", active, filepath.Base(l.currentFile.Name()),
	}, names(t, dir), "after a rotation")
	assert.Empty(t, *problems)
}

// Files of one second share a timestamp, and a coarse filesystem clock can
// give several the same modification time: the name decides between those.
func TestRetentionOrdersTiesByName(t *testing.T) {
	dir := t.TempDir()
	tied := time.Unix(100, 0)
	for _, name := range []string{
		"test_2026-01-01_00-00-00.10.log",
		"test_2026-01-01_00-00-00.2.log",
		"test_2026-01-01_00-00-00.log",
		"test_2026-01-01_00-00-01.log",
	} {
		writeFile(t, dir, name, 0o640, tied)
	}

	l, _ := newTestLogger(t, dir, "test", 2)
	require.NoError(t, l.WriteEvent(event.NewS3Event()))
	assert.ElementsMatch(t, []string{
		"test_2026-01-01_00-00-00.10.log", "test_2026-01-01_00-00-01.log",
		filepath.Base(l.currentFile.Name()),
	}, names(t, dir))
}

// Two instances can log to one directory, the service and an attach say. The
// file the other one is writing is not a backup, however old it looks.
func TestRetentionKeepsAnotherInstancesActiveFile(t *testing.T) {
	dir := t.TempDir()
	first, _ := newTestLogger(t, dir, "test", 1)
	require.NoError(t, first.WriteEvent(event.NewS3Event()))
	active := first.currentFile.Name()
	old := time.Unix(100, 0)
	require.NoError(t, os.Chtimes(active, old, old))

	second, _ := newTestLogger(t, dir, "test", 1)
	// A second per rotation, so that no name is given out again.
	clock := time.Now()
	second.now = func() time.Time { clock = clock.Add(time.Second); return clock }
	assert.NotEqual(t, active, second.currentFile.Name(), "two instances do not share a file")
	rotateTimes(t, second, 3)
	assert.FileExists(t, active)

	require.NoError(t, first.Close())
	rotateTimes(t, second, 1)
	assert.NoFileExists(t, active, "once closed it is a backup like any other")
}

// If no new file can be opened, nothing is deleted to make room for it and
// the lines go on being written to the old one.
func TestFailedRotationKeepsLogging(t *testing.T) {
	dir := t.TempDir()
	backup := writeFile(t, dir, "test_2026-01-01_00-00-00.log", 0o640, time.Unix(100, 0))
	l, problems := newTestLogger(t, dir, "test", 1)
	active := l.currentFile.Name()
	require.NoError(t, l.WriteEvent(event.NewS3Event()))
	l.maxSize = 1

	now := time.Now()
	l.now = func() time.Time { return now }
	fail := fmt.Errorf("no space left on device")
	realOpen := l.open
	opens := 0
	l.open = func(string, int, os.FileMode) (*os.File, error) { opens++; return nil, fail }

	for range 3 {
		require.NoError(t, l.WriteEvent(event.NewS3Event()), "the line is in the log")
	}
	now = now.Add(rotateRetryInterval)
	require.NoError(t, l.WriteEvent(event.NewS3Event()))
	assert.Equal(t, 2, opens, "the open is retried, but not for every event")
	require.Len(t, *problems, 1, "said once")
	assert.Contains(t, (*problems)[0], fail.Error())
	assert.Contains(t, (*problems)[0], active)
	content, err := os.ReadFile(active)
	require.NoError(t, err)
	assert.Equal(t, 5, countLines(content), "no line is lost")
	assert.FileExists(t, backup)

	l.open = realOpen
	now = now.Add(rotateRetryInterval)
	require.NoError(t, l.WriteEvent(event.NewS3Event()))
	assert.NotEqual(t, active, l.currentFile.Name())
	assert.NoFileExists(t, backup)
	require.Len(t, *problems, 2)
	assert.Contains(t, (*problems)[1], l.currentFile.Name(), "and that it works again")
}

// A line the disk had room for only part of must not take the next one with
// it, and the caller has to hear of it.
func TestLineAfterAFailedWriteStartsAfresh(t *testing.T) {
	dir := t.TempDir()
	l, _ := newTestLogger(t, dir, "test", 1)
	path := l.currentFile.Name()
	_, err := l.currentFile.WriteString("2026-01-01 half a li")
	require.NoError(t, err)
	l.torn = true // as write leaves it after a short write

	require.NoError(t, l.WriteEvent(event.NewS3Event()))
	require.NoError(t, l.WriteEvent(event.NewS3Event()))
	content, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, 3, countLines(content), "%s", content)

	require.NoError(t, l.currentFile.Close())
	assert.ErrorIs(t, l.WriteEvent(event.NewS3Event()), os.ErrClosed)
}

// A file that cannot be tightened or removed is named, and does not keep
// the logger from starting.
func TestMaintenanceProblemsAreReported(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root may remove files from any directory")
	}
	dir := t.TempDir()
	stuck := writeFile(t, dir, "test_2026-01-01_00-00-00.log", 0o640, time.Unix(100, 0))
	writeFile(t, dir, "test_2026-01-02_00-00-00.log", 0o640, time.Unix(200, 0))
	l, problems := newTestLogger(t, dir, "test", 5)
	l.maxBackups = 1

	require.NoError(t, os.Chmod(dir, 0o500))
	t.Cleanup(func() { os.Chmod(dir, 0o700) })
	l.pruneBackups()

	require.Len(t, *problems, 1)
	assert.Contains(t, (*problems)[0], "remove "+stuck)
	assert.Contains(t, (*problems)[0], os.ErrPermission.Error())
}

func countLines(b []byte) int {
	n := 0
	for _, c := range b {
		if c == '\n' {
			n++
		}
	}
	return n
}

// writeBackups makes n closed logs with a line in each, and returns a function
// that counts the ones that are left.
func writeBackups(t *testing.T, dir string, n int) (left func() int) {
	t.Helper()
	for i := range n {
		path := filepath.Join(dir, fmt.Sprintf("s3slower_2026-01-%02d_00-00-00.log", i+1))
		require.NoError(t, os.WriteFile(path, []byte("requests\n"), 0o640))
		written := time.Now().Add(time.Duration(i-60) * time.Hour)
		require.NoError(t, os.Chtimes(path, written, written))
	}
	return func() (left int) {
		files, err := filepath.Glob(filepath.Join(dir, "s3slower_2026-01-*.log"))
		require.NoError(t, err)
		return len(files)
	}
}

// A service that fails to start is started again and again. That must not
// replace the logs by empty ones.
func TestStartsThatComeToNothingKeepTheBackups(t *testing.T) {
	dir := t.TempDir()
	left := writeBackups(t, dir, 5)
	for range 10 {
		l, _ := newTestLogger(t, dir, "s3slower", 5)
		require.NoError(t, l.Close())
	}
	assert.Equal(t, 5, left())
	files, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Len(t, files, 5, "and no empty log is left")

	// Some that were killed before they could tidy up.
	for i := range 10 {
		empty := filepath.Join(dir, fmt.Sprintf("s3slower_2026-02-%02d_00-00-00.log", i+1))
		require.NoError(t, os.WriteFile(empty, nil, 0o640))
		written := time.Now().Add(-time.Hour)
		require.NoError(t, os.Chtimes(empty, written, written))
	}
	fresh := filepath.Join(dir, "s3slower_2026-03-01_00-00-00.log")
	require.NoError(t, os.WriteFile(fresh, nil, 0o640))
	l, _ := newTestLogger(t, dir, "s3slower", 5)
	require.NoError(t, l.WriteEvent(event.NewS3Event()))
	assert.Equal(t, 5, left())
	files, err = os.ReadDir(dir)
	require.NoError(t, err)
	assert.Len(t, files, 5+1+1, "the logs, the active one, and one that someone may be about to use")
	assert.FileExists(t, fresh)
}

// Pruning at start waits for the first request, and happens then. The heading
// is written whether or not one ever comes.
func TestStartPrunesOnceItWrites(t *testing.T) {
	dir := t.TempDir()
	left := writeBackups(t, dir, 8)
	l, _ := newTestLogger(t, dir, "s3slower", 3)
	assert.Equal(t, 8, left())
	require.NoError(t, l.WriteHeader())
	assert.Equal(t, 8, left())
	require.NoError(t, l.WriteEvent(event.NewS3Event()))
	assert.Equal(t, 3, left())
}

// A host without S3 traffic is restarted now and then, or somebody attaches to
// a process that makes no request. The logs that have requests stay.
func TestLogsWithoutRequestsKeepTheBackups(t *testing.T) {
	for name, ownOnly := range map[string]bool{"service": false, "attach": true} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			left := writeBackups(t, dir, 5)
			for range 10 {
				l, err := NewRotatingLogger(Config{Dir: dir, MaxBackups: 5, OwnBackupsOnly: ownOnly})
				require.NoError(t, err)
				require.NoError(t, l.WriteHeader())
				require.NoError(t, l.Close())
			}
			assert.Equal(t, 5, left())
			files, err := os.ReadDir(dir)
			require.NoError(t, err)
			assert.Len(t, files, 5, "and no log with a heading alone is left")
		})
	}
}

// The same for logs of runs that were killed. One with a request in it is a
// backup, however short.
func TestHeadingAloneIsNoBackup(t *testing.T) {
	dir := t.TempDir()
	left := writeBackups(t, dir, 3)
	l, _ := newTestLogger(t, dir, "s3slower", 5)
	require.NoError(t, l.WriteHeader())
	heading, err := os.ReadFile(l.currentFile.Name())
	require.NoError(t, err)
	old := func(name string, content []byte) string {
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, content, 0o640))
		written := time.Now().Add(-time.Hour)
		require.NoError(t, os.Chtimes(path, written, written))
		return path
	}
	for i := range 10 {
		old(fmt.Sprintf("s3slower_2026-02-%02d_00-00-00.log", i+1), heading)
	}
	sameSize := old("s3slower_2026-03-01_00-00-00.log", []byte(strings.Repeat("r", len(heading)-1)+"\n"))
	short := old("s3slower_2026-03-02_00-00-00.log", []byte("one request\n"))

	require.NoError(t, l.WriteEvent(event.NewS3Event()))
	assert.Equal(t, 3, left())
	assert.FileExists(t, sameSize)
	assert.FileExists(t, short)
	files, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Len(t, files, 3+2+1)
}

// The service keeps twenty logs and somebody runs s3slower beside it, which
// keeps five unless told otherwise.
func TestAnotherInstanceKeepsTheServicesBackups(t *testing.T) {
	for name, passing := range map[string]Config{
		"while_the_service_runs":      {MaxBackups: 5},
		"while_the_service_is_not_up": {MaxBackups: 5, OwnBackupsOnly: true},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			left := writeBackups(t, dir, 20)
			if !passing.OwnBackupsOnly {
				service, _ := newTestLogger(t, dir, "s3slower", 20)
				require.NoError(t, service.WriteEvent(event.NewS3Event()))
			}
			passing.Dir = dir
			l, err := NewRotatingLogger(passing)
			require.NoError(t, err)
			defer l.Close()
			clock := time.Now()
			l.now = func() time.Time { clock = clock.Add(time.Second); return clock }
			rotateTimes(t, l, 9)
			assert.Equal(t, 20, left())
			files, err := filepath.Glob(filepath.Join(dir, "*.log"))
			require.NoError(t, err)
			others := 20
			if !passing.OwnBackupsOnly {
				others++
			}
			assert.Len(t, files, others+5+1, "its own five and the active one")
		})
	}
}

// A log that cannot be looked at is not taken for one that nobody writes.
func TestLogThatCannotBeOpenedCountsAsInUse(t *testing.T) {
	dir := t.TempDir()
	link := filepath.Join(dir, "link")
	require.NoError(t, os.Symlink(dir, link))
	busy, _ := inUse(link)
	assert.True(t, busy, "O_NOFOLLOW refuses it")
	busy, _ = inUse(filepath.Join(dir, "gone"))
	assert.False(t, busy)
}

// The file of a name can be replaced between being opened and being claimed.
func TestOpenedFileHasToBeTheOneOfThatName(t *testing.T) {
	l, _ := newTestLogger(t, t.TempDir(), "s3slower", 5)
	opens := 0
	l.open = func(name string, flag int, perm os.FileMode) (*os.File, error) {
		f, err := os.OpenFile(name, flag, perm)
		if opens++; opens == 1 {
			require.NoError(t, os.Remove(name))
		}
		return f, err
	}
	l.now = func() time.Time { return time.Now().Add(time.Hour) }
	f, _, err := l.openNewFile()
	require.NoError(t, err)
	defer f.Close()
	assert.Equal(t, 2, opens)
	assert.FileExists(t, f.Name())
}

// With the file at its size limit the system writes as much of a line as fits.
// The next line that can be written starts on its own.
func TestShortWriteDoesNotJoinLines(t *testing.T) {
	l, _ := newTestLogger(t, t.TempDir(), "s3slower", 5)
	require.NoError(t, l.WriteEvent(event.NewS3Event()))

	var limit syscall.Rlimit
	require.NoError(t, syscall.Getrlimit(syscall.RLIMIT_FSIZE, &limit))
	short := limit
	short.Cur = uint64(l.currentSize) + 10
	signal.Ignore(syscall.SIGXFSZ)
	defer signal.Reset(syscall.SIGXFSZ)
	require.NoError(t, syscall.Setrlimit(syscall.RLIMIT_FSIZE, &short))
	err := l.WriteEvent(&event.S3Event{Path: "/lost"})
	again := l.WriteEvent(&event.S3Event{Path: "/lost-too"})
	require.NoError(t, syscall.Setrlimit(syscall.RLIMIT_FSIZE, &limit))
	require.Error(t, err)
	require.Error(t, again)

	require.NoError(t, l.WriteEvent(&event.S3Event{Path: "/kept"}))
	data, err := os.ReadFile(l.currentFile.Name())
	require.NoError(t, err)
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	require.Len(t, lines, 3, string(data))
	assert.Len(t, lines[1], 10)
	assert.True(t, strings.HasSuffix(lines[2], "| /kept"))
	assert.Equal(t, int64(len(data)), l.currentSize)
}

// An instance that has seen no request yet has a log that looks like one a
// killed run left. It is not to lose it to another that sees one.
func TestIdleInstanceKeepsItsLog(t *testing.T) {
	for name, tc := range map[string]struct {
		locks   bool
		ownOnly bool
	}{
		"beside_a_service":   {true, false},
		"beside_an_attach":   {true, true},
		"where_no_locks_are": {false, false},
	} {
		t.Run(name, func(t *testing.T) {
			if !tc.locks {
				flock = func(int, int) error { return syscall.ENOLCK }
				defer func() { flock = syscall.Flock }()
			}
			dir := t.TempDir()
			left := writeBackups(t, dir, 5)
			idle, err := NewRotatingLogger(Config{Dir: dir, MaxBackups: 5})
			require.NoError(t, err)
			defer idle.Close()
			require.NoError(t, idle.WriteHeader())
			path := filepath.Join(dir, "s3slower_2026-02-01_00-00-00.log")
			require.NoError(t, os.Rename(idle.currentFile.Name(), path)) // started then
			started := time.Now().Add(-time.Hour)
			require.NoError(t, os.Chtimes(path, started, started))

			busy, err := NewRotatingLogger(Config{Dir: dir, MaxBackups: 3, OwnBackupsOnly: tc.ownOnly})
			require.NoError(t, err)
			defer busy.Close()
			require.NoError(t, busy.WriteHeader())
			require.NoError(t, busy.WriteEvent(event.NewS3Event()))
			assert.FileExists(t, path)
			if tc.locks {
				assert.Equal(t, 5, left(), "each looks after its own")
			} else {
				assert.Equal(t, 3, left(), "max_backups holds without locks, too")
			}
		})
	}
}

// A run that is killed and started again within a second goes on with the same
// log. That has one heading all the same, and is no backup without a request.
func TestHeadingIsWrittenOnce(t *testing.T) {
	l, _ := newTestLogger(t, t.TempDir(), "s3slower", 5)
	path := l.currentFile.Name()
	require.NoError(t, os.WriteFile(path, []byte(heading), 0o640))
	l.currentSize = int64(len(heading)) // as openNewFile finds it
	require.NoError(t, l.WriteHeader())
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, heading, string(data))
	require.NoError(t, l.Close())
	assert.NoFileExists(t, path)
}

// A log of the heading's size is not removed for that.
func TestCloseKeepsALogOfTheHeadingsSize(t *testing.T) {
	l, _ := newTestLogger(t, t.TempDir(), "s3slower", 5)
	path := l.currentFile.Name()
	require.NoError(t, l.write(strings.Repeat("r", len(heading)-1)+"\n"))
	require.NoError(t, l.Close())
	assert.FileExists(t, path)
}

// Instances that start in the same second each have a log of their own, also
// where no lock keeps them apart. They would remove it from under each other.
func TestInstancesOfOneSecond(t *testing.T) {
	for name, locks := range map[string]bool{"with_locks": true, "without_locks": false} {
		t.Run(name, func(t *testing.T) {
			if !locks {
				flock = func(int, int) error { return syscall.ENOLCK }
				defer func() { flock = syscall.Flock }()
			}
			dir := t.TempDir()
			first, _ := newTestLogger(t, dir, "s3slower", 5)
			require.NoError(t, first.WriteHeader())
			path := first.currentFile.Name()

			second, _ := newTestLogger(t, dir, "s3slower", 5)
			second.now = func() time.Time {
				started := strings.TrimPrefix(filepath.Base(path), "s3slower_")[:len(timestampLayout)]
				at, err := time.ParseInLocation(timestampLayout, started, time.Local)
				require.NoError(t, err)
				return at
			}
			require.NoError(t, second.currentFile.Close())
			var err error
			second.currentFile, second.currentSize, err = second.openNewFile()
			require.NoError(t, err)
			assert.NotEqual(t, path, second.currentFile.Name())
			require.NoError(t, second.WriteHeader())
			require.NoError(t, second.Close()) // it has seen no request

			require.NoError(t, first.WriteEvent(event.NewS3Event()))
			assert.FileExists(t, path)
		})
	}
}

// One that uses the service's directory in passing looks after its own logs.
// The service's can have the name that is next.
func TestPassingInstanceLeavesALogOfTheSameSecond(t *testing.T) {
	dir := t.TempDir()
	when := time.Now().Add(time.Hour)
	stamp := func() string { return "s3slower_" + when.Format(timestampLayout) }

	first := writeFile(t, dir, stamp()+".log", 0o600, when)
	started, err := NewRotatingLogger(Config{Dir: t.TempDir(), MaxBackups: 1, OwnBackupsOnly: true})
	require.NoError(t, err)
	defer started.Close()
	started.dir, started.now = dir, func() time.Time { return when }

	started.maxSize = 100 // less than a request takes, and more than the service has written
	require.NoError(t, started.WriteEvent(event.NewS3Event()))
	require.NoError(t, started.WriteEvent(event.NewS3Event()))
	assert.Equal(t, filepath.Join(dir, stamp()+".1.log"), started.currentFile.Name(), "the next name that is free")

	when = when.Add(time.Second)
	second := writeFile(t, dir, stamp()+".log", 0o600, when)
	for range 4 {
		require.NoError(t, started.WriteEvent(event.NewS3Event()))
		when = when.Add(time.Second)
	}
	for _, path := range []string{first, second} {
		data, err := os.ReadFile(path)
		if assert.NoError(t, err, "a log of the service was removed") {
			assert.Equal(t, "keep", string(data))
		}
	}
	assert.Len(t, names(t, dir), 4, "the service's, the active one and one backup")
}

// Somebody moves a log away, and something else takes its name. That is no log
// of this logger's to remove, whichever reason it had to remove the first.
func TestFileThatTookALogsNameIsKept(t *testing.T) {
	replace := func(t *testing.T, path string) {
		t.Helper()
		require.NoError(t, os.Rename(path, path+".moved"))
		require.NoError(t, os.WriteFile(path, []byte("keep"), 0o600))
	}
	kept := func(t *testing.T, path string) {
		t.Helper()
		data, err := os.ReadFile(path)
		if assert.NoError(t, err, "it was removed") {
			assert.Equal(t, "keep", string(data))
		}
	}

	t.Run("while_it_was_written", func(t *testing.T) {
		l, _ := newTestLogger(t, t.TempDir(), "", 5)
		path := l.currentFile.Name()
		replace(t, path)
		require.NoError(t, l.Close())
		kept(t, path)
	})

	t.Run("by_one_without_requests", func(t *testing.T) {
		l, _ := newTestLogger(t, t.TempDir(), "", 5)
		path := l.currentFile.Name()
		require.NoError(t, os.Rename(path, path+".moved"))
		require.NoError(t, os.WriteFile(path, nil, 0o600))
		require.NoError(t, l.Close())
		assert.FileExists(t, path, "the log that is closed is another file")
	})

	t.Run("as_a_backup", func(t *testing.T) {
		dir := t.TempDir()
		l, err := NewRotatingLogger(Config{Dir: dir, MaxBackups: 1, OwnBackupsOnly: true})
		require.NoError(t, err)
		defer l.Close()
		path := l.currentFile.Name()
		rotateTimes(t, l, 1)
		replace(t, path)
		rotateTimes(t, l, 4)
		kept(t, path)
	})

	// A new file can be given the number of the one that is gone, and be as
	// long. That it is another shows in when it was written.
	t.Run("as_a_backup_with_its_number_and_size", func(t *testing.T) {
		l, err := NewRotatingLogger(Config{Dir: t.TempDir(), MaxBackups: 1, OwnBackupsOnly: true})
		require.NoError(t, err)
		defer l.Close()
		path := l.currentFile.Name()
		rotateTimes(t, l, 1)
		before, err := os.Stat(path)
		require.NoError(t, err)
		other := strings.Repeat("z", int(before.Size()))
		require.NoError(t, os.WriteFile(path, []byte(other), 0o600))
		earlier := before.ModTime().Add(-time.Hour)
		require.NoError(t, os.Chtimes(path, earlier, earlier))
		now, err := os.Stat(path)
		require.NoError(t, err)
		require.True(t, os.SameFile(before, now))

		rotateTimes(t, l, 4)
		data, err := os.ReadFile(path)
		require.NoError(t, err, "it was removed")
		assert.Equal(t, other, string(data))
	})

	t.Run("since_the_directory_was_read", func(t *testing.T) {
		dir := t.TempDir()
		l, _ := newTestLogger(t, dir, "", 5)
		path := writeFile(t, dir, "s3slower_2020-01-01_00-00-00.log", 0o600, time.Now().Add(-time.Hour))
		files, err := l.logFiles()
		require.NoError(t, err)
		require.Equal(t, path, files[0].path)
		require.NoError(t, os.Rename(path, path+".moved"))
		require.NoError(t, os.WriteFile(path, []byte("another"), 0o600))
		require.NoError(t, l.remove(files[0]))
		assert.FileExists(t, path)
	})
}

// A log somebody else has written to since it was opened has something in it.
func TestCloseKeepsWhatOthersWrote(t *testing.T) {
	l, _ := newTestLogger(t, t.TempDir(), "", 5)
	path := l.currentFile.Name()
	require.NoError(t, os.WriteFile(path, []byte("a note"), 0o600))
	require.NoError(t, l.Close())
	assert.FileExists(t, path)
}
