package logger

import (
	"cmp"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The log directory may be shared with other programs, so a file is this
// logger's only if its whole name is one openNewFile gives:
//
//	<prefix>_2026-01-02_15-04-05.log
//	<prefix>_2026-01-02_15-04-05.<n>.log    the nth more of that second
//
// Every version of s3slower has named its logs one of these two ways.
const (
	timestampLayout = "2006-01-02_15-04-05"
	logExt          = ".log"
	maxSuffix       = 999
)

// fileName returns the name of the log with the given base and suffix.
func fileName(base string, suffix int) string {
	if suffix == 0 {
		return base + logExt
	}
	return base + "." + strconv.Itoa(suffix) + logExt
}

// ownsName reports whether name is that of a log with this prefix.
func ownsName(prefix, name string) bool {
	_, ok := parseName(prefix, name)
	return ok
}

// parseName returns the suffix number of a log's name, 0 if it has none, and
// whether it is the name of a log with this prefix at all.
func parseName(prefix, name string) (suffix int, ok bool) {
	rest, ok := strings.CutPrefix(name, prefix+"_")
	if !ok {
		return 0, false
	}
	if rest, ok = strings.CutSuffix(rest, logExt); !ok {
		return 0, false
	}
	stamp, number, numbered := strings.Cut(rest, ".")
	// Formatting the values again is what rejects other spellings of them,
	// such as an hour of one digit, which the parsers accept.
	when, err := time.Parse(timestampLayout, stamp)
	if err != nil || when.Format(timestampLayout) != stamp {
		return 0, false
	}
	if !numbered {
		return 0, true
	}
	suffix, err = strconv.Atoi(number)
	if err != nil || suffix < 1 || suffix > maxSuffix || strconv.Itoa(suffix) != number {
		return 0, false
	}
	return suffix, true
}

// logFile is one of this logger's files, as it was when the directory was read.
type logFile struct {
	path   string
	suffix int
	info   fs.FileInfo
}

// logFiles returns the logs in the directory, the active one included, oldest
// first. Files that could not be examined are left out and reported in err.
func (l *RotatingLogger) logFiles() (files []logFile, err error) {
	entries, err := os.ReadDir(l.dir)
	if err != nil {
		return nil, err
	}
	var problems []error
	for _, entry := range entries {
		suffix, ok := parseName(l.prefix, entry.Name())
		if !ok {
			continue
		}
		// Info describes a symbolic link itself, not what it leads to.
		info, err := entry.Info()
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			problems = append(problems, err)
			continue
		}
		if info.Mode().IsRegular() {
			files = append(files, logFile{filepath.Join(l.dir, entry.Name()), suffix, info})
		}
	}
	slices.SortFunc(files, func(a, b logFile) int {
		return cmp.Or(
			a.info.ModTime().Compare(b.info.ModTime()),
			cmp.Compare(a.info.Name()[:len(l.prefix)+1+len(timestampLayout)],
				b.info.Name()[:len(l.prefix)+1+len(timestampLayout)]),
			cmp.Compare(a.suffix, b.suffix),
		)
	})
	return files, errors.Join(problems...)
}

// restrictOldLogs takes the logs an earlier version left in the directory
// away from everyone but their owner and group. Those are the files that may
// hold presigned URLs. Permissions are only removed, never added.
func (l *RotatingLogger) restrictOldLogs() {
	files, err := l.logFiles()
	problems := []error{err}
	for _, f := range files {
		if mode := f.info.Mode().Perm(); mode&^fileMode != 0 {
			problems = append(problems, ignoreGone(os.Chmod(f.path, mode&fileMode)))
		}
	}
	l.report(problems)
}

// pruneBackups removes the oldest closed logs beyond maxBackups.
//
// While another instance logs to the directory, each of them looks after the
// logs it wrote itself: they may have been told to keep different numbers, and
// the smaller one must not decide for both.
func (l *RotatingLogger) pruneBackups() {
	l.pruneDue = false
	files, err := l.logFiles()
	problems := []error{err}

	// A file that some instance is writing is not a backup.
	ownOnly := l.ownOnly
	uncertain := make(map[string]bool)
	backups := slices.DeleteFunc(files, func(f logFile) bool {
		if f.path == l.currentFile.Name() {
			return true
		}
		busy, certain := inUse(f.path)
		uncertain[f.path] = !certain
		ownOnly = ownOnly || busy
		return busy
	})
	if ownOnly {
		backups = slices.DeleteFunc(backups, func(f logFile) bool { return !l.isOwn(f) })
	}

	// A log without a request in it is left by a run that saw none and was
	// killed. It is no backup, and must not take the place of one. A new one
	// may be an instance's that is about to claim it, and any may be that of
	// an instance still waiting for its first request if locks cannot tell.
	backups = slices.DeleteFunc(backups, func(f logFile) bool {
		if !hasNoRequest(f.path, f.info.Size()) {
			return false
		}
		if !uncertain[f.path] && l.now().Sub(f.info.ModTime()) > unusedLogAge {
			problems = append(problems, l.remove(f))
		}
		return true
	})
	for _, f := range backups[:max(len(backups)-l.maxBackups, 0)] {
		problems = append(problems, l.remove(f))
	}
	l.report(problems)
}

// unusedLogAge is how old a log without a request has to be to be removed.
const unusedLogAge = time.Minute

// hasNoRequest reports whether the log at path, which is of the given size, is
// empty or has nothing but the heading in it.
func hasNoRequest(path string, size int64) bool {
	if size != int64(len(heading)) {
		return size == 0
	}
	data, err := os.ReadFile(path)
	return err == nil && string(data) == heading
}

// isOwn reports whether f is a log that this logger wrote, as it left it.
func (l *RotatingLogger) isOwn(f logFile) bool {
	info, ok := l.wrote[f.path]
	return ok && isUnchanged(f.info, info)
}

// remove removes a log, unless something else has taken its name since the
// directory was read. That can still happen in the moment between the look and
// the removal: there is no call that removes a file and not a name.
func (l *RotatingLogger) remove(f logFile) error {
	there, err := os.Lstat(f.path)
	if err != nil {
		return ignoreGone(err)
	}
	if !isUnchanged(there, f.info) {
		return nil
	}
	delete(l.wrote, f.path)
	return ignoreGone(os.Remove(f.path))
}

// isUnchanged reports whether a file is one that was looked at before and has
// not been written to since. The size and the time also tell it from a new file
// that was given the inode number of one that is gone.
func isUnchanged(now, before fs.FileInfo) bool {
	return os.SameFile(now, before) && now.Size() == before.Size() && now.ModTime().Equal(before.ModTime())
}

// report passes on what went wrong in one round of maintenance, if anything.
// The errors name the operation and the file.
func (l *RotatingLogger) report(problems []error) {
	if err := errors.Join(problems...); err != nil {
		l.logf("%v", err)
	}
}

// isAt reports whether path leads to the open file f.
func isAt(f *os.File, path string) bool {
	opened, err := f.Stat()
	if err != nil {
		return false
	}
	there, err := os.Lstat(path)
	return err == nil && os.SameFile(opened, there)
}

// ignoreGone drops the error for a file that is no longer there, which is
// what another instance tidying the same directory looks like.
func ignoreGone(err error) error {
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}
