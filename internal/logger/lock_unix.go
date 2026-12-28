//go:build unix

package logger

import (
	"errors"
	"os"
	"syscall"
)

// claim marks an open log as being written, for other instances to see, and
// reports whether it was free. The mark is an advisory lock, which goes away
// with the file's last descriptor however the process ends. On a filesystem
// without locks every file is free, but not for certain.
func claim(f *os.File) (free, certain bool) {
	err := tryLock(f, syscall.LOCK_EX)
	free = !errors.Is(err, syscall.EWOULDBLOCK)
	return free, !free || err == nil
}

// inUse reports whether an instance has claimed the log at path. It asks for
// a shared lock, so that two instances looking at once do not take each other
// for a writer. A log that cannot be looked at counts as in use, because one
// that is not may be removed. On a filesystem without locks the answer is no,
// and not certain.
func inUse(path string) (busy, certain bool) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return !errors.Is(err, os.ErrNotExist), true
	}
	defer f.Close()
	err = tryLock(f, syscall.LOCK_SH)
	busy = errors.Is(err, syscall.EWOULDBLOCK)
	return busy, busy || err == nil
}

func tryLock(f *os.File, how int) error {
	return flock(int(f.Fd()), how|syscall.LOCK_NB)
}

// flock is a variable for tests of a filesystem without locks.
var flock = syscall.Flock
