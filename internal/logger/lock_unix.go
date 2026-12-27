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
// without locks every file is free, as it was before there was a mark.
func claim(f *os.File) bool {
	return tryLock(f, syscall.LOCK_EX)
}

// inUse reports whether an instance has claimed the log at path. It asks for
// a shared lock, so that two instances looking at once do not take each other
// for a writer. A log that cannot be looked at counts as in use, because one
// that is not may be removed.
func inUse(path string) bool {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return !errors.Is(err, os.ErrNotExist)
	}
	defer f.Close()
	return !tryLock(f, syscall.LOCK_SH)
}

func tryLock(f *os.File, how int) bool {
	err := syscall.Flock(int(f.Fd()), how|syscall.LOCK_NB)
	return !errors.Is(err, syscall.EWOULDBLOCK)
}
