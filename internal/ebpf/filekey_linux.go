package ebpf

import (
	"errors"
	"os"
	"syscall"
)

// overlayfsMagic is what statfs(2) reports for a file on an overlay
// filesystem (OVERLAYFS_SUPER_MAGIC).
const overlayfsMagic = 0x794c7630

func newFileKey(st *syscall.Stat_t, fsType int64) fileKey {
	key := fileKey{
		dev:     st.Dev,
		ino:     st.Ino,
		size:    st.Size,
		mtimeNs: st.Mtim.Nano(),
	}
	if fsType == overlayfsMagic {
		key.dev, key.overlay = 0, true
	}
	return key
}

// keyOfFile identifies an open file.
func keyOfFile(f *os.File) (fileKey, error) {
	info, err := f.Stat()
	if err != nil {
		return fileKey{}, err
	}
	fd := int(f.Fd())
	return keyOf(info, func(fs *syscall.Statfs_t) error { return syscall.Fstatfs(fd, fs) })
}

// keyOfPath identifies the file a path leads to. The file is not opened, so
// this works for a program s3slower may not read.
func keyOfPath(path string) (fileKey, error) {
	info, err := os.Stat(path)
	if err != nil {
		return fileKey{}, err
	}
	return keyOf(info, func(fs *syscall.Statfs_t) error { return syscall.Statfs(path, fs) })
}

func keyOf(info os.FileInfo, statfs func(*syscall.Statfs_t) error) (fileKey, error) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fileKey{}, errors.New("no file details")
	}
	var fs syscall.Statfs_t
	for {
		err := statfs(&fs)
		if err == nil {
			break
		}
		if err != syscall.EINTR {
			return fileKey{}, err
		}
	}
	return newFileKey(st, int64(fs.Type)), nil // int32 on 32-bit platforms
}
