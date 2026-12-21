//go:build !linux

package ebpf

import (
	"errors"
	"os"
)

// Programs are traced on Linux only. Elsewhere the package builds for the
// sake of its mocks, and no file is ever identified.

var errFileKeyUnsupported = errors.New("programs are identified on Linux only")

func keyOfFile(*os.File) (fileKey, error) { return fileKey{}, errFileKeyUnsupported }

func keyOfPath(string) (fileKey, error) { return fileKey{}, errFileKeyUnsupported }
