package watcher

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/s3slower/s3slower/internal/config"
)

// procFS is a directory laid out like /proc.
type procFS string

const hostProc procFS = "/proc"

func (p procFS) path(pid int, name string) string {
	return filepath.Join(string(p), strconv.Itoa(pid), name)
}

// pids lists the processes there are.
func (p procFS) pids() ([]int, error) {
	entries, err := os.ReadDir(string(p))
	if err != nil {
		return nil, err
	}
	pids := make([]int, 0, len(entries))
	for _, entry := range entries {
		if pid, err := strconv.Atoi(entry.Name()); err == nil && entry.IsDir() {
			pids = append(pids, pid)
		}
	}
	return pids, nil
}

// comm reads the name of a process, which the kernel cuts at 15 bytes.
func (p procFS) comm(pid int) (string, error) {
	data, err := os.ReadFile(p.path(pid, "comm"))
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(data)), nil
}

func (p procFS) exeBasename(pid int) (string, error) {
	target, err := os.Readlink(p.path(pid, "exe"))
	if err != nil {
		return "", err
	}
	return filepath.Base(target), nil
}

func (p procFS) cmdline(pid int) (string, error) {
	data, err := os.ReadFile(p.path(pid, "cmdline"))
	if err != nil {
		return "", err
	}
	// The arguments are separated by null bytes.
	return string(bytes.ReplaceAll(data, []byte{0}, []byte{' '})), nil
}

// startTime returns when a process was started, in clock ticks since boot.
// With the PID it identifies a process: a PID is given out again, but not
// within the same tick. An exec changes neither.
func (p procFS) startTime(pid int) (uint64, error) {
	data, err := os.ReadFile(p.path(pid, "stat"))
	if err != nil {
		return 0, err
	}
	// Field 2 is the name in parentheses, which can hold anything, so the
	// fields are counted from the last one. This is field 22.
	const afterName = 22 - 3
	fields := bytes.Fields(data[bytes.LastIndexByte(data, ')')+1:])
	if len(fields) <= afterName {
		return 0, fmt.Errorf("%s: too few fields", p.path(pid, "stat"))
	}
	return strconv.ParseUint(string(fields[afterName]), 10, 64)
}

// classify returns the first target a process matches, or nil.
func (p procFS) classify(pid int, comm string, targets []config.TargetConfig) *config.TargetConfig {
	for i := range targets {
		target := &targets[i]
		switch target.MatchType {
		case config.MatchTypeComm:
			if comm == target.MatchValue {
				return target
			}
		case config.MatchTypeExeBasename:
			if comm == target.MatchValue {
				return target
			}
			if exe, err := p.exeBasename(pid); err == nil && exe == target.MatchValue {
				return target
			}
		case config.MatchTypeCmdlineSubstring:
			if cmdline, err := p.cmdline(pid); err == nil && strings.Contains(cmdline, target.MatchValue) {
				return target
			}
		}
	}
	return nil
}

// ReadExeBasename returns the name of the program file a process runs.
func ReadExeBasename(pid int) (string, error) { return hostProc.exeBasename(pid) }

// ReadCmdline returns the command line of a process, its arguments separated
// by spaces.
func ReadCmdline(pid int) (string, error) { return hostProc.cmdline(pid) }

// ClassifyPID returns the first target that a process with the given name
// matches, or nil if there is none.
func ClassifyPID(pid int, comm string, targets []config.TargetConfig) *config.TargetConfig {
	return hostProc.classify(pid, comm, targets)
}
