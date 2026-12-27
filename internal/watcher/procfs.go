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
	// The kernel adds this once the file has been removed or replaced, which
	// is what an upgrade of a running program does.
	return strings.TrimSuffix(filepath.Base(target), " (deleted)"), nil
}

func (p procFS) cmdline(pid int) (string, error) {
	data, err := os.ReadFile(p.path(pid, "cmdline"))
	if err != nil {
		return "", err
	}
	// The arguments are separated by null bytes.
	return string(bytes.ReplaceAll(data, []byte{0}, []byte{' '})), nil
}

// procStat is part of the stat file of a process.
type procStat struct {
	// startTime is when the process was started, in clock ticks since boot.
	// With the PID it identifies a process: a PID is given out again, but
	// not within the same tick. An exec changes neither.
	startTime uint64

	// zombie is set if the main thread has exited. Its parent has yet to
	// take note, or other threads go on. The name of the process can still
	// be read, its program file and arguments cannot.
	zombie bool
}

func (p procFS) stat(pid int) (procStat, error) {
	data, err := os.ReadFile(p.path(pid, "stat"))
	if err != nil {
		return procStat{}, err
	}
	// Field 2 is the name in parentheses, which can hold anything, so the
	// fields are counted from the last one.
	const state, startTime = 0, 19 // fields 3 and 22
	fields := bytes.Fields(data[bytes.LastIndexByte(data, ')')+1:])
	if len(fields) <= startTime {
		return procStat{}, fmt.Errorf("%s: too few fields", p.path(pid, "stat"))
	}
	start, err := strconv.ParseUint(string(fields[startTime]), 10, 64)
	return procStat{startTime: start, zombie: string(fields[state]) == "Z"}, err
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
