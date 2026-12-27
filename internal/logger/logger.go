// Package logger provides rotating file logging for s3slower.
package logger

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/s3slower/s3slower/internal/event"
)

// The log names the buckets and keys of every user's requests on the host,
// so it is for the user running s3slower and their group, not for
// everyone. Earlier versions wrote it readable by all, and with the query
// string of each request, which for a presigned URL includes its signature.
const (
	dirMode  = 0o750
	fileMode = 0o640
)

// RotatingLogger handles log rotation by size.
type RotatingLogger struct {
	mu sync.Mutex

	dir         string
	prefix      string
	maxSize     int64 // max size in bytes
	maxBackups  int   // number of old logs to keep
	currentFile *os.File
	currentSize int64

	warn func(error) // told about maintenance that failed

	// rotateErr is why the last rotation failed, and rotateAt when to try
	// again. Until then lines go to the current file, however large.
	rotateErr error
	rotateAt  time.Time

	// Replaced by tests.
	now  func() time.Time
	open func(name string, flag int, perm os.FileMode) (*os.File, error)
}

// rotateRetryInterval keeps a directory that has become unwritable from
// costing a failed open for every request logged.
const rotateRetryInterval = 10 * time.Second

// Config holds logger configuration.
type Config struct {
	Dir        string // Log directory
	Prefix     string // Log file basename prefix
	MaxSizeMB  int    // Max size in MB before rotation
	MaxBackups int    // Number of old (closed) logs to keep

	// Warn is told about old logs that could not be tightened or removed.
	// It is called with the logger locked. Nil prints to stderr.
	Warn func(error)
}

// NewRotatingLogger creates a new rotating logger.
func NewRotatingLogger(cfg Config) (*RotatingLogger, error) {
	if cfg.Dir == "" {
		cfg.Dir = "/var/log/s3slower"
	}
	if cfg.Prefix == "" {
		cfg.Prefix = "s3slower"
	}
	if cfg.MaxSizeMB <= 0 {
		cfg.MaxSizeMB = 100
	}
	if cfg.MaxBackups <= 0 {
		cfg.MaxBackups = 5
	}

	// Create directory if it doesn't exist. One that exists keeps its
	// mode: it may be shared, and is not ours to change.
	if err := os.MkdirAll(cfg.Dir, dirMode); err != nil {
		return nil, fmt.Errorf("failed to create log directory: %w", err)
	}

	if cfg.Warn == nil {
		cfg.Warn = func(err error) { fmt.Fprintf(os.Stderr, "warning: request log: %v\n", err) }
	}

	l := &RotatingLogger{
		dir:        cfg.Dir,
		prefix:     cfg.Prefix,
		maxSize:    int64(cfg.MaxSizeMB) * 1024 * 1024,
		maxBackups: cfg.MaxBackups,
		warn:       cfg.Warn,
		now:        time.Now,
		open:       os.OpenFile,
	}
	l.restrictOldLogs()

	f, size, err := l.openNewFile()
	if err != nil {
		return nil, err
	}
	l.currentFile, l.currentSize = f, size
	// Every start makes a file, so restarts leave backups as rotations do.
	l.pruneBackups()

	return l, nil
}

// openNewFile opens a log file named for the current second. A file of that
// name that is already full, or that another instance is writing, is passed
// over for one with a numeric suffix.
func (l *RotatingLogger) openNewFile() (*os.File, int64, error) {
	base := l.prefix + "_" + l.now().Format(timestampLayout)
	for suffix := 0; suffix <= maxSuffix; suffix++ {
		path := filepath.Join(l.dir, fileName(base, suffix))
		f, err := l.open(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, fileMode)
		if err != nil {
			return nil, 0, fmt.Errorf("failed to open log file: %w", err)
		}
		if !claim(f) {
			f.Close()
			continue
		}
		info, err := f.Stat()
		if err != nil {
			f.Close()
			return nil, 0, fmt.Errorf("failed to stat log file: %w", err)
		}
		if info.Size() >= l.maxSize {
			f.Close()
			continue
		}
		return f, info.Size(), nil
	}
	return nil, 0, fmt.Errorf("failed to open log file: exhausted suffixes for %s", base)
}

// rotate moves on to a new file once the current one is full. If none can be
// opened the current one stays in use, and the reason is returned for every
// line until a later attempt succeeds.
func (l *RotatingLogger) rotate() error {
	if l.currentSize < l.maxSize {
		return nil
	}
	if l.rotateErr != nil && l.now().Before(l.rotateAt) {
		return l.rotateErr
	}

	f, size, err := l.openNewFile()
	if err != nil {
		l.rotateErr = fmt.Errorf("cannot rotate the log, still writing to %s: %w", l.currentFile.Name(), err)
		l.rotateAt = l.now().Add(rotateRetryInterval)
		return l.rotateErr
	}
	old := l.currentFile
	l.currentFile, l.currentSize, l.rotateErr = f, size, nil
	if err := old.Close(); err != nil {
		l.warn(err)
	}
	// Only now, with the new file open: a rotation that failed must not
	// have cost a backup.
	l.pruneBackups()
	return nil
}

// WriteEvent writes an event to the log file. An error means that the line
// was not written, or that it was but the log could not be rotated.
func (l *RotatingLogger) WriteEvent(e *event.S3Event) error {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.currentFile == nil {
		return os.ErrClosed
	}
	rotateErr := l.rotate()
	n, err := l.currentFile.WriteString(l.formatEvent(e))
	l.currentSize += int64(n)
	return errors.Join(err, rotateErr)
}

// logLineFormat is shared by the header and event lines so they align.
// It pads short values to their column. A longer one is written whole:
// an S3 bucket name can be 63 characters and an AWS endpoint more, and a
// log is no place to lose the end of either.
const logLineFormat = "%s | %-10s | %-16s | %4s | %-6s | %-40s | %-30s | %10v | %10v | %s\n"

// formatEvent formats an event for the log file (with full key).
func (l *RotatingLogger) formatEvent(e *event.S3Event) string {
	status := "-"
	if e.StatusCode > 0 {
		status = fmt.Sprintf("%d", e.StatusCode)
	}
	proc := e.ClientType
	if proc == "" {
		proc = e.Comm
	}
	// Uploads report the request body; everything else the response body.
	bytes := e.ResponseSize
	if (e.Method == "PUT" || e.Method == "POST") && e.RequestSize > 0 {
		bytes = e.RequestSize
	}
	// The full path, bucket included. Of the query string it has only S3's
	// own parameters: see event.S3Event.Path.
	key := e.Path
	if e.Range != "" {
		key += " [" + e.Range + "]"
	}
	return fmt.Sprintf(logLineFormat,
		e.Timestamp.Format("2006-01-02 15:04:05.000"),
		proc,
		string(e.Operation),
		status,
		e.Method,
		e.Bucket,
		e.Endpoint,
		bytes,
		fmt.Sprintf("%.2f", e.LatencyMs),
		key,
	)
}

// WriteHeader writes a header line to the log.
func (l *RotatingLogger) WriteHeader() error {
	l.mu.Lock()
	defer l.mu.Unlock()

	header := fmt.Sprintf(logLineFormat,
		"TIMESTAMP              ",
		"PROC",
		"OPERATION",
		"STAT",
		"METHOD",
		"BUCKET",
		"ENDPOINT",
		"BYTES",
		"LATENCY_MS",
		"KEY",
	)
	separator := fmt.Sprintf("%s\n", strings.Repeat("-", 170))

	if l.currentFile == nil {
		return os.ErrClosed
	}
	n, err := l.currentFile.WriteString(header + separator)
	l.currentSize += int64(n)
	return err
}

// Close closes the logger.
func (l *RotatingLogger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.currentFile != nil {
		err := l.currentFile.Close()
		l.currentFile = nil
		return err
	}
	return nil
}

// Sync flushes the log file.
func (l *RotatingLogger) Sync() error {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.currentFile != nil {
		return l.currentFile.Sync()
	}
	return nil
}
