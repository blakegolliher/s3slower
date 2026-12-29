// Package logger provides rotating file logging for s3slower.
package logger

import (
	"errors"
	"fmt"
	"io/fs"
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
	ownOnly     bool  // look after those in wrote only
	currentFile *os.File
	currentSize int64

	// torn is set while the file ends in part of a line.
	torn bool

	// pruneDue is set from the start until the first request is written.
	pruneDue bool

	// wrote holds this logger's closed logs by their paths, each as it was
	// when it was closed. What is at the path now can be another file.
	wrote map[string]fs.FileInfo

	logf func(format string, args ...any)

	// rotateAt is when to try again after a rotation that failed. Until
	// then lines go to the current file, however large. Zero otherwise.
	rotateAt time.Time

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

	// OwnBackupsOnly makes MaxBackups count, and remove, only logs that
	// this logger wrote. It is for one that uses the directory in passing
	// and has not been told how many logs to keep there.
	OwnBackupsOnly bool

	// Logf is told what went wrong in looking after the files: a log that
	// could not be rotated, an old one that could not be removed. No line
	// is lost to these; WriteEvent returns the errors that lose one. It
	// is called with the logger locked. Nil prints to stderr.
	Logf func(format string, args ...any)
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

	if cfg.Logf == nil {
		cfg.Logf = func(format string, args ...any) {
			fmt.Fprintf(os.Stderr, "request log: "+format+"\n", args...)
		}
	}

	l := &RotatingLogger{
		dir:        cfg.Dir,
		prefix:     cfg.Prefix,
		maxSize:    int64(cfg.MaxSizeMB) * 1024 * 1024,
		maxBackups: cfg.MaxBackups,
		ownOnly:    cfg.OwnBackupsOnly,
		wrote:      make(map[string]fs.FileInfo),
		logf:       cfg.Logf,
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
	// But a start may come to nothing, and one that is tried again every
	// ten seconds would soon have replaced every log by an empty one. So
	// would restarts on a host without requests.
	l.pruneDue = true

	return l, nil
}

// openNewFile opens a log file named for the current second. A file of that
// name that is already full, or that another instance is writing, is passed
// over for one with a numeric suffix. So is any where there are no locks to
// tell: two instances with one log would remove it from under each other. And
// so is any for a logger that looks after its own logs only, which one that was
// there before is not.
func (l *RotatingLogger) openNewFile() (*os.File, int64, error) {
	base := l.prefix + "_" + l.now().Format(timestampLayout)
	for suffix := 0; suffix <= maxSuffix; suffix++ {
		path := filepath.Join(l.dir, fileName(base, suffix))
		const flags = os.O_CREATE | os.O_WRONLY | os.O_APPEND
		f, err := l.open(path, flags|os.O_EXCL, fileMode)
		existed := errors.Is(err, os.ErrExist)
		if existed && l.ownOnly {
			continue
		}
		if existed {
			f, err = l.open(path, flags, fileMode)
		}
		if err != nil {
			return nil, 0, fmt.Errorf("failed to open log file: %w", err)
		}
		// Until it was claimed another instance could remove it.
		free, certain := claim(f)
		if !free || existed && !certain || !isAt(f, path) {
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
// opened the current one stays in use until a later attempt succeeds.
func (l *RotatingLogger) rotate() {
	if l.currentSize < l.maxSize || l.now().Before(l.rotateAt) {
		return
	}

	f, size, err := l.openNewFile()
	if err != nil {
		if l.rotateAt.IsZero() {
			l.logf("cannot rotate, still writing to %s: %v", l.currentFile.Name(), err)
		}
		l.rotateAt = l.now().Add(rotateRetryInterval)
		return
	}
	if !l.rotateAt.IsZero() {
		l.logf("rotated after earlier failures, now writing to %s", f.Name())
		l.rotateAt = time.Time{}
	}
	if err := l.closeBackup(); err != nil {
		l.logf("%v", err)
	}
	l.currentFile, l.currentSize, l.torn = f, size, false
	// Only now, with the new file open: a rotation that failed must not
	// have cost a backup.
	l.pruneBackups()
}

// closeBackup closes the current file and remembers it as one this logger wrote.
func (l *RotatingLogger) closeBackup() error {
	path := l.currentFile.Name()
	written, err := l.currentFile.Stat()
	if err := errors.Join(err, l.currentFile.Close()); err != nil {
		return err
	}
	// It is looked at again because a network filesystem may settle on the
	// time it was written only now. If it was moved away it is nobody's.
	closed, err := os.Lstat(path)
	if err != nil {
		return ignoreGone(err)
	}
	if os.SameFile(closed, written) && closed.Size() == written.Size() {
		l.wrote[path] = closed
	}
	return nil
}

// WriteEvent writes an event to the log file. An error means that its line is
// not in the log, or not all of it.
func (l *RotatingLogger) WriteEvent(e *event.S3Event) error {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.currentFile == nil {
		return os.ErrClosed
	}
	l.rotate()
	err := l.write(l.formatEvent(e))
	if err == nil && l.pruneDue {
		l.pruneBackups()
	}
	return err
}

// write appends one record in a single call. If the last one was cut short,
// by a full disk say, this one starts on a line of its own.
func (l *RotatingLogger) write(record string) error {
	if l.torn {
		record = "\n" + record
	}
	n, err := l.currentFile.WriteString(record)
	l.currentSize += int64(n)
	l.torn = err != nil && (n > 0 || l.torn)
	return err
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
	// The full path, bucket included. Of the query string it has only S3's
	// own parameters: see event.S3Event.Path.
	key := e.Path
	if e.Range != "" {
		key += " [" + e.Range + "]"
	}
	return fmt.Sprintf(logLineFormat,
		e.Timestamp.Format("2006-01-02 15:04:05.000"),
		column(e.ClientName()),
		string(e.Operation),
		status,
		column(e.Method),
		column(e.Bucket),
		column(e.Endpoint),
		e.DisplayBytes(),
		fmt.Sprintf("%.2f", e.LatencyMs),
		event.Printable(key),
	)
}

// column returns s as a value between two others. The key, which is last, can
// have a "|" in it.
func column(s string) string {
	return strings.ReplaceAll(event.Printable(s), "|", `\x7c`)
}

// heading is what a log begins with.
var heading = fmt.Sprintf(logLineFormat,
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
) + strings.Repeat("-", 170) + "\n"

// WriteHeader writes a header line to the log. One that was begun by a run in
// the same second, which was killed, has it already.
func (l *RotatingLogger) WriteHeader() error {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.currentFile == nil {
		return os.ErrClosed
	}
	if l.currentSize > 0 {
		return nil
	}
	return l.write(heading)
}

// Close closes the logger. A log without a request in it is removed, unless the
// name now leads to another file.
func (l *RotatingLogger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.currentFile == nil {
		return nil
	}
	var removed error
	path := l.currentFile.Name()
	info, err := l.currentFile.Stat()
	if err == nil && hasNoRequest(path, info.Size()) && isAt(l.currentFile, path) {
		// While the claim on it lasts.
		removed = ignoreGone(os.Remove(path))
	}
	err = errors.Join(removed, l.currentFile.Close())
	l.currentFile = nil
	return err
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
