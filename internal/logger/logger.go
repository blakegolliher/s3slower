// Package logger provides rotating file logging for s3slower.
package logger

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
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
}

// Config holds logger configuration.
type Config struct {
	Dir        string // Log directory
	Prefix     string // Log file basename prefix
	MaxSizeMB  int    // Max size in MB before rotation
	MaxBackups int    // Number of old logs to keep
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

	l := &RotatingLogger{
		dir:        cfg.Dir,
		prefix:     cfg.Prefix,
		maxSize:    int64(cfg.MaxSizeMB) * 1024 * 1024,
		maxBackups: cfg.MaxBackups,
	}
	l.restrictOldLogs()

	// Open initial log file
	if err := l.openNewFile(); err != nil {
		return nil, err
	}

	return l, nil
}

// openNewFile opens a new log file with a timestamp-based name. If a
// same-second restart collides with an existing file that would already
// exceed maxSize, a numeric suffix is appended so writes never resume
// in an already-oversized file.
func (l *RotatingLogger) openNewFile() error {
	timestamp := time.Now().Format("2006-01-02_15-04-05")
	basename := fmt.Sprintf("%s_%s", l.prefix, timestamp)

	for suffix := 0; suffix < 1000; suffix++ {
		name := basename + ".log"
		if suffix > 0 {
			name = fmt.Sprintf("%s.%d.log", basename, suffix)
		}
		path := filepath.Join(l.dir, name)

		f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, fileMode)
		if err != nil {
			return fmt.Errorf("failed to open log file: %w", err)
		}
		info, err := f.Stat()
		if err != nil {
			f.Close()
			return fmt.Errorf("failed to stat log file: %w", err)
		}

		if info.Size() >= l.maxSize {
			f.Close()
			continue
		}

		l.currentFile = f
		l.currentSize = info.Size()
		return nil
	}
	return fmt.Errorf("failed to open log file: exhausted suffixes for %s", basename)
}

// restrictOldLogs takes the logs an earlier version left in the directory
// away from everyone but their owner and group. Those are the files that
// may hold presigned URLs. Only permissions are removed, never added, and
// only from this logger's own files.
func (l *RotatingLogger) restrictOldLogs() {
	matches, err := filepath.Glob(filepath.Join(l.dir, l.prefix+"_*.log"))
	if err != nil {
		return
	}
	for _, path := range matches {
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		if mode := info.Mode().Perm(); mode&^fileMode != 0 {
			os.Chmod(path, mode&fileMode)
		}
	}
}

// rotate rotates the log file if needed.
func (l *RotatingLogger) rotate() error {
	if l.currentSize < l.maxSize {
		return nil
	}

	// Close current file
	if l.currentFile != nil {
		l.currentFile.Close()
	}

	// Clean up old backups
	l.cleanupOldLogs()

	// Open new file
	return l.openNewFile()
}

// cleanupOldLogs removes old log files beyond maxBackups.
func (l *RotatingLogger) cleanupOldLogs() {
	pattern := filepath.Join(l.dir, l.prefix+"_*.log")
	matches, err := filepath.Glob(pattern)
	if err != nil {
		return
	}

	if len(matches) <= l.maxBackups {
		return
	}

	// Sort by modification time (oldest first)
	sort.Slice(matches, func(i, j int) bool {
		infoI, _ := os.Stat(matches[i])
		infoJ, _ := os.Stat(matches[j])
		if infoI == nil || infoJ == nil {
			return false
		}
		return infoI.ModTime().Before(infoJ.ModTime())
	})

	// Remove oldest files
	toRemove := len(matches) - l.maxBackups
	for i := 0; i < toRemove; i++ {
		os.Remove(matches[i])
	}
}

// WriteEvent writes an event to the log file.
func (l *RotatingLogger) WriteEvent(e *event.S3Event) error {
	l.mu.Lock()
	defer l.mu.Unlock()

	// Check for rotation
	if err := l.rotate(); err != nil {
		return err
	}

	// Format log line with full details
	line := l.formatEvent(e)

	n, err := l.currentFile.WriteString(line)
	if err != nil {
		return err
	}

	l.currentSize += int64(n)
	return nil
}

// logLineFormat is shared by the header and event lines so they align.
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
		truncateLog(proc, 10),
		string(e.Operation),
		status,
		e.Method,
		truncateLog(e.Bucket, 40),
		truncateLog(e.Endpoint, 30),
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

// truncateLog truncates a string for log output.
func truncateLog(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}
