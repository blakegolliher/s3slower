package logger

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/s3slower/s3slower/internal/event"
)

// TestNewRotatingLogger tests creating a new logger.
func TestNewRotatingLogger(t *testing.T) {
	t.Run("creates_logger_with_defaults", func(t *testing.T) {
		tmpDir := t.TempDir()
		cfg := Config{
			Dir:        tmpDir,
			Prefix:     "test",
			MaxSizeMB:  1,
			MaxBackups: 3,
		}

		logger, err := NewRotatingLogger(cfg)
		require.NoError(t, err)
		require.NotNil(t, logger)
		defer logger.Close()

		assert.Equal(t, tmpDir, logger.dir)
		assert.Equal(t, "test", logger.prefix)
		assert.Equal(t, int64(1*1024*1024), logger.maxSize)
		assert.Equal(t, 3, logger.maxBackups)
	})

	t.Run("creates_directory_if_not_exists", func(t *testing.T) {
		tmpDir := t.TempDir()
		newDir := filepath.Join(tmpDir, "logs", "nested")

		cfg := Config{
			Dir:        newDir,
			Prefix:     "test",
			MaxSizeMB:  1,
			MaxBackups: 3,
		}

		logger, err := NewRotatingLogger(cfg)
		require.NoError(t, err)
		defer logger.Close()

		// Directory should exist
		info, err := os.Stat(newDir)
		require.NoError(t, err)
		assert.True(t, info.IsDir())
	})

	t.Run("uses_defaults_for_zero_values", func(t *testing.T) {
		tmpDir := t.TempDir()
		cfg := Config{
			Dir: tmpDir,
		}

		logger, err := NewRotatingLogger(cfg)
		require.NoError(t, err)
		defer logger.Close()

		assert.Equal(t, "s3slower", logger.prefix)
		assert.Equal(t, int64(100*1024*1024), logger.maxSize)
		assert.Equal(t, 5, logger.maxBackups)
	})

	t.Run("fails_on_invalid_directory", func(t *testing.T) {
		file := filepath.Join(t.TempDir(), "file")
		require.NoError(t, os.WriteFile(file, nil, 0o600))

		_, err := NewRotatingLogger(Config{Dir: filepath.Join(file, "logs")})
		assert.ErrorIs(t, err, syscall.ENOTDIR)
	})
}

// TestWriteEvent tests writing events to the log.
func TestWriteEvent(t *testing.T) {
	t.Run("writes_event_to_file", func(t *testing.T) {
		tmpDir := t.TempDir()
		cfg := Config{
			Dir:        tmpDir,
			Prefix:     "test",
			MaxSizeMB:  1,
			MaxBackups: 3,
		}

		logger, err := NewRotatingLogger(cfg)
		require.NoError(t, err)
		defer logger.Close()

		evt := &event.S3Event{
			Timestamp:    time.Now(),
			ClientType:   "boto3",
			Method:       "GET",
			Operation:    "GET_OBJECT_RANGE",
			StatusCode:   206,
			Bucket:       "my-bucket",
			Endpoint:     "s3.amazonaws.com",
			ResponseSize: 1024,
			LatencyMs:    45.5,
			Path:         "/my-bucket/data/file.json",
			Range:        "bytes=0-1023",
		}

		err = logger.WriteEvent(evt)
		require.NoError(t, err)

		// Sync and check file
		logger.Sync()

		// Find log file
		matches, err := filepath.Glob(filepath.Join(tmpDir, "test_*.log"))
		require.NoError(t, err)
		require.Len(t, matches, 1)

		content, err := os.ReadFile(matches[0])
		require.NoError(t, err)

		assert.Contains(t, string(content), "GET")
		assert.Contains(t, string(content), "my-bucket")
		assert.Contains(t, string(content), "s3.amazonaws.com")
		assert.Contains(t, string(content), "1024")
		assert.Contains(t, string(content), "45.5")
		assert.Contains(t, string(content), "/my-bucket/data/file.json [bytes=0-1023]")
		assert.Contains(t, string(content), "GET_OBJECT_RANGE")
		assert.Contains(t, string(content), "206")
		assert.Contains(t, string(content), "boto3")
	})

	t.Run("writes_multiple_events", func(t *testing.T) {
		tmpDir := t.TempDir()
		cfg := Config{
			Dir:        tmpDir,
			Prefix:     "test",
			MaxSizeMB:  1,
			MaxBackups: 3,
		}

		logger, err := NewRotatingLogger(cfg)
		require.NoError(t, err)
		defer logger.Close()

		for i := 0; i < 10; i++ {
			evt := &event.S3Event{
				Timestamp:    time.Now(),
				Method:       "PUT",
				Bucket:       "bucket",
				ResponseSize: uint64(i * 100),
				LatencyMs:    float64(i) * 10.0,
				Path:         "/bucket/key",
			}
			err = logger.WriteEvent(evt)
			require.NoError(t, err)
		}

		logger.Sync()

		matches, err := filepath.Glob(filepath.Join(tmpDir, "test_*.log"))
		require.NoError(t, err)
		require.Len(t, matches, 1)

		content, err := os.ReadFile(matches[0])
		require.NoError(t, err)

		// Should have 10 lines
		lines := 0
		for _, c := range content {
			if c == '\n' {
				lines++
			}
		}
		assert.Equal(t, 10, lines)
	})
}

// TestWriteHeader tests writing the header.
func TestWriteHeader(t *testing.T) {
	tmpDir := t.TempDir()
	cfg := Config{
		Dir:        tmpDir,
		Prefix:     "test",
		MaxSizeMB:  1,
		MaxBackups: 3,
	}

	logger, err := NewRotatingLogger(cfg)
	require.NoError(t, err)
	defer logger.Close()

	err = logger.WriteHeader()
	require.NoError(t, err)

	logger.Sync()

	matches, err := filepath.Glob(filepath.Join(tmpDir, "test_*.log"))
	require.NoError(t, err)
	require.Len(t, matches, 1)

	content, err := os.ReadFile(matches[0])
	require.NoError(t, err)

	assert.Contains(t, string(content), "TIMESTAMP")
	assert.Contains(t, string(content), "METHOD")
	assert.Contains(t, string(content), "OPERATION")
	assert.Contains(t, string(content), "STAT")
	assert.Contains(t, string(content), "BUCKET")
	assert.Contains(t, string(content), "ENDPOINT")
	assert.Contains(t, string(content), "BYTES")
	assert.Contains(t, string(content), "LATENCY_MS")
	assert.Contains(t, string(content), "KEY")
	assert.Contains(t, string(content), "---")
}

// TestLogRotation tests log rotation by size.
func TestLogRotation(t *testing.T) {
	t.Run("rotates_when_size_exceeded", func(t *testing.T) {
		tmpDir := t.TempDir()
		cfg := Config{
			Dir:        tmpDir,
			Prefix:     "test",
			MaxSizeMB:  0, // Will use default, but we'll override maxSize
			MaxBackups: 3,
		}

		logger, err := NewRotatingLogger(cfg)
		require.NoError(t, err)
		defer logger.Close()

		clock := time.Now()
		logger.now = func() time.Time { clock = clock.Add(time.Second); return clock }

		// Override max size to a very small value for testing
		// Each log line is ~130 bytes
		logger.maxSize = 100

		// Write first event to exceed maxSize
		evt := &event.S3Event{
			Timestamp:    time.Now(),
			Method:       "GET",
			Bucket:       "bucket-name-that-is-long",
			Endpoint:     "s3.us-west-2.amazonaws.com",
			ResponseSize: 1024,
			LatencyMs:    100.0,
			Path:         "/bucket-name/some/very/long/path/to/file.json",
		}
		err = logger.WriteEvent(evt)
		require.NoError(t, err)

		// Write second event - this triggers rotation
		evt.Timestamp = time.Now()
		err = logger.WriteEvent(evt)
		require.NoError(t, err)

		logger.Sync()

		// Should have multiple log files
		matches, err := filepath.Glob(filepath.Join(tmpDir, "test_*.log"))
		require.NoError(t, err)
		assert.GreaterOrEqual(t, len(matches), 2, "should have rotated at least once")
	})

	t.Run("cleans_up_old_logs", func(t *testing.T) {
		tmpDir := t.TempDir()
		cfg := Config{
			Dir:        tmpDir,
			Prefix:     "test",
			MaxSizeMB:  1,
			MaxBackups: 2, // Keep only 2 backups
		}

		logger, err := NewRotatingLogger(cfg)
		require.NoError(t, err)
		defer logger.Close()

		clock := time.Now()
		logger.now = func() time.Time { clock = clock.Add(time.Second); return clock }

		// Override max size to trigger rotation on each write
		logger.maxSize = 100

		for i := 0; i < 4; i++ {
			evt := &event.S3Event{
				Timestamp:    time.Now(),
				Method:       "GET",
				Bucket:       "bucket",
				ResponseSize: 1024,
				LatencyMs:    100.0,
				Path:         "/bucket/file.json",
			}
			require.NoError(t, logger.WriteEvent(evt))
		}

		logger.Sync()

		// The active file and maxBackups closed ones.
		matches, err := filepath.Glob(filepath.Join(tmpDir, "test_*.log"))
		require.NoError(t, err)
		assert.Len(t, matches, 3, "should keep only maxBackups logs")
	})
}

// TestClose tests closing the logger.
func TestClose(t *testing.T) {
	tmpDir := t.TempDir()
	cfg := Config{
		Dir:        tmpDir,
		Prefix:     "test",
		MaxSizeMB:  1,
		MaxBackups: 3,
	}

	logger, err := NewRotatingLogger(cfg)
	require.NoError(t, err)

	// Write something
	evt := &event.S3Event{
		Timestamp: time.Now(),
		Method:    "GET",
		Bucket:    "bucket",
		Path:      "/bucket/key",
	}
	_ = logger.WriteEvent(evt)

	// Close should not error
	err = logger.Close()
	assert.NoError(t, err)

	// Double close should also not error
	err = logger.Close()
	assert.NoError(t, err)
}

// TestSync tests syncing the logger.
func TestSync(t *testing.T) {
	tmpDir := t.TempDir()
	cfg := Config{
		Dir:        tmpDir,
		Prefix:     "test",
		MaxSizeMB:  1,
		MaxBackups: 3,
	}

	logger, err := NewRotatingLogger(cfg)
	require.NoError(t, err)
	defer logger.Close()

	evt := &event.S3Event{
		Timestamp: time.Now(),
		Method:    "GET",
		Bucket:    "bucket",
		Path:      "/bucket/key",
	}
	_ = logger.WriteEvent(evt)

	err = logger.Sync()
	assert.NoError(t, err)
}

// TestLogKeepsLongNamesWhole: a bucket, endpoint or process name longer
// than its column is written in full, and a short one is still padded.
func TestLogKeepsLongNamesWhole(t *testing.T) {
	const (
		bucket   = "a-bucket-name-that-is-as-long-as-s3-allows-63-characters-000063"
		endpoint = "s3-fips.dualstack.ap-southeast-2.amazonaws.com"
	)
	long := event.NewS3Event()
	long.ParseFromRaw([]byte("GET /key HTTP/1.1\r\nHost: "+bucket+"."+endpoint+"\r\n\r\n"), nil)
	long.ClientType = "AwsEventLoop 12"
	long.StatusCode = 200
	short := event.NewS3Event()
	short.ParseFromRaw([]byte("GET /key HTTP/1.1\r\nHost: b.s3.us-east-2.amazonaws.com\r\n\r\n"), nil)
	short.ClientType = "curl"
	short.StatusCode = 200

	dir := t.TempDir()
	logger, err := NewRotatingLogger(Config{Dir: dir, Prefix: "s3slower"})
	require.NoError(t, err)
	require.NoError(t, logger.WriteEvent(long))
	require.NoError(t, logger.WriteEvent(short))
	require.NoError(t, logger.Close())

	files, err := filepath.Glob(filepath.Join(dir, "s3slower_*.log"))
	require.NoError(t, err)
	require.Len(t, files, 1)
	content, err := os.ReadFile(files[0])
	require.NoError(t, err)

	assert.Contains(t, string(content), "| AwsEventLoop 12 |")
	assert.Contains(t, string(content), "| "+bucket+" | "+endpoint+" |")
	assert.Contains(t, string(content), "| curl       |")
	assert.Contains(t, string(content), "| b                                        | s3.us-east-2.amazonaws.com     |")
}

// TestConcurrentWrites tests thread safety of the logger.
func TestConcurrentWrites(t *testing.T) {
	tmpDir := t.TempDir()
	cfg := Config{
		Dir:        tmpDir,
		Prefix:     "test",
		MaxSizeMB:  1,
		MaxBackups: 3,
	}

	logger, err := NewRotatingLogger(cfg)
	require.NoError(t, err)
	defer logger.Close()

	// Write from multiple goroutines
	done := make(chan bool, 10)
	for i := 0; i < 10; i++ {
		go func(id int) {
			for j := 0; j < 100; j++ {
				evt := &event.S3Event{
					Timestamp:    time.Now(),
					Method:       "GET",
					Bucket:       "bucket",
					ResponseSize: uint64(id * 100),
					LatencyMs:    float64(j),
					Path:         "/bucket/key",
				}
				_ = logger.WriteEvent(evt)
			}
			done <- true
		}(i)
	}

	// Wait for all goroutines
	for i := 0; i < 10; i++ {
		<-done
	}

	logger.Sync()

	// Should have written all events without panic
	matches, err := filepath.Glob(filepath.Join(tmpDir, "test_*.log"))
	require.NoError(t, err)
	assert.GreaterOrEqual(t, len(matches), 1)
}

// BenchmarkWriteEvent benchmarks event writing.
func BenchmarkWriteEvent(b *testing.B) {
	tmpDir := b.TempDir()
	cfg := Config{
		Dir:        tmpDir,
		Prefix:     "bench",
		MaxSizeMB:  100,
		MaxBackups: 1,
	}

	logger, _ := NewRotatingLogger(cfg)
	defer logger.Close()

	evt := &event.S3Event{
		Timestamp:    time.Now(),
		Method:       "GET",
		Bucket:       "my-bucket",
		Endpoint:     "s3.amazonaws.com",
		ResponseSize: 1024,
		LatencyMs:    45.5,
		Path:         "/my-bucket/data/file.json",
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = logger.WriteEvent(evt)
	}
}

// The log names every user's buckets and keys, so only the owner and
// group may read it.
func TestLogIsNotReadableByEveryone(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "logs")

	logger, err := NewRotatingLogger(Config{Dir: dir, Prefix: "s3slower"})
	require.NoError(t, err)
	defer logger.Close()

	info, err := os.Stat(dir)
	require.NoError(t, err)
	assert.Zero(t, info.Mode().Perm()&0o027, "directory mode %o", info.Mode().Perm())

	files, err := filepath.Glob(filepath.Join(dir, "s3slower_*.log"))
	require.NoError(t, err)
	require.Len(t, files, 1)
	info, err = os.Stat(files[0])
	require.NoError(t, err)
	assert.Zero(t, info.Mode().Perm()&0o137, "file mode %o", info.Mode().Perm())
	assert.NotZero(t, info.Mode().Perm()&0o600)
}

// A directory that was there already is not the logger's to change.
func TestExistingLogDirectoryKeepsItsMode(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0o755))

	logger, err := NewRotatingLogger(Config{Dir: dir, Prefix: "s3slower"})
	require.NoError(t, err)
	defer logger.Close()

	info, err := os.Stat(dir)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o755), info.Mode().Perm())
}

// Logs of earlier versions were readable by everyone and may hold
// presigned URLs. Starting up takes them away from everyone else, and
// touches nothing that is not this logger's.
func TestOldLogsAreRestrictedAtStartup(t *testing.T) {
	dir := t.TempDir()
	outside := t.TempDir()
	write := func(path string, mode os.FileMode) string {
		require.NoError(t, os.WriteFile(path, []byte("old\n"), 0o600))
		require.NoError(t, os.Chmod(path, mode))
		return path
	}
	open := write(filepath.Join(dir, "s3slower_2025-01-01_00-00-00.log"), 0o644)
	groupWritable := write(filepath.Join(dir, "s3slower_2025-01-02_00-00-00.log"), 0o664)
	private := write(filepath.Join(dir, "s3slower_2025-01-03_00-00-00.log"), 0o600)
	readOnly := write(filepath.Join(dir, "s3slower_2025-01-04_00-00-00.log"), 0o444)
	otherPrefix := write(filepath.Join(dir, "other_2025-01-01_00-00-00.log"), 0o644)
	notALog := write(filepath.Join(dir, "s3slower_notes.txt"), 0o644)
	linked := write(filepath.Join(outside, "target"), 0o644)
	require.NoError(t, os.Symlink(linked, filepath.Join(dir, "s3slower_link.log")))

	logger, err := NewRotatingLogger(Config{Dir: dir, Prefix: "s3slower"})
	require.NoError(t, err)
	defer logger.Close()

	mode := func(path string) os.FileMode {
		info, err := os.Stat(path)
		require.NoError(t, err)
		return info.Mode().Perm()
	}
	assert.Equal(t, os.FileMode(0o640), mode(open))
	assert.Equal(t, os.FileMode(0o640), mode(groupWritable))
	assert.Equal(t, os.FileMode(0o600), mode(private), "permissions are only taken away")
	assert.Equal(t, os.FileMode(0o440), mode(readOnly), "permissions are only taken away")
	assert.Equal(t, os.FileMode(0o644), mode(otherPrefix), "another program's log")
	assert.Equal(t, os.FileMode(0o644), mode(notALog))
	assert.Equal(t, os.FileMode(0o644), mode(linked), "a link is not followed out of the directory")
}

// The log line of a presigned request has the key and nothing of the
// signature. The event is parsed from the request the way the tracer does.
func TestLogLineOfAPresignedRequest(t *testing.T) {
	const signature = "fe5f80f77d5fa3beca038a248ff027d0445342fe2855ddc963176630326f1024"
	request := "GET /mybucket/dir/key.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256" +
		"&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20260101%2Fus-east-1%2Fs3%2Faws4_request" +
		"&X-Amz-Date=20260101T000000Z&X-Amz-Expires=600&X-Amz-SignedHeaders=host" +
		"&X-Amz-Security-Token=FwoGZXIvYXdzEXAMPLE&X-Amz-Signature=" + signature + " HTTP/1.1\r\n" +
		"Host: s3.example.com\r\n\r\n"
	e := event.NewS3Event()
	e.ParseFromRaw([]byte(request), nil)
	e.StatusCode = 200

	dir := t.TempDir()
	logger, err := NewRotatingLogger(Config{Dir: dir, Prefix: "s3slower"})
	require.NoError(t, err)
	require.NoError(t, logger.WriteEvent(e))
	require.NoError(t, logger.Close())

	files, err := filepath.Glob(filepath.Join(dir, "s3slower_*.log"))
	require.NoError(t, err)
	require.Len(t, files, 1)
	content, err := os.ReadFile(files[0])
	require.NoError(t, err)

	assert.Contains(t, string(content), "| /mybucket/dir/key.txt\n")
	for _, secret := range []string{signature, "AKIAIOSFODNN7EXAMPLE", "FwoGZXIvYXdzEXAMPLE", "X-Amz-", "?"} {
		assert.NotContains(t, string(content), secret)
	}
}

// One request is one line of the log, whatever it says.
func TestOneLinePerEvent(t *testing.T) {
	l, err := NewRotatingLogger(Config{Dir: t.TempDir()})
	require.NoError(t, err)
	defer l.Close()
	line := l.formatEvent(&event.S3Event{
		Comm: "a\nb", Method: "GET\t\x1b", Bucket: "b\nc", Endpoint: "h\x1b[2J", Path: "/b/k\r\nx\xff", Range: "bytes=0-1\n",
	})
	assert.Equal(t, 1, strings.Count(line, "\n"))
	assert.True(t, strings.HasSuffix(line, "| /b/k\\r\\nx\\xff [bytes=0-1\\n]\n"), line)
	assert.NotContains(t, line, "\x1b")
}

// The columns are split at "|", so one within a value would be one more.
func TestValuesDoNotAddColumns(t *testing.T) {
	l := &RotatingLogger{}
	line := l.formatEvent(&event.S3Event{
		ClientType: "a|b", Method: "GET", Operation: "GET_OBJECT", Bucket: "c | d", Endpoint: "h|", Path: "/c | d/k|1",
	})
	columns := strings.SplitN(line, " | ", 10)
	require.Len(t, columns, 10)
	assert.Equal(t, `a\x7cb`, strings.TrimSpace(columns[1]))
	assert.Equal(t, `c \x7c d`, strings.TrimSpace(columns[5]))
	assert.Equal(t, `h\x7c`, strings.TrimSpace(columns[6]))
	assert.Equal(t, "/c | d/k|1\n", columns[9], "the last column is all that is left, and as it is")
}
