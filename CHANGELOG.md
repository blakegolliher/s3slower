# Changelog

## Unreleased

### Added

- **Stripped Go binaries are traced.** HTTPS requests from Go programs such as `mc`, `rclone`, `s5cmd` and `warp` no longer need a symbol table. S3Slower finds `crypto/tls.(*Conn).Read` and `Write` through the function table the Go runtime keeps in every binary, checks the code it found before placing a probe, and attaches all of a binary's probes or none. Needs a binary built with Go 1.17 or later for x86-64.
- **A warning when a Go program cannot be traced.** A program that uses `crypto/tls` and has to be left alone gets one line that says why. It used to be skipped without a word unless `--debug` was on.
- **`event_buffer_kb` / `--event-buffer-kb`** sets the size of the kernel event buffer: 16 to 16384 KiB per CPU, rounded up to a power of two. It is read at startup; changing it in the file while running prints a notice that a restart is needed. See "Event buffer" in the README.
- **A warning when requests are being lost.** The first time the kernel event buffer overflows, S3Slower prints one line naming the setting to raise. Until now a loss showed only in `s3slower_events_dropped_total`.

### Changed

- **The default event buffer is 512 KiB per CPU, up from 64.** It uses the size times the number of CPUs in memory that cannot be swapped: 16 MiB on a 32-CPU host, where it used 2 MiB. Set `event_buffer_kb` lower on hosts with many CPUs and little memory to spare.
- **S3Slower exits with an error when it cannot load its eBPF programs**, and says to run as root when that is the cause. It used to carry on with a mock tracer that reported nothing.
- **A reload of `min_latency_ms` reaches the running tracer.** The filter runs in the kernel and is now updated there. A `--min-latency` given on the command line is kept when the file is reloaded for some other setting.
- Errors are printed once, and a failure after the flags have parsed no longer prints the flag list.

### Fixed

- **Uploads that use `Expect: 100-continue`** (botocore sends it) were reported when the interim `100 Continue` arrived, before the body had been sent. They are now reported on the final response, so the latency covers the upload.
- **Tracing could stop after enough abandoned requests.** A request whose response was never read (a timeout, a killed client) stayed in a kernel map for good, and a full map refused every new request. Those maps now discard their oldest entries.
- **A panic on shutdown.** The event reader could still be using a buffer that stopping the tracer had already released. Stopping the tracer, the pipeline or the config watcher twice is also safe now.
- **Requests are paired with responses by connection, not by thread.** The C TLS libraries were followed by thread, which mixes up a thread that drives several connections (an event loop) and misses a connection shared by several threads. In Go, a read is now followed by goroutine, since a goroutine often resumes on a different thread.
- Only the bytes captured for a request are parsed. Bytes left over from an earlier, longer request could follow a short one.
- The plain-HTTP probes no longer fall back to the syscall wrapper functions, where they attached without error and then read the wrong arguments.

### Removed

- `screen.max_url_length`. It was read from the config file and never applied. A file that still has the key loads as before.
- Dead code: the hand-written x86 instruction decoder (replaced by `golang.org/x/arch`), unused constructors and accessors, and compiled Python files that had been committed.

### Known issues

- A Go program that is not one of the known S3 tools gets its probes when it starts, so its first request or two can be missed.
- Go programs built with Go 1.16 or earlier are not traced (a warning says so). Binaries from Go 1.17 and Go 1.24 to 1.27 have been tested; those from Go 1.18 to 1.23 have not.
- Only HTTP/1.1 is parsed.
- Saving the config file can make S3Slower read it while it is momentarily empty, apply the defaults, and then apply the real contents a moment later. `TestConfigWatcher_ReloadOnChange` and `TestConfigWatcher_TargetsReload` fail now and then for the same reason (about 1 run in 40).
- `Prometheus server error: http: Server closed` is sometimes printed on a clean shutdown.

## 2.0.0

- The default Prometheus label set changed: `hostname` is removed, and `bucket` and `endpoint` are opt-in through `metrics.labels`. Dashboards that used `hostname` should use the scrape-injected `instance` label.
- Added `s3slower_events_dropped_total`.
