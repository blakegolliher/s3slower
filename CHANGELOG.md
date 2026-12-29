# Changelog

## Unreleased

### Security

- **A build from source with an older Go now gets Go 1.26.12.** `go.mod` named 1.24.7, whose standard library has 32 known vulnerabilities in code that S3Slower can reach, most of them in HTTP, TLS and certificates. The packages of 3.0.0 were built with 1.26.12 and do not have them.
- **`cilium/ebpf`, which loads the BPF programs, is 0.22 instead of 0.20.** This fixes [GO-2026-6238](https://pkg.go.dev/vuln/GO-2026-6238), an integer overflow in how it reads BTF, the kernel's description of its types. S3Slower does not read the kernel's, only that of its own programs.

### Changed

- Building takes Go 1.25 or later, which `cilium/ebpf` 0.22 requires. It was 1.24.
- `tid` in the JSON output is the thread that sent the request, as `comm` is its name. It was the thread that read the response, which can be another.
- With `--debug`, only the requests that are reported are printed. Those of processes that `--watch` leaves out were there as well, with bucket and endpoint.

### Fixed

- **The latency and the size of a response that came in several reads could be wrong.** If the first read had less than 16 bytes, the latency was the time until a later one, and `--min-latency` let the request through although it was faster. If the first read had the status line but not `Content-Length`, the size was 0. The latency is now always the time until the first byte, and a request is reported when all headers of the response are there. The body is not waited for.
- **A request could have the status of something else, or none.** This took a client that looks at a response before it takes it (`MSG_PEEK`) or that reads it into several buffers of which the first is small, or a header with a value like `HTTP/1.1 200 OK` that a read ended in front of. An object that looks like a response could then be taken for one.
- **The size of a response to a Go program over HTTPS could be 0** if the deadline of a read passed while the headers were coming, and the program went on reading.
- **A request could have the response of an earlier connection**, over plain HTTP, if a program closed a connection while a thread was reading from it and the next connection got its file descriptor. And if the response to a request came just as its connection was closed, it could be reported twice.
- **A request could be reported as the upload before it, or part of an upload as a request.** How much of an upload was sent decides which of the two comes next on a connection. It is now what the writes took, not what they were given, which differs if a client writes without waiting (or, in Go over HTTPS, when a write needs a larger stack); it takes in heads of more than 2 KB, or in several writes; and an upload that is refused before all of it was sent is followed to its end.
- The size of an upload is now known if its headers are longer than 2 KB.
- **The size of a response was 0 if its `Content-Length` came after the first 768 bytes of the headers**, as it does from many servers for an object with much metadata.
- With `--debug`, a request that took the place of one whose answer was not seen is named, as its status and latency may be of that one. This is so of clients that send a request before they have the answer to the last on the same connection (HTTP pipelining), which s3slower does not support.
- About 1 in 50,000 requests of Go programs that had just started was missed, or reported without its status or size: the kernel was moving the memory it is in at that moment. s3slower now looks again.
- The size of a response in chunks counted what frames them: 5 bytes for one without a body. It is that of the payload that arrives with the head.
- **An upload could be reported as the request that its content looks like.** This took an upload with more than 2 KB of headers whose content begins like an HTTP request. The operation, the bucket and the key were then those in the content.
- **`pid: 0.5` in the config file had every process traced.** The fraction was cut off, and 0 is every process. The settings that are whole numbers now refuse a fraction, with their name and line, at the start and when the file is read again.
- **`--watch ""` reported every process**, as with a variable that is not set. S3Slower does not start now if there is no name in it.
- **A process that ran another program kept its old name for up to 30 seconds**, in the output, in the metrics and for `--watch`. It has the new one with its first request now. Only where S3Slower is not told of program starts, as with `--mode http`, can requests of its other threads have the old name for a second more.
- **S3Slower did not end if a pipe had taken the place of its config or targets file.** It waited for somebody to write to it. Only regular files are read again now.
- `targets:` with nothing after it, as while the file is being edited, removed all targets. Only `targets: []` does now.
- **The logger could delete a log or a file that was not its own.** `s3slower run` without a config file could continue a log of the service that had just been closed, and removed it later. And a file that was given the name of a log that had been moved away was removed in its place.
- The `top` view could still draw once more after S3Slower had given up on a terminal that was stuck.
- Built with Go 1.27, S3Slower gave up on a Go program for good if it could not be read once.
- The README and the warning said that there are at most 10,000 sets of labels in the metrics. That is the limit for clients, buckets and endpoints. The operations and the labels of targets are kept past it.
- The README did not say that a response is missed if a thread was already waiting for it when another thread sent the request.

## 3.0.0

### Added

- **The metrics can be served on several addresses.** `prom_exporter_host` in the config file takes a list as well as one address (`["127.0.0.1", "10.0.0.5"]`), and `--host` takes addresses separated by commas. All use `prom_exporter_port`. One address, as before, needs no change. See "Where the metrics are served" in the README.
- **`--output none`** prints no requests, for the log and the metrics alone.
- **A setting in the config file that S3Slower does not know is named in a warning**, with its line. A misspelled one had no effect, and nothing said so.

### Changed

- **A config file without a `prometheus` section no longer turns the metrics endpoint on.** Any config file did, one with nothing but `debug: true` in it too, and served the metrics on port 9000 of every interface. *If you run `s3slower run --config FILE` without `--prometheus`, scrape its metrics, and FILE has no `prometheus` section, add `--prometheus` or this section:*

  ```yaml
  prometheus:
    prom_exporter_port: 9000
  ```

  Nothing changes for the packaged service, which is started with `--prometheus` and whose config file has the section, nor for `prom_exporter_port: 0`, which keeps the endpoint off unless there is `--prometheus`.
- **S3Slower does not start if it cannot serve the metrics it was asked for.** When the port was taken (9000 is also MinIO's default) it printed one line and went on tracing with no metrics endpoint, which looks the same from outside as a host with no S3 traffic. It now stops at start, before any probe is attached, with the address and the settings to change. Under the packaged unit systemd tries again every 10 seconds, and leaves the service stopped after five starts.

- **The service no longer prints each request to the journal.** They were there a second time: the request log in `/var/log/s3slower/` has them, and only root can read it. The journal keeps what S3Slower says about itself. The settings under `screen:` in the config file do nothing for the service now. *If you read requests with `journalctl -u s3slower`, or collect them from the journal, read the request log, or take `--output none` out of the service's command; see "Request log" in the README.*
- **Linux 5.6 or later is required.** The README said 4.4, but S3Slower has needed 5.5 for a while and does not load on less.
- Some of what S3Slower prints to the journal reads differently. If something looks for the texts: `Starting Prometheus server on` is now `Prometheus metrics on`, `failed to create logger` is `no request log will be written`, and `failed to create config watcher` is `not used until it has been corrected`, with the file.
- Every system call on the host takes about 4 ns longer while S3Slower runs, and a `close` 30 ns, for responses to be seen however many threads wait for them and for a closed connection to be forgotten. See "What it costs" in the README.

### Fixed

- **Rotating the request log could delete another program's files.** Every file named `s3slower_*.log` in the log directory counted as an old log, so an `s3slower_notes.log` there had its permissions changed at start and was removed once enough logs had been written. Only files whose whole name is one S3Slower gives (`<prefix>_<date>_<time>.log`, with or without a number) are touched now, and links and directories never are. A file that another running S3Slower is writing is left alone as well.
- **A log that could not be rotated lost requests and backups.** The oldest log was deleted before the new one was opened, and if that failed the lines went nowhere. The new file is opened first now; until that works, lines go to the current one.
- `max_backups` is kept to after a start as well as when a log is rotated. Each start makes a new file, so a host where S3Slower was restarted often kept one per start. A log without a request in it is not kept, and does not count, so a service that fails to start again and again, or is restarted on a host without S3 traffic, does not replace its logs. On a filesystem without file locks, where one S3Slower cannot tell whether another is using a log, such a log is left where it is. `s3slower attach`, and any S3Slower that runs beside another with the same log directory and prefix, removes only logs it wrote itself.
- **`s3slower run` and `s3slower attach` without a config file removed the service's logs.** They write to the same directory, and kept five of all the logs in it whatever the service had been told to keep. Now they remove only logs of their own.
- A size of the log that is none is refused: `--log-max-size` has to be 1 to 1048576, and `file.max_size_mb` and `file.max_backups` must not be negative. Some had it begin a new log with every line, and some turned into the default.
- `--port` and `--host` without `--prometheus` do nothing, and S3Slower says so.
- A targets file that could not be used was called a config file. Messages about either name the file, once.
- The `top` view shows the 30 busiest clients and how many more there are. It had a row for each, so that with many of them only the last could be seen.
- **An output that could not be written failed without a word.** With a full disk the request log had a gap and nothing said so. A failure of the request log or the terminal output is now reported once, and again when it works, with the number of requests missing from it; the other outputs carry on. If the only output fails, S3Slower ends with an error, and an error on closing the log is in the exit status. These requests are not counted in `s3slower_events_dropped_total`, which is for requests lost before any output.
- The `top` view could draw once more while S3Slower was shutting down.
- **S3Slower did not end while its output was stuck.** With the terminal stopped (Ctrl-S), or a pipe that nobody read, one request to print was enough: neither Ctrl-C nor `SIGTERM` ended it. After one of them it ends within a minute now, and a second one, more than half a second later, ends it at once. The exit status is 1 if it did not end in order. The systemd unit gives it 90 seconds.
- **Reloading the targets file could hang S3Slower, and did not reach running processes.** The first target with `prom_labels` to arrive by a reload stopped it for good if a process matched. A process that was running already kept the labels of the rule it had first matched, also after the rule was changed or removed. All processes are checked again on a reload now, and one whose PID was given to another process does not pass its labels on. Rules made from `--watch` are no longer dropped by a reload.
- **Saving a config file could reset every setting for a moment.** Many programs empty a file and then write it, and an empty file was taken for one with no settings. A file is read once it has been left alone for a quarter of a second, and one that is empty or does not parse is reported and leaves the settings as they were. Write `{}` or `targets: []` to clear a file deliberately.
- **Some changes to the config and targets files went unnoticed.** S3Slower watched for events in the directory of each file, so it did not see a change behind a symbolic link (every Kubernetes ConfigMap is one), a directory that was replaced, or a file on a network filesystem that was changed on another host, and it did not say if a directory could not be watched. It looks at the files themselves now, four times a second.
- **A targets file with a mistake in it at start turned off reloading**, of the config file too, until a restart. Both files are watched now, and it is used once it has been corrected.
- **`--debug` was lost at the first reload of the config file.** Like `--min-latency` it now stays until `debug` itself is edited, and an edit also reaches the tracing pipeline's messages. A `prom_labels` key that is new in a reload is reported as needing a restart.
- **The `top` view hid slow requests on a busy host.** Past 20,000 requests a second for one operation or client, the rest were counted but their latencies were not looked at, and P99 and MAX were those of the first 20,000. MAX is exact now at any rate. P50 and P99 are shown as `-`, with a note, when there were too many requests to tell.
- P50 and P99 in the `top` view were one rank too high: 51 and 100 for the latencies 1 to 100, not 50 and 99.
- When the terminal held up the `top` view, the requests of several seconds were shown as those of one.
- **A line break in a key made two lines of one request.** A listing prefix, process name or header with control characters in it went to the terminal and the request log as it was, and could also change the terminal's state. They are written as `\n`, `\x1b` and so on in the table, `simple` and `top` outputs, the log, and messages that name a process or program. In JSON, which has escapes of its own, that now also goes for the 8-bit control characters (U+007F to U+009F). A `|` in one of the log's columns is written as `\x7c`, so that a line always has the same number of them; the key, which is last, is as it was.
- Long names are cut between characters, not within one. A `max_url_length` of 1 to 3 cuts to that length; it did not cut at all.
- **`prom_exporter_host: "0.0.0.0"` was served over IPv6 as well.** It is every interface over IPv4 only now, as the config file says; `"::"`, the default, is both.
- **An empty or malformed metrics address opened the metrics to every interface.** `--host ""`, `prom_exporter_host:` with nothing after it, `[]` and the like fell back to the default. They are errors, as are a bracket without its counterpart and an address with a port in it. Leaving the setting out still selects the default.
- **S3Slower went on without the metrics if serving them failed later.** It ends with the reason now, as it does if it cannot serve them at start. Stopping it in the moment between taking the port and serving on it could leave the port open.
- **`--output table` did nothing if the config file had `table_format: false`.** A flag that is given goes over the file, for this one as for the others.
- Words after the flags are refused. `s3slower run aws` ran as if the `aws` were not there, where `--watch aws` was meant.
- `s3slower version` prints to standard output, as `--version` does, not to standard error.
- **A process filter that did not work traced every process instead.** `--pid 4294967296` is 0 in 32 bits, which stands for all, and a negative `pid` in the config file was ignored. Both are refused now, as are a negative `min_latency_ms`, a `--min-latency` too large to count in microseconds, and a port that is none. If the kernel does not take the process filter or the minimum latency at start, S3Slower stops before it attaches a probe.
- **A new `min_latency_ms` was announced whether or not it was in force.** If the kernel does not take it, there is a warning, the old one stays in use everywhere, and saving the file again tries again.
- **Three things could end S3Slower at the first request they applied to.** A response with a negative `Content-Length`; a process whose name the kernel had cut within a multi-byte character; and a target with a `prom_labels` key named `le`, which Prometheus uses for histogram buckets. `le` is now ignored with a warning like the other reserved names, text that is not UTF-8, or has control characters in it, is exported with escapes such as `\x1b`, and labels are checked at start.
- **Byte counts included bytes that were never sent.** A `304 Not Modified` was counted with the size of the object it saved downloading, because such a response may carry the object's `Content-Length`. Responses that have no body (to `HEAD`, and 1xx, 204 and 304) now count as 0. So does a response whose head was not captured whole and gave no length: its header bytes used to pass for payload.
- **A length or status cut off by the capture limit was taken for a whole one**, `Content-Length: 12` for what was 1234 and status 20 for 200. Only complete header lines are read now, and only three-digit status codes from 100 to 599. A malformed length, or two that disagree, count as no length.
- A client that sends the head of an upload in several writes had the first of them counted as the object's size.
- **Requests were taken for S3 because of what was in their body.** Only the request line and the headers are looked at now.
- **Keys that begin with a slash, and requests that name their operation, were misreported.** `DELETE /bucket//` deletes the object `/` and was shown as `DELETE_BUCKET`. `PUT /bucket?x-id=CreateBucket`, as newer SDKs send it, was shown as `BUCKET_CONFIG`.
- **A Go program could go untraced for as long as it ran.** That was so if it was started in the moment between S3Slower's look through the processes and its being told of new ones, if the kernel had no room for the notice that it was started, or if its probes could not be attached at the first attempt, for want of memory say. S3Slower asks for the notices first now, looks through the processes again when some were lost and every 30 seconds, and tries a program again for some four minutes. Without any notices it looks every 5 seconds, where it used to look only once. Missed starts are reported apart from dropped requests.
- **A program file could end S3Slower, or keep it busy.** S3Slower looks into every Go program that is started, whoever starts it. One with a certain flag on its function table ended S3Slower; a table made for the purpose had it read a thousand times the table's size, or put a probe on every byte of a function. Such a file is now one line of warning, and none takes longer to read than its tables are long.
- **Half of a library's probes could stay on after the other half had failed.** They go on together or not at all, and what is on other libraries stays. If no probe for responses can be attached S3Slower says so and stops, where it ran without ever showing a request.
- **`libssl.so.3` was also found in `libssl.so.30`**, and a library that was listed first and had been removed since hid the one that is there. Library names are matched whole, and entries that lead nowhere are passed over.
- **Over plain HTTP, clients that send a request with `writev` or `sendmsg` were not seen at all.** Requests were read from `write` and `sendto` only. The AWS SDK for Rust sends each request as a vector, headers then body, so none of its requests were reported: 0 of 12 in the new runtime test, 12 of 12 now. `writev` and `sendmsg` are read as well, and responses from `readv` and `recvmsg`. Of a vector the first buffer is read, which is where a client puts the request's head. Over HTTPS nothing changes.
- **Over plain HTTP, requests were missed on a host where many threads wait for input.** The kernel followed only so many calls of `read` at a time, for the whole host (twice as many as there are CPUs), and a thread that waits is in the middle of one. With more of them than that no request was reported at all, and nothing said so. Responses are read at the kernel's tracepoints now, which have no such limit. 32-bit programs, which the tracepoints leave out, are followed as before, apart from the others. Where there are no tracepoints, as in a container without `/sys/kernel/tracing`, S3Slower goes about it the old way and says so at start.
- **S3Slower slowed down every read on a busy host.** The same limit made all threads that read, from files too, take turns: with 32 processes reading at once on a host with 128 CPUs, a small read took 30 µs while S3Slower ran. It takes 0.15 µs now, and 0.08 without S3Slower.
- **Uploads were lost, or reported wrongly, if an interim response did not come in a read of its own of at most 128 bytes.** When `100 Continue` and a short final response (`204`, or a `200` with few headers) arrived together the upload was not reported at all, and a `103 Early Hints` of more than 128 bytes was taken for the final response. Where one response ends and the next begins is found in the bytes now, however the reads cut them. A request whose response began in bytes that were not seen is still reported without a status, and `--debug` says so.
- **Requests for a machine's own services were taken for S3.** An unsigned request to an IP address is reported if it looks like one of S3's operations, for storage of one's own. That took in what every program on a cloud machine asks the instance metadata service for, credentials included, and Azure's agent. Link-local, loopback and such addresses are left out now. Signed requests are reported wherever they go.
- **A request through an HTTP proxy was reported with the bucket `http:`.** Such a request has the whole URL where others have the path.
- **A presigned URL that was too long to capture was reported with a bucket that could be wrong**, and without an endpoint. It is not reported now, as the README says.
- **The metrics could grow without a limit.** Every name of a client is a time series, and anybody can start a program under any name: 100,000 of them took 300 MB of memory, and each scrape was 220 MB. There are 10,000 sets of labels at most now. Clients that are new after that, and buckets and endpoints if those labels are on, are counted as `other`, and S3Slower says so once. No more than ten scrapes are answered at a time.
- **The first error, and the first dropped event, did not show as an increase**, because their counters began with them. `s3slower_request_errors_total` is there at 0 from the first request of its kind, and `s3slower_events_dropped_total` from the start.
- **The body of an upload could take the place of the upload.** A write that began with `HEADER`, `POSTER` or a whole request line was taken for a new request on the same connection, so the upload was reported as something else, from the middle of it. A method must be complete and followed by a target now, and what is written before all of the upload's `Content-Length` has been sent is part of it. That does not help uploads whose length is not known: chunked ones, and those with more than 2 KB of headers before it. An upload that is given up is forgotten when its connection is closed.
- **Requests could be mixed up on a kernel that interrupts one process for another at any point.** Linux 7.4 does unless told not to, and earlier ones from 6.0 on with `preempt=full`. What was known of a request was put together in memory that all processes on a CPU shared, so one could be reported with the client, key or status of another. With 32 busy HTTPS clients on 4 CPUs that was so for 25 to 65 in 100,000 requests; now it is for none of 25 million. Since Linux 6.13 the kernel treats part of the programs' own memory the same way, which can crash it. That was seen once with a development version of S3Slower, and never with 2.3.0, though 2.3.0 is open to it as well. S3Slower keeps out of that memory now, and a test sees to it.
- **A response could be read from the wrong place** after a system call whose return S3Slower did not see, or one it does not follow, such as `preadv2`: what had been noted for one call was used for the next one of the same thread.
- A request that is still waiting for its response is forgotten when its connection is closed. A file or a pipe that was given the connection's number could be taken to have answered it.
- Two TLS connections of a process whose handles were 4 GiB apart in memory, or a multiple of that, were taken for one, and so were a TLS connection and a file with the same number.
- **On a host with two versions of OpenSSL, only one was traced.** S3Slower looked for `libssl.so.3` first and probed the first version it found. Fedora 45 builds curl, Python and wget against OpenSSL 4 and Node.js against OpenSSL 3, so there boto3 and curl went unseen over HTTPS (0 of 12 and 0 of 3 in the runtime test) while Node.js was traced. Every installed version is probed now, `libssl.so.4` included; `--library` still names one library and no other.
- A sample from the kernel that cannot be read is counted, as `s3slower_events_dropped_total{reason="malformed"}`, where it was passed over without a word. An error of the kernel's buffer that repeats is printed once a minute, not ten times a second.
- Changing `metrics.labels` or `s3_endpoints` in the config file of a running S3Slower had no effect and was not mentioned. As for the other settings of that kind, it now says that a restart is needed.
- Stopping S3Slower printed `Prometheus server error: http: Server closed`.
- **`make install` installed a service that could not start.** The unit ran `/usr/bin/s3slower`, the program was put in `/usr/local/bin`, and the unit's working directory was not made. The unit now names the place the program is in (`PREFIX`, `/usr/local` unless set), and `DESTDIR` is there for a staged install. Installing again no longer replaces `/etc/s3slower/s3slower.yaml`, and `make uninstall` leaves it and the logs. A path that cannot be written into these files is refused, and so is one with a `make` variable in it, such as `PREFIX='$(HOME)/s3slower'`; what the shell expands is fine. The packages were not affected.

### Documentation

- **Node.js from a distribution's package is traced over HTTPS.** The README said Node.js never is. That holds for the builds from nodejs.org, NodeSource and nvm, which carry their own OpenSSL; the `nodejs` packages of Debian 12 and 13, Ubuntu 24.04, Fedora 45, AlmaLinux 10 and Amazon Linux 2023 are built against the system's, and all twelve requests of the runtime test are reported from each.
- **Install the RPM with `dnf install ./s3slower-*.rpm`.** The README said `rpm -ivh`, which RPM 6 refuses for an unsigned package (seen on Fedora 45): `does not verify: no signature`. `dnf` installs it and says that it skipped the check. The packages are still not signed.

### Tests

- **Runtime tests** in [`validation_test/runtimes/`](validation_test/runtimes/README.md): the same twelve S3 requests from the AWS SDKs for Java, JavaScript (Node.js) and Rust and from boto3, and presigned GETs from curl, wget and a Go program, over HTTP and HTTPS against an S3 server the test starts locally, with what each client did held against what S3Slower reported. `run.sh --host` tests on the host; `run.sh --images default` installs the package in Debian, Ubuntu, Fedora, AlmaLinux and Amazon Linux containers and tests there with each distribution's own Python, Java, Node.js, curl and wget. No credentials are needed.
- **`make test-kernels`** runs the tests of the BPF programs on nine kernels from 5.6 to 7.4, in virtual machines. It takes Docker and KVM. A kernel that refuses one of the programs keeps S3Slower from starting, and until now that was only known of the kernel at hand.
- `validation_test/run_validation.sh` and `s3_test_workload.sh` have no default endpoint any more: set `S3_ENDPOINT`. The default was an address that exists only in the lab the tests were first written in.

## 2.3.0

### Security

- **Presigned URLs were written to a log that every local user could read.** The request log held each request's whole query string, which for a presigned URL includes its signature, access key ID and session token, and the files were created readable by everyone (mode 0644, in a 0755 directory). Whoever read a line could repeat that request until the URL expired. Now:
  - Of a query string only S3's own parameters are kept (prefix, part number, upload ID, version ID and the like). This is done where the request is parsed, so it holds for the log, for `--output json` and `simple`, and for the journal.
  - Log files are created with mode 0640, and the log directory with 0750, by S3Slower and by the package.
  - Logs left by earlier versions are made unreadable to other users when S3Slower starts. The signatures already in them stay there: **delete the old files in `/var/log/s3slower/` if presigned URLs used on the host could still be valid.**

### Fixed

- **Requests with the bucket in the hostname were misreported**, which is how AWS SDKs address AWS. `PUT /report.csv` to `my-bucket.s3.us-east-1.amazonaws.com` was reported as `CREATE_BUCKET` on a bucket named `report.csv`; a GET of the same key as `LIST_OBJECTS`, a DELETE as `DELETE_BUCKET`; and `/logs/2026/app.log` as an object in bucket `logs`. The bucket is now taken from the hostname for AWS's S3 endpoints and for the ones listed in `s3_endpoints`.
- **Presigned requests about a bucket were reported as `BUCKET_CONFIG`.** The parameters that sign a URL were taken for a request for one of the bucket's settings, so a presigned listing of a bucket, and a presigned create or delete of one, got that name. What signs a request no longer has a say in what it is.
- **Calls to other AWS services were reported as S3.** DynamoDB, STS, Lambda and the rest sign their requests the way S3 does, and showed up as `UNKNOWN` or as object operations on made-up buckets. Requests to an AWS hostname that is not an S3 endpoint are now left out. The names of load balancers, EC2 instances and endpoint services under AWS's domain are not taken for AWS services: an S3 server of your own behind one is reported as before.
- **Unsigned requests to AWS S3 were not reported**, for example `aws s3 cp --no-sign-request` from a public bucket. A request to a hostname known to be an S3 endpoint is now reported whether or not it is signed.
- `LIST_BUCKETS` on an endpoint reached by name was reported with the first part of the hostname as its bucket and the rest as its endpoint.
- **A GET of a key that ends in `/` was reported as `LIST_OBJECTS`.** Such keys are common: they are what "folders" made in a console or by a Hadoop client are. Only a GET of the bucket itself is a listing by its path; a GET of `dir/` is now `GET_OBJECT`.
- **The request log cut long names short**: the endpoint at 30 characters (`s3.dualstack.us-east-2.amazona`, and by one character every plain endpoint of a region with a name as long as `ap-southeast-2`), the bucket at 40 and the process at 10. They are now written whole, and shorter ones are padded as before.
- **Transfers by the AWS Common Runtime (CRT) were not traced unless the AWS CLI v2 installer had put it there.** The copy that pip or a distribution package installs, beside or inside Python's `awscrt` package and often named for the interpreter (`_awscrt.cpython-39-x86_64-linux-gnu.so`), was not found, so the AWS CLI and Boto3 were invisible whenever they used their CRT transfer client. It is now found in the host's Python package directories too.

### Added

- **`s3_endpoints` / `--s3-endpoints`** names S3 endpoints of your own that clients also reach as `<bucket>.<endpoint>`. AWS's hostnames need no entry. See "Bucket in the hostname" in the README.

### Changed

- **The path of a request is always shown as `/bucket/key`**, in the log and in `--output json` and `simple`, also when the bucket was in the hostname, and with only S3's own query parameters.
- **A request for `/` on a hostname that is neither AWS's nor listed** is still taken to have its bucket in the hostname, unless it can be `LIST_BUCKETS`. Its operation is now the bucket's: `HEAD /` is `HEAD_BUCKET` (was `HEAD_OBJECT`), `PUT /` is `CREATE_BUCKET` (was `PUT_OBJECT`), `DELETE /` is `DELETE_BUCKET`, and `GET /?uploads` is `MPU_LIST` (was `LIST_BUCKETS`).
- The package creates `/var/log/s3slower` with mode 0750 (was 0755).
- **New operation `OBJECT_CONFIG`** for requests about an object's settings and not its data: its tags, ACL, retention, legal hold, attributes or torrent, and requests to restore it. They were counted as `GET_OBJECT`, `PUT_OBJECT` or `DELETE_OBJECT` (a restore as `UNKNOWN`), which mixed requests that move no object data into those operations' latencies and counts. A dashboard with a fixed list of operations needs the new name; `BUCKET_CONFIG` is unchanged.

### Known issues

- An endpoint of your own that carries the bucket in the hostname has to be listed in `s3_endpoints`. Nothing in a request says where the endpoint's name starts, so without the entry it is read as path-style and misreported as described above.
- Only AWS's hostnames are built in. Other providers that put the bucket in the hostname need an entry in `s3_endpoints`.
- Against AWS itself the regional, dual-stack, FIPS, accelerate, global (`s3.amazonaws.com`) and older `s3-<region>` hostnames were tested, with the bucket in the hostname and in the path. Access point, directory bucket and interface endpoint (PrivateLink) hostnames, and those of the regions outside the commercial ones, are recognised by their form and covered by unit tests only, which hold every hostname the AWS SDK for Python builds for them.
- **A request whose request line and `Host` header do not fit in the first 2048 bytes is not reported**, and not counted as dropped. That takes a very long key, or a presigned URL with a long session token and a long key. Against AWS, requests for a 400-character non-ASCII key (a 2.4 kB request line) were all missing; presigned URLs made with temporary credentials and a 700-character key (1.7 kB) were reported.
- **Java and Node.js are not traced over HTTPS**: both do their own TLS. The README said every S3 client was; it now has a table of what is traced. Over plain HTTP both are traced, and Node alone can be traced by pointing `--mode openssl --library` at its binary.
- The AWS Common Runtime is traced from one copy: the AWS CLI v2 installer's or else the first in the host's Python package directories. A copy in a virtualenv, a container image or a Java program is not.

## 2.2.0

### Added

- **Go programs are traced wherever they are, with nothing to configure.** S3Slower reads a program through the process running it (`/proc/<pid>/exe`) and no longer by its path. That reaches Go programs under `/home` and `/tmp`, which the packaged service cannot see; in directories only their owner may enter; inside containers; and ones deleted since they were started. None of these were traced by the service before, and nothing said so.
- **A warning when a program cannot be read.** A Go program that S3Slower is not allowed to read cannot be traced. The first such program is reported, with the capability that is missing; the rest are listed with `--debug`.

### Changed

- **The systemd unit grants `CAP_DAC_READ_SEARCH`**, for reading programs that are not readable by everyone. The sandbox settings (`ProtectHome`, `PrivateTmp`, `ProtectSystem`) are unchanged. The package installs the unit as a config file: one you have edited is kept on upgrade, and needs the capability added to `AmbientCapabilities` and `CapabilityBoundingSet` by hand. Without it everything else still works.
- **Go programs in containers are now traced**, so their TLS reads and writes pass through S3Slower's probes like those of any other Go program on the host.
- **Probes are removed from Go programs that are gone.** A program that is still at its path keeps its probes. One that is not (deleted, replaced, in a container, or in a directory the service cannot see) keeps them while a process is running it and loses them 30 to 60 seconds after the last one exits. It gets them back when it is started again.

### Fixed

- **A deleted Go program's disk space was held until S3Slower was restarted**, because its probes were never removed.
- **A Go program replaced at the same path was not traced again until S3Slower was restarted.** Programs were remembered by path, so the new file was taken for the old one. They are now told apart by the file itself, and one rewritten in place has its old probes removed.
- The list of programs already examined is bounded. It used to grow with every new program run on the host.

### Known issues

- A program that uses a copy of OpenSSL, GnuTLS or NSS other than the host's own (most container images, conda environments) is not traced over HTTPS. Only Go programs are found through their process.
- A program on an overlay filesystem is identified by its inode number, size and modification time, without the device. Two different Go programs that agree on all three, on different filesystems under two overlays, would be taken for one and the second not traced.
- Not tested with container storage other than overlay, nor on hosts with many containers. A container's storage stays in use for up to 60 seconds after it exits; a storage driver that cannot remove storage in use could fail to remove the container in that time.
- `bpftool perf list` shows the probes of Go programs under `/proc/self/fd/N`, not under the program's path. `s3slower run --debug` names each program as its probes are attached and removed.

## 2.1.0

Everything since 2.0.0. The October work was merged on GitHub as pull requests #4 to #8; the December work was done in the internal repository and is combined with it here.

### Added

- **Stripped Go binaries are traced.** HTTPS requests from Go programs such as `mc`, `rclone`, `s5cmd` and `warp` no longer need a symbol table. S3Slower finds `crypto/tls.(*Conn).Read` and `Write` through the function table the Go runtime keeps in every binary, checks the code it found before placing a probe, and attaches all of a binary's probes or none. Needs a binary built with Go 1.17 or later for x86-64.
- **A warning when a Go program cannot be traced.** A program that uses `crypto/tls` and has to be left alone gets one line that says why.
- **`perf_buffer_kb` / `--perf-buffer-kb`** sets the size of the kernel perf buffer: 16 to 16384 KiB per CPU, rounded up to a power of two. The command-line flag overrides the config file. It is read at startup; changing it in the file while running prints a notice that a restart is needed. See "Perf buffer" in the README.
- **A warning when requests are being lost.** The first time the kernel perf buffer overflows, S3Slower prints one line naming the setting to raise. A loss used to show only in `s3slower_events_dropped_total`.
- **New operations:** `GET_OBJECT_RANGE`, `COPY_OBJECT`, `DELETE_OBJECTS`, `LIST_BUCKETS`, `MPU_LIST`, `MPU_LIST_PARTS` and `BUCKET_CONFIG`.
- **`--output top`**, a per-operation and per-client summary redrawn every second.
- The table output has `PROC` and `STAT` columns and shows the byte range of ranged reads.
- `s3slower_response_status_total` has an `s3_operation` label.
- A rebuilt Grafana dashboard, generated by `make dashboard`, and a demo kit in `demo/`.

### Changed

- **The default perf buffer is 512 KiB per CPU, up from 64.** It uses the size times the number of CPUs in memory that cannot be swapped: 16 MiB on a 32-CPU host, where it used 2 MiB. Set `perf_buffer_kb` lower on hosts with many CPUs and little memory to spare.
- **S3Slower exits with an error when it cannot load its eBPF programs**, and says to run as root when that is the cause. It used to carry on with a mock tracer that reported nothing.
- **A reload of `min_latency_ms` reaches the running tracer.** The filter runs in the kernel and is now updated there. A `--min-latency` given on the command line is kept when the file is reloaded for some other setting.
- **`--watch` filters the output** to the named processes or client labels.
- The `comm` label is the name of a recognized tool (`awscli`, `boto3`, ...), or else the process name. It was the thread name, which multiplied the series.
- Byte counters count payload bytes only and no longer wrap at 4 GiB.
- The latency histogram has buckets from 0.25 ms to 60 s.
- 2 KB of each request's head is captured, up from 1 KB: STS session tokens pushed `Content-Length` past the old limit.
- Errors are printed once, and a failure after the flags have parsed no longer prints the flag list.

### Fixed

- **Uploads that use `Expect: 100-continue`** (botocore sends it) were reported when the interim `100 Continue` arrived, before the body had been sent. They are now reported on the final response, so the latency covers the upload. A final status that the client reads one byte at a time is recovered as well.
- **Tracing stopped after about 75 minutes of a workload with many short-lived clients.** State left by threads that exited inside a read, and by requests whose response was never read, filled the kernel maps, and a full map refused every new request. The maps now discard their oldest entries, and a thread's read state is removed when it exits.
- **Requests are paired with responses by connection, not by thread.** OpenSSL, GnuTLS, NSS and s2n requests were followed by thread, which mixes up a thread that drives several connections: `curl` with 16 parallel connections had about 100 of 400 requests reported, most of them without a status. Go reads are followed by goroutine, since a goroutine often resumes on another thread; Go clients had lost about half of their uploads.
- **Non-blocking clients** (`curl`, elbencho): a `recvfrom` that returned `EAGAIN` was read as a 4 GiB response and completed the request early.
- **A local server's responses were recorded as requests.** Tracking now starts only on an HTTP request method.
- **A panic on shutdown**, and a shutdown that hung when a process started at the same moment. Stopping the tracer, the pipeline or the config watcher twice is safe.
- **The plain-HTTP probes no longer fall back to the syscall wrapper functions**, where they attached without error and then read the wrong arguments.
- Only the bytes captured for a request are parsed. Bytes left over from an earlier, longer request could follow a short one.
- `screen.max_url_length` is applied. It was read from the config file and ignored.
- A panic when a target's `prom_label` had the name of a built-in label.

### Removed

- Compiled Python files that had been committed.

### Known issues

- A Go program that is not one of the known S3 tools gets its probes when it starts, so its first request or two can be missed.
- Go programs built with Go 1.16 or earlier are not traced (a warning says so). Binaries from Go 1.17 and Go 1.24 to 1.27 have been tested; those from Go 1.18 to 1.23 have not.
- Only HTTP/1.1 is parsed.
- A response without `Content-Length` (chunked: list results and error bodies on some servers) has only the body bytes that arrived together with its headers counted. Over HTTPS that is usually none, so its size is reported as 0.
- Saving the config file can make S3Slower read it while it is momentarily empty, apply the defaults, and then apply the real contents a moment later. `TestConfigWatcher_ReloadOnChange` and `TestConfigWatcher_TargetsReload` fail now and then for the same reason (about 1 run in 40).
- `Prometheus server error: http: Server closed` is sometimes printed on a clean shutdown.

## 2.0.0

- The default Prometheus label set changed: `hostname` is removed, and `bucket` and `endpoint` are opt-in through `metrics.labels`. Dashboards that used `hostname` should use the scrape-injected `instance` label.
- Added `s3slower_events_dropped_total`.
