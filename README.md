# S3Slower

**See exactly how slow your S3 traffic is — from any client, without changing a single line of code.**

S3Slower is an eBPF-based tracer that measures the latency of every S3 request leaving a Linux host. It hooks into the kernel and TLS libraries to time HTTP request/response pairs as they happen, so you get accurate per-request timing whether the traffic comes from the AWS CLI, Boto3, `s3cmd`, `mc`, `elbencho`, Go clients, or another client whose TLS it can hook ([which clients](#which-clients-are-traced)).

## Why S3Slower

- **Zero client instrumentation.** No SDK wrappers, no proxies, no code changes. Attach it to a host and it starts measuring.
- **Works with most S3 clients as they are.** It hooks the host's OpenSSL, GnuTLS and NSS, the AWS Common Runtime's s2n-tls and Go's native `crypto/tls`, which covers the AWS CLI, Boto3, curl, `s3cmd` and the Go tools. Java does its own TLS and is seen over plain HTTP only; for Node.js it depends on whose build it is: see [which clients are traced](#which-clients-are-traced).
- **Real request latency, not synthetic probes.** You see what your actual workload experiences, bucket by bucket, operation by operation.
- **Low-cardinality Prometheus metrics by default.** Ships production-safe labels out of the box, with opt-in bucket/endpoint dimensions when you want them.
- **Runs as a systemd service.** Install the RPM, start the service, scrape the metrics endpoint. That's the whole deployment.

## Deploy

**1. Install the package.** It puts the config in `/etc/s3slower/` and enables the systemd unit at boot. The service runs as root, which eBPF needs.

```bash
sudo dnf install ./s3slower-*.rpm      # RHEL, Rocky, AlmaLinux, Fedora, Amazon Linux
sudo dpkg -i s3slower_*.deb            # Debian, Ubuntu
sudo systemctl start s3slower
```

The packages are not signed. `dnf` installs a file it is given all the same and says that it skipped the check; plain `rpm -i` refuses an unsigned package where RPM is version 6, as on Fedora 45, unless it is told `--nosignature`.

**2. Verify it's running.**

```bash
sudo systemctl status s3slower
sudo journalctl -u s3slower                      # what it does, and any trouble it has
sudo sh -c 'tail -f /var/log/s3slower/*.log'     # the requests
```

**3. Scrape the metrics endpoint.**

```bash
curl -s http://localhost:9000/metrics | grep s3slower
```

That's it. S3Slower is now tracing S3 requests on the host and exposing metrics on port 9000. Until the first request, `s3slower_events_dropped_total` is all there is.

## Configure

Edit `/etc/s3slower/s3slower.yaml`. `min_latency_ms` and `debug` are hot-reloaded on save; everything else needs `sudo systemctl restart s3slower`. A file that is empty or does not parse is reported and leaves the running settings as they were; to go back to the defaults, write `{}` in it.

```yaml
min_latency_ms: 0             # Only capture requests slower than this
perf_buffer_kb: 512           # Kernel perf buffer per CPU, in KiB (see below)
# s3_endpoints:               # Your own endpoints that carry the bucket in the
#   - s3.example.com          # hostname (see below); AWS needs none
prometheus:
  prom_exporter_host: "::"    # Address(es) to serve the metrics on (see below)
  prom_exporter_port: 9000
file:
  samples_path: /var/log/s3slower/s3slower.log   # Directory, and what the logs' names begin with
  max_backups: 5              # Old logs to keep
  max_size_mb: 100            # Size at which a new log is begun
```

s3slower prints a warning at start about a setting it does not know, such as a misspelled one.

### Perf buffer

The kernel passes each request to S3Slower through a buffer, one per CPU. If a burst of requests fills a buffer before S3Slower reads it, the requests that do not fit are not reported. S3Slower prints a warning the first time that happens, and `s3slower_events_dropped_total{reason="perf_lost"}` counts every one.

`perf_buffer_kb` (or `--perf-buffer-kb`) sets the size of each buffer: 16 to 16384 KiB, rounded up to a power of two. The default, 512, holds about 180 requests per CPU.

- **Raise it** (1024, 2048) if you see the warning. Hosts with few CPUs that are busy with the workload itself are the ones that need it.
- **Lower it** (128, 256) on hosts with many CPUs and little memory to spare.

The memory is taken at startup and cannot be swapped out: the size times the number of CPUs.

| CPUs | 128 KiB | 512 KiB (default) | 1024 KiB |
|------|---------|-------------------|----------|
| 4    | 0.5 MiB | 2 MiB  | 4 MiB   |
| 32   | 4 MiB   | 16 MiB | 32 MiB  |
| 128  | 16 MiB  | 64 MiB | 128 MiB |

If requests are still lost at a large size, S3Slower is not getting enough CPU to keep up with the request rate, and a bigger buffer only delays the loss. Set `min_latency_ms` so that only slow requests are captured: that filter runs in the kernel, so the fast ones never reach the buffer.

### Bucket in the hostname

An S3 client names the bucket in the path (`https://endpoint/bucket/key`, path-style) or in the hostname (`https://bucket.endpoint/key`, virtual-hosted style). S3Slower reports both the same way: the bucket, the endpoint without the bucket, and the path as `/bucket/key`.

- **AWS needs no setup.** Its S3 hostnames are recognised with the bucket in either place: regional, dual-stack, FIPS, accelerate, access points, directory buckets and interface endpoints (PrivateLink), in the commercial, GovCloud, China, European Sovereign Cloud and isolated regions. Calls to other AWS services (DynamoDB, STS, ...) are signed the same way as S3's and are left out. A load balancer or an EC2 instance of your own that is reached by its AWS name (`….elb.amazonaws.com`, `….compute.amazonaws.com`) is treated like any other hostname.
- **An endpoint of your own is read as path-style** unless you list it. Path-style is what the AWS CLI and boto3 send to an endpoint given by URL. Other SDKs put the bucket in the hostname when the endpoint has a wildcard DNS record. If clients reach yours that way, name it:

```yaml
s3_endpoints:
  - s3.example.com        # also matches <bucket>.s3.example.com
```

`--s3-endpoints s3.example.com` does the same on the command line. The same goes for other providers whose hostnames carry the bucket. A request to a listed endpoint is taken for S3 even if it is not signed.

Without the entry there is no telling where the endpoint's name starts, and a request to `photos.s3.example.com` for `/2024/a.jpg` is reported as bucket `2024` on endpoint `photos.s3.example.com`; one for a top-level key, `/a.jpg`, as an operation on a bucket of that name.

### Where the metrics are served

`prom_exporter_host` is the address the exporter listens on, or several, and `prom_exporter_port` the port for all of them. The metrics are at `http://<host>:<port>/metrics`, without authentication, so listen only where they may be read:

```yaml
prometheus:
  prom_exporter_host: "::"                        # every interface, IPv4 and IPv6 (the default)
# prom_exporter_host: "127.0.0.1"                 # this host only
# prom_exporter_host: ["127.0.0.1", "10.0.0.5"]   # this host, and the interface with that address
  prom_exporter_port: 9000
```

An interface is named by its address. `"::"` already covers IPv4, so do not list `"0.0.0.0"` beside it. On the command line the same is `--host 127.0.0.1,10.0.0.5 --port 9000`.

If an address or the port cannot be had, s3slower says which and does not start; under systemd it tries again every 10 seconds, five times in all, and the reason is in `journalctl -u s3slower`. After that it stays stopped until you start it; within the next ten minutes that takes a `systemctl reset-failed s3slower` first. Port 9000 is also MinIO's default: on a host that runs MinIO, give one of the two another port.

### Request log

Besides the metrics, S3Slower writes one line per request to `/var/log/s3slower/` (`--no-log` turns it off). Each log has the time it was begun in its name, `s3slower_<date>_<time>.log`. `file.samples_path` gives the directory and what the names begin with: with `/data/requests.log`, or `/data/requests`, they are `/data/requests_<date>_<time>.log`.

The log names the buckets and keys of every user's requests on the host, so its files are created for root and root's group only (mode 0640), and so is the directory when S3Slower or the package creates it (0750). The service does not print the requests, so they are not in the journal. To have them there too, take `--output none` out of its command with `sudo systemctl edit s3slower`, and restart it:

```ini
[Service]
ExecStart=
ExecStart=/usr/bin/s3slower run --prometheus --config /etc/s3slower/s3slower.yaml
```

After `make install` the program is `/usr/local/bin/s3slower`.

Of a request's query string, the log and every other output keep only S3's own parameters: the listed prefix, the part number, the upload and version IDs and the like. Everything else is dropped, which includes all that a presigned URL adds: its signature, access key ID and session token.

Versions up to 2.2.0 wrote the whole query string to a log every local user could read. On its first start a newer version takes the old files away from other users; it cannot take the signatures out of them. Delete those files if presigned URLs that were used on the host could still be valid.

## Prometheus Metrics

| Metric | Type | Description |
|--------|------|-------------|
| `s3slower_requests_total` | Counter | Total S3 requests |
| `s3slower_request_errors_total` | Counter | HTTP 4xx/5xx errors |
| `s3slower_request_duration_ms` | Histogram | Latency distribution (ms), buckets from 0.25 ms to 60 s |
| `s3slower_request_bytes_total` | Counter | Upload payload bytes (request bodies) |
| `s3slower_response_bytes_total` | Counter | Download payload bytes (response bodies) |
| `s3slower_response_status_total` | Counter | Responses by HTTP status code and `s3_operation` |
| `s3slower_events_dropped_total` | Counter | Events dropped before export (`reason=perf_lost` for kernel-ring overflow, `channel_full` for userspace back-pressure, `malformed` for a sample that could not be read, which should never happen) |

**Labels.** The always-on core is `comm` and `s3_operation`. `comm` is the client: `awscli`, `boto3`, `elbencho`, `warp`, `mc` or `s3cmd` for recognized tools, otherwise the process name (`java`, `s5cmd`, ...). The scrape-injected `instance` label identifies the host. Two more labels are opt-in because they can explode cardinality on multi-tenant workloads:

```yaml
metrics:
  labels:
    - bucket     # One series per (bucket × comm × operation)
    - endpoint   # One series per S3 endpoint address
```

Enable them only if your Prometheus can handle the cardinality of your bucket count. Dashboards that previously used a `hostname` label should switch to `instance`.

Since a client is a process name, and anybody can choose one, their number is limited. Once there are 10,000 different sets of labels, clients that are new, and buckets and endpoints where those labels are on, are counted as `other`, and s3slower prints a warning. This is not a limit on all sets: the operation and the [labels of your targets](#labels-of-your-own) are kept, so each new combination of those still adds one. Every value that a target's label has had since the start stays in the metrics until s3slower is restarted. Do not give targets a value that is new with every deployment.

**Operations.** `s3_operation` is one of:

| Data | Multipart | Metadata | Bucket |
|------|-----------|----------|--------|
| `GET_OBJECT`, `GET_OBJECT_RANGE`, `PUT_OBJECT`, `COPY_OBJECT` | `MPU_CREATE`, `MPU_PART`, `MPU_COMPLETE`, `MPU_ABORT`, `MPU_LIST`, `MPU_LIST_PARTS` | `HEAD_OBJECT`, `OBJECT_CONFIG`, `LIST_PREFIX`, `LIST_OBJECTS`, `LIST_BUCKETS`, `DELETE_OBJECT`, `DELETE_OBJECTS` (batch) | `CREATE_BUCKET`, `DELETE_BUCKET`, `HEAD_BUCKET`, `BUCKET_CONFIG` |

A GET with a `Range` header (or a 206 response) is `GET_OBJECT_RANGE`. The operation is that of the bucket and key wherever the bucket was named; see [Bucket in the hostname](#bucket-in-the-hostname) for endpoints of your own. `OBJECT_CONFIG` is a request about an object's settings and not its data: its tags, ACL, retention, legal hold or attributes, or a request to restore it; `BUCKET_CONFIG` is the same for a bucket (`?location`, `?versioning`, `?lifecycle`, ...). A key may end in a slash, as "folder" markers do: a GET of one is a `GET_OBJECT`. A request to S3 that is none of these, such as a `POST` of a form, is `UNKNOWN`.

**What latency means.** For GETs, latency is time to first byte: from the request leaving the client to the first bytes of the response, also if the rest of the response takes longer to come. For PUTs and multipart parts it runs from the request head to the response, so it includes uploading the body; an interim `100 Continue` is not taken for the response. Time the client spends before it writes the request or after it reads the response is not included, so a client's own timing of the same request can read higher. Only HTTP/1.1 is parsed. Byte counters count payload (bodies), not HTTP headers. Of a response sent with chunked encoding only the body bytes that arrive with the response head are counted, and none if that is longer than 768 bytes. A size that is not known is given as 0: that of an upload without a `Content-Length`, and that of a response whose headers go on past 16 KB of one read, or 64 KB.

**What is taken for S3.** A request to a hostname of AWS S3 or of one of your `s3_endpoints`, and one to any other host if it has `x-amz-` headers or parameters, as signed requests do; but not a request to another AWS service. Without those marks, a request that looks like an S3 operation is reported if it goes to an IP address, as unsigned requests to storage of your own often do. So an HTTP service that is not S3 and is used by its IP address can show up. Addresses of the host itself, link-local ones (`169.254.169.254` and other metadata services) and those of the clouds' own agents are left out.

**What is not seen.** A request is recognised from its first 2048 bytes. One whose request line and `Host` header do not fit in them is not reported, and not counted as dropped: that takes a very long key (S3 allows 1024 bytes, and each non-ASCII byte is three characters on the wire), or a presigned URL that carries a long session token and a long key.

There is also a limit to how many requests can be waiting for their response at once on a host, 10,240 at most: past it some are not reported, and not counted as dropped. In a test on 128 CPUs none of 4,000 was lost, and half of 9,000 were.

One request at a time is followed on a connection. If a client sends the next one before it has the answer to the last (HTTP/1.1 pipelining, which hardly any S3 client does), only one of them is reported, with the status and the latency of the answer that comes first. The same happens to a request that follows one whose answer was missed. s3slower cannot tell the two apart, and says so for each with `--debug`.

An upload that sends its body in a way that is not seen (`splice`, or one of those below) and is refused, or whose answer is missed, can hide the requests that follow it on the same connection.

A response is not seen if a thread was already waiting for it, in a blocking read, when another thread sent the request: s3slower follows the reads of a connection only while a request is under way on it. The request is not reported, and not counted as dropped. Clients that write and then read, and those that are told when there is something to read (event loops), are not affected, and neither is HTTPS from Go programs.

Over plain HTTP, a client is not seen that uses `io_uring`, `sendmmsg`, `recvmmsg`, `pwritev2` or `preadv2`, and neither is an x32 program (32-bit pointers on x86-64). With TLS done by the kernel (kTLS, which OpenSSL uses where a program asks for it), the status and the latency can be missing or wrong.

Over plain HTTP, a 32-bit program is seen if it sends with `write` or `send` and receives with `read` or `recv`, but not if it uses `writev`, `sendmsg`, `readv` or `recvmsg`. Its responses can be missed on a host where many threads of 32-bit programs wait for input at once: the kernel follows only so many of their calls at a time, once or twice as many as there are CPUs. The same goes for all programs where s3slower cannot use the kernel's tracepoints, as in a container without `/sys/kernel/tracing`; it says so at start. A request whose response is missed is not reported, and not counted as dropped. HTTPS is not affected.

**What it costs.** The time s3slower adds to the calls of every program on the host, measured on Linux 5.14 with 128 CPUs: to a `read` or a `write` 65 ns, to a `close` 30, and to any other system call 4. To a write and a read over TLS together it adds 1.7 µs. The kernel handles the probes on TLS libraries one at a time for the whole host before Linux 6.10, so it is more where many processes are in TLS calls at once: 18 µs with 64 of them that did nothing else, which left room for three million such pairs a second.

### Which clients are traced

Over HTTPS s3slower reads requests where the client's TLS library encrypts them, so what it sees depends on that library:

| Client | Over HTTPS |
|---|---|
| AWS CLI, Boto3, `s3cmd`, curl, wget, and anything else that uses the host's OpenSSL, GnuTLS or NSS | traced. Every version of OpenSSL that is installed is traced (1.0 to 4), since a host can have programs on two |
| Go programs (`mc`, `s5cmd`, `rclone`, `warp`, SDK-based services) | traced; see below |
| The AWS Common Runtime (CRT), which the AWS CLI and Boto3 use for transfers when set to | traced from the copy the AWS CLI v2 installer brings, or else the one in the host's Python packages directory |
| Node.js from the distribution's own package, where that is built against the system's OpenSSL: Debian 12 and 13, Ubuntu 24.04, Fedora 45, AlmaLinux 10, Amazon Linux 2023 | traced |
| Node.js from nodejs.org, NodeSource or nvm | not traced: it carries its own OpenSSL. Node alone can be traced with `--mode openssl --library "$(command -v node)"`; that instance then traces nothing else |
| Java | not traced: the JVM does TLS itself |
| A program with its own copy of a TLS library (most container images; conda and virtualenv installs), or with another TLS implementation such as rustls (the AWS SDK for Rust) | not traced |

Over plain HTTP none of this matters: requests are read from the system calls that send them (`write`, `sendto`, `writev`, `sendmsg`), and Java, Node.js and Rust programs are traced like everything else.

[`validation_test/runtimes/`](validation_test/runtimes/README.md) has the test this table comes from: the AWS SDKs for Java, JavaScript and Rust, boto3, curl, wget and a Go program, over HTTP and HTTPS, on the host and in containers of seven distributions.

Go clients (`mc`, `s5cmd`, `rclone`, SDK-based services) are traced over TLS through their built-in `crypto/tls`, including stripped release binaries. The binary has to be built with Go 1.17 or later for x86-64; one that cannot be traced gets a one-line warning that says why. s3slower attaches when a Go binary starts, so the very first requests of the first run of a new binary can be missed, and those that are under way at that moment can be reported wrongly: with a wrong status, size or latency, or as a request that the content of an upload looks like.

**Where a Go program lives does not matter.** There is nothing to configure: s3slower reads each program through the process running it (`/proc/<pid>/exe`), so a Go program is traced from a home directory, from `/tmp`, from a directory only its owner may enter, and from inside a container, whether it starts after s3slower or was running already. The packaged service keeps its sandbox (`ProtectHome`, `PrivateTmp`) and still sees them. Reading other users' programs takes `CAP_SYS_PTRACE` and `CAP_DAC_READ_SEARCH`, which the packaged unit grants and root has by default; if a program cannot be read, s3slower says so once and names the capability.

Each Go program gets a few probes of its own. A program that is still at its path keeps them. One that is not (it was deleted or replaced, or it is in a container or a directory the service cannot see) keeps them while a process is running it and loses them 30 to 60 seconds after the last one exits, so that deleted files and the filesystems of exited containers are not held on to. It gets them back the next time it is started, with the same small chance of missing that run's very first requests.

This is for Go programs. A program that uses a copy of OpenSSL, GnuTLS or NSS other than the host's own, as most container images and conda environments do, is not traced over HTTPS.

## Grafana Dashboard and Demo

`make monitoring-up` starts Prometheus and Grafana (podman-compose) with the S3Slower dashboard provisioned at `http://<host>:3000/d/s3slower-main`: headline tiles, request mix and throughput by operation, data-path and metadata latency, a latency heatmap, a per-operation summary table, per-client views, HTTP status and errors, and tracer health.

[`demo/`](demo/README.md) has AI-pipeline workloads for the AWS CLI and boto3 (shard PUTs, checkpoint multipart uploads, ranged reads, LIST, HEAD, batch deletes), a reconcile script that proves every request was captured, and `demo/run_mixed_demo.sh`, which keeps eight different clients (boto3, AWS CLI, elbencho, s5cmd, mc, rclone, curl and a random-mix loader) running against a bucket for open-ended exploration.

## Ad-hoc Usage

You can also run `s3slower` directly against a live workload without the service:

```bash
# Trace all S3 traffic, print a live table
sudo s3slower run

# Report only specific processes (names or client labels), slow requests only
sudo s3slower run --watch python3,aws --min-latency 100

# Attach to a single running process
sudo s3slower attach --pid 12345
```

Sample output (one line per request; ranged reads show the byte range):

```
TIME         PROC       OP       STAT      BYTES   LAT(ms) BUCKET               ENDPOINT               KEY
----------------------------------------------------------------------------------------------------------------------------------
21:16:11.293 boto3      PUT       200    1048576     59.99 my-bucket            s3.example.com         datasets/train/epoch-0/data/shard-00000.tar
21:16:11.569 boto3      MPU_PART  200    8388608     30.31 my-bucket            s3.example.com         datasets/train/epoch-0/ckpt/step-000000.pt
21:16:11.660 boto3      LIST_PFX  200          0      2.98 my-bucket            s3.example.com         datasets/train/epoch-0/data/*
21:16:11.673 boto3      GET_RNG   206      65536      2.32 my-bucket            s3.example.com         datasets/train/epoch-0/data/shard-00013.tar [bytes=42450-107985]
21:16:11.879 boto3      DEL_BULK  200       1604     19.89 my-bucket            s3.example.com
```

`--output top` replaces the scrolling list with a summary redrawn every second (last 5 seconds):

```
s3slower top  21:17:09  (last 5s)   77.2 req/s   read 38.5MB/s   write 57.5MB/s   errors 0.3%

OPERATION             REQ/S     READ/S    WRITE/S  AVG SIZE    P50 ms    P99 ms    MAX ms   ERR%     TOTAL
GET_OBJECT_RANGE       32.6     28.2MB         0B   865.3kB      3.65     13.63     15.74    0.0      1112
PUT_OBJECT             29.2         0B     30.6MB     1.0MB     81.26    122.91    130.17    0.0       900
GET_OBJECT              9.8     10.3MB         0B     1.0MB      5.27     14.78     14.78    0.0       449
MPU_PART                3.2         0B     26.8MB     8.4MB    405.40    449.42    449.42    0.0        99
HEAD_OBJECT             0.6         0B         0B        0B      1.56      2.18      2.18   33.3       174

CLIENT                REQ/S     READ/S    WRITE/S  AVG SIZE    P50 ms    P99 ms    MAX ms   ERR%
boto3                  73.2     11.6MB     57.5MB   944.0kB      8.18    433.51    449.42    0.0
awscli                  4.0     26.8MB         0B     6.7MB      4.15     15.74     15.74    5.0
```

Output formats: `--output table` (default), `top`, `simple`, `json`, and `none` for the log and the metrics alone. `top` shows the 30 clients with the most requests.

### Labels of your own

A targets file (`--targets FILE`) adds labels to the metrics of the processes it describes:

```yaml
targets:
  - id: training              # a name for messages
    match:
      type: cmdline_substring # what the command line contains,
      value: train.py
    prom_labels:
      team: research
  - id: backup
    match:
      type: exe_basename      # the name of the program file (or of the process),
      value: rclone
    prom_labels:
      team: ops
  - id: gateway
    match:
      type: comm              # or the name of the process, of which the kernel keeps 15 characters
      value: s3-gateway
```

The first target that matches a process counts. Every metric but `s3slower_response_status_total` and `s3slower_events_dropped_total` gets all of the labels, which are empty where no target sets them. Processes are looked at once a second, so the first requests of a new one can be without. The file is read again when it is saved; a label that no target had at start needs a restart. Targets do not restrict what is reported: that is what `--watch` is for.

## CLI Reference

| Flag | Description | Default |
|------|-------------|---------|
| `-C, --config` | Config file path | - |
| `-T, --targets` | [Targets file](#labels-of-your-own) (hot-reloaded; `targets: []` removes all of them) | - |
| `--prometheus` | Enable Prometheus exporter; a `prometheus` section in the config file does as well, unless this is `--prometheus=false` | false |
| `-p, --port` | Prometheus port | 9000 |
| `--host` | Address(es) to serve Prometheus metrics on, separated by commas | `::` (every interface) |
| `--min-latency` | Min latency (ms) to report | 0 |
| `--watch` | Only report these process names or client labels (e.g. `python3,aws,boto3`); one name at least | - |
| `--mode` | Probe mode: auto, http, openssl, gnutls, nss, s2n, gotls | auto |
| `--library` | The TLS library or Go program to trace, with a `--mode` other than auto and http | found by itself |
| `--output` | Output format: table, top, simple, json, none | table |
| `--log-dir` | Log directory | /var/log/s3slower |
| `--log-max-size` | Size in MB at which a new log is begun | 100 |
| `--no-log` | Disable file logging | false |
| `--perf-buffer-kb` | Kernel perf buffer per CPU, in KiB; raise it if events are lost | 512 |
| `--s3-endpoints` | Your own S3 endpoints that carry the bucket in the hostname (e.g. `s3.example.com`) | - |
| `--debug` | Debug output | false |

## Requirements

- Linux kernel 5.6 or later, x86-64. Tested on 25 releases from 5.6 to 7.4, and on the kernels of Rocky Linux 9 and 10 and Debian 12 and 13.
- Root privileges (eBPF and uprobe attachment)
- Go clients: built with Go 1.17 or later for x86-64. A symbol table is not needed.

See [CHANGELOG.md](CHANGELOG.md) for what changed between versions.

## Build from Source

```bash
make build      # Go 1.25+; uses the checked-in BPF object
make test
make rpm        # or: make deb
```

After changing `internal/ebpf/bpf/s3slower.c`, regenerate the BPF object with `make generate` (needs `clang`, `llvm-strip` or a GNU `strip` that knows BPF objects (`BPF_STRIP=strip`), and kernel headers that ship libbpf: `kernel-devel` on RHEL-family, `linux-headers-$(uname -r)` on Debian/Ubuntu; override the location with `KERNEL_SRC=...`). Then ask a kernel whether it takes the programs, and watch real clients with them, as root and on a test machine: `make test-privileged`. Kernels differ in what they take, those of distributions too: `make test-kernels` asks others in virtual machines (needs Docker and KVM).
