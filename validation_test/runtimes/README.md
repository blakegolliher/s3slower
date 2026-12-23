# Runtime tests

Does S3Slower report the S3 requests of a Java program? A Node.js one? A Rust one? On Debian as on Rocky? This test finds out, and is here to be run again when the tracer, a runtime or a distribution changes.

It starts an S3 server on the machine, runs a set of clients against it over HTTP and over HTTPS while S3Slower traces, and holds what each client says it did against what S3Slower reported. No credentials and no network access to an S3 service are needed.

```bash
make build
validation_test/runtimes/run.sh --host                  # on this host, with build/s3slower
validation_test/runtimes/run.sh --images default        # in seven distributions, with the package
validation_test/runtimes/run.sh --images "docker.io/library/debian:13" --deb ./s3slower_2.3.0-..._amd64.deb
validation_test/runtimes/run.sh --down                  # stop what an interrupted run left
```

It exits 0 when every client was reported as expected, and prints a table for each run:

```
== debian-13
   system: Debian GNU/Linux 13 (trixie), kernel 5.14.0-570.17.1.el9_6.x86_64
   client         http                         https                        what carries its requests over https
   boto3          12 of 12 ok                  12 of 12 ok                  Python's ssl module uses the system's OpenSSL
   java           12 of 12 ok                  0 of 12 ok                   the JVM's own TLS (JSSE)
   ...
```

`0 of 12 ok` is not a mistake: over HTTPS S3Slower reads requests where a TLS library encrypts them, and it has no probe for the JVM's. The test knows which clients are expected to be seen and which are not, and fails when either changes.

## What it needs

- `podman` (or `ENGINE=docker`) and `sudo`. The tracer runs as root; so do the distribution containers, which are privileged, share the host's PID namespace and network, and are given the kernel's tracefs: what a tracer installed on that distribution would have.
- To build the clients the first time: Go, Node.js 18 or later with `npm`, and `cargo`. The Java client is built in a Maven container if there is no `mvn`. Everything built goes to `.build/` here, which git ignores.
- On the host, for `--host`: `python3` with `boto3`, and whichever of `curl`, `wget`, `aws`, `java` and `node` are to be tested. A client whose runtime is missing is left out, not failed.
- Ports 19000 and 19443 on 127.0.0.1 for the S3 server, and 19105 for the tracer's metrics.

The S3 server is [Versity Gateway](https://github.com/versity/versitygw) over a directory in `.build/`, one instance for HTTP and one for HTTPS with a certificate the test makes. Its access key is written in `run.sh`, and opens nothing but that server.

## The clients

Each SDK client makes the same twelve requests, with keys under a prefix of its own, and prints one line of JSON for each with the HTTP status it got:

| Request | Status |
|---|---|
| `PUT_OBJECT`, 4 KiB | 200 |
| `GET_OBJECT` | 200 |
| `HEAD_OBJECT` | 200 |
| `LIST_PREFIX` | 200 |
| `GET_OBJECT_RANGE`, `bytes=0-99` | 206 |
| `MPU_CREATE` | 200 |
| `MPU_PART`, 5 MiB | 200 |
| `MPU_PART`, 1 KiB | 200 |
| `MPU_COMPLETE` | 200 |
| `HEAD_OBJECT` of a key that is not there | 404 |
| `DELETE_OBJECT`, twice | 204 |

Retries are off, so one call is one request. A client is given `S3_ENDPOINT`, `S3_BUCKET`, `S3_PREFIX` and the usual `AWS_*` variables, and can be run by hand against any S3 service.

| Client | What it is | Over HTTPS its requests are encrypted by |
|---|---|---|
| `boto3` | [`clients/python/workload.py`](clients/python/workload.py) | the system's OpenSSL, through Python's `ssl` |
| `java` | [`clients/java`](clients/java): AWS SDK for Java v2 with the Apache HTTP client, built for Java 8 and later | the JVM (JSSE) |
| `node` | [`clients/node`](clients/node): AWS SDK for JavaScript v3, run by the distribution's `node` | the OpenSSL that `node` was built with: the system's in Debian's and Fedora's packages |
| `node-official` | the same, run by a `node` that carries its own OpenSSL, as nodejs.org's, NodeSource's and nvm's do. Taken from the host when its `node` is one | Node's own copy of OpenSSL |
| `rust` | [`clients/rust`](clients/rust): AWS SDK for Rust | rustls, compiled in |
| `curl`, `wget` | three presigned GETs, a process each | the system's OpenSSL or GnuTLS |
| `go` | [`clients/go`](clients/go): three presigned GETs with `net/http` | Go's `crypto/tls` |
| `awscli` | `aws s3 cp`, `ls`, `cp`, `rm`. How many requests that makes depends on its version, so the test asks only that they are reported | Python and the system's OpenSSL, or the CRT |
| `write`, `sendto`, `writev`, `sendmsg` | [`clients/python/syscalls.py`](clients/python/syscalls.py): three presigned GETs over HTTP, sent and received with the named system call and its counterpart | (HTTP only) |

The last four are there for the tracer's plain-HTTP side, which reads requests from the system calls that send them. Which call a runtime uses is its own business: Python sends with `sendto`, Go and Java with `write`, the Rust SDK with `writev`. A call the tracer does not read is a runtime it does not see, which is how the Rust SDK went unseen over HTTP until this test ran it.

## What is compared

`run_clients.sh` runs each client between two marks in the tracer's output. `check.py` takes the tracer's events of that client's process and compares them with the client's own lines: the same operations with the same statuses, each as many times. Events of other processes are ignored, so other S3 traffic on the machine does not disturb the test.

Results are left in `.build/results/<run>/`: for each client and scheme the client's lines (`.client`), the tracer's events (`.events`), its exit code and errors; the tracer's own output; the probes it had (`probes.txt`); and the versions of every runtime (`runtimes.txt`).

## Results

Run on 2026-12-22 with the build that added this test, on a Rocky Linux 9.6 host (kernel 5.14, x86-64). All eight runs came out as expected.

**Over HTTP every request of every client was reported, in every run**: 12 of 12 from boto3 and from the Java, Node.js and Rust SDKs; 3 of 3 from curl, wget, the Go program and each of the four pairs of system calls.

**Over HTTPS**:

| Run | boto3 | curl, wget, Go | `node`, the distribution's | Java | Node.js with its own OpenSSL | Rust |
|---|---|---|---|---|---|---|
| The host, Rocky Linux 9.6 | 12 of 12 | 3 of 3 each | (the host's is NodeSource's) | 0 of 12 | 0 of 12 | 0 of 12 |
| Debian 12 | 12 of 12 | 3 of 3 each | 12 of 12 (v18) | 0 of 12 | 0 of 12 | 0 of 12 |
| Debian 13 | 12 of 12 | 3 of 3 each | 12 of 12 (v20) | 0 of 12 | 0 of 12 | 0 of 12 |
| Ubuntu 22.04 | 12 of 12 | 3 of 3 each | not run: v12 is too old for the SDK | 0 of 12 | 0 of 12 | 0 of 12 |
| Ubuntu 24.04 | 12 of 12 | 3 of 3 each | 12 of 12 (v18) | 0 of 12 | 0 of 12 | 0 of 12 |
| Fedora 45 | 12 of 12 | 3 of 3 each | 12 of 12 (v22) | 0 of 12 | 0 of 12 | 0 of 12 |
| AlmaLinux 10 | 12 of 12 | 3 of 3 each | 12 of 12 (v22) | 0 of 12 | 0 of 12 | 0 of 12 |
| Amazon Linux 2023 | 12 of 12 | 3 of 3 each | 12 of 12 (v18) | 0 of 12 | 0 of 12 | 0 of 12 |

The zeros are the expected ones: the JVM, a Node.js with its own OpenSSL, and rustls encrypt where S3Slower has no probe. No run dropped an event. The AWS CLI's requests were reported over both wherever the distribution packages it (all but Ubuntu 24.04).

What the runs used:

| Run | Python, boto3 | OpenSSL of Python and curl | wget uses | Java | AWS CLI |
|---|---|---|---|---|---|
| The host | 3.9, 1.41 | 3.5 | GnuTLS | 8 | 2.15 |
| Debian 12 | 3.11, 1.26 | 3.0 | GnuTLS | 17 | 2.9 |
| Debian 13 | 3.13, 1.37 | 3.5 | GnuTLS | 21 | 2.23 |
| Ubuntu 22.04 | 3.10, 1.20 | 3.0 | OpenSSL | 11 | 1.22 |
| Ubuntu 24.04 | 3.12, 1.34 | 3.0 | OpenSSL | 21 | none |
| Fedora 45 | 3.15, 1.44 | 4.0 | OpenSSL (wget2) | 25 | 2.40 |
| AlmaLinux 10 | 3.12, 1.35 (EPEL) | 3.5 | GnuTLS | 21 | 2.40 |
| Amazon Linux 2023 | 3.9, 1.40 | 3.5 | GnuTLS | 21 | 2.38 |

Two things to know when reading a run:

- Fedora's `wget` is wget2, and the test server refuses its presigned requests with 403. S3Slower reports them as 403, which is what is compared.
- The host's `node` is a NodeSource build, so `node` and `node-official` are the same program there.

### What the first runs found

The test was first run against release 2.3.0, and found:

- **The AWS SDK for Rust was not seen over HTTP**, on the host and in every distribution: 0 of 12. It sends each request with `writev`, which S3Slower did not read.
- **On Fedora 45, boto3 and curl were not seen over HTTPS** (0 of 12, 0 of 3) while Node.js was. Fedora builds Python and curl against OpenSSL 4 and Node.js against OpenSSL 3, and S3Slower probed one version.
- **`rpm -i` refuses the package on Fedora 45**: it is not signed, and RPM 6 wants a signature. `dnf install ./s3slower-*.rpm` works.
- **The distributions' own Node.js is traced over HTTPS**, which the README had said Node.js never is.

The first two are fixed in the build these results are from, and the README now says the other two.

## What this does not test

- **Other kernels.** A container brings a distribution's libraries, runtimes and packaging, not its kernel: every run above is on the host's kernel. Debian's or Ubuntu's own kernel needs a machine or a VM that boots it.
- **The service.** In a container the package is installed and its binary run directly; systemd, the unit file and its sandbox are not part of it.
- **Real S3.** The server is a local one. Addressing by hostname, AWS's endpoints and presigned URLs against AWS are covered by the tests in the changelog, not here.
- **ARM.** Everything is x86-64.
