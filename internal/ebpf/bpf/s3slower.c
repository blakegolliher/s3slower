// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
// S3Slower BPF program: times S3 (HTTP/1.1) request/response pairs.
//
// Every probe family follows the same three steps, each implemented once:
//
//   write/send entry  -> track_request()   remember the request head for its connection
//   read/recv entry   -> save_read_args()  remember where the caller wants the bytes
//   read/recv return  -> read_return()     look at the bytes that arrived and emit one
//                                          event once a final HTTP status line is seen
//
// Two things have to be identified to pair them up, and they differ per API.
// The probe functions at the bottom of the file only pull these and the
// buffer arguments out of the registers:
//
//                         connection (req_map key)       reader (read_args_map key)
//   plain HTTP syscalls   file descriptor                thread
//   C TLS libraries       library handle (SSL * etc.)    thread
//   Go crypto/tls         *tls.Conn                      goroutine
//
// The connection is the object the application reads and writes on, so one
// thread can drive many connections (asyncio, event loops) and many threads
// can share one. The reader is whoever is inside the read call between its
// entry and return probes: a thread, except in Go, where a goroutine blocked
// in Read is often resumed on a different thread.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "Dual BSD/GPL";

// Data capture sizes
#define MAX_DATA_SIZE 1024
#define MAX_RESP_SIZE 768
#define HTTP_CHECK_SIZE 8
#define TASK_COMM_LEN 16
// "HTTP/1.1 200": enough of the status line to tell a final response from an
// interim one (100 Continue). It is collected across reads because some
// clients (botocore) read the interim response one byte at a time.
#define STATUS_LINE_LEN 12
// How far past an interim status line to look for its terminating blank line
// when the final response arrived in the same read.
#define INTERIM_SCAN_LEN 64

// Client type constants
#define CLIENT_UNKNOWN  0
#define CLIENT_WARP     1
#define CLIENT_ELBENCHO 2
#define CLIENT_BOTO3    3
#define CLIENT_S3CMD    4
#define CLIENT_AWSCLI   5

// Event sent to userspace. internal/ebpf/types.go mirrors this layout
// (RawEvent) and a test checks the two against each other.
struct event_t {
    __u64 latency_us;
    __u32 pid;
    __u32 tid;
    __u32 req_size;   // bytes in the write that started the request
    __u32 resp_size;  // bytes returned by the read that completed the status line
    __u16 req_len;    // valid bytes in data
    __u16 resp_len;   // valid bytes in resp_data
    __u8 client_type;
    __u8 _pad[3];
    char comm[TASK_COMM_LEN];
    char data[MAX_DATA_SIZE];
    char resp_data[MAX_RESP_SIZE];
};

// A request waiting for its response.
struct req_info_t {
    __u64 start_time;
    __u32 req_size;
    __u16 data_len;                     // valid bytes in data
    __u8 client_type;
    __u8 status_have;                   // bytes of status_line collected so far
    char status_line[STATUS_LINE_LEN];
    char comm[TASK_COMM_LEN];
    char data[MAX_DATA_SIZE];
};

// What identifies a connection or a reader. The kind is part of both map keys,
// so ids from different families never collide (an fd with the same numeric
// value as a pointer, a syscall made inside a TLS read on the same thread).
enum probe_kind {
    KIND_SYSCALL = 1,  // connection: fd                  reader: pid_tgid
    KIND_TLS = 2,      // connection: TLS library handle  reader: pid_tgid
    KIND_GO_TLS = 3,   // connection: *tls.Conn           reader: goroutine (g)
};

struct probe_key_t {
    __u64 id;
    __u32 pid;
    __u32 kind;
};

// Arguments of an in-progress read, saved at entry for the return probe.
struct read_args_t {
    __u64 buf_ptr;
    __u64 readbytes_ptr;      // SSL_read_ex only: where the byte count is written
    struct probe_key_t conn;  // the connection being read
};

// Configuration map
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 2);
    __type(key, __u32);
    __type(value, __u64);
} config_map SEC(".maps");

// Requests awaiting a response, by connection.
//
// LRU: a request whose response is never read (timeout, killed client) would
// otherwise stay forever, and a full plain hash map rejects every new entry.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 10240);
    __type(key, struct probe_key_t);
    __type(value, struct req_info_t);
} req_map SEC(".maps");

// Event output
struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(key_size, sizeof(__u32));
    __uint(value_size, sizeof(__u32));
} events SEC(".maps");

// Per-CPU scratch space for event_t construction (too large for the stack).
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct event_t);
} event_heap SEC(".maps");

// Per-CPU scratch space for req_info_t construction.
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct req_info_t);
} req_heap SEC(".maps");

// In-progress reads, by reader.
//
// LRU for the same reason as req_map: a reader that exits while blocked in a
// read never reaches the return probe, so its entry is never deleted.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 10240);
    __type(key, struct probe_key_t);
    __type(value, struct read_args_t);
} read_args_map SEC(".maps");

// Exec notification for dynamic Go TLS binary discovery.
// Sends PID to userspace on every execve so it can check
// whether the new binary uses crypto/tls and attach uprobes.
struct exec_event_t {
    __u32 pid;
};

struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(key_size, sizeof(__u32));
    __uint(value_size, sizeof(__u32));
} exec_events SEC(".maps");

// Config keys
#define CONFIG_TARGET_PID 0
#define CONFIG_MIN_LATENCY_US 1

// Check if we should filter this PID
static __always_inline int should_filter_pid(__u32 pid) {
    __u32 key = CONFIG_TARGET_PID;
    __u64 *target_pid = bpf_map_lookup_elem(&config_map, &key);
    if (target_pid && *target_pid != 0 && *target_pid != pid) {
        return 1;
    }
    return 0;
}

// Check if latency meets minimum threshold
static __always_inline int should_filter_latency(__u64 latency_us) {
    __u32 key = CONFIG_MIN_LATENCY_US;
    __u64 *min_latency = bpf_map_lookup_elem(&config_map, &key);
    if (min_latency && latency_us < *min_latency) {
        return 1;
    }
    return 0;
}

// Detect client type from comm name
static __always_inline __u8 detect_client_type(const char *comm) {
    if (comm[0] == 'w' && comm[1] == 'a' && comm[2] == 'r' && comm[3] == 'p') {
        return CLIENT_WARP;
    }
    if (comm[0] == 'e' && comm[1] == 'l' && comm[2] == 'b') {
        return CLIENT_ELBENCHO;
    }
    if (comm[0] == 'p' && comm[1] == 'y' && comm[2] == 't') {
        return CLIENT_BOTO3;
    }
    if (comm[0] == 's' && comm[1] == '3' && comm[2] == 'c') {
        return CLIENT_S3CMD;
    }
    if (comm[0] == 'a' && comm[1] == 'w' && comm[2] == 's') {
        return CLIENT_AWSCLI;
    }
    if (comm[0] == 'm' && comm[1] == 'c') {
        return CLIENT_WARP;  // MinIO client
    }
    return CLIENT_UNKNOWN;
}

// Does this write start an HTTP request? d holds HTTP_CHECK_SIZE bytes.
static __always_inline int is_http_request(const char *d) {
    if (d[0] == 'G' && d[1] == 'E' && d[2] == 'T' && d[3] == ' ') return 1;
    if (d[0] == 'P' && d[1] == 'U' && d[2] == 'T' && d[3] == ' ') return 1;
    if (d[0] == 'P' && d[1] == 'O' && d[2] == 'S' && d[3] == 'T' && d[4] == ' ') return 1;
    if (d[0] == 'H' && d[1] == 'E' && d[2] == 'A' && d[3] == 'D' && d[4] == ' ') return 1;
    if (d[0] == 'D' && d[1] == 'E' && d[2] == 'L' && d[3] == 'E' && d[4] == 'T' &&
        d[5] == 'E' && d[6] == ' ') return 1;
    return 0;
}

// ========== Step 1: write/send entry ==========

static __always_inline struct probe_key_t make_key(__u32 kind, __u32 pid, __u64 id) {
    struct probe_key_t key = {};
    key.id = id;
    key.pid = pid;
    key.kind = kind;
    return key;
}

// Remember a request if buf starts one. Later writes on the same connection
// (the request body) do not look like a request and leave the entry alone.
static __always_inline int track_request(__u32 kind, __u64 conn_id, const char *buf, long count) {
    __u32 pid = bpf_get_current_pid_tgid() >> 32;

    if (count <= 0 || should_filter_pid(pid))
        return 0;

    char head[HTTP_CHECK_SIZE] = {};
    if (bpf_probe_read_user(head, sizeof(head), buf) < 0)
        return 0;
    if (!is_http_request(head))
        return 0;

    // Build req_info in per-CPU scratch space (too large for the stack)
    __u32 zero = 0;
    struct req_info_t *req = bpf_map_lookup_elem(&req_heap, &zero);
    if (!req)
        return 0;

    // Copy only what was written: the scratch space still holds the previous
    // request seen on this CPU, and data_len tells userspace where ours ends.
    __u32 len = count < MAX_DATA_SIZE ? count : MAX_DATA_SIZE;
    if (bpf_probe_read_user(req->data, len, buf) < 0)
        return 0;

    req->start_time = bpf_ktime_get_ns() / 1000;
    req->req_size = count;
    req->data_len = len;
    req->status_have = 0;
    bpf_get_current_comm(&req->comm, sizeof(req->comm));
    req->client_type = detect_client_type(req->comm);

    struct probe_key_t conn = make_key(kind, pid, conn_id);
    bpf_map_update_elem(&req_map, &conn, req, BPF_ANY);
    return 0;
}

// ========== Step 2: read/recv entry ==========

// Save the read's arguments for the return probe. With require_pending, only
// do so when a request is waiting on this connection, which keeps the cost of
// unrelated reads to one map lookup.
static __always_inline int save_read_args(__u32 kind, __u64 conn_id, __u64 reader_id, __u64 buf,
                                          __u64 readbytes_ptr, int require_pending) {
    __u32 pid = bpf_get_current_pid_tgid() >> 32;

    if (should_filter_pid(pid))
        return 0;

    struct read_args_t args = {};
    args.buf_ptr = buf;
    args.readbytes_ptr = readbytes_ptr;
    args.conn = make_key(kind, pid, conn_id);

    if (require_pending && !bpf_map_lookup_elem(&req_map, &args.conn))
        return 0;

    struct probe_key_t reader = make_key(kind, pid, reader_id);
    bpf_map_update_elem(&read_args_map, &reader, &args, BPF_ANY);
    return 0;
}

// ========== Step 3: read/recv return ==========

enum resp_state {
    RESP_WAIT,     // nothing conclusive yet; keep the request pending
    RESP_INTERIM,  // a complete 1xx status line
    RESP_FINAL,    // a complete final status line
};

// Feed up to avail response bytes at buf into the request's status-line
// collector. *used is set to the number of bytes consumed.
static __always_inline enum resp_state collect_status(struct req_info_t *req, __u64 buf,
                                                      __u64 avail, __u32 *used) {
    __u32 have = req->status_have;
    if (have >= STATUS_LINE_LEN)
        have = 0;

    __u32 take = STATUS_LINE_LEN - have;
    if (avail < take)
        take = avail;
    // take is 1..12 here, so the mask changes nothing. It is there for the
    // verifier, which otherwise cannot bound the read below; the barrier
    // stops the compiler from dropping the mask as redundant.
    barrier_var(take);
    take &= 0xf;
    *used = take;
    if (take == 0)
        return RESP_WAIT;

    if (bpf_probe_read_user(&req->status_line[have], take, (const void *)buf) < 0) {
        req->status_have = 0;
        return RESP_WAIT;
    }
    have += take;

    const char *s = req->status_line;
    if (s[0] != 'H' || (have > 1 && s[1] != 'T') || (have > 2 && s[2] != 'T') ||
        (have > 3 && s[3] != 'P') || (have > 4 && s[4] != '/')) {
        req->status_have = 0;  // these bytes do not start an HTTP response
        return RESP_WAIT;
    }
    if (have < STATUS_LINE_LEN) {
        req->status_have = have;  // the rest arrives in a later read
        return RESP_WAIT;
    }

    req->status_have = 0;
    return s[9] == '1' ? RESP_INTERIM : RESP_FINAL;
}

// Length from p to just past the first blank line (CRLFCRLF) within the first
// INTERIM_SCAN_LEN bytes, or 0 if there is none.
static __always_inline __u32 find_header_end(__u64 p, __u64 len) {
    char w[INTERIM_SCAN_LEN] = {};
    __u32 n = len < INTERIM_SCAN_LEN ? len : INTERIM_SCAN_LEN;

    if (n < 4 || bpf_probe_read_user(w, n, (const void *)p) < 0)
        return 0;

    for (__u32 i = 0; i + 4 <= INTERIM_SCAN_LEN; i++) {
        if (i + 4 > n)
            break;
        if (w[i] == '\r' && w[i + 1] == '\n' && w[i + 2] == '\r' && w[i + 3] == '\n')
            return i + 4;
    }
    return 0;
}

// n response bytes arrived at buf on connection conn. Emit the event when
// they complete a final status line; otherwise keep waiting.
static __always_inline int on_response_bytes(struct pt_regs *ctx, struct probe_key_t *conn,
                                             __u64 buf, __u64 n) {
    struct req_info_t *req = bpf_map_lookup_elem(&req_map, conn);
    if (!req)
        return 0;

    __u32 used = 0;
    __u64 off = 0;  // where in this read the final status line (or its tail) starts
    enum resp_state st = collect_status(req, buf, n, &used);
    if (st == RESP_INTERIM) {
        // 100 Continue is not the answer: the upload has not even been sent
        // yet. The final response normally comes in a later read, but a
        // client that only reads after sending its body gets both at once.
        __u32 skip = find_header_end(buf + used, n - used);
        if (!skip)
            return 0;
        off = used + skip;
        st = collect_status(req, buf + off, n - off, &used);
    }
    if (st != RESP_FINAL)
        return 0;

    __u64 latency_us = bpf_ktime_get_ns() / 1000 - req->start_time;
    __u32 zero = 0;
    struct event_t *event = bpf_map_lookup_elem(&event_heap, &zero);
    if (!event || should_filter_latency(latency_us)) {
        bpf_map_delete_elem(&req_map, conn);
        return 0;
    }

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    event->latency_us = latency_us;
    event->pid = pid_tgid >> 32;
    event->tid = (__u32)pid_tgid;
    event->req_size = req->req_size;
    event->req_len = req->data_len;
    event->resp_size = n;
    event->client_type = req->client_type;
    __builtin_memcpy(event->comm, req->comm, TASK_COMM_LEN);
    __builtin_memcpy(event->data, req->data, MAX_DATA_SIZE);

    // Response head: the collected status line, then whatever followed it in
    // this read. resp_len tells userspace how much of resp_data is real.
    __u64 rest = n - off - used;
    if (rest > MAX_RESP_SIZE - STATUS_LINE_LEN)
        rest = MAX_RESP_SIZE - STATUS_LINE_LEN;
    __builtin_memset(event->resp_data, 0, MAX_RESP_SIZE);
    __builtin_memcpy(event->resp_data, req->status_line, STATUS_LINE_LEN);
    if (bpf_probe_read_user(event->resp_data + STATUS_LINE_LEN, rest,
                            (const void *)(buf + off + used)) < 0)
        rest = 0;
    event->resp_len = STATUS_LINE_LEN + rest;

    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, event, sizeof(*event));
    bpf_map_delete_elem(&req_map, conn);
    return 0;
}

// Common return path. ret is the API's return value; when count_in_readbytes
// is set (SSL_read_ex) it is only a success flag and the byte count is read
// from the pointer saved at entry.
static __always_inline int read_return(struct pt_regs *ctx, __u32 kind, __u64 reader_id, long ret,
                                       int count_in_readbytes) {
    __u32 pid = bpf_get_current_pid_tgid() >> 32;

    if (should_filter_pid(pid))
        return 0;

    struct probe_key_t reader = make_key(kind, pid, reader_id);
    struct read_args_t *saved = bpf_map_lookup_elem(&read_args_map, &reader);
    if (!saved)
        return 0;

    // This return consumes the entry whatever the outcome, so failed and
    // empty reads do not leave it behind.
    struct read_args_t args = *saved;
    bpf_map_delete_elem(&read_args_map, &reader);

    if (ret <= 0)
        return 0;

    __u64 n = ret;
    if (count_in_readbytes) {
        n = 0;
        if (bpf_probe_read_user(&n, sizeof(n), (const void *)args.readbytes_ptr) < 0 || n == 0)
            return 0;
    }

    return on_response_bytes(ctx, &args.conn, args.buf_ptr, n);
}

// ========== Plain HTTP: syscalls ==========
// write, sendto, read and recvfrom all take (fd, buf, len, ...). Python and
// curl reach the kernel through sendto/recvfrom; Go uses write/read.

static __always_inline int syscall_send(struct pt_regs *ctx) {
    int fd = (int)PT_REGS_PARM1(ctx);
    if (fd < 3)
        return 0;
    return track_request(KIND_SYSCALL, fd, (const char *)PT_REGS_PARM2(ctx), (long)PT_REGS_PARM3(ctx));
}

static __always_inline int syscall_recv(struct pt_regs *ctx) {
    int fd = (int)PT_REGS_PARM1(ctx);
    if (fd < 3)
        return 0;
    return save_read_args(KIND_SYSCALL, fd, bpf_get_current_pid_tgid(), PT_REGS_PARM2(ctx), 0, 1);
}

static __always_inline int syscall_recv_return(struct pt_regs *ctx) {
    return read_return(ctx, KIND_SYSCALL, bpf_get_current_pid_tgid(), (ssize_t)PT_REGS_RC(ctx), 0);
}

SEC("kprobe/sys_write")
int kprobe_sys_write(struct pt_regs *ctx) {
    return syscall_send(ctx);
}

SEC("kprobe/sys_sendto")
int kprobe_sys_sendto(struct pt_regs *ctx) {
    return syscall_send(ctx);
}

SEC("kprobe/sys_read")
int kprobe_sys_read(struct pt_regs *ctx) {
    return syscall_recv(ctx);
}

SEC("kprobe/sys_recvfrom")
int kprobe_sys_recvfrom(struct pt_regs *ctx) {
    return syscall_recv(ctx);
}

SEC("kretprobe/sys_read")
int kretprobe_sys_read(struct pt_regs *ctx) {
    return syscall_recv_return(ctx);
}

SEC("kretprobe/sys_recvfrom")
int kretprobe_sys_recvfrom(struct pt_regs *ctx) {
    return syscall_recv_return(ctx);
}

// ========== C TLS libraries ==========
// Every write function takes (handle, buf, len) and every read function takes
// (handle, buf, len) and returns the byte count, except SSL_read_ex. The
// handle (SSL *, gnutls_session_t, PRFileDesc *, struct s2n_connection *) is
// the connection. uprobe_ssl_write also serves SSL_write_ex and s2n_send; the
// SSL_read pair also serves s2n_recv.

static __always_inline int tls_write(struct pt_regs *ctx, long count) {
    return track_request(KIND_TLS, PT_REGS_PARM1(ctx), (const char *)PT_REGS_PARM2(ctx), count);
}

static __always_inline int tls_read(struct pt_regs *ctx, __u64 readbytes_ptr) {
    return save_read_args(KIND_TLS, PT_REGS_PARM1(ctx), bpf_get_current_pid_tgid(),
                          PT_REGS_PARM2(ctx), readbytes_ptr, 1);
}

static __always_inline int tls_read_return(struct pt_regs *ctx, long ret, int count_in_readbytes) {
    return read_return(ctx, KIND_TLS, bpf_get_current_pid_tgid(), ret, count_in_readbytes);
}

SEC("uprobe/SSL_write")
int uprobe_ssl_write(struct pt_regs *ctx) {
    return tls_write(ctx, (int)PT_REGS_PARM3(ctx));
}

SEC("uprobe/gnutls_record_send")
int uprobe_gnutls_send(struct pt_regs *ctx) {
    return tls_write(ctx, (long)PT_REGS_PARM3(ctx));
}

SEC("uprobe/PR_Write")
int uprobe_pr_write(struct pt_regs *ctx) {
    return tls_write(ctx, (int)PT_REGS_PARM3(ctx));
}

SEC("uprobe/SSL_read")
int uprobe_ssl_read(struct pt_regs *ctx) {
    return tls_read(ctx, 0);
}

// SSL_read_ex(SSL *ssl, void *buf, size_t num, size_t *readbytes) returns 1 on
// success and stores the byte count in *readbytes.
SEC("uprobe/SSL_read_ex")
int uprobe_ssl_read_ex(struct pt_regs *ctx) {
    return tls_read(ctx, PT_REGS_PARM4(ctx));
}

SEC("uprobe/gnutls_record_recv")
int uprobe_gnutls_recv(struct pt_regs *ctx) {
    return tls_read(ctx, 0);
}

SEC("uprobe/PR_Read")
int uprobe_pr_read(struct pt_regs *ctx) {
    return tls_read(ctx, 0);
}

SEC("uretprobe/SSL_read")
int uretprobe_ssl_read(struct pt_regs *ctx) {
    return tls_read_return(ctx, (int)PT_REGS_RC(ctx), 0);
}

SEC("uretprobe/SSL_read_ex")
int uretprobe_ssl_read_ex(struct pt_regs *ctx) {
    return tls_read_return(ctx, (int)PT_REGS_RC(ctx), 1);
}

SEC("uretprobe/gnutls_record_recv")
int uretprobe_gnutls_recv(struct pt_regs *ctx) {
    return tls_read_return(ctx, (ssize_t)PT_REGS_RC(ctx), 0);
}

SEC("uretprobe/PR_Read")
int uretprobe_pr_read(struct pt_regs *ctx) {
    return tls_read_return(ctx, (int)PT_REGS_RC(ctx), 0);
}

// ========== Go crypto/tls ==========
// Go 1.17+ uses a register-based calling convention (ABIInternal) that
// differs from the C ABI.  The standard PT_REGS_PARMx macros do NOT apply.
//
//   func (c *Conn) Write(b []byte) (int, error)
//   func (c *Conn) Read(b []byte)  (int, error)
//
//   RAX = receiver (*Conn)
//   RBX = b.ptr  (ctx->bx)
//   RCX = b.len  (ctx->cx)
//   R14 = current goroutine (g), at entry and at every return
//   Return: RAX = n  (PT_REGS_RC / ctx->ax)
//
// net/http writes a request on one goroutine and reads the response on
// another, so the connection is the *Conn both of them hold. The reader is
// the goroutine, not the thread: Read blocks waiting for the response, the
// runtime parks the goroutine, and it usually wakes up on another thread.

SEC("uprobe/go_tls_write")
int uprobe_go_tls_write(struct pt_regs *ctx) {
    return track_request(KIND_GO_TLS, ctx->ax, (const char *)ctx->bx, (long)ctx->cx);
}

// Unlike the C TLS probes, this does not require a pending request. Go's
// net/http readLoop calls tls.Read BEFORE the writeLoop calls tls.Write (via
// bufio.Peek), so req_map is empty at Read entry. The Write happens between
// Read entry and Read return, so the return probe finds the request.
SEC("uprobe/go_tls_read")
int uprobe_go_tls_read(struct pt_regs *ctx) {
    return save_read_args(KIND_GO_TLS, ctx->ax, ctx->r14, ctx->bx, 0, 0);
}

// Attached as a plain uprobe at each RET of crypto/tls.(*Conn).Read
// (uretprobes crash Go programs), so RAX already holds n.
SEC("uretprobe/go_tls_read")
int uretprobe_go_tls_read(struct pt_regs *ctx) {
    return read_return(ctx, KIND_GO_TLS, ctx->r14, (long)PT_REGS_RC(ctx), 0);
}

// ========== Process Exec Tracepoint for Dynamic Binary Discovery ==========
// Fires on every process start so userspace can check if the new binary
// uses Go crypto/tls and attach uprobes before its first TLS call.

SEC("tracepoint/sched/sched_process_exec")
int tracepoint_exec(void *ctx) {
    struct exec_event_t event = {};
    event.pid = bpf_get_current_pid_tgid() >> 32;
    bpf_perf_event_output(ctx, &exec_events, BPF_F_CURRENT_CPU, &event, sizeof(event));
    return 0;
}
