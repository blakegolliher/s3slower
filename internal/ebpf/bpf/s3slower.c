// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
// S3Slower BPF program for tracing S3 client latency

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "Dual BSD/GPL";

// Data capture sizes. The request capture must hold the whole request head
// for Content-Length/Range to be visible; heads carrying an STS
// x-amz-security-token run past 1 KB.
#define MAX_DATA_SIZE 2048
#define MAX_RESP_SIZE 768
#define HTTP_CHECK_SIZE 8
#define TASK_COMM_LEN 16
// Reads shorter than this are not reported by themselves: a client that reads
// a response's head byte by byte (botocore reads its first line so after an
// Expect: 100-continue) has little of it to show until a longer read comes.
// No complete response is shorter.
#define MIN_RESP_SIZE 16
// Bytes of the start of a response that are kept when it came in such reads.
// When a client reads the final status line byte by byte (botocore does when
// an upload is rejected with 403/503), this is where the status comes from.
#define EARLY_RESP_SIZE 16
// Where the first digit of the status is in "HTTP/1.1 NNN".
#define STATUS_AT 9
// Steps taken through one read in search of the final response. Each is an
// interim response or MAX_RESP_SIZE bytes of one.
#define MAX_INTERIM_STEPS 32

// Client type constants
#define CLIENT_UNKNOWN  0
#define CLIENT_WARP     1
#define CLIENT_ELBENCHO 2
#define CLIENT_BOTO3    3
#define CLIENT_S3CMD    4
#define CLIENT_AWSCLI   5

// Event structure sent to userspace
struct event_t {
    __u64 timestamp_us;
    __u64 latency_us;
    __u32 pid;
    __u32 tid;
    __u32 fd;
    char comm[TASK_COMM_LEN];
    __u32 req_size;
    __u32 resp_size;
    __u32 actual_resp_bytes;
    __u8 is_partial;  // the start of the response was not seen, nor its status
    __u8 client_type;
    __u8 early_len;
    __u8 _pad;
    char data[MAX_DATA_SIZE];
    char resp_data[MAX_RESP_SIZE];
    char early_resp[EARLY_RESP_SIZE];
};

// Where the next bytes of a pending request's response belong.
#define RESP_HEAD 0     // to a response's head: early has its start, if any has come
#define RESP_INTERIM 1  // to the head of an interim response
#define RESP_LOST 2     // unknown: an interim response had no end that was found

// Request tracking structure
struct req_info_t {
    __u64 start_time;
    __u64 sent;       // bytes the client has written for the request so far
    __u32 resp_tail;  // the last bytes of the response, to find the end of a head
    __u8 resp_state;
    __u32 req_size;
    __u32 fd;
    __u8 client_type;
    __u8 early_len;
    char comm[TASK_COMM_LEN];
    char early[EARLY_RESP_SIZE];
    char data[MAX_DATA_SIZE];
};

// Read args source constants - prevents interference between return probes.
// When both kprobes and uprobes are attached, tracepoint_read_exit fires
// INSIDE SSL_read (before uretprobe_ssl_read) and would steal the
// read_args_map entry meant for the uretprobe.  The source tag lets
// each return probe ignore entries it didn't create.
#define READ_SRC_KPROBE  0
#define READ_SRC_UPROBE  1

// Identifies a connection of a process: by its file descriptor, or by the
// address of the TLS library's handle. All of the address counts, since memory
// is handed out from places that are more than 4 GiB apart.
struct conn_key_t {
    __u64 conn;
    __u32 pid;
    __u32 kind;
};
#define CONN_FILE 0
#define CONN_TLS 1

static __always_inline struct conn_key_t file_conn(__u32 pid, __s32 fd) {
    struct conn_key_t key = {.conn = (__u32)fd, .pid = pid, .kind = CONN_FILE};
    return key;
}

static __always_inline struct conn_key_t tls_conn(__u32 pid, __u64 handle) {
    struct conn_key_t key = {.conn = handle, .pid = pid, .kind = CONN_TLS};
    return key;
}

// Saves read() arguments from entry probe for use in return probe.
struct read_args_t {
    __u64 buf_ptr;
    __u64 readbytes_ptr; // SSL_read_ex: pointer to size_t output param
    __u64 conn;     // file descriptor or TLS handle, see conn_key_t
    __u8  source;   // READ_SRC_KPROBE or READ_SRC_UPROBE
    __u8  _pad[7];
    __u64 buf_len;  // readv, recvmsg: size of the buffer at buf_ptr; 0: no less than the read returns
};

// struct iovec and the start of struct user_msghdr, as a 64-bit process
// passes them to writev, readv, sendmsg and recvmsg.
struct user_iovec_t {
    __u64 base;
    __u64 len;
};
struct user_msghdr_t {
    __u64 name;
    __u32 namelen;
    __u32 _pad;
    __u64 iov;
    __u64 iovlen;
};

// Configuration map
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 2);
    __type(key, __u32);
    __type(value, __u64);
} config_map SEC(".maps");

// The request that is pending on each connection.
// LRU so entries that are never completed (a process exits with a request
// in flight, a missed response) are evicted instead of filling the map,
// which would stop all tracking.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 10240);
    __type(key, struct conn_key_t);
    __type(value, struct req_info_t);
} req_map SEC(".maps");

// Event output ring buffer
struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(key_size, sizeof(__u32));
    __uint(value_size, sizeof(__u32));
} events SEC(".maps");

// Per-CPU scratch space for event_t construction.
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

// Saves buffer pointers from read entry probes for return probes, keyed by
// pid_tgid. LRU for the same reason as req_map; entries of exiting threads
// are also removed by tracepoint_exit.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, __u64);
    __type(value, struct read_args_t);
} read_args_map SEC(".maps");

// Go TLS reads in progress, keyed by goroutine instead of thread: a
// goroutine blocked in crypto/tls.(*Conn).Read is often resumed on another
// OS thread, and many connections' read loops share a few threads, so a
// thread-keyed entry would be matched to the wrong Read return or none.
struct go_read_key_t {
    __u64 g;    // current goroutine: R14 in Go's register-based ABI
    __u32 pid;
    __u32 _pad;
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, struct go_read_key_t);
    __type(value, struct read_args_t);
} go_read_args SEC(".maps");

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

// Check if data starts an HTTP request: an S3-relevant method, complete, and
// the start of a target ("/..." or "http://..."). What follows a shorter write
// in data is zero.
// Responses ("HTTP/...") are deliberately not matched: s3slower traces the
// client side, and treating a local server's response writes as requests
// produced bogus events and extra perf-ring load.
static __always_inline int is_http_request(const char data[HTTP_CHECK_SIZE]) {
    char target;

    if (data[0] == 'G' && data[1] == 'E' && data[2] == 'T' && data[3] == ' ')
        target = data[4];
    else if (data[0] == 'P' && data[1] == 'U' && data[2] == 'T' && data[3] == ' ')
        target = data[4];
    else if (data[0] == 'H' && data[1] == 'E' && data[2] == 'A' && data[3] == 'D' && data[4] == ' ')
        target = data[5];
    else if (data[0] == 'P' && data[1] == 'O' && data[2] == 'S' && data[3] == 'T' && data[4] == ' ')
        target = data[5];
    else if (data[0] == 'D' && data[1] == 'E' && data[2] == 'L' && data[3] == 'E' && data[4] == 'T' &&
             data[5] == 'E' && data[6] == ' ')
        target = data[7];
    else
        return 0;
    return target == '/' || target == 'h';
}

// ========== Following a Response ==========
// The final response is what completes a request. Interim ones (100 Continue,
// 103 Early Hints) come before it, in reads of their own or together with it,
// and any of them can be cut in two between reads. So each pending request
// keeps where in its response the client has got to.
//
// This is not a parser of HTTP. It needs to know where a head ends, which is
// at the first empty line, and the first digit of its status.

// Reports whether a head ends with the byte that was last shifted into tail:
// CR LF CR LF, or with line ends of LF alone.
static __always_inline int head_ends(__u32 tail) {
    return (tail & 0xffffff) == 0x0a0d0a || (tail & 0xffff) == 0x0a0a;
}

static __always_inline int is_response_start(const char *data) {
    return data[0] == 'H' && data[1] == 'T' && data[2] == 'T' && data[3] == 'P' && data[4] == '/';
}

static __always_inline void next_response(struct req_info_t *req) {
    req->resp_state = RESP_HEAD;
    req->resp_tail = 0;
    req->early_len = 0;
}

// Takes in a read of less than MIN_RESP_SIZE bytes. Returns 1 if the head of
// the final response ended with it.
static __always_inline int take_short_read(struct req_info_t *req, const char data[MIN_RESP_SIZE], __u32 len) {
    if (req->resp_state == RESP_LOST)
        return 0;

    for (int i = 0; i < MIN_RESP_SIZE - 1; i++) {
        if (i >= len)
            break;
        __u8 c = data[i];
        __u32 tail = req->resp_tail << 8 | c;
        req->resp_tail = tail;

        if (req->resp_state == RESP_HEAD) {
            __u32 n = req->early_len;
            if (n < EARLY_RESP_SIZE) {
                req->early[n & (EARLY_RESP_SIZE - 1)] = c;
                req->early_len = n + 1;
            }
            if (n == STATUS_AT && c == '1' && is_response_start(req->early))
                req->resp_state = RESP_INTERIM;
        }
        if (head_ends(tail)) {
            if (req->resp_state == RESP_HEAD && is_response_start(req->early))
                return 1;
            next_response(req);
        }
    }
    return 0;
}

// Reports whether data, at the start of a longer read, begins the head of an
// interim response or goes on with one of which early has the start.
static __always_inline int begins_interim(struct req_info_t *req, const char data[MIN_RESP_SIZE]) {
    // This comes first: with it, what is in early was a look ahead (MSG_PEEK)
    // at the same bytes.
    if (is_response_start(data))
        return data[STATUS_AT] == '1';
    __u32 before = req->early_len;
    if (before == 0 || before > STATUS_AT || req->early[0] != 'H')
        return 0;  // no response, or take_short_read has seen the status
    for (int i = 0; i < STATUS_AT; i++) {
        if (i + before == STATUS_AT)
            return data[i] == '1';
    }
    return 0;
}

// The verifier goes through a loop step by step, and through all that follows
// it once more for each way out of it. It gives up after a million
// instructions. A function that is not static it checks once and by itself
// (since Linux 5.6), and those who call it get a number it knows nothing about.
// So the loops over the bytes of a head are in such functions, which take
// numbers only. TestKernelAcceptsPrograms shows what a change costs.

// Returns the number of bytes up to the end of the head that goes on in the
// first n bytes of the scratch event's resp_data, or 0 if it does not end
// there. tail has the last bytes before those.
__noinline __u32 find_head_end(__u32 tail, __u32 n) {
    __u32 zero = 0;
    struct event_t *scratch = bpf_map_lookup_elem(&event_heap, &zero);
    if (!scratch)
        return 0;
    for (__u32 i = 0; i < MAX_RESP_SIZE; i++) {
        if (i >= n)
            break;
        tail = tail << 8 | (__u8)scratch->resp_data[i];
        if (head_ends(tail))
            return i + 1;
    }
    return 0;
}

// The bytes of a read that are still to be looked at.
struct unread_t {
    __u64 ptr;
    __u64 len;
};

// Finds the final response in what a read returned, and leaves its first bytes
// in rest. Returns 0 if it has not begun, or no more than a few bytes of it
// have, which are kept.
static __always_inline int find_final_response(struct req_info_t *req, struct unread_t *rest) {
    __u32 zero = 0;
    struct event_t *scratch = bpf_map_lookup_elem(&event_heap, &zero);
    if (!scratch)
        return 0;

    for (int step = 0; step < MAX_INTERIM_STEPS; step++) {
        __u64 len = rest->len;
        if (len == 0)
            return 0;

        char start[MIN_RESP_SIZE] = {};
        __u32 n = len < MIN_RESP_SIZE ? len : MIN_RESP_SIZE;
        if (bpf_probe_read_user(start, n, (const void *)rest->ptr) < 0)
            return len >= MIN_RESP_SIZE;  // userspace will find no status
        if (len < MIN_RESP_SIZE)
            return take_short_read(req, start, len);

        // A read that begins with a status line begins a response, whatever
        // was thought to come.
        if (step == 0 && req->resp_state != RESP_HEAD && is_response_start(start))
            next_response(req);
        if (req->resp_state == RESP_LOST)
            return 1;
        if (req->resp_state == RESP_HEAD) {
            if (!begins_interim(req, start))
                return 1;
            next_response(req);
            req->resp_state = RESP_INTERIM;
        }

        // Go on to the end of the interim response.
        n = len < MAX_RESP_SIZE ? len : MAX_RESP_SIZE;
        if (bpf_probe_read_user(scratch->resp_data, n, (const void *)rest->ptr) < 0)
            break;
        __u32 used = find_head_end(req->resp_tail, n);
        if (used > 0) {
            next_response(req);
        } else {
            used = n;
            __u8 last[4] = {};
            bpf_probe_read_user(last, sizeof(last), (const void *)(rest->ptr + n - sizeof(last)));
            req->resp_tail = (__u32)last[0] << 24 | last[1] << 16 | last[2] << 8 | last[3];
        }
        rest->ptr += used;
        rest->len -= used;
    }
    if (rest->len > 0)
        req->resp_state = RESP_LOST;
    return 0;
}

// ========== Following a Request ==========

// "\ncontent-length:" as the last 16 bytes read, with 0x20 set in each, which
// makes letters small and changes nothing else that matters here.
#define CONTENT_LENGTH_HI 0x2a636f6e74656e74ULL
#define CONTENT_LENGTH_LO 0x2d6c656e6774683aULL

// Keeps the compiler from working out var in another way than is written. A
// check that it moves to another register is no check to the verifier.
#define HIDDEN(var) asm volatile("" : "+r"(var))

// Looks through the head of the pending request on a connection. Returns 0 if its end was
// not captured, else the number of bytes up to that and, in the upper half, up
// to the value of Content-Length (0 if there is none).
__noinline __u32 scan_request_head(__u64 conn, __u32 pid, __u32 kind) {
    struct conn_key_t key = {.conn = conn, .pid = pid, .kind = kind};
    struct req_info_t *req = bpf_map_lookup_elem(&req_map, &key);
    if (!req)
        return 0;

    __u32 size = req->req_size, length_at = 0, tail = 0;
    __u64 hi = 0, lo = 0;
    for (__u32 i = 0; i < MAX_DATA_SIZE; i++) {
        if (i >= size)
            break;
        __u8 c = req->data[i];
        tail = tail << 8 | c;
        if (head_ends(tail))
            return length_at << 16 | (i + 1);
        hi = hi << 8 | lo >> 56;
        lo = lo << 8 | (c | 0x20);
        // In one comparison, after which the verifier does not know hi and lo:
        // it would go on with the known values and the unknown ones separately.
        __u64 differs = (hi ^ CONTENT_LENGTH_HI) | (lo ^ CONTENT_LENGTH_LO);
        HIDDEN(differs);
        if (!differs)
            length_at = i + 1;
    }
    return 0;
}

// Reports whether the pending request at key was sent to its end, or may have
// been: a write that looks like a request is then the next one, whose
// predecessor's response was missed. Before the end it is part of the body,
// which can hold anything.
//
// sent can be too high, since a write is counted when it begins and the system
// may take less of it. What looks like a request is then taken for one. It is
// too low if the client gave up the upload and still uses the connection, as
// after a rejection in answer to Expect: 100-continue, or if part of the body
// was sent in a way that is not seen (splice, io_uring). That matters only if
// the response was missed as well. The next request is then taken for the rest
// of the upload, and its response for the upload's.
static __always_inline int request_is_sent(struct req_info_t *req, const struct conn_key_t *key) {
    if (req->data[0] != 'P')
        return 1;  // only PUT and POST have a body
    __u32 found = scan_request_head(key->conn, key->pid, key->kind);
    __u32 head_size = found & 0xffff, length_at = found >> 16;
    if (head_size == 0 || length_at == 0)
        return 1;  // there is no telling

    __u64 length = 0;
    for (int i = 0; i < 20; i++) {
        __u32 pos = length_at + i;
        HIDDEN(pos);
        if (pos >= MAX_DATA_SIZE)
            break;
        __u8 c = req->data[pos];
        if (c == ' ' || c == '\t')
            continue;
        if (c < '0' || c > '9')
            break;
        length = length * 10 + (c - '0');
    }
    return req->sent >= head_size + length;
}

// Records a pending request if buf (count bytes being written, of total in this
// call) starts an HTTP request. key identifies the connection for the matching
// read; the event has the lower half of its number.
static __always_inline int track_request(struct conn_key_t key, const char *buf, __u64 count, __u64 total) {
    char check[HTTP_CHECK_SIZE] = {};
    __u32 size = count < HTTP_CHECK_SIZE ? count : HTTP_CHECK_SIZE;
    if (bpf_probe_read_user(check, size, buf) < 0)
        return 0;
    int starts_request = is_http_request(check);

    // What is written while a request is pending is the rest of it, unless all
    // of it was sent. The time it began at stays.
    struct req_info_t *pending = bpf_map_lookup_elem(&req_map, &key);
    if (pending && !(starts_request && request_is_sent(pending, &key))) {
        pending->sent += total;
        return 0;
    }
    if (!starts_request)
        return 0;

    // Build req_info in per-CPU scratch space (too large for stack)
    __u32 zero = 0;
    struct req_info_t *req = bpf_map_lookup_elem(&req_heap, &zero);
    if (!req)
        return 0;

    req->start_time = bpf_ktime_get_ns() / 1000;
    req->req_size = count;
    req->fd = key.conn;
    req->sent = total;
    next_response(req);
    bpf_get_current_comm(&req->comm, sizeof(req->comm));
    req->client_type = detect_client_type(req->comm);

    // Copy only what was written: reading past the end of a short buffer
    // can fault, which zeroes the whole capture. Userspace parses
    // data[:min(req_size, MAX_DATA_SIZE)], so stale scratch bytes are ignored.
    __u32 n = count < MAX_DATA_SIZE ? count : MAX_DATA_SIZE;
    bpf_probe_read_user(req->data, n, buf);

    bpf_map_update_elem(&req_map, &key, req, BPF_ANY);
    return 0;
}

// Emits the event for a pending request, whose final response has started
// arriving in buf_ptr, then forgets the request.
static __always_inline int complete_request(void *ctx, struct req_info_t *req, const struct conn_key_t *req_key,
                                            __u64 buf_ptr, __u32 resp_bytes) {
    __u64 now = bpf_ktime_get_ns() / 1000;
    __u64 latency_us = now - req->start_time;
    if (should_filter_latency(latency_us)) {
        bpf_map_delete_elem(&req_map, req_key);
        return 0;
    }

    __u32 zero = 0;
    struct event_t *event = bpf_map_lookup_elem(&event_heap, &zero);
    if (!event) {
        bpf_map_delete_elem(&req_map, req_key);
        return 0;
    }

    event->timestamp_us = now;
    event->latency_us = latency_us;
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    event->pid = pid_tgid >> 32;
    event->tid = pid_tgid & 0xFFFFFFFF;
    event->fd = req->fd;
    __builtin_memcpy(event->comm, req->comm, TASK_COMM_LEN);
    event->req_size = req->req_size;
    event->resp_size = resp_bytes;
    event->actual_resp_bytes = resp_bytes;
    event->client_type = req->client_type;
    event->early_len = req->early_len;
    __builtin_memcpy(event->early_resp, req->early, EARLY_RESP_SIZE);
    // Two halves: clang only inlines __builtin_memcpy up to ~1 KB, and BPF
    // has no memcpy to call.
    __builtin_memcpy(event->data, req->data, MAX_DATA_SIZE / 2);
    __builtin_memcpy(event->data + MAX_DATA_SIZE / 2, req->data + MAX_DATA_SIZE / 2, MAX_DATA_SIZE / 2);

    // As for requests: copy only the bytes this read returned.
    __u32 n = resp_bytes < MAX_RESP_SIZE ? resp_bytes : MAX_RESP_SIZE;
    bpf_probe_read_user(event->resp_data, n, (const char *)buf_ptr);
    int seen_before = req->early_len > 0 && req->early[0] == 'H';
    event->is_partial = !seen_before && !(resp_bytes >= MIN_RESP_SIZE && is_response_start(event->resp_data));

    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, event, sizeof(*event));
    bpf_map_delete_elem(&req_map, req_key);

    return 0;
}

// Takes in what a read returned: len bytes at buf_ptr. Reports the request that
// is pending at req_key if its final response has begun.
static __noinline int take_response(void *ctx, const struct conn_key_t *req_key, __u64 buf_ptr, __u64 len) {
    struct req_info_t *req = bpf_map_lookup_elem(&req_map, req_key);
    if (!req)
        return 0;
    struct unread_t rest = {.ptr = buf_ptr, .len = len};
    if (!find_final_response(req, &rest))
        return 0;
    return complete_request(ctx, req, req_key, rest.ptr, rest.len);
}

// ========== Write/Send Entry Probes ==========

SEC("kprobe/sys_write")
int kprobe_sys_write(struct pt_regs *ctx) {
    __u32 pid = bpf_get_current_pid_tgid() >> 32;

    if (should_filter_pid(pid))
        return 0;

    int fd = (int)PT_REGS_PARM1(ctx);
    const char *buf = (const char *)PT_REGS_PARM2(ctx);
    __u64 count = (size_t)PT_REGS_PARM3(ctx);

    if (fd < 3 || count == 0)
        return 0;

    return track_request(file_conn(pid, fd), buf, count, count);
}

// sendto(int fd, void *buff, size_t len, unsigned flags, ...) - same first 3 args as write
SEC("kprobe/sys_sendto")
int kprobe_sys_sendto(struct pt_regs *ctx) {
    __u32 pid = bpf_get_current_pid_tgid() >> 32;

    if (should_filter_pid(pid))
        return 0;

    int fd = (int)PT_REGS_PARM1(ctx);
    const char *buf = (const char *)PT_REGS_PARM2(ctx);
    __u64 count = (size_t)PT_REGS_PARM3(ctx);

    if (fd < 3 || count == 0)
        return 0;

    return track_request(file_conn(pid, fd), buf, count, count);
}

// Reads the first buffer of the vector a writev, readv, sendmsg or recvmsg
// call is given: -1 if there is none. It can be empty.
//
// Only the first is looked at. A client that writes a vector builds the
// request's head in one buffer and puts it first, the body after it (hyper
// does, and with it the AWS SDK for Rust); and the kernel fills a read's
// buffers in order, so a response starts in the first.
static __always_inline int first_iovec(__u64 vec, __u64 vlen, struct user_iovec_t *first) {
    if (vlen == 0)
        return -1;
    if (bpf_probe_read_user(first, sizeof(*first), (const void *)vec) < 0)
        return -1;
    return 0;
}

// Adds up the sizes of the buffers of a vector. One of more buffers than are
// looked at counts as more than any upload has: what comes next may then be
// taken for a request, but no request for part of an upload.
#define MAX_IOVECS 8
#define SIZE_UNKNOWN (1ULL << 48)
static __always_inline __u64 iovec_size(__u64 vec, __u64 vlen) {
    if (vlen > MAX_IOVECS)
        return SIZE_UNKNOWN;
    struct user_iovec_t v[MAX_IOVECS] = {};
    __u32 n = vlen;
    if (bpf_probe_read_user(v, n * sizeof(v[0]), (const void *)vec) < 0)
        return SIZE_UNKNOWN;
    __u64 size = 0;
    for (int i = 0; i < MAX_IOVECS; i++)
        size += v[i].len;
    return size;
}

// writev(unsigned long fd, const struct iovec *vec, unsigned long vlen, ...)
SEC("kprobe/sys_writev")
int kprobe_sys_writev(struct pt_regs *ctx) {
    __u32 pid = bpf_get_current_pid_tgid() >> 32;

    if (should_filter_pid(pid))
        return 0;

    int fd = (int)PT_REGS_PARM1(ctx);
    if (fd < 3)
        return 0;

    __u64 vec = PT_REGS_PARM2(ctx), vlen = PT_REGS_PARM3(ctx);
    struct user_iovec_t first = {};
    if (first_iovec(vec, vlen, &first) < 0)
        return 0;

    return track_request(file_conn(pid, fd), (const char *)first.base, first.len, iovec_size(vec, vlen));
}

// sendmsg(int fd, struct user_msghdr *msg, unsigned flags, ...)
SEC("kprobe/sys_sendmsg")
int kprobe_sys_sendmsg(struct pt_regs *ctx) {
    __u32 pid = bpf_get_current_pid_tgid() >> 32;

    if (should_filter_pid(pid))
        return 0;

    int fd = (int)PT_REGS_PARM1(ctx);
    if (fd < 3)
        return 0;

    struct user_msghdr_t msg = {};
    if (bpf_probe_read_user(&msg, sizeof(msg), (const void *)PT_REGS_PARM2(ctx)) < 0)
        return 0;
    struct user_iovec_t first = {};
    if (first_iovec(msg.iov, msg.iovlen, &first) < 0)
        return 0;

    return track_request(file_conn(pid, fd), (const char *)first.base, first.len,
                         iovec_size(msg.iov, msg.iovlen));
}

// do_sendfile(int out_fd, int in_fd, loff_t *ppos, size_t count, loff_t max)
//
// Go's HTTP client sends the body of an upload this way if it comes from a file.
SEC("kprobe/sys_sendfile")
int kprobe_sys_sendfile(struct pt_regs *ctx) {
    __u32 pid = bpf_get_current_pid_tgid() >> 32;

    if (should_filter_pid(pid))
        return 0;

    struct conn_key_t key = file_conn(pid, PT_REGS_PARM1(ctx));
    struct req_info_t *pending = bpf_map_lookup_elem(&req_map, &key);
    if (pending)
        pending->sent += PT_REGS_PARM4(ctx);
    return 0;
}

// connect(int fd, struct sockaddr *addr, int len)
//
// A file descriptor that is connected is a new connection, whatever was left
// unanswered on the last one that had its number.
SEC("kprobe/sys_connect")
int kprobe_sys_connect(struct pt_regs *ctx) {
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    struct conn_key_t key = file_conn(pid, PT_REGS_PARM1(ctx));

    bpf_map_delete_elem(&req_map, &key);
    return 0;
}

// TLS probes key requests by connection: the handle the library is called
// with (SSL *, gnutls_session_t, PRFileDesc *, struct s2n_connection *),
// which is the first argument of every write and read call. The thread
// cannot be used: an event loop (curl in parallel mode, asyncio) drives many
// connections from one thread, and a request written by one thread may have
// its response read by another.

// SSL_free, gnutls_deinit, PR_Close, s2n_connection_free: the function that
// ends a TLS connection, which takes the handle first. The memory of a handle
// that was freed is often given to the next one.
SEC("uprobe/tls_free")
int uprobe_tls_free(struct pt_regs *ctx) {
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    struct conn_key_t key = tls_conn(pid, PT_REGS_PARM1(ctx));

    bpf_map_delete_elem(&req_map, &key);
    return 0;
}

SEC("uprobe/SSL_write")
int uprobe_ssl_write(struct pt_regs *ctx) {
    __u32 pid = bpf_get_current_pid_tgid() >> 32;

    if (should_filter_pid(pid))
        return 0;

    const char *buf = (const char *)PT_REGS_PARM2(ctx);
    int num = (int)PT_REGS_PARM3(ctx);
    if (num <= 0)
        return 0;

    return track_request(tls_conn(pid, PT_REGS_PARM1(ctx)), buf, num, num);
}

SEC("uprobe/gnutls_record_send")
int uprobe_gnutls_send(struct pt_regs *ctx) {
    __u32 pid = bpf_get_current_pid_tgid() >> 32;

    if (should_filter_pid(pid))
        return 0;

    const char *data = (const char *)PT_REGS_PARM2(ctx);
    size_t data_size = (size_t)PT_REGS_PARM3(ctx);
    if (data_size == 0)
        return 0;

    return track_request(tls_conn(pid, PT_REGS_PARM1(ctx)), data, data_size, data_size);
}

SEC("uprobe/PR_Write")
int uprobe_pr_write(struct pt_regs *ctx) {
    __u32 pid = bpf_get_current_pid_tgid() >> 32;

    if (should_filter_pid(pid))
        return 0;

    const char *buf = (const char *)PT_REGS_PARM2(ctx);
    int amount = (int)PT_REGS_PARM3(ctx);
    if (amount <= 0)
        return 0;

    return track_request(tls_conn(pid, PT_REGS_PARM1(ctx)), buf, amount, amount);
}

// ========== Read Entry Probes (save buffer pointer for return probes) ==========

// Returns 1 if a request is pending on fd, which is all that makes a read
// of interest. If none is, drops any entry a read left whose return was
// not seen, so that this read's return cannot consume it.
static __always_inline int read_is_awaited(__u64 pid_tgid, int fd) {
    struct conn_key_t req_key = file_conn(pid_tgid >> 32, fd);
    if (bpf_map_lookup_elem(&req_map, &req_key))
        return 1;

    struct read_args_t *stale = bpf_map_lookup_elem(&read_args_map, &pid_tgid);
    if (stale && stale->source == READ_SRC_KPROBE)
        bpf_map_delete_elem(&read_args_map, &pid_tgid);
    return 0;
}

// Saves where a read on fd will put its bytes, for its return probe.
static __always_inline int save_read(__u64 pid_tgid, int fd, __u64 buf, __u64 buf_len) {
    struct read_args_t args = {};
    args.buf_ptr = buf;
    args.buf_len = buf_len;
    args.conn = (__u32)fd;
    args.source = READ_SRC_KPROBE;
    bpf_map_update_elem(&read_args_map, &pid_tgid, &args, BPF_ANY);
    return 0;
}

// Shared body of the read() and recvfrom() kprobes: both take
// (fd, buffer, size) first.
static __always_inline int kprobe_read_common(struct pt_regs *ctx) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();

    if (should_filter_pid(pid_tgid >> 32))
        return 0;

    int fd = (int)PT_REGS_PARM1(ctx);
    if (fd < 3 || !read_is_awaited(pid_tgid, fd))
        return 0;

    return save_read(pid_tgid, fd, (__u64)PT_REGS_PARM2(ctx), 0);
}

SEC("kprobe/sys_read")
int kprobe_sys_read(struct pt_regs *ctx) {
    return kprobe_read_common(ctx);
}

// recvfrom(int fd, void *ubuf, size_t size, unsigned flags, ...)
SEC("kprobe/sys_recvfrom")
int kprobe_sys_recvfrom(struct pt_regs *ctx) {
    return kprobe_read_common(ctx);
}

// readv(unsigned long fd, const struct iovec *vec, unsigned long vlen, ...)
SEC("kprobe/sys_readv")
int kprobe_sys_readv(struct pt_regs *ctx) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();

    if (should_filter_pid(pid_tgid >> 32))
        return 0;

    int fd = (int)PT_REGS_PARM1(ctx);
    if (fd < 3 || !read_is_awaited(pid_tgid, fd))
        return 0;

    struct user_iovec_t first = {};
    if (first_iovec((__u64)PT_REGS_PARM2(ctx), (__u64)PT_REGS_PARM3(ctx), &first) < 0 || first.len == 0)
        return 0;

    return save_read(pid_tgid, fd, first.base, first.len);
}

// recvmsg(int fd, struct user_msghdr *msg, unsigned flags, ...)
SEC("kprobe/sys_recvmsg")
int kprobe_sys_recvmsg(struct pt_regs *ctx) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();

    if (should_filter_pid(pid_tgid >> 32))
        return 0;

    int fd = (int)PT_REGS_PARM1(ctx);
    if (fd < 3 || !read_is_awaited(pid_tgid, fd))
        return 0;

    struct user_msghdr_t msg = {};
    if (bpf_probe_read_user(&msg, sizeof(msg), (const void *)PT_REGS_PARM2(ctx)) < 0)
        return 0;
    struct user_iovec_t first = {};
    if (first_iovec(msg.iov, msg.iovlen, &first) < 0 || first.len == 0)
        return 0;

    return save_read(pid_tgid, fd, first.base, first.len);
}

SEC("uprobe/SSL_read")
int uprobe_ssl_read(struct pt_regs *ctx) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;

    if (should_filter_pid(pid))
        return 0;

    struct conn_key_t req_key = tls_conn(pid, PT_REGS_PARM1(ctx));
    if (!bpf_map_lookup_elem(&req_map, &req_key))
        return 0;

    const char *buf = (const char *)PT_REGS_PARM2(ctx);

    struct read_args_t args = {};
    args.buf_ptr = (__u64)buf;
    args.conn = req_key.conn;  // carry the connection to the return probe
    args.source = READ_SRC_UPROBE;
    bpf_map_update_elem(&read_args_map, &pid_tgid, &args, BPF_ANY);
    return 0;
}

// SSL_read_ex(SSL *ssl, void *buf, size_t num, size_t *readbytes)
// Unlike SSL_read, the byte count is in *readbytes, not the return value.
SEC("uprobe/SSL_read_ex")
int uprobe_ssl_read_ex(struct pt_regs *ctx) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;

    if (should_filter_pid(pid))
        return 0;

    struct conn_key_t req_key = tls_conn(pid, PT_REGS_PARM1(ctx));
    if (!bpf_map_lookup_elem(&req_map, &req_key))
        return 0;

    const char *buf = (const char *)PT_REGS_PARM2(ctx);
    const size_t *readbytes = (const size_t *)PT_REGS_PARM4(ctx);

    struct read_args_t args = {};
    args.buf_ptr = (__u64)buf;
    args.readbytes_ptr = (__u64)readbytes;
    args.conn = req_key.conn;  // carry the connection to the return probe
    args.source = READ_SRC_UPROBE;
    bpf_map_update_elem(&read_args_map, &pid_tgid, &args, BPF_ANY);
    return 0;
}

SEC("uprobe/gnutls_record_recv")
int uprobe_gnutls_recv(struct pt_regs *ctx) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;

    if (should_filter_pid(pid))
        return 0;

    struct conn_key_t req_key = tls_conn(pid, PT_REGS_PARM1(ctx));
    if (!bpf_map_lookup_elem(&req_map, &req_key))
        return 0;

    const char *buf = (const char *)PT_REGS_PARM2(ctx);

    struct read_args_t args = {};
    args.buf_ptr = (__u64)buf;
    args.conn = req_key.conn;  // carry the connection to the return probe
    args.source = READ_SRC_UPROBE;
    bpf_map_update_elem(&read_args_map, &pid_tgid, &args, BPF_ANY);
    return 0;
}

SEC("uprobe/PR_Read")
int uprobe_pr_read(struct pt_regs *ctx) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;

    if (should_filter_pid(pid))
        return 0;

    struct conn_key_t req_key = tls_conn(pid, PT_REGS_PARM1(ctx));
    if (!bpf_map_lookup_elem(&req_map, &req_key))
        return 0;

    const char *buf = (const char *)PT_REGS_PARM2(ctx);

    struct read_args_t args = {};
    args.buf_ptr = (__u64)buf;
    args.conn = req_key.conn;  // carry the connection to the return probe
    args.source = READ_SRC_UPROBE;
    bpf_map_update_elem(&read_args_map, &pid_tgid, &args, BPF_ANY);
    return 0;
}

// ========== Read/Recv Return Probes ==========
// Each return probe consumes the read_args entry its entry probe saved, and
// completes the pending request if the final response has begun.

// A read(), recvfrom(), readv() or recvmsg() returns ret (plain HTTP). It is
// below 2 GiB: the kernel reads no more at a time (MAX_RW_COUNT).
static __always_inline int read_returned(void *ctx, __s64 ret) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;

    if (should_filter_pid(pid))
        return 0;

    // Look up saved read arguments from entry probe
    struct read_args_t *args = bpf_map_lookup_elem(&read_args_map, &pid_tgid);
    if (!args)
        return 0;

    // Only consume entries created by the kprobes.
    // Uprobe entries use the same map+key; touching them here would
    // prevent the matching uretprobe from ever seeing them.
    if (args->source != READ_SRC_KPROBE)
        return 0;

    __u64 buf_ptr = args->buf_ptr;
    __u64 buf_len = args->buf_len;
    __s32 fd = args->conn;
    // Consume the entry even if the read failed (e.g. EAGAIN): a leftover
    // entry would be picked up by a later read on another fd.
    bpf_map_delete_elem(&read_args_map, &pid_tgid);

    if (ret <= 0)
        return 0;
    // A vector read may have gone on into its next buffer: what is at
    // buf_ptr ends with the first.
    __u32 got = ret;
    if (buf_len && buf_len < got)
        got = buf_len;

    // kprobes key requests by real FD, not TID
    struct conn_key_t req_key = file_conn(pid, fd);
    return take_response(ctx, &req_key, buf_ptr, got);
}

// What the kernel passes to a program on a tracepoint syscalls/sys_exit_*.
struct sys_exit_t {
    __u64 regs;
    __u64 nr;
    __s64 ret;
};

// On the tracepoints of all four calls. A kretprobe on the functions they call
// would follow only as many calls at a time as there are CPUs, twice over, and
// miss the return of the others: threads that wait for input are in the middle
// of a call. It would also make every thread of the host that reads wait for
// the others that do.
SEC("tracepoint/syscalls/sys_exit_read")
int tracepoint_read_exit(struct sys_exit_t *ctx) {
    return read_returned(ctx, ctx->ret);
}

// For the system calls of 32-bit programs, which the tracepoints leave out,
// and for all where there are no tracepoints. The upper half of the register
// is not to be relied on: __sys_recvfrom returns an int.
SEC("kretprobe/sys_read")
int kretprobe_read_exit(struct pt_regs *ctx) {
    return read_returned(ctx, (int)PT_REGS_RC(ctx));
}

// Shared body of the TLS-library read uretprobes. resp_bytes is the
// number of plaintext bytes the call returned (<= 0: nothing to do).
static __always_inline int uret_read_common(struct pt_regs *ctx, __s64 resp_bytes) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;

    if (should_filter_pid(pid))
        return 0;

    struct read_args_t *args = bpf_map_lookup_elem(&read_args_map, &pid_tgid);
    if (!args)
        return 0;

    // Only consume entries created by uprobe read probes
    if (args->source != READ_SRC_UPROBE)
        return 0;

    __u64 buf_ptr = args->buf_ptr;
    __u64 handle = args->conn;  // the connection saved at entry
    // Consume the entry even if the read failed (e.g. SSL_ERROR_WANT_READ).
    bpf_map_delete_elem(&read_args_map, &pid_tgid);

    if (resp_bytes <= 0)
        return 0;

    struct conn_key_t req_key = tls_conn(pid, handle);
    return take_response(ctx, &req_key, buf_ptr, resp_bytes);
}

SEC("uretprobe/SSL_read")
int uretprobe_ssl_read(struct pt_regs *ctx) {
    return uret_read_common(ctx, (int)PT_REGS_RC(ctx));
}

// SSL_read_ex returns 1 on success; actual byte count is in *readbytes (PARM4).
SEC("uretprobe/SSL_read_ex")
int uretprobe_ssl_read_ex(struct pt_regs *ctx) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u64 actual_bytes = 0;

    struct read_args_t *args = bpf_map_lookup_elem(&read_args_map, &pid_tgid);
    if (args && args->source == READ_SRC_UPROBE && args->readbytes_ptr && (int)PT_REGS_RC(ctx) > 0)
        bpf_probe_read_user(&actual_bytes, sizeof(actual_bytes), (const void *)args->readbytes_ptr);

    // Called even on failure so the read_args entry is consumed.
    return uret_read_common(ctx, (__s64)actual_bytes);
}

SEC("uretprobe/gnutls_record_recv")
int uretprobe_gnutls_recv(struct pt_regs *ctx) {
    return uret_read_common(ctx, (ssize_t)PT_REGS_RC(ctx));
}

SEC("uretprobe/PR_Read")
int uretprobe_pr_read(struct pt_regs *ctx) {
    return uret_read_common(ctx, (int)PT_REGS_RC(ctx));
}

// ========== Go crypto/tls Probes ==========
// Go 1.17+ uses a register-based calling convention (ABIInternal) that
// differs from the C ABI.  The standard PT_REGS_PARMx macros do NOT apply.
//
//   func (c *Conn) Write(b []byte) (int, error)
//   func (c *Conn) Read(b []byte)  (int, error)
//
//   RAX = receiver (*Conn)
//   RBX = b.ptr  (ctx->bx)
//   RCX = b.len  (ctx->cx)
//   Return: RAX = n  (PT_REGS_RC / ctx->ax)
//
// Go net/http uses separate goroutines (and OS threads) for writing
// and reading on the same connection.  Keying req_map by TID would
// fail because Write and Read run on different threads.  Instead we
// key by the *Conn pointer (RAX), which is the same for both.

SEC("uprobe/go_tls_write")
int uprobe_go_tls_write(struct pt_regs *ctx) {
    __u32 pid = bpf_get_current_pid_tgid() >> 32;

    if (should_filter_pid(pid))
        return 0;

    // Go ABI: RAX = *Conn, RBX = buf pointer, RCX = buf length
    __u64 handle = ctx->ax;
    const char *buf = (const char *)ctx->bx;
    int num = (int)ctx->cx;
    if (num <= 0)
        return 0;

    return track_request(tls_conn(pid, handle), buf, num, num);
}

// func (c *Conn) Close() error
SEC("uprobe/go_tls_close")
int uprobe_go_tls_close(struct pt_regs *ctx) {
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    struct conn_key_t key = tls_conn(pid, ctx->ax);

    bpf_map_delete_elem(&req_map, &key);
    return 0;
}

SEC("uprobe/go_tls_read")
int uprobe_go_tls_read(struct pt_regs *ctx) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;

    if (should_filter_pid(pid))
        return 0;

    // Go ABI: RAX = *Conn, RBX = output buffer pointer, R14 = goroutine
    __u64 handle = ctx->ax;
    const char *buf = (const char *)ctx->bx;

    // Unlike the C TLS probes, we do NOT check req_map here.
    // Go's net/http readLoop calls tls.Read BEFORE the writeLoop
    // calls tls.Write (via bufio.Peek), so req_map is empty at
    // Read entry. The Write happens between Read entry and Read
    // return, so the return probe will find the req_map entry.
    struct read_args_t args = {};
    args.buf_ptr = (__u64)buf;
    args.conn = handle;  // carry the connection to the return probe
    args.source = READ_SRC_UPROBE;

    struct go_read_key_t key = {};
    key.g = ctx->r14;
    key.pid = pid;
    bpf_map_update_elem(&go_read_args, &key, &args, BPF_ANY);
    return 0;
}

SEC("uretprobe/go_tls_read")
int uretprobe_go_tls_read(struct pt_regs *ctx) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;

    if (should_filter_pid(pid))
        return 0;

    // R14 still holds the goroutine at Read's RET instructions, whichever
    // thread the goroutine is running on now.
    struct go_read_key_t key = {};
    key.g = ctx->r14;
    key.pid = pid;
    struct read_args_t *args = bpf_map_lookup_elem(&go_read_args, &key);
    if (!args)
        return 0;

    __u64 buf_ptr = args->buf_ptr;
    __u64 handle = args->conn;  // the connection saved at entry
    bpf_map_delete_elem(&go_read_args, &key);

    // Go ABI: RAX = bytes read (same register as C return value)
    int ret = (int)PT_REGS_RC(ctx);
    if (ret <= 0)
        return 0;

    struct conn_key_t req_key = tls_conn(pid, handle);
    return take_response(ctx, &req_key, buf_ptr, ret);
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

// ========== Thread Exit Cleanup ==========
// Fires for every exiting thread. A thread that exits inside a TLS read
// (e.g. an idle keep-alive reader when a short-lived CLI exits) never runs
// the return probe, so drop its per-thread read state here. Requests are
// keyed by fd or connection and cannot be found by thread; LRU eviction
// handles those.

SEC("tracepoint/sched/sched_process_exit")
int tracepoint_exit(void *ctx) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();

    bpf_map_delete_elem(&read_args_map, &pid_tgid);
    return 0;
}
