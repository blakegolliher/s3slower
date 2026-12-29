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
// Where the first digit of the status is in "HTTP/1.1 NNN".
#define STATUS_AT 9
#define STATUS_END (STATUS_AT + 3)
// Steps taken through one read in search of the final response. Each is an
// interim response or MAX_RESP_SIZE bytes of one.
#define MAX_INTERIM_STEPS 32
// A head that is not captured to its end is searched for that in steps of so many
// bytes, and up to so many of them in one read or write. That is 16 KB.
#define HEAD_CHUNK 256
#define MAX_HEAD_STEPS 64
// The longest head of a response whose end is waited for.
#define MAX_HEAD_SIZE 65536
// The most buffers of a vector that are looked at.
#define MAX_IOVECS 8
// What recvfrom and recvmsg are called with to look at what came and leave it.
#define MSG_PEEK 2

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
    __u64 req_length;   // Content-Length of the request, if has_req_length
    __u64 resp_length;  // and of the response, if has_resp_length
    __u32 pid;
    __u32 tid;
    __u32 fd;
    char comm[TASK_COMM_LEN];
    __u32 req_size;
    __u32 resp_size;
    __u32 actual_resp_bytes;
    __u32 resp_head_size;  // if the head is not all in resp_data and what follows it is the payload
    __u8 is_partial;  // the start of the response was not seen, nor its status
    __u8 client_type;
    __u8 has_req_length;   // the head is not all in data, and has one
    __u8 has_resp_length;  // the head is not all in resp_data, and has one
    __u8 after_unanswered; // the last request on the connection had no answer: this may be that
    __u8 _pad[3];
    // In front of data, for the verifier: it adds up the most that a place in
    // here can be and the most that is copied to it, whatever the two have to
    // do with each other, and wants there to be so much.
    char resp_data[MAX_RESP_SIZE];
    char data[MAX_DATA_SIZE];
};

// Where the next bytes of a pending request's response belong.
#define RESP_HEAD 0     // to a response's head: resp_data has what has come of it
#define RESP_INTERIM 1  // to the head of an interim response
#define RESP_LONG 2     // to a response's head that is longer than resp_data
#define RESP_DONE 3     // nowhere: the request was reported, but its body may go on

// What is known of the head of a request, however it was cut into writes, or of
// a response, and into reads.
struct head_t {
    __u64 line;    // the line that is being read, as a number: see TEXT
    __u64 length;  // the value of Content-Length, as far as it was read
    __u32 size;    // how many bytes were looked at; with HEAD_ENDED, those of the head
    __u32 found;   // HEAD_*
    char chunk[HEAD_CHUNK];  // the bytes that are being looked at
};
#define HEAD_IN_LENGTH 1  // the next bytes are of the value of Content-Length
#define HEAD_DIGITS 2     // it has one
#define HEAD_BAD 8        // it has something else, or there are two; DIGITS << 2
#define HEAD_CODED 16     // there is a Transfer-Encoding, whatever the length says
#define HEAD_EXPECTS 32   // Expect: the client may wait, and not send the body
#define HEAD_ENDED 64
#define HEAD_IN_DATA 128  // it ends somewhere in what is captured, which was not looked at
// Which of req_info_t.heads
#define REQUEST 0
#define RESPONSE 1

// A request that is pending, with the event that will report it.
//
// The event is put together here, where nothing else has a hand in it, and not
// in memory that the programs on a CPU share: since Linux 6.0 a program can be
// interrupted by another one on the same CPU, if the kernel does that at all
// (preempt=full), which would then write over it.
struct req_info_t {
    __u64 id;         // no other request has it: see new_id
    __u64 start_time;
    __u64 sent;       // bytes of the request that writes have taken so far
    __u64 writing;    // bytes that the write was given which has not returned
    __u64 resp_time;  // when the first byte of the response came; 0: not yet
    __u32 captured;   // bytes of the request in event.data
    __u32 resp_have;  // bytes of the response's head in resp_data (RESP_HEAD)
    __u32 resp_tail;  // the last bytes of the response, to find the end of a head
    __u8 resp_state;
    __u8 resp_lines;  // whether a line of the head has come to its end
    __u8 _pad[6];
    struct head_t heads[2];
    struct event_t event;
};

// The call a thread is in the middle of, for the probe where it returns. That
// of a system call is not to take what another one left behind, whose return
// was not seen, nor what a function of a TLS library has saved, inside which
// it is.
#define CALL_READ 1
#define CALL_RECVFROM 2
#define CALL_READV 3
#define CALL_RECVMSG 4
#define CALL_WRITE 5
#define CALL_SENDTO 6
#define CALL_WRITEV 7
#define CALL_SENDMSG 8
#define CALL_SENDFILE 9
#define CALL_TLS_READ 10  // this one and the next are no system calls
#define CALL_TLS_WRITE 11
// Added to CALL_WRITE: the bytes were not there to be looked at, and are when it
// returns. call_t.request is the time it began.
#define CALL_UNSEEN 0x100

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

// Saves the arguments of a call from its entry probe for its return probe.
struct call_t {
    __u64 buf_ptr;  // of the bytes, or of the vector; 0: a read that takes nothing (MSG_PEEK)
    union {
        __u64 count_ptr;  // SSL_read_ex, SSL_write_ex: where the number of bytes will be
        __u64 request;    // system calls: id of the request that was pending
    };
    __u64 conn;     // file descriptor or TLS handle, see conn_key_t
    __u32 call;     // CALL_READ or another of those
    __u32 buf_len;  // bytes a write is given; of a vector, the number of buffers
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

// The requests that have not been reported, by their ids. Whoever deletes one here
// is to report it, and only one can: a thread may close a connection while
// another reads from it, and both find the request complete. There is room for
// many more than are pending, since one that is evicted is not reported.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 32768);
    __type(key, __u64);
    __type(value, __u8);
} unreported SEC(".maps");

// Event output ring buffer
struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(key_size, sizeof(__u32));
    __uint(value_size, sizeof(__u32));
} events SEC(".maps");

// What a request is before anything is known of it: all zero. It is too large
// for the stack of a program. Nothing is ever written to this.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct req_info_t);
} no_request SEC(".maps");

// The calls that threads are in the middle of, from their entry probes for their
// return probes, keyed by pid_tgid. LRU for the same reason as req_map; entries
// of exiting threads are also removed by tracepoint_exit.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, __u64);
    __type(value, struct call_t);
} thread_calls SEC(".maps");

// Go TLS reads and writes in progress, keyed by goroutine instead of thread: a
// goroutine blocked in crypto/tls.(*Conn).Read is often resumed on another
// OS thread, and many connections' read loops share a few threads, so a
// thread-keyed entry would be matched to the wrong Read return or none.
struct go_call_key_t {
    __u64 g;    // current goroutine: R14 in Go's register-based ABI
    __u32 pid;
    __u32 _pad;
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, struct go_call_key_t);
    __type(value, struct call_t);
} go_calls SEC(".maps");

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

// The most bytes a read returns: the kernel reads less than 2 GiB at a time
// (MAX_RW_COUNT), and a TLS record is far smaller. With it the verifier knows
// that a size is not negative.
#define MAX_READ_SIZE 0x7fffffff

// Config keys
#define CONFIG_TARGET_PID 0
#define CONFIG_MIN_LATENCY_US 1

// Keeps the compiler from working out var in another way than is written.
#define HIDDEN(var) asm volatile("" : "+r"(var))

// The lesser of n and a constant, as the size of what a helper is to copy. The
// compiler would compare the constant with n and not n with the constant, or
// n in another register, and before Linux 6.4 the verifier draws no conclusion
// about n from either.
#ifdef __bpf__
#define AT_MOST(n, max) ({                                                  \
    __u64 _n = (n);                                                         \
    asm volatile("if %0 <= %1 goto +1\n%0 = %1" : "+r"(_n) : "i"(max));     \
    _n;                                                                     \
})
#else
#define AT_MOST(n, max) ((n) <= (max) ? (n) : (max))
#endif

// Copies n bytes from the memory of the client. Returns 0, or less if it failed.
//
// Memory that is there cannot be read for 5 to 12 microseconds while the kernel
// splits the huge page it is part of, as it does when the client gives back some
// of that. Go programs do, mostly when they have just started. A BPF program
// cannot wait for it other than like this: so many tries take some 40.
#define MAX_READ_TRIES 128
static __noinline long read_client(void *dst, __u32 n, const void *src) {
    for (int i = 0; i < MAX_READ_TRIES; i++) {
        if (bpf_probe_read_user(dst, n, src) == 0)
            return 0;
    }
    return -1;
}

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
// The latency is the time until the first byte of the final response came. The
// request is reported once all of that response's head has, since the status
// and the length are in it. MAX_RESP_SIZE bytes of it are captured. The rest of
// a longer one is only searched for the length. The body is not waited for.
// Every byte counts, once: a response goes on where the last read ended. If one
// was left out the request is reported with what there was before that.
//
// If no more is to come of the head (the connection ends, or is used for the
// next request) the request is reported with what there is, provided that this
// has the status. Of the end of a process nothing is seen, only of that of its
// connections: with one that is killed at this point the request is lost.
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

// Reports whether resp_data has the status of the final response.
static __always_inline int has_status(const struct req_info_t *req) {
    return (req->resp_state == RESP_HEAD || req->resp_state == RESP_LONG) && req->resp_have >= STATUS_END &&
           is_response_start(req->event.resp_data);
}

// Has the next bytes taken for the first of a response.
static __always_inline void next_response(struct req_info_t *req) {
    req->resp_state = RESP_HEAD;
    req->resp_have = 0;
    req->resp_tail = 0;
    req->resp_lines = 0;
    req->resp_time = 0;
    req->event.resp_size = 0;
}

// ========== Finding the Final Response ==========

// Note on the stack: the programs on uprobes, and the functions they call, are
// to use no more than 48 bytes of it each. See TestUprobesHaveSmallStacks.

// The verifier goes through a loop step by step, and through all that follows
// it once more for each way out of it. It gives up after a million
// instructions. A function that is not static it checks once and by itself
// (since Linux 5.6), and those who call it get a number it knows nothing about.
// So the loops over the bytes of a head are in such functions, which take
// numbers only. And there is one way through each of their steps: of two, the
// verifiers of many kernels do not see that they come to the same.
// TestKernelAcceptsPrograms shows what a change costs, and
// validation_test/kernels/run.sh whether other kernels take it.

// Returns the number of bytes up to the end of the head that goes on in the n
// bytes of resp_data after the first from, or 0 if it does not end there.
__noinline __u32 find_head_end(__u64 conn, __u32 pid, __u32 kind, __u32 from, __u32 n) {
    struct conn_key_t key = {.conn = conn, .pid = pid, .kind = kind};
    struct req_info_t *req = bpf_map_lookup_elem(&req_map, &key);
    if (!req)
        return 0;
    __u32 tail = req->resp_tail, lines = req->resp_lines;
    for (__u32 i = 0; i < MAX_RESP_SIZE; i++) {
        __u32 at = from + i;
        HIDDEN(at);
        if (i >= n || at >= MAX_RESP_SIZE)
            break;
        __u8 c = req->event.resp_data[at];
        tail = tail << 8 | c;
        if (head_ends(tail))
            return i + 1;
        // lines |= c == '\n', without a branch
        __u32 differs = (c ^ '\n') + 0xff;
        HIDDEN(differs);
        lines |= ~(differs >> 8) & 1;
    }
    req->resp_tail = tail;
    req->resp_lines = lines;
    return 0;
}

// Takes in the next len bytes, at ptr, that were read from a connection with a
// pending request. Returns 0 if that is to be reported now: all of the final
// response's head is there, or as much as there will be. Else returns how many
// of the bytes were taken in.
__noinline __u32 follow_response(__u64 conn, __u32 pid, __u32 kind, __u64 ptr, __u32 len) {
    struct conn_key_t key = {.conn = conn, .pid = pid, .kind = kind};
    struct req_info_t *req = bpf_map_lookup_elem(&req_map, &key);
    if (!req)
        return len;
    if (req->resp_state != RESP_INTERIM && req->resp_time == 0)
        req->resp_time = bpf_ktime_get_ns() / 1000;

    // The bytes go behind those of the same head that came before, which are
    // fewer than MAX_RESP_SIZE: with so many the request was reported.
    __u64 from = AT_MOST(req->resp_have, MAX_RESP_SIZE - 1);
    __u64 room = MAX_RESP_SIZE - from;
    __u32 n = AT_MOST(len < room ? len : room, MAX_RESP_SIZE);
    if (read_client(req->event.resp_data + from, n, (const void *)ptr) < 0)
        return len < MIN_RESP_SIZE ? len : 0;  // what came before may have a status

    __u32 have = from + n;
    const char *head = req->event.resp_data;
    if (req->resp_state == RESP_HEAD && have > STATUS_AT && head[STATUS_AT] == '1' && is_response_start(head))
        req->resp_state = RESP_INTERIM;

    __u32 end = find_head_end(key.conn, key.pid, key.kind, from, n);
    if (req->resp_state == RESP_INTERIM) {
        req->resp_have = 0;
        if (end == 0)
            return n;
        next_response(req);
        return end;
    }

    req->resp_have = have;
    req->event.resp_size += len;
    if (is_response_start(head)) {
        if (end == 0 && have >= MAX_RESP_SIZE)
            req->resp_state = RESP_LONG;
        return end ? 0 : n;
    }
    // No response, or its start was missed.
    if (have >= MIN_RESP_SIZE)
        return 0;
    if (end)
        next_response(req);
    return end ? end : n;
}

// ========== Following a Request ==========
// What a client writes while a request is pending is the rest of it, or the next
// one, if the response was missed. The body of an upload can hold anything, a
// request too, so what a write looks like does not tell. How much of the request
// was sent does. For that the end of its head has to be known, and
// Content-Length, wherever they are and however the client cut the head into
// writes; and what the writes took, which can be less than they were given.
//
// Most heads fit into what is captured of a request, and are looked at only when
// it matters. Of others the rest is looked at when it is written, as that is
// when there is something to look at.

// A text as one number, to which each character is added in turn.
#define TEXT(h, c) ((h) * 257 + (c))
#define TEXT4(h, a, b, c, d) TEXT(TEXT(TEXT(TEXT(h, a), b), c), d)
#define CONTENT_LENGTH \
    TEXT(TEXT(TEXT(TEXT4(TEXT4(TEXT4(0ULL, 'c', 'o', 'n', 't'), 'e', 'n', 't', '-'), 'l', 'e', 'n', 'g'), 't'), 'h'), ':')
#define TRANSFER_ENCODING \
    TEXT(TEXT(TEXT4(TEXT4(TEXT4(TEXT4(0ULL, 't', 'r', 'a', 'n'), 's', 'f', 'e', 'r'), '-', 'e', 'n', 'c'), 'o', 'd', 'i', 'n'), 'g'), ':')
#define EXPECT TEXT(TEXT(TEXT(TEXT4(0ULL, 'e', 'x', 'p', 'e'), 'c'), 't'), ':')

// Returns all bits if a and b are the same, else none, without a branch and
// without the compiler making it one: see the note on loops above.
static __always_inline __u64 same(__u64 a, __u64 b) {
    __u64 differs = a ^ b;
    HIDDEN(differs);
    __u64 less = -differs;
    HIDDEN(less);
    __u64 all = ~(__u64)((__s64)(differs | less) >> 63);
    HIDDEN(all);
    return all;
}

// Returns all bits if n is negative as a signed number, else none.
static __always_inline __u64 below_zero(__u64 n) {
    HIDDEN(n);
    __u64 all = (__s64)n >> 63;
    HIDDEN(all);
    return all;
}

// Looks at the next bytes of a head of the pending request on a connection: no
// more than len, which are at ptr or, if that is 0, captured in the event.
// Returns how many were of the head. which is REQUEST or RESPONSE, and twice kind.
__noinline __u32 scan_head(__u64 conn, __u32 pid, __u32 which, __u64 ptr, __u32 len) {
    struct conn_key_t key = {.conn = conn, .pid = pid, .kind = which >> 1};
    struct req_info_t *req = bpf_map_lookup_elem(&req_map, &key);
    if (!req)
        return 0;
    which &= 1;
    struct head_t *head = &req->heads[which];

    __u32 n = AT_MOST(len, HEAD_CHUNK);
    long failed;
    if (ptr) {
        failed = read_client(head->chunk, n, (const void *)ptr);
    } else {
        const char *captured = which == RESPONSE ? req->event.resp_data : req->event.data;
        failed = bpf_probe_read_kernel(head->chunk, n, (const void *)((__u64)captured + head->size));
    }
    if (failed)
        return 0;

    __u64 line = head->line, length = head->length, found = head->found;
    __u32 i;
    for (i = 0; i < HEAD_CHUNK; i++) {
        if (i >= n)
            break;
        __u64 c = (__u8)head->chunk[i];
        __u64 ends_line = same(c, '\n');
        __u64 ends_head = ends_line & (same(line, 0) | same(line, '\r'));
        HIDDEN(ends_head);
        if (ends_head) {
            found |= HEAD_ENDED;
            i++;
            break;
        }

        // In a length digits count, and white space does not.
        __u64 in_length = -(found & HEAD_IN_LENGTH);
        __u64 value = c - '0';
        __u64 digit = below_zero((value - 10) & ~value);
        __u64 blank = below_zero(c - '!');
        length += (length * 9 + value) & in_length & digit;
        found |= in_length & digit & HEAD_DIGITS;
        found |= in_length & ~digit & ~blank & HEAD_BAD;
        found &= ~(ends_line & HEAD_IN_LENGTH);

        line = TEXT(line, c | (c & 0x40) >> 1);  // letters are made small
        __u64 named = same(line, CONTENT_LENGTH);
        length &= ~named;
        found |= named & (HEAD_IN_LENGTH | (found & HEAD_DIGITS) << 2);
        found |= same(line, TRANSFER_ENCODING) & HEAD_CODED;
        found |= same(line, EXPECT) & HEAD_EXPECTS;
        line &= ~ends_line;
    }
    head->line = line;
    head->length = length;
    head->found = found;
    head->size += i;
    return i;
}

// Looks at the next len bytes of a head, at ptr or captured, or as many as there
// are up to its end.
static __noinline int scan_on(const struct conn_key_t *key, struct head_t *head, __u32 which, __u64 ptr, __u32 len) {
    __u32 left = len & MAX_READ_SIZE;
    for (int step = 0; step < MAX_HEAD_STEPS; step++) {
        if (left == 0 || head->found & HEAD_ENDED)
            break;
        __u32 n = scan_head(key->conn, key->pid, key->kind << 1 | which, ptr, left);
        if (n == 0)
            break;
        if (ptr)
            ptr += n;
        left = (left - n) & MAX_READ_SIZE;
    }
    return 0;
}

// Looks at what is captured of a request's head, if that was not done.
static __always_inline void scan_captured(const struct conn_key_t *key, struct req_info_t *req) {
    if (req->heads[REQUEST].size < req->captured)
        scan_on(key, &req->heads[REQUEST], REQUEST, 0, req->captured - req->heads[REQUEST].size);
}

// Reports whether a request is one that can have a body: PUT or POST.
static __always_inline int may_have_body(const struct req_info_t *req) {
    return req->event.data[0] == 'P';
}

// Reports whether the length of the body is known, now that the head has ended.
static __always_inline int has_length(const struct head_t *head) {
    return (head->found & (HEAD_ENDED | HEAD_IN_LENGTH | HEAD_DIGITS | HEAD_BAD | HEAD_CODED)) ==
           (HEAD_ENDED | HEAD_DIGITS);
}

// Counts n bytes that a write of the pending request at key has taken. The first
// of them, no more than len, are at buf: all, but for what is not looked at.
static __noinline int count_written(const struct conn_key_t *key, struct req_info_t *req, __u64 buf, __u32 len, __u32 n) {
    __u32 here = len < n ? len : n, seen = 0;
    if (!may_have_body(req) || req->heads[REQUEST].found & (HEAD_ENDED | HEAD_IN_DATA))
        goto count;
    if (req->sent == 0) {
        seen = AT_MOST(here, MAX_DATA_SIZE);
        req->captured = seen;
        if (seen == here) {
            __u32 last = 0;
            if (seen >= sizeof(last))
                read_client(&last, sizeof(last), (const void *)(buf + seen - sizeof(last)));
            if (head_ends(__builtin_bswap32(last)))
                req->heads[REQUEST].found |= HEAD_IN_DATA;
            goto count;
        }
    }
    scan_captured(key, req);
    // If something is missing in between there is no going on.
    if (req->heads[REQUEST].size == req->sent + seen)
        scan_on(key, &req->heads[REQUEST], REQUEST, buf + seen, here - seen);
count:
    req->sent += n;
    return 0;
}

// Reports whether the pending request at key was sent to its end, or may have
// been: a write that looks like a request is then the next one. Before the end
// it is part of this one.
//
// The end is not known if the head is longer than is searched, in a buffer that
// is not looked at, or has no length. Nor is it if part of the body was sent in a
// way that is not seen (splice, io_uring): the next request is then taken for the
// rest of the upload if the response was missed as well, or was a refusal.
//
// After an answer that came early the client still has to send the rest, or to
// close the connection. Only one that has said it would wait for an answer
// (Expect: 100-continue) can leave out the body, and go on with the next request.
static __noinline int request_is_sent(struct req_info_t *req, const struct conn_key_t *key) {
    if (!may_have_body(req))
        return 1;
    if (req->sent == 0)
        return req->writing == 0;  // no write has taken anything: this one is made again
    scan_captured(key, req);
    if (!(req->heads[REQUEST].found & HEAD_ENDED))
        return req->heads[REQUEST].size != req->sent;  // if they are the same it goes on
    if (!has_length(&req->heads[REQUEST]))
        return 1;
    if (req->resp_state == RESP_DONE && req->heads[REQUEST].found & HEAD_EXPECTS && req->sent <= req->heads[REQUEST].size)
        return 1;
    return req->sent >= req->heads[REQUEST].size + req->heads[REQUEST].length;
}

// ========== Reporting ==========

// Returns a number that no other request has: a CPU does not begin two at the
// same time. It is not 0.
static __always_inline __u64 new_id(void) {
    return bpf_ktime_get_ns() << 13 | (bpf_get_smp_processor_id() & 0x1fff);
}

// Removes a request from its connection, if it is still the one that is there.
static __noinline int forget_request(const struct conn_key_t *req_key, __u64 id) {
    struct req_info_t *req = bpf_map_lookup_elem(&req_map, req_key);
    if (req && req->id == id)
        bpf_map_delete_elem(&req_map, req_key);
    return 0;
}

// Emits the event for a pending request, unless it was too fast to be of
// interest, then forgets the request.
static __noinline int complete_request(void *ctx, struct req_info_t *req, const struct conn_key_t *req_key) {
    __u64 id = req->id;
    if (bpf_map_delete_elem(&unreported, &id) < 0)
        return 0;  // another CPU is at it
    struct event_t *event = &req->event;
    event->latency_us = req->resp_time - req->start_time;
    if (!should_filter_latency(event->latency_us)) {
        event->timestamp_us = bpf_ktime_get_ns() / 1000;
        event->actual_resp_bytes = event->resp_size;
        event->is_partial = !has_status(req);
        event->has_req_length = has_length(&req->heads[REQUEST]);
        event->req_length = req->heads[REQUEST].length;
        const struct head_t *resp = &req->heads[RESPONSE];
        event->has_resp_length = has_length(resp);
        event->resp_length = resp->length;
        if ((resp->found & (HEAD_ENDED | HEAD_CODED)) == HEAD_ENDED)
            event->resp_head_size = resp->size;
        bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, event, sizeof(*event));
    }
    // An upload can be refused before all of it was sent, and the rest still
    // come. No server accepts one early.
    if (has_status(req) && event->resp_data[STATUS_AT] != '2' && !request_is_sent(req, req_key)) {
        req->resp_state = RESP_DONE;
        return 0;
    }
    return forget_request(req_key, id);
}

// Forgets the pending request on a connection, if there is one, as nothing more
// is to come in answer to it. It is reported if it has a status, which is so if
// the head of the response did not come to its end.
static __noinline int end_request(void *ctx, const struct conn_key_t *req_key) {
    struct req_info_t *req = bpf_map_lookup_elem(&req_map, req_key);
    if (!req)
        return 0;
    __u64 id = req->id;
    if (has_status(req))
        complete_request(ctx, req, req_key);
    else
        bpf_map_delete_elem(&unreported, &id);
    return forget_request(req_key, id);
}

// Records the request that begins with the count bytes at buf, which are to be
// written, as the one that is pending on a connection. Returns its id.
static __noinline __u64 begin_request(const struct conn_key_t *key, const char *buf, __u64 count,
                                    __u8 after_unanswered) {
    __u32 zero = 0;
    struct req_info_t *req = bpf_map_lookup_elem(&no_request, &zero);
    if (!req || bpf_map_update_elem(&req_map, key, req, BPF_ANY) < 0)
        return 0;
    req = bpf_map_lookup_elem(&req_map, key);
    if (!req)
        return 0;

    __u64 id = new_id();
    bpf_map_update_elem(&unreported, &id, &zero, BPF_ANY);  // the value has no meaning
    req->id = id;
    req->start_time = bpf_ktime_get_ns() / 1000;
    req->writing = count;
    req->captured = AT_MOST(count, MAX_DATA_SIZE);
    req->event.after_unanswered = after_unanswered;
    req->event.req_size = count;
    req->event.fd = key->conn;  // the lower half
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    req->event.pid = pid_tgid >> 32;
    req->event.tid = pid_tgid;  // the thread that comm is the name of
    bpf_get_current_comm(&req->event.comm, sizeof(req->event.comm));
    req->event.client_type = detect_client_type(req->event.comm);
    // Copy only what was written: reading past the end of a short buffer
    // can fault, which zeroes the whole capture.
    read_client(req->event.data, AT_MOST(count, MAX_DATA_SIZE), buf);
    return id;
}

// A write of count bytes begins, and goes on with a request.
static __always_inline void continue_request(struct req_info_t *req, __u64 count) {
    // If the last one was not seen to return it took all, as most do.
    req->sent += req->writing;
    req->writing = count;
}

// Reports whether a write to a TLS connection that begins with these bytes is the
// one that began the pending request, of which nothing was taken. A library has
// to be given the same again when it could not send all of a record. Part of the
// request can have been sent by then, so it began with the first try.
static __always_inline int is_same_write(const struct req_info_t *req, const struct conn_key_t *key, __u64 start,
                                         __u32 size) {
    __u64 was = 0;
    __builtin_memcpy(&was, req->event.data, sizeof(was));
    return key->kind == CONN_TLS && req->event.req_size == size && was == start;
}

// Returns the first of the count bytes at buf, up to HTTP_CHECK_SIZE of them, and
// 0 for the others.
static __always_inline __u64 start_of(__u64 buf, __u64 count) {
    __u64 start = 0;
    if (read_client(&start, AT_MOST(count, HTTP_CHECK_SIZE), (const void *)buf) < 0)
        return 0;
    return start;
}

// Takes in the count bytes at buf, which are to be written to a connection, and
// of which start has the first (see start_of). They may begin a request, or go on
// with one. Returns the id of the request, or 0 if there is none.
static __noinline __u64 track_request(void *ctx, const struct conn_key_t *key, const char *buf, __u64 count,
                                    __u64 start) {
    int starts_request = is_http_request((const char *)&start);

    // There is room for one request on a connection. A client that sends the
    // next one before it has the answer to the last (pipelining) is not told
    // from one whose answer was missed.
    __u8 unanswered = 0;
    struct req_info_t *pending = bpf_map_lookup_elem(&req_map, key);
    if (pending) {
        continue_request(pending, 0);
        int again = pending->sent == 0 && is_same_write(pending, key, start, count);
        if (again || !(starts_request && request_is_sent(pending, key))) {
            continue_request(pending, count);
            return pending->id;
        }
        unanswered = pending->sent > 0 && pending->resp_state != RESP_DONE && !has_status(pending);
        end_request(ctx, key);
    }
    return starts_request ? begin_request(key, buf, count, unanswered) : 0;
}

// Reports whether what was read begins a response, though the end of the interim
// one before it was not seen: a read that is not followed has taken that. A
// header can have a value that looks the same, and be cut in front of it. So
// this counts only where there can be no value: in the status line, which is all
// that 100 Continue has, and at the start of a line.
static __always_inline int starts_over(const struct req_info_t *req, __u64 ptr) {
    char start[STATUS_END] = {};
    int in_a_header = req->resp_lines && (req->resp_tail & 0xff) != '\n';
    if (req->resp_state != RESP_INTERIM || in_a_header)
        return 0;
    read_client(start, sizeof(start), (const void *)ptr);
    return is_response_start(start);
}

// Makes a request of whose response some bytes were not looked at ready to be
// reported. What is read later does not go on from here, and may be anything.
static __always_inline void lose_track(struct req_info_t *req) {
    if (!has_status(req))
        next_response(req);
    if (req->resp_time == 0)
        req->resp_time = bpf_ktime_get_ns() / 1000;
}

// Goes on with a head that is longer than resp_data, with the len bytes at ptr.
// Reports whether that was the end of it.
static __noinline int follow_long_head(const struct conn_key_t *key, struct req_info_t *req, __u64 ptr, __u32 len) {
    struct head_t *head = &req->heads[RESPONSE];
    if (head->size == 0)
        scan_on(key, head, RESPONSE, 0, MAX_RESP_SIZE);
    __u32 before = head->size;
    scan_on(key, head, RESPONSE, ptr, len);
    // If some of it was not looked at there is no going on.
    return head->found & HEAD_ENDED || head->size - before != len || head->size >= MAX_HEAD_SIZE;
}

// Takes in the len bytes at ptr that a read returned; none at the end of the
// connection. Reports the request that is pending at req_key if that was what
// it waited for.
static __noinline int take_response(void *ctx, const struct conn_key_t *req_key, __u64 ptr, __u32 len) {
    struct req_info_t *req = bpf_map_lookup_elem(&req_map, req_key);
    if (!req || req->resp_state == RESP_DONE)
        return 0;
    if (len == 0)
        return has_status(req) ? complete_request(ctx, req, req_key) : 0;

    __u32 left = len & MAX_READ_SIZE;
    if (left >= MIN_RESP_SIZE && starts_over(req, ptr))
        next_response(req);
    if (req->resp_state == RESP_LONG)
        req->event.resp_size += left;
    for (int step = 0; step < MAX_INTERIM_STEPS; step++) {
        if (left == 0)
            return 0;
        if (req->resp_state == RESP_LONG) {
            if (!follow_long_head(req_key, req, ptr, left))
                return 0;
            break;
        }
        __u32 taken = follow_response(req_key->conn, req_key->pid, req_key->kind, ptr, left);
        if (taken == 0)
            break;
        ptr += taken;
        left = (left - taken) & MAX_READ_SIZE;
        if (step == MAX_INTERIM_STEPS - 1 && left)
            lose_track(req);
    }
    return left ? complete_request(ctx, req, req_key) : 0;
}

// Saves a write, with the len bytes at buf or in the len buffers at it, for its
// return probe. id is what track_request returned.
static __noinline int save_write(__u64 conn, __u64 id, __u64 buf, __u64 len, __u32 call) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    struct call_t args = {};
    args.buf_ptr = buf;
    args.request = id;  // for SSL_write_ex, count_ptr
    args.conn = conn;
    args.call = call;
    args.buf_len = AT_MOST(len, MAX_READ_SIZE);
    if (id)
        bpf_map_update_elem(&thread_calls, &pid_tgid, &args, BPF_ANY);
    else if (call == CALL_TLS_WRITE)
        bpf_map_delete_elem(&thread_calls, &pid_tgid);  // the return of one before this was not seen
    return 0;
}

// Shared body of the write() and sendto() kprobes: both take (fd, buffer, size)
// first.
static __always_inline int kprobe_write_common(struct pt_regs *ctx, __u32 call) {
    __u32 pid = bpf_get_current_pid_tgid() >> 32;

    if (should_filter_pid(pid))
        return 0;

    __u32 fd = PT_REGS_PARM1(ctx);
    __u64 buf = PT_REGS_PARM2(ctx), count = (size_t)PT_REGS_PARM3(ctx);

    if ((int)fd < 3 || count == 0)
        return 0;

    // Any program calls write, and for any file. It is not to be held up if the
    // bytes are not there because the kernel has yet to load them.
    __u64 start = 0;
    if (call != CALL_WRITE)
        start = start_of(buf, count);
    else if (bpf_probe_read_user(&start, AT_MOST(count, HTTP_CHECK_SIZE), (const void *)buf) < 0)
        return save_write(fd, bpf_ktime_get_ns() / 1000, buf, count, CALL_WRITE | CALL_UNSEEN);

    struct conn_key_t key = file_conn(pid, fd);
    return save_write(fd, track_request(ctx, &key, (const char *)buf, count, start), buf, count, call);
}

SEC("kprobe/sys_write")
int kprobe_sys_write(struct pt_regs *ctx) {
    return kprobe_write_common(ctx, CALL_WRITE);
}

// sendto(int fd, void *buff, size_t len, unsigned flags, ...)
SEC("kprobe/sys_sendto")
int kprobe_sys_sendto(struct pt_regs *ctx) {
    return kprobe_write_common(ctx, CALL_SENDTO);
}

// Reads the first buffer of the vector a writev or sendmsg call is given: -1 if
// there is none. It can be empty.
//
// Only the first is looked at. A client that writes a vector builds the
// request's head in one buffer and puts it first, the body after it (hyper
// does, and with it the AWS SDK for Rust).
static __always_inline int first_iovec(__u64 vec, __u64 vlen, struct user_iovec_t *first) {
    if (vlen == 0)
        return -1;
    if (read_client(first, sizeof(*first), (const void *)vec) < 0)
        return -1;
    return 0;
}

// Adds up the sizes of the buffers of a vector. One of more buffers than are
// looked at counts as more than any upload has: what comes next may then be
// taken for a request, but no request for part of an upload.
#define SIZE_UNKNOWN (1ULL << 48)
static __always_inline __u64 iovec_size(__u64 vec, __u64 vlen) {
    if (vlen > MAX_IOVECS)
        return SIZE_UNKNOWN;
    struct user_iovec_t v[MAX_IOVECS] = {};
    if (read_client(v, AT_MOST(vlen, MAX_IOVECS) * sizeof(v[0]), (const void *)vec) < 0)
        return SIZE_UNKNOWN;
    __u64 size = 0;
    for (int i = 0; i < MAX_IOVECS; i++)
        size += v[i].len;
    return size;
}

// track_request for a vector.
static __always_inline __u64 track_vector(void *ctx, const struct conn_key_t *key, __u64 vec, __u64 vlen) {
    struct user_iovec_t first = {};
    if (first_iovec(vec, vlen, &first) < 0)
        return 0;
    __u64 id = track_request(ctx, key, (const char *)first.base, first.len, start_of(first.base, first.len));
    struct req_info_t *req = id ? bpf_map_lookup_elem(&req_map, key) : 0;
    if (req)
        req->writing = iovec_size(vec, vlen);
    return id;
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
    struct conn_key_t key = file_conn(pid, fd);
    return save_write((__u32)fd, track_vector(ctx, &key, vec, vlen), vec, vlen, CALL_WRITEV);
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
    if (read_client(&msg, sizeof(msg), (const void *)PT_REGS_PARM2(ctx)) < 0)
        return 0;
    struct conn_key_t key = file_conn(pid, fd);
    return save_write((__u32)fd, track_vector(ctx, &key, msg.iov, msg.iovlen), msg.iov, msg.iovlen, CALL_SENDMSG);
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
    if (!pending)
        return 0;
    continue_request(pending, PT_REGS_PARM4(ctx));
    return save_write(key.conn, pending->id, 0, 0, CALL_SENDFILE);
}

// What the kernel passes to a program on a tracepoint syscalls/sys_enter_*.
struct sys_enter_t {
    __u64 _before[2];  // see sys_exit_t
    __u64 args[6];
};

// close(unsigned int fd)
//
// The next file or connection may get the number, and what is read from it is
// no answer to a request that was given up on this one.
SEC("tracepoint/syscalls/sys_enter_close")
int tracepoint_close(struct sys_enter_t *ctx) {
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    struct conn_key_t key = file_conn(pid, ctx->args[0]);

    return end_request(ctx, &key);
}

// connect(int fd, struct sockaddr *addr, int len)
//
// The same where a close is not seen: that of a 32-bit program, or of one that
// has the number changed over (dup2).
SEC("kprobe/sys_connect")
int kprobe_sys_connect(struct pt_regs *ctx) {
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    struct conn_key_t key = file_conn(pid, PT_REGS_PARM1(ctx));

    return end_request(ctx, &key);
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

    return end_request(ctx, &key);
}

// Shared body of the TLS libraries' write uprobes: all take (connection, buffer,
// size) first. written is where the number of bytes that were sent will be, if
// the function does not return it.
static __always_inline int tls_write_common(struct pt_regs *ctx, __s64 num, __u64 written) {
    __u32 pid = bpf_get_current_pid_tgid() >> 32;

    if (should_filter_pid(pid) || num <= 0)
        return 0;

    struct conn_key_t key = tls_conn(pid, PT_REGS_PARM1(ctx));
    __u64 id = track_request(ctx, &key, (const char *)PT_REGS_PARM2(ctx), num, start_of(PT_REGS_PARM2(ctx), num));
    if (id && written)
        id = written;
    return save_write(key.conn, id, PT_REGS_PARM2(ctx), num, CALL_TLS_WRITE);
}

SEC("uprobe/SSL_write")
int uprobe_ssl_write(struct pt_regs *ctx) {
    return tls_write_common(ctx, (int)PT_REGS_PARM3(ctx), 0);
}

// SSL_write_ex(SSL *s, const void *buf, size_t num, size_t *written)
SEC("uprobe/SSL_write_ex")
int uprobe_ssl_write_ex(struct pt_regs *ctx) {
    return tls_write_common(ctx, PT_REGS_PARM3(ctx), PT_REGS_PARM4(ctx));
}

SEC("uprobe/gnutls_record_send")
int uprobe_gnutls_send(struct pt_regs *ctx) {
    return tls_write_common(ctx, PT_REGS_PARM3(ctx), 0);
}

SEC("uprobe/PR_Write")
int uprobe_pr_write(struct pt_regs *ctx) {
    return tls_write_common(ctx, (int)PT_REGS_PARM3(ctx), 0);
}

// ========== Read Entry Probes (save buffer pointer for return probes) ==========

// Forgets the system call that a thread was in before, if its return was not
// seen. A thread is in no more than one.
static __always_inline void forget_read(__u64 pid_tgid) {
    struct call_t *left = bpf_map_lookup_elem(&thread_calls, &pid_tgid);
    if (left && left->call != CALL_TLS_READ && left->call != CALL_TLS_WRITE)
        bpf_map_delete_elem(&thread_calls, &pid_tgid);
}

// Returns the id of the request that is pending on fd, which is all that makes a
// read of interest, or 0.
static __always_inline __u64 awaited_on(__u64 pid_tgid, int fd) {
    struct conn_key_t req_key = file_conn(pid_tgid >> 32, fd);
    struct req_info_t *req = fd >= 3 ? bpf_map_lookup_elem(&req_map, &req_key) : 0;
    if (req && req->resp_state != RESP_DONE)
        return req->id;
    forget_read(pid_tgid);
    return 0;
}

// Saves where a read on fd will put its bytes, for its return probe. What it
// returns is of the connection that has the number now, and answers this
// request; by then the number can be that of another one.
static __always_inline int save_read(__u64 pid_tgid, int fd, __u64 request, __u64 buf, __u64 buf_len, __u32 call) {
    struct call_t args = {};
    args.buf_ptr = buf;
    args.request = request;
    args.buf_len = AT_MOST(buf_len, MAX_READ_SIZE);
    args.conn = (__u32)fd;
    args.call = call;
    bpf_map_update_elem(&thread_calls, &pid_tgid, &args, BPF_ANY);
    return 0;
}

// Shared body of the read() and recvfrom() kprobes: both take
// (fd, buffer, size) first.
static __always_inline int kprobe_read_common(struct pt_regs *ctx, __u32 call, __u32 flags) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();

    if (should_filter_pid(pid_tgid >> 32))
        return 0;

    int fd = (int)PT_REGS_PARM1(ctx);
    __u64 request = awaited_on(pid_tgid, fd);
    if (!request)
        return 0;
    if (PT_REGS_PARM3(ctx) == 0) {
        forget_read(pid_tgid);  // it returns 0, which is not the end then
        return 0;
    }

    return save_read(pid_tgid, fd, request, flags & MSG_PEEK ? 0 : (__u64)PT_REGS_PARM2(ctx), 0, call);
}

SEC("kprobe/sys_read")
int kprobe_sys_read(struct pt_regs *ctx) {
    return kprobe_read_common(ctx, CALL_READ, 0);
}

// recvfrom(int fd, void *ubuf, size_t size, unsigned flags, ...)
SEC("kprobe/sys_recvfrom")
int kprobe_sys_recvfrom(struct pt_regs *ctx) {
    return kprobe_read_common(ctx, CALL_RECVFROM, PT_REGS_PARM4(ctx));
}

// readv(unsigned long fd, const struct iovec *vec, unsigned long vlen, ...)
SEC("kprobe/sys_readv")
int kprobe_sys_readv(struct pt_regs *ctx) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();

    if (should_filter_pid(pid_tgid >> 32))
        return 0;

    int fd = (int)PT_REGS_PARM1(ctx);
    __u64 request = awaited_on(pid_tgid, fd);
    if (!request)
        return 0;

    return save_read(pid_tgid, fd, request, PT_REGS_PARM2(ctx), PT_REGS_PARM3(ctx), CALL_READV);
}

// recvmsg(int fd, struct user_msghdr *msg, unsigned flags, ...)
SEC("kprobe/sys_recvmsg")
int kprobe_sys_recvmsg(struct pt_regs *ctx) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();

    if (should_filter_pid(pid_tgid >> 32))
        return 0;

    int fd = (int)PT_REGS_PARM1(ctx);
    __u64 request = awaited_on(pid_tgid, fd);
    if (!request)
        return 0;

    // If this fails there is no vector in it.
    struct user_msghdr_t msg = {};
    read_client(&msg, sizeof(msg), (const void *)PT_REGS_PARM2(ctx));
    return save_read(pid_tgid, fd, request, PT_REGS_PARM3(ctx) & MSG_PEEK ? 0 : msg.iov, msg.iovlen, CALL_RECVMSG);
}

// Returns 1 if a request is pending on a TLS connection. By itself, so that its
// key is not on the stack of save_tls_read.
static __noinline int tls_read_is_awaited(__u32 pid, __u64 handle) {
    struct conn_key_t req_key = tls_conn(pid, handle);
    struct req_info_t *req = bpf_map_lookup_elem(&req_map, &req_key);
    return req && req->resp_state != RESP_DONE;
}

// Shared body of the TLS libraries' read uprobes: all take (connection,
// buffer, size) first. readbytes is where the number of bytes read will be, if
// the function does not return it.
static __always_inline int save_tls_read(struct pt_regs *ctx, __u64 readbytes) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;

    if (should_filter_pid(pid))
        return 0;

    __u64 handle = PT_REGS_PARM1(ctx);
    if (!tls_read_is_awaited(pid, handle))
        return 0;

    struct call_t args = {};
    args.buf_ptr = PT_REGS_PARM2(ctx);
    args.count_ptr = readbytes;
    args.conn = handle;  // carry the connection to the return probe
    args.call = CALL_TLS_READ;
    bpf_map_update_elem(&thread_calls, &pid_tgid, &args, BPF_ANY);
    return 0;
}

SEC("uprobe/SSL_read")
int uprobe_ssl_read(struct pt_regs *ctx) {
    return save_tls_read(ctx, 0);
}

// SSL_read_ex(SSL *ssl, void *buf, size_t num, size_t *readbytes)
// Unlike SSL_read, the byte count is in *readbytes, not the return value.
SEC("uprobe/SSL_read_ex")
int uprobe_ssl_read_ex(struct pt_regs *ctx) {
    return save_tls_read(ctx, PT_REGS_PARM4(ctx));
}

SEC("uprobe/gnutls_record_recv")
int uprobe_gnutls_recv(struct pt_regs *ctx) {
    return save_tls_read(ctx, 0);
}

SEC("uprobe/PR_Read")
int uprobe_pr_read(struct pt_regs *ctx) {
    return save_tls_read(ctx, 0);
}

// ========== Read/Recv Return Probes ==========
// Each return probe consumes the entry in thread_calls its entry probe saved, and
// completes the pending request if the final response has begun.

// Some of the response is there: a call has looked at it, and left it to the
// next (MSG_PEEK). That one tells whether it is an interim response.
static __always_inline int response_came(struct req_info_t *req) {
    if (req->resp_state == RESP_HEAD && req->resp_time == 0)
        req->resp_time = bpf_ktime_get_ns() / 1000;
    return 0;
}

// take_response for len bytes that were read into the vlen buffers at vec, which
// the kernel fills in their order.
static __noinline int take_vector(void *ctx, const struct conn_key_t *req_key, __u64 vec, __u32 vlen, __u32 len) {
    if (len == 0 && iovec_size(vec, vlen) > 0)
        return take_response(ctx, req_key, 0, 0);  // the end
    __u32 left = len & MAX_READ_SIZE;
    for (__u32 i = 0; i < MAX_IOVECS; i++) {
        struct user_iovec_t v = {};
        if (left == 0 || i >= vlen || read_client(&v, sizeof(v), (const void *)(vec + i * sizeof(v))) < 0)
            break;
        __u32 n = v.len < left ? v.len : left;
        if (n == 0)
            continue;
        take_response(ctx, req_key, v.base, n);
        left = (left - n) & MAX_READ_SIZE;
    }
    // If that was enough the request is not pending any more.
    struct req_info_t *req = left ? bpf_map_lookup_elem(&req_map, req_key) : 0;
    if (!req || req->resp_state == RESP_DONE)
        return 0;
    lose_track(req);
    return complete_request(ctx, req, req_key);
}

// count_written for n bytes from the vlen buffers at vec, in their order.
static __noinline int count_vector(const struct conn_key_t *key, struct req_info_t *req, __u64 vec, __u32 vlen, __u32 n) {
    __u32 left = n & MAX_READ_SIZE;
    for (__u32 i = 0; i < MAX_IOVECS; i++) {
        struct user_iovec_t v = {};
        if (left == 0 || i >= vlen || read_client(&v, sizeof(v), (const void *)(vec + i * sizeof(v))) < 0)
            break;
        __u32 part = v.len < left ? v.len : left;
        if (part == 0)
            continue;
        count_written(key, req, v.base, part, part);
        left = (left - part) & MAX_READ_SIZE;
    }
    req->sent += left;
    return 0;
}

// A system call that receives or sends returns ret (plain HTTP). It is below
// 2 GiB: the kernel moves no more at a time (MAX_RW_COUNT).
static __always_inline int call_returned(void *ctx, __u32 call, __s64 ret) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;

    if (should_filter_pid(pid))
        return 0;

    // Look up what the entry probe saved.
    struct call_t *args = bpf_map_lookup_elem(&thread_calls, &pid_tgid);
    if (!args)
        return 0;

    __u32 entered = args->call;
    if (entered == CALL_TLS_READ || entered == CALL_TLS_WRITE)
        return 0;  // which is where this call was made, and goes on

    __u64 buf_ptr = args->buf_ptr;
    __u32 buf_len = args->buf_len;
    __u64 request = args->request;
    __s32 fd = args->conn;
    // Whatever this call was and has come to (EAGAIN, say), the one that was
    // entered is over.
    bpf_map_delete_elem(&thread_calls, &pid_tgid);

    // kprobes key requests by real FD, not TID
    struct conn_key_t req_key = file_conn(pid, fd);
    if (call == CALL_WRITE && entered == (CALL_WRITE | CALL_UNSEEN)) {
        if (ret <= 0)
            return 0;
        __u64 began = request;
        request = track_request(ctx, &req_key, (const char *)buf_ptr, buf_len, start_of(buf_ptr, buf_len));
        struct req_info_t *begun = bpf_map_lookup_elem(&req_map, &req_key);
        if (begun && begun->start_time > began)
            begun->start_time = began;
    } else if (entered != call) {
        return 0;
    }

    struct req_info_t *req = bpf_map_lookup_elem(&req_map, &req_key);
    if (!req || req->id != request)
        return 0;

    if (call >= CALL_WRITE) {
        req->writing = 0;
        if (ret <= 0)
            return 0;
        if (call == CALL_WRITEV || call == CALL_SENDMSG)
            return count_vector(&req_key, req, buf_ptr, buf_len, ret);
        return count_written(&req_key, req, buf_ptr, buf_len, ret);
    }

    if (ret < 0)
        return 0;
    if (buf_ptr == 0)
        return ret > 0 ? response_came(req) : 0;
    if (call == CALL_READV || call == CALL_RECVMSG)
        return take_vector(ctx, &req_key, buf_ptr, buf_len, ret);
    return take_response(ctx, &req_key, buf_ptr, ret);
}

// What the kernel passes to a program on a tracepoint syscalls/sys_exit_*. The
// number of the call is in what comes before, but not in the same place
// everywhere: RHEL 9 has one more field there.
struct sys_exit_t {
    __u64 _before[2];
    __s64 ret;
};

// The programs for where a system call returns.
//
// tracepoint_exit_* is the one that is used. A kretprobe on the function that
// the call is would follow only as many calls at a time as there are CPUs,
// twice over, and miss the return of the others: threads that wait for input
// are in the middle of a call. It would also make every thread of the host
// that reads wait for the others that do.
//
// kretprobe_sys_* is for the calls of 32-bit programs, which the tracepoints
// leave out, and for all where there are no tracepoints. The upper half of the
// register is not to be relied on: __sys_recvfrom returns an int.
//
// Calls that send have only the first. If one is not seen to return it is taken
// to have sent all it was given.
#define WRITE_RETURN(name, call)                               \
    SEC("tracepoint/syscalls/sys_exit_" #name)                 \
    int tracepoint_exit_##name(struct sys_exit_t *ctx) {       \
        return call_returned(ctx, call, ctx->ret);             \
    }
#define READ_RETURN(name, call)                                \
    WRITE_RETURN(name, call)                                   \
    SEC("kretprobe/sys_" #name)                                \
    int kretprobe_sys_##name(struct pt_regs *ctx) {            \
        return call_returned(ctx, call, (int)PT_REGS_RC(ctx)); \
    }

READ_RETURN(read, CALL_READ)
READ_RETURN(recvfrom, CALL_RECVFROM)
READ_RETURN(readv, CALL_READV)
READ_RETURN(recvmsg, CALL_RECVMSG)
WRITE_RETURN(write, CALL_WRITE)
WRITE_RETURN(sendto, CALL_SENDTO)
WRITE_RETURN(writev, CALL_WRITEV)
WRITE_RETURN(sendmsg, CALL_SENDMSG)
WRITE_RETURN(sendfile64, CALL_SENDFILE)

// The write to a TLS connection that was given len bytes at buf returns. It has
// taken ret of them, or has failed.
static __noinline int tls_write_returned(__u32 pid, __u64 handle, __u64 buf, __u32 len, __s64 ret) {
    struct conn_key_t key = tls_conn(pid, handle);
    struct req_info_t *req = bpf_map_lookup_elem(&req_map, &key);
    if (!req)
        return 0;
    req->writing = 0;
    return ret > 0 ? count_written(&key, req, buf, len, ret < len ? ret : len) : 0;
}

// Shared body of the TLS-library write uretprobes. ret is what the function
// returned or, if it was told where to put the number of bytes, whether it is
// there.
static __always_inline int uret_write_common(__s64 ret, int is_ex) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    struct call_t *args = bpf_map_lookup_elem(&thread_calls, &pid_tgid);
    if (!args || args->call != CALL_TLS_WRITE)
        return 0;

    __u64 written = ret;
    if (is_ex && (ret <= 0 || read_client(&written, sizeof(written), (const void *)args->count_ptr) < 0))
        written = 0;
    __u64 buf = args->buf_ptr, handle = args->conn;
    __u32 len = args->buf_len;
    bpf_map_delete_elem(&thread_calls, &pid_tgid);
    return tls_write_returned(pid_tgid >> 32, handle, buf, len, written);
}

// Of SSL_write, gnutls_record_send, PR_Write and s2n_send. No record is so
// large that it matters which of them return an int.
SEC("uretprobe/tls_write")
int uretprobe_tls_write(struct pt_regs *ctx) {
    return uret_write_common((int)PT_REGS_RC(ctx), 0);
}

SEC("uretprobe/SSL_write_ex")
int uretprobe_ssl_write_ex(struct pt_regs *ctx) {
    return uret_write_common((int)PT_REGS_RC(ctx), 1);
}

// Shared body of the TLS-library read uretprobes. resp_bytes is the
// number of plaintext bytes the call returned: 0 at the end of the connection,
// less if it failed.
static __always_inline int uret_read_common(struct pt_regs *ctx, __s64 resp_bytes) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;

    if (should_filter_pid(pid))
        return 0;

    struct call_t *args = bpf_map_lookup_elem(&thread_calls, &pid_tgid);
    if (!args)
        return 0;

    if (args->call != CALL_TLS_READ)
        return 0;

    __u64 buf_ptr = args->buf_ptr;
    __u64 handle = args->conn;  // the connection saved at entry
    // Consume the entry even if the read failed (e.g. SSL_ERROR_WANT_READ).
    bpf_map_delete_elem(&thread_calls, &pid_tgid);

    if (resp_bytes < 0)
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
    __u64 actual_bytes = -1;  // also at the end of the connection

    struct call_t *args = bpf_map_lookup_elem(&thread_calls, &pid_tgid);
    if (args && args->call == CALL_TLS_READ && args->count_ptr && (int)PT_REGS_RC(ctx) > 0)
        read_client(&actual_bytes, sizeof(actual_bytes), (const void *)args->count_ptr);

    // Called even on failure so the entry in thread_calls is consumed.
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

// Saves a call of the goroutine g, for the probe where it returns.
static __noinline int save_go_call(__u64 g, __u64 handle, __u64 buf, __u32 len, __u32 call) {
    struct call_t args = {};
    args.buf_ptr = buf;
    args.conn = handle;  // carry the connection to the return probe
    args.call = call;
    args.buf_len = len;

    struct go_call_key_t key = {};
    key.g = g;
    key.pid = bpf_get_current_pid_tgid() >> 32;
    bpf_map_update_elem(&go_calls, &key, &args, BPF_ANY);
    return 0;
}

// A Go function that finds its stack too small has it moved to a larger one, and
// begins again. This is then the second time for one write, of which nothing
// was sent before: the probe where it returns was not passed.
static __noinline int forget_write(const struct conn_key_t *key) {
    struct req_info_t *req = bpf_map_lookup_elem(&req_map, key);
    if (req)
        req->writing = 0;
    return 0;
}

SEC("uprobe/go_tls_write")
int uprobe_go_tls_write(struct pt_regs *ctx) {
    __u32 pid = bpf_get_current_pid_tgid() >> 32;

    if (should_filter_pid(pid))
        return 0;

    // Go ABI: RAX = *Conn, RBX = buf pointer, RCX = buf length, R14 = goroutine
    int num = (int)ctx->cx;
    if (num <= 0)
        return 0;

    struct conn_key_t key = tls_conn(pid, ctx->ax);
    forget_write(&key);
    if (track_request(ctx, &key, (const char *)ctx->bx, num, start_of(ctx->bx, num)))
        save_go_call(ctx->r14, ctx->ax, ctx->bx, num, CALL_TLS_WRITE);
    return 0;
}

SEC("uretprobe/go_tls_write")
int uretprobe_go_tls_write(struct pt_regs *ctx) {
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    struct go_call_key_t key = {.g = ctx->r14, .pid = pid};
    struct call_t *args = bpf_map_lookup_elem(&go_calls, &key);
    if (!args || args->call != CALL_TLS_WRITE)
        return 0;

    __u64 buf = args->buf_ptr, handle = args->conn;
    __u32 len = args->buf_len;
    bpf_map_delete_elem(&go_calls, &key);
    return tls_write_returned(pid, handle, buf, len, (int)PT_REGS_RC(ctx));
}

// func (c *Conn) Close() error
SEC("uprobe/go_tls_close")
int uprobe_go_tls_close(struct pt_regs *ctx) {
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    struct conn_key_t key = tls_conn(pid, ctx->ax);

    return end_request(ctx, &key);
}

SEC("uprobe/go_tls_read")
int uprobe_go_tls_read(struct pt_regs *ctx) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;

    if (should_filter_pid(pid))
        return 0;

    // Go ABI: RAX = *Conn, RBX = output buffer pointer, R14 = goroutine
    //
    // Unlike the C TLS probes, we do NOT check req_map here.
    // Go's net/http readLoop calls tls.Read BEFORE the writeLoop
    // calls tls.Write (via bufio.Peek), so req_map is empty at
    // Read entry. The Write happens between Read entry and Read
    // return, so the return probe will find the req_map entry.
    return save_go_call(ctx->r14, ctx->ax, ctx->bx, 0, CALL_TLS_READ);
}

SEC("uretprobe/go_tls_read")
int uretprobe_go_tls_read(struct pt_regs *ctx) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;

    if (should_filter_pid(pid))
        return 0;

    // R14 still holds the goroutine at Read's RET instructions, whichever
    // thread the goroutine is running on now.
    struct go_call_key_t key = {};
    key.g = ctx->r14;
    key.pid = pid;
    struct call_t *args = bpf_map_lookup_elem(&go_calls, &key);
    if (!args || args->call != CALL_TLS_READ)
        return 0;

    __u64 buf_ptr = args->buf_ptr;
    __u64 handle = args->conn;  // the connection saved at entry
    bpf_map_delete_elem(&go_calls, &key);

    // Go ABI: RAX = bytes read (same register as C return value). With none
    // there is an error, and not only at the end of the connection: after a
    // deadline that has passed the client can read on. At the end it closes
    // the connection, which is seen.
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

    bpf_map_delete_elem(&thread_calls, &pid_tgid);
    return 0;
}
