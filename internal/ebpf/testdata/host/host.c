// Runs the BPF programs without a kernel.
//
// The programs are compiled as they are, on top of small stand-ins for the
// helpers they call, and called with the registers a probe would find. What
// they decide is tested here; that the kernel accepts them, and that the
// probes are where the registers hold this, is not.
//
// Commands are read from standard input, one to a line:
//
//	time US                         set the clock
//	config KEY VALUE                set a filter
//	pending                         print the number of pending requests
//	OP PID TID CONN [HEX[,HEX...]]  a call on a connection with these bytes
//	sendfile PID TID CONN SIZE[:N]  one that sends so much of a file, or tries
//
// CONN is a file descriptor, or the address of a connection. For a call that
// receives, HEX is what it returns, or -N for a failure. For one that sends, it
// is what the call is given: it takes all of that, or N bytes if it is OP:N, or
// fails if N is negative, and with OP:? its return is not seen. enter_OP and
// leave_OP are the two halves of a call that receives, so that one can be left
// out or come after something else; so are go_read_enter and go_read_return, and
// go_write_enter and go_write_return, with a goroutine for TID. peek_OP is the
// call with MSG_PEEK.
// "unreadable N" has the next N looks at the memory of the process fail.
// "during" in front of a command has it carried out by another CPU while the next
// event is being sent. There can be several.
// Every line is answered with "event HEX" for each event and "ok".
#include "s3slower.c"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// ---- memory of the traced process

// What a program may read. Real memory goes on after a buffer, mostly, so
// reading too much shows nothing in a trace until the day it faults.
static struct { const char *start; unsigned long size; } readable[32];
static int readable_count;

static void allow(const void *start, unsigned long size) {
    if (readable_count == 32)
        abort();
    readable[readable_count].start = start;
    readable[readable_count++].size = size;
}

static long unreadable;

long bpf_probe_read_user(void *dst, __u32 size, const void *src) {
    if (unreadable > 0) {
        unreadable--;
        memset(dst, 0, size);
        return -14;
    }
    for (int i = 0; i < readable_count; i++) {
        const char *start = readable[i].start;
        if ((const char *)src >= start && (const char *)src + size <= start + readable[i].size) {
            memcpy(dst, src, size);
            return 0;
        }
    }
    memset(dst, 0, size);
    printf("fault: %u bytes\n", size);
    return -14;
}

// Of what the programs have in their maps. The compiler sees to its bounds.
long bpf_probe_read_kernel(void *dst, __u32 size, const void *src) {
    memcpy(dst, src, size);
    return 0;
}

// ---- maps

struct entry {
    struct entry *next;
    void *map;
    char *key, *value;
};
static struct entry *entries;

static struct entry **find(void *map, unsigned long key_size, const void *key) {
    struct entry **at = &entries;
    while (*at && ((*at)->map != map || memcmp((*at)->key, key, key_size)))
        at = &(*at)->next;
    return at;
}

static struct entry *add(void *map, unsigned long key_size, unsigned long value_size, const void *key) {
    struct entry *e = calloc(1, sizeof(*e));
    e->map = map;
    e->key = malloc(key_size);
    e->value = calloc(1, value_size);
    memcpy(e->key, key, key_size);
    e->next = entries;
    return entries = e;
}

void *host_lookup(void *map, int type, unsigned long key_size, unsigned long value_size, const void *key) {
    struct entry *e = *find(map, key_size, key);
    if (!e && (type == BPF_MAP_TYPE_ARRAY || type == BPF_MAP_TYPE_PERCPU_ARRAY))
        e = add(map, key_size, value_size, key); // all elements of an array exist
    return e ? e->value : NULL;
}

long host_update(void *map, int type, unsigned long key_size, unsigned long value_size, const void *key, const void *value) {
    struct entry *e = *find(map, key_size, key);
    if (!e)
        e = add(map, key_size, value_size, key);
    memcpy(e->value, value, value_size);
    return 0;
}

long host_delete(void *map, unsigned long key_size, unsigned long value_size, const void *key) {
    struct entry **at = find(map, key_size, key), *e = *at;
    if (!e)
        return -2;
    *at = e->next;
    // A program that uses a value after deleting it is caught by this.
    memset(e->value, 0xdd, value_size);
    free(e->value);
    free(e->key);
    free(e);
    return 0;
}

// ---- the rest of the kernel

static __u64 now_us, pid_tgid;

// No two events are at the same time, which a test need not see to.
__u64 bpf_ktime_get_ns(void) {
    static __u64 calls;
    return now_us * 1000 + calls++ % 1000;
}
__u32 bpf_get_smp_processor_id(void) { return 3; }
__u64 bpf_get_current_pid_tgid(void) { return pid_tgid; }

long bpf_get_current_comm(void *dst, __u32 size) {
    memset(dst, 0, size);
    memcpy(dst, "client", 7);
    return 0;
}

static void run_during(void);

long host_output(void *map, const void *sample, unsigned long size) {
    if (map != (void *)&events)
        return 0;
    char data[sizeof(struct event_t)];
    memcpy(data, sample, size);
    run_during();
    printf("event ");
    for (unsigned long i = 0; i < size; i++)
        printf("%02x", ((const unsigned char *)data)[i]);
    printf("\n");
    return 0;
}

// ---- commands

struct bytes { char *start; unsigned long size; };

// parse_hex reads up to max buffers, separated by commas.
static int parse_hex(const char *s, struct bytes *out, int max) {
    int n = 0;
    while (n < max) {
        unsigned long size = strcspn(s, ",") / 2;
        out[n].start = malloc(size + 1);
        out[n].size = size;
        for (unsigned long i = 0; i < size; i++) {
            unsigned int byte;
            sscanf(s + 2 * i, "%2x", &byte);
            out[n].start[i] = (char)byte;
        }
        allow(out[n].start, size);
        n++;
        s += 2 * size;
        if (*s != ',')
            break;
        s++;
    }
    return n;
}

typedef int (*program)(struct pt_regs *);

// What comes before the result is not the same on all kernels.
#define SYSTEM_CALL_RETURN(name)                                      \
    static int name##_exit(struct pt_regs *regs) {                    \
        struct sys_exit_t ctx = {._before = {-1, -1}, .ret = regs->ax}; \
        return tracepoint_exit_##name(&ctx);                          \
    }
SYSTEM_CALL_RETURN(read)
SYSTEM_CALL_RETURN(readv)
SYSTEM_CALL_RETURN(recvfrom)
SYSTEM_CALL_RETURN(recvmsg)
SYSTEM_CALL_RETURN(write)
SYSTEM_CALL_RETURN(sendto)
SYSTEM_CALL_RETURN(writev)
SYSTEM_CALL_RETURN(sendmsg)
SYSTEM_CALL_RETURN(sendfile64)

// The function returns an int, and leaves the rest of the register as it was.
static int recvfrom_exit_32(struct pt_regs *regs) {
    struct pt_regs ctx = {.ax = (__u32)regs->ax};
    return kretprobe_sys_recvfrom(&ctx);
}

static int close_enter(struct pt_regs *regs) {
    struct sys_enter_t ctx = {.args = {regs->di}};
    return tracepoint_close(&ctx);
}

// Calls that take a buffer or a vector as the kernel, or a library, does.
static const struct call {
    const char *name;
    program enter, leave;
    enum { PLAIN, VECTOR, MESSAGE, SIZE_POINTER } form;
    int sends;
} calls[] = {
    {"write", kprobe_sys_write, write_exit, PLAIN, 1},
    {"sendto", kprobe_sys_sendto, sendto_exit, PLAIN, 1},
    {"writev", kprobe_sys_writev, writev_exit, VECTOR, 1},
    {"sendmsg", kprobe_sys_sendmsg, sendmsg_exit, MESSAGE, 1},
    {"read", kprobe_sys_read, read_exit},
    {"recvfrom", kprobe_sys_recvfrom, recvfrom_exit},
    {"readv", kprobe_sys_readv, readv_exit, VECTOR},
    {"recvmsg", kprobe_sys_recvmsg, recvmsg_exit, MESSAGE},
    {"recvfrom_32", kprobe_sys_recvfrom, recvfrom_exit_32},
    {"sendto_32", kprobe_sys_sendto, recvfrom_exit_32},  // both are socketcall
    {"ssl_write", uprobe_ssl_write, uretprobe_tls_write, PLAIN, 1},
    {"ssl_write_ex", uprobe_ssl_write_ex, uretprobe_ssl_write_ex, SIZE_POINTER, 1},
    {"ssl_read", uprobe_ssl_read, uretprobe_ssl_read},
    {"ssl_read_ex", uprobe_ssl_read_ex, uretprobe_ssl_read_ex, SIZE_POINTER},
    {"gnutls_send", uprobe_gnutls_send, uretprobe_tls_write, PLAIN, 1},
    {"gnutls_recv", uprobe_gnutls_recv, uretprobe_gnutls_recv},
    {"pr_write", uprobe_pr_write, uretprobe_tls_write, PLAIN, 1},
    {"pr_read", uprobe_pr_read, uretprobe_pr_read},
    {"connect", kprobe_sys_connect},
    {"close", close_enter},
    {"tls_free", uprobe_tls_free},
};

// find_call returns the call an operation names, up to a colon.
static const struct call *find_call(const char *name) {
    for (unsigned long i = 0; i < sizeof(calls) / sizeof(calls[0]); i++)
        if (strlen(calls[i].name) == strcspn(name, ":") && !strncmp(name, calls[i].name, strlen(calls[i].name)))
            return &calls[i];
    return NULL;
}

// Half a call that receives into a buffer, or a vector of one, or sends what is
// in it. The buffer outlives the command that starts the call.
static void run_half(const struct call *c, int enter, unsigned long conn, const char *arg) {
    static char buffer[1 << 16];
    static struct user_iovec_t vec;
    struct pt_regs ctx = {0};
    struct bytes data;
    parse_hex(arg, &data, 1);
    unsigned long size = c->sends ? data.size : sizeof(buffer);
    allow(buffer, size);
    if (!enter || c->sends)
        memcpy(buffer, data.start, data.size);
    if (enter) {
        vec.base = (__u64)(unsigned long)buffer;
        vec.len = size;
        allow(&vec, sizeof(vec));
        ctx.di = conn;
        ctx.si = c->form == VECTOR ? (unsigned long)&vec : (unsigned long)buffer;
        ctx.dx = c->form == VECTOR ? 1 : size;
        c->enter(&ctx);
        return;
    }
    ctx.ax = data.size;
    c->leave(&ctx);
}

// written returns what a call that was given size bytes returns: see OP:N.
static long written(const char *op, long size) {
    const char *n = strchr(op, ':');
    return n ? atol(n + 1) : size;
}

static void run_call(const struct call *c, const char *op, unsigned long conn, unsigned long flags, const char *arg) {
    enum { MAX = 16 };
    struct bytes data[MAX] = {{0}};
    long result = 0;
    int n = 0;
    if (arg[0] == '-') {
        result = atol(arg);
        n = parse_hex("0000000000000000", data, 1);
    } else {
        n = parse_hex(arg, data, MAX);
        for (int i = 0; i < n; i++)
            result += data[i].size;
    }

    struct user_iovec_t vec[MAX];
    for (int i = 0; i < n; i++) {
        vec[i].base = (__u64)(unsigned long)data[i].start;
        vec[i].len = data[i].size;
    }
    struct user_msghdr_t msg = {.iov = (__u64)(unsigned long)vec, .iovlen = n};
    if (c->sends)
        result = written(op, result);
    unsigned long read_bytes = result > 0 ? result : 0;
    allow(vec, n * sizeof(vec[0]));
    allow(&msg, sizeof(msg));
    allow(&read_bytes, sizeof(read_bytes));

    struct pt_regs ctx = {.di = conn, .si = (unsigned long)data[0].start, .dx = data[0].size, .cx = flags};
    switch (c->form) {
    case PLAIN:
        break;
    case VECTOR:
        ctx.si = (unsigned long)vec;
        ctx.dx = n;
        break;
    case MESSAGE:
        ctx.si = (unsigned long)&msg;
        ctx.dx = flags;
        break;
    case SIZE_POINTER:
        ctx.cx = (unsigned long)&read_bytes;
        break;
    }
    c->enter(&ctx);
    if (!c->leave || strchr(op, '?'))
        return;
    ctx = (struct pt_regs){.ax = c->form == SIZE_POINTER ? result > 0 : result};
    c->leave(&ctx);
}

static char *during[8];
static int during_count;

// Carries out a command. Returns 0 if there is none like it.
static int run(const char *line) {
    static char arg[1 << 20];
    // Go reads into buffers that outlive the command that starts the read.
    static char go_buffer[1 << 16];
    {
        char op[32] = "";
        unsigned long pid = 0, tid = 0, conn = 0;
        arg[0] = 0;
        sscanf(line, "%31s %lu %lu %lu %s", op, &pid, &tid, &conn, arg);
        pid_tgid = (__u64)pid << 32 | tid;
        readable_count = 0;

        if (!strcmp(op, "during")) {
            if (during_count == 8)
                abort();
            during[during_count++] = strdup(line + strlen("during "));
        } else if (!strcmp(op, "time")) {
            now_us = pid;
        } else if (!strcmp(op, "unreadable")) {
            unreadable = pid;
        } else if (!strcmp(op, "config")) {
            __u32 key = pid;
            __u64 value = tid;
            bpf_map_update_elem(&config_map, &key, &value, BPF_ANY);
        } else if (!strcmp(op, "pending")) {
            int n = 0;
            for (struct entry *e = entries; e; e = e->next)
                n += e->map == (void *)&req_map;
            printf("pending %d\n", n);
        } else if (!strcmp(op, "sendfile")) {
            struct pt_regs ctx = {.di = conn, .cx = strtoul(arg, NULL, 10)};
            kprobe_sys_sendfile(&ctx);
            ctx = (struct pt_regs){.ax = strchr(arg, ':') ? strtol(strchr(arg, ':') + 1, NULL, 10) : strtoul(arg, NULL, 10)};
            sendfile64_exit(&ctx);
        } else if (!strncmp(op, "go_write", 8)) {
            static char out[1 << 16];
            struct bytes data;
            parse_hex(arg, &data, 1);
            memcpy(out, data.start, data.size);
            allow(out, data.size);
            struct pt_regs ctx = {.ax = conn, .bx = (unsigned long)out, .cx = data.size, .r14 = tid};
            if (strcmp(op, "go_write_return"))
                uprobe_go_tls_write(&ctx);
            ctx = (struct pt_regs){.ax = written(op, data.size), .r14 = tid};
            if (strcmp(op, "go_write_enter") && !strchr(op, '?'))
                uretprobe_go_tls_write(&ctx);
        } else if (!strcmp(op, "go_close")) {
            struct pt_regs ctx = {.ax = conn, .r14 = tid};
            uprobe_go_tls_close(&ctx);
        } else if (!strcmp(op, "go_read_enter")) {
            struct pt_regs ctx = {.ax = conn, .bx = (unsigned long)go_buffer, .cx = sizeof(go_buffer), .r14 = tid};
            uprobe_go_tls_read(&ctx);
        } else if (!strcmp(op, "go_read_return")) {
            struct bytes data;
            parse_hex(arg, &data, 1);
            memcpy(go_buffer, data.start, data.size);
            allow(go_buffer, data.size);
            struct pt_regs ctx = {.ax = arg[0] == '-' ? 0 : data.size, .r14 = tid};
            uretprobe_go_tls_read(&ctx);
        } else if (find_call(op)) {
            run_call(find_call(op), op, conn, 0, arg);
        } else if (!strncmp(op, "peek_", 5) && find_call(op + 5)) {
            run_call(find_call(op + 5), op, conn, MSG_PEEK, arg);
        } else if (!strncmp(op, "enter_", 6) && find_call(op + 6)) {
            run_half(find_call(op + 6), 1, conn, arg);
        } else if (!strncmp(op, "leave_", 6) && find_call(op + 6)) {
            run_half(find_call(op + 6), 0, conn, arg);
        } else {
            printf("unknown command %s\n", op);
            return 0;
        }
    }
    return 1;
}

static void run_during(void) {
    __u64 caller = pid_tgid;
    int n = during_count;
    during_count = 0;
    for (int i = 0; i < n; i++) {
        run(during[i]);
        free(during[i]);
    }
    pid_tgid = caller;
}

int main(void) {
    static char line[1 << 20];
    while (fgets(line, sizeof(line), stdin)) {
        if (!run(line))
            return 1;
        printf("ok\n");
        fflush(stdout);
    }
    return 0;
}
