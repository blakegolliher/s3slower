// Stands in for libbpf's header of this name when the BPF programs are
// compiled for the machine the tests run on. See ../host.c.
#ifndef HOST_BPF_HELPERS_H
#define HOST_BPF_HELPERS_H

#define SEC(name)
#define __always_inline inline __attribute__((always_inline))
#define __noinline __attribute__((noinline))

// As libbpf has them, so that a map's type and sizes can be told from it.
#define __uint(name, val) int (*name)[val]
#define __type(name, val) __typeof__(val) *name

#define HOST_MAP_TYPE(map) ((int)(sizeof(*(map)->type) / sizeof(int)))
#define bpf_map_lookup_elem(map, key_ptr) \
    host_lookup(map, HOST_MAP_TYPE(map), sizeof(*(map)->key), sizeof(*(map)->value), key_ptr)
#define bpf_map_update_elem(map, key_ptr, value_ptr, flags) \
    host_update(map, HOST_MAP_TYPE(map), sizeof(*(map)->key), sizeof(*(map)->value), key_ptr, value_ptr)
#define bpf_map_delete_elem(map, key_ptr) \
    host_delete(map, sizeof(*(map)->key), sizeof(*(map)->value), key_ptr)
#define bpf_perf_event_output(ctx, map, flags, data, size) host_output(map, data, size)

void *host_lookup(void *map, int type, unsigned long key_size, unsigned long value_size, const void *key);
long host_update(void *map, int type, unsigned long key_size, unsigned long value_size, const void *key, const void *value);
long host_delete(void *map, unsigned long key_size, unsigned long value_size, const void *key);
long host_output(void *map, const void *data, unsigned long size);

long bpf_probe_read_user(void *dst, __u32 size, const void *src);
long bpf_probe_read_kernel(void *dst, __u32 size, const void *src);
long bpf_get_current_comm(void *dst, __u32 size);
__u64 bpf_ktime_get_ns(void);
__u64 bpf_get_current_pid_tgid(void);
__u32 bpf_get_smp_processor_id(void);

#endif
