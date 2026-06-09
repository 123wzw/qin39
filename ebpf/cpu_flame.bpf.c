#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define MAX_STACK_DEPTH 127
#define MAX_STACK_ENTRIES 10240
#define MAX_FLAME_ENTRIES 65536
#define TASK_COMM_LEN 16

struct flame_key {
    __u32 pid;
    __u32 kernel_stack_id;
    __u32 user_stack_id;
    char comm[TASK_COMM_LEN];
    __u8 padding[4];
};

struct {
    __uint(type, BPF_MAP_TYPE_STACK_TRACE);
    __uint(key_size, sizeof(__u32));
    __uint(value_size, MAX_STACK_DEPTH * sizeof(__u64));
    __uint(max_entries, MAX_STACK_ENTRIES);
} stack_traces SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_FLAME_ENTRIES);
    __type(key, struct flame_key);
    __type(value, __u64);
} flame_counts SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} flame_lost SEC(".maps");

static __always_inline void increment_lost(void)
{
    __u32 key = 0;
    __u64 *val;

    val = bpf_map_lookup_elem(&flame_lost, &key);
    if (val) {
        __sync_fetch_and_add(val, 1);
    }
}

SEC("perf_event")
int profile_cpu(struct bpf_perf_event_data *ctx)
{
    struct flame_key key = {};
    __u64 *count;
    __u64 pid_tgid;

    pid_tgid = bpf_get_current_pid_tgid();
    key.pid = pid_tgid >> 32;
    bpf_get_current_comm(&key.comm, TASK_COMM_LEN);

    key.kernel_stack_id = bpf_get_stackid(ctx, &stack_traces, 0);
    key.user_stack_id = bpf_get_stackid(ctx, &stack_traces, BPF_F_USER_STACK);

    if (key.kernel_stack_id < 0 && key.user_stack_id < 0) {
        increment_lost();
        return 0;
    }

    count = bpf_map_lookup_elem(&flame_counts, &key);
    if (count) {
        __sync_fetch_and_add(count, 1);
    } else {
        __u64 init_val = 1;
        bpf_map_update_elem(&flame_counts, &key, &init_val, BPF_ANY);
    }

    return 0;
}

char _license[] SEC("license") = "GPL";
