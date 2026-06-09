/*
 * Alternative syscall latency probe using tracepoints
 * More stable across kernel versions than kprobes
 *
 * Use this if __x64_sys_enter/__x64_sys_exit kprobes fail on your kernel.
 *
 * To use: replace the kprobe version with this in syscall_latency.bpf.c
 * or create a separate build configuration.
 */

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define TASK_COMM_LEN 16

struct syscall_event_tp {
    __u32 pid;
    __u32 tid;
    char comm[TASK_COMM_LEN];
    __u32 syscall_id;
    __u64 duration_ns;
    __u64 timestamp;
};

struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(key_size, sizeof(__u32));
    __uint(value_size, sizeof(__u32));
    __uint(max_entries, 128);
} syscall_events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 10240);
    __type(key, __u64);
    __type(value, __u64);
} syscall_start_times SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} syscall_lost SEC(".maps");

static __always_inline void increment_lost_tp(void)
{
    __u32 key = 0;
    __u64 *val;

    val = bpf_map_lookup_elem(&syscall_lost, &key);
    if (val) {
        __sync_fetch_and_add(val, 1);
    }
}

SEC("tracepoint/raw_syscalls/sys_enter")
int sys_enter_tp(struct trace_event_raw_sys_enter *ctx)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u64 start_time = bpf_ktime_get_ns();

    bpf_map_update_elem(&syscall_start_times, &pid_tgid, &start_time, BPF_ANY);
    return 0;
}

SEC("tracepoint/raw_syscalls/sys_exit")
int sys_exit_tp(struct trace_event_raw_sys_exit *ctx)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u64 *start_time;
    struct syscall_event_tp event = {};
    __u32 pid = pid_tgid >> 32;
    __u32 tid = (__u32)pid_tgid;
    int ret;

    start_time = bpf_map_lookup_elem(&syscall_start_times, &pid_tgid);
    if (!start_time) {
        return 0;
    }

    event.pid = pid;
    event.tid = tid;
    bpf_get_current_comm(&event.comm, TASK_COMM_LEN);
    event.syscall_id = ctx->id;
    event.duration_ns = bpf_ktime_get_ns() - *start_time;
    event.timestamp = bpf_ktime_get_ns();

    ret = bpf_perf_event_output(ctx, &syscall_events, BPF_F_CURRENT_CPU,
                                &event, sizeof(event));
    if (ret < 0) {
        increment_lost_tp();
    }

    bpf_map_delete_elem(&syscall_start_times, &pid_tgid);
    return 0;
}

char _license[] SEC("license") = "GPL";
