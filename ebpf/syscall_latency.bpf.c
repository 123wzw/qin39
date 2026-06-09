#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define TASK_COMM_LEN 16
#define MAX_SYSCALL_ID 512

struct syscall_event {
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
    __uint(type, BPF_MAP_TYPE_HASH);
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

static __always_inline void increment_lost(void)
{
    __u32 key = 0;
    __u64 *val;

    val = bpf_map_lookup_elem(&syscall_lost, &key);
    if (val) {
        __sync_fetch_and_add(val, 1);
    }
}

SEC("kprobe/__x64_sys_enter")
int BPF_KPROBE(sys_enter, struct pt_regs *regs, long id)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u64 start_time = bpf_ktime_get_ns();

    bpf_map_update_elem(&syscall_start_times, &pid_tgid, &start_time, BPF_ANY);
    return 0;
}

SEC("kprobe/__x64_sys_exit")
int BPF_KPROBE(sys_exit, struct pt_regs *regs, long id)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u64 *start_time;
    struct syscall_event event = {};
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
    event.syscall_id = (__u32)id;
    event.duration_ns = bpf_ktime_get_ns() - *start_time;
    event.timestamp = bpf_ktime_get_ns();

    ret = bpf_perf_event_output(ctx, &syscall_events, BPF_F_CURRENT_CPU,
                                &event, sizeof(event));
    if (ret < 0) {
        increment_lost();
    }

    bpf_map_delete_elem(&syscall_start_times, &pid_tgid);
    return 0;
}

char _license[] SEC("license") = "GPL";
