#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define TASK_COMM_LEN 16
#define IO_READ 0
#define IO_WRITE 1

struct io_event {
    __u32 pid;
    char comm[TASK_COMM_LEN];
    __u8 rw_flag;
    __u64 duration_ns;
    __s64 bytes;
    __u64 inode;
    __u32 major;
    __u32 minor;
    __u64 timestamp;
};

struct io_start_key {
    __u64 pid_tgid;
    __u8 rw_flag;
    __u8 padding[7];
};

struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(key_size, sizeof(__u32));
    __uint(value_size, sizeof(__u32));
    __uint(max_entries, 128);
} io_events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 10240);
    __type(key, struct io_start_key);
    __type(value, __u64);
} io_start_times SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} io_lost SEC(".maps");

static __always_inline void increment_lost(void)
{
    __u32 key = 0;
    __u64 *val;

    val = bpf_map_lookup_elem(&io_lost, &key);
    if (val) {
        __sync_fetch_and_add(val, 1);
    }
}

SEC("kprobe/vfs_read")
int BPF_KPROBE(vfs_read_entry, struct file *file, char *buf, size_t count, loff_t *pos)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u64 start_time = bpf_ktime_get_ns();
    struct io_start_key key = {
        .pid_tgid = pid_tgid,
        .rw_flag = IO_READ,
    };

    bpf_map_update_elem(&io_start_times, &key, &start_time, BPF_ANY);
    return 0;
}

SEC("kretprobe/vfs_read")
int BPF_KRETPROBE(vfs_read_exit, int ret)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    struct io_start_key key = {
        .pid_tgid = pid_tgid,
        .rw_flag = IO_READ,
    };
    __u64 *start_time;
    struct io_event event = {};
    int perf_ret;

    start_time = bpf_map_lookup_elem(&io_start_times, &key);
    if (!start_time) {
        return 0;
    }

    __u32 pid = pid_tgid >> 32;
    event.pid = pid;
    bpf_get_current_comm(&event.comm, TASK_COMM_LEN);
    event.rw_flag = IO_READ;
    event.duration_ns = bpf_ktime_get_ns() - *start_time;
    event.bytes = ret;
    event.inode = 0;
    event.major = 0;
    event.minor = 0;
    event.timestamp = bpf_ktime_get_ns();

    perf_ret = bpf_perf_event_output(ctx, &io_events, BPF_F_CURRENT_CPU,
                                     &event, sizeof(event));
    if (perf_ret < 0) {
        increment_lost();
    }

    bpf_map_delete_elem(&io_start_times, &key);
    return 0;
}

SEC("kprobe/vfs_write")
int BPF_KPROBE(vfs_write_entry, struct file *file, const char *buf, size_t count, loff_t *pos)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u64 start_time = bpf_ktime_get_ns();
    struct io_start_key key = {
        .pid_tgid = pid_tgid,
        .rw_flag = IO_WRITE,
    };

    bpf_map_update_elem(&io_start_times, &key, &start_time, BPF_ANY);
    return 0;
}

SEC("kretprobe/vfs_write")
int BPF_KRETPROBE(vfs_write_exit, int ret)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    struct io_start_key key = {
        .pid_tgid = pid_tgid,
        .rw_flag = IO_WRITE,
    };
    __u64 *start_time;
    struct io_event event = {};
    int perf_ret;

    start_time = bpf_map_lookup_elem(&io_start_times, &key);
    if (!start_time) {
        return 0;
    }

    __u32 pid = pid_tgid >> 32;
    event.pid = pid;
    bpf_get_current_comm(&event.comm, TASK_COMM_LEN);
    event.rw_flag = IO_WRITE;
    event.duration_ns = bpf_ktime_get_ns() - *start_time;
    event.bytes = ret;
    event.inode = 0;
    event.major = 0;
    event.minor = 0;
    event.timestamp = bpf_ktime_get_ns();

    perf_ret = bpf_perf_event_output(ctx, &io_events, BPF_F_CURRENT_CPU,
                                     &event, sizeof(event));
    if (perf_ret < 0) {
        increment_lost();
    }

    bpf_map_delete_elem(&io_start_times, &key);
    return 0;
}

char _license[] SEC("license") = "GPL";
