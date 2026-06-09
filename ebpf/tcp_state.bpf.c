#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define TASK_COMM_LEN 16
#define TCP_STATE_COUNT 12
#define TCP_CLOSE 7
#define MAX_CONNTRACK_ENTRIES 65536

struct tcp_state_event {
    __u32 pid;
    char comm[TASK_COMM_LEN];
    __u64 sock_addr;
    __u8 old_state;
    __u8 new_state;
    __u16 sport;
    __u16 dport;
    __u32 saddr;
    __u32 daddr;
    __u64 timestamp;
};

struct tcp_conn_info {
    __u8 state;
    __u64 last_seen;
    __u32 pid;
    char comm[TASK_COMM_LEN];
    __u16 sport;
    __u16 dport;
    __u32 saddr;
    __u32 daddr;
};

struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(key_size, sizeof(__u32));
    __uint(value_size, sizeof(__u32));
    __uint(max_entries, 128);
} tcp_state_events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_CONNTRACK_ENTRIES);
    __type(key, __u64);
    __type(value, struct tcp_conn_info);
} tcp_conntrack SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} tcp_lost SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} tcp_closed SEC(".maps");

static __always_inline __u16 bpf_ntohs(__u16 val)
{
    return (val >> 8) | (val << 8);
}

static __always_inline void increment_lost(void)
{
    __u32 key = 0;
    __u64 *val;

    val = bpf_map_lookup_elem(&tcp_lost, &key);
    if (val) {
        __sync_fetch_and_add(val, 1);
    }
}

static __always_inline void increment_closed(void)
{
    __u32 key = 0;
    __u64 *val;

    val = bpf_map_lookup_elem(&tcp_closed, &key);
    if (val) {
        __sync_fetch_and_add(val, 1);
    }
}

SEC("tracepoint/tcp/tcp_state_change")
int tcp_state_change(struct trace_event_raw_tcp_state_change *ctx)
{
    struct tcp_state_event event = {};
    struct sock *sk = (struct sock *)ctx->skaddr;
    __u64 sock_key = (__u64)sk;
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;
    __u16 sport = 0, dport = 0;
    __u32 saddr = 0, daddr = 0;
    struct tcp_conn_info *conn_info;
    struct tcp_conn_info new_conn = {};
    int ret;

    if (!sk) {
        return 0;
    }

    sport = BPF_CORE_READ_BITFIELD_PROBED((struct inet_sock *)sk, inet_sport);
    dport = BPF_CORE_READ(sk, __sk_common.skc_dport);
    saddr = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);
    daddr = BPF_CORE_READ(sk, __sk_common.skc_daddr);

    event.pid = pid;
    bpf_get_current_comm(&event.comm, TASK_COMM_LEN);
    event.sock_addr = sock_key;
    event.old_state = ctx->oldstate;
    event.new_state = ctx->newstate;
    event.sport = bpf_ntohs(sport);
    event.dport = bpf_ntohs(dport);
    event.saddr = saddr;
    event.daddr = daddr;
    event.timestamp = bpf_ktime_get_ns();

    ret = bpf_perf_event_output(ctx, &tcp_state_events, BPF_F_CURRENT_CPU,
                                &event, sizeof(event));
    if (ret < 0) {
        increment_lost();
    }

    if (ctx->newstate == TCP_CLOSE) {
        long err = bpf_map_delete_elem(&tcp_conntrack, &sock_key);
        if (err == 0) {
            increment_closed();
        }
    } else {
        conn_info = bpf_map_lookup_elem(&tcp_conntrack, &sock_key);
        if (conn_info) {
            conn_info->state = ctx->newstate;
            conn_info->last_seen = bpf_ktime_get_ns();
        } else {
            new_conn.state = ctx->newstate;
            new_conn.last_seen = bpf_ktime_get_ns();
            new_conn.pid = pid;
            __builtin_memcpy(new_conn.comm, event.comm, TASK_COMM_LEN);
            new_conn.sport = event.sport;
            new_conn.dport = event.dport;
            new_conn.saddr = saddr;
            new_conn.daddr = daddr;
            bpf_map_update_elem(&tcp_conntrack, &sock_key, &new_conn, BPF_ANY);
        }
    }

    return 0;
}

char _license[] SEC("license") = "GPL";
