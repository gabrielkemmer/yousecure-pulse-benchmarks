// SPDX-License-Identifier: GPL-2.0
// You Secure Pulse: Ring-0 eBPF Contention Attribution Radar (CO-RE, Linux 6.8+)
// Tracks per-cgroup CPU runtime (sched_switch) and block/NVMe I/O bytes + latency
// (block_rq_issue / block_rq_complete) with O(1) BPF hash maps.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "GPL";

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u32);   // pid
    __type(value, __u64); // start timestamp ns
} pid_start_ns SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u64);   // cgroup_id (inode of cgroup v2 dir)
    __type(value, __u64); // cumulative CPU ns
} cg_cpu_ns SEC(".maps");

struct io_req_key {
    __u32 dev;
    __u64 sector;
};

struct io_req_val {
    __u64 ts_ns;
    __u64 cgroup_id;
    __u32 bytes;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, struct io_req_key);
    __type(value, struct io_req_val);
} io_inflight SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32); // 0 = monitor all block devs, 1 = filter via monitored_devs
} radar_cfg SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 64);
    __type(key, __u32);   // kernel dev_t (MKDEV major:minor) of VM storage pool
    __type(value, __u8);  // 1 = monitored
} monitored_devs SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u64);   // cgroup_id
    __type(value, __u64); // cumulative block I/O bytes
} cg_io_bytes SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u64);   // cgroup_id
    __type(value, __u64); // cumulative block I/O latency ns
} cg_io_lat_ns SEC(".maps");

static __always_inline void add_u64(void *map, __u64 key, __u64 delta)
{
    __u64 *val = bpf_map_lookup_elem(map, &key);
    if (val) {
        __sync_fetch_and_add(val, delta);
    } else {
        bpf_map_update_elem(map, &key, &delta, BPF_ANY);
    }
}

SEC("tp/sched/sched_switch")
int handle_sched_switch(struct trace_event_raw_sched_switch *ctx)
{
    __u64 now = bpf_ktime_get_ns();
    __u32 prev_pid = (__u32)ctx->prev_pid;
    __u32 next_pid = (__u32)ctx->next_pid;

    if (prev_pid > 0) {
        __u64 *start = bpf_map_lookup_elem(&pid_start_ns, &prev_pid);
        if (start && now > *start) {
            __u64 delta = now - *start;
            __u64 cg_id = bpf_get_current_cgroup_id();
            if (cg_id > 0 && delta < 1000000000ULL) {
                add_u64(&cg_cpu_ns, cg_id, delta);
            }
        }
        bpf_map_delete_elem(&pid_start_ns, &prev_pid);
    }

    if (next_pid > 0) {
        bpf_map_update_elem(&pid_start_ns, &next_pid, &now, BPF_ANY);
    }
    return 0;
}

SEC("tp/block/block_rq_issue")
int handle_block_rq_issue(struct trace_event_raw_block_rq *ctx)
{
    __u32 cfg_k = 0;
    __u32 *filter_on = bpf_map_lookup_elem(&radar_cfg, &cfg_k);
    if (filter_on && *filter_on == 1) {
        __u32 dev = ctx->dev;
        if (!bpf_map_lookup_elem(&monitored_devs, &dev))
            return 0;
    }

    __u64 cg_id = bpf_get_current_cgroup_id();
    __u32 bytes = ctx->bytes;
    if (cg_id == 0 || bytes == 0)
        return 0;

    add_u64(&cg_io_bytes, cg_id, (__u64)bytes);

    struct io_req_key k = {
        .dev = ctx->dev,
        .sector = ctx->sector,
    };
    struct io_req_val v = {
        .ts_ns = bpf_ktime_get_ns(),
        .cgroup_id = cg_id,
        .bytes = bytes,
    };
    bpf_map_update_elem(&io_inflight, &k, &v, BPF_ANY);
    return 0;
}

SEC("tp/block/block_rq_complete")
int handle_block_rq_complete(struct trace_event_raw_block_rq_completion *ctx)
{
    struct io_req_key k = {
        .dev = ctx->dev,
        .sector = ctx->sector,
    };
    struct io_req_val *v = bpf_map_lookup_elem(&io_inflight, &k);
    if (!v)
        return 0;

    __u64 now = bpf_ktime_get_ns();
    if (now > v->ts_ns) {
        __u64 lat = now - v->ts_ns;
        if (lat < 5000000000ULL) {
            add_u64(&cg_io_lat_ns, v->cgroup_id, lat);
        }
    }
    bpf_map_delete_elem(&io_inflight, &k);
    return 0;
}
