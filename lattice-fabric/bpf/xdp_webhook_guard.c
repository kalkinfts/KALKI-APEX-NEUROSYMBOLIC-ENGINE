// XDP ingress steering for AF_XDP sockets.
// The userspace process must populate xsks_map with a socket bound to each
// queue before traffic is redirected. Missing entries safely fall back to
// the kernel network stack.
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

#define MAX_QUEUES 64

struct {
    __uint(type, BPF_MAP_TYPE_XSKMAP);
    __uint(max_entries, MAX_QUEUES);
    __type(key, __u32);
    __type(value, __u32);
} xsks_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 2);
    __type(key, __u32);
    __type(value, __u64);
} ingress_counters SEC(".maps");

SEC("xdp")
int kalki_xdp_redirect(struct xdp_md *ctx)
{
    __u32 queue = ctx->rx_queue_index;
    __u32 counter_key = 0;
    __u64 *packets = bpf_map_lookup_elem(&ingress_counters, &counter_key);

    if (packets)
        __sync_fetch_and_add(packets, 1);

    if (queue >= MAX_QUEUES)
        return XDP_PASS;

    return bpf_redirect_map(&xsks_map, queue, XDP_PASS);
}

char LICENSE[] SEC("license") = "GPL";
