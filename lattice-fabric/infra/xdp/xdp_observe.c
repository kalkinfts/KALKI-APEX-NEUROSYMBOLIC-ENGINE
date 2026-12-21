// SPDX-License-Identifier: GPL-2.0
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <bpf/bpf_helpers.h>

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 4);
    __type(key, __u32);
    __type(value, __u64);
} ingress_counters SEC(".maps");

SEC("xdp")
int kalki_observe(struct xdp_md *ctx)
{
    __u32 key = 0;
    __u64 *count = bpf_map_lookup_elem(&ingress_counters, &key);
    if (count)
        __sync_fetch_and_add(count, 1);

    void *data = (void *)(long)ctx->data;
    void *end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > end)
        return XDP_PASS;

    if (eth->h_proto == __constant_htons(ETH_P_IP)) {
        struct iphdr *ip = (void *)(eth + 1);
        if ((void *)(ip + 1) <= end) {
            key = 1;
            count = bpf_map_lookup_elem(&ingress_counters, &key);
            if (count)
                __sync_fetch_and_add(count, 1);
        }
    }
    return XDP_PASS;
}

char LICENSE[] SEC("license") = "GPL";
