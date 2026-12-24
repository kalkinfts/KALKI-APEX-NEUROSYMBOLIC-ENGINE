// XDP is an early structural filter only. It does NOT authenticate peers,
// verify signatures, prove replay-freedom, or replace user-space admission.
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/udp.h>
#include <linux/if_vlan.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define KALKI_EPOCH_DST 0x01101983ULL
#define KALKI_INGEST_PORT 9630
#define MAX_VLAN_DEPTH 2

struct kalki_wire_header {
    __be64 epoch_dst;
    __be64 sequence;
};

static __always_inline int bounds_ok(void *ptr, void *end, __u64 len) {
    return (void *)((char *)ptr + len) <= end;
}

SEC("xdp")
int kalki_ingest_prefilter(struct xdp_md *ctx) {
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;

    if (!bounds_ok(eth, data_end, sizeof(*eth)))
        return XDP_DROP;

    __u16 proto = bpf_ntohs(eth->h_proto);
    void *cursor = (void *)(eth + 1);

#pragma unroll
    for (int i = 0; i < MAX_VLAN_DEPTH; i++) {
        if (proto != ETH_P_8021Q && proto != ETH_P_8021AD)
            break;
        struct vlan_hdr *vh = cursor;
        if (!bounds_ok(vh, data_end, sizeof(*vh)))
            return XDP_DROP;
        proto = bpf_ntohs(vh->h_vlan_encapsulated_proto);
        cursor = (void *)(vh + 1);
    }

    if (proto != ETH_P_IP)
        return XDP_PASS;

    struct iphdr *ip = cursor;
    if (!bounds_ok(ip, data_end, sizeof(*ip)))
        return XDP_DROP;
    if (ip->version != 4 || ip->ihl < 5 || ip->protocol != IPPROTO_UDP)
        return XDP_PASS;

    __u32 ip_header_len = (__u32)ip->ihl * 4;
    __u16 ip_total_len = bpf_ntohs(ip->tot_len);
    if (ip_total_len < ip_header_len + sizeof(struct udphdr))
        return XDP_DROP;
    if (!bounds_ok(ip, data_end, ip_total_len))
        return XDP_DROP;

    // Drop fragments: the transport header may not be present in this packet.
    if (bpf_ntohs(ip->frag_off) & (IP_MF | IP_OFFSET))
        return XDP_DROP;

    void *ip_end = (void *)((char *)ip + ip_total_len);
    struct udphdr *udp = (void *)((char *)ip + ip_header_len);
    if (!bounds_ok(udp, ip_end, sizeof(*udp)))
        return XDP_DROP;
    if (bpf_ntohs(udp->dest) != KALKI_INGEST_PORT)
        return XDP_PASS;

    __u16 udp_len = bpf_ntohs(udp->len);
    if (udp_len < sizeof(*udp) + sizeof(struct kalki_wire_header))
        return XDP_DROP;
    if (!bounds_ok(udp, ip_end, udp_len))
        return XDP_DROP;

    struct kalki_wire_header *hdr = (void *)(udp + 1);
    if (!bounds_ok(hdr, (void *)((char *)udp + udp_len), sizeof(*hdr)))
        return XDP_DROP;

    if (bpf_be64_to_cpu(hdr->epoch_dst) != KALKI_EPOCH_DST)
        return XDP_DROP;

    return XDP_PASS;
}

char LICENSE[] SEC("license") = "GPL";
