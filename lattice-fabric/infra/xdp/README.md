# XDP ingress observer

This is a fail-open instrumentation harness, not an authentication or rate-limiting firewall. The program only increments per-CPU packet counters and always returns XDP_PASS. It deliberately does not inspect HTTP headers: TLS and TCP segmentation mean HTTP signatures/nonces cannot be authenticated reliably at XDP layer.

## Debian build

Install clang/LLVM, iproute2, bpftool, libbpf development headers, and matching Linux headers. Then run:

    sudo IFACE=ens3 XDP_MODE=skb sh ./load-xdp-observe.sh

The default generic/SKB mode is intended for safe functional smoke tests. Native driver mode is opt-in:

    sudo IFACE=ens3 XDP_MODE=drv sh ./load-xdp-observe.sh

Ctrl-C detaches the program. If the process is terminated uncleanly, detach manually:

    sudo ip link set dev ens3 xdpgeneric off
    # For native driver mode instead:
    sudo ip link set dev ens3 xdp off

Do not attach to a remote management interface without console or out-of-band recovery. Driver support and performance must be measured on the target NIC. The observer is not a 40 ns guarantee and makes no 1M webhook claim.
