#!/bin/sh
set -eu

IFACE=${IFACE:?Set IFACE to the intended network interface}
MODE=${XDP_MODE:-skb}
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
OBJ="${HERE}/xdp_observe.o"

case "$MODE" in
  skb) ATTACH_ARGS="xdpgeneric" ;;
  drv) ATTACH_ARGS="xdp" ;;
  *) echo "XDP_MODE must be skb (safe generic default) or drv (native driver)" >&2; exit 2 ;;
esac

for cmd in clang ip bpftool; do
  command -v "$cmd" >/dev/null 2>&1 || { echo "missing required command: $cmd" >&2; exit 1; }
done

if [ "$(id -u)" -ne 0 ]; then
  echo "run as root (CAP_BPF/CAP_NET_ADMIN are required)" >&2
  exit 1
fi

clang -O2 -g -target bpf -c "$HERE/xdp_observe.c" -o "$OBJ"
cleanup() {
  ip link set dev "$IFACE" "$ATTACH_ARGS" off 2>/dev/null || true
}
trap cleanup INT TERM EXIT

ip link set dev "$IFACE" "$ATTACH_ARGS" obj "$OBJ" sec xdp
echo "KALKI XDP observer attached to $IFACE in $MODE mode; packets are always XDP_PASS."
echo "Press Ctrl-C to detach. Counters are available in the pinned object/map only if separately pinned."
while :; do sleep 3600; done
