# AF_XDP ingress and SunFirewall connector contract

## Ingress path

```
NIC RX queue
  -> XDP program (bpf/xdp_webhook_guard.c)
  -> XSKMAP queue lookup
  -> AF_XDP socket (userspace owns UMEM lifecycle)
  -> bounded admission queue
  -> durable WAL
  -> authenticated webhook dispatcher
```

The XDP program redirects only when userspace has installed an AF_XDP socket
for the matching RX queue. A missing socket, unsupported queue, or absent map
entry falls back to XDP_PASS. It does not silently drop traffic.

The XDP program is an ingress steering primitive, not a complete AF_XDP
userspace implementation. Production enablement still requires a queue-bound
socket manager, UMEM registration, fill/completion ring management, packet
bounds validation, multi-buffer handling policy, and integration tests on
the target NIC/driver. Zero-copy mode is negotiated per driver and must be
verified at runtime; copy mode is the safe fallback.

## Connector ABI

All connectors implement `connectors/wit/world.wit`. The ABI accepts a
bounded byte payload and returns a bounded byte payload with a 32-byte
output commitment. The host must enforce maximum request/response sizes,
deadline, fuel, memory, and concurrency limits before calling the component.

The WIT world deliberately imports no WASI filesystem, network, environment,
clock, or random interfaces. Connectors therefore receive no ambient host
capabilities. Any future capability must be represented by a separately
versioned, narrow host interface and granted per connector.

## Security invariants

- Never inherit host stdin/stdout/stderr or host environment into a connector.
- Never enable unrestricted DNS or outbound sockets.
- Treat connector output, metadata, and declared domains as untrusted.
- Validate output commitment length as exactly 32 bytes.
- Enforce a monotonic request deadline in the host; guest clocks are not trusted.
- Apply per-tenant byte, fuel, memory, and concurrency quotas.
- Persist accepted webhook payloads before acknowledging durable admission.
- On ring saturation, apply bounded backpressure or reject with an explicit
  retryable response. Do not overwrite unconsumed WAL records.
- Bind each dispatch to an idempotency key and authenticated tenant identity.

## Capacity claims

AF_XDP and XDP can reduce packet-copy and syscall overhead under supported
hardware/driver configurations. They do not guarantee zero context switches,
NVMe bus speed, zero packet loss, or one million concurrent end-to-end jobs.
Those claims require hardware-specific load tests measuring p50/p95/p99
latency, drops, queue occupancy, durable-ack latency, and recovery after
process or power failure.
