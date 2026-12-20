# DCCE design: proof boundaries and safe evolution

This note separates implemented mechanisms from claims that require additional machinery or measurements.

## Implemented in this branch

- HMAC-SHA256 request authentication over timestamp, tenant, idempotency key, and exact raw body.
- Five-minute timestamp acceptance window and 1 MiB body cap.
- PostgreSQL uniqueness on tenant/idempotency key and a transactional inbox/outbox boundary.
- NATS JetStream file-backed stream, message-ID deduplication window, durable pull consumer, bounded pending acknowledgements, and retry ceiling.
- Host-side gVisor OCI execution with no inherited environment, a network namespace, non-root guest UID, no guest capabilities, bounded resources, read-only rootfs/input, and a bounded output file.
- XDP observer program that always returns XDP_PASS.

## Guarantees that are deliberately NOT claimed

### XDP cannot authenticate arbitrary HTTP requests

XDP sees packet buffers, not a reassembled authenticated HTTP request. TLS encrypts the HTTP headers and TCP may segment them across packets. Therefore XDP cannot safely validate an HMAC header or HTTP idempotency key without moving TLS termination and stream reassembly into a different, explicitly engineered datapath. The XDP program in this repository is observability-only.

### NATS durability depends on the deployed topology

The current stream is configured with one replica. This is file-backed persistence on one NATS node, not quorum replication. A successful publish acknowledgement is not a promise against loss of the host, its disk, or a correlated storage failure. Multi-node durability requires a correctly configured cluster, replicas across independent failure domains, storage flush semantics, and failure-injection tests.

### Broker deduplication is not exactly-once execution

JetStream deduplication is bounded by its duplicate window. A worker can execute a task and crash before acknowledging it. The delivery may occur again. The PostgreSQL completion check makes the current deterministic connector path idempotent at the event-record level, but arbitrary external side effects are not exactly once. Side-effecting connectors require their own idempotency ledger or transactional outbox.

### The proposed Lyapunov inequality is not a proof by itself

The expression V*v_i - Q*s_i > 0 is an admission heuristic unless units, bounded arrivals, service guarantees, a queue update equation, and a feasible service policy are specified. A stability theorem additionally requires an arrival/service model and a negative-drift condition outside a bounded region. The implementation must enforce the hard byte ceiling independently; it must not rely on the heuristic to prevent memory exhaustion.

### HLC does not eliminate consensus or establish global truth

An HLC can preserve a useful causal ordering relation when combined with actor identity and merge rules. It does not provide a globally synchronized physical time, prevent Byzantine timestamp fabrication, or remove consensus when multiple writers need a single total order. Signed actor identity, bounded clock skew assumptions, and explicit conflict semantics are required.

### Merkle hashes are commitments, not execution proofs

Hashing input and output bytes commits to those bytes. It does not prove every syscall or memory mutation occurred as claimed. A verifiable execution trace requires an instrumented runtime, trace completeness guarantees, trusted measurement, and an independently checked proof or attestation chain.

## Current operational envelope

This vertical slice is a single-node integration target. Before production exposure, validate the exact Debian release, kernel, gVisor/runsc version, OCI rootfs provenance, NIC driver, PostgreSQL and NATS versions, disk flush behavior, TLS reverse proxy, secret rotation, backup/restore, and host recovery. Do not enable native XDP on the management NIC without out-of-band recovery.

## Required benchmark evidence

Record the host CPU/RAM/NIC/storage, kernel and runtime versions, payload distribution, concurrency, duration, and all configuration values. Measure ingress accepted/rejected counts, HTTP p50/p95/p99, CPU, RSS, disk fsync latency, Postgres pool wait, JetStream pending/ack-pending/redelivery counts, sandbox startup time, task completion latency, and restart recovery. Increase concurrency only while backlog remains bounded and error/loss counts remain zero.
