# DCCE design: proof boundaries and safe evolution

This note separates implemented mechanisms from claims that require additional machinery or measurements.

## Implemented in this branch

- HMAC-SHA256 request authentication over timestamp, tenant, idempotency key, and exact raw body.
- Five-minute timestamp acceptance window and 1 MiB body cap.
- PostgreSQL uniqueness on tenant/idempotency key and a transactional inbox/outbox boundary.
- NATS JetStream file-backed stream, message-ID deduplication window, durable pull consumer, bounded pending acknowledgements, and retry ceiling.
- gVisor OCI bundle, CNI bridge, nftables isolation policy, and hardened systemd service definitions. These are configuration artifacts; they have not yet been executed on the target Debian host.
- XDP observer program that always returns XDP_PASS.

## Guarantees that are deliberately NOT claimed

### XDP cannot authenticate arbitrary HTTP requests

XDP sees packet buffers, not a reassembled authenticated HTTP request. TLS encrypts the HTTP headers and TCP may segment them across packets. Therefore XDP cannot safely validate an HMAC header or HTTP idempotency key without moving TLS termination and stream reassembly into a different, explicitly engineered datapath. The XDP program in this repository is observability-only.

### NATS durability depends on the deployed topology

The single-node development server profile is one NATS node. The production egress stream profile requests three replicas, but no three-node cluster is deployed or tested. A stream configuration requesting three replicas does not create the cluster. A successful publish acknowledgement is not a promise against loss of the host, its disk, or a correlated storage failure. Multi-node durability requires a correctly configured cluster, replicas across independent failure domains, storage flush semantics, and failure-injection tests.

### Broker deduplication is not exactly-once execution

JetStream deduplication is bounded by its duplicate window. A worker can execute a task and crash before acknowledging it. The delivery may occur again. The PostgreSQL settlement ledger makes result persistence idempotent for a tenant/idempotency key. It does not make arbitrary external side effects exactly once. Side-effecting connectors require their own idempotency ledger or transactional outbox.

### The proposed Lyapunov inequality is not a proof by itself

The expression V*v_i - Q*s_i > 0 is an admission heuristic unless units, bounded arrivals, service guarantees, a queue update equation, and a feasible service policy are specified. A stability theorem additionally requires an arrival/service model and a negative-drift condition outside a bounded region. The implementation must enforce the hard byte ceiling independently; it must not rely on the heuristic to prevent memory exhaustion.

### HLC does not eliminate consensus or establish global truth

An HLC can preserve a useful causal ordering relation when combined with actor identity and merge rules. It does not provide a globally synchronized physical time, prevent Byzantine timestamp fabrication, or remove consensus when multiple writers need a single total order. Signed actor identity, bounded clock skew assumptions, and explicit conflict semantics are required.

### Merkle hashes are commitments, not execution proofs

Hashing input and output bytes commits to those bytes. It does not prove every syscall or memory mutation occurred as claimed. A verifiable execution trace requires an instrumented runtime, trace completeness guarantees, trusted measurement, and an independently checked proof or attestation chain.

## Current operational envelope

This vertical slice is still an integration target, not a deployed production substrate. The Envoy config now uses the OPA-Envoy gRPC plugin and the upstream Envoy Rate Limit Service backed by Valkey on a dedicated internal Docker subnet (OPA 172.30.250.10:9191, RLS 172.30.250.11:8081, Valkey 172.30.250.12:6379). The repository includes the Rego policy, Ed25519 scoped-token issuer/key generator, Redis-compatible rate-limit configuration, Compose stack, per-request HTTPS fetch client, and systemd startup gate. CONNECT tunnels are denied so the rate-limit service evaluates each HTTPS request rather than only a tunnel establishment. The upstream Authorization header is preserved only for the token-authorized destination; the KALKI egress token is stripped before upstream forwarding. CI tests the policy and token tooling. The default JWKS is empty and denies all egress until an operator installs a public key; the Compose stack and systemd services are not yet run on the target Debian host. The OpenTofu module validates AWS Global Accelerator and customer-owned Anycast DNS modes, but it does not apply resources. The FRR output is a candidate only; no BGP session or prefix announcement is automated. Equinix provider automation was removed after OpenTofu signature validation rejected the provider key; signature checks were not disabled. Before production exposure, validate the exact Debian release, kernel, gVisor/runsc version, OCI rootfs provenance, NIC driver, PostgreSQL and NATS versions, disk flush behavior, TLS reverse proxy, secret rotation, backup/restore, and host recovery. Do not enable native XDP on the management NIC without out-of-band recovery.

## Required benchmark evidence

Record the host CPU/RAM/NIC/storage, kernel and runtime versions, payload distribution, concurrency, duration, and all configuration values. Measure ingress accepted/rejected counts, HTTP p50/p95/p99, CPU, RSS, disk fsync latency, Postgres pool wait, JetStream pending/ack-pending/redelivery counts, sandbox startup time, task completion latency, and restart recovery. Increase concurrency only while backlog remains bounded and error/loss counts remain zero.


## Formal model scope

SettlementBuffer.tla is checked by TLC with BaseCapacity=10, four finite request identifiers, and weighted costs [2, 2, 3, 1]. Each active request reserves ceil(1.2 × Cost[r]); ACK settles Cost[r] and releases the margin. The model asserts capacity conservation, 1.2× reservation, a separate maximum-inflight bound, duplicate-effect suppression, ACK-after-durable-effect, and circuit hysteresis. It explicitly models network partition/heal transitions that block publish, delivery, redelivery, and ACK while allowing durable admission/outbox staging and an already-running worker to finish. It is a finite-state safety abstraction with no fairness/liveness guarantee; it does not prove the implementation refines the model, establish 1M request/s capacity, or prove safety under Byzantine actors or arbitrary database/storage faults. The PostgreSQL migration has an integration test in CI; target-host durability and multi-node failure testing remain separate gates.
