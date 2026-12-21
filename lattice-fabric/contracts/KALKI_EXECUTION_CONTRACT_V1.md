# KALKI Execution Fabric Contract v1

Contract ID: kalki.execution-fabric
Version: 1.0.0
Canonical owner: kalkinfts/KALKI-SOVEREIGN-EXECUTION-FABRIC
Reference implementation: kalkinfts/KALKI-APEX-NEUROSYMBOLIC-ENGINE

One contract, multiple bounded adapters. Each repository implements only its assigned role. No component bypasses identity, authorization, resource reservation, audit, or release gates.

## Trust boundaries

1. Verify inbound webhook signatures over exact raw bytes before parsing. HMAC is shared-secret authentication, not non-repudiation. Use key IDs, rotation, constant-time comparison, and timestamp/replay windows.
2. Authentication is not authorization. Policy is deny-by-default.
3. PostgreSQL commits idempotency, resource reservation, and outbox rows in one transaction. A request is accepted only after commit.
4. Publish outbox events to JetStream with a stable message ID. Publisher retries are expected.
5. Run untrusted work in gVisor with non-root UID, no Linux capabilities, read-only root, bounded CPU/memory/PIDs/file descriptors, and no direct Internet route.
6. Sandbox egress is only through Envoy. ext_authz and distributed rate limiting fail closed. Deny loopback, private, link-local, multicast, reserved, and metadata ranges after DNS resolution and independently at the network boundary.
7. JetStream is at-least-once. Persist idempotent side effects/results before ACK. Exactly-once arbitrary external side effects are not promised.
8. Hashes and signatures prove integrity/authorship under key assumptions, not arbitrary program correctness or hardware execution.

## Capacity model

C_provisioned >= ceil(1.2 * lambda_peak * W_p99), with arrival rate and residence time measured in consistent units. This is a capacity-planning envelope, not a throughput guarantee. The admission limit is a separate hard ceiling. Bound message count, bytes, memory, CPU, DB connections, and destination quotas independently.

## Egress

Envoy ext_authz validates authenticated tenant, scheme, host, port, method, path, body size, and explicit destination allowlist. A shared atomic rate-limit backend enforces tenant + destination quotas across Envoy instances; local token buckets are only defense-in-depth. DNS checks and host firewall rules independently prevent DNS-rebinding/metadata SSRF. TLS validation is mandatory. Do not inject provider secrets into arbitrary scrape jobs. Respect robots.txt, terms, quotas, and authorization.

## Routing

AWS Global Accelerator Anycast, DNS-provider records, and customer-owned BGP Anycast are distinct. Own-prefix BGP requires RIR allocation, ROA/RPKI, upstream authorization, route filters, max-prefix, monitoring, and approved change control. DNS updates across providers are not atomic.

## Required release gates

- Raw-body HMAC and timestamp rejection tests.
- Duplicate idempotency key and mismatched-payload rejection.
- Atomic PostgreSQL reservation + outbox tests.
- Publisher crash/retry and JetStream redelivery tests.
- Worker crash after effect commit but before ACK; sink idempotency prevents duplicate effects.
- Sandbox cannot reach host, private, loopback, link-local, or metadata destinations directly.
- Envoy authorization and distributed rate limiting fail closed.
- TLC model check for bounded admission, replay, worker crash, and settlement.
- OpenTofu plan review; never apply in CI.
- Target-host load, recovery, and failover tests before throughput claims.

## Non-guarantees

No guarantee of 1M requests/s, global clock synchronization, consensus-free multi-writer state, exactly-once arbitrary external effects, sub-ms latency, zero downtime, or production readiness without target hardware, multi-node failure tests, independent security review, and operational evidence.
