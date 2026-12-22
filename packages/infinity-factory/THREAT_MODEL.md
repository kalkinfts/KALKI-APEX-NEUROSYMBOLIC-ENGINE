# Infinity Factory threat model

## Assets
- Per-key current LWW state and tombstones.
- Signed observation envelopes and request-batch Merkle checkpoints.
- Trusted node public-key allowlist and lineage/schema configuration.
- Local Rust PCAS event ledger and replayable observer verdicts.

## Trust boundaries
1. Internet request -> Cloudflare Worker: all bytes are untrusted until size, shape, cohort, HLC, content digest and Ed25519 signature checks pass.
2. Worker -> one Durable Object: the Worker has verified each event and constructs the Merkle batch proof; the Durable Object verifies inclusion proofs again before the atomic write.
3. Durable Object -> stored state: one-key transactions update state, event-ID records and immutable batch checkpoint together.
4. Local runtime -> redb ledger: input frame is appended before observer state changes; startup verifies the hash chain and replays typed frames.

## Threats and controls
- Forged or modified events: canonical content digest + Ed25519 signature + trusted node key mapping.
- Replay: event-ID uniqueness per Durable Object shard; duplicate event IDs are idempotent.
- Cross-key batch confusion: exactly one ccTLD/key scope per batch.
- Oversized payload/fanout: body, value, batch, peer-set and token bounds.
- Clock poisoning: safe-integer HLC and five-minute future-skew bound.
- Nondeterministic conflict order: numeric HLC tuple plus event-ID tie-break.
- Partial storage update: Durable Object storage transaction.
- Event inclusion substitution: domain-separated Merkle leaves/nodes and verification before state write.
- Runtime crash between input and verdict: durable input-first ordering and deterministic recovery.
- Unsigned/stub/mutable container image: OPA lineage/registry/digest policy and Kyverno keyless image verification.

## Residual risks / not yet controlled
- Key rotation, revocation, compromise recovery and historical trust proofs are not implemented.
- The Worker has no rate-limiter binding, WAF configuration, request quotas or abuse analytics.
- Peer-to-peer transport, anti-entropy, multi-region quorum and conflict reconciliation are not implemented; the current Durable Object is a per-key serialization point.
- Merkle roots cover a single request batch, not a global append-only transparency log with externally witnessed checkpoints.
- Public state/checkpoint read endpoints do not yet enforce tenant-specific authorization or data classification.
- Durable Object event/checkpoint storage has no retention/compaction/backup/restore policy.
- No production secret rotation drill, incident response exercise, disaster recovery RTO/RPO test, or data residency/legal review has been evidenced.

## Security invariants
- Never accept 01101983 as authentication or authorization.
- Never put private signing keys in Git, Worker vars, or client bundles.
- Never enable a cohort or bind a real domain without its authorized operator's approval.
- Never promote a container unless the immutable digest and keyless signature policy pass.
