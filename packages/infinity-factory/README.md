# KALKI Infinity Factory — Federated Edge Pilot

Lineage namespace: `01101983`. This package is a pilot edge service, not a public DNS/ccTLD registry and not a claim of control over any country domain.

## Pilot cohort
Mauritius (.mu), India (.in), Germany (.de), Japan (.jp), Singapore (.sg). All targets are disabled until their operator, legal authority, domain, key custody, data residency and service-level approvals are independently established.

## Runtime
Cloudflare Worker + Durable Object (SQLite-backed storage) is the managed edge adapter. The Rust `kalki-pcas-runtime` composes the local redb event ledger with the bounded `kalki-observer`, persisting each observation before evaluation and completing interrupted verdict writes during deterministic recovery. Kubernetes manifests and OPA/Kyverno policies provide the self-hosted admission path. Fastly adapter and production Kubernetes controller are not implemented.

## Protocol
- Canonical JSON recursively sorts object keys and rejects unsupported values.
- Clients create signatures locally with the exported signEnvelope helper and operator-held Ed25519 private keys; only public keys are configured in the Worker trusted-node map.
- SHA-256 event IDs bind canonical unsigned envelope content.
- HLC order is numeric tuple order (wall time, counter, node ID), not string comparison.
- LWW conflict resolution is deterministic; tombstones are represented by `value: null`.
- Durable Object IDs shard each ccTLD/key pair; a merge batch is restricted to one key scope.
- Each accepted request batch is committed with a domain-separated SHA-256 Merkle root and inclusion proofs; the checkpoint is persisted atomically with the batch state. This is a per-key request-batch commitment, not yet a globally append-only transparency log.
- A deterministic integer-only fanout planner ranks healthy peers under p99/error budgets and hard token/fanout caps; it plans sync selection but does not itself perform peer gossip.
- Input size, batch size, key length, value size and future clock skew are bounded.

## Local checks
`npm install`, `npm run typecheck`, `npm test`, `npm run build`. The CI job generates a lockfile candidate and uploads it for review; commit the verified lockfile before declaring reproducible npm builds. Configure `TRUSTED_NODE_KEYS` as a Worker secret containing a JSON object mapping node IDs to 32-byte Ed25519 public keys in lowercase hex. Never commit private keys.

## Deployment blockers
Before production: commit reviewed `package-lock.json` and `flake.lock`; verify two clean builds produce byte-identical output; implement peer anti-entropy and global signed transparency checkpoints; extend batch proofs into a retained cross-region transparency log; enforce key rotation/revocation and per-node clock bounds; add rate limits, metrics, backup/restore drills, OPA/Kyverno integration tests and SLSA provenance; verify all dependencies and GitHub Actions by immutable digest; complete data protection/residency review; and obtain explicit domain/operator approvals. Cloudflare deployment requires account access and an authorized operator. Do not enable any pilot cohort target before these gates pass.
