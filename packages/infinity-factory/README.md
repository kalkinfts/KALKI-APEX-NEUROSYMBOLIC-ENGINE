# KALKI Infinity Factory — Federated Edge Pilot

Lineage namespace: `01101983`. This package is a pilot edge service, not a public DNS/ccTLD registry and not a claim of control over any country domain.

## Pilot cohort
Mauritius (.mu), India (.in), Germany (.de), Japan (.jp), Singapore (.sg). All targets are disabled until their operator, legal authority, domain, key custody, data residency and service-level approvals are independently established.

## Runtime
Cloudflare Worker + Durable Object (SQLite-backed storage) is the initial managed edge adapter. The Rust event ledger remains the local durable provenance/replay core. Kubernetes manifests and OPA policy provide the self-hosted admission path. This commit does not yet ship a Fastly adapter or a Kubernetes controller.

## Protocol
- Canonical JSON recursively sorts object keys and rejects unsupported values.
- Ed25519 signatures are verified against an explicit trusted-node-key map.
- SHA-256 event IDs bind canonical unsigned envelope content.
- HLC order is numeric tuple order (wall time, counter, node ID), not string comparison.
- LWW conflict resolution is deterministic; tombstones are represented by `value: null`.
- Durable Object IDs shard each ccTLD/key pair; a merge batch is restricted to one key scope.
- Input size, batch size, key length and value size are bounded.

## Local checks
`npm ci`, `npm test`, `npm run typecheck`. Configure `TRUSTED_NODE_KEYS` as a Worker secret containing a JSON object mapping node IDs to 32-byte Ed25519 public keys in lowercase hex. Never commit private keys.

## Deployment blockers
Before production: implement durable event inbox/outbox with event-ID uniqueness and replay cursors; persist peer replication acknowledgements and anti-entropy; add cross-region conflict tests; add OPA tests and signed image/SLSA verification; configure authenticated operator onboarding, rate limiting, observability, backups/restore drills, key rotation/revocation, data protection and residency controls, and domain-specific approvals. Cloudflare deployment requires account access and an authorized operator. Do not enable any pilot cohort target before these gates pass.
