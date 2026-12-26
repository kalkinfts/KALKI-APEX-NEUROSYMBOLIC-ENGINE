# fabric-01101983

A separate runtime crate alongside `utopia-01101983`. The latter remains the
bounded Datalog evaluator; this crate owns live OIDC ingestion and authenticated
QUIC transport boundaries.

## Implemented in this phase

- GitHub OIDC RS256 verification against a fetched JWKS set, selecting by JWT
  `kid`, and enforcing issuer, audience, expiry, repository and workflow policy.
- The endpoint returns a workflow-identity receipt and a SHA-256 digest computed
  from received bytes. This is not a signed artifact provenance attestation: GitHub's
  OIDC identity token does not itself bind an artifact digest or prove build success.
- Axum ingestion endpoint accepts bounded JSON requests and rejects oversized
  artifact payloads before decoding.
- Quinn transport uses TLS 1.3, ALPN `01101983`, mutual certificate
  authentication, CA validation, a second certificate-fingerprint authorization
  check, bounded frames, a 64-peer concurrency cap, and handshake/stream timeouts.
- The QUIC server loop exchanges summary requests and complete opaque envelope
  batches through an explicit `SyncService` adapter.
- A 16-partition CRC32 WAL implements durable append, monotonic offsets, bounded
  records, snapshot watermarks, atomic checkpoint replacement, compaction,
  torn-tail truncation, and hard failure on complete-frame CRC corruption.

## Explicit boundary

This phase does not claim to implement a consensus protocol, a production
hardware-attestation root, or the proof-DAG admission engine. The WAL is a
verified storage primitive but is not yet transactionally integrated with a
proof-DAG state machine. The QUIC loop is executable, but its `SyncService`
adapter must be connected to a separately verified envelope admission engine
before it can provide end-to-end anti-entropy. No actuator is exposed. No actuator is exposed by this crate.

## Configuration

The ingestion service requires:
- `GITHUB_OIDC_ISSUER` (normally `https://token.actions.githubusercontent.com`)
- `GITHUB_OIDC_AUDIENCE`
- `GITHUB_OIDC_JWKS_URL` (normally GitHub's public OIDC JWKS endpoint)
- `FABRIC_ALLOWED_REPOSITORY`
- `FABRIC_ALLOWED_WORKFLOW_REF`

No signing secret or permissive default is embedded in source.

## Test

```bash
cargo test --manifest-path crates/fabric-01101983/Cargo.toml --locked
```
