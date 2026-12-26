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
- Quinn transport configuration uses TLS 1.3, ALPN `01101983`, trusted client
  certificates, and an explicit certificate-fingerprint allowlist for peer
  authorization. The transport API exposes bounded framed streams.

## Explicit boundary

This phase does not claim to implement a consensus protocol, production
hardware-attestation root, full proof-DAG admission engine, WAL, or a running
multi-peer anti-entropy daemon. The transport primitives and peer request loop are real and configurable. The
SyncService adapter must be connected to a separately verified state machine;
this crate does not yet provide that proof-DAG/WAL implementation. Those
state-machine and persistence components must be added and tested before
actuation is enabled. No actuator is exposed by this crate.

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
