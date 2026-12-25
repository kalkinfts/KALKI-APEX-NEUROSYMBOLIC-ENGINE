# Fabric 01101983

An isolated Rust service crate for protocol `0x01101983`. It reuses the existing `utopia-01101983` bounded Datalog evaluator without treating that crate as a transport or distributed runtime.

## Implemented

- Canonical Ed25519 `SignedEnvelope` admission with protocol, epoch, sender, monotonic sequence, 64-byte signature serialization and bounded proof DAG.
- Independent local proof verification: every `Derived` node is re-evaluated by `utopia-01101983` against the referenced premise facts and the receiver's registered Horn rule. A valid signature proves sender origin, not logical truth.
- Sixteen deterministic, domain-separated BLAKE3 Merkle prefix buckets. Roots are reconciliation hints only. Peers transfer complete envelopes in bounded pages; receivers verify every envelope and proof DAG.
- QUIC + rustls TLS 1.3 mutual certificate authentication, ALPN `01101983`, server certificate SHA-256 pinning on every session, client certificate fingerprint allowlists, and bounded length-prefixed frames.
- Append-only WAL with pre-allocation frame bounds, CRC32 and BLAKE3 integrity, fsync on append, torn-tail truncation, fail-closed complete-frame corruption handling, and rollback of failed partial appends.
- Content-addressed PCAS snapshot blobs with atomic pointer publication. Each checkpoint stores the pre-truncation WAL byte offset and durable per-peer sequence watermarks; snapshot durability precedes WAL truncation and sequence-aware replay handles a crash between those operations.
- GitHub OIDC RS256/JWKS validation and DSSE Ed25519 verification for SLSA v1 in-toto provenance. Policy checks issuer, audience, repository, workflow ref, builder ID, resolved source commit and a separately pinned DSSE key before producing an `AttestedObservation`.

## Build and test

```sh
cargo generate-lockfile --manifest-path crates/fabric-01101983/Cargo.toml
cargo fmt --manifest-path crates/fabric-01101983/Cargo.toml
cargo test --manifest-path crates/fabric-01101983/Cargo.toml --all-targets
cargo clippy --manifest-path crates/fabric-01101983/Cargo.toml --all-targets
cargo build --manifest-path crates/fabric-01101983/Cargo.toml --bin fabric-01101983
```

The crate is intentionally excluded from the root Cargo workspace. Its lockfile is resolved independently in the CI workflow.

## Daemon configuration

Required:
- `FABRIC_CERT`, `FABRIC_KEY`, `FABRIC_CLIENT_CA`
- `FABRIC_ALLOWED_CLIENT_CERT_SHA256`: comma-separated SHA-256 fingerprints of DER client leaf certificates

Optional:
- `FABRIC_BIND` (default `0.0.0.0:4433`)
- `FABRIC_PEERS`: comma-separated 32-byte Ed25519 peer IDs in hex
- `FABRIC_WAL` (default `fabric-01101983.wal`)
- `FABRIC_PEER_ADDR`, `FABRIC_SERVER_NAME`, `FABRIC_SERVER_CERT_SHA256`, `FABRIC_SYNC_INTERVAL_SECS` (default 30) to enable periodic pull sync

The library exposes `transport::sync_once`, `storage::recover`, and `attestation::verify_and_trust_github_slsa`. A policy host must verify provenance and register the exact resulting fact-to-attestation binding before admission, then register the same local `utopia-01101983` Horn rules on every receiving peer before accepting derived nodes. If recovering a WAL without a checkpoint, the policy host must re-verify and re-register its trusted provenance before replay. The standalone daemon is a transport/recovery shell; it has no dynamic trust or rule-loading configuration and fails closed until embedded by a policy host.

## Explicit limits

- JWKS retrieval and key rotation are operator responsibilities. The verifier accepts caller-supplied JWKS bytes and fails closed on unknown `kid`.
- DSSE verification uses pinned Ed25519 keys; it does not claim Sigstore Fulcio/Rekor verification or transparency-log inclusion.
- The QUIC protocol is pull-based. Configure both peers to pull from one another for bidirectional convergence.
- The WAL is single-process/single-writer. Multi-process access requires an external exclusive lock or transactional storage.
- Governance rotation, distributed consensus, actuators and production deployment hardening are not implemented here.
- No production-readiness or formal-verification claim is made until the repository CI fault matrix passes and deployment-specific trust roots, rotation and recovery procedures are reviewed.
