# Fabric 01101983

A separately built Rust service crate for protocol `0x01101983`. The existing `utopia-01101983` Datalog evaluator remains independent and is not misrepresented as a distributed transport/runtime.

## Implemented boundaries

- Ed25519-signed `SignedEnvelope` with protocol, epoch, sender, monotonic sequence and bounded proof DAG.
- Independent local proof-DAG admission: trusted attestation leaf IDs and locally registered `utopia-01101983` Horn rules are required; the existing bounded Datalog evaluator re-derives each conclusion locally. Signature validity alone never establishes logical truth.
- Sixteen deterministic, domain-separated BLAKE3 Merkle prefix buckets. Roots are reconciliation hints only; bounded pages carry complete envelopes and the receiver revalidates each one.
- QUIC over rustls TLS 1.3 with mandatory client certificates, ALPN `01101983`, bounded length-prefixed bincode frames and certificate SHA-256 allowlists.
- Append-only WAL frames with pre-allocation bounds, CRC32 plus BLAKE3 integrity, fsync on append, torn-tail truncation and fail-closed corruption detection.
- Atomic content-addressed PCAS snapshot checkpoint: write+fsync a BLAKE3-addressed snapshot blob, atomically publish its pointer, fsync the directory, then truncate+fsync WAL. The checkpoint stores the pre-truncation WAL byte offset and state sequence watermarks; stale-log replay is idempotent.
- GitHub OIDC JWT validation against a supplied JWKS and exact issuer/audience/repository/workflow claims, the SLSA v1 predicate, builder ID, workflow source and resolved commit dependency, plus DSSE Ed25519 verification against separately pinned provenance keys before producing an `AttestedObservation`.

## Build and test

```sh
cargo generate-lockfile --manifest-path crates/fabric-01101983/Cargo.toml
cargo fmt --manifest-path crates/fabric-01101983/Cargo.toml
cargo test --manifest-path crates/fabric-01101983/Cargo.toml --all-targets
cargo clippy --manifest-path crates/fabric-01101983/Cargo.toml --all-targets
cargo build --manifest-path crates/fabric-01101983/Cargo.toml --bin fabric-01101983
```

The crate is intentionally excluded from the root Cargo workspace. Its lockfile is resolved independently in the fault-matrix workflow.

## Daemon environment

`fabric-01101983` requires:
- `FABRIC_BIND` (default `0.0.0.0:4433`)
- `FABRIC_CERT`, `FABRIC_KEY`, `FABRIC_CLIENT_CA`
- `FABRIC_ALLOWED_CLIENT_CERT_SHA256`: comma-separated SHA-256 fingerprints of DER client leaf certificates
- `FABRIC_PEERS`: comma-separated 32-byte Ed25519 public keys in hex
- Optional pull sync: `FABRIC_PEER_ADDR`, `FABRIC_SERVER_NAME`, `FABRIC_SERVER_CERT_SHA256`, and `FABRIC_SYNC_INTERVAL_SECS` (default 30)

The library exposes `transport::sync_once` for pull reconciliation and `storage::recover` for replay after caller registers local Datalog rules and trust policy.

## Explicit security limits

- GitHub JWKS retrieval/key rotation is an operator responsibility; the verifier accepts JWKS bytes and fails closed on unknown `kid`. Fetch JWKS from the official GitHub OIDC discovery endpoint over a separately authenticated HTTPS client.
- DSSE verification uses pinned Ed25519 keys. It does not claim general Sigstore Fulcio/Rekor verification or transparency-log inclusion.
- The daemon CLI recovers its WAL and can run a periodic pull loop when `FABRIC_PEER_ADDR` is configured. Policy rule registration from the Datalog core, governance updates and actuator execution remain library integration responsibilities. For derived facts, register the same trusted `utopia-01101983` Horn rules on every receiving node before sync; the CLI currently supports attested observation leaves only unless embedded by a policy host.
- The QUIC sync protocol is pull-based. Deploy both peers as listeners and initiate `sync_once` from each side for bidirectional convergence.
- A single-process, single-writer WAL is assumed. Multi-process writers require an external exclusive lock or a transactional storage backend.
- No production readiness or formal verification claim is made until the CI fault matrix passes and deployment-specific trust roots, policy, rotation and recovery procedures are reviewed.
