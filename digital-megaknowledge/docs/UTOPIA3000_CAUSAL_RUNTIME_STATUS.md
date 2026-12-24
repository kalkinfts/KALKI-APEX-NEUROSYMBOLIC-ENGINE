# Utopia3000 Causal Runtime — implementation status

Genesis/domain identifier: `0x01101983`

This document separates implemented code from design goals. A passing unit test or CI job is not evidence of production deployment, distributed safety, or a throughput target.

## Implemented in this branch

| Component | Location | Verified behavior in source/tests |
|---|---|---|
| Sparse Merkle map | `crates/kalki-merkle-db/src/sparse.rs` | Persistent 256-level map, inclusion/non-inclusion proofs, atomic redb updates and reopen tests. |
| Merkle Mountain Range | `crates/kalki-merkle-db/src/mmr.rs` | Append-only nodes, peak commitments, inclusion proofs, metadata validation and reopen tests. |
| Segmented WAL | `crates/kalki-event-ledger/src/segmented_wal.rs` | Rotating files, CRC32C plus BLAKE3 chaining, sequence continuity, truncation of incomplete final frames, fail-closed complete corruption. |
| Stratified Datalog | `crates/kalki-datalog/src/lib.rs` | Ordered facts, positive joins, safe stratified negation, semi-naive delta pivots, deterministic state root and tests for transitive closure/negative cycles. |
| Independent provenance verifier | `crates/kalki-datalog/src/provenance.rs` | Resolves exact parent digests, independently re-runs the referenced rule, checks stratified negation against the full verified state, and validates epoch/digest binding. |
| QUIC transport | `crates/kalki-transport/src/lib.rs` | Quinn endpoint builders using TLS 1.3 mutual certificate authentication, signed bounded frames, peer-certificate fingerprint binding helper, persistent 256-sequence replay window. |
| Fault simulation | `crates/kalki-simulation/src/lib.rs` | Seeded drop/replay injection, partition healing, durable WAL reopen, replay rejection and deterministic Datalog convergence test. |
| Existing event ledger | `crates/kalki-event-ledger/src/lib.rs` | redb atomic event/head updates, versioned frame hashing, immutable segment export and chain verification. |
| Existing peer identity | `crates/kalki-mesh/src/lib.rs` | Ed25519 hello/receipt primitives and a durable nonce fence. |

## Important corrections to the supplied draft

1. A Datalog evaluator that passes the entire fact set to every rule on every iteration is not semi-naive. The new evaluator uses per-predicate deltas and evaluates each recursive positive body position as a pivot.
2. A scalar high-water mark rejects valid out-of-order delivery. The transport replay store uses a 256-bit sliding window per peer and epoch, persisted atomically in redb.
3. Using `rule_id` as a transport sequence number is unsafe: rule IDs identify logic, not unique frame instances. Frames now carry an explicit sequence.
4. A hash chain alone does not authenticate a peer. QUIC TLS client certificates and application-level Ed25519 frame signatures are separate checks.
5. TLS trust roots alone do not bind a certificate to an application peer ID. Call `verify_peer_certificate` after the handshake with the configured peer-ID-to-certificate-fingerprint map.
6. A VDF, deterministic sort, or signed provenance record does not independently prove fair ordering, data availability, or correct logical derivation.

## Current limitations — not production claims

- QUIC endpoint configuration, bounded stream framing, and a loopback TLS 1.3 mutual-auth handshake test with generated CA/server/client credentials are implemented; a live multi-process QUIC cluster and certificate issuance/rotation/revocation service remain outstanding.
- TLS certificate trust and Ed25519 frame signatures are implemented separately. ML-DSA-65 hybrid authentication is not integrated into the transport.
- The Datalog evaluator is a deterministic reference engine. It now includes independent one-step derivation re-verification, but does not yet include predicate indexes, bounded-memory query planning, incremental deletion, distributed rule replication, or a succinct proof object that avoids re-running the rule engine.
- The segmented WAL is single-writer per directory. Cross-process file locking and durable parent-directory fsync behavior need platform-specific implementation and testing before power-loss guarantees can be stated across all supported filesystems.
- The simulation is deterministic in-process fault injection, not a Jepsen-style multi-host deployment or proof of consensus liveness.
- No throughput, latency, quantum-resistance, or absolute-finality claim is made.
- The small 600,000-parameter “daughter” models have not been verified as trained artifacts in this repository. A training pipeline, corpus provenance, tokenizer, checkpoints, eval results and reproducible model manifests are still required.

## Acceptance sequence

1. Green exact-head workspace tests and Clippy on Linux and Windows.
2. Cross-check MMR inclusion proofs against an independent reference implementation and property-based tests.
3. Add segmented-WAL process-crash tests and platform-specific directory durability.
4. Add actual QUIC mutual-TLS loopback tests with generated test CA/server/client certificates and wrong-CA rejection.
5. Add bounded replay-window tests for duplicates, out-of-order frames, stale-window eviction, concurrent writers and restart.
6. Add multi-process partition/rejoin tests with independent state-root comparison.
7. Add independently verifiable Datalog derivation records and canonical rule-set commitments.
8. Integrate ML-DSA-65 only after key format, certificate/profile and interoperability tests are selected.

Do not merge this branch until the exact head passes the required CI gates and the remaining production acceptance tests are completed.
