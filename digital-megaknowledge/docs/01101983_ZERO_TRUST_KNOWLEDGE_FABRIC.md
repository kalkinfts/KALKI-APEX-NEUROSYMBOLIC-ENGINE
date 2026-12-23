# 01101983 Zero-Trust Knowledge Fabric

## Scope

This document is the integration contract for the KALKI / INFINITY knowledge and execution fabric. APEX is the reference implementation. It does not imply that every feature is deployed or production-certified.

## Reference data path

1. Authenticate the peer and its Ed25519 application identity against an operator-managed allowlist and epoch.
2. Validate frame domain, protocol version, actor, sequence, HLC bounds, payload limits and signature before accepting application data.
3. Persist the authenticated frame in the bounded ingress WAL before attempting logical proof import.
4. Independently validate signed EDB roots and Datalog proof DAGs against local rules and authority policy.
5. Run bounded semi-naive evaluation from newly admitted fact deltas; rebuild derived facts when a rule-set or non-monotonic stratum changes.
6. Persist accepted actor events to partitioned BLAKE3 predecessor streams and advance each actor head atomically.
7. Replay and verify durable history on recovery; exchange bounded anti-entropy ranges and verify remote proofs locally.
8. Emit evidence containing input digest, rule-set digest, proof parents, decision, epoch, sequence and resulting state root.

## Wire and encoding requirements

- The protocol identifier is the versioned 01101983 domain; it is not a secret or an authentication credential.
- Every signed object must use one specified canonical encoding profile. Postcard/bincode payload encodings are protocol-specific encodings, not RFC 8949 deterministic CBOR. Do not label them canonical CBOR.
- Hashes use explicit, versioned, domain-separated BLAKE3 inputs with length prefixes and fixed byte order.
- Ed25519 signs the protocol domain, epoch, author identity and canonical object digest.
- QUIC uses TLS 1.3 with explicitly configured trust roots and a separately signed application identity binding. TLS authentication and application-frame signatures have distinct purposes.
- Replay protection is scoped to peer identity and epoch. Sequence advancement, bounded forward jumps, duplicate handling and recovery watermarks must be durable.

## State and proof rules

- EDB facts require a trusted authority signature. IDB conclusions require locally verifiable rule derivations.
- The public runtime API uses `rules::PcasEngine`; the older unsigned, unbounded demonstration evaluator was removed from the public crate and repository so callers cannot mistake it for the authenticated engine.
- A peer signature authenticates an assertion; it does not prove that the assertion is true.
- Semi-naive evaluation enforces a 100,000 join-match budget per evaluation, a 1,000,000 proof-record cap, bounded proof batches/depth and a caller-specified fixpoint-round budget. Evaluation runs against a private working copy and publishes state only after the complete bounded fixpoint succeeds. Wall-clock cancellation remains the caller/supervisor's responsibility.
- Stratified negation requires authenticated non-membership evidence before exporting negative conclusions.
- Per-actor hash chains provide integrity and replayable history; they are not a global Merkle DAG or BFT consensus.
- CRDT merge semantics must be defined per data type. HLC ordering is metadata and does not by itself resolve application conflicts.
- A 2f+1 quorum certificate is valid only with a specified validator set, fault model, membership epoch, unique signer accounting and verified consensus protocol.

## Key lifecycle and transport roadmap

Implemented reference scope in this repository is described by the crate code and current CI, not by this roadmap. Operator-managed key registration and rotation are not a full automated PKI. X25519 + ML-KEM-768 hybrid key establishment, ML-DSA signatures, Shamir recovery, HSM/TPM custody and remote attestation require separate implementations and independent review. Never derive encryption keys from public epoch tags or place master secrets in source control.

## Local PCAS operator interface

`kalki-sovereign-node` exposes `pcas-init`, `pcas-verify`, `pcas-head` and `pcas-ingest` over the durable observer ledger. The CLI uses a pinned default invariant specification, persists inputs before evaluation, and recovers a missing verdict after a crash. It is a local operator interface; it does not replace authenticated QUIC ingress or prove that actor labels are authenticated. See `crates/kalki-sovereign-node/README.md`.

## Cross-repository contracts

- KALKI-SOVEREIGN-EXECUTION-FABRIC: canonical provenance, schemas, integration decisions and evidence index.
- Infinity-Core-OS: local runtime supervisor, policy gate, bounded ingestion and durable replay.
- UQOS-Security-Plugin: policy-only security interface; expose verification results, not unrestricted execution.
- Aethelgard-Mesh: peer discovery, authenticated sessions, bounded anti-entropy and routing; no implicit trust from discovery.
- INFINITY-MEMORY: immutable fact/proof records with reported, verified, proposed, unknown and superseded provenance.
- Infinity-Core portal: display signed status/evidence and explicit capability limitations; never fabricate live status.
- Infinity-APK2 / InfinityAPK-: mobile client and compatibility leaf; use authenticated API boundaries, Android Keystore where available, and bounded local cache. Do not embed root keys.

## Release gates

Required before production designation: exact-head Linux and Windows tests; deterministic replay across supported platforms; property-based malformed-frame and crash-recovery tests; independent proof verification; key rotation/revocation tests; resource-limit tests; network partition recovery; fuzzing; dependency and supply-chain review; backup/restore drill; operational metrics and runbooks. Green unit CI alone is not a production certification.

## Explicit non-claims

This contract does not claim BFT consensus, threshold signing, a global trust registry, automatic certificate issuance/revocation, ML-KEM/ML-DSA, Shamir recovery, hardware attestation, multi-host chaos validation, or a production deployment unless separately implemented and evidenced.
