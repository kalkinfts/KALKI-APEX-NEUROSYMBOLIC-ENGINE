# UTOPIA3000 Multi-Node Deployment, Governance and Verifiable Telemetry

Status: implementation specification; not deployed and not yet a BFT/FROST/zkVM implementation.

## 1. Deployment topology

### Local development profile
- One control-plane process and four isolated validator processes on a single host.
- Separate data directories, signing keys, ports, and fault-injection controls.
- This profile tests protocol behavior only; it does not prove host-level fault tolerance.

### Mauritius pilot profile
- Rust + Tokio node binary, with a read-only operator API and separate write/consensus APIs.
- Minimum four validator identities for a one-fault BFT pilot (n = 3f + 1, f = 1); validators must occupy independent failure domains. Four containers on one VM do not count as four independent validators.
- At least one observer/ingest node that cannot vote in consensus.
- Public-feed adapters run with read-only credentials and strict egress allowlists.
- No physical infrastructure actuation in the initial pilot.

### Node roles
- `validator`: validates policy, signatures, deterministic transition and quorum messages.
- `observer`: ingests public data, normalizes it and submits signed facts; no consensus vote.
- `indexer`: builds read-only graph/query projections from committed events.
- `prover`: generates telemetry transformation proofs from committed input/output commitments.
- `gateway`: terminates client mTLS, enforces quotas and exposes query APIs.
- `operator`: manages enrollment, policy, backup, restore and incident response; operator actions are audited.

## 2. Node process and services

Proposed workspace packages:
- `utopia-node`: Tokio supervisor, health/readiness, config validation, graceful shutdown.
- `utopia-protocol`: versioned envelope and deterministic codec.
- `utopia-ledger`: durable append-only events, checkpoints and recovery.
- `utopia-state`: deterministic state machine and bounded Datalog integration.
- `utopia-replication`: anti-entropy and bounded peer streams.
- `utopia-consensus`: validator membership, view/round changes, quorum certificates.
- `utopia-governance`: FROST proposal/approval/signing workflow.
- `utopia-prover`: deterministic transform receipt and optional zkVM proving.
- `utopia-api`: gRPC and health endpoints.
- `utopia-ctl`: operator CLI; no arbitrary shell execution from model output.

Existing APEX components should be wrapped behind explicit traits. Do not duplicate the event ledger or PCAS evaluator. Keep the current redb ledger as the reference backend. Add RocksDB only behind a storage trait after workload benchmarks demonstrate a need; a storage-engine swap must preserve event ordering, durability semantics, recovery and root parity.

## 3. gRPC mTLS replication

Proposed service methods:
- `GetNodeInfo`: node ID, software version, supported protocol versions, current epoch and capabilities.
- `SubmitObservation`: submit signed observation envelope; returns accepted/rejected and durable event reference.
- `StreamEvents`: bounded resumable stream from a committed cursor.
- `ExchangeCheckpoint`: exchange signed checkpoint metadata and request missing ranges.
- `SubmitVote` / `CommitCertificate`: consensus messages, only after the consensus protocol is implemented.
- `GetWorldSnapshot`: read-only snapshot with ledger root, height, source freshness and schema version.

Transport rules:
- TLS 1.3 with mutual certificate authentication and explicit trust roots.
- Bind certificate identity to application Ed25519 identity; validate key epoch and revocation state separately.
- Per-peer request, byte, stream, concurrency and rate budgets.
- Strict message-size limits, deadlines, cancellation, bounded queues and backpressure.
- Every event is independently signature-checked and policy-checked; TLS alone is not event authorization.
- Do not treat the existing QUIC path as a gRPC implementation.

## 4. BFT finality

CRDT merge and HLC ordering do not provide Byzantine finality. Implement consensus as an independent, formally specified state machine.

For a validator set of n = 3f + 1, require at least 2f + 1 valid votes for a commit certificate. Bind each vote to chain ID, world epoch, validator-set hash, height, round/view, proposal digest and parent commit certificate. Reject equivocation and stale membership. Define view-change, leader rotation, timeout, reconfiguration and state-sync rules before production.

Acceptance tests must cover Byzantine equivocation, replayed votes, conflicting proposals, delayed messages, partitions, restart during commit, validator removal, key rotation and quorum loss. A 4-node f=1 cluster is a test baseline, not a claim of global security.

## 5. FROST governance module

Target profile: 3-of-5 threshold signing for high-impact governance approvals, with independent participants and an auditable proposal lifecycle.

- A proposal contains canonical action bytes, policy digest, world epoch, expiry, nonce, expected state root and approval policy.
- Participants independently verify proposal scope and policy before contributing.
- Use a reviewed FROST implementation and fixed ciphersuite; do not invent custom threshold-signature math.
- Nonces are single-use, durably tracked and burned on abort; nonce reuse is a critical key-compromise condition.
- Store key shares separately under operator custody; no coordinator receives a reconstructed group secret.
- Record participant IDs, key epoch, proposal digest, round transcript hashes, signature result and revocation state.
- Start with offline/test keys. HSM integration and recovery ceremonies require separate hardware and operational validation.

FROST approval does not replace application authorization, BFT consensus, legal review or human responsibility.

## 6. Verifiable telemetry pipeline

1. Observer captures source payload and immutable source metadata.
2. A deterministic, versioned transform normalizes units and validates schema.
3. Persist the input commitment and output commitment before proof generation.
4. Prover executes the exact transform program in a zkVM guest.
5. Produce a receipt bound to program image ID, input digest, output digest, schema version, world epoch and source reference.
6. Verifier checks the receipt and allowlisted program ID.
7. Only verified output facts enter the trusted derived-fact namespace.
8. Store proof bytes or a content-addressed proof reference with the event ledger.

Begin with one bounded transformation (for example, unit conversion plus schema validation). Benchmark proving time, verification time, memory, proof size and throughput. Do not claim that a proof establishes sensor truth, correct sensor placement, or honesty of the original data source; it proves only the specified computation over the committed input.

## 7. Storage, durability and recovery

- Keep event history append-only; projections and indexes are rebuildable.
- Use explicit fsync/flush boundaries and document filesystem assumptions.
- If RocksDB is adopted, configure WAL, sync policy, compaction, write-buffer ceilings and disk-space alarms explicitly.
- Checkpoint roots must be independently verified by peers and optionally witnessed outside the validator set.
- Backups must be encrypted, versioned, immutable where possible, and restore-tested.
- Recovery must verify event chain, checkpoint signatures, validator-set history and application-state root before rejoining consensus.

## 8. Deployment gates

1. Codec and schema conformance across Rust/Python clients.
2. Four-process local test cluster with deterministic replay.
3. Partition, crash, restart, disk-full, corruption and key-revocation tests.
4. gRPC mTLS interoperability and peer identity binding.
5. Consensus model checking and Byzantine fault tests.
6. FROST nonce-safety and participant-failure tests.
7. zkVM guest reproducible build, proof verification and adversarial input tests.
8. Load/soak tests with published SLOs and resource ceilings.
9. Backup/restore and operator incident drills.
10. Security review, human-approved staging, then limited pilot.

No validator is considered production-ready from compilation alone. No cloud, paid API, HSM, hosted database or hardware service is assumed to be available or funded.
