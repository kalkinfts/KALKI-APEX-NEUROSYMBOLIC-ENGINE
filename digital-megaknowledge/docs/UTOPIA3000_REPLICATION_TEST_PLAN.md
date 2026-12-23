# UTOPIA3000 Replication and Simulation Test Plan

Status: engineering test specification. Browser-model tests are implemented; this document defines the next real-process acceptance gates.

## 1. Selected protocol baseline

- Runtime: Rust + Tokio.
- Existing peer transport: QUIC with TLS 1.3; application peer identity remains Ed25519.
- Existing durable reference ledger: redb, BLAKE3 hash-chained records.
- Replication: bounded anti-entropy over authenticated peer sessions; do not add NATS/Kafka until measured workloads justify a broker.
- Deterministic application state: versioned event envelope, strict actor sequence, parent/previous-root binding, bounded payload and batch sizes, deterministic conflict ordering.
- Optional next cryptographic phase: hybrid Ed25519 + ML-DSA with explicit algorithm negotiation and downgrade rejection.
- Governance phase: FROST threshold approvals after peer membership, replay persistence and quorum protocol are independently specified and tested.

Do not interpret HLC ordering, CRDT convergence or authenticated transport as BFT finality. A BFT commit protocol needs a separate safety/liveness specification and quorum certificates.

## 2. Replication message envelope

The production wire format must be versioned and canonical. Each event should bind:
- protocol version and world/chain identifier;
- epoch/domain tag;
- authenticated actor/node identifier and key identifier;
- actor sequence and HLC timestamp;
- previous actor digest and expected parent state root;
- operation and schema identifier;
- bounded payload bytes and payload digest;
- event identifier / idempotency key;
- signature algorithm identifier and signature;
- optional proof-system identifier, verifier-key digest and proof reference.

Reject unknown critical fields, unsupported algorithms, stale epochs, non-canonical encodings, invalid signatures, oversized payloads, duplicate actor sequence with different content, and any sequence gap not explicitly requested through a range-recovery protocol.

## 3. Deterministic merge and anti-entropy

1. Peers authenticate the transport certificate and independently bind it to an authorized application identity.
2. Peers exchange bounded inventory summaries (actor head sequence/digest and checkpoint root).
3. A peer requests only missing ranges, capped by event count, bytes, concurrency and time.
4. Each received event is decoded canonically, checked for identity, sequence, previous digest, epoch, schema, signature and policy.
5. Valid events are committed durably before acknowledgement.
6. Derived state is rebuilt from a deterministic total order or a proven join-semilattice; tie-breaking must not depend on arrival order.
7. Periodic checkpoints bind ledger height, state root, schema version, validator-set version and prior checkpoint.
8. A recovering node verifies the checkpoint and missing event range before becoming eligible to serve state.

The current browser model demonstrates bounded pairwise event exchange and convergence; it does not implement Merkle inventory exchange, real signatures, sockets or durable storage.

## 4. Implemented test evidence

### Browser simulation suite

Run:

```bash
node --test replication-studio/simulator.test.mjs
```

The suite covers 14 behaviors:
- partition healing and honest online replica convergence;
- deterministic output for identical seeds and actions;
- offline-node catch-up;
- tampered event rejection;
- per-peer/per-round message budgets;
- actor/sequence equivocation quarantine;
- special object keys;
- atomic partition changes;
- rejection of writes from offline nodes;
- value-size limits;
- deterministic tombstone handling;
- seeded packet-loss repeatability;
- oversized message rejection;
- browser control/simulation-boundary smoke checks.

### Existing reference-model suite

```bash
pytest -q tests/test_anti_entropy_recovery.py
```

This suite covers duplicate delivery idempotency, atomic batch rejection on sequence gaps, actor forks, export budgets, snapshot recovery, tampered snapshots, partition/drop/reorder/restart convergence, Merkle inclusion proofs, canonical wire encoding, arrival-order-independent roots, unsupported canonical values, unknown fields and divergent inventory prefixes.

### Existing Rust workspace

```bash
cd digital-megaknowledge
cargo test --workspace --locked
```

The mesh crate has signed peer-hello, replay-fence, compute-receipt and durable replay-window tests. The sovereign ledger has durable commit, proof-verifier boundary and distinct trusted Ed25519 quorum approval tests. These are primitive-level tests, not a running multi-host BFT cluster.

## 5. Required real multi-process test matrix

| Scenario | Setup | Required invariant |
|---|---|---|
| 4-node baseline | Four independent processes and data directories | All committed events produce identical roots |
| Network partition | Split 2+2, write independently, heal | Honest replicas converge after communication returns |
| Packet loss/reorder | Deterministic proxy injects loss, delay and reorder | No invalid state; retries eventually recover |
| Duplicate frames | Replay identical event many times | Idempotent apply; no duplicate state mutation |
| Equivocation | Same actor/sequence, two different digests | Conflicting actor history is rejected/quarantined |
| Tampering | Flip header, payload, digest and signature bits | Authentication/integrity failure before commit |
| Crash windows | Crash before WAL, after WAL, before acknowledgement | Recovery yields either no commit or one durable commit |
| Disk full / I/O error | Inject write and fsync failures | No success acknowledgement before durable commit |
| Clock skew | Skew node clocks while logical sequence advances | No causal regression or state divergence |
| Key rotation | Rotate peer key and revoke prior key | New key accepted only in authorized epoch; revoked key rejected |
| Membership change | Add/remove validator with signed config | No split-brain validator-set transition |
| Quorum loss | Isolate fewer than required quorum | No unsafe commit; liveness may pause |
| Byzantine vote | Equivocating validator sends conflicting votes | Safety invariant preserved |
| Snapshot restore | Restore checkpoint plus missing event ranges | Restored state root equals trusted checkpoint/replay |
| Resource exhaustion | Flood oversized frames and many small events | Memory, queue, CPU and byte limits remain bounded |

For one Byzantine fault, the initial BFT integration target is four independent validators (`n = 3f + 1`, `f = 1`) with a commit quorum of at least three (`2f + 1`). Four containers on one physical host do not establish independent failure domains. Do not label the current peer mesh a BFT system until the consensus state machine exists and passes adversarial tests.

## 6. Property-based and model-based invariants

- Duplicate event application is idempotent.
- Valid event batches are atomic: invalid members do not partially advance actor heads.
- Same actor/sequence with different event digest is never silently resolved as LWW.
- For a genuine CRDT join, test commutativity, associativity and idempotency over generated states.
- Replay of the same canonical log produces the same state root across supported architectures.
- A state root is independent of message arrival order when the protocol declares operations mergeable.
- A peer never receives more than configured per-peer/per-round message and byte budgets.
- A failed durable write never advances the acknowledged head.
- Revoked or out-of-epoch identities cannot commit new events.
- Checkpoint restore must match full-log replay.

Use deterministic seeds and retain the failing seed, event trace and node snapshots for every property-test failure.

## 7. Performance and cost measurements

Measure before optimizing:
- events/s and bytes/s per peer;
- p50/p95/p99 replication and commit latency;
- bytes transferred for delta replication versus full-snapshot baseline;
- CPU, peak RSS, queue depth, WAL latency and disk growth;
- catch-up time after a partition;
- proof generation and verification time if zkVM is added;
- cost per million events using the operator's actual egress, compute and storage rates.

The simulator exposes message count, delivered bytes, dropped messages, rejection counts and bounded budgets. It does not estimate provider charges without user-supplied rates. No percentage savings or latency target is claimed until benchmarked on named hardware and network conditions.

## 8. Rollout gates

1. Keep the browser simulator and Python reference model green.
2. Add deterministic Rust unit/property tests for canonical envelopes, conflict handling and anti-entropy range exchange.
3. Add localhost multi-process QUIC tests with generated test certificates and independent redb files.
4. Add fault proxy tests and crash/restart injection.
5. Add formal state-machine model checks for consensus before enabling quorum commits.
6. Run load/soak tests and publish reproducible artifacts.
7. Restore from backups and verify roots on a separate machine.
8. Conduct security review and human-approved staging deployment.

No production rollout follows from browser simulation success alone.
