# 01101983 cyber-physical state machine — implementation contract

Status: design contract; not a claim that the runtime, transport, storage engine, or physical integrations exist.

## 1. Trust boundary

The system has four distinct evidence classes:

1. **Observation** — sensor-originated data with source identity, device identity, boot/session ID, monotonic sample counter, capture time, clock-quality metadata, units, calibration revision, and raw payload digest.
2. **Admission** — cryptographic and policy checks proving who submitted a bounded observation and whether its epoch/sequence is admissible.
3. **Derivation** — locally recomputed Datalog conclusions whose premises are already admitted or earlier in the same topologically ordered proof batch.
4. **Authorization** — a separately evaluated policy decision permitting a named actuator, command, operating envelope, expiry, and idempotency key.

A valid signature authenticates bytes and signer identity only. It does not establish sensor calibration, physical truth, GNSS authenticity, safe operating conditions, or permission to actuate.

## 2. Observation envelope

The eventual wire schema must be versioned and canonically encoded. Do not sign default `bincode` output or an implementation-dependent Serde representation.

Required envelope fields:

- `domain_id = 0x0110_1983`
- `schema_version`, `message_type`, `key_epoch`
- `peer_id`, `device_id`, `boot_id`, `sequence`
- `capture_time_ns`, `clock_source`, `clock_uncertainty_ns`, `clock_status`
- `sensor_type`, `calibration_id`, `unit_code`, bounded typed values
- `payload_digest`, signature algorithm identifier, signature bytes

GNSS/PTP time is evidence with quality metadata, not a monotonic ordering primitive. Replay order must use authenticated per-peer sequence numbers plus epoch and boot/session identity. A clock step, loss of lock, spoofing alarm, holdover transition, or uncertainty above policy threshold must downgrade or reject time-sensitive observations.

The decoder must reject unknown mandatory fields, non-canonical encodings, duplicate map keys, invalid UTF-8 where required, integer overflow, NaN/infinity, unit mismatch, oversized collections, excessive nesting, and frames over 65,536 bytes before expensive work.

## 3. Admission and state transition

The required sequence is:

1. Bounded frame-length check and canonical decode.
2. Domain/schema/type validation.
3. Resolve signer certificate/key to a stable authorized peer and role.
4. Verify signature over the exact canonical unsigned envelope.
5. Verify epoch, boot/session, strictly increasing sequence, expiry policy, and quarantine status.
6. Validate device policy, calibration revision, units, sensor bounds, and clock quality.
7. Independently evaluate the proof batch against the receiver's local rule-set version.
8. Append a complete, checksummed WAL record and sync it according to the declared durability policy.
9. Apply the deterministic state transition and persist the resulting replay watermark in the same recoverable transaction.
10. Emit an acknowledgement only after durable admission and state commit.

A failed append must leave memory unchanged. A crash after append but before state commit must replay the record exactly once. Recovery must fail closed on interior corruption; only a demonstrably incomplete final record may be truncated. Corruption must never be silently treated as a normal torn tail.

## 4. Proof-DAG and policy

Proof nodes must be topologically ordered, bounded by node count, edge count, premise count, and total encoded bytes. Each rule ID is bound to a versioned local rule-set digest. A proof node may reference only committed facts or earlier nodes in the same batch.

Rule evaluation must validate exact predicate, arity, term types, units, sector/device identity, timestamp relationships, freshness, and numerical constraints. Derived facts must retain transitive provenance; deleting a signer's base fact must invalidate every dependent derivation, not merely facts directly attributed to that signer.

Actuation approval is not a generic `actuation_approved(target, cmd, ts)` fact. It must bind at minimum:
- actuator identity and capability;
- exact command and parameter range;
- relevant sensor evidence and rule-set digest;
- maximum evidence age and clock-quality floor;
- independent interlock state;
- authorization policy revision and approver role;
- command expiry, nonce/idempotency key, and cancellation semantics.

The control plane must never directly energize plasma equipment, switch grid breakers, dispatch vehicles, or move physical machinery merely because a proof node exists. A separate safety controller, certified interlocks, operator authorization where required, and hardware emergency-stop path remain authoritative. Loss of telemetry, clock quality, quorum, or control-plane connectivity must move the system to a pre-defined safe state.

## 5. WAL, snapshots, and recovery invariants

A snapshot must include a schema version, state root, last included WAL segment/offset, epoch, replay watermarks, authorization/quarantine state, rule-set digest, provenance index, and checksum/signature metadata.

Safe checkpoint protocol:

1. Freeze a consistent state at WAL offset N, or use a transactionally consistent snapshot mechanism.
2. Write a temporary snapshot containing N and the complete state.
3. fsync the snapshot file.
4. Atomically rename it to its content-addressed final name.
5. fsync the containing directory.
6. Persist a durable checkpoint manifest/pointer referencing the snapshot and N.
7. Only then reclaim WAL segments fully covered by the durable checkpoint.
8. On startup, verify snapshot checksum/root/schema, load it, then replay records strictly after N.

Never select a snapshot by filesystem modification time. Never truncate the entire WAL without a durable checkpoint offset and recovery proof. Use a single-writer lock or a rigorously specified multi-writer protocol. Distinguish incomplete tail writes from interior corruption. The WAL record must bind domain, schema, length, sequence/epoch metadata, and checksum; checksum is for accidental corruption, not authenticity.

## 6. State commitment and anti-entropy

A state commitment must bind more than verified facts. It must commit to:
- domain and schema version;
- epoch and rule-set digest;
- peer replay watermarks;
- authorization and quarantine sets;
- facts and transitive provenance;
- snapshot/WAL checkpoint position;
- pending command/idempotency state.

Use domain-separated leaf and internal-node hashes with explicit odd-node handling and a versioned tree format. A 16-way tree is a protocol choice and must be fixed in the schema, not an informal implementation detail.

Anti-entropy must be bidirectional, bounded by depth, batch count, bytes, CPU, and deadline. Exchange roots, request differing ranges, verify each received record independently, and acknowledge only durable records. Conflicting signed statements are equivocation evidence only after both statements pass signature, domain, epoch, peer authorization, and sequence checks. Quarantine policy must be deterministic and auditable.

## 7. Transport and three-node test gate

The current APEX tree contains an Axum/WebSocket signaling service and a separate Wasmtime-oriented `aether-core`; neither is an 01101983 QUIC/mTLS replication daemon. Do not treat either as one.

A real transport deliverable must include:
- Quinn QUIC with TLS 1.3 and mutual certificate authentication;
- ALPN exactly `01101983`;
- certificate-to-peer identity mapping and role authorization;
- trust-root rotation and revocation policy;
- bounded length-prefixed canonical frames;
- per-peer sequence/epoch enforcement and durable acknowledgements;
- connection, stream, concurrency, bandwidth, and timeout limits;
- symmetric anti-entropy and reconnect/backoff behavior.

Only after the daemon is runnable should Docker Compose and systemd tests be added. The minimum three-node test must demonstrate: healthy replication; bidirectional partition; divergent writes under explicit conflict policy; heal and deterministic convergence; process kill/restart; WAL tail truncation; snapshot restore; duplicate/replay rejection; unauthorized certificate rejection; wrong ALPN rejection; oversized frame rejection; and equal final durable state roots. Capture run IDs, exact commit SHA, logs, and state-root assertions.

## 8. Implementation order and release gates

1. Versioned canonical envelope and adversarial decoder tests.
2. Proof-DAG verifier with rule-set digest, exact typed constraints, provenance graph, and property tests.
3. WAL transaction/replay model, single-writer lock, crash-boundary tests, snapshot offset and directory fsync.
4. State commitment format and independent verifier.
5. QUIC/mTLS daemon and certificate identity lifecycle.
6. Three-node partition/heal/restart harness.
7. Sensor adapters with calibration, units, clock-quality and device identity.
8. Actuation authorization adapter with hardware interlocks and a safe-state proof.
9. Independent security review, operational runbooks, and measured performance on target hardware.

The present PR implements only the bounded recursive Datalog evaluator. This document records the architecture and acceptance criteria; it does not mark any later stage as implemented.
