# KALKI substrate mathematical profiles

This crate makes four design concepts executable as bounded, testable models.

## 1. 3000 EB liquid-memory target

`KALKI_MEMORY_TARGET_BYTES` is a decimal target parameter (3000 × 10^18 bytes).
`capacity_report` derives measured raw free capacity from explicitly supplied
tiers, then divides by the configured replication factor. It reports the
remaining target gap. It does not provision storage or infer capacity from a
design target. Future placement adapters can add deduplication, compression,
erasure coding, tier latency, residency and cost constraints with measured
accounting.

## 2. Self-healing control loop

`RepairRecord` is a fail-closed finite-state machine:

`Observed → Diagnosed → Planned → Validated → Applied → Verified`

After an applied mutation, a failed verification may transition to
`RolledBack`. Every edge requires a non-zero evidence digest. This is the
workflow contract; orchestration, snapshotting and atomic host replacement
remain responsibilities of the runtime adapter.

## 3. 963 Hz reference profile

`reference_deadline_ns(n)` computes `floor(n × 10^9 / 963)` using integer
arithmetic. This is a timing/coordination profile, not an audio-frequency
claim or a promise that an OS scheduler can meet every deadline. Adapters
measure observed monotonic timestamps and compare phase error against an
explicit tolerance/SLO.

## 4. Quantum execution boundary

The separate `kalki-quantum-lab` crate supplies deterministic simulation
primitives. A future hardware adapter must implement the same state/circuit
contracts and pass conformance vectors before being marked hardware-backed.

## Verification

`cargo test -p kalki-substrate-model`
