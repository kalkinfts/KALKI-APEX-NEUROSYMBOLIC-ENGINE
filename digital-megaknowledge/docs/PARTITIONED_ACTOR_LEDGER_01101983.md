# KALKI 01101983 Partitioned Actor Ledger

## Implemented contract

`kalki-partitioned-ledger` is a durable local storage primitive for independent actor streams.

- The protocol identifier is the decimal integer `1_101_983`; the human-readable namespace remains `01101983`.
- Each actor has its own monotonically increasing sequence and BLAKE3 predecessor chain.
- An event row and its actor-head update are committed in one redb write transaction.
- Payloads are bounded to 1 MiB and actor identifiers to 256 UTF-8 bytes.
- Remote delivery is idempotent for byte-equivalent events. Gaps and conflicting events at an already committed sequence are rejected.
- The state root is computed from actor heads in redb's sorted key order.
- Startup uses redb's transactional database recovery; `verify_all` then verifies every actor chain and the stored head.

## Anti-entropy exchange

A transport adapter can implement the following bounded exchange using authenticated QUIC streams:

1. **HELLO** — exchange protocol version, epoch, node identity, and maximum frame/batch sizes.
2. **INVENTORY** — exchange sorted tuples `(actor, committed_sequence, head_digest)`.
3. **RANGE_REQUEST** — request one actor's missing interval `[local_sequence + 1, remote_sequence]`, capped at 100,000 events and a negotiated byte budget.
4. **RANGE_BATCH** — deliver events in ascending sequence order. Each event must verify against the preceding digest.
5. **COMMIT_ACK** — acknowledge only after `apply_remote` returns `Applied` or `Duplicate` and the transaction has committed.
6. **RETRY** — on a gap, request the missing prefix; on a fork or digest mismatch, quarantine that actor stream and require operator review.

The receiver must not acknowledge before durable commit. A sender must not treat transport delivery as durable replication. Retries are safe because exact duplicates are idempotent.

## Security boundaries

This crate does **not** authenticate actor identities or signatures. The caller must verify an Ed25519/COSE-signed envelope against an authorized key epoch before calling `append` or `apply_remote`. It does not implement QUIC, mTLS, UCAN, KERI, threshold signatures, HotStuff, Raft, or BFT.

The BLAKE3 digest commits to event bytes and predecessor order; it is not a signature and does not prove who authored the event. A per-actor hash chain is not a global Merkle-DAG or externally witnessed transparency log.

## Crash and corruption semantics

redb provides the transactional persistence and its own crash-recovery behavior. The crate verifies logical event-chain integrity after opening the database. It does not implement a custom byte-level WAL, CRC32C torn-tail truncator, or recovery from arbitrary media corruption. If a stored event or head fails verification, the operation returns an error; it never silently discards committed actor history.

## Deterministic test harness

The Rust tests use two independent on-disk databases to model a network partition and recovery:
- events are withheld, duplicated, reordered, and retried;
- out-of-order delivery is rejected as a gap;
- replay of an exact committed event is idempotent;
- a conflicting event at an existing sequence is rejected as a fork;
- after range replay, independently computed roots must match;
- close/reopen verifies durable actor heads and history.

This is deterministic fault simulation, not a 10,000-tick randomized network simulator or a physical power-cut test. Those remain separate validation work.
