# 01101983 PCAS Event Ledger

## Frame contract

Every durable event is a versioned frame:

(magic=0x3031313031393833, version=1, epoch, sequence, previous_hash, actor, kind, payload, hash)

The eight ASCII digits 01101983 are the frame magic. Hashes are BLAKE3 with the KALKI-01101983-CAUSAL-FRAME-V1 domain separator and fixed-width big-endian integers plus length-prefixed actor and payload fields. The payload is opaque bytes; callers must canonicalize structured data before appending it. Sequence and predecessor checks make reordering, omission, and mutation detectable.

## Persistence and replay

kalki-event-ledger stores frames in redb and the current head in a separate metadata table. A frame insert and head update commit in one redb write transaction. Payloads are limited to 16 MiB, actor IDs to 256 bytes, and a single replay request to 100,000 frames. Replay verifies the exact requested sequence range; full-chain verification recomputes every frame digest and compares the derived head to the stored head.

Example Rust API: EventLedger::open("state/events.redb", 1983), append("observer", 1, canonical_payload), verify_chain(), replay_range(1, verified_head.sequence).

## Immutable segment export

flush_segment(first, last, path) exports a bounded, contiguous range to a new file using create-new semantics, writes all bytes, and calls fsync. It returns the sequence range, frame count, BLAKE3 digest, and byte count. Existing segment paths are never overwritten. verify_segment(bytes, expected_previous) checks the domain, epoch, sequence continuity, predecessor root, and every frame digest. The expected predecessor must come from the trusted segment index or prior verified segment; a digest alone does not establish freshness or prevent rollback.

## Guarantees and limits

- redb transaction atomicity for one local process/database, not distributed consensus or multi-writer replication.
- BLAKE3 tamper evidence, not authenticity. Sign segment receipts separately with the configured Ed25519 provenance trust root before remote transfer.
- Local fsync and immutable file creation, not object-lock/WORM guarantees on an arbitrary remote object store.
- Explicit epoch and schema version; migrations must be versioned and replayed through a separately reviewed migration function.
- This is a bounded local event journal, not unbounded storage capacity.
