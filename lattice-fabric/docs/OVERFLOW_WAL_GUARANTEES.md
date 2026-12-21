# Bounded overflow spool — current guarantees

The `infinity-core-overflow` crate is a bounded admission prototype.

## Guarantees implemented

- Fixed maximum queue entries, queued bytes, payload bytes, and WAL bytes.
- Producer serialization prevents competing writers from exceeding the queue's
  configured capacity between admission and publication.
- Payload is appended with a BLAKE3 digest and `sync_data` completes before
  `ingest` acknowledges success.
- Startup scans and validates the WAL before exposing recovered entries.
- A malformed header, truncated payload, or digest mismatch fails closed.

## Important limitation

This version has no durable consumer acknowledgement cursor or WAL compaction.
A process restart replays every WAL record, including records previously popped
in the old process. This is intentional at-least-once replay behavior for the
prototype, but the WAL will eventually reach its configured maximum and recovery
will fail if the full replay backlog exceeds the in-memory queue limits.

Do not use this crate as a production queue until durable consumer offsets,
idempotent dispatch, WAL segment rotation/compaction, crash-injection tests, and
disk-full recovery are implemented. It is not an io_uring implementation and
does not claim zero-copy NVMe I/O.

## Local test

```sh
cd lattice-fabric
cargo test -p infinity-core-overflow
cargo clippy -p infinity-core-overflow --all-targets -- -D warnings
```
