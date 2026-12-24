# kalki-hotstuff2

Initial Rust protocol-kernel crate for KALKI APEX.

## Run

From `digital-megaknowledge/`:

```bash
cargo test -p kalki-hotstuff2
cargo fmt --all -- --check
cargo clippy -p kalki-hotstuff2 --all-targets -- -D warnings
```

The crate currently verifies validator sets, Ed25519 votes, phase-specific QCs, two-phase certificate binding and timeout certificates. It includes a CRC-framed append-only WAL that fsyncs each record and truncates incomplete final frames on recovery.

**Important:** this is not yet a complete HotStuff-2 implementation. The paper-specific status certificate, f+1-view epoch pacemaker, full view synchronization, network reactor, FROST DKG/signing and zkVM host/guest proving pipeline are not yet implemented. See `docs/HOTSTUFF2_IMPLEMENTATION_STATUS.md`.
