# UTOPIA 01101983 — bounded Datalog core

This standalone Rust package adds deterministic, recursive Horn-rule evaluation
with a single shared substitution environment across all premises.

## Contract

- Domain identifier: `0x0110_1983` (`01101983`).
- Function-free terms only: variables, atoms, integers and byte strings.
- Every head variable must occur in a body premise (range restriction).
- Evaluation has explicit round, fact-count, and intermediate-substitution bounds.
- Call `evaluate_with_limits` to set the per-rule/per-round intermediate binding cap; `evaluate` uses the conservative default.
- Facts and substitutions use ordered collections for deterministic output.
- Logical derivation is separate from cryptographic origin authentication.

## Test

```bash
cargo test --manifest-path crates/utopia-01101983/Cargo.toml --locked
```

This package does not yet implement signed frames, durable WAL, consensus,
QUIC/mTLS, GitHub webhook verification, or multi-host cluster orchestration.
Those require a separately reviewed transport/storage service; this evaluator
must not be represented as a distributed state machine.
