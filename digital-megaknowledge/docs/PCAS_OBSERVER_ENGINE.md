# PCAS Observation-to-Invariant Engine

`kalki-observer` is the deterministic Observer stage for Proof-Carrying
Autonomous Synthesis. It accepts timestamp-ordered events and applies explicit
invariant specifications without sending raw telemetry to a language model.

Implemented invariant classes:
- Sliding-window event-rate bounds.
- Idempotency-key uniqueness within the configured observation horizon.
- Per-event signed-delta magnitude bounds.
- Closed-flow conservation (sum of signed deltas must equal zero).

A violation includes the exact retained counterexample events, their sequence
numbers and a domain-separated SHA-256 trace digest. Timestamp regression,
invalid specs and sequence overflow fail closed. Spec changes are returned as
explicit drift records; they do not silently mutate the active policy.

The engine is bounded by both the configured time window and
`max_retained_events`. Idempotency detection is consequently bounded to the
retained horizon, not a permanent global ledger. Durable idempotency belongs in
the payment/outbox ledger, which remains authoritative across process restarts.

## Build

```sh
cargo test -p kalki-observer
cargo clippy -p kalki-observer --all-targets -- -D warnings
```

The observer extracts only configured invariants. It does not infer arbitrary
conservation laws or prove general program semantics. Its counterexample trace
is intended as deterministic input to the PCEK/SMT and replay stages.
