# PCAS Durable Observation Runtime

`kalki-pcas-runtime` composes `kalki-observer` with `kalki-event-ledger`.

## Write protocol

1. Bind the immutable `InvariantSpec` in the first ledger frame; reopening with a different spec fails closed.
2. Serialize the typed `ObservationInput` with bincode.
3. Append the input as an immutable ledger frame.
4. Evaluate the configured observer invariants.
5. Append either a typed verdict or a typed rejection linked to the input frame sequence.
6. Return the persisted outcome.

The input is durable before observer memory changes. A process crash after input persistence but before verdict persistence is repaired during the next open. If verdict persistence fails while the process is still alive, the runtime becomes poisoned and refuses further writes until reopened and recovered.

## Recovery and determinism

On open, the runtime verifies the entire ledger chain, replays input frames in bounded chunks, and checks every stored verdict/rejection against the regenerated typed outcome. A final unmatched input is completed exactly once. Unknown frame kinds, missing pairs, mismatched sequences, and changed replay results fail closed.

The API outcome distinguishes admitted reports, policy-denied reports (including their complete counterexamples), and invalid inputs. The runtime uses the observer's explicitly configured invariant classes. It does not infer arbitrary truths or claim a universal causal model.

## Limits

- One local redb ledger and one process-local observer mutex; this is not distributed consensus.
- No multi-writer transaction protocol, peer anti-entropy, remote object-store adapter, or external transparency inclusion proofs.
- Replay is bounded to 100,000 frames per ledger query and processed in chunks.
- Runtime frame payloads use versioned frame kinds and typed bincode serialization (including full-width i128 values); the outer event ledger provides the 01101983 epoch-bound BLAKE3 hash chain.
- Before production, add authenticated API ingress, explicit idempotency policy at the runtime boundary, crash/fault injection across every append boundary, backup/restore tests, and multi-process locking/ownership controls.
