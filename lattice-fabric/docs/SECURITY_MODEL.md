# Security model and implementation gates

## Trust boundaries
- Worker execution is untrusted.
- Gossipsub is message transport, not consensus, proof, or a latency guarantee.
- Kademlia discovery is best-effort and Internet latency cannot be bounded globally.
- Ed25519 vouchers authorize cumulative buyer payment; they do not prove that work was performed.
- The Wasmtime runner executes a no-host-import module with fuel metering and a fixed i32 entrypoint. Fuel is not a FLOP meter or wall-clock SLA, and the current runner does not yet enforce a deterministic Wasm feature profile.
- A TEE quote is meaningful only after certificate-chain, measurement, freshness, revocation and workload-binding validation.
- The settlement engine verifies inclusion of a tick record under an authenticated Merkle root. It does not establish that the record's execution was correct or that its receipt digest came from genuine hardware.
- A hash-chain walk over a tick gap is O(delta), not O(1). This prototype instead uses a Merkle inclusion proof with O(log N) hash operations for a committed tick. Proof construction and root publication costs are separate.
- Randomly sampling trace branches is probabilistic detection, not a sound substitute for proving every state transition unless a formal soundness bound and adversarial model are established.

## Prototype gates
- P0: voucher monotonicity and signature tests (implemented in control_plane).
- P1: fuel-metered Wasmtime execution with host imports denied (implemented; deterministic feature profile still open).
- P2: local P2P discovery and signed bid propagation (binary scaffold; multi-peer integration tests still required).
- P3: constrained opcode circuit (one-add Halo2 smoke test implemented; not a full Wasm trace proof).
- P4: BLAKE3 domain-separated Merkle tick inclusion and monotonic escrow accounting (prototype implemented; authenticated root lifecycle and contract integration remain open).
- P5: canonical trace commitment, complete opcode/state-transition constraints and independent proof verification (not implemented).
- P6: TEE quote validation and hardware-specific trust roots (not implemented).
- P7: escrow, dispute, slashing and withdrawal contract (draft plus mock-verifier Foundry tests; run independent audit before deployment).
- P8: multi-node benchmarks, p50/p95/p99, throughput, failure injection and cost accounting.

## Correctness requirements
1. Freeze a Wasm feature profile and deterministic host ABI. Exclude clocks, random sources, ambient filesystem/network and nondeterministic imports from consensus execution.
2. Define a canonical trace format and commit every transition using a domain-separated hash.
3. Prove opcode semantics and memory bounds in-circuit. A Merkle path alone is not a Wasm execution proof.
4. Bind proof public inputs to module hash, input hash, output hash, trace root, runtime version and task nonce.
5. Verify TEE quote claims separately: validate the vendor signature, certificate chain, platform measurement, freshness, revocation state and workload binding. Hashing quote bytes inside a guest is not quote validation.
6. Use cumulative vouchers with domain separation, chain ID, contract address, channel ID, nonce, amount and state hash. Enforce monotonicity and escrow limits.
7. Slash only on objectively verifiable, precisely specified fault evidence. The current Solidity verifier is an interface; tests use a mock that is not suitable for deployment.
8. Treat external roots and receipt digests as untrusted until authenticated by a specified publisher/verifier protocol.

## Performance
Sub-10ms is a local-network target to measure, not a global discovery guarantee. WAN discovery, DHT lookup, proof generation and L1 finality have different latency budgets. Report p50/p95/p99 separately. Merkle verification cost scales with tree depth; it is not a guarantee of sub-microsecond end-to-end settlement.
