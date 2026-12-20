# Security model and implementation gates

## Trust boundaries
- Worker execution is untrusted.
- Gossipsub is message transport, not consensus, proof, or a latency guarantee.
- Kademlia discovery is best-effort and Internet latency cannot be bounded globally.
- Ed25519 vouchers authorize cumulative buyer payment; they do not prove that work was performed.
- The Wasmtime runner executes a no-host-import module with fuel metering and a fixed i32 entrypoint. Fuel is not a FLOP meter or wall-clock SLA, and the current runner does not yet enforce a deterministic Wasm feature profile.
- A TEE quote is meaningful only after certificate-chain, measurement, freshness, revocation and workload-binding validation.
- A Merkle inclusion proof proves inclusion under a committed root, not correctness of the committed transition.
- Randomly sampling trace branches is probabilistic detection, not a sound substitute for proving every state transition unless a formal soundness bound and adversarial model are established.

## Prototype gates
- P0: voucher monotonicity and signature tests (implemented in control_plane).
- P1: fuel-metered Wasmtime execution with host imports denied (implemented; deterministic feature profile still open).
- P2: local P2P discovery and signed bid propagation (binary scaffold; multi-peer integration tests still required).
- P3: constrained opcode circuit (one-add Halo2 smoke test implemented; not a full Wasm trace proof).
- P4: canonical trace commitment, complete opcode/state-transition constraints and independent proof verification (not implemented).
- P5: TEE quote validation and hardware-specific trust roots (not implemented).
- P6: escrow, dispute, slashing and withdrawal contract (draft plus Foundry tests; run and audit before deployment).
- P7: multi-node benchmarks, p50/p95/p99, throughput, failure injection and cost accounting.

## Correctness requirements
1. Freeze a Wasm feature profile and deterministic host ABI. Exclude clocks, random sources, ambient filesystem/network and nondeterministic imports from consensus execution.
2. Define a canonical trace format and commit every transition using a domain-separated hash.
3. Prove opcode semantics and memory bounds in-circuit. A Merkle path alone is not a Wasm execution proof.
4. Bind the proof public inputs to module hash, input hash, output hash, trace root, runtime version and task nonce.
5. Verify TEE quote claims separately; a quote hash inside a circuit does not validate the vendor signature or platform measurement.
6. Use cumulative vouchers with domain separation, chain ID, contract address, channel ID, nonce, amount and state hash. Enforce monotonicity and escrow limits.
7. Slash only on objectively verifiable, precisely specified fault evidence. A generic “proof verifies” boolean is not sufficient to establish fraud.

## Performance
Sub-10ms is a local-network target to measure, not a global discovery guarantee. WAN discovery, DHT lookup, proof generation and L1 finality have different latency budgets. Report p50/p95/p99 separately.
