# Lattice Fabric — prototype v0

A research prototype for a decentralized compute marketplace. This is deliberately a bounded prototype, not a claim of production-grade global compute, ZK-proven Wasm, TEE attestation, or millisecond settlement.

## Included in this branch
- Rust control-plane voucher validation: Ed25519 signature, channel binding, monotonic nonce, and non-decreasing cumulative amount.
- Fuel-metered Wasmtime runner for a fixed i32 entrypoint; host imports are denied.
- libp2p edge-node binary with Kademlia and signed Gossipsub bidding topic.
- Halo2 single-add relation smoke-test circuit.
- Solidity EIP-712 voucher/escrow channel draft with challenge window and verifier interface.
- Foundry tests, Rust tests, security boundaries, architecture diagrams and staged monetization plan.

## Run locally
Requires Rust stable, Foundry, and network access for Cargo dependencies.

```sh
cd lattice-fabric
cargo fmt --all
cargo test --workspace
cargo run -p lattice-edge-node
forge install OpenZeppelin/openzeppelin-contracts --no-commit
forge test -vvv
```

The edge-node currently receives and prints signed gossip messages. It does not yet execute paid workloads or settle channels automatically. The Halo2 circuit is a one-relation smoke test, not a Wasm trace proof. The Solidity verifier is an interface backed by a mock in tests; no production ZK verifier is included.

## Architecture
- `docs/ARCHITECTURE.svg`
- `docs/ARCHITECTURE.txt`
- `docs/SECURITY_MODEL.md`
- `docs/MONETIZATION.md`

## Monetization cycle
1. Free proof-of-value: publish reproducible single-node benchmarks and a two-node bidding demo.
2. Paid pilot: fixed-scope compute jobs with explicit CPU/GPU, memory, latency, data-retention and support limits.
3. Metered marketplace: charge a transparent protocol fee only after independently verified job completion.
4. Enterprise tier: private worker pools, audit exports, policy controls and support SLAs.
5. Reinvest revenue into security review, independent verifier work, test hardware and operator incentives.

No token launch, speculative yield, or claims of guaranteed returns are part of this prototype. Never sell unverified execution as cryptographically proven compute.
