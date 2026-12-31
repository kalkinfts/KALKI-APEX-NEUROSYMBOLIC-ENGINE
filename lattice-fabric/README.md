# Lattice Fabric — prototype v0

A research prototype for a decentralized compute marketplace. This is deliberately a bounded prototype, not a claim of production-grade global compute, ZK-proven Wasm, TEE attestation, or millisecond settlement.

## Included in this branch
- Rust control-plane voucher validation: Ed25519 signature, channel binding, monotonic nonce, and non-decreasing cumulative amount.
- BLAKE3 domain-separated Merkle tick inclusion and escrow accounting in `crates/settlement_engine`.
- Fuel-metered Wasmtime runner for a fixed i32 entrypoint; host imports are denied.
- libp2p edge-node binary with Kademlia and signed Gossipsub bidding topic.
- Halo2 single-add relation smoke-test circuit.
- Solidity EIP-712 voucher/escrow channel draft with challenge window and verifier interface.
- Foundry tests, Rust tests, security boundaries, architecture diagrams, staged monetization and sponsor/partner brief.

## Run locally
Requires Rust stable, Foundry, and network access for Cargo dependencies.

```sh
cd lattice-fabric
cargo fmt --all
cargo test --workspace
cargo run -p lattice-edge-node
forge install OpenZeppelin/openzeppelin-contracts --no-commit
forge test -vvv
# Testnet deployment only; see docs/DEPLOYMENT.md before running.
bash scripts/deploy-channel.sh
```

The settlement module verifies Merkle inclusion in O(log N) hashes for a committed tick and charges only the monotonic tick delta. It does not prove that the committed computation was correct or that a TEE quote is authentic. The Merkle root must be anchored by authenticated channel state.

The edge-node currently receives and prints signed gossip messages. It does not yet execute paid workloads or settle channels automatically. The Halo2 circuit is a one-relation smoke test, not a Wasm trace proof. The Solidity verifier is an interface backed by a mock in tests; no production ZK verifier is included.

## Architecture and commercial materials
- `docs/ARCHITECTURE.svg`
- `docs/ARCHITECTURE.txt`
- `docs/SECURITY_MODEL.md`
- `docs/MONETIZATION.md`
- `docs/SPONSORSHIP_AND_PARTNERS.md`
- `docs/DEPLOYMENT.md`

No token launch, speculative yield, or claims of guaranteed returns are part of this prototype. Never sell unverified execution as cryptographically proven compute.
