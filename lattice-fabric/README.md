# Lattice Fabric — prototype v0

A research prototype for a decentralized compute marketplace. This is deliberately a **bounded prototype**, not a claim of production-grade global compute, ZK-proven Wasm, TEE attestation, or millisecond settlement.

## Included in this branch
- Rust control-plane voucher validation: Ed25519 signature, channel binding, monotonic nonce, and non-decreasing cumulative amount.
- libp2p edge-node binary with Kademlia and signed Gossipsub bidding topic.
- Separate Solidity contract and Foundry test plan (see `contracts/`).
- Explicit security and proof boundaries in `docs/SECURITY_MODEL.md`.

## Run locally
Requires Rust stable and network access for Cargo dependencies.

```sh
cd lattice-fabric
cargo test --workspace
cargo run -p lattice-edge-node
```

The edge-node currently receives and prints signed gossip messages. It does not yet execute paid workloads or settle channels. Add peer addresses and task validation before using it beyond a local development network.

## Monetization cycle
1. **Free proof-of-value:** publish a reproducible single-node benchmark and a two-node bidding demo.
2. **Paid pilot:** fixed-scope compute jobs with explicit CPU/GPU, memory, latency, data-retention and support limits.
3. **Metered marketplace:** charge a transparent protocol fee only after independently verified job completion; publish fee schedule and dispute process.
4. **Enterprise tier:** private worker pools, audit exports, policy controls and support SLAs.
5. **Reinvestment:** fund security review, independent verifier work, test hardware and operator incentives from pilot revenue.

No token launch, speculative yield, or claims of guaranteed returns are part of this prototype. Never sell unverified execution as cryptographically proven compute.
