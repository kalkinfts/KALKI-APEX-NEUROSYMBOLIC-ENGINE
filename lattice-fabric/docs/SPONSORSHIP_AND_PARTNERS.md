# KALKI Lattice Fabric — sponsorship and partner brief

**Status:** outreach brief for a research prototype; not a funding award, customer contract, audited product, or production compute marketplace.

## Positioning

KALKI Lattice Fabric is being developed as an auditable compute-marketplace prototype. It combines:
- signed, monotonic payment vouchers;
- a metered Wasmtime execution sandbox;
- peer discovery and signed bid propagation;
- an early Halo2 constraint demonstration;
- an escrow/dispute contract prototype.

The commercial wedge is not “faster than every cloud” or “cryptographically proves all GPU work.” It is a vendor-neutral way to test **verifiable job receipts, bounded execution, and transparent settlement** across independent compute operators.

## What we are asking partners to provide

A 6–8 week, no-cash pilot proposal:
1. A small, capped allocation of CPU/GPU compute or cloud credits.
2. One technical mentor for architecture and security review.
3. One design-partner workload with non-sensitive sample data.
4. A route to one customer discovery session or demo day.

In return, the pilot partner receives:
- co-designed benchmark report with raw reproducible measurements;
- early integration feedback and a documented reference deployment;
- attribution as a pilot infrastructure or ecosystem partner, subject to written approval;
- first option to discuss a paid pilot, with no exclusivity or token promise.

## Proof points available now

- Rust voucher control-plane prototype with signature/channel/nonce/amount checks.
- Fuel-metered Wasmtime runner with host imports denied.
- libp2p Kademlia/Gossipsub edge-node scaffold.
- Halo2 one-addition circuit smoke test.
- Solidity escrow/dispute draft with mock-verifier tests.
- Merkle inclusion-based tick settlement module is being added; it proves committed-record inclusion, not execution correctness or TEE authenticity.

## Not yet proven

- full Wasm execution trace proof;
- RISC Zero guest that validates vendor attestation signatures and platform measurements;
- NVIDIA/AMD confidential-compute hardware binding;
- production verifier integration or audited Solidity;
- multi-region latency, sub-10ms global bidding, throughput, or GPU performance;
- commercial customers, revenue, or market traction.

## Commercial offer

**Pilot package — proposed, subject to scope and partner approval**
- Duration: 6–8 weeks.
- Scope: one workload, up to two worker nodes, one buyer, capped usage.
- Deliverables: reproducible setup, signed bid flow, bounded Wasm execution, signed receipt format, settlement demo, security limitations report, latency/cost benchmark.
- Partner contribution: compute credits or a capped infrastructure allocation; mentor/reviewer time; one test workload.
- No cash fee requested for the first proof-of-value pilot. Any later paid pilot is separately scoped and priced against measured cost and service levels.

## Target partner categories

1. **Mauritius innovation and pilot channels:** MRIC, Turbine, Trampoline, SME Mauritius, and relevant accredited incubators. Confirm current calls, eligibility and deadlines directly before applying.
2. **Local early-stage capital and introductions:** Mo Angels and Mauritius-based technology/industry networks. Approach after a clean demo and basic company/financial pack exist.
3. **Cloud and compute ecosystem:** AWS Activate, NVIDIA Inception, Google for Startups, and specialist GPU capacity providers. Credits are discretionary and eligibility-dependent; they are not guaranteed cash sponsorship.
4. **Proof and security ecosystem:** RISC Zero and independent zkVM/TEE security reviewers. Request technical review or ecosystem guidance, not endorsement or certification.

## Application-readiness checklist

- registered legal entity and company registration documents (where required);
- founder identity/contact details submitted only through the provider's official portal;
- working product website and public repository/PR;
- 2-minute demo and reproducible quickstart;
- 1-page architecture and threat model;
- 6–8 week workplan, milestone budget and in-kind contribution;
- customer problem statement and letter of interest, if available;
- ownership/IP statement and open-source licensing;
- no payment card details in pitch decks, emails, or public repositories.

## Outreach rules

- Never claim that an application is submitted, accepted, funded or sponsored until a provider confirms it.
- Never state a credit award as guaranteed.
- Never disclose mortgage, banking, payment-card, government-ID or other sensitive personal information in sponsor materials.
- Do not offer tokens, guaranteed returns, or revenue-share promises before legal and commercial review.
