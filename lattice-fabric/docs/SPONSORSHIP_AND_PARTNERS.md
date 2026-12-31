# KALKI Lattice Fabric — sponsorship and partner brief

**Research checked:** 21 December 2026.  
**Status:** outreach brief for a research prototype; not a funding award, customer contract, audited product, or production compute marketplace.

## Positioning

KALKI Lattice Fabric is being developed as an auditable compute-marketplace prototype. It combines signed payment vouchers, metered Wasmtime execution, peer discovery and signed bid propagation, an early Halo2 constraint demonstration, and an escrow/dispute contract prototype.

The commercial wedge is not “faster than every cloud” or “cryptographically proves all GPU work.” It is a vendor-neutral way to test **verifiable job receipts, bounded execution, and transparent settlement** across independent compute operators.

## The partner offer

**Request:** a 6–8 week, no-cash proof-of-value pilot:
1. A small, capped allocation of CPU/GPU compute or cloud credits.
2. One technical mentor for architecture and security review.
3. One design-partner workload using non-sensitive sample data.
4. One customer-discovery introduction or demo-day opportunity.

**Partner receives:**
- a reproducible benchmark report with raw measurements;
- a reference deployment and documented integration findings;
- attribution as a pilot infrastructure/ecosystem partner, subject to written approval;
- first option to discuss a separately scoped paid pilot, with no exclusivity or token promise.

**Pilot scope:** one workload, up to two worker nodes, one buyer, capped usage. Deliverables are a reproducible setup, signed bid flow, bounded Wasm execution, receipt format, settlement demo, limitations report, and latency/cost benchmark.

## Proof points available now

- Rust voucher control-plane prototype with signature, channel, nonce and amount checks.
- Fuel-metered Wasmtime runner with host imports denied.
- libp2p Kademlia/Gossipsub edge-node scaffold.
- Halo2 one-addition circuit smoke test.
- Solidity escrow/dispute draft with mock-verifier tests.
- BLAKE3 Merkle inclusion-based tick settlement module; it proves committed-record inclusion, not execution correctness or TEE authenticity.

## What is not yet proven

- full Wasm execution trace proof;
- RISC Zero guest that validates vendor attestation signatures and platform measurements;
- NVIDIA/AMD confidential-compute hardware binding;
- production verifier integration or audited Solidity;
- multi-region latency, sub-10ms global bidding, throughput, or GPU performance;
- commercial customers, revenue, or market traction.

## Prioritized sponsorship and associate targets

### 1. MRIC — National SME Incubator Scheme (best local first approach)
MRIC's public scheme page says it is currently accepting applications through accredited private-sector incubators. The programme supports pre-incubation, incubation and acceleration; the accredited incubator is the practical application route. Ask MRIC to confirm the current accredited incubator list, eligibility and intake dates before submitting.
- Scheme: https://www.mric.mu/national-sme-inubator-scheme
- Schemes overview: https://www.mric.mu/innovation-and-commercialisation-schemes

### 2. NVIDIA Inception — global ecosystem support
NVIDIA describes Inception as free, with no application fee, no membership fee and no equity requirement; it offers developer tools, training, partner offers, potential cloud credits, investor networking and market exposure. The page says applications have no fixed deadline or cohort. Confirm the current incorporation, website and technology-fit criteria in the application.
- Apply: https://www.nvidia.com/en-us/startups/

### 3. AWS Activate — compute credits
AWS currently advertises up to USD 5,000 for the self-funded Founders tier, starting at USD 1,000, and up to USD 200,000 for provider-backed startups. The Founders tier requires a functioning company website and an AWS account on a paid tier; Portfolio requires an Activate Provider organization ID and additional eligibility conditions. Credits are promotional, discretionary and subject to terms, not cash sponsorship.
- Credits and eligibility: https://aws.amazon.com/startups/credits/
- Application guide: https://aws.amazon.com/aws-startups/learn/applying-for-aws-activate-credits-a-step-by-step-guide/

### 4. Mo Angels — capital and strategic introductions (later-stage target)
Mo Angels says it primarily backs Mauritius, Indian Ocean and African startups, typically after an initial grant/funding or proof of concept, with sound financial statements. Its public page describes typical investment tickets of USD 20,000–200,000. Approach only after a demonstrable POC, company records and credible financial model exist.
- Startup application: https://mo-angels.com/
- Investor/startup information: https://mo-angels.com/investor/

### 5. Watchlist — not currently open based on published 2026 dates
- Turbine Innovation Challenge 2026: published deadline 19 August 2026; now passed. Track its next cohort: https://turbine.mu/innovation-challenge-2026/
- Trampoline Jumpstart 2026: published applications 22 January–12 April 2026 and demo day 10 December 2026; this cycle has ended. Monitor future calls: https://www.trampoline.mu/jumpstart/
- Google for Startups Accelerator: Africa 2026: published deadline 18 March 2026; the current Google programme directory reports no open accelerator in the region. Recheck future cohorts: https://startup.google.com/programs/accelerator/africa/ and https://startup.google.com/programs/directory/?region=africa
- Acalytica Frontier AI Accelerator: page lists a 2025 deadline; do not treat that offer as open: https://acalytica.com/frontier-ai-accelerator

## Commercial model after proof of value

1. Free proof-of-value: reproducible single-node benchmarks and a two-node bidding demo.
2. Paid pilot: fixed-scope compute jobs with explicit CPU/GPU, memory, latency, data-retention and support limits.
3. Metered marketplace: transparent protocol fee only after independently verified job completion.
4. Enterprise tier: private worker pools, audit exports, policy controls and support SLAs.
5. Reinvest revenue into security review, independent verifier work, test hardware and operator incentives.

## Application-readiness checklist

- registered legal entity and company registration documents, where required;
- working product website and public repository/PR;
- two-minute demo and reproducible quickstart;
- one-page architecture and threat model;
- 6–8 week workplan, milestone budget and in-kind contribution;
- customer problem statement and letter of interest, if available;
- ownership/IP statement and open-source licensing;
- no mortgage, banking, payment-card, government-ID or other sensitive personal information in sponsor materials.

## Outreach rules

- Never claim an application is submitted, accepted, funded or sponsored until the provider confirms it.
- Never state a credit award as guaranteed.
- Never disclose mortgage, banking, payment-card or government-ID details in sponsor materials.
- Do not offer tokens, guaranteed returns, or revenue-share promises before legal and commercial review.
