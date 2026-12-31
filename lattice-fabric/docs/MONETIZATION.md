# Commercialization cycle

## Start with a service, not a speculative token
- **Stage A — free developer tier:** public quickstart, local single-node execution, capped test jobs and reproducible fixtures. No paid API is required for the local demonstration.
- **Stage B — sponsored proof-of-value:** one capped workload, up to two worker nodes, and a fixed 6–8 week pilot funded through in-kind compute credits or partner infrastructure.
- **Stage C — paid pilot:** invoice a fixed fee for a bounded workload on known hardware. State the supported runtime, region, data policy, limits and support window.
- **Stage D — verified metering:** charge per accepted job or resource unit only after a buyer-approved receipt and independent verification. Publish the dispute window and refund rules.
- **Stage E — marketplace fee:** introduce a disclosed protocol fee on completed, non-disputed jobs. Keep worker payout, buyer escrow, protocol revenue and slashed collateral as separate accounting categories.
- **Stage F — enterprise controls:** private pools, compliance evidence, audit exports, reserved capacity and support.

## zkVM-cycle metering model

Treat zkVM cycles as a measurable proof-computation unit, not as a synonym for GPU FLOPs or application tokens. For each job, record:
- guest program image ID and version;
- public-input and journal schema version;
- measured guest cycles;
- proof generation wall time and peak memory;
- proof bytes and verifier execution cost;
- worker CPU/GPU time, accelerator model, memory peak and region;
- job result hash, receipt digest, task nonce and verification status.

A transparent customer invoice can be structured as:

`total = worker_compute_units × worker_rate + zkvm_cycles × cycle_rate + proof_storage + network_egress + disclosed_platform_fee`

Do not publish a currency rate per cycle until repeatable measurements establish the actual proving cost across supported hardware and workloads. Separate guest cycles from host proving overhead and on-chain verification gas. Do not bill for failed or rejected jobs unless the contract explicitly states a customer-authorized cancellation fee.

The first prototype does not yet emit RISC Zero guest cycle receipts. This pricing model is a target schema, not a currently billable feature.

## Unit economics to publish
Revenue per job; provider payout; protocol fee; guest cycles; host proving cost; verifier cost; network egress; failed-job refunds; dispute rate; utilization; p50/p95/p99 latency; gross margin. Do not claim cost savings until measured against the same workload and hardware.

## Go-to-market
First target AI application teams needing burst capacity, auditable execution receipts or private edge execution. Sell a narrow pilot with a fixed workload and service boundary. Do not market "global compute", "quantum", "post-quantum", "TEE-proven" or "ZK-verified" until those properties have independently tested implementations.
