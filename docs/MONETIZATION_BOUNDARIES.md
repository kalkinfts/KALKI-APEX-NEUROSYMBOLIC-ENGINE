# Product and Monetization Boundaries

Keep the core protocol open and self-hostable. Monetize convenience, operations,
assurance and support—not fictional guarantees or a hidden central-host dependency.

## Free core

- Rust/Python commitment and policy libraries.
- Local Wasm execution and deterministic software DCD model.
- Transition-envelope format and fail-closed verifier interface.
- Browser light-client reference and local tests.
- Self-hosted nodes when peer transport is implemented.
- Documentation, threat model, reproducible builds and community issues.

## Plausible paid products (only after delivery)

| Product | Buyer | Paid value | Gate before sale |
|---|---|---|---|
| Managed proof generation | Teams with private repos | Hosted SP1/RISC Zero proving, queues, artifact retention | Real backend, measured cost/latency, privacy controls |
| Private PR assurance | Security/platform teams | Policy packs, private patch proofs, reviewer portal | Narrow soundness statement, audit, leakage review |
| Enterprise peer fabric | Large engineering orgs | Managed relay/bootstrap, identity, observability, SLA | HA, abuse controls, key rotation, incident response |
| Compliance evidence | Procurement/security | Signed provenance, invariant reports, retention/export | Verifiable provenance and documented scope |
| Integration/support | Engineering orgs | GitHub/GitLab adapters, migration, support | Stable API and support process |

## Not monetizable yet

- Uncensorable, 99%-offline, zero-trust or constant-time guarantees.
- Private PR ZK proofs, recursive aggregation and browser zkVM verification.
- Hardware CXL/MPK/DCAP/RDMA service levels.
- Performance claims without reproducible benchmarks.
- Hosted proving before actual prover costs are measured.

## Revenue sequence

1. Stabilize the free self-hosted core.
2. Offer paid integration/deployment support after repeatable installation exists.
3. Add managed proving after prover costs and privacy boundaries are measured.
4. Add enterprise peer operations after identity, relay HA, abuse handling,
   revocation and incident procedures are tested.

No revenue is implied by a feature being listed. Every paid offer needs a working
demo, scope statement, cost model and support owner.
