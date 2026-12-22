# KALKI Commercialization Registry — evidence-first

## Rule

Every KALKI asset gets a commercial route, but only a capability that is built, tested, legally distributable, supported, and measured may be sold as a working product. Architecture proposals and unverified performance claims are not products. Never claim superiority over another technology without reproducible comparative benchmarks.

Prices are intentionally unset. Do not create live Stripe Products, Prices, payment links, subscriptions, or charges until the merchant account is verified, payout eligibility is confirmed, product scope and delivery are defined, and the owner approves the price.

## Product and revenue portfolio

| Product family | Current evidence status | Free entry point | Paid value path | Release gate |
|---|---|---|---|---|
| KALKI Digital Megaknowledge | Rust workspace in draft PR #24; CI not yet fully green | Local CLI and public source index | Curated offline knowledge packs, verified curricula, team sync, hosted ingestion/API, enterprise licensing | CI, source licenses, provenance, reproducible artifacts, low-RAM benchmark |
| PCHS verification engine | Draft PR #30; restricted SSA and abstract TLA+ slice only | Local verifier primitives and example model | Hosted verification runs, policy packs, proof/audit reports, enterprise integration/support | Pinned Z3/Apalache, MIR subset correctness, Wasmtime integration, signed/replayable evidence |
| TBS-GEE district scheduler | CPU heuristic reference implementation in draft PR #22 | Local CPU scheduler and benchmark harness | Managed scheduling/control plane, fleet policies, per-node or usage-based orchestration | Correctness tests, workload benchmarks, thermal/energy telemetry, overload and recovery tests |
| Infinity Forge / MCP orchestration | Architecture and implementation backlog; not a released product | Local workflow templates and connector adapters when tested | Managed workflows, team seats, metered agent/tool execution, enterprise connectors | Tool sandbox, secrets isolation, deterministic worktree ownership, audit trail, spend controls |
| UQOS / security tooling | Separate repository and plugin work; release status must be checked per artifact | Community tools and educational labs | Enterprise policy packs, managed assessments, reporting, support and integration | Security review, safe-use boundaries, false-positive/negative benchmarks |
| Hyper-Swarm / RDMA execution | Research architecture; hardware/runtime not verified | Public research notes and simulator when available | Enterprise GPU-cluster software, licensed deployment and support | Real hardware benchmarks, NVSHMEM correctness, topology, fault and scale tests |
| Sovereign Digital Fabric / Cloudguard | Architecture and partial components; not a production platform claim | Reference architecture and local developer tools | Enterprise deployment, private-cloud integration, support and licensing | Threat model, production controls, operational SLOs, independent security review |
| Video, media and creator tooling | Separate workflow; each generated deliverable must be tested | Samples, templates and free starter assets | Licensed media packs, editing services, subscriptions or usage credits | Rights clearance, export quality, delivery and platform-policy checks |
| Physical and creative business lines | Separate from software release gates | Public catalogue and samples | E-waste collection/recycling, fashion goods, music/content licensing, cooking products/content | Legal registration, supplier/ownership rights, fulfilment, local tax and consumer terms |

## Revenue ladder

1. **Free discovery:** documentation, public demos, open-source core, sample datasets and limited local tools.
2. **One-time purchase:** downloadable packs, signed artifacts, templates, learning modules and defined implementation deliverables.
3. **Recurring subscription:** hosted dashboards, team collaboration, managed updates, support and private knowledge sync.
4. **Metered usage:** API calls, verified build minutes, hosted ingestion, agent execution and compute consumption. Show caps and spend controls before execution.
5. **Enterprise licensing:** private deployment, security controls, SSO, audit exports, support commitments and negotiated service levels.
6. **Marketplace:** only after third-party onboarding, rights checks, tax treatment, refunds, disputes, seller verification and platform liability are designed. Do not use Connect or split funds until the business model and responsibilities are legally reviewed.

## Evidence and launch gates

Each sellable SKU must have:
- A unique product ID, owner, version, changelog and source/provenance record.
- A working demo and automated tests tied to the released commit.
- Reproducible build or documented delivery procedure and checksums where applicable.
- Security, privacy, licensing, accessibility and data-retention review appropriate to the product.
- A measurable service boundary: supported platforms, resource limits, known limitations and support response.
- A price justified by delivery cost, payment fees, support load, taxes and customer value.
- Clear terms, refund/cancellation policy, invoice/receipt flow and customer support contact.
- A release decision linked to CI evidence; no draft PR, unverified benchmark or architecture diagram may be sold as production-ready software.

## Payment and treasury constraints

The connected live Stripe account currently reports country US, details_submitted=false, charges_enabled=false, payouts_enabled=false, no external payout accounts, and outstanding verification requirements. Therefore it is not ready to accept customer payments or pay out proceeds. Do not create live products or payment links until the account's legal business country, representative, business details, and payout route are verified.

A Stripe balance is a merchant-processing balance, not a personal wallet or escrow account. Manual payout timing is subject to Stripe's eligibility, account settings, country rules and holding limits. Never promise indefinite holding. Do not create a custodial wallet or hold customer funds outside a regulated provider.

## Operational integration order

- GitHub: versioned releases, CI evidence, signed artifacts and issue/support tracking.
- Supabase: only for customer/project data after RLS, migrations, backups and privacy gates pass.
- Vercel: host product pages and checkout return pages only after deployment/security checks.
- Stripe: activate after account verification; start with hosted Checkout/payment links for approved one-time SKUs, then subscriptions and metered usage. Keep live and test modes separate.
- Additional plugins/connectors: add only when they remove a real operational bottleneck (CRM, email delivery, analytics, support). Each connector must use least-privilege scopes and auditable actions.

## Claims policy

Use “prototype”, “reference implementation”, “benchmark pending”, or “verified for the tested configuration” precisely. Do not say “mathematically incapable of crashing”, “zero hallucination”, “zero downtime”, “million-agent scale”, “zero-copy”, or “better than competitor X” without the exact proof, benchmark, environment, and limitations supporting that statement.
