# INFINITY EVERYWHERE SEED — UK Regional Proof-Carrying Mesh

**Status:** architecture seed / proposed pilot. Not deployed, not connected to live road or weather feeds, and not a claim of zkVM proof generation.

## 1. Purpose and growth hypothesis

Create a regional, evidence-first infrastructure mesh that can coordinate useful digital services across:
- North-East Scotland
- Glasgow / west-central Scotland
- North Wales coast (including the north-west coast)
- North-East England and the North Sea corridor
- North Yorkshire transport corridors
- London
- England's south coast

These are candidate coverage zones, not confirmed sites, partners, routes or user locations. Do not infer a four-mile Glasgow boundary: a precise origin and coordinate are not supplied.

**Growth hypothesis:** start with one low-risk, measurable regional pilot (transport/weather information provenance, resilient local service status, or community operations dashboards); prove reliability and partner demand; then expand to adjacent regions. Do not build a nationwide mesh before a single pilot demonstrates value.

## 2. System boundary

`External data → ingest adapters → provenance/normalisation → policy gate → typed 64-bit eBPF IR → Z3 bit-vector checks → zkVM cycle-mode guest → proof verifier → regional event bus → read-only service APIs`

The data plane and control plane are separated:
- **Data plane:** bounded event intake, validation, deterministic transformation, regional cache, signed result envelopes.
- **Control plane:** identity, region membership, policy version, verifier allowlist, resource budgets, rollback and operator approval.
- **Evidence plane:** input digest, schema/version, policy digest, IR digest, solver query/result, guest image digest, proof reference, verifier version and timestamps.

Weather, road closures, traffic, and public notices are untrusted observations. They may be stale, incomplete, duplicated or malicious. They can inform an advisory but must never directly trigger vehicle control, emergency dispatch, payment, access control or other safety-critical action.

## 3. 64-bit eBPF IR contract

Use a versioned, typed intermediate representation rather than treating arbitrary eBPF bytecode as a portable proof language.

Minimum IR instruction model:
- 64-bit registers with explicit unsigned/signed interpretation.
- Fixed-width bit-vector arithmetic with explicit wraparound semantics.
- Bounded memory regions and verifier-tracked pointer provenance.
- Explicit load/store width, alignment, endianness and bounds.
- Bounded loops only; reject unbounded control flow.
- Helper calls only through a versioned allowlist with formal pre/postconditions.
- No floating-point operations in the deterministic proof subset.
- No unconstrained syscalls, clocks, randomness, network access or ambient host state inside the guest.
- Explicit fuel/cycle, memory and input-size budgets.
- Canonical serialization and deterministic instruction ordering.

A source eBPF program is accepted only after the upstream verifier and the KALKI IR validator both accept it. The IR validator rejects unsupported opcodes rather than silently approximating them.

## 4. Z3 translation layer

Translate each accepted IR instruction to SMT-LIB bit-vector and array constraints:
- `bvadd`, `bvsub`, `bvmul`, bitwise operations and shifts preserve 64-bit semantics.
- Signed and unsigned comparisons use distinct operators.
- Memory is modelled as bounded byte arrays with explicit address and alignment constraints.
- Branches become path constraints; loops require a static bound and bounded unrolling or an independently justified invariant.
- Helper contracts become explicit pre/postconditions.
- Every query includes IR version, solver version, timeout and resource limits.

A solver result is not automatically a proof of the whole system:
- `sat` means a counterexample/model exists for the encoded query.
- `unsat` proves only the encoded property under the encoded assumptions.
- `unknown`, timeout, resource exhaustion, unsupported opcode or translation mismatch is a hard reject.
- Keep a replayable query and model/certificate reference for audit.

Required translation tests: differential execution against a reference interpreter, boundary values (0, 1, max unsigned, signed min/max), overflow, shifts >= 64, misalignment, out-of-bounds pointers, aliasing, branch joins, bounded-loop edge cases and helper-contract violations.

## 5. zkVM cycle-mode integration

The zkVM guest receives only canonical, bounded input and the validated IR/policy digest. The guest deterministically replays the permitted computation and commits to:
- input root
- output root
- IR digest
- policy digest
- region identifier
- monotonic sequence number
- guest build identifier

The verifier checks proof validity, guest identity, policy version, sequence freshness and region authorisation before accepting the result.

**Cycle-mode is a backend adapter, not an assumption.** Select and pin a concrete zkVM implementation only after a reproducible benchmark and an audit of its guest ABI, supported instructions, proof system, verifier API, licensing, hardware needs and total proving cost. Until then, proof generation is an interface and acceptance tests are a specification; no zkVM proof is claimed.

## 6. Regional topology and degraded mode

Proposed logical regions:
1. `NE-SCOTLAND`
2. `GLASGOW-WEST-CENTRAL`
3. `NORTH-WALES-COAST`
4. `NE-ENGLAND`
5. `NORTH-YORKSHIRE`
6. `LONDON`
7. `SOUTH-COAST-ENGLAND`

Each region is an independently deployable logical cell. A region may run as a local simulator first; it does not imply a physical server or a partner site.

Replication rules:
- Every event has a globally unique event ID, region ID, schema version, source timestamp, ingest timestamp and content digest.
- Deduplicate by event ID and digest; reject conflicting reuse of an ID.
- Preserve source time and ingest time separately.
- Do not use wall-clock time as a consensus or ordering primitive.
- Use monotonic per-region sequence numbers and explicit causal parents.
- During partition, retain local bounded queues; do not claim global consistency or silently discard conflicts.
- On reconnection, reconcile by deterministic event identity and policy; quarantine unresolved conflicts for operator review.
- Each region can continue read-only service with its last verified snapshot and an explicit stale-data indicator.

## 7. Road and weather data governance

Before a live feed is selected, record:
- authoritative provider and exact dataset/feed
- licence and permitted use
- update cadence and published latency
- geographic coverage and known gaps
- timestamp semantics and retention terms
- outage behaviour and fallback source
- whether redistribution or commercial display is allowed

No live weather, traffic, road or email connector was selected or queried as part of this architecture seed. The mention of seven weeks of weather and 07:00/08:30 timings is treated as unverified context, not as an operational schedule or observation.

## 8. Security and safety gates

- Deny by default; authenticate every control-plane operation.
- Signed policy manifests; pinned guest/verifier versions.
- Least-privilege region identities; rotate keys and revoke compromised identities.
- Replay protection with sequence numbers and expiry windows.
- Bounded queues, rate limits, memory, CPU/fuel and proof-generation budgets.
- No secrets in IR, logs, proofs or repository.
- Audit events are append-only at the application boundary; stronger tamper evidence requires separately controlled immutable storage.
- Human approval required for production region onboarding, external publication, data sharing and safety-impacting integrations.
- Fail closed on solver `unknown`, proof failure, policy mismatch, stale input beyond policy, or verifier outage.

## 9. Pilot plan and success measures

**Pilot A — simulator first**
- One region, synthetic events, no personal data.
- Reference interpreter + IR translator + Z3 checks.
- Deterministic replay and fault injection.
- Measure translation coverage, differential mismatches, solver outcomes, cycles, memory, queue depth and replay correctness.

**Pilot B — public-data read-only**
- Add one licensed public road/weather feed after licence review.
- Display source and last-updated time.
- Compare feed latency and completeness with a second independent source.
- No operational dispatch or safety-critical decisions.

**Pilot C — partner trial**
- Only after a named partner, data-sharing agreement, DPIA/security review and incident process exist.
- Measure uptime, stale-data rate, useful alert precision, operator time saved, partner retention and cost per verified event.

Release gates (initial proposed targets, to be agreed with pilot partner):
- 100% of accepted IR programs pass verifier and policy checks.
- Zero differential mismatches in the agreed conformance corpus.
- 100% of invalid/stale/replayed test cases are rejected or visibly quarantined.
- Reproducible proof verification for every proof-enabled release.
- Published p50/p95 ingest-to-display latency and cost per 1,000 events.
- No personal or sensitive data in the initial public-data pilot.

## 10. Commercial growth path

**Core:** regional information provenance and resilient status dashboards for local operators.

**Adjacent:** evidence exports, incident timelines, multi-region operations dashboards and partner API subscriptions.

**Category shift:** a portable proof-carrying regional data fabric that lets different providers exchange verifiable, policy-constrained event results without trusting each other's raw infrastructure.

Do not pitch prices or ROI until buyer interviews establish the economic buyer, budget, buying trigger, alternatives, deployment cost, support burden, compliance requirements and measured pilot outcomes. Candidate interview groups include local transport/logistics operators, rural service organisations, public-data publishers, universities and local authorities. No relationship or endorsement is implied.

## 11. Build order

1. Freeze IR v0.1 grammar and canonical encoding.
2. Implement a small reference interpreter and test corpus.
3. Implement the 64-bit bit-vector Z3 translator with fail-closed handling.
4. Differential-test IR versus interpreter and fuzz malformed programs.
5. Define zkVM adapter trait and a mock verifier; do not claim proof generation.
6. Benchmark candidate zkVM backends on representative workloads.
7. Build regional event envelope, signing, replay protection and partition simulator.
8. Build a single-region read-only dashboard and metrics.
9. Select licensed feeds and a pilot partner.
10. Conduct security/privacy review and obtain human approval before live deployment.

## 12. Evidence status

| Capability | Status |
|---|---|
| Existing APEX Rust/Wasmtime foundation | Previously present in repository; current branch CI passed |
| 64-bit eBPF IR specified here | Proposed specification only |
| Z3 translation implementation | Not implemented by this document |
| zkVM cycle-mode proof backend | Not selected or integrated |
| UK regional sites/partners | Candidate geography only; none confirmed |
| Live road/weather feeds | Not connected |
| Production deployment | Not authorised or completed |
| Security certification | Not claimed |

This seed is deliberately evidence-first: architecture is not implementation, a solver result is not a whole-system proof, and a successful CI run is not production approval.
