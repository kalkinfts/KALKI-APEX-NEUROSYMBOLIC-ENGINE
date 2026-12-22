# DNS-SSE: Multi-Node Sovereign Execution Architecture

**Status:** architecture contract plus two bounded Rust primitives; not a deployed mesh or production security control plane.

## 1. Design objective

KALKI / INFINITY CORE / UTOPIA3000 is organized as a provider-neutral, local-first execution fabric. Nodes can operate without external model APIs. Optional cloud resources are treated as untrusted peers and are never required for the local control plane to boot.

The architecture separates probabilistic proposal generation from deterministic authorization and execution. A model may propose a typed action; it cannot directly invoke shell, network, eBPF, deployment, payment, or device operations.

## 2. Node topology

| Tier | Hardware | Responsibility | Failure mode |
|---|---|---|---|
| Mobile / IoT leaf | ARM phone, SBC, sensor gateway; low RAM | Quantized local telemetry filters, signed event creation, cached policy | Continue only within cached policy lease; otherwise read-only |
| Edge worker | Local x86/ARM host | Sandboxed task execution, local inference, event aggregation | Quarantine on failed identity, integrity, or resource checks |
| Mauritius regional verifier | Small multi-node cluster | Policy evaluation, proof verification, membership registry, append-only receipts | Require configured quorum for high-impact state changes |
| Optional remote peer | Any explicitly enrolled node | Burst compute or independent verification | Untrusted by default; no implicit data export or authority |

A single node remains useful when the mesh is unavailable. Mesh loss must not silently widen permissions.

## 3. Plane separation

1. **Identity plane:** Ed25519 node identities, enrollment, key rotation, revocation, capability digest, signed challenges and monotonic nonce.
2. **Discovery / transport plane:** mDNS or configured bootstrap peers for local discovery; authenticated encrypted sessions (Noise or mutually authenticated TLS) before application payloads. Discovery is a hint, never trust.
3. **Task plane:** canonical, versioned task envelopes containing task ID, input digest, code/model digest, policy digest, resource budget, deadline, data classification, and required verifier class.
4. **Verification plane:** independent verification of deterministic results, policy obligations, signatures, and optional ZK proofs through a pinned verifier implementation.
5. **Execution plane:** Wasmtime/gVisor or OS sandbox with explicit capabilities, CPU/memory/time budgets, no ambient network, and a deny-by-default syscall/capability policy.
6. **Evidence plane:** signed receipts chained to predecessor digests and replicated to independent nodes; local hash chains alone are not immutable against host compromise.
7. **Control plane:** operator-approved enrollment, policy rollout, revocation, and rollback. Models cannot self-approve policy changes.

## 4. Canonical mesh envelope

The wire format must be versioned and canonical. Minimum fields:

- `protocol_version`, `message_type`, `message_id`, `sender_node_id`, `recipient_or_topic`
- `sequence`, `issued_at_ms`, `expires_at_ms`, `nonce`
- `task_digest`, `code_or_model_digest`, `policy_digest`, `input_digest`
- `resource_budget`, `data_classification`, `required_verifier_policy`
- `proof_system_id`, `proof_verification_key_digest`, `proof_bytes` (only for proof-bearing messages)
- `signature`

Node ID is derived from a pinned public key, not accepted as a self-asserted name. Verify signature, protocol version, expiry, key status, policy digest, and replay window before parsing or dispatching expensive work. Persist replay fences across restarts. The initial `kalki-mesh` crate implements a signed hello, task-bound signed compute receipt, an injected `ProofVerifier` interface, and an in-memory monotonic nonce fence; it does not implement discovery, encrypted transport, durable replay state, quorum, or a concrete ZK verifier.

## 5. ZK compute verification

A proof is meaningful only when the verifier knows exactly what was proved. Bind each proof to:
- circuit/program digest and version;
- public input digest and expected output digest;
- proving/verifying-key digest;
- proof-system identifier and transcript/challenge domain;
- task ID, policy digest, and verifier software version.

The verifier must use a pinned, audited proof-system implementation and reject unknown proof-system IDs, key mismatches, malformed encodings, and unsupported circuit versions. A valid ZK proof establishes only the statement encoded by that circuit. It does not prove the input data was truthful, the program was benign, or the circuit correctly represents the intended task.

**No SNARK/STARK prover or verifier is included in this milestone.** Do not label a signed execution receipt as a ZK proof. Start with signed deterministic receipts and an explicit `ProofVerifier` adapter boundary; add a real proof system only with known test vectors, independent verifier implementation, circuit review, and resource measurements.

## 6. Formal action gate

For state (s), action (a), transition relation (T), precondition (P), and required postcondition (Psi), the gate checks the *negated counterexample query*:

`P(s) AND T(s,a,s') AND NOT Psi(s')`

Execution is permitted only when the solver returns **UNSAT** for the bounded, explicitly encoded obligation, all concrete runtime preconditions are rechecked, and the proof artifact is bound to the exact action digest, policy digest, model version, and verifier version. **SAT means a counterexample exists; UNKNOWN, timeout, missing solver, stale policy, or digest mismatch means deny.**

This is not a universal proof of arbitrary programs. State-space bounds, arithmetic semantics, environment assumptions, and omitted transitions must be documented. The Python example in the proposal is a prototype: it checks satisfiability of a conjunction, and its `task_fn` is not confined by the Python gate. It must not be used as a kernel authorization boundary.

## 7. Autonomous cyber-defense and eBPF/XDP

Z3 does not run in the packet fast path. Use a two-speed design:

- **Control plane:** telemetry is normalized; policy candidates are generated; SMT checks prove bounded invariants; a policy compiler emits a small, versioned rule set; an operator or pre-authorized policy approves it.
- **Kernel fast path:** a fixed, verifier-accepted XDP/eBPF program performs bounded map lookups and deterministic allow/drop/rate-limit actions. It never interprets model text or executes solver output.
- **Policy update:** stage a new map/program version, validate schema and expiry, atomically switch an active-version pointer, retain the previous known-good version, and roll back on health failure.
- **Safety:** default deny for malformed or expired policy; management-plane allowlist; emergency break-glass path with audit; per-interface and per-tenant quotas; no automatic broad blocking based only on model confidence.

The current repository does not contain a production eBPF program, verifier-tested loader, map rollout controller, or kernel-level action gate. These are separate deliverables with kernel-version matrix tests and privileged integration tests.

## 8. Low-RAM quantized edge runtime

The new `kalki-edge-runtime` crate provides a bounded Q15 fixed-point diagonal recurrence:
`h[t,i] = sat_i32(round_q15(a[i] * h[t-1,i] + b[i] * x[t,i]))`.

It caps state dimension at 256 and stores only coefficient and state vectors. Per-step compute and memory are O(d) in state dimension; this is not O(1) memory for arbitrary sequence length, and it is not a Mamba-2/Jamba implementation. It is a deterministic reference primitive for telemetry filtering and future quantized operators.

Next runtime stages: int8/int4 tensor kernels, calibration and accuracy tests, model manifest and operator allowlist, CPU SIMD/NEON backend, optional vendor NPU delegate, memory arena and thermal/power budgets, deterministic fallback, and benchmarks on actual target devices. No hardware TOPS or latency guarantee is inferred from paper specifications.

## 9. Trust, consensus, and failure handling

- Enrollment is out-of-band and requires operator-controlled trust roots.
- A node signature proves key possession and message integrity, not honest execution.
- High-impact state changes require a specified consensus protocol and quorum configuration. Do not call first-valid-response or signed fan-out Byzantine consensus.
- For (f) Byzantine members, a BFT protocol must state its membership assumptions and quorum (for example, (3f+1) members and (2f+1) commit votes for classical PBFT-style assumptions); this document does not implement PBFT.
- Network partitions fail closed for irreversible actions. Local low-risk tasks may continue under an unexpired cached policy lease.
- Revocation, key rotation, replay persistence, clock rollback, duplicate delivery, partial rollout, and verifier disagreement require explicit tests.

## 10. Repository ownership / integration contract

- **KALKI-APEX-NEUROSYMBOLIC-ENGINE:** formal policy obligations, proof-carrying execution, mesh identity primitives, quantized edge reference runtime.
- **KALKI-SOVEREIGN-EXECUTION-FABRIC:** canonical architecture contract, evidence schema, portable project memory, integration acceptance matrix.
- **Infinity-Core:** provider-neutral orchestration, capability registry, policy lifecycle, task envelopes and operator workflow.
- **Infinity-Core-OS:** local node agent, device telemetry, sandbox adapters, low-resource service lifecycle.
- **Aethelgard-Mesh:** signed node execution receipts, peer identity and audit replication adapter; signatures are not proof of correct execution.
- **UQOS-Security-Plugin:** authorized security telemetry and policy proposal adapter; no autonomous kernel changes without the signed policy rollout gate.
- **InfinityAPK- / Infinity-APK2:** Android leaf-node UI, local model/runtime bridge, device permission boundary; no private signing keys embedded in APK.
- **INFINITY-MEMORY:** append-only, provenance-labelled memory and task/evidence references; memory content is untrusted input until verified.

This is a contract map, not a claim that all adapters are connected today.

## 11. Acceptance gates

1. Unit tests: canonical encoding, signature tampering, replay, clock skew, policy expiry, fixed-point overflow and dimension bounds.
2. Property/fuzz tests: malformed envelopes, parser bounds, integer edges, duplicate and reordered messages.
3. Integration: encrypted peer sessions, durable replay store, key rotation/revocation, verifier adapter, and partition behavior.
4. Security: independent review of trust roots, circuit/verifier code, eBPF loader, syscall/capability policy, and update/rollback path.
5. Performance: measure CPU, peak RSS, p50/p95/p99 latency, energy, thermal throttling, and network overhead on named hardware.
6. Release: reproducible builds, signed artifacts, SBOM, dependency audit, CI green, staged rollout and rollback drill.

Until all relevant gates are met, label the mesh and cyber-defense layers as prototypes or planned adapters, not production sovereignty guarantees.


## 12. PCEK and hyperbolic routing implementation status

The branch now adds two isolated workspace crates:

- `kalki-pce-kernel`: a bounded, straight-line integer bytecode interpreter; static admission checks; indexed BLAKE3 Merkle state roots; capsule commitments; and a Z3 CLI gate that accepts only an UNSAT result for an explicitly supplied, code-digest-bound arithmetic obligation. This is not a proof of arbitrary program semantics or LLM intent. The interpreter is not yet connected to the sovereign ledger or an operating-system syscall gate.
- `kalki-hyperbolic-router`: Poincare-disk geodesic distance and deterministic greedy next-hop selection over a supplied adjacency graph. It does not perform peer discovery, graph embedding, Ricci-flow optimization, or encrypted transport. O(log N) expected routing is not claimed without a graph model, embedding-quality assumptions, and measured route statistics.

No zero-knowledge rollup prover/verifier is included. The mesh `ProofVerifier` trait remains an interface. A Z3 transcript, BLAKE3 Merkle root, or Ed25519 signature is not a zero-knowledge proof. See [PCEK and Hyperbolic Mesh Engineering](PCEK_HYPERBOLIC_MESH_ENGINEERING.md) for instruction encoding, bounds, validation commands, and remaining gates.
