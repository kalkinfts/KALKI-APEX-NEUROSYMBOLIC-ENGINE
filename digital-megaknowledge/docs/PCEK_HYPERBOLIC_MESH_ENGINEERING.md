# PCEK and Hyperbolic Mesh — engineering contract

**Status:** executable bounded Rust prototypes added to the Digital Megaknowledge workspace. Not yet a production proof system, complete neural execution runtime, Ricci-flow optimizer, ZK rollup, or globally routed mesh.

## 1. Proof-Carrying Execution Kernel

The `kalki-pce-kernel` crate provides a small straight-line bytecode VM with a deliberately narrow instruction set:

| Opcode | Encoding | Semantics |
|---|---|---|
| `0x01` | opcode + 8-byte little-endian signed integer | Push immediate |
| `0x02` | opcode | Checked signed 64-bit addition |
| `0x03` | opcode + 2-byte little-endian cell index | Load state cell |
| `0x04` | opcode + 2-byte little-endian cell index | Store stack top into state cell |
| `0xff` | opcode, must be final byte | Halt |

There are no branches, loops, host imports, syscalls, floating-point operations, or ambient I/O. Admission parses the entire stream, rejects unknown/truncated/trailing instructions, statically checks stack depth and memory indexes, and enforces hard ceilings for code bytes, memory cells, stack depth, and instruction fuel. Runtime arithmetic is checked; execution occurs on a private state copy and emits a new state root only on success.

The state root is a domain-separated BLAKE3 Merkle tree over indexed 64-bit state cells. The capsule commitment binds the domain, previous root, code digest, and resource limits. It is an integrity commitment, not a signature or proof of correctness.

### Z3 gate

`BoundObligation` adds the exact bytecode digest as four signed 64-bit SMT constants to the declared assumptions. `ValidatedCapsule::prove_obligation` invokes the configured Z3 executable with a timeout and only admits the next typestate when Z3 returns `unsat` for the negated postcondition. `sat`, `unknown`, timeout, process failure, and malformed solver output deny admission.

The Z3 obligation remains explicitly caller-authored. Its UNSAT result proves only that encoded arithmetic obligation under its assumptions; it does not prove arbitrary Rust, LLM intent, or the semantic equivalence of a general program. The bounded bytecode decoder/interpreter is separately checked by unit tests. Natural-language specifications must first be converted into a typed, reviewable invariant AST; raw model-generated SMT must never be executed as trusted policy.

## 2. Hyperbolic greedy router

The `kalki-hyperbolic-router` crate implements Poincare-disk geodesic distance and a greedy next-hop selector over a supplied, authenticated adjacency graph. Each hop examines the current node's neighbors and selects a neighbor with strictly smaller geodesic distance to the destination. It rejects invalid coordinates, unknown nodes, local minima, revisits, and hop-limit exhaustion.

This is not peer discovery, graph embedding, or Ricci flow. Per-hop work is O(degree(current node)); total route work is proportional to the sum of degrees examined. An O(log N) expected-hop claim applies only under a specified random hyperbolic graph model and validated embedding assumptions. It is not guaranteed for arbitrary graphs. The present f64 geometry is a routing heuristic and must not be used for consensus or cryptographic commitments.

## 3. Zero-knowledge rollup boundary

No ZK prover or verifier is included in this change. A signed receipt, Merkle commitment, or Z3 transcript is not a zero-knowledge proof. A future rollup adapter must pin the proof system, circuit/program digest, verification-key digest, public input schema, transcript version, and verifier version; include independent known-answer vectors; reject unknown identifiers; and measure proving/verifying cost and proof sizes. The existing `ProofVerifier` trait in `kalki-mesh` is an integration boundary, not a concrete verifier.

## 4. Validation commands

From `digital-megaknowledge/`:

```sh
cargo fmt --all -- --check
cargo test -p kalki-pce-kernel -p kalki-hyperbolic-router -p kalki-mesh
cargo clippy -p kalki-pce-kernel -p kalki-hyperbolic-router -p kalki-mesh --all-targets -- -D warnings
cargo test --workspace --locked
```

A local Z3 executable is required for runtime proof admission. Unit tests validate SMT-LIB construction without pretending to execute Z3. CI must separately run known satisfiable and unsatisfiable obligations with a pinned Z3 version.

## 5. Next integration gates

1. Add a signed capsule envelope whose approval binds code digest, previous root, policy digest, solver transcript digest, node identity, expiry, and ledger sequence; never derive private keys from public identity strings.
2. Connect PCEK execution results to `SovereignLedger` only after the ledger verifies the same bound statement and configured Ed25519 approvals.
3. Add a typed invariant source format and deterministic compiler; keep natural-language generation outside the trusted computing base.
4. Integrate authenticated peer discovery and encrypted sessions before using the hyperbolic route table; route candidates remain untrusted until authenticated.
5. Add a reviewed embedding/curvature update algorithm and evaluate greedy stretch, delivery rate, hop count, and churn under generated topologies. Do not assert logarithmic scaling without these measurements.
6. Select and implement one audited ZK proof system; prove a bounded batch transition statement and verify it independently on another node.
7. Run crash injection, fuzzing, cross-platform CI, reproducible builds, SBOM generation, and target-hardware benchmarks before production deployment.
