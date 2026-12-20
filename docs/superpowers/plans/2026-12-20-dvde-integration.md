# DVDE Integer-Lattice Execution Implementation Plan

> For agentic workers: REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox syntax for tracking.

**Goal:** Build a deterministic, testable integer-lattice compute and state-commitment foundation without claiming unimplemented proof, transport, or consensus guarantees.

**Architecture:** Preserve the current Q16.16 reference crate as a narrow baseline. Add Q32.32 as a separate versioned arithmetic contract, then implement validated tensor operations, canonical commitments, actual transport, and consensus in independently reviewable stages.

**Tech Stack:** Rust stable, Cargo workspace, Python test/benchmark harnesses, pinned WGSL validator, GitHub Actions.

**Spec:** docs/DVDE_Q32_32_ENGINEERING_GATE.md

## Global Constraints

- Free-first dependencies and no secrets in source control.
- No unsafe pointer dereference from Python-provided addresses.
- Every arithmetic and serialization behavior must be versioned and tested.
- Hash commitments must never be described as proofs of execution.
- No transport, GPU, zkVM, or BFT claims without actual integration tests.
- Keep pull requests draft until CI, review, and acceptance gates are satisfied.

## Review Focus

- Empty tensors and zero dimensions must return typed errors, not panic.
- Signed overflow, rounding, and division-by-zero must be explicit.
- Shape multiplication and buffer lengths must use checked arithmetic.
- Invalid floating-point ingress (NaN, infinity, out-of-range) must be rejected.
- Reordered, truncated, replayed, or wrong-domain commitments must fail verification.

---

### Task 1: Restore and lock the current baseline

**Files:**
- Modify: crates/apex-q16/src/lib.rs
- Modify: crates/apex-bpf-ir/src/lib.rs
- Test: existing Cargo workspace tests

- [ ] Write/retain regression tests for the current arithmetic and IR contracts.
- [ ] Run cargo fmt --all -- --check, cargo test --workspace, and cargo clippy --workspace --all-targets -- -D warnings.
- [ ] Fix only failures demonstrated by CI.
- [ ] Confirm the exact commit SHA has a green Rust workflow.

### Task 2: Specify Q32.32 scalar semantics

**Files:**
- Create: crates/apex-lattice/Cargo.toml
- Create: crates/apex-lattice/src/lib.rs
- Create: crates/apex-lattice/tests/reference_vectors.rs

- [ ] Define checked conversion and typed errors before implementation.
- [ ] Add reference vectors for extrema, signed division, multiplication rounding, and overflow.
- [ ] Prove tests fail for unsupported cases before implementing each operation.
- [ ] Keep all operations deterministic and independent of platform floating-point math.

### Task 3: Implement safe scalar nonlinearities

**Files:**
- Modify: crates/apex-lattice/src/lib.rs
- Create: crates/apex-lattice/src/nonlinear.rs
- Test: crates/apex-lattice/tests/nonlinear_vectors.rs

- [ ] Implement a proven integer square-root algorithm.
- [ ] Define bounded exponential/reciprocal approximation and its maximum error.
- [ ] Add monotonicity, range, overflow, and boundary tests.
- [ ] Reject invalid input with typed errors.

### Task 4: Implement validated tensor operations

**Files:**
- Create: crates/apex-lattice/src/tensor.rs
- Create: crates/apex-lattice/tests/tensor_contract.rs

- [ ] Add checked-shape matrix multiplication.
- [ ] Add LayerNorm with explicit epsilon and normalization semantics.
- [ ] Add single-head attention with deterministic reduction order.
- [ ] Compare against an independent high-precision reference and report worst-case error.

### Task 5: Version canonical state commitments

**Files:**
- Create: crates/apex-lattice/src/commitment.rs
- Test: crates/apex-lattice/tests/commitment_vectors.rs

- [ ] Define domain-separated encoding with version, step, shard, shape, dtype, byte length, and model root.
- [ ] Build a Merkle tree with explicit leaf/node framing.
- [ ] Verify inclusion proofs and reject malformed or replayed leaves.
- [ ] Document clearly that commitments are not proofs of execution.

### Task 6: Add real transport and distributed tests

**Files:**
- Create: crates/apex-transport/
- Create: tests/distributed/

- [ ] Begin with an authenticated CPU TCP transport and bounded framing.
- [ ] Test disconnects, duplicate messages, reordering, backpressure, and restart recovery.
- [ ] Add GPU/UCX/NCCL only when supported hardware and runtime CI are available.
- [ ] Validate actual buffer ownership and synchronization before zero-copy claims.

### Task 7: Evaluate proof and consensus backends

**Files:**
- Create: docs/PROOF_BACKEND_EVALUATION.md
- Create: docs/CONSENSUS_PROTOCOL_SPEC.md

- [ ] Compare audited proof systems for WASM support, proof size, proving time, verifier cost, and circuit fit.
- [ ] Define exact transition constraints before selecting a proving system.
- [ ] Specify validator authentication, epochs, quorum intersection, anti-equivocation, persistence, and partition safety before consensus implementation.
- [ ] Keep proof and consensus as separate PRs.

### Task 8: Benchmarks and release gates

**Files:**
- Create: benchmarks/dvde/
- Modify: .github/workflows/ only after the test commands are stable.

- [ ] Compare equivalent workloads and state precision/error targets.
- [ ] Report CPU, browser GPU, single-GPU, and multi-node results separately.
- [ ] Pin toolchains and dependency versions.
- [ ] Require green CI, security scan, and independent code review before merge.
