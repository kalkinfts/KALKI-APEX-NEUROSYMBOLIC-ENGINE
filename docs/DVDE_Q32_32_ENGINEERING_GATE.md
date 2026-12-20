# DVDE Q32.32 Engineering Review and Acceptance Gates

Status: design review; implementation not accepted as production-ready.

## Executive decision

The useful core is a deterministic integer arithmetic contract plus independently reproducible state commitments. The supplied code is not safe to merge as a working Transformer or distributed-execution engine. Keep the current Q16.16 reference crate as a narrow arithmetic foundation; develop Q32.32 as a separately versioned contract only after numerical and overflow semantics are specified.

## Mathematical contract

- Element-wise addition in Z/(2^64)Z is associative and commutative. A fixed-width wrapping integer reduction can therefore be permutation-invariant if every participant reduces the same exact values under the same encoding.
- Fixed-point multiplication, division, rounding, saturation, normalization, and quantization are not automatically associative. Their rounding points, overflow policy, signed division rule, and reduction order must be specified independently.
- A Q32.32 scalar stored in i64 has a finite representable range. Intermediate accumulators, matrix dimensions, sequence lengths, and normalization sums need explicit checked bounds.
- Deterministic arithmetic is not equivalent to deterministic distributed training: model weights, optimizer state, quantization, input preprocessing, random-number generation, sharding, collective membership, and checkpoint framing must also be versioned and committed.

## Blocking defects in the supplied sketch

1. LayerNorm input validation: empty input divides by zero; gamma and beta lengths are not checked; subtraction and output arithmetic can overflow; invalid epsilon and zero variance handling are underspecified.
2. Attention shape validation: Q/K/V lengths, zero dimensions, checked seq_len * d_head, score bounds, and output accumulation are not validated. par_chunks_mut(0) panics for a zero head dimension.
3. Softmax approximation: the proposed rational expression is not accurate over the advertised interval. At large negative inputs it remains far larger than exp(x). It cannot be accepted for attention without a bounded approximation, range reduction or a versioned lookup table, monotonicity tests, and error bounds.
4. Square root: a fixed count of Newton iterations does not establish a correctly rounded result for all inputs. Specify a proven integer-square-root algorithm and test boundary values.
5. Division semantics: returning zero for a zero divisor hides invalid model states. Return a typed error; define signed rounding and overflow behavior.
6. Quantization boundary: converting f64 values to Q32.32 is a floating-point ingress operation. Reject NaN, infinities, and out-of-range inputs; version the rounding rule and keep conversion outside the deterministic execution claim.
7. Transport descriptor: a raw pointer plus a tag is not zero-copy transport, UCX, NCCL, RDMA, GPU Direct, lifetime management, or device validation. Do not dereference arbitrary Python-provided pointers. A real adapter needs ownership/lifetime, stream synchronization, device/context validation, bounds, and an actual transport API.
8. State commitment: BLAKE3 hashes are commitments/checksums, not proofs that the committed transition was computed correctly. Include domain/version, step, shard identity, shape, dtype, byte length, model/weights root, and canonical bytes. A Merkle tree requires explicit leaf/node framing and inclusion-proof verification.
9. Consensus claim: matching roots do not create consensus. A protocol needs authenticated identities, validator-set epochs, signed votes, quorum/safety assumptions, anti-equivocation, durable state, and a defined liveness model.
10. Benchmark validity: the sample is not an FSDP or ZeRO-3 benchmark. It does not launch distributed workers or GPU collectives. Passing a CPU tensor pointer to a descriptor named as a GPU transport check is misleading. Random-order FP32 drift is not guaranteed by one unseeded Python shuffle.

## Required implementation sequence

1. Arithmetic specification: define signed Q32.32, conversion, rounding, overflow, division-by-zero, and serialization semantics. Provide independent reference vectors.
2. Checked scalar operations: integer square root and bounded exp/reciprocal approximations with exhaustive edge tests and stated error bounds.
3. Tensor kernels: validated matmul, LayerNorm, and attention with shape checks, checked intermediate ranges, and deterministic sequential reduction semantics.
4. Commitment format: versioned canonical tensor/state encoding and BLAKE3 domain-separated Merkle commitments. Add mutation, truncation, reordering, and wrong-domain tests.
5. Proof backend: choose an audited proving system only after proving the exact transition relation and measuring prover/verifier costs. A hash root alone is not a zk proof.
6. Transport: implement and test one real backend (CPU TCP first; GPU/UCX/NCCL only on supported hardware). Never label descriptor-only code as transport.
7. Consensus: only after transport, specify and test authenticated membership, quorum intersection, crash/restart, equivocation, and network-partition behavior.
8. Benchmarks: compare identical workloads and precision/error targets. Label CPU reference, browser WebGPU, single-GPU, and multi-node results separately.

## Acceptance gates

- Rust formatting, unit tests, Clippy, Python package build/tests, dependency audit, and CodeQL pass on the exact head commit.
- Property tests establish permutation invariance for the defined modulo-2^64 reduction and deterministic outputs for every specified tensor operation.
- Numerical accuracy is measured against an independent high-precision reference with documented worst-case error.
- WGSL is parsed by a pinned validator and executed on at least two independent WebGPU implementations before cross-GPU claims.
- Transport and consensus tests use actual connected peers and exercise restarts and partitions.
- Proof claims require a verifier-accepted proof for the exact versioned transition circuit, not merely a digest.

## Current repository boundary

The existing apex-q16 crate is a CPU reference implementation for Q16.16 matrix multiplication only. The WGSL file is an unvalidated shader draft until compiler and browser conformance jobs exist. Neither is a distributed training engine, production Transformer runtime, zk proof system, GPU transport, or BFT network.
