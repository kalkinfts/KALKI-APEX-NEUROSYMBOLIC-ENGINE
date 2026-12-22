# Q16.48 LayerNorm reference gate

## Status

- Implemented: scalar Rust reference in `crates/apex-lattice/src/layernorm.rs`.
- Testable in CI: arithmetic, rounding, shape validation, epsilon validation, and extreme-input cases.
- Not implemented here: CUDA kernel, block-wide GPU reduction, fused attention, NCCL, UCX, GPUDirect RDMA, PyTorch DLPack binding, cluster scheduler, or MCP service.
- No GPU performance, bit-exact cross-node, or zero-copy claim is made by this reference module.

## Arithmetic contract

Inputs are signed Q16.48 values stored as `i64`. The mean is accumulated in checked `i128` and divided with truncation toward zero. Squared differences are accumulated in checked `u128` at Q32.96 precision; the sum is divided by row length, then shifted right 48 bits to produce the Q16.48 variance. A strictly positive Q16.48 epsilon is added before the integer square root.

The square root and reciprocal use floor integer arithmetic. Multiplication uses arithmetic right shift by 48, which floors negative products. The affine transform is checked before narrowing to `i64`. Any unrepresentable intermediate or output returns an error rather than silently wrapping.

## Distributed arithmetic warning

Wrapping addition is associative modulo (2^{64}), but that is not the same as an unbounded signed integer sum. A future NCCL implementation must explicitly choose a modulo-(2^{64}) contract using an appropriate unsigned representation, or prove accumulator bounds. It must not silently treat signed `ncclInt64` overflow as exact arithmetic.

## GPU implementation gate

A CUDA implementation must use a true block-wide reduction for both sum and variance, define overflow behavior, handle arbitrary supported row sizes, and compare every output bit against this scalar reference. A CUDA host launcher and architecture-specific build checks are required before Rust/Python can call it. GPU validation requires a declared GPU model, CUDA toolkit, driver, NCCL/UCX versions, and interconnect.

## Cluster and ChatGPT bridge gate

Do not expose an execution endpoint until the native engine is validated. The service must use TLS, real authentication/authorization, request limits, admission control, audit logging, and idempotency. A returned status must reflect actual execution, not an unimplemented placeholder. UCX asynchronous requests require worker progress and buffer lifetime management. A passed GPU pointer alone does not prove GPUDirect zero-copy.
