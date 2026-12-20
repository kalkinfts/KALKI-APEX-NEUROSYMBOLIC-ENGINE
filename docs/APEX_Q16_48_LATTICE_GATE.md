# APEX Q16.48 Integer Lattice — acceptance gate

Status: CPU reference only. CUDA, NCCL, UCX, PyO3, GPUDirect and multi-node execution are not implemented.

## Contract
- Encoding: signed i64 raw integer, 48 fractional bits, 16 signed integer bits including sign; range [-32768, 32768 - 2^-48].
- Distributed addition: modulo 2^64 on raw bits. This is associative and commutative in Z/(2^64)Z and therefore order-independent.
- This is not an unbounded mathematical sum. Exact signed sums require a proven no-overflow bound or checked/wider accumulation.
- Multiplication: signed i128 product, arithmetic shift right 48 (floor for negative non-integral values), then wrap to i64. Rounded multiplication is not generally associative.
- Integer square root: restoring base-4 algorithm, floor result, no floating point.

## CUDA LayerNorm blockers
The supplied kernel computes thread-local partial sums but never combines them across threads/warps. Thread zero therefore does not hold the row sum; variance has the same defect. A correct kernel needs a specified block/multi-block reduction.

Also required: validate row count/dimensions/gamma/beta/epsilon/pointers; prove bounds for sum, diff, squared diff, variance, `var << 48`, reciprocal and affine output; reject zero/invalid epsilon and zero std; test maximum dimensions and odd widths. A 128-bit intermediate does not make unbounded arithmetic safe.

## NCCL reduction contract
Use a raw unsigned 64-bit lattice representation for modulo-2^64 addition, and verify exact datatype/backend behavior. All ranks must use matching count and datatype and participate in the collective. Mathematical exactness outside modulo arithmetic requires a proven range bound.

## Rust/PyO3 bridge blockers
A CUDA `__global__` function is launched by host code; Rust must call an exported host launcher compiled by nvcc. The launcher returns CUDA errors and receives the correct current stream. Do not expose arbitrary integerized pointers as a Python API. Validate tensor device, dtype, contiguity, shape, alignment, ownership/lifetime and stream. PyTorch documents that separate CUDA streams have no implied ordering; use events/synchronization when crossing streams.

## UCX/GPUDirect blockers
A nonblocking UCX send may complete immediately or return a request. Outstanding operations require worker progress and correct completion before source-buffer reuse. The snippet does not demonstrate worker progress, CUDA memory registration, actual GPU-direct transport selection, cancellation, or lifetime handling. A CUDA pointer alone does not guarantee zero-copy RDMA.

## Benchmark blockers
The sample mutates/reuses the same tensor for both paths, does not establish multiple ranks, and does not implement FSDP or ZeRO-3. Use independent clones, real multi-process ranks, warmups for both, CUDA events/distributed timing, correctness checks, median/tail latency and matching semantics. FSDP/ZeRO-3 are sharding systems, not single AllReduce calls.

## Release gates
1. CPU reference tests green on exact SHA.
2. Pinned CUDA toolkit compile + host launcher known-answer tests.
3. Multi-warp LayerNorm reduction, odd/maximum widths, zero variance and overflow tests.
4. Multi-rank NCCL equality tests across supported algorithms/topologies.
5. UCX confirms actual GPU registration/transport and request lifetime.
6. PyTorch current-stream integration validates tensor metadata and ownership.
7. Benchmarks run on named hardware and publish environment/raw results.
