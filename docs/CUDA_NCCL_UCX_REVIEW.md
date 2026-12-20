# Review: CUDA / NCCL / UCX / PyO3 proposal

Decision: do not compile/deploy the supplied snippets as a cluster engine.

1. LayerNorm reduction is absent: each thread calculates a local partial, but no warp/block combination occurs. Thread zero's partial is not the row total.
2. Variance and reciprocal paths lack range proofs. `diff * diff`, accumulation, `var << 48`, reciprocal and affine output can overflow. Zero standard deviation/epsilon is not handled.
3. Rust cannot call a CUDA `__global__` kernel as an ordinary C ABI function. Export a host launcher compiled by nvcc and launch on the validated current stream.
4. The NCCL example uses signed `ncclInt64` while its argument relies on wraparound. Define and test a modulo-2^64 raw-bit contract with unsigned data semantics.
5. UCX code does not call worker progress, show CUDA registration or prove GPU-direct transport selection. Request and buffer lifetime/error cleanup are incomplete.
6. PyO3 accepts untrusted integerized pointers and handles without checking tensor dtype/device/contiguity/shape, ownership, stream or device context. Use supported tensor interop and explicit lifetime handoff.
7. Benchmark reuses an in-place-mutated tensor, doesn't establish distributed ranks, and doesn't run FSDP/ZeRO-3. The comparison table is unsupported.
8. Build hardcodes sm_90 and local library paths, installs an unpinned build tool, and assumes a specific CUDA/NCCL/UCX installation.
9. OpenAPI is only a schema sketch. No gateway, authentication, authorization, quotas, isolation, audit, cancellation or deployment exists.

Target boundary:
PyTorch validated tensor -> safe Rust API -> nvcc host launcher/current stream -> CUDA kernels -> NCCL/UCX capability-gated adapters -> canonical output bytes and independent verification.

Remote control must expose named, bounded workloads only, never raw pointers, communicator handles or arbitrary kernel launch parameters.
