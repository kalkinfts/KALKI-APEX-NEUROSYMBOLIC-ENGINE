# Optional Triton kernel boundary

The optional kernel performs signed two's-complement INT4 unpacking, per-group FP16 scale multiplication, and FP16 output writes. It launches on the current CUDA stream and therefore follows the caller's stream ordering.

It deliberately has no device-side spin-wait or atomic polling loop. A GPU thread block must not busy-wait on a flag that may depend on work scheduled behind the waiting kernel; that can deadlock or starve the producer. Establish producer/consumer ordering with CUDA events or stream dependencies before launching this kernel.

All three tensors must be contiguous and CUDA-resident. Pinned host memory, CXL, GPUDirect RDMA, QUIC, and DMA ring-buffer semantics are outside this kernel. The caller must stage data, retain buffer lifetimes, and coordinate streams. No sub-millisecond latency claim is made until measured on a named GPU with reproducible benchmark artifacts.

The kernel is optional and is not imported by the CPU-only test suite. A compatible CUDA, PyTorch, and Triton installation plus actual GPU validation are required before production use.
