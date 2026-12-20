"""Optional Triton 4-bit dequantization kernel.

Input/output buffers must be CUDA-resident. Stage pinned host/CXL data to a CUDA
buffer using the caller's explicit transfer policy before dispatch. This module
does not implement GPUDirect RDMA, CXL access, DMA signaling, or a ring buffer.
"""
from __future__ import annotations

try:
    import triton
    import triton.language as tl
except ImportError:  # Core package remains usable without GPU dependencies.
    triton = None
    tl = None


if triton is not None:
    @triton.jit
    def _dequantize_int4_kernel(
        src_ptr,
        scale_ptr,
        dst_ptr,
        n_elements,
        BLOCK_SIZE: tl.constexpr,
        GROUP_SIZE: tl.constexpr,
    ):
        pid = tl.program_id(0)
        offsets = pid * BLOCK_SIZE + tl.arange(0, BLOCK_SIZE)
        mask = offsets < n_elements
        packed = tl.load(src_ptr + offsets // 2, mask=mask, other=0).to(tl.uint8)
        low = (packed & 0x0F).to(tl.int32)
        high = ((packed >> 4) & 0x0F).to(tl.int32)
        nibble = tl.where((offsets & 1) == 0, low, high)
        signed_value = tl.where(nibble >= 8, nibble - 16, nibble).to(tl.float32)
        scale = tl.load(scale_ptr + offsets // GROUP_SIZE, mask=mask, other=1.0).to(tl.float32)
        tl.store(dst_ptr + offsets, (signed_value * scale).to(tl.float16), mask=mask)


def dispatch_trifold_memory_stream(
    packed_cuda: object,
    scales_cuda: object,
    output_cuda: object,
    group_size: int = 64,
    block_size: int = 1024,
):
    """Launch asynchronous dequantization on the current CUDA stream.

    This is a device-buffer kernel launch, not a host-memory DMA engine. The
    caller owns host-to-device staging, stream dependencies, and buffer lifetime.
    """
    if triton is None:
        raise RuntimeError("Triton is optional; install a compatible torch/triton CUDA stack")
    import torch

    if not all(isinstance(t, torch.Tensor) for t in (packed_cuda, scales_cuda, output_cuda)):
        raise TypeError("packed_cuda, scales_cuda, and output_cuda must be torch.Tensor values")
    if not all(t.is_cuda for t in (packed_cuda, scales_cuda, output_cuda)):
        raise ValueError("all buffers must be CUDA-resident; host/CXL staging is caller-managed")
    if not all(t.is_contiguous() for t in (packed_cuda, scales_cuda, output_cuda)):
        raise ValueError("all buffers must be contiguous")
    if packed_cuda.dtype != torch.uint8 or scales_cuda.dtype != torch.float16 or output_cuda.dtype != torch.float16:
        raise TypeError("expected packed uint8, scales float16, and output float16")
    if not (packed_cuda.device == scales_cuda.device == output_cuda.device):
        raise ValueError("all buffers must be on the same CUDA device")
    if group_size <= 0 or block_size <= 0 or block_size & (block_size - 1):
        raise ValueError("group_size must be positive and block_size must be a power of two")
    n_elements = output_cuda.numel()
    if packed_cuda.numel() < (n_elements + 1) // 2:
        raise ValueError("packed buffer is too small")
    if scales_cuda.numel() < (n_elements + group_size - 1) // group_size:
        raise ValueError("scale buffer is too small")
    if n_elements == 0:
        return output_cuda

    grid = (triton.cdiv(n_elements, block_size),)
    _dequantize_int4_kernel[grid](
        packed_cuda,
        scales_cuda,
        output_cuda,
        n_elements,
        BLOCK_SIZE=block_size,
        GROUP_SIZE=group_size,
    )
    return output_cuda
