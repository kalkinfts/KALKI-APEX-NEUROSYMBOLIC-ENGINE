"""Top-k gradient sparsification with error feedback; in-process NumPy reference only."""
from __future__ import annotations
from dataclasses import dataclass
import numpy as np
from numpy.typing import NDArray

@dataclass(frozen=True)
class AirPacket:
    step: int
    dimension: int
    indices: NDArray[np.int64]
    values: NDArray[np.float16]
    residual_norm: float

class AirFountainEngine:
    """Top-k sparsifier with residual feedback; no network/FEC transport is implemented."""
    def __init__(self, dim: int, density: float = 0.01) -> None:
        if dim <= 0:
            raise ValueError("dim must be positive")
        if not 0.0 < density <= 1.0:
            raise ValueError("density must be in (0, 1]")
        self.dim = dim
        self.k = min(dim, max(1, int(dim * density)))
        self.residual = np.zeros(dim, dtype=np.float32)

    def compress(self, gradient: NDArray[np.floating], step: int) -> AirPacket:
        if step < 0:
            raise ValueError("step must be non-negative")
        grad = np.asarray(gradient, dtype=np.float32)
        if grad.shape != (self.dim,):
            raise ValueError(f"expected gradient shape ({self.dim},), got {grad.shape}")
        if not np.isfinite(grad).all():
            raise ValueError("gradient must contain only finite values")
        compensated = grad + self.residual
        indices = np.argsort(-np.abs(compensated), kind="stable")[:self.k]
        values = compensated[indices].astype(np.float16)
        reconstructed = np.zeros_like(compensated)
        reconstructed[indices] = values.astype(np.float32)
        self.residual = compensated - reconstructed
        return AirPacket(
            step, self.dim, indices.astype(np.int64, copy=True),
            values.copy(), float(np.linalg.norm(self.residual)),
        )

    def decompress(self, packet: AirPacket) -> NDArray[np.float32]:
        if packet.dimension != self.dim:
            raise ValueError("packet dimension does not match engine")
        if packet.indices.shape != packet.values.shape:
            raise ValueError("packet indices and values must have matching shapes")
        if np.any(packet.indices < 0) or np.any(packet.indices >= self.dim):
            raise ValueError("packet contains out-of-range indices")
        if np.unique(packet.indices).size != packet.indices.size:
            raise ValueError("packet indices must be unique")
        output = np.zeros(self.dim, dtype=np.float32)
        output[packet.indices] = packet.values.astype(np.float32)
        return output
