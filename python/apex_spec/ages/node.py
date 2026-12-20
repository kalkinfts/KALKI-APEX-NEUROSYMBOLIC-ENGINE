"""Single-process Tri-Fold experiment node."""
from __future__ import annotations
import numpy as np
from numpy.typing import NDArray
from .air import AirFountainEngine
from .energy import EnergySpeedGovernor
from .gold import GalaxyCommit, GoldMerkleLedger

class ApexTrifoldingNode:
    """A reproducible local simulator; it does not implement distributed training."""
    def __init__(
        self, node_id: str, dim: int = 65536,
        density: float = 0.01, seed: int = 0,
    ) -> None:
        if not node_id.strip() or dim <= 0:
            raise ValueError("node_id must be non-empty and dim must be positive")
        rng = np.random.default_rng(seed)
        self.node_id = node_id
        self.weights = (rng.standard_normal(dim) * 0.02).astype(np.float32)
        self.air = AirFountainEngine(dim=dim, density=density)
        self.gold = GoldMerkleLedger(branch_name=f"galaxy/{node_id}")
        self.governor = EnergySpeedGovernor()
        self.last_commit: GalaxyCommit | None = None

    def step(
        self, grad: NDArray[np.floating], step_idx: int,
        lr: float = 0.01, snr_db: float = 28.0,
        frequency_hz: float = 2.1e9,
    ) -> dict[str, object]:
        if not np.isfinite(lr) or lr < 0:
            raise ValueError("lr must be finite and non-negative")
        gradient = np.asarray(grad, dtype=np.float32)
        if gradient.shape != self.weights.shape or not np.isfinite(gradient).all():
            raise ValueError("gradient must be finite and match node dimension")
        packet = self.air.compress(gradient, step_idx)
        sparse_delta = self.air.decompress(packet)
        w_air = self.weights - lr * sparse_delta
        w_gold = self.weights.copy()
        w_energy = self.weights - lr * gradient
        air_weight, gold_weight, energy_weight = self.governor.mixing_weights(snr_db)
        merged = air_weight * w_air + gold_weight * w_gold + energy_weight * w_energy
        self.weights = merged.astype(np.float32)
        payload_bits = int(packet.indices.size * 48)
        estimate = self.governor.estimate(payload_bits, snr_db, frequency_hz)
        commit = self.gold.commit_state(self.weights, step_idx)
        self.last_commit = commit
        return {
            "step": step_idx,
            "commit": commit.commit_hash,
            "residual_norm": packet.residual_norm,
            "shannon_capacity_bps": estimate.capacity_bps,
            "estimated_transfer_seconds": estimate.transfer_seconds,
            "estimated_dynamic_power_watts": estimate.dynamic_power_watts,
            "estimated_transfer_energy_joules": estimate.estimated_energy_joules,
            "mixing_weights": (air_weight, gold_weight, energy_weight),
            "mode": "single_process_simulation",
        }
