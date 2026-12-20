"""Dimensional, explicitly approximate link and energy estimates."""
from __future__ import annotations
from dataclasses import dataclass
import math

@dataclass(frozen=True)
class EnergyEstimate:
    capacity_bps: float
    transfer_seconds: float
    dynamic_power_watts: float
    estimated_energy_joules: float

class EnergySpeedGovernor:
    """Shannon-capacity upper bound and first-order CMOS power estimate, not DVFS control."""
    def __init__(
        self, bandwidth_hz: float = 4.0e8, voltage_v: float = 0.85,
        effective_capacitance_f: float = 1.2e-9,
    ) -> None:
        if bandwidth_hz <= 0 or voltage_v <= 0 or effective_capacitance_f <= 0:
            raise ValueError("bandwidth, voltage, and capacitance must be positive")
        self.bandwidth_hz = bandwidth_hz
        self.voltage_v = voltage_v
        self.effective_capacitance_f = effective_capacitance_f

    def shannon_capacity_bps(self, snr_db: float) -> float:
        if not math.isfinite(snr_db):
            raise ValueError("snr_db must be finite")
        return self.bandwidth_hz * math.log2(1.0 + 10.0 ** (snr_db / 10.0))

    def estimate(self, payload_bits: int, snr_db: float, frequency_hz: float) -> EnergyEstimate:
        if payload_bits < 0 or frequency_hz <= 0:
            raise ValueError("payload_bits must be non-negative and frequency_hz positive")
        capacity = self.shannon_capacity_bps(snr_db)
        transfer_seconds = payload_bits / capacity
        power = self.effective_capacitance_f * self.voltage_v**2 * frequency_hz
        return EnergyEstimate(capacity, transfer_seconds, power, power * transfer_seconds)

    @staticmethod
    def mixing_weights(snr_db: float) -> tuple[float, float, float]:
        """Heuristic (Air, Gold, Energy) weights; not an optimality solution."""
        if not math.isfinite(snr_db):
            raise ValueError("snr_db must be finite")
        factor = min(1.0, max(0.1, snr_db / 40.0))
        air = 0.50 * factor
        energy = 0.30 * (1.0 - 0.5 * factor)
        gold = 1.0 - air - energy
        return air, gold, energy
