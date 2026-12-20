import numpy as np
import pytest
from dataclasses import replace
from apex_spec.ages import (
    AirFountainEngine, ApexTrifoldingNode,
    EnergySpeedGovernor, GoldMerkleLedger,
)

def test_air_topk_and_error_feedback_conserve_compensated_gradient():
    engine = AirFountainEngine(8, density=0.25)
    gradient = np.arange(1, 9, dtype=np.float32)
    packet = engine.compress(gradient, step=0)
    decoded = engine.decompress(packet)
    np.testing.assert_allclose(decoded + engine.residual, gradient, atol=1e-3)
    assert packet.indices.size == 2

def test_air_rejects_invalid_input():
    engine = AirFountainEngine(4)
    with pytest.raises(ValueError):
        engine.compress(np.ones(3), 0)
    with pytest.raises(ValueError):
        engine.compress(np.array([1.0, np.nan, 2.0, 3.0]), 0)

def test_air_rejects_corrupt_packet():
    engine = AirFountainEngine(4)
    packet = engine.compress(np.ones(4), 0)
    corrupt = replace(packet, indices=np.array([0, 0]), values=np.ones(2, dtype=np.float16))
    with pytest.raises(ValueError):
        engine.decompress(corrupt)

def test_gold_commit_is_deterministic_and_hash_linked():
    state = np.array([1.0, 2.0], dtype=np.float32)
    left, right = GoldMerkleLedger("branch"), GoldMerkleLedger("branch")
    a, b = left.commit_state(state, 0), right.commit_state(state, 0)
    assert a == b
    next_commit = left.commit_state(state + 1, 1)
    assert next_commit.parent_hashes == (a.commit_hash,)

def test_gold_rejects_tampered_commit():
    ledger = GoldMerkleLedger("branch")
    commit = ledger.commit_state(np.ones(2), 0)
    with pytest.raises(ValueError):
        ledger.import_commit(replace(commit, step=9))

def test_energy_estimates_are_dimensionally_positive():
    estimate = EnergySpeedGovernor().estimate(48_000, 28.0, 2.1e9)
    assert estimate.capacity_bps > 0 and estimate.transfer_seconds > 0
    assert estimate.dynamic_power_watts > 0 and estimate.estimated_energy_joules > 0

def test_mixing_weights_sum_to_one():
    weights = EnergySpeedGovernor.mixing_weights(28.0)
    assert all(0.0 <= value <= 1.0 for value in weights)
    assert sum(weights) == pytest.approx(1.0)

def test_node_step_is_reproducible_and_explicitly_simulated():
    left = ApexTrifoldingNode("alpha", dim=64, seed=7)
    right = ApexTrifoldingNode("alpha", dim=64, seed=7)
    grad = np.linspace(-1, 1, 64, dtype=np.float32)
    out_a, out_b = left.step(grad, 0), right.step(grad, 0)
    np.testing.assert_allclose(left.weights, right.weights)
    assert out_a["commit"] == out_b["commit"]
    assert out_a["mode"] == "single_process_simulation"

def test_node_rejects_invalid_gradient():
    node = ApexTrifoldingNode("alpha", dim=8)
    with pytest.raises(ValueError):
        node.step(np.ones(7), 0)
