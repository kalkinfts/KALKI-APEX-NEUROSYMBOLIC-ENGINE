"""Integration tests for the optional PyO3 extension built by maturin."""
import pytest

native = pytest.importorskip("apex_spec.aether_forge.aether_core")


def _guest() -> bytes:
    # Minimal module: one page of memory and a deterministic converge export.
    return bytes.fromhex(
        "0061736d01000000"
        "0105016000017f"
        "03020100"
        "0503010001"
        "071502066d656d6f7279020008636f6e76657267650000"
        "0a0601040041000b"
    )


def test_native_wasm_execution_returns_stable_golden_state():
    first = native.execute_wasm(_guest(), 100_000, 65_536)
    second = native.execute_wasm(_guest(), 100_000, 65_536)
    assert first == second
    assert first["exit_code"] == 0
    assert first["memory_bytes"] == 65_536
    assert len(first["state_hash"]) == 64


def test_native_gate_rejects_imports():
    # A module importing an env function must be rejected before instantiation.
    imported = bytes.fromhex(
        "0061736d01000000"
        "0105016000017f"
        "02080103656e7601660000"
        "03020100"
        "0503010001"
        "071502066d656d6f7279020008636f6e76657267650000"
        "0a0601040041000b"
    )
    with pytest.raises(ValueError, match="policy"):
        native.execute_wasm(imported, 100_000, 65_536)


def test_native_dcd_pool_enforces_generation_checked_leases():
    pool = native.DcdExtentPool(1024, 256)
    lease = pool.allocate("node-a", 2)[0]
    moved = pool.transfer(*lease, "node-b")
    assert moved[0] == lease[0]
    assert moved[2] > lease[2]
    with pytest.raises(ValueError, match="failure"):
        pool.release(*lease)
    pool.release(*moved)
    assert pool.allocated_extents == 1
