import pytest

from apex_spec.aether_forge.dcd import ExtentPool


def test_extent_leases_are_deterministic_and_transfer_invalidates_old_lease():
    pool = ExtentPool(1024, 256)
    first = pool.allocate("node-a", 2)
    assert [lease.extent_id for lease in first] == [0, 1]
    moved = pool.transfer(first[0], "node-b")
    assert moved.generation > first[0].generation
    with pytest.raises(ValueError, match="stale"):
        pool.release(first[0])
    pool.release(moved)
    assert pool.allocated_extents == 1


def test_capacity_failure_does_not_partially_allocate():
    pool = ExtentPool(512, 256)
    with pytest.raises(MemoryError):
        pool.allocate("node-a", 3)
    assert pool.allocated_extents == 0


@pytest.mark.parametrize("total,extent", [(0, 1), (10, 0), (1000, 256), (True, 1)])
def test_invalid_extent_geometry_is_rejected(total, extent):
    with pytest.raises(ValueError):
        ExtentPool(total, extent)
