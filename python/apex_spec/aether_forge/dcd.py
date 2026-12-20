"""Safe software model of Dynamic Capacity Device extent leasing.

This module deliberately does not claim to provision physical CXL DCD memory.
It provides deterministic lease semantics for tests and for a future
libcxl/ndctl-backed adapter.
"""
from __future__ import annotations
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class ExtentLease:
    extent_id: int
    host_id: str
    generation: int


class ExtentPool:
    def __init__(self, total_bytes: int, extent_bytes: int) -> None:
        if (isinstance(total_bytes, bool) or isinstance(extent_bytes, bool)
                or total_bytes <= 0 or extent_bytes <= 0
                or total_bytes % extent_bytes):
            raise ValueError("total_bytes must be positive and divisible by extent_bytes")
        self.extent_bytes = extent_bytes
        self.total_extents = total_bytes // extent_bytes
        self._owners: dict[int, ExtentLease] = {}
        self._generation = 1

    def allocate(self, host_id: str, count: int) -> tuple[ExtentLease, ...]:
        if not isinstance(host_id, str) or not host_id.isascii() or not 1 <= len(host_id) <= 128:
            raise ValueError("host_id must be 1-128 ASCII characters")
        if isinstance(count, bool) or not isinstance(count, int) or count < 0:
            raise ValueError("count must be a non-negative integer")
        free = [i for i in range(self.total_extents) if i not in self._owners][:count]
        if len(free) != count:
            raise MemoryError("CXL DCD extent pool capacity exhausted")
        leases = []
        for extent_id in free:
            lease = ExtentLease(extent_id, host_id, self._generation)
            self._generation += 1
            self._owners[extent_id] = lease
            leases.append(lease)
        return tuple(leases)

    def transfer(self, lease: ExtentLease, new_host: str) -> ExtentLease:
        self._validate_host(new_host)
        if self._owners.get(lease.extent_id) != lease:
            raise ValueError("stale or unauthorized extent lease")
        moved = ExtentLease(lease.extent_id, new_host, self._generation)
        self._generation += 1
        self._owners[lease.extent_id] = moved
        return moved

    def release(self, lease: ExtentLease) -> None:
        if self._owners.get(lease.extent_id) != lease:
            raise ValueError("stale or unauthorized extent lease")
        del self._owners[lease.extent_id]

    @staticmethod
    def _validate_host(host_id: str) -> None:
        if not isinstance(host_id, str) or not host_id.isascii() or not 1 <= len(host_id) <= 128:
            raise ValueError("host_id must be 1-128 ASCII characters")

    @property
    def allocated_extents(self) -> int:
        return len(self._owners)
