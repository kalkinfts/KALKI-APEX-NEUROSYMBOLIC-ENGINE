import asyncio
import os
from pathlib import Path

import psycopg
import pytest

from app.schemas import AllocationRequest, EdgeInput, NodeInput
from app.solver import solve_allocation
from app.storage import AllocationStore


def test_postgres_store_is_idempotent_and_rejects_payload_reuse():
    database_url = os.getenv("TEST_DATABASE_URL")
    if not database_url:
        pytest.skip("TEST_DATABASE_URL is not configured")

    migration = Path("migrations/001_resource_allocation_runs.sql").read_text()
    with psycopg.connect(database_url, autocommit=True) as connection:
        for statement in migration.split(";"):
            if statement.strip():
                connection.execute(statement)

    payload = AllocationRequest(
        request_id="storage-test-001",
        currency="USD",
        unit="pallet",
        nodes=[NodeInput(node_id="origin", balance=5), NodeInput(node_id="store", balance=-5)],
        edges=[EdgeInput(edge_id="lane", source="origin", target="store", capacity=5, unit_cost=2)],
    )
    result = solve_allocation(payload)
    altered = AllocationRequest.model_validate({**payload.model_dump(), "unit": "crate"})

    async def exercise():
        store = AllocationStore(database_url)
        await store.open()
        try:
            first = await store.save(payload, result)
            second = await store.save(payload, result)
            assert first == second
            with pytest.raises(ValueError, match="different payload"):
                await store.save(altered, solve_allocation(altered))
        finally:
            await store.close()

    asyncio.run(exercise())
