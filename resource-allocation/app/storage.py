from __future__ import annotations

import hashlib
import json
from typing import Any

from psycopg.types.json import Jsonb
from psycopg_pool import AsyncConnectionPool

from app.schemas import AllocationRequest, AllocationResult


class AllocationStore:
    def __init__(self, database_url: str):
        self.pool = AsyncConnectionPool(database_url, open=False, min_size=1, max_size=10)

    async def open(self) -> None:
        await self.pool.open()

    async def close(self) -> None:
        await self.pool.close()

    @staticmethod
    def payload_digest(payload: AllocationRequest) -> str:
        canonical = json.dumps(payload.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    async def save(self, payload: AllocationRequest, result: AllocationResult) -> dict[str, Any]:
        digest = self.payload_digest(payload)
        result_json = result.model_dump(mode="json")
        async with self.pool.connection() as connection:
            async with connection.cursor() as cursor:
                await cursor.execute(
                    """INSERT INTO resource_allocation_runs
                    (request_id, payload_sha256, request_payload, result_payload, status)
                    VALUES (%s, %s, %s, %s, %s)
                    ON CONFLICT (request_id) DO NOTHING""",
                    (payload.request_id, digest, Jsonb(payload.model_dump(mode="json")),
                     Jsonb(result_json), result.status),
                )
                await cursor.execute(
                    "SELECT payload_sha256, result_payload FROM resource_allocation_runs WHERE request_id = %s",
                    (payload.request_id,),
                )
                row = await cursor.fetchone()
                if row is None:
                    raise RuntimeError("allocation run was not persisted")
                if row[0] != digest:
                    raise ValueError("request_id already exists with a different payload")
                return row[1]

    async def ping(self) -> None:
        async with self.pool.connection() as connection:
            async with connection.cursor() as cursor:
                await cursor.execute('SELECT 1')
