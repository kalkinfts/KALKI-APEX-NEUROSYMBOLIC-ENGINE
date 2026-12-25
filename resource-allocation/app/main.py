from __future__ import annotations

import hmac
import os
from contextlib import asynccontextmanager
from typing import Annotated

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.middleware.cors import CORSMiddleware

from app.csv_import import request_from_csv
from app.schemas import AllocationRequest, AllocationResult
from app.solver import solve_allocation
from app.storage import AllocationStore


@asynccontextmanager
async def lifespan(app: FastAPI):
    database_url = os.getenv("DATABASE_URL")
    production = os.getenv("APP_ENV", "development").lower() == "production"
    if production and not os.getenv("ALLOCATION_API_KEY"):
        raise RuntimeError("ALLOCATION_API_KEY is required in production")
    if production and not database_url:
        raise RuntimeError("DATABASE_URL is required in production")
    app.state.store = AllocationStore(database_url) if database_url else None
    if app.state.store:
        await app.state.store.open()
    try:
        yield
    finally:
        if app.state.store:
            await app.state.store.close()


app = FastAPI(title="KALKI Freight Resource Allocation Engine", version="0.1.0", lifespan=lifespan)

origins = [x.strip() for x in os.getenv("CORS_ALLOWED_ORIGINS", "").split(",") if x.strip()]
if origins:
    app.add_middleware(CORSMiddleware, allow_origins=origins, allow_methods=["GET", "POST"],
                       allow_headers=["Content-Type", "X-API-Key"], allow_credentials=False)


async def authorize(x_api_key: Annotated[str | None, Header()] = None) -> None:
    expected = os.getenv("ALLOCATION_API_KEY")
    if not expected:
        if os.getenv("APP_ENV", "development").lower() == "production":
            raise HTTPException(status_code=503, detail="API authentication is not configured")
        return
    if not x_api_key or not hmac.compare_digest(x_api_key, expected):
        raise HTTPException(status_code=401, detail="invalid API key")


@app.get("/health")
async def health(request: Request) -> dict[str, str]:
    return {"status": "ok", "storage": "postgresql" if request.app.state.store else "ephemeral"}


@app.post("/v1/allocations/optimize", response_model=AllocationResult)
async def optimize(payload: AllocationRequest, request: Request,
                   _: Annotated[None, Depends(authorize)]) -> AllocationResult:
    try:
        result = await run_in_threadpool(solve_allocation, payload)
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail="optimization solver unavailable") from exc
    if request.app.state.store:
        try:
            await request.app.state.store.save(payload, result)
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
    return result


@app.post("/v1/allocations/optimize-csv", response_model=AllocationResult)
async def optimize_csv(request: Request, request_id: str, currency: str, unit: str,
                       nodes_csv: str, edges_csv: str,
                       _: Annotated[None, Depends(authorize)]) -> AllocationResult:
    try:
        payload = request_from_csv(request_id=request_id, currency=currency, unit=unit,
                                   nodes_csv=nodes_csv, edges_csv=edges_csv)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return await optimize(payload, request, None)
