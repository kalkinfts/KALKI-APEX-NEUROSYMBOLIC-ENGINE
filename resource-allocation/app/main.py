from __future__ import annotations

import hmac
import os
from contextlib import asynccontextmanager
from typing import Annotated

from fastapi import Depends, FastAPI, File, Form, Header, HTTPException, Request, UploadFile
from fastapi.concurrency import run_in_threadpool
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from app.csv_import import request_from_csv
from app.schemas import AllocationRequest, AllocationResult
from app.solver import solve_allocation
from app.storage import AllocationStore

MAX_CSV_BYTES = 5 * 1024 * 1024

@asynccontextmanager
async def lifespan(app: FastAPI):
    database_url = os.getenv('DATABASE_URL')
    production = os.getenv('APP_ENV', 'development').lower() == 'production'
    if production and not os.getenv('ALLOCATION_API_KEY'):
        raise RuntimeError('ALLOCATION_API_KEY is required in production')
    if production and not database_url:
        raise RuntimeError('DATABASE_URL is required in production')
    app.state.store = AllocationStore(database_url) if database_url else None
    if app.state.store:
        await app.state.store.open()
    try:
        yield
    finally:
        if app.state.store:
            await app.state.store.close()

app = FastAPI(title='KALKI Freight Resource Allocation Engine', version='0.1.0', lifespan=lifespan)
app.state.store = None
origins = [x.strip() for x in os.getenv('CORS_ALLOWED_ORIGINS', '').split(',') if x.strip()]
if origins:
    app.add_middleware(CORSMiddleware, allow_origins=origins, allow_methods=['GET', 'POST'],
                       allow_headers=['Content-Type', 'X-API-Key'], allow_credentials=False)

async def authorize(x_api_key: Annotated[str | None, Header()] = None) -> None:
    expected = os.getenv('ALLOCATION_API_KEY')
    if not expected:
        if os.getenv('APP_ENV', 'development').lower() == 'production':
            raise HTTPException(status_code=503, detail='API authentication is not configured')
        return
    if not x_api_key or not hmac.compare_digest(x_api_key, expected):
        raise HTTPException(status_code=401, detail='invalid API key')

@app.get('/health')
async def health(request: Request) -> dict[str, str]:
    return {'status': 'ok', 'storage': 'postgresql' if request.app.state.store else 'ephemeral'}

@app.get('/ready')
async def ready(request: Request) -> dict[str, str]:
    store = request.app.state.store
    if store:
        try:
            await store.ping()
        except Exception as exc:
            raise HTTPException(status_code=503, detail='database is not ready') from exc
    return {'status': 'ready', 'storage': 'postgresql' if store else 'ephemeral'}


@app.post('/v1/allocations/optimize', response_model=AllocationResult)
async def optimize(payload: AllocationRequest, request: Request,
                   _: Annotated[None, Depends(authorize)]) -> AllocationResult:
    try:
        result = await run_in_threadpool(solve_allocation, payload)
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail='optimization solver unavailable') from exc
    if request.app.state.store:
        try:
            stored = await request.app.state.store.save(payload, result)
            return AllocationResult.model_validate(stored)
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
    return result

@app.post('/v1/allocations/optimize-csv', response_model=AllocationResult)
async def optimize_csv(request: Request, request_id: Annotated[str, Form()],
                       currency: Annotated[str, Form()], unit: Annotated[str, Form()],
                       nodes_file: Annotated[UploadFile, File()],
                       edges_file: Annotated[UploadFile, File()],
                       _: Annotated[None, Depends(authorize)]) -> AllocationResult:
    nodes_raw = await nodes_file.read(MAX_CSV_BYTES + 1)
    edges_raw = await edges_file.read(MAX_CSV_BYTES + 1)
    if len(nodes_raw) > MAX_CSV_BYTES or len(edges_raw) > MAX_CSV_BYTES:
        raise HTTPException(status_code=413, detail='each CSV file must be 5 MiB or smaller')
    try:
        payload = request_from_csv(request_id=request_id, currency=currency, unit=unit,
                                   nodes_csv=nodes_raw.decode('utf-8-sig'),
                                   edges_csv=edges_raw.decode('utf-8-sig'))
    except (ValueError, UnicodeDecodeError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return await optimize(payload, request, None)


app.mount('/', StaticFiles(directory='web', html=True), name='web')
