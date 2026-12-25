# KALKI Freight Resource Allocation Engine

Bounded single-commodity minimum-cost-flow proposals using Google OR-Tools, FastAPI and PostgreSQL. The service does **not** dispatch shipments, issue purchase orders, move funds or execute ERP actions.

## Model and scope

- Nodes represent depots, ports, warehouses or distribution centres.
- Positive node balance means supply; negative means demand.
- Directed edges represent feasible freight lanes.
- Capacity uses the declared allocation unit; unit cost is an integer in the smallest currency unit per allocation unit.
- One request represents one commodity and one planning period. Multi-commodity flow, time-expanded routing, vehicle scheduling, tariffs, carbon constraints and uncertain demand are not implemented.
- The result is `OPTIMAL` or `INFEASIBLE` and always marked `PROPOSAL_ONLY`. Each result carries a SHA-256 digest of the canonical request payload so downstream evidence can identify the exact optimization input; this digest is an integrity identifier, not a digital signature.

## Local development

Requires Python 3.11+.

```sh
python -m venv .venv
. .venv/bin/activate
pip install -r requirements-dev.txt
ruff check app tests benchmarks
pytest
uvicorn app.main:app --reload
```

Without `DATABASE_URL`, local mode is ephemeral and does not persist results. Production startup requires `DATABASE_URL` and `ALLOCATION_API_KEY`.

## PostgreSQL deployment

```sh
cd resource-allocation
cp .env.example .env
# Generate URL-safe hexadecimal secrets; paste two different values into .env:
openssl rand -hex 32
openssl rand -hex 32
docker compose up --build -d
```

The migration is mounted into PostgreSQL's initialization directory and runs only when the database volume is first created. Existing volumes require applying the SQL migration explicitly with `psql`. The API binds to `127.0.0.1:8000`; put a TLS reverse proxy in front of it and do not expose it directly to the public Internet. Set `CORS_ALLOWED_ORIGINS` to exact trusted origins.

## API

`POST /v1/allocations/optimize` accepts JSON with `request_id`, `currency`, `unit`, `nodes` and `edges`. When configured, send the `X-API-Key` header. Reusing a `request_id` with the same canonical payload is idempotent at the persistence boundary; reusing it with different input returns HTTP 409. PostgreSQL stores both request and proposal.

`POST /v1/allocations/optimize-csv` accepts multipart form fields `request_id`, `currency`, `unit`, `nodes_file` and `edges_file`. Each CSV is limited to 5 MiB. Headers must be exactly `node_id,balance` for nodes and `edge_id,source,target,capacity,unit_cost` for edges.

`GET /health` reports whether PostgreSQL persistence is configured; it is not a readiness check for ERP or freight integrations.

## Safety and operational limits

- No wildcard CORS; production refuses to start without an API key and PostgreSQL URL.
- Schemas reject unknown fields, duplicate IDs, invalid endpoints, self-loops, non-positive capacities, negative costs, non-conserving balances and unsafe aggregate integer bounds.
- Solver work runs in a worker thread and allocation proposals are never automatically executed.
- There is no tenant identity/authorization model yet. Deploy behind an authenticated gateway and isolate tenant data before multi-tenant use.
- Add rate limits, per-tenant quotas, secret rotation, backup/restore drills, metrics, traces, load tests and incident procedures before public production rollout.
- No fixed latency or 100,000-node throughput claim is made. Benchmark representative real graphs on the target CPU and solver build before setting SLOs.
## PWA

The FastAPI service serves an installable browser shell at `/`. The service worker caches only the static shell for offline viewing; optimization requests are never cached and still require the API and its configured authorization. The API key field is held in page memory only and is not written to browser storage. Serve through HTTPS in deployed environments.

## Benchmarking

Run `python benchmarks/benchmark_solver.py --sizes 100 1000 5000` from this directory to measure local solver latency on deterministic sparse star graphs. This is a reproducible smoke benchmark, not a representative freight workload or an SLA guarantee; benchmark real topology, cost distributions and target hardware before making latency claims.
