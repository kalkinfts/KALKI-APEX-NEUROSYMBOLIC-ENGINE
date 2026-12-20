# KALKI Ingress Plane v1

This service is a bounded, single-node vertical slice for authenticated webhook admission, durable PostgreSQL inbox/outbox storage, NATS JetStream delivery, and host-side gVisor execution.

## State guarantees

- The HTTP handler verifies HMAC-SHA256 over timestamp.tenant.idempotency-key.raw-body, rejects timestamps outside five minutes, and caps request bodies at 1 MiB.
- The PostgreSQL event row and outbox row are committed in one transaction before HTTP 202 is returned.
- A unique constraint on (tenant,idempotency_key) makes concurrent retries converge to one durable event.
- The outbox publisher uses Nats-Msg-Id for broker-side deduplication. A crash after publish but before the database update can cause a later republish; consumers must remain idempotent.
- The JetStream consumer is durable, pull-based, bounded to 16 fetched messages and 64 pending acknowledgements.
- PostgreSQL admission is capped at 10,000 unpublished outbox events. Capacity is reserved in the same transaction as the inbox/outbox insert and released only after broker publication is committed. Saturation returns HTTP 503 with Retry-After; the NATS stream independently caps stored data at 10 GiB.
- The connector receives one read-only input file and one per-job writable output directory. Its OCI spec disables network namespace connectivity, removes Linux capabilities, sets a non-root UID, and applies CPU, memory, PID, file-size, and file-descriptor limits.
- A failed sandbox execution is retried by JetStream up to five deliveries. Execution is at least once, not exactly once. The connector must be deterministic and side-effect-free; external network access is not provided.

## Required connector image contract

The administrator must provision KALKI_ROOTFS as an immutable, root-owned root filesystem containing:

- /usr/local/bin/kalki-connector — reviewed executable; it must accept --input PATH --output PATH.
- /run/kalki/input.json — existing mount target.
- /run/kalki/out/ — existing mount target directory.

The connector reads JSON from the input path and writes a JSON result no larger than 1 MiB to the output path. The runtime does not execute webhook-provided commands. Rootfs provenance, connector signatures, and image build reproducibility must be verified by the deployment pipeline before installation.

## Local infrastructure

    cd lattice-fabric/infra
    cp ../.env.example .env
    # Set POSTGRES_PASSWORD and WEBHOOK_HMAC_SECRET in .env.
    docker compose --env-file .env up -d postgres nats

Build and install the service binary:

    cd lattice-fabric/services/ingress-plane
    go test ./...
    go build -trimpath -ldflags="-s -w" -o /opt/kalki/bin/ingress-plane .

Install the environment file at /etc/kalki/ingress-plane.env with mode 0600. It must include DATABASE_URL, NATS_URL, WEBHOOK_HMAC_SECRET, KALKI_ROOTFS, RUNSC_PATH, RUNSC_STATE_ROOT, and JOB_ROOT. Install infra/kalki-ingress-plane.service into /etc/systemd/system/, then:

    sudo systemctl daemon-reload
    sudo systemctl enable --now kalki-ingress-plane.service
    sudo systemctl status kalki-ingress-plane.service

## Signed request

The signature is lowercase hexadecimal HMAC-SHA256 of the UTF-8 concatenation below, with the exact raw request body appended after the final period:

    unix_timestamp.tenant.idempotency_key.raw_body

Required headers: X-Kalki-Tenant, Idempotency-Key, X-Kalki-Timestamp, and X-Kalki-Signature.

## Known v1 limits

- One NATS replica and one PostgreSQL instance; no cross-region quorum or HA.
- One worker loop per process; no horizontal scaling validation.
- No DLQ workflow or operator replay UI yet. Messages reaching the JetStream delivery ceiling are retained for operator inspection.
- No multi-tenant key registry or key rotation API; this v1 uses one shared HMAC secret.
- No TLS termination in this binary. Put it behind a TLS reverse proxy before exposing it beyond loopback.
- CI runs a real PostgreSQL + NATS JetStream integration test for signed admission, duplicate idempotency, outbox publication, durable consumption, completion, and capacity backpressure. A fake runsc executable verifies the generated OCI isolation policy; CI does not execute a real gVisor kernel or connector rootfs.
- No 1M-concurrency, zero-loss-under-disk-failure, cross-region HA, or production SLA claim. Benchmark on the target hardware before changing limits.

## Load test

After deploying the service and configuring a valid connector rootfs, run the authenticated load generator from this module:

    go run ./cmd/bench -url http://127.0.0.1:8080/v1/events -secret "$WEBHOOK_HMAC_SECRET" -requests 10000 -concurrency 32 -body-bytes 256

The command reports accepted requests, failures, achieved requests/second, and p50/p95/p99 HTTP latency. It is an open-loop-free concurrency test (fixed worker count), not a million-connection benchmark. Run it on the actual target host, preserve the exact hardware/kernel/NATS/PostgreSQL/gVisor versions, and collect CPU, memory, disk latency, queue depth, and redelivery metrics. Increase concurrency only after the previous run shows stable p99 latency and bounded backlog.
