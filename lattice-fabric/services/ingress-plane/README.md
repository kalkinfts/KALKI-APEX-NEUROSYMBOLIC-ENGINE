# KALKI Ingress Plane v2

This service is the HTTP admission and JetStream worker entry point for the canonical KALKI Execution Fabric ledger. It does not create a parallel database schema.

## Canonical state and safety model

- The HTTP handler verifies HMAC-SHA256 over timestamp, tenant UUID, idempotency key, and exact raw request body. Timestamps outside five minutes and non-canonical Unix timestamp strings are rejected.
- The ingress handler rejects invalid UTF-8, duplicate JSON object keys, and nesting deeper than 128 levels. It emits the pinned KALKI Event Envelope v1.0.0: exact UTF-8 payload bytes (outer whitespace trimmed, internal bytes preserved), SHA-256 over those exact payload bytes, stable event UUID, producer/event type, tenant-scoped idempotency key, and a second host-generated HMAC signature over the envelope identity and payload digest. The transactional outbox stores the complete signed envelope as BYTEA so PostgreSQL JSONB cannot rewrite signed payload bytes. The worker verifies the envelope signature, schema identity, JetStream tenant subject, event UUID, exact payload digest, and semantic equality with the PostgreSQL JSONB payload before it can claim execution.
- Tenant identifiers must be UUIDs; idempotency keys must be 16-200 characters. Payloads are JSON objects. Raw bodies are capped below 1 MiB to leave room for the NATS event envelope.
- \`admit_and_stage()\` atomically inserts the tenant-scoped idempotency row, reserves \`ceil(1.2 × resource_units)\`, and writes the transactional outbox. Duplicate keys with the same payload are no-ops; a different payload returns HTTP 409.
- \`resource_units\` defaults to 1 and is bounded to 1,000,000. It is a trusted producer cost declaration in this v1; production deployments must derive or validate it from a server-side operation policy rather than trusting arbitrary callers.
- Operators provision 64 capacity shards per tenant in \`tenant_capacity_shards\`. Capacity is a finite resource budget: settlement consumes actual resource units, releases the unused 20% reservation margin, and never automatically replenishes the budget.
- The outbox publishes to the canonical \`AI_EGRESS_SUBSTRATE\` stream using the deterministic event UUID as \`Nats-Msg-Id\`. The production stream profile uses three replicas; one-replica bootstrap is permitted only when \`KALKI_ALLOW_DEV_STREAM_BOOTSTRAP=true\` is explicitly set for local/CI (that flag also changes the default expected replica count to one). Production startup otherwise requires three replicas.
- Durable consumer: \`AI_WEBHOOK_INBOUND_V1\`, filter \`webhooks.inbound.>\`, explicit ACK, 60-second ACK wait, max eight deliveries, 64 pending acknowledgements. The worker processes at most 16 messages concurrently.
- The result is committed through \`settle_execution()\` before JetStream ACK. A redelivery after result commit skips sandbox execution and only retries ACK bookkeeping. \`mark_consumer_acked()\` records the broker ACK after it succeeds.
- After the delivery ceiling, the ledger becomes \`FAILED\` and the resource reservation is deliberately retained for manual reconciliation. It is not automatically released because an external side effect may have happened before the worker lost its result/ACK path.
- NATS deduplication is bounded by its duplicate window. For mutating HTTPS calls, `fetch_client.py` forwards the signed execution idempotency key as the upstream `Idempotency-Key` header unless the connector supplied one. This only prevents duplicate external effects when the destination API honors that header. A crash after a remote side effect but before local result commit remains at-least-once for arbitrary websites and APIs; the fabric cannot promise exactly-once remote side effects without destination cooperation.

## Apply the canonical database migration

The service no longer auto-applies schema. Apply the one canonical migration before starting it:

\`\`\`sh
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f lattice-fabric/db/migrations/0001_execution_ledger.sql
\`\`\`

Provision capacity for a tenant. This example assigns 1,000 resource units to each of its 64 shards (64,000 total units):

\`\`\`sql
INSERT INTO tenant_capacity_shards (tenant_id, shard_no, capacity_units)
SELECT '11111111-1111-4111-8111-111111111111'::uuid, shard_no, 1000
FROM generate_series(0, 63) AS shard_no;
\`\`\`

Choose capacity from a real resource budget. \`settled_units\` are cumulative and are not reset automatically. Any replenishment must be an explicit, audited operator action.

## Connector image contract

The administrator must provision \`KALKI_ROOTFS\` as an immutable, root-owned root filesystem containing:

- \`/usr/local/bin/kalki-connector\` — reviewed executable; it must accept \`--input PATH --output PATH\`.
- \`/run/kalki/input.json\` — existing mount target.
- \`/run/kalki/out/\` — existing mount target directory.

The connector reads JSON from the input path and writes a JSON result no larger than 1 MiB to the output path. The runtime does not execute webhook-provided commands. Rootfs provenance, connector signatures, and image build reproducibility must be verified by the deployment pipeline before installation.

The current worker path now creates a per-job network namespace, attaches it through the reviewed bridge+loopback CNI conflist, places that namespace in the OCI spec, mints a short-lived Ed25519 token on the host for the exact HTTPS hostname/method, and injects only that scoped token plus the Envoy listener address into the worker environment. The included \`fetch_client.py\` sends one absolute-form HTTPS request per call; CONNECT is denied so each request is individually authorized and rate-limited. CI validates the Go build, token-signing code, Envoy/OPA policy, CNI configuration and firewall syntax. A real runsc+CNI+Envoy end-to-end execution on the target Debian 13 host is still outstanding; this is integrated code, not a live deployment claim.

## Governed sandbox egress deployment

Install the reviewed CNI conflist at `/etc/cni/net.d/10-kalki-egress.conflist`, the CNI bridge/loopback/host-local binaries under `/opt/cni/bin`, and the `ip` binary at `/usr/sbin/ip`. Install the Ed25519 private key as `/etc/kalki/egress/egress-signing-private.pem` with owner root and mode 0600; install the matching public JWK in OPA. Install the Envoy resolver file at `/etc/kalki-envoy/resolv.conf` and the Envoy configuration at `/etc/kalki/envoy.yaml`. The ingress service requires `kalki-egress-bridge.service` and `kalki-envoy.service`; those units must be enabled and healthy before workers start.

The CNI pool is one IPv4 /24 with 241 usable sandbox addresses. The worker currently fetches at most 16 jobs concurrently and the JetStream durable has 64 max pending acknowledgements. These are deliberate initial bounds, not a 1M-concurrent-sandbox design. A stream cap of 1.2M messages is a bounded backlog, not proof of 1M requests/second.

## Local infrastructure and CI

Start PostgreSQL and NATS JetStream, apply the canonical migration, and configure the explicit one-replica development bootstrap:

\`\`\`sh
cd lattice-fabric/infra
cp ../.env.example .env
# Set POSTGRES_PASSWORD and WEBHOOK_HMAC_SECRET in .env.
docker compose --env-file .env up -d postgres nats

cd ../services/ingress-plane
export KALKI_ALLOW_DEV_STREAM_BOOTSTRAP=true
export NATS_EXPECTED_REPLICAS=1
go test ./...
go build -trimpath -ldflags="-s -w" -o /opt/kalki/bin/ingress-plane .
\`\`\`

Install the environment file at \`/etc/kalki/ingress-plane.env\` with mode 0600. It must include \`DATABASE_URL\`, \`NATS_URL\`, \`WEBHOOK_HMAC_SECRET\`, \`KALKI_ROOTFS\`, \`RUNSC_PATH\`, \`RUNSC_STATE_ROOT\`, and \`JOB_ROOT\`. Do not set development stream bootstrap on production nodes; provision the three-replica stream from \`lattice-fabric/infra/nats/egress-stream.json\`.

## Signed request

The signature is lowercase hexadecimal HMAC-SHA256 of the UTF-8 concatenation below, with the exact raw request body appended after the final period:

\`\`\`
unix_timestamp.tenant_uuid.idempotency_key.raw_body
\`\`\`

Required headers: \`X-Kalki-Tenant\`, \`Idempotency-Key\`, \`X-Kalki-Timestamp\`, and \`X-Kalki-Signature\`.

## Known limits

- The ingress service and its current integration test are single-host validated; no cross-region PostgreSQL HA or NATS quorum failure drill is claimed.
- The TLA+ model proves finite-state safety properties for weighted reservations, replay, idempotent effect recording, and modeled partitions; it does not prove code refinement, remote API exactly-once semantics, liveness, or production throughput.
- The current service uses one shared HMAC secret; no per-tenant key registry or rotation API exists.
- No TLS termination in this binary. Put it behind a TLS reverse proxy before exposing it beyond loopback.
- CNI, Envoy and scoped token wiring is implemented but still requires a Debian 13 target-host integration test; the repository CI uses mocked CNI plugins and cannot prove real kernel namespace, bridge, gVisor or firewall behavior.
- No 1M-concurrency, zero-loss-under-disk-failure, cross-region HA, or production SLA claim. Benchmark on target hardware before changing limits.

## Load test

After applying the canonical migration and provisioning sufficient tenant capacity, run:

\`\`\`sh
go run ./cmd/bench -url http://127.0.0.1:8080/v1/events \\
  -secret "$WEBHOOK_HMAC_SECRET" \\
  -tenant "11111111-1111-4111-8111-111111111111" \\
  -requests 10000 -concurrency 32 -body-bytes 256
\`\`\`

The command reports accepted requests, failures, achieved requests/second, and p50/p95/p99 HTTP latency. It is a fixed-worker concurrency test, not a million-connection benchmark. Run it on the actual target host, preserve the exact hardware/kernel/NATS/PostgreSQL/gVisor versions, and collect CPU, memory, disk latency, queue depth, and redelivery metrics. Increase concurrency only after the previous run shows stable p99 latency and bounded backlog.
