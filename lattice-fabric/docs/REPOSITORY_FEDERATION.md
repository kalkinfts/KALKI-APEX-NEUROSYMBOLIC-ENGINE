# KALKI repository federation contract

## Canonical control boundary

The canonical event contract and provenance rules live in \`kalkinfts/KALKI-SOVEREIGN-EXECUTION-FABRIC\`. The reference execution control plane lives in \`kalkinfts/KALKI-APEX-NEUROSYMBOLIC-ENGINE\`.

Every repository pins the same immutable contract version, canonical contract commit, canonical schema commit, and schema SHA-256. Each repository runs its own \`KALKI Contract Conformance\` workflow on push and pull request. A repository cannot silently change the event schema or canonical pin without failing its own gate.

## Repository responsibilities

| Repository | Responsibility | Integration boundary |
|---|---|---|
| \`KALKI-SOVEREIGN-EXECUTION-FABRIC\` | Canonical contract, policy, governance, memory | Owns event schema, version and provenance |
| \`KALKI-APEX-NEUROSYMBOLIC-ENGINE\` | Reference control plane and formal execution model | PostgreSQL admission/outbox, NATS, Envoy/OPA/Valkey, gVisor, XDP, TLA+, OpenTofu |
| \`Infinity-Core-OS\` | Local-first runtime, model routing and scheduling | Uses signed event envelope and scoped execution receipts |
| \`Infinity-Core\` | Operator console, workflows and approvals | Reads policy status and receipts; human approval stays explicit |
| \`Aethelgard-Mesh\` | Signed execution evidence and audit chain | Verifies signed manifests and execution receipts |
| \`UQOS-Security-Plugin\` | Authorized defensive security adapter | Requires scoped capability grants and auditable execution |
| \`INFINITY-MEMORY\` | Append-only project memory and provenance | Stores verified change records and their source digests |
| \`Infinity-APK2\` | Mobile client and offline queue | Submits through the public API; never holds provider signing keys |
| \`InfinityAPK-\` | Bootstrap repository | Contract-pinned only; no runtime integration until scope is approved |

## Event path

1. A producer creates a versioned event envelope with tenant, producer, event type, idempotency key, payload digest and authentication metadata.
2. The APEX ingress plane verifies the request signature and timestamp, validates the payload and atomically writes the inbox, capacity reservation and outbox record in PostgreSQL.
3. The outbox publisher sends the event to NATS JetStream with a stable message ID. Admission remains durable if publication is temporarily unavailable.
4. The worker claims a bounded lease and executes only in a gVisor OCI sandbox. The sandbox has no direct Internet route.
5. Every outbound HTTPS request uses the per-request egress client. Envoy asks OPA to validate the short-lived Ed25519 host/method/tenant token, then the distributed rate-limit service checks tenant, destination and global destination quotas before TLS-originating to the public host.
6. The worker persists the result and releases its reservation transactionally before acknowledging JetStream. External side effects must be idempotent at their own destination; broker deduplication alone is not exactly-once execution.
7. Aethelgard verifies the signed receipt, INFINITY-MEMORY stores provenance, Infinity-Core presents status/approval, and Infinity-Core-OS or Infinity-APK2 consumes only the capability-scoped APIs.

## Mandatory invariants

- One canonical schema digest across every repository.
- Tenant-scoped idempotency; a reused key with a different payload is a hard conflict.
- Capacity reservation is computed with exact integer arithmetic: \`ceil(6 * resource_units / 5)\`.
- No event is acknowledged before its durable result is committed.
- No sandbox receives cloud-provider credentials, NATS credentials, signing keys or direct network access.
- All egress is deny-by-default, host/method/port scoped, DNS-rebinding hardened, and rate-limited per request.
- No repo may claim exactly-once arbitrary external effects, zero loss under disk failure, global HA, or million-event throughput without corresponding fault and load evidence.
- Contract schema changes require a new version, a new canonical schema digest, and coordinated updates across every repository.

## Verification status

The seven downstream repositories have local conformance workflows that validate the schema, a valid envelope, malformed-envelope rejection, repository identity, and exact canonical commit/digest pins. Their latest corrected conformance runs are green.

The APEX control-plane workflows separately validate Rust, Solidity, Go ingress, PostgreSQL migration/tests, Envoy, OPA, NATS, OpenTofu, XDP and the finite TLA+ model. CI success is not a substitute for deployment testing on the target Debian host. Multi-cloud BGP advertisement, provider account access, gVisor kernel compatibility, HA, and production load remain separate gates.
