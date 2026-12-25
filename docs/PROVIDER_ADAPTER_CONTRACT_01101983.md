# Provider Adapter Contract — 01101983

## Purpose

Normalize external systems behind stable, testable capabilities without making any provider a privileged source of truth. An adapter is a boundary, not an agent with unrestricted authority.

## Required manifest

Each adapter MUST publish a versioned manifest containing:

- `adapter_id`, `adapter_version`, `protocol_version`.
- Provider and API version.
- Declared capabilities: `read`, `write_draft`, `write_committed`, `subscribe`, `webhook_ingress`, `export`.
- Exact resource scopes and tenant boundary.
- Authentication mechanism and credential reference (never credential bytes).
- Rate limits, pagination model, retryable errors, timeout, and maximum payload.
- Data classification, retention behavior, deletion support, and source provenance.
- Idempotency support and provider-side request key behavior.
- Health check and conformance-suite version.

Unknown capabilities are denied by default.

## Capability interface

Conceptual typed interface:

```text
discover(manifest_scope) -> CapabilityCatalog
read(resource, query, capability) -> ObservationBatch
prepare(action, capability) -> PreparedAction
commit(prepared_action, idempotency_key, approval_receipt) -> ExecutionReceipt
verify(receipt, expected_postconditions) -> VerificationResult
subscribe(subscription_scope, cursor) -> EventStream
revoke(capability_id) -> RevocationReceipt
```

Every request carries realm, principal, capability ID, request ID, expiry, and trace context. Every result carries provider request ID, adapter version, observed time, source identity, and a canonical digest.

## Mandatory invariants

1. **Least privilege:** every call is checked against the capability's exact action, resource, tenant, and expiry.
2. **No ambient authority:** an adapter cannot obtain credentials or scopes from model-generated text.
3. **No secret leakage:** redact credentials and sensitive payload fields from logs, traces, errors, and model context.
4. **Idempotency:** writes require stable idempotency keys; ambiguous retries are reconciled by querying provider state before retrying.
5. **Prepare/commit split:** external or consequential writes expose a preview and require the policy-defined approval receipt.
6. **Postcondition verification:** HTTP success is not equivalent to business completion; verify the resource state.
7. **Replay resistance:** signed webhooks validate signature, timestamp, nonce/event ID, and provider replay policy before enqueueing.
8. **Tenant isolation:** tenant identity is derived from authenticated connector context, never trusted from user-supplied payload fields.
9. **Bounded execution:** payload size, concurrency, retries, timeouts, queue depth, and response size have hard limits.
10. **Fail closed:** missing scopes, unknown schema, invalid signature, expired grant, policy timeout, or unsupported operation deny the action.
11. **Data minimization:** retrieve only required columns/records; honor source retention and deletion policies.
12. **Auditability:** persist request digest, decision, actor, capability, provider receipt, verification evidence, and result event.

## Adapter lifecycle

`UNREGISTERED -> DISCOVERED -> REVIEWED -> ENABLED -> DEGRADED -> REVOKED`

- Registration does not grant access.
- Review verifies manifest, scopes, data handling, and conformance tests.
- Enablement binds a connector credential and policy-approved capability set.
- Degradation trips circuit breakers and prevents retry storms.
- Revocation invalidates active grants and stops queued writes.

## Provider mapping

| Provider | Initial integration boundary | Initial authority |
|---|---|---|
| GitHub | repositories, branches, files, pull requests, workflow evidence | read; branch-scoped PR writes after policy check |
| Supabase | Postgres metadata, migrations, RLS, realtime notifications | read first; schema writes require reviewed migration |
| Render | services, deploy plans, health, logs | inspect first; deploy only after exact-plan approval |
| Tallyfy | process templates, tasks, approvals, status | read first; task mutations require explicit scope |
| CData Connect AI | governed SQL over connected business sources | read-only discovery and queries by default |
| Microsoft Dataverse | tenant-scoped tables, rows, metadata, change tracking | read-only until table/column scopes reviewed |
| Famous.ai | UI/backend integration boundary | no assumed API; enable only after documented supported interface |
| Creator Workspace | asset metadata and production workflow | scoped asset operations only |
| BrandKit | brand assets and guidelines | create drafts; publish only with approval |
| Keyword Tool | keyword suggestions and demand observations | read-only |
| Vibe Coder | project plans and code proposals | propose changes; GitHub CI remains authoritative |
| Argovance Skill OS | reusable skill catalog | execute only versioned skills with declared permissions |

A provider not actually connected or whose API is unavailable remains `UNAVAILABLE`, not silently simulated.

## Conformance suite

Every adapter must pass:

- manifest schema and capability allowlist validation;
- cross-tenant access denial;
- expired/revoked capability denial;
- invalid webhook signature and replay rejection;
- duplicate request idempotency;
- same idempotency key with changed payload conflict;
- timeout and retry budget enforcement;
- rate-limit/backpressure behavior;
- malformed and oversized payload rejection;
- secret redaction in logs;
- postcondition mismatch detection;
- cancellation and revocation while queued;
- provider outage isolation and circuit-breaker recovery.

## Status vocabulary

`PROPOSED`, `DISCOVERED`, `CONNECTED`, `CONFORMANCE_TESTED`, `ENABLED`, `DEGRADED`, `REVOKED`.

Do not call an adapter production-ready merely because OAuth completed or a single API request succeeded.
