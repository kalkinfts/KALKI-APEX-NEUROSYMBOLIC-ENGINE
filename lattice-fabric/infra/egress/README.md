# Governed outbound egress

## Security contract

- Envoy binds to \`127.0.0.1:10000\`; do not expose it publicly.
- Every request passes through mandatory external authorization (\`127.0.0.1:8081\`). The authz service validates credentials, derives the tenant, validates destination hostname/method/path, and rejects destinations outside an explicit allowlist. It must replace any client-supplied tenant header with a trusted \`x-kalki-tenant\`.
- Every request passes through mandatory global rate limiting (\`127.0.0.1:8082\`). Failure is closed if authz or rate limiting is unavailable.
- Rate-limit descriptors are tenant + destination. The sample is 60 requests/minute per descriptor; production quotas must come from the tenant policy store.
- Dynamic DNS forwarding is not an open proxy: authz is the hostname allowlist boundary. Canonicalize IDNA hostnames, reject IP-literal destinations unless explicitly allowed, block private/link-local/loopback/reserved ranges after DNS resolution, and defend against DNS rebinding by validating the resolved address at connection time.
- Keep API keys in the calling worker's secret store; never log authorization headers or request bodies.
- Envoy originates TLS and validates upstream certificates. The worker-to-Envoy hop is loopback HTTP only.
- Enforce per-tenant request, byte, concurrency, and daily-cost budgets in policy services. The example descriptor is only a request-rate cap, not a spend cap.
- Scraping workers must honor site terms, robots directives where applicable, published API limits, \`Retry-After\`, and applicable law. Do not bypass access controls or anti-bot controls.

## Required services

| Listener | Purpose |
|---|---|
| 127.0.0.1:8081 | HTTP external authorization |
| 127.0.0.1:8082 | gRPC rate-limit service |
| 127.0.0.1:10000 | Envoy egress |
| 127.0.0.1:9901 | Envoy admin; loopback only |

The authorization and rate-limit services are integration contracts, not included implementations. Do not deploy this as a production egress control plane until both services are implemented and failure-tested.

## Request contract

Workers send the intended destination in \`:authority\`, a tenant credential, and a request ID. Authz derives the tenant and injects its trusted header. The rate-limit service evaluates \`(tenant, destination)\`. Envoy's dynamic forward proxy resolves and connects to the authorized destination over validated TLS.

## Validation

Validate against the exact pinned Envoy image before deployment:

\`\`\`sh
envoy --mode validate -c lattice-fabric/infra/egress/envoy.yaml
\`\`\`

Integration tests must cover authz deny, unknown hostname deny, private-IP/DNS-rebinding deny, rate-limit exceed, rate-limit service outage, authz outage, TLS hostname mismatch, upstream timeout, and \`Retry-After\` handling.
