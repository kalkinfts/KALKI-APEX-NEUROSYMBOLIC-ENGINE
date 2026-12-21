# Governed outbound egress

## Security contract

- Envoy binds to \`127.0.0.1:10000\`; do not expose it publicly.
- Every request passes mandatory external authorization (\`127.0.0.1:8081\`). Authz validates credentials, derives tenant identity, canonicalizes the destination, checks the explicit hostname allowlist, validates method/path, and replaces client-supplied identity headers with trusted \`x-kalki-tenant\` and \`x-kalki-destination\` headers.
- Every request passes mandatory global rate limiting (\`127.0.0.1:8082\`). Failure is closed. Descriptors are tenant + canonical destination.
- The request buffer caps bodies at 1 MiB. The dynamic DNS cache is capped at 256 hosts and 128 pending resolutions; upstream concurrency is bounded by cluster circuit breakers.
- Envoy originates TLS using the system CA bundle and validates upstream certificates/SANs. No upstream retry is configured: replaying an AI POST or scraper action can duplicate side effects.
- The sample descriptor policy is 60 requests/minute per tenant/destination pair. Production quotas must come from the tenant policy store and include request, byte, concurrency, and daily-cost budgets.
- Scraping workers must honor site terms, robots directives where applicable, published API limits, \`Retry-After\`, and applicable law. Do not bypass access controls or anti-bot controls.

## Mandatory network isolation

Envoy's dynamic forward proxy can become a confused deputy if untrusted clients control destinations. Envoy explicitly warns about localhost, link-local, cloud metadata, private networks, and DNS answers that resolve into those ranges. The firewall file is therefore part of the security boundary, not an optional optimization.

Run Envoy, authz, and rate-limit services inside a dedicated \`kalki-egress\` network namespace. Apply \`nftables-egress.nft\` inside that namespace before starting any service:

\`\`\`sh
sudo ip netns add kalki-egress
sudo ip netns exec kalki-egress nft -f lattice-fabric/infra/egress/nftables-egress.nft
\`\`\`

The file permits loopback service calls, DNS only to Cloudflare's public IPv4 resolvers (1.1.1.1 and 1.0.0.1), and outbound TCP/443 to public IPv4 addresses. It drops IPv4 private/reserved/link-local/metadata ranges and all non-loopback IPv6. Change the resolver set deliberately if your environment uses a different trusted resolver.

Do not apply this ruleset in the host's main network namespace. Configure worker access to Envoy through an explicit namespace/veth design; do not publish the listener. All local authz/rate-limit services must be in the same namespace or the loopback policy must be deliberately redesigned and reviewed.

The firewall is defense-in-depth, not a replacement for the hostname allowlist. Authz must reject unapproved domains, IP-literal destinations, unexpected ports, malformed/IDNA-confusable names, and redirects outside policy. Re-authorize redirect destinations or disable automatic redirects in workers. Monitor firewall counters and test DNS rebinding.

## Required services

| Listener | Purpose |
|---|---|
| 127.0.0.1:8081 | HTTP external authorization |
| 127.0.0.1:8082 | gRPC rate-limit service |
| 127.0.0.1:10000 | Envoy egress |
| 127.0.0.1:9901 | Envoy admin; loopback only |

Authz and rate-limit services are integration contracts, not included implementations. Do not expose this as a production egress control plane until both services are implemented and failure-tested.

## Request contract

Workers send the intended destination in \`:authority\`, a tenant credential, and a request ID. Authz derives the tenant and canonical destination and injects trusted headers. The rate-limit service evaluates \`(tenant, destination)\`. Envoy's dynamic forward proxy resolves and connects to the authorized destination over validated TLS.

## Validation

Validate against the pinned Envoy image:

\`\`\`sh
envoy --mode validate -c lattice-fabric/infra/egress/envoy.yaml
\`\`\`

Integration tests must cover authz deny, unknown hostname deny, private-IP/DNS-rebinding deny, rate-limit exceed, rate-limit service outage, authz outage, TLS hostname mismatch, oversized body, upstream timeout, redirect to a disallowed host, and \`Retry-After\` handling.


## gVisor bridge integration

The sandbox-facing listener is bound to 10.203.0.1:15001 on the dedicated CNI bridge, not loopback. OCI workers use HTTP_PROXY and HTTPS_PROXY pointing to this address. HTTPS CONNECT is routed to a separate raw dynamic-forward-proxy cluster; ordinary absolute-form HTTP requests use the TLS-validating upstream cluster.

The host nftables policy must allow the sandbox bridge only to this listener and block sandbox forwarding to every other host/network destination. The Envoy process runs under the dedicated kalki-envoy UID; host output rules deny private, reserved, loopback, link-local, and metadata ranges after DNS resolution. The ext_authz service must still validate the canonical hostname and explicit allowlist; firewall rules are independent defense in depth.

The ext_authz and gRPC rate-limit services are hard dependencies. They are not implemented by this YAML file. Do not enable the listener until those services and the dedicated network policy have passed integration tests.
