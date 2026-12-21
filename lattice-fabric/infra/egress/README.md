# KALKI governed outbound HTTPS egress

## Request path

Sandbox worker -> per-request fetch_client.py -> Envoy listener (10.203.0.1:15001) -> OPA-Envoy gRPC authorization -> distributed Envoy Rate Limit Service -> dynamic forward proxy -> TLS-authenticated public HTTPS destination.

The sandbox does not use generic HTTPS_PROXY/CONNECT tunnels. CONNECT is denied because Envoy can only rate-limit tunnel establishment, not each encrypted HTTP request inside a tunnel. The included client sends one absolute-form HTTPS request per transaction, so OPA and the global rate limiter evaluate every API/scrape request individually.

The host control plane uses a dedicated internal Docker network:
- OPA-Envoy: 172.30.250.10:9191
- Envoy Rate Limit Service: 172.30.250.11:8081
- Valkey: 172.30.250.12:6379

The internal Docker network has no published ports or external route. Host nftables permits the kalki-envoy UID to reach only the two exact policy-service IP/port pairs and public DNS resolvers. Valkey is reachable only from the control-plane containers.

## Authorization and credential handling

OPA-Envoy verifies short-lived Ed25519 JWTs supplied in \`X-Kalki-Egress-Token\`. Claims must include:
- \`iss=kalki-execution\` and \`aud=kalki-egress\`
- \`tenant_id\`, \`sub\`, and \`jti\`
- exact DNS hosts (no wildcard or IP literals)
- allowed HTTP methods and HTTPS port 443 only
- \`nbf\` and \`exp\` (token lifetime minted at 30-900 seconds)

The policy rejects missing/invalid tokens, unlisted hosts, IP literals, internal suffixes, unexpected methods/ports, CONNECT, and caller-supplied \`x-kalki-tenant\` identity headers. It injects trusted tenant/destination headers for rate-limit descriptors. The KALKI token header is removed before upstream forwarding. An upstream API's ordinary \`Authorization\` header is preserved and sent only to the exact host authorized by the token. Envoy route cleanup removes the internal policy headers after rate-limit evaluation. OPA decision logging is disabled so bearer tokens are not copied into decision logs.

The repository contains no production private key. The default JWKS has an empty key set, so authorization denies all requests until an operator creates a keypair and installs the public JWK. Keep the private key outside source control and never mount it into a sandbox.

Generate the signing key:
\`\`\`sh
bash lattice-fabric/infra/egress/generate-ed25519-keypair.sh
\`\`\`

Mint a short-lived token for one tenant and one exact host:
\`\`\`sh
python3 lattice-fabric/infra/egress/mint-egress-token.py \\
  --private-key lattice-fabric/infra/egress/secrets/egress-signing-private.pem \\
  --tenant tenant-123 --subject scrape-job-456 \\
  --host api.example.org --method GET --method POST --port 443 --ttl 300
\`\`\`

Inject the token as \`KALKI_EGRESS_TOKEN\` into the worker job. The included Python client reads it from that environment variable and sends it in \`X-Kalki-Egress-Token\`. The public JWK is written to \`opa/data.json\`; restart OPA after changing it. For rotation, publish old and new public JWKs during the overlap window, mint with the new kid, then remove the old JWK after all old tokens expire.

## Per-request fetch client

Use \`fetch_client.py\` from the worker image:
\`\`\`python
from fetch_client import request

status, reason, response_headers, body = request(
    "https://api.example.org/v1/items",
    method="GET",
    headers={"Authorization": "Bearer upstream-api-token"},
)
\`\`\`

The client:
- emits one absolute-form HTTPS request per call (no CONNECT tunnels)
- rejects HTTP, IP literals, internal names, non-443 ports, and unsafe headers
- caps request bodies at 1 MiB and response bodies at 4 MiB by default
- does not follow redirects; inspect each Location and submit a new authorized request
- preserves upstream API Authorization while the KALKI token is stripped by Envoy

The caller must not put upstream secrets on a shell command line. Use the library from worker code and retrieve credentials through the host's approved secret-injection path.

## Distributed rate limits

The pinned Envoy Rate Limit Service uses Valkey as its Redis-compatible counter store. Default limits are:
- 100 requests/second per tenant
- 20 requests/second per tenant + destination
- 200 requests/second globally per destination

These are conservative bootstrap quotas, not benchmark-derived capacity. Tune them by tenant policy and include bytes, concurrent requests, daily spend, and destination-specific contractual limits. RLS failure is closed in Envoy. The Compose RLS image is pinned to the published upstream commit tag `envoyproxy/ratelimit:62db6639`; update it only with a verified published commit tag and passing runtime smoke test. Valkey uses AOF with `appendfsync always` and no-eviction so a successful quota mutation is fsynced before its response and counters are not silently evicted. This is a durability-first setting with a throughput/latency cost. The supplied Compose profile is a single Valkey node, not HA; loss of its persistent volume requires quota-state recovery before reopening egress.

Start the control plane after creating the signing key:
\`\`\`sh
docker compose -f lattice-fabric/infra/egress/compose.yaml up -d
docker compose -f lattice-fabric/infra/egress/compose.yaml ps
\`\`\`

Then enable the bridge/firewall systemd unit and Envoy service. Do not start Envoy until OPA, RLS, Valkey, the CNI bridge, and nftables are healthy.

## Network boundary

Envoy binds only to 10.203.0.1:15001 on the dedicated CNI bridge. The OCI worker receives \`KALKI_EGRESS_PROXY=http://10.203.0.1:15001\`; generic HTTP_PROXY/HTTPS_PROXY variables are intentionally absent. Direct sandbox network forwarding is blocked.

The nftables policy:
- allows sandbox traffic only to the Envoy listener
- drops all sandbox forwarding to other host/network destinations
- blocks private, loopback, link-local, metadata, special-use, and reserved IPv4/IPv6 destinations for the Envoy UID
- allows only exact OPA/RLS control-plane destinations and public DNS from Envoy

The firewall is independent defense in depth against DNS rebinding and metadata SSRF. Do not apply it to a general-purpose host without reviewing bridge/subnet conflicts and existing firewall rules.

## Operational limits

- Envoy request body cap: 1 MiB. The worker egress client independently caps request and response bodies at 1 MiB and timeouts at 30 seconds; the sandbox result file is also capped at 1 MiB.
- Fetch client response cap: 1 MiB by default (hard maximum).
- Dynamic DNS cache: 256 hosts, 128 pending resolutions.
- Upstream connection/pending/request circuit breakers are bounded.
- Upstream TLS uses the system CA bundle and hostname/SAN validation.
- Automatic retries are disabled to avoid replaying side-effecting POSTs.
- Redirects must be submitted as a new request and re-authorized.
- Only public DNS hostnames and HTTPS port 443 are authorized; private and IP-literal targets are denied.
- Workers must honor robots directives where applicable, API terms, published quotas, Retry-After, and applicable law. This is controlled authorized egress, not an access-control bypass.

## Validation

CI validates the Envoy config, OPA Rego policy and decision tests, fetch client unit tests, Compose syntax, rate-limit policy, key/token tools, nftables syntax, NATS config, PostgreSQL migration/test, OpenTofu formatting/validation, and the finite TLA+ model. Target-host tests remain required for the exact Debian 13 kernel, gVisor/runsc, CNI, Docker bridge, Envoy, OPA, Valkey, and disk configuration.
