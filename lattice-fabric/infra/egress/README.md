# KALKI governed outbound egress

## Request path

Sandbox worker -> CNI bridge (10.203.0.1:15001) -> Envoy -> OPA-Envoy gRPC authorization -> distributed Envoy Rate Limit Service -> dynamic forward proxy -> public destination.

The host control plane uses a separate internal Docker network:
- OPA-Envoy: 172.30.250.10:9191
- Envoy Rate Limit Service: 172.30.250.11:8081
- Valkey: 172.30.250.12:6379

The internal Docker network has no published ports and no external route. Host nftables permits the kalki-envoy UID to reach only the two exact policy-service IP/port pairs and public DNS resolvers. Valkey is reachable only from the control-plane containers.

## Authorization and credential handling

OPA-Envoy verifies short-lived Ed25519 JWTs. Claims must include:
- iss=kalki-execution and aud=kalki-egress
- tenant_id, sub, jti
- exact DNS hosts (no wildcard or IP literals)
- allowed HTTP methods and ports (80/443 only)
- nbf and exp (token lifetime is minted at 30-900 seconds)

The policy rejects missing/invalid tokens, unlisted hosts, IP literals, internal suffixes, unexpected methods/ports, and caller-supplied x-kalki identity headers. It injects trusted x-kalki-tenant and x-kalki-destination headers for rate-limit descriptors. Authorization is removed before upstream forwarding. Envoy removes policy metadata after rate-limit evaluation. OPA decision logging is disabled so bearer tokens are not copied into decision logs.

The repository contains no production private key. The default JWKS has an empty key set, so authorization denies all requests until an operator creates a keypair and installs the public JWK. Keep the private key outside source control and never mount it into a sandbox.

Generate the signing key:
\`\`\`sh
bash lattice-fabric/infra/egress/generate-ed25519-keypair.sh
\`\`\`

Mint a 5-minute token for one tenant and one exact host:
\`\`\`sh
python3 lattice-fabric/infra/egress/mint-egress-token.py \
  --private-key lattice-fabric/infra/egress/secrets/egress-signing-private.pem \
  --tenant tenant-123 --subject scrape-job-456 \
  --host api.example.org --method GET --method POST --port 443 --ttl 300
\`\`\`

The public JWK is written to opa/data.json. Restart OPA after changing the JWKS. For rotation, publish both old and new public JWKs during the overlap window, mint with the new kid, then remove the old JWK after all old tokens expire. Do not overwrite a live private key.

## Distributed rate limits

The pinned Envoy Rate Limit Service uses Valkey as its Redis-compatible counter store. Default limits are:
- 100 requests/second per tenant
- 20 requests/second per tenant + destination
- 200 requests/second globally per destination

These are conservative bootstrap quotas, not benchmark-derived capacity. Tune them by tenant policy and include bytes, concurrent requests, daily spend, and destination-specific contractual limits. RLS failure is closed in Envoy. Valkey uses AOF persistence and no-eviction so quota state is not silently evicted.

Start the control plane after creating the signing key:
\`\`\`sh
docker compose -f lattice-fabric/infra/egress/compose.yaml up -d
docker compose -f lattice-fabric/infra/egress/compose.yaml ps
\`\`\`

Then enable the bridge/firewall systemd unit and Envoy service. Do not start Envoy until OPA and RLS are healthy and the host firewall rules are loaded.

## Network boundary

Envoy binds only to 10.203.0.1:15001 on the dedicated CNI bridge. OCI workers set HTTP_PROXY, HTTPS_PROXY, and ALL_PROXY to this address. The nftables policy:
- allows sandbox traffic only to the Envoy listener
- drops all sandbox forwarding to other host/network destinations
- blocks private, loopback, link-local, metadata, special-use, and reserved IPv4/IPv6 destinations for the Envoy UID
- allows only exact OPA/RLS control-plane destinations and public DNS from Envoy

The firewall is independent defense in depth against DNS rebinding and metadata SSRF. Do not apply it to a general-purpose host without reviewing bridge/subnet conflicts and existing firewall rules. Do not use host networking for gVisor workers.

## Operational limits

- Envoy request body cap: 1 MiB.
- Dynamic DNS cache: 256 hosts, 128 pending resolutions.
- Upstream connection/pending/request circuit breakers are bounded.
- Upstream TLS uses the system CA bundle and hostname/SAN validation.
- Automatic retries are disabled to avoid replaying side-effecting POSTs.
- Worker redirects must re-enter Envoy and be re-authorized; test redirect behavior.
- Only public DNS hostnames and ports 80/443 are authorized by the policy; private and IP-literal targets are denied.
- Workers must honor robots directives where applicable, site/API terms, published quotas, Retry-After, and applicable law. This is controlled authorized egress, not an access-control bypass.

## Validation

CI validates the Envoy config, OPA Rego policy and decision tests, Compose syntax, rate-limit policy, key/token tools, nftables syntax, NATS config, PostgreSQL migration/test, OpenTofu formatting/validation, and the finite TLA+ model. Target-host tests remain required for the exact Debian 13 kernel, gVisor/runsc, CNI, Docker bridge, Envoy, OPA, Valkey, and disk configuration.
