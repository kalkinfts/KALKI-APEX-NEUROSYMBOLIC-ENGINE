# gVisor sandbox egress boundary

The OCI bundle uses a dedicated CNI bridge and Envoy listener at 10.203.0.1:15001. Workers use the repository's \`fetch_client.py\` for every outbound HTTPS request. Generic HTTP_PROXY/HTTPS_PROXY variables are intentionally absent: CONNECT tunnels are denied because they would allow multiple encrypted HTTP requests behind one rate-limit decision.

## Host setup

1. Install and pin runsc, containerd, CNI bridge/host-local plugins, Envoy, Docker Compose, and nftables from trusted Debian repositories.
2. Create an unprivileged kalki-envoy account. Envoy binds only to 10.203.0.1:15001; its admin interface remains 127.0.0.1:9901.
3. Configure the CNI bridge from cni/10-kalki-egress.conflist. The host bridge owns 10.203.0.1/24.
4. Review nftables/kalki-egress.nft and load it only on a dedicated sandbox host. It permits sandbox access only to Envoy and drops other host/forward paths. The Envoy UID can reach only OPA at 172.30.250.10:9191, RLS at 172.30.250.11:8081, and public DNS; all other private/reserved destinations are denied.
5. Start the internal policy control plane with infra/egress/compose.yaml. It uses a dedicated internal Docker subnet 172.30.250.0/24 with fixed OPA, RLS, and Valkey addresses and no published ports. Create the Ed25519 key/JWKS before expecting any request to be authorized; an empty JWKS denies all.
6. Start the hardened Envoy systemd unit only after OPA, RLS, Valkey, the CNI bridge, and nftables are healthy.
7. Build an OCI bundle containing config.json and rootfs. Include fetch_client.py in the worker image and set KALKI_EGRESS_PROXY=http://10.203.0.1:15001. Inject KALKI_EGRESS_TOKEN per job; never bake the token or signing key into the rootfs.
8. From inside the sandbox, verify only the Envoy listener is reachable. Test public HTTPS destinations, HTTP/CONNECT denial, RFC1918, loopback, link-local, metadata, IPv6 ULA, host services, unauthorized domains, expired tokens, redirects, and rate-limit exceed.

## Operational boundaries

- The nftables file is a policy template, not safe to apply blindly to a general-purpose host.
- OPA and the distributed rate-limit service are mandatory; either outage causes Envoy to fail closed.
- The rate-limit service is shared across workers through Valkey; local token buckets are not a substitute.
- Envoy sees and rate-limits every absolute-form HTTPS request separately. Do not re-enable CONNECT without accepting that inner encrypted requests cannot be individually inspected or rate-limited.
- Never inject provider credentials into arbitrary scrape jobs. Use short-lived host-scoped tokens.
- Resource values are conservative starting limits, not benchmark-derived settings.
- Respect robots directives where applicable, API terms, provider quotas, and authorization.

## systemd and resolver integration

Companion units are in systemd/. The bridge unit creates 10.203.0.1/24 and installs the nftables policy. The Envoy unit runs under kalki-envoy with no capabilities and bounded resources. Its resolver file uses public DNS resolvers because the UID-specific firewall blocks loopback and link-local DNS stubs.

Validate the units with systemd-analyze verify on the target Debian 13 release. Do not enable them on a general-purpose host without reviewing the bridge subnet and firewall hooks.
