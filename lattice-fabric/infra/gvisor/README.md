# gVisor sandbox egress boundary

The OCI bundle uses a dedicated CNI bridge and Envoy listener at 10.203.0.1:15001. Do not use HTTP_PROXY=unix://...; standard HTTP proxy clients do not consistently support that URI form. Do not use host networking or expose sandbox traffic to host loopback.

## Host setup

1. Install and pin runsc, containerd/runc-compatible tooling, CNI bridge and host-local plugins, Envoy, and nftables from trusted Debian repositories.
2. Create an unprivileged kalki-envoy account. Bind Envoy only to 10.203.0.1:15001. Keep admin, authorization, and rate-limit control ports on loopback.
3. Configure the CNI bridge from cni/10-kalki-egress.conflist. The host bridge owns 10.203.0.1/24.
4. Review nftables/kalki-egress.nft and load it only on a dedicated sandbox host. It permits sandbox access only to Envoy and drops other host/forward paths. Output rules deny reserved/private/link-local destinations for the Envoy UID to mitigate DNS rebinding and metadata SSRF. Extend and test deny sets for the real routing environment.
5. Install the Envoy config from ../egress/envoy.yaml. Authorization at 127.0.0.1:8081 and distributed gRPC rate limiting at 127.0.0.1:8082 are mandatory. Both fail closed. Never trust a caller-supplied tenant header without binding it to authenticated identity.
6. Build an OCI bundle containing config.json and rootfs. Attach it through the configured CNI lifecycle and run it with the exact pinned runsc version. OCI config alone does not create a bridge or CNI attachment.
7. From inside the sandbox, verify that only 10.203.0.1:15001 is reachable. Test public destinations, RFC1918, loopback, link-local, metadata, IPv6 ULA, and host services.

## Operational boundaries

- The nftables file is a policy template, not safe to apply blindly to a general-purpose host. Review rule ordering and the target kernel before installation.
- ext_authz and the gRPC rate-limit service are required dependencies; if either is unavailable, requests are denied.
- Distributed quotas must be enforced by the external rate-limit service. Envoy local token buckets are per-process only.
- CONNECT tunnels require validation against the exact pinned Envoy build. Run config validation and live proxy tests before enabling HTTPS egress.
- Do not inject provider credentials into arbitrary scrape jobs. Use a separate capability broker with short-lived scoped credentials.
- Respect robots.txt, terms, provider quotas, and authorization. This is a controlled egress boundary, not an access-control bypass.
- Resource values are conservative starting limits, not benchmark-derived settings.


## systemd and resolver integration

The companion units are in systemd/. The bridge unit creates 10.203.0.1/24 and installs the nftables policy; the Envoy unit runs under the kalki-envoy account with no capabilities and bounded resources. Copy the dedicated resolver file to /etc/kalki-envoy/resolv.conf. The firewall permits the Envoy UID to reach only the local authorization/rate-limit ports 8081/8082 on loopback and public DNS; it rejects private/reserved destinations. Keep those two local service ports bound to loopback only.

Validate the units with systemd-analyze verify on the target Debian 13 release. Do not enable them on a general-purpose host without reviewing the bridge subnet and firewall hooks.
