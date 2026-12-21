# Debian host services

Install the bridge service as /etc/systemd/system/kalki-egress-bridge.service, the control-plane service as /etc/systemd/system/kalki-egress-control-plane.service, and the Envoy service as /etc/systemd/system/kalki-envoy.service. Copy the firewall to /etc/kalki/kalki-egress.nft, the Envoy config to /etc/kalki/envoy.yaml, and the resolver file to /etc/kalki-envoy/resolv.conf. Create the unprivileged kalki-envoy user/group before starting the service.

The CI-validated Envoy configuration target is v1.40.2. Pin that exact Envoy version on Debian nodes; do not silently float to a different build.

The bridge unit creates or reuses br-kalki-egress, assigns 10.203.0.1/24, brings it up, and installs the dedicated nftables table. The Envoy service runs without capabilities under the kalki-envoy UID. Its resolver is pinned to public DNS servers because the UID-specific firewall denies loopback, link-local, private, and metadata destinations.

Enable in this order:
1. systemctl daemon-reload
2. systemctl enable --now kalki-egress-bridge.service
3. verify ip address show br-kalki-egress and nft list table inet kalki_sandbox
4. copy lattice-fabric/infra/egress (including start-control-plane.sh) to /opt/kalki/egress and generate the Ed25519 key/JWKS before enabling the control plane
5. systemctl enable --now kalki-egress-control-plane.service
6. verify OPA 172.30.250.10:9191, RLS 172.30.250.11:8081, and Valkey 172.30.250.12:6379 on the internal Docker network
7. systemctl enable --now kalki-envoy.service
8. verify Envoy admin is reachable only on 127.0.0.1:9901 and proxy listener only on 10.203.0.1:15001

The control-plane unit calls start-control-plane.sh, starts OPA, RLS, and Valkey through Docker Compose, and waits for OPA /health?plugins=true plus the RLS TCP listener before reporting success. It is a required dependency of Envoy. OPA with an empty JWKS denies all requests; install the public JWKS before enabling the stack. The internal Docker network has no published ports; only the host Envoy UID is allowed to reach the exact OPA/RLS container IPs and ports.

The bridge/firewall service is host-level networking configuration; apply only on a dedicated sandbox host after checking that the bridge name, 10.203.0.0/24 subnet, and 172.30.250.0/24 Docker subnet do not conflict with existing networks.

The unit uses systemd hardening and resource limits as a baseline. Validate with systemd-analyze verify on the exact Debian 13 image, then run a host-level boot/restart test. The unit does not install Envoy, create users, configure CNI/containerd, or deploy the policy containers.
