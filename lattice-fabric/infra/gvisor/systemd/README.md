# Debian host services

Install the bridge service as /etc/systemd/system/kalki-egress-bridge.service and the Envoy service as /etc/systemd/system/kalki-envoy.service. Copy the firewall to /etc/kalki/kalki-egress.nft, the Envoy config to /etc/kalki/envoy.yaml, and the resolver file to /etc/kalki-envoy/resolv.conf. Create the unprivileged kalki-envoy user/group before starting the service.

The bridge unit creates or reuses br-kalki-egress, assigns 10.203.0.1/24, brings it up, and installs the dedicated nftables table. The Envoy service runs without capabilities under the kalki-envoy UID. Its resolver is pinned to public DNS servers because the UID-specific firewall denies loopback, link-local, private, and metadata ranges.

Enable in order:
1. systemctl daemon-reload
2. systemctl enable --now kalki-egress-bridge.service
3. verify ip address show br-kalki-egress and nft list table inet kalki_sandbox
4. systemctl enable --now kalki-envoy.service
5. verify Envoy admin is reachable only on 127.0.0.1:9901 and proxy listener only on 10.203.0.1:15001

The Envoy service requires the authorization service on 127.0.0.1:8081 and distributed rate-limit service on 127.0.0.1:8082. Do not start it with those dependencies absent. The bridge/firewall service is host-level networking configuration; apply only on a dedicated sandbox host after checking that the bridge name and subnet do not conflict with existing networks.

The unit uses systemd hardening and resource limits as a baseline. Validate with systemd-analyze verify on the exact Debian 13 image, then run a host-level boot/restart test. The unit does not install Envoy, create users, configure CNI/containerd, or deploy the policy services.
