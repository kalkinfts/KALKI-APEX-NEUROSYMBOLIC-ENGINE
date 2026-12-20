# Debian deployment boundary

## Host responsibilities

The trusted host owns:
- NATS JetStream and durable webhook admission.
- Authentication, tenant quotas, idempotency, and audit records.
- The scheduler and the gVisor lifecycle manager.
- Policy evaluation and artifact signature verification.

Untrusted connector code runs in a gVisor sandbox with no inherited host
filesystem, credentials, environment, or network. It receives only bounded
input and output channels. The host worker, not the sandboxed connector, owns
the NATS consumer connection.

## Start the local JetStream broker

```sh
cd lattice-fabric/infra
docker compose up -d nats
docker compose logs -f nats
```

The published ports bind to loopback only. Persistent data lives in the
`nats-data` volume. The supplied limits are a local development baseline,
not a capacity claim or production sizing recommendation.

## gVisor

Install a supported gVisor release for the target Debian kernel and verify
`runsc --version` before enabling the service unit. Create the dedicated
unprivileged `kalki-worker` account and the bundle directory with ownership
restricted to the deployment administrator. The bundle must contain a
reviewed OCI config and immutable, digest-pinned root filesystem.

The systemd unit runs the connector container with network disabled and
restricts the process to Unix-domain sockets. It is not the NATS consumer.
The trusted host-side scheduler must communicate with the sandbox over a
bounded, authenticated Unix socket or inherited file descriptor.

## Network policy

The nftables file is intended for a dedicated sandbox network namespace.
Do not apply it to the host's main network namespace: its output policy is
default-deny and would disrupt host services. The host-side broker connection
must be explicitly allowed outside the connector sandbox.

## Operational acceptance

Before production use, test:
- Broker restart and disk-full behavior.
- JetStream consumer redelivery and idempotent processing.
- Tenant authentication and HMAC signature rotation.
- gVisor escape-resistance assumptions and kernel compatibility.
- Memory, CPU, PID, file descriptor, payload, and execution-time quotas.
- Network-deny tests and attempts to access host paths/secrets.
- Backup restoration and retention/deletion policies.

No million-connection throughput figure is asserted by this configuration.
