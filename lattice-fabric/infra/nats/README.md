# JetStream egress event plane

The existing Docker Compose stack uses `lattice-fabric/infra/nats/nats-server.conf` and persists JetStream data in the `nats-data` volume. The loopback-native profile `jetstream.conf` is for a host-installed NATS server and is not the Compose mount.

Create the egress stream and durable pull consumer with the NATS CLI:

```sh
nats --server nats://127.0.0.1:4222 stream add --config lattice-fabric/infra/nats/egress-events.stream.json
nats --server nats://127.0.0.1:4222 consumer add KALKI_EGRESS_EVENTS --config lattice-fabric/infra/nats/egress-worker.consumer.json
```

The stream's one replica is appropriate only for local development. For production, provision a three-or-more-node JetStream cluster across independent failure domains, set `num_replicas` to 3, use authenticated TLS routes/clients, persistent volumes, resource quotas, and tested backup/restore. Do not publish the monitoring endpoint. Configure stream limits to match actual disk capacity and retention policy.

The stream uses `discard: new` so a full stream rejects new publishes instead of evicting older events. The publisher must treat publish rejection as backpressure and retry with bounded exponential backoff. The consumer uses explicit acknowledgements and a bounded pending window.

Workers must persist the idempotency/completion record before ACK and use a connector-specific idempotency key for external side effects. A crash after an external side effect but before ACK can redeliver the event; JetStream deduplication does not make arbitrary external calls exactly-once. Respect tenant quotas and destination policy before issuing requests.
