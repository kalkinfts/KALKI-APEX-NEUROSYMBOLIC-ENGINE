# Multi-node cluster test status

The repository currently has no executable 01101983 QUIC node daemon or
certificate-provisioning contract. A Docker Compose file that launches
containers without that daemon would be a fake integration test, so it is
intentionally not added.

The live cluster gate is blocked on these concrete prerequisites:

1. A runnable node binary with a documented listen address and peer identity.
2. mTLS certificate and trust-root generation for at least three distinct nodes.
3. A QUIC handshake pinned to ALPN `01101983`.
4. A bounded, authenticated replication protocol with durable acknowledgements.
5. A test controller that partitions and heals links, then asserts equal durable
   state roots and no acceptance of replayed or unauthorized frames.

Once the node daemon exists, this directory is the target for a Docker Compose
three-node harness and equivalent systemd service tests. Until then, recursive
Datalog tests are the only new executable coverage in this change.
