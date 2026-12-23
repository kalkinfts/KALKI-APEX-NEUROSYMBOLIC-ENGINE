# KALKI HotStuff-2 deployment gate

No Docker Compose or Kubernetes deployment is published yet because the dedicated crate does not yet include a networked node daemon. Shipping manifests that launch a nonexistent or simulated node would create false deployment confidence.

Implementation order:
1. Complete the paper-specific HotStuff-2 status-certificate and epoch pacemaker protocol.
2. Add a QUIC consensus reactor with bounded queues and peer/validator identity binding.
3. Add a node binary with separate key, WAL, snapshot and state directories.
4. Build the four-process fault harness in `FAULT_INJECTION_PLAN.md`.
5. Add Docker Compose for reproducible local multi-process tests.
6. Add Kubernetes manifests only after readiness/liveness, persistent volume, key-provider, backup, upgrade and recovery contracts are tested.

The first cluster must use four validators with separate identities and quorum three. Never configure a lower quorum to make a partition appear available.
