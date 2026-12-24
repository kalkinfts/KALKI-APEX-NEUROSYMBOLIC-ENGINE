# HotStuff-2 multi-process fault-injection acceptance plan

Status: **test plan only**. No multi-host node daemon or Docker Compose harness exists yet. Do not run this as if it were an executable test suite.

## Topology

Minimum protocol cluster: four validator processes (n=4, f=1, quorum=3), each with:
- a distinct validator ID and independently generated signing key;
- a separate durable consensus WAL and data directory;
- a separate process/container and network namespace;
- explicit chain ID, epoch, validator-set hash and guest image ID;
- bounded inbound/outbound queues and metrics.

A four-container deployment on one physical host tests process isolation and recovery, not independent host failure domains. The production test must span at least four independently managed hosts/failure domains.

## Fault matrix

| Fault | Injection | Required result |
|---|---|---|
| Minority partition | Split 2/2 | Neither side commits; quorum is never reduced |
| Quorum partition | Split 3/1 | Only a valid 3-member quorum can progress; the isolated node catches up after healing |
| Leader crash before proposal | SIGKILL leader | No invalid commit; pacemaker moves view only with valid timeout certificate |
| Leader crash after PREPARE QC | SIGKILL after durable QC | Restart/replacement recovers QC/lock and does not permit a conflicting commit |
| Replica crash after durable vote, before send | Kill after WAL fsync | Restart retransmits the exact same signed vote |
| Disk tail truncation | Truncate final partial WAL frame | Partial tail is discarded; complete CRC/signature corruption fails closed |
| Replay | Resend old vote/TC from prior view/epoch | Rejected before state mutation |
| Equivocation | Byzantine signer signs conflicting same-view votes | Signer counted once per certificate; both signed statements retained as evidence |
| Reorder/duplicate | Proxy reorders and duplicates messages | Idempotent processing; no duplicate quorum weight |
| Delay/loss | tc netem delay/loss | Safety holds; liveness tested only after eventual synchrony |
| Disk full | Bound WAL volume | Node stops voting before losing durable safety state |
| Snapshot restore | Restore verified checkpoint + WAL suffix | State root, high QC, lock, vote watermarks and committed height match |

## Required executable harness

The future harness should:
1. Start four node processes with separate keys/WALs.
2. Wait for a committed baseline block.
3. Capture each node's committed height/hash/state root and high/locked QC.
4. Apply one deterministic fault at a time through a network proxy or Linux `tc netem`.
5. Kill/restart processes at instrumented durable boundaries.
6. Heal the network and wait for catch-up under the documented synchrony assumptions.
7. Compare every honest node's committed prefix and state root.
8. Preserve seeds, packet traces, WAL files, certificates, node logs and test reports as CI artifacts.

## Safety assertions

- No two honest nodes commit conflicting blocks at one height.
- Honest committed logs are prefix-comparable.
- No vote is emitted before its durable WAL record is fsynced.
- Restart cannot forget a lock or sign a second value for the same view/phase.
- Every QC/TC has at least 2f+1 distinct, eligible, correctly scoped signatures.
- Governance approvals never count as validator votes.
- A zkVM receipt never counts as a consensus QC.
- Anti-entropy replication never advances committed height without a valid commit decision.

## Liveness assertions

After GST, when an honest leader is scheduled and at least 2f+1 validators can communicate, valid blocks must repeatedly commit. No liveness guarantee is made during a permanent partition or when the Byzantine fault bound is exceeded.

## Gate before deployment

Do not write Kubernetes manifests or call the service production-ready until the paper-specific HotStuff-2 status-certificate protocol, f+1-view epoch pacemaker, QUIC message reactor, durable state replay, and executable process harness all exist and pass this matrix.
