# fabric-01101983 — runtime architecture and security contract

This crate is an isolated runtime boundary. The existing `utopia-01101983` crate remains the Datalog evaluator; the fabric crate does not silently claim that Datalog admission, build provenance, or hardware trust is complete.

## Implemented in this branch

- **WAL:** 16 independent append-only partitions. Each record carries a monotonic partition offset, bounded length, and CRC32C (Castagnoli) over the offset, length, and payload. Append calls sync the record before advancing the in-memory watermark. Recovery truncates incomplete final frames and fails closed on complete-frame corruption or sequence discontinuity.
- **PCAS checkpoint:** versioned application snapshot plus all 16 applied-offset watermarks. A domain-separated SHA-256 digest detects accidental or malicious snapshot-byte changes when the snapshot is read. The temporary snapshot is synced, atomically renamed, and the parent directory synced before WAL truncation begins. Recovery ignores any WAL record at or below its snapshot watermark, so a crash during the subsequent per-partition truncation cannot replay already-checkpointed records.
- **Threshold governance:** signed, domain-separated proposals for epoch rotation and signer quarantine. A strict-majority threshold over at least three current authorities is required. Approvals must be distinct, active, and cryptographically valid. Epoch/sequence checks reject stale and replayed decisions. The signed decision is WAL-persisted before the in-memory governance state changes. Governance records use partition 14.
- **Peer sync boundary:** TLS 1.3 QUIC, mTLS client-certificate validation, application certificate-fingerprint allowlisting, ALPN `01101983`, bounded frames and bounded peer handling. The current sync service stages bounded peer payloads as untrusted bytes in partition 15.
- **GitHub Actions identity ingress:** RS256 JWT verification against the issuer's JWKS, with issuer, audience, repository, workflow-ref and subject checks. The service computes the artifact SHA-256 itself.

## Crash/recovery ordering

1. Verify the candidate or governance decision.
2. Append a length-bounded WAL frame with its partition offset and CRC32C.
3. Sync the WAL file.
4. Only then advance in-memory state/watermarks.
5. For checkpoint: persist and sync the snapshot containing application state and all watermarks; rename it atomically; sync the directory; only then truncate and sync individual WAL partitions.

If recovery sees a short final header or payload, it truncates to the last complete frame. A complete frame with invalid CRC or an invalid offset is a hard recovery error, not a silently discarded tail.

## Partition allocation

| Partition | Current purpose |
|---|---|
| 0–13 | Available to future application partitions |
| 14 | Signed governance decisions |
| 15 | Untrusted peer batch staging |

Partition 15 staging is not envelope admission. mTLS authenticates the transport peer; it does not prove that a payload's inner sender, epoch, sequence, signature, leaf evidence, or proof DAG is valid.

## Explicitly not implemented / not claimed

- No concrete `SignedEnvelope` verifier or end-to-end proof-DAG admission engine is connected to peer sync.
- No authenticated Merkle anti-entropy reconciliation or Datalog-derived state transfer is active. The current peer endpoint stages bytes only.
- Governance decisions are durably recorded and replayable locally, but this branch does not yet distribute governance decisions to peers or implement a consensus protocol.
- The snapshot SHA-256 digest is an integrity check, not a signature or protection against an attacker who can rewrite both state and digest.
- GitHub OIDC proves workflow identity and request context only. It does not establish that an artifact was built safely or successfully. GitHub Artifact Attestation / DSSE verification is a separate future integration.
- No TPM quote, hardware-rooted measurement, physical-state, quantum-memory, or frequency-resonance guarantee is made.
- No production remote-peer deployment, production certificate rotation, high-availability quorum, or actuator execution is claimed.

## Verification

The `01101983 Fault Matrix` workflow runs the focused fault tests, full crate tests, Rust formatting check, and Clippy with warnings denied. The QUIC integration test uses local test certificates and loopback; it is not a production multi-region test.
