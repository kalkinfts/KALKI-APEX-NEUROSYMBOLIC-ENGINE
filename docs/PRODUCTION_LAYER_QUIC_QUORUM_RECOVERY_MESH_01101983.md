# 01101983 Production Layer — QUIC Identity, Quorum Governance, Recovery, and Mesh Verification

## Integration finding

The repositories already contain substantial, distinct foundations. Do not fork or duplicate them:

- `Aethelgard-Mesh/uqos_cliom_omega_mesh` already has Quinn 0.11, rustls 0.23, mandatory client-certificate verification, bounded stream reads, a 128-connection semaphore, a node allowlist, Ed25519 telemetry signatures, and persisted sequence watermarks.
- `KALKI-APEX-NEUROSYMBOLIC-ENGINE` owns the proof-analysis and Aether-Forge execution foundations.
- `KALKI-SOVEREIGN-EXECUTION-FABRIC` is the canonical contract/governance/memory repository.
- `Infinity-Core-OS` is the local-first runtime and model router.
- `Infinity-Core` owns operator control-plane workflows and governance.
- `Infinity-APK2` is the mobile client and offline queue.
- `UQOS-Security-Plugin` is a capability-scoped defensive execution adapter.
- `INFINITY-MEMORY` stores provenance-bearing project memory.

The QUIC service's current mTLS check proves that the client certificate chains to the configured CA. The application then separately verifies an Ed25519 key in the telemetry envelope against a node allowlist. The missing binding was a per-node pin for the authenticated TLS leaf certificate, checked alongside the envelope's Ed25519 key. The Aethelgard implementation now maps both credentials to the same registered `node_id`; the TLS SPKI and application Ed25519 key remain distinct keypairs.

## A. Certificate-bound peer identity

Required handshake-to-application invariant:

`SHA256(DER(leaf_client_certificate)) == registry.certificate_pin[node_id]` AND `envelope.author_pubkey == registry.ed25519_key[node_id]`; both checks resolve to the same authorized node ID.

Implementation requirements:

1. Extract the authenticated peer certificate chain from the Quinn connection's rustls peer identity after the TLS handshake succeeds.
2. Parse the leaf X.509 certificate and extract the SubjectPublicKeyInfo.
3. Require the expected Ed25519 algorithm OID and exactly 32 raw public-key bytes. Reject unsupported key algorithms and malformed certificates.
4. Bind `node_id`, the 32-byte Ed25519 public key, certificate fingerprint, allowed roles, validity interval, and revocation state in the registry.
5. At every stream, require the signed envelope key to equal the key extracted from that live connection's certificate, and then equal the registry key.
6. Check certificate validity and revocation policy. Define rotation overlap explicitly; do not accept an arbitrary CA-issued certificate as an application identity.
7. Use ALPN `01101983`, a protocol-specific signing context, bounded stream concurrency, bounded frame sizes, idle/handshake timeouts, and explicit connection shutdown on identity mismatch.
8. Add integration tests with a trusted but mismatched certificate/key pair, unknown node, revoked certificate, expired certificate, valid matching identity, and key rotation.

The CA is a certificate issuer, not a substitute for node authorization. Certificate pinning is an additional binding, not a replacement for explicit registry policy.

## B. Threshold quorum governance

Use Ed25519 multi-signature certificates (not an unimplemented threshold-signature aggregation claim). A governance policy is immutable and versioned:

- `realm_id`, `domain_anchor=0x0110_1983`, `policy_version`, `epoch`
- sorted unique member public keys and integer threshold `k`
- allowed actions, activation time/epoch, expiry, and policy digest

A governance proposal binds:

- action (`RotateKey` or `RevokeKeyAndQuarantine`)
- subject key, replacement key if applicable
- realm, domain anchor, current epoch, next epoch
- monotonically increasing proposal nonce
- policy version and policy digest
- expiry/deadline and reason code

Each signer signs the exact canonical proposal bytes under a distinct domain separator `01101983:governance:v1`. Admission requires at least k distinct, currently authorized, non-revoked signers from the same policy version and epoch. Duplicate signers, unknown signers, stale epochs, stale nonces, expired proposals, altered payloads, and policy-digest mismatch are rejected.

The quorum certificate is itself persisted as a durable governance event before state mutation. Rotation and revocation become deterministic state-machine transitions. A proposal cannot authorize itself by supplying a replacement policy. Emergency revocation has a separately governed policy and must not silently bypass quorum.

## C. WAL and PCAS recovery corrections

The supplied storage sketch is not yet crash-safe enough to ship. The implementation must satisfy:

1. Canonical, versioned serialization with explicit encoding configuration and golden cross-version test vectors. Do not assume generic bincode output is a forever-stable canonical wire format.
2. Append frame with checked length conversion, header, checksum, payload; sync the WAL before the in-memory state transition is acknowledged.
3. Recovery validates every frame length, checksum, schema version, domain, signature, key epoch, and replay state. Interior corruption is a hard integrity failure; only a provably incomplete final frame may be truncated automatically.
4. Recovery must not ignore failed claim admission. Return a typed recovery error and preserve the last known-good state.
5. PCAS snapshot includes schema version, generation, WAL segment ID/offset, epoch, policy digest, state root, and all state needed to reconstruct indices and governance.
6. Verify snapshot content address and recomputed state root before applying it.
7. Write snapshot to a unique temporary file; fsync file; rename; fsync containing directory; atomically advance and fsync the manifest/pointer; only then retire WAL segments covered by the durable snapshot. Use generation-numbered WAL segments rather than truncating the only WAL in place.
8. Crash-injection tests after each durability boundary: snapshot write, snapshot fsync, snapshot rename, directory fsync, pointer write, pointer rename, pointer directory fsync, WAL segment retirement.
9. State commit ordering is WAL-first. A failed durable append must not leave an acknowledged in-memory fact absent from disk.

## D. Deterministic peer anti-entropy

Replace whole-state digest exchange with a bounded paginated protocol:

- handshake carries protocol version, realm, epoch, membership/policy digest, root digest, and authenticated peer identity.
- Merkle range/page requests bound the maximum number of hashes and bytes.
- Claim batches are bounded by both count and bytes; parents are transferred before derived claims using a deterministic topological order.
- Each incoming claim passes the same admission path as a locally received claim.
- Duplicate events are idempotent; conflicting events at the same author/epoch/sequence are explicit equivocation evidence.
- A sync session has a deadline, cancellation path, per-peer byte/concurrency quotas, and a maximum number of rounds.
- Recompute roots after each committed batch; finish only when roots match or return a typed non-convergence result.
- Avoid holding a global engine mutex across network I/O. Use a single-writer actor or short state transactions around bounded batches.

The anti-entropy protocol must distinguish transport acknowledgement, durable admission, and replica convergence. They are three different outcomes.

## E. Deterministic multi-node fault simulator

Build a deterministic simulation harness, not a timing-dependent test pretending to be a real network. Inputs:

- fixed seed and explicit node membership/key fixtures;
- N peers with independent local state;
- event scheduler using logical ticks;
- configurable directed-link partition matrix, packet-drop probability, duplication, reordering, delay bounds, and message-size caps;
- clock offsets/skew as metadata for certificate validity tests, while causal ordering uses logical epochs/sequences rather than wall-clock time;
- Byzantine peers able to send invalid signatures, validly signed invalid derivations, conflicting same-sequence claims, stale policy certificates, and malformed sync messages.

Required assertions:

- no unauthorized state transition;
- no claim accepted twice;
- no invalid derivation admitted;
- no quorum action below k distinct valid signatures;
- no convergence claim while roots differ;
- eventual convergence after healing, given fair delivery and a stable valid membership/policy;
- deterministic replay: same seed and scenario produce byte-identical event trace and final roots;
- bounded memory, frame size, queue depth, retries, and simulation steps.

A successful in-memory simulation is not a production network test. Add separate loopback Quinn integration tests and later staging tests across real hosts.

## F. Cross-repository integration gates

| Repository | Owned responsibility | Required gate |
|---|---|---|
| KALKI-SOVEREIGN-EXECUTION-FABRIC | canonical contract, governance and schema pins | schema digest, policy version, compatibility manifest |
| KALKI-APEX-NEUROSYMBOLIC-ENGINE | proof analysis, deterministic IR and work-graph verification | Rust/Python CI, proof/provenance fixtures |
| Aethelgard-Mesh | certificate-bound Quinn transport and signed evidence | TLS identity binding, stream limits, replay, fault tests |
| Infinity-Core-OS | local-first scheduling and model routing | capability enforcement, deterministic fallback, offline recovery |
| Infinity-Core | approvals, operator console and workflow orchestration | quorum approval UX, audit receipts, revocation |
| Infinity-APK2 | mobile identity and offline idempotent queue | pinned schema, secure key storage, replay-safe reconnect |
| UQOS-Security-Plugin | defensive tool adapters | exact target authorization, bounded execution, signed receipts |
| INFINITY-MEMORY | provenance and durable project memory | append-only lineage, source digest and supersession |

Every repository must consume the exact canonical contract commit and schema digest. A green local workflow is not evidence that the cross-repository system is integrated. A release gate must collect signed CI attestations from each required repository and reject stale contract pins.

## G. Failover and fallback rules

Fallback is policy-controlled, not a silent downgrade:

- Primary peer unavailable -> alternate authorized peer in the same realm and policy epoch.
- Primary transport unavailable -> secondary transport only if it preserves authentication, replay protection, authorization and receipt semantics.
- Primary model unavailable -> next model provider allowed by the task's data classification and capability policy.
- Provider returns malformed/unsigned output -> quarantine that response and continue only with a separately authorized provider.
- No valid provider or quorum -> fail closed, preserve queued work, emit an auditable degraded-state event.
- Never downgrade TLS verification, signature validation, tenant isolation, policy checks, or approval thresholds for availability.

## Completion criteria

The production layer is complete only when source changes exist, all affected CI suites pass, loopback transport and crash-recovery tests pass, deterministic partition simulation converges under its stated assumptions, and cross-repository attestations reference the same canonical contract. This document is a specification and audit, not a claim that those runtime capabilities have already been implemented.


## G.1 Aethelgard implementation status (2026-12-25)

Aethelgard-Mesh draft PR [#12](https://github.com/kalkinfts/Aethelgard-Mesh/pull/12), branch `feat/01101983-webhook-mtls-revocation`, latest inspected head `df3942a7f82686835ae197bc5ce42c66171642e9`.

The branch contains:
- exact ALPN `01101983` on Quinn server and client;
- CA-validated mTLS plus SHA-256 leaf-certificate fingerprint pinning mapped to the same node ID as the separately verified Ed25519 telemetry key;
- provisioning updates for certificate pin registration;
- optional Axum GitHub push webhook ingress with raw-body HMAC-SHA256 verification, bounded payloads, validated repository/ref/commit values, and an Ed25519-signed `repo_push` GroundObservation;
- a quorum-verified historical epoch-key revocation primitive that recomputes active proof nodes and transitively invalidates descendants.

Do not overstate the current boundary:
- The webhook listener expects a private bind behind a TLS reverse proxy.
- Push events do not assert successful CI; a separate `workflow_run` evidence path is not included.
- Signed webhook claims are appended to an fsynced local JSONL ledger before HTTP 202; delivery IDs are deduplicated across restarts and an incomplete final append is truncated. This is not yet the canonical cross-repository WAL/PCAS event ledger.
- The revocation DAG is an in-memory primitive, not yet connected to live telemetry state or durable WAL/PCAS recovery.
- Certificate fingerprint and application signing-key mapping is by shared node ID, not SPKI key equality.

Verification record:
- The general Rust CI passed on an earlier head.
- Dedicated CLIOM CI caught deprecated rustls builders and a mutable supervisor borrow; those were corrected.
- Latest-head dedicated CLIOM CI passed formatting, Clippy, unit tests, release binary build, certificate provisioning, additional-node provisioning, authenticated loopback Quinn/mTLS telemetry, and replay rejection. This is tested CI evidence, not staging or production verification.

Next gates: adapt the local JSONL journal to the canonical event WAL/PCAS ledger, add `workflow_run` ingestion, persist governed revocation replay, and add live negative QUIC tests for wrong pins and mismatched node keys.
