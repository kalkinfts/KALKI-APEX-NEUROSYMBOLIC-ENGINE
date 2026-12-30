# Global Legal Propagation: Requirements and Verification Specification

**Status:** Architecture specification only  
**Implementation status:** Not implemented; no runtime capability is implied  
**Scope:** Authenticated, bounded state propagation between independently operated nodes

## 1. Purpose and limits

This specification defines future requirements for a policy-governed peer-to-peer dissemination layer. It does not claim universal legal compliance, complete Sybil elimination, or delivery to every node under arbitrary network conditions. Those outcomes depend on explicit trust, connectivity, jurisdiction, data-source, and adversary assumptions.

This document does not change PR #141, authorize its merge, or authorize deployment.

## 2. Threat model and trust boundaries

The design must address Sybil identities, compromised keys, malicious or stale peers, replay, equivocation, poisoned peer lists, eclipse attacks, partitions, malformed payloads, resource exhaustion, stale compliance data, and conflicting jurisdictional requirements.

The protocol must distinguish:
1. Identity authentication: who controls a credential.
2. Admission authorization: whether that identity may join a network or role.
3. Message authorization: whether the identity may issue this update.
4. Compliance decision: whether the update may be processed or relayed under applicable policy.
5. Transport reachability: whether a peer can currently be contacted.

None of these proves the others.

## 3. Sybil resistance and peer admission

### 3.1 Identity credentials

Each admitted peer must present a verifiable credential binding a stable peer identifier to a public key. The credential must identify its issuer, key identifier, validity interval, revocation mechanism, permitted network/role/capabilities, and trust-root version.

DID and WebAuthn can support identity and authentication workflows, but neither inherently proves one-human-one-node or prevents Sybil identities. WebAuthn demonstrates control of a credential-bound authenticator under its ceremony; it does not independently establish legal identity or organizational legitimacy.

### 3.2 Admission authority

A configurable admission authority or explicitly specified resource-cost mechanism must authorize membership. The policy must define trusted issuers, trust-root rotation, issuance, renewal, suspension, revocation, per-issuer quotas, key compromise recovery, peer roles, and auditable admission/removal records.

If bonded stake is used, specify the asset, custody, slashing authority, appeal process, and economic assumptions. Proof-of-Useful-Work must not be treated as Sybil resistance until verification cost, uniqueness, replay resistance, and adversarial economics are formally specified and measured.

A BFT threshold such as less than one-third Byzantine voting weight applies only to a specified consensus protocol and voting-weight model. It is not a generic bound on malicious gossip peers.

## 4. Bounded epidemic dissemination

### 4.1 Protocol

Use an explicitly specified peer-sampling and dissemination design, potentially based on HyParView for partial-view membership and Plumtree or another epidemic protocol for dissemination. Document adaptations; do not claim conformance without evidence.

Each node must enforce a configured maximum outbound fanout F_max per dissemination round. Peer selection must exclude revoked, unauthorized, quarantined, and policy-ineligible peers. The protocol must define duplicate suppression, message identifiers, bounded retransmission, and repair after missed updates.

### 4.2 Complexity and delivery claims

With bounded fanout, each node sends at most F_max initial dissemination messages per round, excluding separately budgeted repair traffic. This is O(F_max) per node per round, not O(1) total-network work.

Under suitable random-peer sampling, connectivity, low-churn, and adversarial-fraction assumptions, dissemination may reach a large fraction of N nodes in O(log N) rounds. This is conditional and probabilistic, not a universal guarantee. Total work can be O(N F_max) or higher when repair and retransmission are included.

Any 99.9% delivery target is an SLO to validate against a defined model, not a guarantee without assumptions. Benchmarks must state membership size, churn, peer-sampling assumptions, adversarial fraction, fanout, retries, packet loss, partition model, measurement window, and confidence interval.

### 4.3 Message integrity and replay protection

Each update must use canonical encoding and include protocol/schema version, origin peer and key epoch, monotonic origin sequence or equivalent replay-resistant identifier, unique event ID, causal/state reference where required, payload digest and length, bounded expiry information, and origin signature.

Receivers must validate encoding, signature, credential status, expiry, replay state, size, and policy before accepting an update into durable application state. Duplicate handling must be idempotent and documented.

## 5. Jurisdictional compliance

### 5.1 Cryptographic limits

A signature proves that a key signed an attestation; it does not prove the attestation is true, current, complete, or legally sufficient. A zero-knowledge proof can prove a predicate over committed inputs; it cannot establish that the underlying sanctions dataset is authoritative or complete.

Compliance requires a versioned policy bundle and trusted data-source model. Each decision must identify applicable jurisdiction(s), policy and evaluator versions, authoritative source IDs, dataset snapshot/version, effective timestamp, maximum staleness, attestation issuer and key, validity/revocation status, decision, and reason code.

### 5.2 Enforcement points

Local policy must be evaluated before:
1. Persisting a payload as accepted application state.
2. Executing an action derived from the payload.
3. Relaying the payload where relay itself is regulated or prohibited.

The protocol must distinguish reject, quarantine, accept locally, and relay permitted. A minimal security record for rejected traffic may be required, but retention must be designed against privacy and legal obligations.

### 5.3 ZK proofs and signed attestations

A ZK compliance proof may demonstrate that specified inputs satisfy a published predicate against a committed dataset. Verification must bind the proof system, circuit/version, public inputs, dataset commitment, issuer trust, and freshness. It must not be represented as proof of universal legal compliance.

A signed attestation must bind the exact payload digest, origin identity, jurisdiction, policy version, dataset version, decision, and validity interval. Expiry or revocation must invalidate future admission according to policy.

OFAC lists, FATF standards, MiCA, and local laws are not interchangeable global rule sets. Applicability depends on jurisdiction, parties, activity, and current law. Qualified legal and compliance owners must determine the policy; the protocol can enforce supplied policy, not replace legal analysis.

## 6. Resource and abuse limits

Limits must be explicit, configurable within hard ceilings, and enforced before expensive parsing, proof verification, or durable writes.

Required controls:
- Maximum frame and payload bytes.
- Maximum decoded nesting, collection lengths, and proof/DAG nodes.
- Per-connection and per-peer token buckets.
- Global ingress, egress, and concurrent-verification budgets.
- Bounded handshake and request timeouts.
- Bounded signature/proof work, pending queues, and deduplication state.
- Maximum retransmissions and repair traffic.
- Backpressure and deterministic overload responses.
- Peer quarantine, cooldown, and revocation handling.
- Metrics for rejected bytes, CPU time, queue depth, and rate-limit events.

A 64 KiB payload ceiling may be evaluated as an initial profile, but must not be assumed suitable for every update class. The frame limit must include headers, signatures, proofs, and encoding overhead.

Timeouts alone do not make arbitrary computation deterministic. Use bounded algorithms and explicit operation budgets, enforce deadlines at process boundaries, and test worst-case inputs.

## 7. Workspace integration boundaries

These are proposed contracts, not existing capabilities.

### 7.1 Orchestration

The orchestration layer should submit outbound updates through a future dissemination interface rather than implement unbounded broadcast or treat direct point-to-point RPC as global propagation.

Expose typed outcomes such as accepted, rejected, quarantined, queued, and delivery status unknown. Local execution and network dissemination must remain distinct outcomes.

### 7.2 Datalog policy predicates

Datalog may evaluate versioned predicates such as:
- credential_valid(Peer, AtTime)
- peer_authorized(Peer, Network, Role)
- attestation_fresh(Attestation, AtTime)
- jurisdiction_policy_allows(Origin, PayloadClass, Jurisdiction, PolicyVersion)
- relay_permitted(Peer, PayloadDigest, PolicyVersion)

These are illustrative schema candidates, not existing rules. Required-but-missing inputs must fail closed. Decisions must expose the policy version. An absent fact must never be treated as proof of compliance.

### 7.3 Signed frame and WAL

A future frame format may carry an attestation digest and policy metadata alongside the payload digest. The WAL must preserve the evidence needed for replay and audit: attestation reference, policy version, source-data version, and verification outcome.

A hash alone is not proof of compliance. The referenced signed attestation or verifiable proof must remain available under the defined retention and privacy policy. Define whether rejected payloads are excluded from the application WAL and recorded in a separate bounded security audit stream.

### 7.4 Transport identity

Transport authentication such as mTLS is separate from application peer authorization and origin signatures. Certificate identity must be explicitly bound to the protocol peer identifier and authorized credential. TLS success alone must not admit a peer or authorize an update.

## 8. Verification and release gates

No global-scale claim may be made until corresponding tests and measurements exist.

| Area | Required evidence |
|---|---|
| Identity | Issuer validation, expiry, revocation, key rotation, role and quota tests |
| Sybil model | Explicit trust/economic assumptions and adversarial simulations |
| Gossip | Fanout accounting, duplicate suppression, repair bounds, churn and partition tests |
| Delivery | Reproducible experiments with stated topology, loss, churn and confidence intervals |
| Replay | Duplicate, reordering, expiry, equivocation and restart/recovery tests |
| Compliance | Stale-list, revoked-attestation, jurisdiction conflict, missing-input and policy-version tests |
| ZK | Circuit/version binding, public-input binding, dataset commitment and verifier tests |
| Resource bounds | Worst-case payload, parser, proof, CPU, memory, queue and bandwidth tests |
| WAL | Crash recovery, integrity, evidence-reference retention and deterministic replay tests |
| Operations | Key compromise, trust-root rotation, emergency quarantine and policy rollback drills |

Release gates:
1. Threat model and trust assumptions approved.
2. Wire format and canonicalization frozen and versioned.
3. Policy ownership, data sources and jurisdictional applicability documented.
4. Bounds enforced before expensive operations.
5. Unit, property, fuzz, adversarial and recovery tests pass.
6. Benchmarks demonstrate stated per-node and network-wide bounds.
7. Independent security review completed.
8. Legal/compliance owners approve the applicable policy process.
9. Deployment separately authorized.

## 9. Current-state boundary

This document adds no gossip implementation, peer identity authority, sanctions screening, ZK circuit, legal-policy engine, compliance attestation verifier, WAL schema change, or transport behavior.

At the current PR #141 head, the orchestration crate evaluates caller-supplied Datalog facts and rules; it does not implement the illustrative compliance-policy predicates in section 7.2. It also has no peer dissemination or global relay interface. Its 16 MiB input checks apply to fabric-admission and simulation frames only, and are performed inside operation execution after the request digest has already been computed. They therefore do not establish a general pre-processing request bound or satisfy the complete resource-control requirements in section 6.

It does not modify PR #141 or authorize its merge. It does not authorize production deployment. All requirements above remain unimplemented until built, tested, reviewed, and independently evidenced.
