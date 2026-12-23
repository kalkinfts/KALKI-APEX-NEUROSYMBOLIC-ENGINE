# KALKI APEX BFT Consensus Protocol Specification

Status: **design specification only**. This document does not claim that BFT consensus is implemented. The current `kalki-fabric-runtime` explicitly has no BFT consensus engine. This specification is the acceptance contract for a separately reviewed implementation.

## 1. Non-substitutable security functions

The protocol has two independent gates:

1. **Governance authorization** answers: *may this exact action be proposed?* A threshold approval certificate is bound to canonical action bytes, policy digest, chain ID, world epoch, expiry, proposal nonce, expected parent state root and approval-policy version.
2. **BFT consensus** answers: *which one valid state transition is committed at this height?* Validators independently verify the proposal and authorization certificate, then vote under the consensus protocol below.

An approval certificate is an input to proposal validity. It is not a PREVOTE, PRECOMMIT, quorum certificate, commit certificate, or proof of agreement. Approval participants and validators may overlap, but their roles, keys, domains, and transcripts remain distinct. A threshold signature from governance participants cannot be counted as validator votes.

## 2. Chosen protocol profile

Use a **Tendermint-style, round-based Byzantine state-machine replication protocol** for the first implementation. Do not mix PBFT, HotStuff, Raft, or ad-hoc quorum rules in the same protocol version.

### Fault model

- Validator set size: `n = 3f + 1`.
- Quorum: `q = 2f + 1` distinct, currently eligible validator identities.
- At most `f` validators are Byzantine in an epoch.
- Safety is required under arbitrary message delay, loss, duplication, reordering, and network partition, assuming the fault bound holds and honest validators persist safety-critical state before sending votes.
- Liveness is conditional on eventual synchrony, an eventually stable honest proposer, functioning storage, and eventual delivery between enough honest validators. No asynchronous protocol can promise bounded-time liveness during an indefinite partition.
- A four-validator, one-fault cluster is the minimum local protocol test profile, not evidence of independent failure domains or global production security.

Quorum intersection: any two quorums of size `2f+1` in a set of `3f+1` validators intersect in at least `f+1` identities. Since at most `f` are Byzantine, at least one member of that intersection is honest. The locking and durable-vote rules below are still required; quorum arithmetic alone is not a complete consensus protocol.

## 3. Consensus identity and signed message domain

Every signed consensus message MUST bind all of:

- protocol name and version;
- chain ID and consensus domain;
- world/state epoch;
- validator-set hash and membership version;
- height;
- round;
- step (`PROPOSAL`, `PREVOTE`, or `PRECOMMIT`);
- block digest, or the canonical NIL value;
- proposer identity where applicable;
- referenced proof/certificate digest where applicable.

Use a dedicated consensus signing domain, distinct from application-frame, governance-approval, TLS-certificate-binding, and key-rotation domains. Verify the validator is a member of the exact validator set named by the message. Reject unknown, revoked, stale-epoch, malformed, non-canonical, duplicate, or incorrectly scoped messages before state mutation.

The signed bytes must have a single canonical encoding. The first implementation may use the repository's explicitly versioned postcard profile only if it rejects non-canonical encodings by decode/re-encode equality and pins cross-version test vectors. Do not describe postcard as canonical CBOR or RFC 8949.

## 4. Height/round state machine

Each validator maintains durable state for the current height:

- current round and step;
- proposal(s) observed for each round;
- `locked_round` and `locked_block_hash`, if any;
- `valid_round` and its verified PREVOTE certificate, if any;
- the validator's one PREVOTE and one PRECOMMIT per height/round;
- verified vote sets and commit certificates;
- last committed height, block hash, and application state root;
- validator-set hash and epoch history.

### 4.1 Proposer selection

Select the proposer deterministically from the committed validator set using a documented weighted round-robin rule. The selection function MUST be deterministic across implementations, bounded, and tested for overflow and membership changes. A proposer is not trusted: every proposal is independently validated by every receiving validator.

### 4.2 PROPOSAL

A proposal includes height, round, proposer identity, parent commit certificate, canonical block bytes/digest, expected pre-state root, expected post-state root, deterministic transition version, and any required governance approval certificate.

A validator accepts a proposal for consideration only if:
- the proposer is the scheduled proposer for that height and round;
- chain, epoch, validator-set hash, height and parent certificate match local committed state;
- the block encoding and digest are valid and within resource limits;
- the transition is deterministic and locally validates against the expected pre-state;
- governance authorization is valid when policy requires it;
- the proposal is safe relative to the validator's lock, as specified below.

Invalid proposals are rejected and never become eligible for a non-NIL vote.

### 4.3 PREVOTE

An honest validator signs at most one PREVOTE value (a block hash or NIL) for each height/round.

- If it has a valid proposal and is unlocked, it may PREVOTE that block.
- If it is locked on the same block, it may PREVOTE that block.
- If it is locked on another block, it may change its vote only when the proposal carries a valid PREVOTE certificate for that block in a round strictly greater than the validator's locked round; otherwise it PREVOTEs NIL.
- If no valid proposal is available before the round's proposal timeout, it PREVOTEs NIL.
- A timeout is not a vote and never creates finality.

Persist the vote and updated safety state atomically before transmitting the signed vote. A crash after persistence but before network send must recover and retransmit the exact same vote, never sign a conflicting vote.

### 4.4 PREVOTE certificate and lock

A PREVOTE certificate for block `B` at height `H`, round `R` consists of at least `2f+1` distinct valid PREVOTEs for the same `(chain, epoch, validator-set hash, H, R, B)`.

Upon observing a valid PREVOTE certificate:
- record `valid_round = R` and its certificate;
- lock on `B` at round `R` if the local protocol transition rules permit it;
- enter the PRECOMMIT step.

A certificate for NIL advances round progress but does not lock a block.

### 4.5 PRECOMMIT

An honest validator signs at most one PRECOMMIT value per height/round.

- PRECOMMIT `B` only after verifying a PREVOTE certificate for `B` in that same height and round and ensuring its lock rule permits `B`.
- Otherwise PRECOMMIT NIL.
- Persist the PRECOMMIT and lock state atomically before transmission.
- Duplicate votes are idempotent; conflicting signatures from one validator for the same height/round/step are evidence of equivocation and are retained as evidence, not counted twice.

### 4.6 Commit

A block commits only when a validator verifies at least `2f+1` distinct valid PRECOMMITs for the same non-NIL block at the same chain, epoch, validator-set hash, height and round, and verifies the corresponding PREVOTE certificate and parent linkage.

The commit certificate MUST contain or reference the complete authenticated vote set and its canonical digest. A timeout, governance approval, HLC timestamp, actor sequence, anti-entropy convergence, signed event, or application-frame signature is never a commit certificate.

Execute the deterministic application transition only after commit verification. The execution layer must atomically persist the commit certificate, block, resulting state root and new committed height. Re-execution after restart must be idempotent and reproduce the same root.

## 5. Round changes and liveness

A validator advances rounds using bounded proposal, prevote and precommit timeouts with deterministic exponential backoff and a configured maximum. Timeout messages are authenticated and scoped to chain, epoch, validator-set hash, height and target round.

A round-change certificate is not itself a commit certificate. It only proves participation in progress toward a later round. The next proposer must include the highest valid PREVOTE certificate it knows for the height, with the associated block and round. Recipients independently verify it and apply the lock/unlock rule before voting.

The implementation must specify:
- deterministic timeout progression and overflow handling;
- how validators gossip missing votes and certificates;
- how a new proposer obtains the highest valid-round certificate;
- how an honest validator safely handles a proposal that omits or misstates a higher certificate it has already observed;
- restart recovery of round, lock, valid-round and vote state;
- bounded storage and garbage collection only after a verified checkpoint;
- behavior when quorum is unavailable (halt finality; never lower the quorum).

Do not claim liveness under permanent partitions or when more than `f` validators are faulty.

## 6. Membership and epoch changes

Membership changes are state transitions committed by the current validator set. The new set becomes active only at a specified next height/epoch boundary recorded in the committed block. Every vote and certificate is bound to the validator-set hash and epoch. No node may combine votes across sets or epochs.

Define and test:
- old-set authorization of the exact new set;
- duplicate and malformed validator identities;
- key rotation and revocation;
- minimum overlap or explicit handoff rule between epochs;
- state sync and checkpoint verification for a joining validator;
- removal of a validator without allowing its old key to vote in the new epoch;
- recovery when a membership-change block is committed but a node crashes before activating the new set.

Do not permit governance approval to silently rewrite validator membership outside consensus.

## 7. Governance approval integration

Governance authorization is verified before a block is eligible for PREVOTE. It must be bound to the exact action digest and policy context. The authorization certificate records signer identities, key epochs, policy threshold, proposal nonce, expiry and transcript/certificate digest.

Consensus validators independently verify the approval certificate. The approval threshold and validator quorum are evaluated separately:
- approval threshold satisfied + no BFT commit = authorized but not committed;
- BFT quorum without required approval = invalid proposal and must not commit;
- both satisfied = eligible to commit, subject to all deterministic validity and lock rules.

Never add governance signers to the validator quorum unless they are independently enrolled validators and their validator vote is separately signed in the consensus domain.

## 8. Required implementation boundaries

The implementation must be a dedicated consensus module/crate with a pure deterministic transition core and explicit persistence/network adapters. It must not conflate:
- peer authentication with validator authorization;
- transport TLS with consensus signatures;
- signed application frames with votes;
- anti-entropy with consensus;
- HLC ordering with agreement;
- CRDT convergence with finality;
- governance threshold approval with BFT quorum;
- local CLI actor labels with cryptographic identities.

Consensus messages may use the existing QUIC transport only after a versioned consensus message envelope and per-peer quotas are implemented. Do not add a second ledger. Reuse the existing durable storage abstractions only after proving atomic persistence of vote/lock state and commit records. If the current redb actor ledger cannot provide the required atomicity, add a narrow consensus-store interface and a tested redb implementation.

## 9. Mandatory adversarial acceptance suite

The consensus implementation is not accepted until tests cover at least:

1. Four validators, `f=1`, normal proposal/prevote/precommit/commit.
2. Five or more validators with derived `f` and exact quorum arithmetic.
3. One Byzantine validator equivocates on PREVOTE; it counts at most once and produces retained evidence.
4. One Byzantine validator equivocates on PRECOMMIT; conflicting blocks never both commit.
5. Two conflicting proposals in the same round.
6. Two conflicting commit-certificate attempts with overlapping quorums; verify honest-intersection and lock safety.
7. Delayed, duplicated, reordered and replayed proposals/votes/certificates.
8. Partition with fewer than quorum: no commit; heal and recover safely.
9. Partition where one side has exactly quorum: only one valid block may commit under the protocol's locking rules.
10. Leader crash before proposal, after proposal, after PREVOTE quorum, and after PRECOMMIT quorum.
11. Validator crash after durable vote but before send; restart retransmits the same vote and never signs a conflicting vote.
12. Round timeout, NIL votes, round change, and recovery of the highest valid-round certificate.
13. A stale or missing valid-round certificate cannot unlock a validator.
14. Validator key rotation, revocation, epoch transition and replay of old-epoch votes.
15. Malformed/non-canonical messages, wrong chain ID, wrong validator-set hash, wrong height, wrong step and wrong signature domain.
16. Deterministic state transition mismatch and pre/post-state-root mismatch.
17. Required governance approval absent, expired, wrong action digest, wrong policy digest, insufficient threshold, and duplicate signer.
18. Resource exhaustion: oversized vote sets, excessive rounds, unknown peers, queue pressure and bounded certificate aggregation.
19. Restart from every safety-critical persisted state boundary.
20. Differential replay: every honest node reaches the same committed height, block digest and state root from the same valid message history.

Tests must assert both **safety** (no two conflicting blocks commit at one height) and **liveness under the stated eventual-synchrony assumptions** (a valid block eventually commits when an honest proposer and quorum are available). Randomized tests must record seeds and be reproducible. Include a model-checking or exhaustive small-state exploration for the four-validator, one-fault profile before production consideration.

## 10. Deployment gates and non-claims

Before a pilot:
- independent protocol review and threat-model review;
- formal/exhaustive safety exploration of the state machine;
- multi-process tests with separate keys and data directories;
- fault-proxy tests across independent processes;
- crash/restart tests around every durable vote and commit boundary;
- load, memory, queue, disk and certificate-size ceilings;
- validator-set ceremony, key backup/revocation and incident runbooks;
- backup/restore drills and state-sync verification;
- monitoring for equivocation, quorum loss, stalled rounds, invalid certificates and disk pressure.

Four processes on one host validate protocol mechanics only; they do not establish independent failure domains. CI green is necessary but not sufficient for production security.

**Current implementation status:** specification only. Existing APEX transport, signed frames, WAL, actor ledger and anti-entropy tests are useful prerequisites, but none is BFT consensus. No BFT finality, production deployment, external audit, or production readiness is claimed.
