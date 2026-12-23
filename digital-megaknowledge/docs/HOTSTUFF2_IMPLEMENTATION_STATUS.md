# KALKI APEX HotStuff-2 implementation status

## Protocol selection

The target is the protocol in Dahlia Malkhi and Kartik Nayak, *HotStuff-2: Optimal Two-Phase Responsive BFT* (IACR ePrint 2023/397), not a generic Tendermint state machine and not the simple two-chain modification of original HotStuff.

Primary source: https://eprint.iacr.org/2023/397

HotStuff-2 operates in partial synchrony with n = 3f + 1 and 2f + 1 quorum. Its two-phase view protocol has:
- a PREPARE vote and QC for a block;
- a second VOTE2 phase whose votes bind the PREPARE QC;
- a double certificate used by the next view to commit the certified block and its ancestors;
- per-replica highest-certificate / locked-block state;
- leader status collection when the previous view did not produce the responsive double-certificate fast path;
- an epoch-based pacemaker: groups of f+1 views, timeout wishes, and a 2f+1 timeout certificate at epoch-view boundaries.

Do not replace these steps with "two consecutive ordinary QCs" unless the exact HotStuff-2 paper's lock, status and pacemaker rules are also implemented and proven. A generic timeout quorum is not the complete HotStuff-2 pacemaker.

## What is currently in the repository

The new `kalki-hotstuff2` crate is an initial compilable protocol-kernel target. It currently contains:
- validator-set validation for n = 3f + 1;
- Ed25519 proposal and vote authentication with explicit protocol domains;
- distinct PREPARE and VOTE2 vote domains;
- quorum-certificate verification with distinct signer counting;
- a two-phase certificate binding VOTE2 to the PREPARE-QC digest;
- timeout-certificate signature/quorum verification restricted to epoch-view boundaries;
- signed epoch-wish messages and an `EpochSyncCertificate` requiring 2f+1 distinct validator wishes at views divisible by f+1;
- durable epoch-sync certificate WAL records, replay verification during recovery, and a pacemaker API that fsyncs the certificate before advancing;
- protobuf messages and RPC declarations for epoch-wish submission and epoch-sync broadcast;
- a bounded exponential timeout primitive;
- append-only CRC-framed consensus WAL with fsync and partial-tail recovery;
- tests for quorum arithmetic, duplicate signer rejection, tamper/domain rejection, two-phase certificate binding, and WAL recovery.

This is not yet a complete HotStuff-2 implementation. The epoch-boundary wish quorum and durable certificate transition are implemented as a protocol primitive, but distributed wish fan-out/collection, leader relay among the t+1 epoch leaders, status-certificate collection and highest-lock reconciliation, responsive double-certificate fast-path integration, complete view transition rules, a network reactor, validator-set reconfiguration, and independent multi-process fault testing remain open gates. The implementation must not be represented as the complete paper pacemaker.

## Authentication and certificate representation

The current code uses individual Ed25519 signatures in a QC so that every signer can be independently checked and equivocation evidence remains inspectable. The protobuf contract therefore carries repeated signed votes rather than trusting a bare 64-byte aggregate plus a caller-provided bitmask.

FROST is a separate optimization/cryptographic integration. It requires:
- distributed key generation over authenticated, confidential peer channels and a consistent broadcast channel;
- explicit participant-ID to validator-ID mapping;
- unique nonce generation and a durable nonce-consumption policy;
- transcript binding to protocol, epoch, view, height, phase, block digest and validator-set hash;
- robust handling of missing, duplicate and malicious participants;
- share refresh / key rotation and recovery drills.

Do not reuse the sample code's signing nonces. Do not claim that FROST threshold signatures are currently used by this crate.

## Canonical payload and zkVM binding

The consensus kernel accepts caller-supplied canonical-payload and zk-receipt verification callbacks. This is deliberate: a byte vector is not proof of canonical CBOR, and a non-empty receipt is not proof verification.

The RISC Zero guest must commit a journal containing at least:
- protocol/epoch domain;
- guest image ID;
- transition version;
- previous state root;
- canonical input-batch digest;
- public-input digest;
- resulting state root;
- explicit arithmetic / overflow policy.

The host must verify the receipt against the pinned image ID and extract the journal. For compressed edge/on-chain verification, use RISC Zero's documented recursive receipt flow: composite -> succinct -> Groth16. Groth16 compression is a proving operation, not a property obtained by merely including opaque proof bytes in a proposal. Verification must bind the exact public journal values to the proposed block.

RISC Zero documentation:
- https://dev.risczero.com/api/zkvm
- https://dev.risczero.com/api/zkvm/composition
- https://dev.risczero.com/api/2.0.0/recursion

## eBPF boundary

XDP may reject malformed frames, unsupported protocols, wrong destination ports, and incorrect fixed domain tags before user-space allocation. It does not authenticate a sender, validate a signature, prove replay-freedom, or establish consensus. The user-space QUIC/consensus service must perform complete framing, peer authorization, signature, epoch, nonce, payload, proof and quota checks.

The supplied C example is not production-ready: it assumes IPv4 without validating IHL bounds/fragmentation and does not check UDP length against the IP packet length. A hardened implementation must validate Ethernet/VLAN handling, IPv4 IHL/total length/fragments, UDP length, header alignment and verifier bounds, and must keep a user-space authentication gate.

## Deployment and evidence gates

1. Compile/test the consensus crate on every supported CI target.
2. Complete the paper-specific HotStuff-2 status and pacemaker implementation, then model-check safety for n=4, f=1.
3. Add crash tests around every durable vote, lock, QC and commit boundary.
4. Run four or more validator processes with independent keys, WALs and data directories.
5. Inject partitions, message loss/reorder/duplication, leader crashes, disk failures, replay and Byzantine equivocation.
6. Demonstrate safety during arbitrary partitions and liveness only under the stated eventual-synchrony assumptions.
7. Add the selected RISC Zero host/guest build and actual receipt verification, including Groth16 proving in a separate optional CI job.
8. Add FROST DKG, signing, refresh and nonce-safety tests only after the Ed25519 QC path is correct.
9. Add Docker Compose for local fault tests; Kubernetes manifests only after health, storage, identity and recovery contracts exist.
10. Obtain independent consensus and cryptographic review before any production claim.

No sub-10ms proof verification, confidential-computing protection, independent failure domains, production deployment, or external audit is claimed by the current code.
