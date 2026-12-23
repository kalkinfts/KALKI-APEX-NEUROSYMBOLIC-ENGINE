# Utopia3000 Apex Distributed Ledger (U-ADL): protocol corrections and implementation gates

Status: architecture proposal; not a deployed ledger or a demonstrated global standard.

Genesis domain: `0x01101983` (decimal 17,899,907). This is an application-domain identifier only. It is not a secret, signing key, randomness source, or proof of identity.

## 1. Claims that are not accepted as engineering guarantees

The supplied design contains goals, not measured results. The following claims are rejected until supported by executable implementations, formal arguments and reproducible benchmarks:

- **O(1) global verification:** a succinct recursive proof can make the proof independent of the full history's size in practical terms, but verification still has costs in proof bytes, cryptographic operations, public-input size, memory and verifier implementation. It does not make transaction execution or data availability O(1).
- **Infinite throughput:** finite hardware, network bandwidth, storage, proof generation and data availability impose finite limits. Horizontal scaling is bounded by cross-shard dependencies, replication and consensus.
- **Absolute finality:** finality is conditional on the consensus assumptions, validator membership, key security, network model and correct implementation. No cryptographic system has unconditional finality.
- **Topological sorting eliminates double-spends:** it does not. A deterministic total ordering plus an atomic state transition that checks and consumes each UTXO input is required. Conflicting transactions must have a specified deterministic winner/rejection rule.
- **VDF eliminates front-running:** a VDF delays computation; it does not hide transaction contents or prevent order manipulation. Commit-reveal, threshold-encrypted mempools, batch auctions and/or fair-ordering protocols address different parts of this problem.
- **MMR is the complete state database:** an MMR is an append-only history commitment. It is not a mutable key-value state tree or a UTXO set. Keep the history MMR separate from authenticated state commitments.
- **All regional systems are surpassed:** comparative superiority requires a defined benchmark suite, threat model, interoperability test and independent results. No such result is claimed.

## 2. Cryptographic profile

### 2.1 Post-quantum signatures

Use NIST-standardized ML-DSA (FIPS 204) as the initial PQ signature profile, with pinned implementation versions, test vectors, domain-separated messages and strict key/certificate lifecycle. Do not use SIKE as a fallback: SIKE was cryptanalytically broken and is not an acceptable security fallback.

SM2 and SM9 are not post-quantum algorithms. If a deployment requires them for a specific jurisdiction or existing PKI, treat them as a separate interoperability/compliance profile. A hybrid policy must explicitly define whether both signatures are mandatory, which trust roots apply, how identities map, and how algorithm downgrade is prevented. Do not describe a concatenation of algorithms as a proven hybrid signature scheme.

Do not claim threshold ML-DSA until a concrete threshold protocol/library is selected and its security model, distributed key generation, share refresh, transcript binding, nonce/randomness rules and adversarial tests are documented. FROST over ristretto255 is not a post-quantum signature scheme and is not a substitute for threshold ML-DSA.

### 2.2 Proof-carrying transitions

The proof statement must bind, at minimum:

- protocol ID and version;
- genesis/domain ID;
- validator-set hash and consensus epoch;
- previous finalized state root;
- canonical transaction-batch digest;
- execution ruleset / Wasm module hash;
- resulting MMR root and authenticated-state root;
- transaction count, resource/gas totals and overflow policy.

The host must verify the actual proof against a pinned verifier and verifier key/configuration, then compare every public journal field with the consensus proposal. A non-empty proof byte string, a caller-supplied boolean or an unpinned verifier is not verification.

Recursive proof systems are separate from consensus. A proof of correct execution does not prove that the proposed state was finalized by the validator quorum, nor that data required to reconstruct the state is available.

## 3. Consensus and DAG ordering

The current repository contains a HotStuff-2 kernel, not an asynchronous BFT DAG protocol. Do not relabel it PQ-aBFT. The existing HotStuff-2 design is partially synchronous and currently uses Ed25519 authenticated votes.

A genuinely asynchronous BFT design requires an explicitly selected protocol with its randomness/common-coin assumptions, reliable broadcast or equivalent dissemination, quorum intersection, adaptive-corruption model, termination argument and proof. Deterministic asynchronous consensus cannot guarantee termination in a fully asynchronous network with even one crash failure; randomized protocols make different probabilistic guarantees.

For a DAG ledger, define:
1. authenticated vertex identity and parent references;
2. deterministic causal/topological ordering, including a stable tie-break;
3. transaction conflict sets and per-input UTXO consumption;
4. atomic state transition and overflow policy;
5. finality rule and equivocation handling;
6. data availability and reconstruction guarantees;
7. recovery, pruning and checkpoint rules.

Parallel execution is allowed only for transactions proven independent by read/write-set or conflict-graph analysis. The merge result must be deterministic and equivalent to the specified canonical serial order.

## 4. State commitments

Maintain distinct commitments:
- **History MMR:** append-only transaction/observation history, with inclusion proofs and peak/bagging rules.
- **Authenticated state map:** key/value state and UTXO membership/non-membership proofs, with versioned canonical key/value encoding.
- **Consensus commitment:** finalized DAG/round certificate and validator-set context.
- **Availability commitment:** erasure-coded chunk commitments plus a protocol that establishes retrievability; a hash alone does not establish availability.

The repository's `kalki-merkle-db::sparse` module is an initial 256-level sparse Merkle map with redb atomic writes and inclusion/non-inclusion proof APIs. It is not an MMR, UTXO ledger, DAG consensus engine, or production database certification. It requires successful exact-head CI, independent reference-vector tests, randomized differential tests, corruption/recovery tests and performance measurements before promotion.

## 5. Deterministic execution

The execution function must be a pure transition over canonical bytes and an explicit state snapshot. Required gates:

- versioned canonical encoding; reject duplicate fields, non-canonical integers, invalid UTF-8 where required, unknown critical fields and oversized payloads;
- transaction ID includes chain/domain, sender or account, nonce, expiry/epoch and canonical payload digest;
- replay protection is scoped by domain, signer/account and nonce, with checked monotonic updates;
- deterministic conflict ordering and atomic UTXO input consumption;
- checked arithmetic for every debit, credit, fee, counter and height;
- explicit Wasm feature set, deterministic host calls, metering, memory/table/stack limits, no ambient clock/randomness/network/filesystem access;
- transactional state updates: either all writes and the new root commit, or none do.

Do not derive a state root from unordered maps or platform-dependent serialization. Do not parallelize conflicting writes.

## 6. Implementation sequence and acceptance evidence

1. Stabilize the sparse authenticated-state map and add randomized differential tests against a simple in-memory reference implementation.
2. Add a separately specified MMR crate with append, peak decomposition, bagging, inclusion proofs and tamper tests.
3. Add a canonical transaction envelope and replay/nonce module with property tests.
4. Implement UTXO transition staging with atomic input-consumption and deterministic conflict rejection.
5. Add Wasm execution policy and gas/memory accounting with adversarial modules and deterministic replay tests.
6. Integrate one real proof system end-to-end: guest build, proving, pinned verifier, journal binding and negative tests.
7. Select and implement a DAG consensus protocol only after its model and safety/liveness assumptions are explicit.
8. Add multi-process network tests, crash/recovery tests, data-availability tests, reproducible throughput/latency measurements and independent security review.

No throughput, finality, PQ-security, recursive-proof, global-scale, regulatory-compliance or production-readiness claim is made until the corresponding acceptance evidence exists.
