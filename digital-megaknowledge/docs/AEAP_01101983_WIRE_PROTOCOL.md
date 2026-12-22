# KALKI:01101983 Wire Anti-Entropy Protocol (AEAP) v1

Status: **protocol proposal + deterministic reference model**. The Python module
`python/apex_spec/anti_entropy.py` is an executable in-memory simulator. It is
not a QUIC implementation, durable store, signature verifier, or production node.

## 1. Consistency model

AEAP v1 replicates an append-only set of actor-authored event streams.

- Each actor has exactly one authorized writer per key epoch.
- An actor's events form a hash chain: sequence starts at 1 and each event names
  the previous event digest.
- A peer's replicated state is the set union of verified events.
- The materialized event set and Merkle root are independent of arrival order.
- Duplicate delivery is idempotent.
- A second digest for the same `(actor, epoch, sequence)` is an
  `ACTOR_FORK`: quarantine the stream and require key/actor recovery. Never
  resolve a fork by wall-clock time or confidence score.
- Different actors may concurrently append. This protocol does not impose a
  total order across actors and does not claim linearizable multi-key writes.

Strong eventual convergence follows when peers retain valid events, the actor
identity is unique per stream, and fair anti-entropy retries eventually deliver
all missing events. It does not provide Byzantine consensus or finality.

## 2. Wire transport and security

Production transport profile:

- QUIC v1 over TLS 1.3 with mutual authentication.
- Require certificate-to-actor authorization against a separately managed,
  signed trust registry. A self-presented public key is not trust.
- Disable QUIC 0-RTT for all mutating protocol messages. 0-RTT replay can
  duplicate application requests; only idempotent read-only inventory queries
  may be considered for early data.
- Authenticate the complete message header and body. Event signatures use
  Ed25519 over the canonical event body, with key epoch and protocol domain
  included in the signed bytes.
- Persist accepted actor high-water marks and event digests atomically with the
  event log before sending ACK.
- Apply connection, peer, event-count, byte, CPU, and outstanding-request caps.
  Enforce per-peer token buckets and a maximum hop count at the gossip layer.
- Treat country code as routing/partition metadata, never as proof of identity,
  jurisdiction, residency, or authorization.

The namespace marker `01101983` is public protocol metadata, not a secret,
password, HKDF key, signing key, or authority token.

## 3. Canonical event

The production binary encoding is deterministic CBOR (RFC 8949, preferred
serialization). The current Python harness uses strict canonical JSON only to
keep its simulation dependency-free; its digests are model digests, not
wire-compatible production event hashes. The simulator rejects floating-point
payload values and limits integers to the interoperable JSON safe-integer range;
production CBOR payload schemas must define exact integer widths. It models one
active epoch per actor;
production event identity includes (actor, epoch, sequence), with a separately
authorized key for each epoch.

Required event fields:

| Field | Type | Rule |
|---|---|---|
| `proto` | text | exactly `01101983` |
| `schema` | uint | supported schema version |
| `actor` | bytes/text | registry-bound actor identifier |
| `epoch` | uint | authorized key epoch |
| `seq` | uint | strictly increasing from 1 per actor+epoch |
| `prev` | bytes32 | prior event digest or actor-specific genesis digest |
| `payload_hash` | bytes32 | hash of canonical payload bytes |
| `payload` | bytes | bounded canonical application payload |
| `sig` | bytes64 | Ed25519 signature over domain-separated canonical fields |

Digest construction is domain separated. The actor genesis digest binds the
protocol, schema, actor ID, and epoch. An event digest binds every field except
the signature; the signature authenticates that digest. Implementations must
publish test vectors before claiming cross-language interoperability.

## 4. Message types

Every message has an authenticated session header:

`{ proto, schema, session_id, sender_actor, sender_epoch, message_id, body }`

The entire canonical header and body are authenticated by the session. Mutating
batches additionally carry individually signed events.

### HELLO (inventory exchange)

`HELLO { peer_id, protocol_versions, limits, actor_heads, state_root }`

`actor_heads` is a sorted map:
`actor -> { epoch, seq, digest }`.
`state_root` commits to the sorted event-digest set. An inventory is a hint;
it never authorizes data or replaces event verification.

### RANGE_REQUEST

`RANGE_REQUEST { request_id, actor, epoch, from_seq, through_seq, max_events, max_bytes, expected_previous_digest }`

Ranges are inclusive, contiguous, and bounded. The responder may return a
shorter prefix but must never exceed either budget. A request whose predecessor
does not match the requested range is rejected with `RANGE_ANCHOR_MISMATCH`.

### EVENT_BATCH

`EVENT_BATCH { request_id, actor, epoch, first_seq, last_seq, events, batch_digest }`

Events are ordered by sequence and must be contiguous. The receiver verifies
the batch size, each event's canonical encoding, authorized epoch, signature,
sequence, predecessor chain, and digest before applying any event. A batch is
atomic: no partial prefix is committed if a later frame fails validation.

### CHECKPOINT_PROOF (membership evidence)

`CHECKPOINT_PROOF { checkpoint_root, leaf_count, entries: [{ event_digest, leaf_index, siblings: [{ hash, sibling_is_left }] }] }`

Each proof reconstructs the domain-separated Merkle root from one event digest,
its leaf index, the total leaf count, and its ordered sibling path. The root
commitment includes the leaf count; proof verification checks path direction,
width reduction, and duplicate-last padding. A valid inclusion proof establishes membership in
that checkpoint's event set; it does not establish checkpoint freshness,
signer authority, or global consensus. The checkpoint itself must be signed by
an authorized key and compared against the receiver's monotonic trusted
checkpoint policy.

### ACK / NACK

`ACK { request_id, accepted_through, actor_head_digest, state_root }`

ACK is sent only after durable commit. NACK carries a bounded machine-readable
reason such as `BAD_SIGNATURE`, `ACTOR_FORK`, `SEQUENCE_GAP`,
`RANGE_ANCHOR_MISMATCH`, `BYTE_BUDGET_EXCEEDED`, or `EPOCH_REVOKED`.
Do not return secret key material or raw internal exception traces.

### CHECKPOINT (optional, later phase)

A checkpoint is a signed statement over the canonical state root, actor-head
map digest, schema, epoch, and checkpoint sequence. A checkpoint is not a
global consensus certificate unless its signer set and threshold policy are
explicitly defined and independently verified.

## 5. Anti-entropy algorithm

1. Establish an authenticated QUIC session and authorize the peer actor.
2. Exchange HELLO inventories. Reject unsupported protocol/schema versions.
3. Compare per-actor high-water marks. If the remote sequence is behind, request
   the missing inclusive range beginning at remote sequence + 1.
4. Responder exports a contiguous prefix constrained by both event and byte
   budgets. The receiver verifies the whole batch before one durable transaction.
5. Receiver ACKs the committed actor head and resulting state root.
6. Repeat inventory exchange after timeout, disconnect, restart, or NACK.
   Retries are bounded with exponential backoff and jitter; the deterministic
   test harness fixes the random seed.
7. If the same actor+epoch+sequence appears with a different digest, quarantine
   that actor stream. Do not silently choose a winner.
8. If an actor's key is revoked, stop accepting new events under that epoch.
   Historical signatures remain verifiable against the archived trust record;
   revocation does not rewrite history.

For each actor, the sender transmits only the range after the receiver's
verified high-water mark. This is simple and auditable, but does not yet provide
compact set reconciliation for very large divergent histories. IBLT/Bloom
acceleration can be added later as a hint layer; the event-chain verifier remains
authoritative.

## 6. Recovery protocol

On startup:

1. Open the durable event log and verify every segment digest and predecessor.
2. Rebuild actor sequence indexes and the sorted event-digest Merkle root.
3. Compare rebuilt heads/root with the last atomically committed metadata record.
4. If they match, mark the node `READY`.
5. If a tail is incomplete, truncate only to the last verified durable boundary,
   record the recovery decision, and replay from the verified checkpoint.
6. If an interior frame, signature, predecessor, or checkpoint is invalid,
   quarantine the store; do not guess a repair or overwrite the evidence.
7. Rejoin peers using HELLO and bounded RANGE_REQUEST/EVENT_BATCH exchanges.
   A remote root alone is insufficient to authorize rollback or state replacement.

The durable adapter must commit event bytes, actor high-water metadata, and
checkpoint metadata in one transaction. The ACK boundary is after that commit.
Backups must be tested by restore into an isolated empty store, not by checking
that a backup file merely exists.

## 7. Resource bounds and failure behavior

Recommended initial profile (tune with measured workloads):

- 128 events per batch; 1 MiB maximum encoded batch; 256-byte actor ID.
- At most 16 concurrently active replication peers per node.
- At most 4 outstanding range requests per peer.
- No unbounded in-memory event queue; apply backpressure when durable writes lag.
- Per-peer byte and request token buckets; disconnect on repeated invalid proofs.
- Sequence gap: reject entire batch and request the missing prefix.
- Duplicate event: idempotent success only when the digest matches exactly.
- Actor fork: quarantine; never LWW-resolve.
- Disk-full / fsync / transaction error: no ACK, stop accepting new writes if
  durable ordering cannot be maintained.
- Clock skew does not affect event order. HLC may be carried for diagnostics,
  but actor sequence and causal predecessor are authoritative.

## 8. Deterministic recovery harness

Run:

`python -m pytest tests/test_anti_entropy_recovery.py -q`

The harness covers duplicate delivery, atomic rejection of gaps, actor forks,
event/byte budgets, Merkle inclusion-proof verification, snapshot tamper
detection, restart recovery, packet loss,
duplication, reordering, partition healing, and deterministic convergence.
It models transport faults in one process; it does not prove QUIC behavior,
crash-consistency of redb/RocksDB, cryptographic interoperability, or BFT safety.

## 9. Integration sequence

1. Keep the existing `kalki-event-ledger` as the durable local journal.
2. Add an adapter that exports verified contiguous actor ranges from ledger
   frames and applies verified batches transactionally.
3. Persist actor/epoch indexes and checkpoint roots beside the journal.
4. Wire the protocol state machine into `kalki-pcas-runtime`: replication
   admission is a capability-gated operation, and a replication failure cannot
   bypass the PCAS denial/quarantine path.
5. Add Ed25519 trust-registry and key-rotation verification before enabling
   network ingestion.
6. Add QUIC transport, network partition tests, power-loss tests, restore drills,
   load tests, and externally witnessed checkpoints before a production pilot.

## 10. Explicit non-guarantees

AEAP v1 is not HotStuff, Raft, BFT consensus, global linearizability, a
zero-knowledge proof system, a storage durability guarantee, or a production
QUIC implementation. The simulator demonstrates the protocol's bounded
event-stream and recovery semantics under modeled faults only.
