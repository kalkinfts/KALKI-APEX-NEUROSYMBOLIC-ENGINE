//! Durable per-actor append-only streams for the KALKI 01101983 protocol.
//!
//! Each actor has an independent monotonic sequence and BLAKE3 predecessor chain.
//! An append updates the event row and that actor's head in one redb write
//! transaction. This crate provides persistence and integrity, not actor
//! authentication, transport, global consensus, or Byzantine fault tolerance.
//! Callers MUST authenticate an envelope before passing its payload to append
//! or apply_remote.

use anyhow::{anyhow, bail, ensure, Context, Result};
use kalki_datalog::{DatalogEngine, Fact, Rule};
use redb::{Database, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

pub const PROTOCOL_ID: u64 = 1_101_983;

const FRAME_DOMAIN: &[u8] = b"KALKI-01101983-PARTITIONED-EVENT-V1\0";
const ROOT_DOMAIN: &[u8] = b"KALKI-01101983-PARTITIONED-ROOT-V1\0";
const MAX_ACTOR_BYTES: usize = 256;
const MAX_PAYLOAD_BYTES: usize = 1024 * 1024;
const MAX_REPLAY_EVENTS: u64 = 100_000;
const KNOWLEDGE_EVENT_VERSION: u16 = 2;
const KNOWLEDGE_STATE_DOMAIN: &[u8] = b"KALKI-01101983-DATALOG-PARTITION-STATE-V2\0";

const EVENTS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("actor_events_v1");
const HEADS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("actor_heads_v1");
const META: TableDefinition<&[u8], &[u8]> = TableDefinition::new("partitioned_meta_v1");

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ActorEvent {
    pub protocol: u64,
    pub epoch: u32,
    pub actor: String,
    pub sequence: u64,
    pub previous_hash: [u8; 32],
    pub payload: Vec<u8>,
    pub digest: [u8; 32],
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ActorHead {
    pub sequence: u64,
    pub digest: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApplyOutcome {
    Applied(ActorHead),
    Duplicate(ActorHead),
}

pub struct PartitionedLedger {
    db: Database,
    epoch: u32,
}

impl ActorEvent {
    fn calculate_digest(&self) -> Result<[u8; 32]> {
        validate_actor(&self.actor)?;
        ensure!(self.payload.len() <= MAX_PAYLOAD_BYTES, "payload exceeds configured maximum");
        let actor_len = u16::try_from(self.actor.len()).context("actor length overflow")?;
        let payload_len = u32::try_from(self.payload.len()).context("payload length overflow")?;
        let mut hasher = blake3::Hasher::new();
        hasher.update(FRAME_DOMAIN);
        hasher.update(&self.protocol.to_be_bytes());
        hasher.update(&self.epoch.to_be_bytes());
        hasher.update(&actor_len.to_be_bytes());
        hasher.update(self.actor.as_bytes());
        hasher.update(&self.sequence.to_be_bytes());
        hasher.update(&self.previous_hash);
        hasher.update(&payload_len.to_be_bytes());
        hasher.update(&self.payload);
        Ok(*hasher.finalize().as_bytes())
    }

    pub fn verify(&self, expected_epoch: u32, expected_sequence: u64, expected_previous: &[u8; 32]) -> Result<()> {
        ensure!(self.protocol == PROTOCOL_ID, "protocol namespace mismatch");
        ensure!(self.epoch == expected_epoch, "event epoch mismatch");
        ensure!(self.sequence == expected_sequence, "actor sequence discontinuity");
        ensure!(&self.previous_hash == expected_previous, "actor predecessor mismatch");
        ensure!(self.calculate_digest()? == self.digest, "event digest mismatch");
        Ok(())
    }
}

impl PartitionedLedger {
    pub fn open(path: impl AsRef<Path>, epoch: u32) -> Result<Self> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let db = Database::create(path).context("open partitioned actor ledger")?;
        let tx = db.begin_write()?;
        {
            let _events = tx.open_table(EVENTS)?;
            let _heads = tx.open_table(HEADS)?;
            let mut meta = tx.open_table(META)?;
            let key = b"epoch".as_slice();
            let stored = meta.get(key)?.map(|guard| guard.value().to_vec());
            let expected_epoch = epoch.to_be_bytes();
            match stored {
                Some(bytes) => ensure!(bytes.as_slice() == expected_epoch.as_slice(), "ledger epoch mismatch"),
                None => { meta.insert(key, expected_epoch.as_slice())?; }
            }
        }
        tx.commit()?;
        Ok(Self { db, epoch })
    }

    /// Append a locally authenticated payload to its actor's independent stream.
    /// Authentication is intentionally a caller responsibility.
    pub fn append(&self, actor: &str, payload: &[u8]) -> Result<ActorEvent> {
        validate_actor(actor)?;
        ensure!(payload.len() <= MAX_PAYLOAD_BYTES, "payload exceeds configured maximum");
        let tx = self.db.begin_write()?;
        let mut events = tx.open_table(EVENTS)?;
        let mut heads = tx.open_table(HEADS)?;
        let actor_key = actor.as_bytes();
        let current = match heads.get(actor_key)? {
            Some(value) => bincode::deserialize::<ActorHead>(value.value())?,
            None => ActorHead { sequence: 0, digest: [0; 32] },
        };
        let sequence = current.sequence.checked_add(1).context("actor sequence exhausted")?;
        let mut event = ActorEvent {
            protocol: PROTOCOL_ID,
            epoch: self.epoch,
            actor: actor.to_owned(),
            sequence,
            previous_hash: current.digest,
            payload: payload.to_vec(),
            digest: [0; 32],
        };
        event.digest = event.calculate_digest()?;
        let event_key = encode_event_key(actor, sequence)?;
        ensure!(events.get(event_key.as_slice())?.is_none(), "refusing to overwrite actor history");
        let encoded = bincode::serialize(&event)?;
        events.insert(event_key.as_slice(), encoded.as_slice())?;
        let next = ActorHead { sequence, digest: event.digest };
        let head_bytes = bincode::serialize(&next)?;
        heads.insert(actor_key, head_bytes.as_slice())?;
        drop(events);
        drop(heads);
        tx.commit()?;
        Ok(event)
    }

    /// Apply a remote event exactly once. Gaps and forks are rejected; an exact
    /// previously committed event is an idempotent duplicate.
    pub fn apply_remote(&self, event: &ActorEvent) -> Result<ApplyOutcome> {
        event.verify(self.epoch, event.sequence, &event.previous_hash)?;
        let tx = self.db.begin_write()?;
        let mut events = tx.open_table(EVENTS)?;
        let mut heads = tx.open_table(HEADS)?;
        let actor_key = event.actor.as_bytes();
        let current = match heads.get(actor_key)? {
            Some(value) => bincode::deserialize::<ActorHead>(value.value())?,
            None => ActorHead { sequence: 0, digest: [0; 32] },
        };
        if event.sequence <= current.sequence {
            let key = encode_event_key(&event.actor, event.sequence)?;
            let existing = events.get(key.as_slice())?.context("actor head references missing history")?;
            let stored: ActorEvent = bincode::deserialize(existing.value())?;
            if stored == *event {
                return Ok(ApplyOutcome::Duplicate(current));
            }
            bail!("actor fork: conflicting event at committed sequence {}", event.sequence);
        }
        let expected = current.sequence.checked_add(1).context("actor sequence exhausted")?;
        ensure!(event.sequence == expected, "replication gap: expected sequence {expected}, received {}", event.sequence);
        ensure!(event.previous_hash == current.digest, "actor predecessor does not match local head");
        let key = encode_event_key(&event.actor, event.sequence)?;
        let encoded = bincode::serialize(event)?;
        events.insert(key.as_slice(), encoded.as_slice())?;
        let next = ActorHead { sequence: event.sequence, digest: event.digest };
        let head_bytes = bincode::serialize(&next)?;
        heads.insert(actor_key, head_bytes.as_slice())?;
        drop(events);
        drop(heads);
        tx.commit()?;
        Ok(ApplyOutcome::Applied(next))
    }

    pub fn head(&self, actor: &str) -> Result<ActorHead> {
        validate_actor(actor)?;
        let tx = self.db.begin_read()?;
        let heads = tx.open_table(HEADS)?;
        match heads.get(actor.as_bytes())? {
            Some(value) => Ok(bincode::deserialize(value.value())?),
            None => Ok(ActorHead { sequence: 0, digest: [0; 32] }),
        }
    }

    pub fn read_range(&self, actor: &str, first: u64, last: u64) -> Result<Vec<ActorEvent>> {
        validate_actor(actor)?;
        ensure!(first > 0 && last >= first, "invalid actor replay range");
        ensure!(last - first < MAX_REPLAY_EVENTS, "actor replay range exceeds limit");
        let tx = self.db.begin_read()?;
        let events = tx.open_table(EVENTS)?;
        let mut result = Vec::with_capacity((last - first + 1) as usize);
        let mut previous = if first == 1 {
            [0; 32]
        } else {
            let prior_key = encode_event_key(actor, first - 1)?;
            let prior = events.get(prior_key.as_slice())?.context("missing predecessor event")?;
            let prior: ActorEvent = bincode::deserialize(prior.value())?;
            prior.digest
        };
        for sequence in first..=last {
            let key = encode_event_key(actor, sequence)?;
            let value = events.get(key.as_slice())?.with_context(|| format!("missing actor event {sequence}"))?;
            let event: ActorEvent = bincode::deserialize(value.value())?;
            event.verify(self.epoch, sequence, &previous)?;
            previous = event.digest;
            result.push(event);
        }
        Ok(result)
    }

    /// Verify every actor stream and return a deterministic root over sorted heads.
    pub fn verify_all(&self) -> Result<[u8; 32]> {
        let tx = self.db.begin_read()?;
        let heads = tx.open_table(HEADS)?;
        let actors: Vec<(Vec<u8>, ActorHead)> = heads.iter()?
            .map(|item| {
                let (actor, value) = item?;
                Ok((actor.value().to_vec(), bincode::deserialize(value.value())?))
            })
            .collect::<Result<_>>()?;
        let events = tx.open_table(EVENTS)?;
        let mut root = blake3::Hasher::new();
        root.update(ROOT_DOMAIN);
        for (actor_bytes, head) in actors {
            let actor = std::str::from_utf8(&actor_bytes).context("stored actor id is not UTF-8")?;
            validate_actor(actor)?;
            ensure!(head.sequence != 0 || head.digest == [0; 32], "empty actor stream has a non-genesis head");
            let mut previous = [0_u8; 32];
            for sequence in 1..=head.sequence {
                let key = encode_event_key(actor, sequence)?;
                let value = events.get(key.as_slice())?.with_context(|| format!("missing actor event {actor}:{sequence}"))?;
                let event: ActorEvent = bincode::deserialize(value.value())?;
                event.verify(self.epoch, sequence, &previous)?;
                previous = event.digest;
            }
            ensure!(previous == head.digest, "stored actor head differs from verified stream");
            let actor_len = u16::try_from(actor_bytes.len())?;
            root.update(&actor_len.to_be_bytes());
            root.update(&actor_bytes);
            root.update(&head.sequence.to_be_bytes());
            root.update(&head.digest);
        }
        // Detect orphaned, malformed, or beyond-head event rows as well.
        for item in events.iter()? {
            let (key, value) = item?;
            let encoded_key = key.value();
            ensure!(encoded_key.len() >= 10, "malformed actor event key");
            let actor_len = u16::from_be_bytes([encoded_key[0], encoded_key[1]]) as usize;
            ensure!(encoded_key.len() == 2 + actor_len + 8, "malformed actor event key length");
            let actor_bytes = &encoded_key[2..2 + actor_len];
            let actor = std::str::from_utf8(actor_bytes).context("event key actor is not UTF-8")?;
            validate_actor(actor)?;
            let sequence = u64::from_be_bytes(encoded_key[2 + actor_len..].try_into()?);
            ensure!(sequence > 0, "zero sequence event row");
            let head_guard = heads.get(actor_bytes)?.context("event row has no actor head")?;
            let actor_head: ActorHead = bincode::deserialize(head_guard.value())?;
            ensure!(sequence <= actor_head.sequence, "orphan event exists beyond actor head");
            let stored: ActorEvent = bincode::deserialize(value.value())?;
            ensure!(stored.actor == actor && stored.sequence == sequence, "event key and row identity differ");
        }
        Ok(*root.finalize().as_bytes())
    }
}

fn validate_actor(actor: &str) -> Result<()> {
    ensure!(!actor.is_empty() && actor.trim() == actor, "invalid actor identifier");
    ensure!(actor.len() <= MAX_ACTOR_BYTES, "actor identifier exceeds limit");
    ensure!(!actor.as_bytes().contains(&0), "actor identifier contains NUL");
    Ok(())
}

fn encode_event_key(actor: &str, sequence: u64) -> Result<Vec<u8>> {
    validate_actor(actor)?;
    let actor_len = u16::try_from(actor.len())?;
    let mut key = Vec::with_capacity(2 + actor.len() + 8);
    key.extend_from_slice(&actor_len.to_be_bytes());
    key.extend_from_slice(actor.as_bytes());
    key.extend_from_slice(&sequence.to_be_bytes());
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn actor_streams_have_independent_sequences_and_heads() {
        let dir = tempdir().unwrap();
        let ledger = PartitionedLedger::open(dir.path().join("events.redb"), 1).unwrap();
        let a1 = ledger.append("actor-a", b"a1").unwrap();
        let b1 = ledger.append("actor-b", b"b1").unwrap();
        let a2 = ledger.append("actor-a", b"a2").unwrap();
        assert_eq!((a1.sequence, b1.sequence, a2.sequence), (1, 1, 2));
        assert_ne!(ledger.head("actor-a").unwrap(), ledger.head("actor-b").unwrap());
        ledger.verify_all().unwrap();
    }

    #[test]
    fn remote_delivery_is_idempotent_and_rejects_gaps_and_forks() {
        let dir = tempdir().unwrap();
        let source = PartitionedLedger::open(dir.path().join("source.redb"), 1).unwrap();
        let target = PartitionedLedger::open(dir.path().join("target.redb"), 1).unwrap();
        let one = source.append("edge-mu", b"one").unwrap();
        let two = source.append("edge-mu", b"two").unwrap();
        assert!(target.apply_remote(&two).is_err(), "out-of-order event must be held for retry");
        assert_eq!(target.apply_remote(&one).unwrap(), ApplyOutcome::Applied(ActorHead { sequence: 1, digest: one.digest }));
        assert_eq!(target.apply_remote(&one).unwrap(), ApplyOutcome::Duplicate(ActorHead { sequence: 1, digest: one.digest }));
        target.apply_remote(&two).unwrap();
        let mut fork = one.clone();
        fork.payload = b"forged fork".to_vec();
        fork.digest = fork.calculate_digest().unwrap();
        assert!(target.apply_remote(&fork).is_err());
        assert_eq!(source.verify_all().unwrap(), target.verify_all().unwrap());
    }

    #[test]
    fn partition_heal_replays_missing_actor_ranges_to_convergence() {
        let dir = tempdir().unwrap();
        let source = PartitionedLedger::open(dir.path().join("source.redb"), 7).unwrap();
        let target = PartitionedLedger::open(dir.path().join("target.redb"), 7).unwrap();
        let mut sent = Vec::new();
        for i in 0..64_u8 {
            let actor = if i % 2 == 0 { "MU-EDGE-01" } else { "IN-EDGE-02" };
            sent.push(source.append(actor, &[i]).unwrap());
        }
        // Deterministic outage: deliver only a subset, then heal by replaying
        // each actor's complete missing range. Reordering and duplicates are injected.
        for event in sent.iter().step_by(3).rev() {
            let _ = target.apply_remote(event);
        }
        for actor in ["MU-EDGE-01", "IN-EDGE-02"] {
            let head = source.head(actor).unwrap();
            let start = target.head(actor).unwrap().sequence + 1;
            if start <= head.sequence {
                for event in source.read_range(actor, start, head.sequence).unwrap() {
                    target.apply_remote(&event).unwrap();
                }
            }
        }
        // Replaying the already committed history is safe and idempotent.
        for event in &sent {
            target.apply_remote(event).unwrap();
        }
        assert_eq!(source.verify_all().unwrap(), target.verify_all().unwrap());
    }

    #[test]
    fn durable_reopen_preserves_actor_heads_and_verified_history() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("nested/events.redb");
        let before;
        {
            let ledger = PartitionedLedger::open(&path, 1983).unwrap();
            ledger.append("observer", b"observation-1").unwrap();
            ledger.append("observer", b"observation-2").unwrap();
            ledger.append("router", b"route-1").unwrap();
            before = ledger.verify_all().unwrap();
        }
        let reopened = PartitionedLedger::open(&path, 1983).unwrap();
        assert_eq!(reopened.verify_all().unwrap(), before);
        assert_eq!(reopened.head("observer").unwrap().sequence, 2);
        assert_eq!(reopened.head("router").unwrap().sequence, 1);
        assert!(PartitionedLedger::open(&path, 1984).is_err());
    }

    #[test]
    fn altered_event_payload_fails_digest_verification() {
        let dir = tempdir().unwrap();
        let ledger = PartitionedLedger::open(dir.path().join("events.redb"), 1).unwrap();
        let mut event = ledger.append("actor", b"original").unwrap();
        event.payload = b"tampered".to_vec();
        assert!(event.verify(1, 1, &[0; 32]).is_err());
    }

    #[test]
    fn namespace_and_bounds_are_enforced() {
        let dir = tempdir().unwrap();
        let ledger = PartitionedLedger::open(dir.path().join("events.redb"), 1).unwrap();
        assert!(ledger.append("", b"x").is_err());
        assert!(ledger.append(" actor", b"x").is_err());
        assert!(ledger.append("actor", &vec![0; MAX_PAYLOAD_BYTES + 1]).is_err());
    }
    #[test]
    fn global_root_is_independent_of_actor_arrival_order() {
        let dir = tempdir().unwrap();
        let left = PartitionedLedger::open(dir.path().join("left.redb"), 3).unwrap();
        let right = PartitionedLedger::open(dir.path().join("right.redb"), 3).unwrap();
        left.append("actor-a", b"same-a").unwrap();
        left.append("actor-b", b"same-b").unwrap();
        right.append("actor-b", b"same-b").unwrap();
        right.append("actor-a", b"same-a").unwrap();
        assert_eq!(left.verify_all().unwrap(), right.verify_all().unwrap());
    }

}


#[cfg(test)]
mod knowledge_partition_tests {
    use super::*;
    use kalki_datalog::{Atom, Fact, Literal, PatternTerm, Rule, Term};
    use tempfile::tempdir;

    fn var(id: u32) -> PatternTerm { PatternTerm::Var(id) }
    fn edge_rules() -> Vec<Rule> {
        vec![
            Rule {
                id: 1,
                head: Atom { predicate: 2, terms: vec![var(0), var(1)] },
                body: vec![Literal::Positive(Atom { predicate: 1, terms: vec![var(0), var(1)] })],
            },
            Rule {
                id: 2,
                head: Atom { predicate: 2, terms: vec![var(0), var(2)] },
                body: vec![
                    Literal::Positive(Atom { predicate: 2, terms: vec![var(0), var(1)] }),
                    Literal::Positive(Atom { predicate: 1, terms: vec![var(1), var(2)] }),
                ],
            },
        ]
    }
    fn edge(a: u64, b: u64) -> Fact {
        Fact { predicate: 1, terms: vec![Term::Symbol(a), Term::Symbol(b)] }
    }

    #[test]
    fn durable_fact_commit_replays_into_datalog_after_restart() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("knowledge.redb");
        let first_root;
        {
            let mut partition = KnowledgePartition::open(&path, 11, "edge-mu", edge_rules(), 128).unwrap();
            partition.append_fact(edge(1, 2)).unwrap();
            partition.append_fact(edge(2, 3)).unwrap();
            first_root = partition.state_root();
            assert!(partition.contains(&Fact {
                predicate: 2,
                terms: vec![Term::Symbol(1), Term::Symbol(3)],
            }));
        }
        let reopened = KnowledgePartition::open(&path, 11, "edge-mu", edge_rules(), 128).unwrap();
        assert_eq!(reopened.state_root(), first_root);
        assert!(reopened.contains(&Fact {
            predicate: 2,
            terms: vec![Term::Symbol(1), Term::Symbol(3)],
        }));
    }

    #[test]
    fn remote_fact_is_validated_before_durable_commit() {
        let dir = tempdir().unwrap();
        let source = PartitionedLedger::open(dir.path().join("source.redb"), 5).unwrap();
        let target_path = dir.path().join("target.redb");
        let mut target = KnowledgePartition::open(&target_path, 5, "edge-mu", edge_rules(), 128).unwrap();
        let invalid = source.append("edge-mu", b"not-a-knowledge-event").unwrap();
        let before = target.head().unwrap();
        let before_root = target.state_root();
        assert!(target.apply_remote(&invalid).is_err());
        assert_eq!(target.head().unwrap(), before);
        assert_eq!(target.state_root(), before_root);
    }

    #[test]
    fn remote_fact_replay_is_idempotent_and_converges() {
        let dir = tempdir().unwrap();
        let source_path = dir.path().join("source.redb");
        let target_path = dir.path().join("target.redb");
        let mut source = KnowledgePartition::open(&source_path, 8, "edge-mu", edge_rules(), 128).unwrap();
        let mut target = KnowledgePartition::open(&target_path, 8, "edge-mu", edge_rules(), 128).unwrap();
        source.append_fact(edge(10, 11)).unwrap();
        source.append_fact(edge(11, 12)).unwrap();
        let events = source.read_range(1, 2).unwrap();
        target.apply_remote(&events[0]).unwrap();
        target.apply_remote(&events[1]).unwrap();
        let duplicate_head = target.head().unwrap();
        assert_eq!(target.apply_remote(&events[1]).unwrap(), ApplyOutcome::Duplicate(duplicate_head));
        assert_eq!(source.state_root(), target.state_root());
    }
}


/// Versioned durable event carrying a canonical Datalog base fact.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct KnowledgeEvent {
    version: u16,
    rules_digest: [u8; 32],
    fact: Fact,
}

/// Couples the append-only actor log to deterministic Datalog evaluation.
/// A candidate state is evaluated before persistence; the in-memory state is
/// replaced only after the redb transaction commits. Restart reconstructs the
/// state by replaying the authenticated actor stream in sequence order.
pub struct KnowledgePartition {
    ledger: PartitionedLedger,
    actor: String,
    engine: DatalogEngine,
    rules_digest: [u8; 32],
    max_rounds: usize,
}

impl KnowledgePartition {
    pub fn open(
        path: impl AsRef<Path>,
        epoch: u32,
        actor: impl Into<String>,
        mut rules: Vec<Rule>,
        max_rounds: usize,
    ) -> Result<Self> {
        ensure!(max_rounds > 0, "Datalog round limit must be nonzero");
        let actor = actor.into();
        validate_actor(&actor)?;
        rules.sort_by_key(|rule| rule.id);
        let rules_bytes = bincode::serialize(&rules)?;
        let mut rules_hasher = blake3::Hasher::new();
        rules_hasher.update(b"KALKI-01101983-DATALOG-RULESET-V1\0");
        rules_hasher.update(&rules_bytes);
        let rules_digest = *rules_hasher.finalize().as_bytes();

        let mut engine = DatalogEngine::new();
        for rule in rules {
            engine.add_rule(rule).map_err(|error| anyhow!("invalid Datalog ruleset: {error:?}"))?;
        }
        let ledger = PartitionedLedger::open(path, epoch)?;
        let head = ledger.head(&actor)?;
        if head.sequence > 0 {
            for event in ledger.read_range(&actor, 1, head.sequence)? {
                let fact = decode_knowledge_event(&event.payload, &rules_digest)?;
                engine.insert_base_fact(fact);
                engine.run_fixpoint(max_rounds)
                    .map_err(|error| anyhow!("Datalog replay failed: {error:?}"))?;
            }
        }
        Ok(Self { ledger, actor, engine, rules_digest, max_rounds })
    }

    /// Persist a base fact and publish its derived state only after commit.
    pub fn append_fact(&mut self, fact: Fact) -> Result<[u8; 32]> {
        let mut candidate = self.engine.clone();
        candidate.insert_base_fact(fact.clone());
        candidate.run_fixpoint(self.max_rounds)
            .map_err(|error| anyhow!("Datalog evaluation rejected event: {error:?}"))?;
        let event = KnowledgeEvent { version: KNOWLEDGE_EVENT_VERSION, rules_digest: self.rules_digest, fact };
        let payload_size = bincode::serialized_size(&event)?;
        ensure!(payload_size <= MAX_PAYLOAD_BYTES as u64, "serialized knowledge event exceeds payload limit");
        let payload = bincode::serialize(&event)?;
        self.ledger.append(&self.actor, &payload)?;
        self.engine = candidate;
        Ok(self.state_root())
    }

    /// Validate and evaluate remote data before the durable replication commit.
    /// Exact duplicates are idempotent and do not mutate the in-memory engine.
    pub fn apply_remote(&mut self, event: &ActorEvent) -> Result<ApplyOutcome> {
        ensure!(event.actor == self.actor, "remote event belongs to a different actor stream");
        let current = self.ledger.head(&self.actor)?;
        if event.sequence <= current.sequence {
            return self.ledger.apply_remote(event);
        }
        let expected_sequence = current.sequence.checked_add(1).context("actor sequence exhausted")?;
        event.verify(self.ledger.epoch, expected_sequence, &current.digest)?;
        let fact = decode_knowledge_event(&event.payload, &self.rules_digest)?;
        let mut candidate = self.engine.clone();
        candidate.insert_base_fact(fact);
        candidate.run_fixpoint(self.max_rounds)
            .map_err(|error| anyhow!("remote Datalog evaluation rejected event: {error:?}"))?;
        let outcome = self.ledger.apply_remote(event)?;
        if matches!(outcome, ApplyOutcome::Applied(_)) {
            self.engine = candidate;
        }
        Ok(outcome)
    }

    pub fn head(&self) -> Result<ActorHead> {
        self.ledger.head(&self.actor)
    }

    pub fn read_range(&self, first: u64, last: u64) -> Result<Vec<ActorEvent>> {
        self.ledger.read_range(&self.actor, first, last)
    }

    pub fn contains(&self, fact: &Fact) -> bool {
        self.engine.facts(fact.predicate).is_some_and(|facts| facts.contains(fact))
    }

    /// State root binds both the ordered rule-set identity and evaluated facts.
    pub fn state_root(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(KNOWLEDGE_STATE_DOMAIN);
        hasher.update(&self.rules_digest);
        hasher.update(&self.engine.state_root());
        *hasher.finalize().as_bytes()
    }

    pub fn verify_durable_history(&self) -> Result<[u8; 32]> {
        self.ledger.verify_all()
    }
}

fn decode_knowledge_event(payload: &[u8], expected_rules_digest: &[u8; 32]) -> Result<Fact> {
    let event: KnowledgeEvent = bincode::deserialize(payload)
        .context("decode durable Datalog knowledge event")?;
    ensure!(event.version == KNOWLEDGE_EVENT_VERSION, "unsupported knowledge event version");
    ensure!(&event.rules_digest == expected_rules_digest, "knowledge event ruleset digest mismatch");
    Ok(event.fact)
}


#[cfg(test)]
mod knowledge_atomicity_tests {
    use super::*;
    use kalki_datalog::{Atom, Literal, PatternTerm, Term};
    use tempfile::tempdir;

    #[test]
    fn failed_candidate_evaluation_does_not_advance_durable_head() {
        let dir = tempdir().unwrap();
        let rules = vec![Rule {
            id: 1,
            head: Atom { predicate: 2, terms: vec![PatternTerm::Var(0), PatternTerm::Var(1)] },
            body: vec![Literal::Positive(Atom { predicate: 1, terms: vec![PatternTerm::Var(0), PatternTerm::Var(1)] })],
        }];
        let mut partition = KnowledgePartition::open(dir.path().join("bounded.redb"), 3, "edge-mu", rules, 1).unwrap();
        let before_head = partition.head().unwrap();
        let before_root = partition.state_root();
        let fact = Fact { predicate: 1, terms: vec![Term::Symbol(1), Term::Symbol(2)] };
        assert!(partition.append_fact(fact).is_err());
        assert_eq!(partition.head().unwrap(), before_head);
        assert_eq!(partition.state_root(), before_root);
        partition.verify_durable_history().unwrap();
    }
}


#[cfg(test)]
mod ruleset_identity_regression_tests {
    use super::*;
    use kalki_datalog::{Atom, Literal, PatternTerm, Term};
    use tempfile::tempdir;

    fn rules() -> Vec<Rule> {
        vec![Rule {
            id: 1,
            head: Atom { predicate: 2, terms: vec![PatternTerm::Var(0), PatternTerm::Var(1)] },
            body: vec![Literal::Positive(Atom { predicate: 1, terms: vec![PatternTerm::Var(0), PatternTerm::Var(1)] })],
        }]
    }


    #[test]
    fn remote_fact_from_a_different_ruleset_is_rejected_without_commit() {
        let dir = tempdir().unwrap();
        let source_path = dir.path().join("source.redb");
        let target_path = dir.path().join("target.redb");
        let mut source = KnowledgePartition::open(&source_path, 22, "edge-mu", rules(), 128).unwrap();
        let mut changed_rules = rules();
        changed_rules[0].id = 2;
        let mut target = KnowledgePartition::open(&target_path, 22, "edge-mu", changed_rules, 128).unwrap();

        source.append_fact(Fact {
            predicate: 1,
            terms: vec![Term::Symbol(10), Term::Symbol(20)],
        }).unwrap();
        let remote = source.read_range(1, 1).unwrap().remove(0);
        let before_head = target.head().unwrap();
        let before_root = target.state_root();

        assert!(target.apply_remote(&remote).is_err());
        assert_eq!(target.head().unwrap(), before_head);
        assert_eq!(target.state_root(), before_root);
    }

    #[test]
    fn reopening_with_a_different_ruleset_fails_closed() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("ruleset.redb");
        {
            let mut partition = KnowledgePartition::open(&path, 21, "edge-mu", rules(), 128).unwrap();
            partition.append_fact(Fact {
                predicate: 1,
                terms: vec![Term::Symbol(1), Term::Symbol(2)],
            }).unwrap();
        }

        let mut changed_rules = rules();
        changed_rules[0].id = 2;
        let reopened = KnowledgePartition::open(&path, 21, "edge-mu", changed_rules, 128);
        assert!(reopened.is_err(), "replay must reject facts written under a different ruleset");
    }
}
