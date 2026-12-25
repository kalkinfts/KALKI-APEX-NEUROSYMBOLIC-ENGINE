//! Durable per-actor append-only streams for the KALKI 01101983 protocol.
//!
//! Each actor has an independent monotonic sequence and BLAKE3 predecessor chain.
//! An append updates the event row and that actor's head in one redb write
//! transaction. This crate provides persistence and integrity, not actor
//! authentication, transport, global consensus, or Byzantine fault tolerance.
//! Callers MUST authenticate an envelope before passing its payload to append
//! or apply_remote.

use anyhow::{bail, ensure, Context, Result};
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

/// Safe one-way synchronization direction for two verified actor streams.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ActorSyncPlan {
    InSync { head: ActorHead },
    Pull { first_sequence: u64, last_sequence: u64 },
    Push { first_sequence: u64, last_sequence: u64 },
    Diverged {
        common_prefix: u64,
        local_head: ActorHead,
        remote_head: ActorHead,
    },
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


impl PartitionedLedger {
    /// Compare two verified hash-chained actor streams and return a safe sync direction.
    ///
    /// Both ledgers must be in the same epoch. Full ledger verification is performed
    /// before comparing the actor's prefix, so corrupt local or remote history fails closed.
    /// A fork is reported, never automatically overwritten or merged.
    pub fn plan_sync(&self, remote: &Self, actor: &str) -> Result<ActorSyncPlan> {
        validate_actor(actor)?;
        ensure!(self.epoch == remote.epoch, "cannot reconcile ledgers from different epochs");
        self.verify_all()?;
        remote.verify_all()?;

        let local_head = self.head(actor)?;
        let remote_head = remote.head(actor)?;
        let limit = local_head.sequence.min(remote_head.sequence);
        let mut low = 0_u64;
        let mut high = limit;

        // Hash-chain equality is monotonic: once two prefixes differ, later
        // chained digests cannot become equal without a hash collision.
        while low < high {
            let span = high - low;
            let middle = low + span / 2 + span % 2;
            let local_digest = self.actor_digest_at(actor, middle)?;
            let remote_digest = remote.actor_digest_at(actor, middle)?;
            if local_digest == remote_digest {
                low = middle;
            } else {
                high = middle - 1;
            }
        }

        if low < limit {
            return Ok(ActorSyncPlan::Diverged {
                common_prefix: low,
                local_head,
                remote_head,
            });
        }

        if local_head.sequence < remote_head.sequence {
            return Ok(ActorSyncPlan::Pull {
                first_sequence: local_head.sequence + 1,
                last_sequence: remote_head.sequence,
            });
        }
        if local_head.sequence > remote_head.sequence {
            return Ok(ActorSyncPlan::Push {
                first_sequence: remote_head.sequence + 1,
                last_sequence: local_head.sequence,
            });
        }

        Ok(ActorSyncPlan::InSync { head: local_head })
    }

    fn actor_digest_at(&self, actor: &str, sequence: u64) -> Result<[u8; 32]> {
        if sequence == 0 {
            return Ok([0; 32]);
        }
        let event = self
            .read_range(actor, sequence, sequence)?
            .pop()
            .context("actor event missing while comparing verified prefixes")?;
        Ok(event.digest)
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
mod actor_anti_entropy_plan_tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn identifies_a_remote_suffix_that_the_local_actor_must_pull() {
        let dir = tempdir().unwrap();
        let local = PartitionedLedger::open(dir.path().join("local.redb"), 71).unwrap();
        let remote = PartitionedLedger::open(dir.path().join("remote.redb"), 71).unwrap();
        let first = remote.append("actor-a", b"event-1").unwrap();
        local.apply_remote(&first).unwrap();
        remote.append("actor-a", b"event-2").unwrap();

        assert_eq!(
            local.plan_sync(&remote, "actor-a").unwrap(),
            ActorSyncPlan::Pull { first_sequence: 2, last_sequence: 2 }
        );
    }

    #[test]
    fn identifies_a_local_suffix_that_the_remote_must_pull() {
        let dir = tempdir().unwrap();
        let local = PartitionedLedger::open(dir.path().join("local.redb"), 72).unwrap();
        let remote = PartitionedLedger::open(dir.path().join("remote.redb"), 72).unwrap();
        local.append("actor-a", b"event-1").unwrap();
        local.append("actor-a", b"event-2").unwrap();
        remote.append("actor-a", b"event-1").unwrap();

        assert_eq!(
            local.plan_sync(&remote, "actor-a").unwrap(),
            ActorSyncPlan::Push { first_sequence: 2, last_sequence: 2 }
        );
    }

    #[test]
    fn detects_a_fork_and_reports_the_verified_common_prefix() {
        let dir = tempdir().unwrap();
        let local = PartitionedLedger::open(dir.path().join("local.redb"), 73).unwrap();
        let remote = PartitionedLedger::open(dir.path().join("remote.redb"), 73).unwrap();
        local.append("actor-a", b"shared").unwrap();
        remote.append("actor-a", b"shared").unwrap();
        local.append("actor-a", b"local-fork").unwrap();
        remote.append("actor-a", b"remote-fork").unwrap();

        let plan = local.plan_sync(&remote, "actor-a").unwrap();
        assert!(matches!(plan, ActorSyncPlan::Diverged {
            common_prefix: 1,
            local_head: ActorHead { sequence: 2, .. },
            remote_head: ActorHead { sequence: 2, .. },
        }));
    }

    #[test]
    fn identical_streams_are_already_in_sync() {
        let dir = tempdir().unwrap();
        let local = PartitionedLedger::open(dir.path().join("local.redb"), 74).unwrap();
        let remote = PartitionedLedger::open(dir.path().join("remote.redb"), 74).unwrap();
        local.append("actor-a", b"same").unwrap();
        remote.append("actor-a", b"same").unwrap();

        assert!(matches!(
            local.plan_sync(&remote, "actor-a").unwrap(),
            ActorSyncPlan::InSync { head: ActorHead { sequence: 1, .. } }
        ));
    }
}
