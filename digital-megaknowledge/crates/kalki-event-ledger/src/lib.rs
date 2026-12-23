//! Durable, bounded, replayable PCAS event ledger.
//!
//! Frames use the versioned 01101983 envelope and a domain-separated BLAKE3
//! chain. redb commits each frame and the head pointer in one write transaction.
//! Segment export is immutable (create-new), fsynced, and independently verifiable.

use anyhow::{ensure, Context, Result};
use redb::{Database, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

pub const FRAME_MAGIC: u64 = 0x3031_3130_3139_3833;
pub const FRAME_VERSION: u16 = 1;
const FRAME_DOMAIN: &[u8] = b"KALKI-01101983-CAUSAL-FRAME-V1\0";
const SEGMENT_DOMAIN: &[u8] = b"KALKI-PCAS-SEGMENT-V1\0";
const MAX_ACTOR_BYTES: usize = 256;
const MAX_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;
const MAX_REPLAY_FRAMES: u64 = 100_000;

const EVENTS: TableDefinition<u64, &[u8]> = TableDefinition::new("pcas_events_v1");
const META: TableDefinition<&str, &[u8]> = TableDefinition::new("pcas_meta_v1");

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CausalFrame {
    pub magic: u64,
    pub version: u16,
    pub epoch: u32,
    pub sequence: u64,
    pub previous_hash: [u8; 32],
    pub actor: String,
    pub kind: u16,
    pub payload: Vec<u8>,
    pub hash: [u8; 32],
}

impl CausalFrame {
    fn calculate_hash(&self) -> Result<[u8; 32]> {
        ensure!(self.actor.len() <= MAX_ACTOR_BYTES, "actor exceeds limit");
        ensure!(self.payload.len() <= MAX_PAYLOAD_BYTES, "payload exceeds limit");
        let actor_len = u32::try_from(self.actor.len())?;
        let payload_len = u32::try_from(self.payload.len())?;
        let mut hasher = blake3::Hasher::new();
        hasher.update(FRAME_DOMAIN);
        hasher.update(&self.magic.to_be_bytes());
        hasher.update(&self.version.to_be_bytes());
        hasher.update(&self.epoch.to_be_bytes());
        hasher.update(&self.sequence.to_be_bytes());
        hasher.update(&self.previous_hash);
        hasher.update(&actor_len.to_be_bytes());
        hasher.update(self.actor.as_bytes());
        hasher.update(&self.kind.to_be_bytes());
        hasher.update(&payload_len.to_be_bytes());
        hasher.update(&self.payload);
        Ok(*hasher.finalize().as_bytes())
    }

    pub fn verify(&self, expected_sequence: u64, expected_previous: &[u8; 32]) -> Result<()> {
        ensure!(self.magic == FRAME_MAGIC, "invalid 01101983 frame magic");
        ensure!(self.version == FRAME_VERSION, "unsupported frame version");
        ensure!(self.sequence == expected_sequence, "event sequence discontinuity");
        ensure!(&self.previous_hash == expected_previous, "previous hash mismatch");
        ensure!(!self.actor.trim().is_empty(), "empty actor");
        ensure!(self.calculate_hash()? == self.hash, "frame digest mismatch");
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct SegmentFile {
    domain: Vec<u8>,
    epoch: u32,
    first_sequence: u64,
    last_sequence: u64,
    previous_hash: [u8; 32],
    frames: Vec<CausalFrame>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegmentReceipt {
    pub first_sequence: u64,
    pub last_sequence: u64,
    pub frame_count: usize,
    pub blake3_digest: [u8; 32],
    pub bytes_written: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LedgerHead {
    pub sequence: u64,
    pub hash: [u8; 32],
}

pub struct EventLedger {
    db: Database,
    epoch: u32,
}

impl EventLedger {
    pub fn open(path: impl AsRef<Path>, epoch: u32) -> Result<Self> {
        let path = path.as_ref();
        ensure_parent_dir(path)?;
        let db = Database::create(path).context("open PCAS redb event ledger")?;
        let tx = db.begin_write()?;
        {
            let _events = tx.open_table(EVENTS)?;
            let mut meta = tx.open_table(META)?;
            if meta.get("head")?.is_none() {
                let genesis = encode_head(LedgerHead { sequence: 0, hash: [0; 32] });
                meta.insert("head", genesis.as_slice())?;
            }
            let epoch_bytes = epoch.to_be_bytes();
            let stored_epoch = meta.get("epoch")?.map(|stored| stored.value().to_vec());
            match stored_epoch {
                Some(stored) => ensure!(stored.as_slice() == epoch_bytes.as_slice(), "ledger epoch mismatch"),
                None => { meta.insert("epoch", epoch_bytes.as_slice())?; }
            }
        }
        tx.commit()?;
        Ok(Self { db, epoch })
    }

    pub fn head(&self) -> Result<LedgerHead> {
        let tx = self.db.begin_read()?;
        let meta = tx.open_table(META)?;
        let bytes = meta.get("head")?.context("missing ledger head")?;
        decode_head(bytes.value())
    }

    /// Append atomically updates the frame row and the chain head.
    pub fn append(&self, actor: &str, kind: u16, payload: &[u8]) -> Result<CausalFrame> {
        ensure!(!actor.trim().is_empty(), "empty actor");
        ensure!(actor.len() <= MAX_ACTOR_BYTES, "actor exceeds limit");
        ensure!(payload.len() <= MAX_PAYLOAD_BYTES, "payload exceeds limit");
        let tx = self.db.begin_write()?;
        let result = {
            let mut events = tx.open_table(EVENTS)?;
            let mut meta = tx.open_table(META)?;
            let head_guard = meta.get("head")?.context("missing ledger head")?;
            let current = decode_head(head_guard.value())?;
            drop(head_guard);
            let sequence = current.sequence.checked_add(1).context("sequence overflow")?;
            let mut sealed = CausalFrame {
                magic: FRAME_MAGIC,
                version: FRAME_VERSION,
                epoch: self.epoch,
                sequence,
                previous_hash: current.hash,
                actor: actor.to_owned(),
                kind,
                payload: payload.to_vec(),
                hash: [0; 32],
            };
            ensure!(events.get(&sequence)?.is_none(), "next sequence already exists; refusing to overwrite ledger history");
            sealed.hash = sealed.calculate_hash()?;
            let encoded = bincode::serialize(&sealed)?;
            events.insert(&sequence, encoded.as_slice())?;
            let next = encode_head(LedgerHead { sequence, hash: sealed.hash });
            meta.insert("head", next.as_slice())?;
            drop(events);
            drop(meta);
            tx.commit()?;
            sealed
        };
        Ok(result)
    }

    pub fn replay_range(&self, first: u64, last: u64) -> Result<Vec<CausalFrame>> {
        ensure!(first > 0 && last >= first, "invalid replay range");
        ensure!(last - first < MAX_REPLAY_FRAMES, "replay range exceeds limit");
        let tx = self.db.begin_read()?;
        let table = tx.open_table(EVENTS)?;
        let mut frames = Vec::with_capacity((last - first + 1) as usize);
        for sequence in first..=last {
            let guard = table.get(&sequence)?.with_context(|| format!("missing event {sequence}"))?;
            let frame: CausalFrame = bincode::deserialize(guard.value())?;
            frames.push(frame);
        }
        Ok(frames)
    }

    pub fn verify_chain(&self) -> Result<LedgerHead> {
        let tx = self.db.begin_read()?;
        let table = tx.open_table(EVENTS)?;
        let mut expected_sequence = 1_u64;
        let mut previous = [0_u8; 32];
        for item in table.iter()? {
            let (key, value) = item?;
            let sequence = key.value();
            ensure!(sequence == expected_sequence, "ledger key sequence discontinuity");
            let frame: CausalFrame = bincode::deserialize(value.value())?;
            frame.verify(expected_sequence, &previous)?;
            ensure!(frame.epoch == self.epoch, "event epoch mismatch");
            previous = frame.hash;
            expected_sequence = expected_sequence.checked_add(1).context("sequence overflow")?;
        }
        let computed = LedgerHead { sequence: expected_sequence - 1, hash: previous };
        let meta = tx.open_table(META)?;
        let stored_guard = meta.get("head")?.context("missing ledger head")?;
        let stored = decode_head(stored_guard.value())?;
        ensure!(computed == stored, "stored head does not match event chain");
        Ok(computed)
    }

    /// Export an immutable segment. Existing paths are never overwritten.
    pub fn flush_segment(&self, first: u64, last: u64, path: impl AsRef<Path>) -> Result<SegmentReceipt> {
        let frames = self.replay_range(first, last)?;
        let first_frame = frames.first().context("empty segment")?;
        let previous_hash = first_frame.previous_hash;
        for (offset, frame) in frames.iter().enumerate() {
            frame.verify(first + offset as u64, if offset == 0 { &previous_hash } else { &frames[offset - 1].hash })?;
            ensure!(frame.epoch == self.epoch, "mixed epoch segment");
        }
        let segment = SegmentFile {
            domain: SEGMENT_DOMAIN.to_vec(),
            epoch: self.epoch,
            first_sequence: first,
            last_sequence: last,
            previous_hash,
            frames,
        };
        let bytes = bincode::serialize(&segment)?;
        let digest = *blake3::hash(&bytes).as_bytes();
        let path = path.as_ref();
        ensure_parent_dir(path)?;
        let mut file = OpenOptions::new().write(true).create_new(true).open(path)
            .with_context(|| format!("create immutable segment {}", path.display()))?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        Ok(SegmentReceipt {
            first_sequence: first,
            last_sequence: last,
            frame_count: segment.frames.len(),
            blake3_digest: digest,
            bytes_written: bytes.len() as u64,
        })
    }

    /// Verify exported bytes against their expected predecessor root.
    pub fn verify_segment(bytes: &[u8], expected_previous: [u8; 32]) -> Result<SegmentReceipt> {
        let segment: SegmentFile = bincode::deserialize(bytes)?;
        ensure!(segment.domain == SEGMENT_DOMAIN, "segment domain mismatch");
        ensure!(!segment.frames.is_empty(), "empty segment");
        ensure!(segment.first_sequence == segment.frames[0].sequence, "segment start mismatch");
        ensure!(segment.last_sequence == segment.frames.last().unwrap().sequence, "segment end mismatch");
        ensure!(segment.previous_hash == expected_previous, "segment predecessor mismatch");
        let mut previous = expected_previous;
        for (offset, frame) in segment.frames.iter().enumerate() {
            frame.verify(segment.first_sequence + offset as u64, &previous)?;
            ensure!(frame.epoch == segment.epoch, "mixed epoch segment");
            previous = frame.hash;
        }
        Ok(SegmentReceipt {
            first_sequence: segment.first_sequence,
            last_sequence: segment.last_sequence,
            frame_count: segment.frames.len(),
            blake3_digest: *blake3::hash(bytes).as_bytes(),
            bytes_written: bytes.len() as u64,
        })
    }
}

fn ensure_parent_dir(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    Ok(())
}

fn encode_head(head: LedgerHead) -> [u8; 40] {
    let mut bytes = [0_u8; 40];
    bytes[..8].copy_from_slice(&head.sequence.to_be_bytes());
    bytes[8..].copy_from_slice(&head.hash);
    bytes
}

fn decode_head(bytes: &[u8]) -> Result<LedgerHead> {
    ensure!(bytes.len() == 40, "invalid head record length");
    let sequence = u64::from_be_bytes(bytes[..8].try_into()?);
    let hash = bytes[8..].try_into()?;
    Ok(LedgerHead { sequence, hash })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn parent_directory_helper_accepts_bare_relative_paths() {
        assert!(ensure_parent_dir(Path::new("events.redb")).is_ok());
        assert!(ensure_parent_dir(Path::new("segments/events.redb")).is_ok());
    }

    #[test]
    fn append_reopen_verify_and_replay_is_deterministic() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("events.redb");
        let first_hash;
        {
            let ledger = EventLedger::open(&path, 1983).unwrap();
            let a = ledger.append("observer", 1, br#"{ "event": 1 }"#).unwrap();
            let b = ledger.append("router", 2, br#"{ "route": "edge" }"#).unwrap();
            first_hash = a.hash;
            assert_eq!(b.sequence, 2);
            assert_eq!(ledger.verify_chain().unwrap().hash, b.hash);
        }
        let ledger = EventLedger::open(&path, 1983).unwrap();
        let replay = ledger.replay_range(1, 2).unwrap();
        assert_eq!(replay[0].hash, first_hash);
        assert_eq!(replay[1].sequence, 2);
        assert_eq!(ledger.verify_chain().unwrap().sequence, 2);
    }

    #[test]
    fn immutable_segment_flush_and_independent_replay_verification() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = EventLedger::open(dir.path().join("events.redb"), 1983).unwrap();
        let first = ledger.append("observer", 1, b"one").unwrap();
        ledger.append("router", 2, b"two").unwrap();
        let path = dir.path().join("segments/0001-0002.pcas");
        let receipt = ledger.flush_segment(1, 2, &path).unwrap();
        assert_eq!(receipt.frame_count, 2);
        let bytes = fs::read(&path).unwrap();
        let verified = EventLedger::verify_segment(&bytes, first.previous_hash).unwrap();
        assert_eq!(verified.blake3_digest, receipt.blake3_digest);
        assert!(ledger.flush_segment(1, 2, &path).is_err(), "segment must not be overwritten");
        let mut corrupt = bytes;
        let last = corrupt.len() - 1;
        corrupt[last] ^= 1;
        assert!(EventLedger::verify_segment(&corrupt, first.previous_hash).is_err());
    }

    #[test]
    fn refuses_missing_sequence_and_wrong_segment_predecessor() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = EventLedger::open(dir.path().join("events.redb"), 7).unwrap();
        let frame = ledger.append("test", 1, b"payload").unwrap();
        assert!(ledger.replay_range(1, 2).is_err());
        let path = dir.path().join("one.pcas");
        ledger.flush_segment(1, 1, &path).unwrap();
        let bytes = fs::read(path).unwrap();
        assert!(EventLedger::verify_segment(&bytes, [9; 32]).is_err());
        assert!(EventLedger::verify_segment(&bytes, frame.previous_hash).is_ok());
    }

    #[test]
    fn refuses_reopening_ledger_under_a_different_schema_epoch() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("events.redb");
        let ledger = EventLedger::open(&path, 1983).unwrap();
        ledger.append("observer", 1, b"epoch-bound").unwrap();
        drop(ledger);
        assert!(EventLedger::open(&path, 1984).is_err());
    }

    #[test]
    fn rejects_invalid_actor_and_oversized_payload() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = EventLedger::open(dir.path().join("events.redb"), 1).unwrap();
        assert!(ledger.append(" ", 1, b"x").is_err());
        assert!(ledger.append("actor", 1, &vec![0; MAX_PAYLOAD_BYTES + 1]).is_err());
        assert_eq!(ledger.head().unwrap().sequence, 0);
    }
}


pub mod segmented_wal;
