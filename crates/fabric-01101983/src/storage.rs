use crate::{Digest, DurableState, SignedEnvelope, StateMachine, MAX_FRAME_BYTES, PROTOCOL_ID};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};
use thiserror::Error;

const WAL_MAGIC: &[u8; 4] = b"F11W";
const SNAP_MAGIC: &[u8; 4] = b"F11S";
const POINTER_MAGIC: &[u8; 4] = b"F11P";
const WAL_HEADER: usize = 4 + 4 + 4 + 32;
const SNAP_HEADER: usize = 4 + 4 + 32;
const POINTER_LEN: usize = 4 + 32;

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("I/O: {0}")]
    Io(#[from] io::Error),
    #[error("frame exceeds limit: {0}")]
    TooLarge(usize),
    #[error("corrupt WAL at byte {0}")]
    Corrupt(u64),
    #[error("snapshot checksum or format invalid")]
    Snapshot,
    #[error("serialization: {0}")]
    Codec(String),
    #[error("replay rejected: {0}")]
    Replay(String),
    #[error("checkpoint state does not contain every durable WAL envelope")]
    CheckpointBehind,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct SnapshotCheckpoint {
    wal_checkpoint_offset: u64,
    state: DurableState,
}

pub struct DurableWal {
    file: File,
    path: PathBuf,
    valid_len: u64,
    pending_ids: BTreeSet<Digest>,
}

impl DurableWal {
    pub fn open(path: impl AsRef<Path>) -> Result<(Self, Vec<SignedEnvelope>), StorageError> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        let mut file = OpenOptions::new().create(true).truncate(false).read(true).write(true).open(&path)?;
        let len = file.metadata()?.len();
        let mut offset = 0u64;
        let mut records = Vec::new();
        let mut pending_ids = BTreeSet::new();

        while offset < len {
            let remaining = len - offset;
            if remaining < WAL_HEADER as u64 {
                file.set_len(offset)?;
                file.sync_all()?;
                break;
            }
            file.seek(SeekFrom::Start(offset))?;
            let mut header = [0u8; WAL_HEADER];
            file.read_exact(&mut header)?;
            if &header[..4] != WAL_MAGIC {
                return Err(StorageError::Corrupt(offset));
            }
            let size = u32::from_be_bytes(header[4..8].try_into().unwrap()) as usize;
            if size > MAX_FRAME_BYTES {
                return Err(StorageError::TooLarge(size));
            }
            if remaining < (WAL_HEADER + size) as u64 {
                file.set_len(offset)?;
                file.sync_all()?;
                break;
            }

            let mut payload = vec![0u8; size];
            file.read_exact(&mut payload)?;
            let expected_crc = u32::from_be_bytes(header[8..12].try_into().unwrap());
            let expected_hash: [u8; 32] = header[12..44].try_into().unwrap();
            if crc32fast::hash(&payload) != expected_crc
                || *blake3::hash(&payload).as_bytes() != expected_hash
            {
                return Err(StorageError::Corrupt(offset));
            }
            let envelope: SignedEnvelope =
                bincode::deserialize(&payload).map_err(|e| StorageError::Codec(e.to_string()))?;
            if envelope.payload.protocol != PROTOCOL_ID {
                return Err(StorageError::Corrupt(offset));
            }
            pending_ids.insert(envelope.id().map_err(|e| StorageError::Codec(e.to_string()))?);
            records.push(envelope);
            offset += (WAL_HEADER + size) as u64;
        }

        file.seek(SeekFrom::End(0))?;
        Ok((Self { file, path, valid_len: offset, pending_ids }, records))
    }

    pub fn append(&mut self, envelope: &SignedEnvelope) -> Result<(), StorageError> {
        let id = envelope.id().map_err(|e| StorageError::Codec(e.to_string()))?;
        let payload =
            bincode::serialize(envelope).map_err(|e| StorageError::Codec(e.to_string()))?;
        if payload.len() > MAX_FRAME_BYTES {
            return Err(StorageError::TooLarge(payload.len()));
        }
        let mut frame = Vec::with_capacity(WAL_HEADER + payload.len());
        frame.extend(WAL_MAGIC);
        frame.extend((payload.len() as u32).to_be_bytes());
        frame.extend(crc32fast::hash(&payload).to_be_bytes());
        frame.extend(blake3::hash(&payload).as_bytes());
        frame.extend(payload);

        let start = self.valid_len;
        self.file.seek(SeekFrom::Start(start))?;
        if let Err(error) = self.file.write_all(&frame).and_then(|_| self.file.sync_data()) {
            self.file.set_len(start)?;
            self.file.sync_all()?;
            self.file.seek(SeekFrom::End(0))?;
            return Err(StorageError::Io(error));
        }
        self.valid_len += frame.len() as u64;
        self.pending_ids.insert(id);
        Ok(())
    }

    pub fn valid_len(&self) -> u64 {
        self.valid_len
    }

    pub fn compact(&mut self, state: &DurableState) -> Result<(), StorageError> {
        // Never truncate records that the supplied state has not durably admitted.
        if self.pending_ids.iter().any(|id| !state.envelopes.contains_key(id)) {
            return Err(StorageError::CheckpointBehind);
        }
        // Single writer: &mut self excludes append while this checkpoint is committed.
        let checkpoint = SnapshotCheckpoint {
            wal_checkpoint_offset: self.valid_len,
            state: state.clone(),
        };
        let payload =
            bincode::serialize(&checkpoint).map_err(|e| StorageError::Codec(e.to_string()))?;
        if payload.len() > MAX_FRAME_BYTES * 16 {
            return Err(StorageError::TooLarge(payload.len()));
        }
        let digest = *blake3::hash(&payload).as_bytes();
        let blob_path = snapshot_blob_path(&self.path, digest);
        if !blob_path.exists() {
            let mut blob = Vec::with_capacity(SNAP_HEADER + payload.len());
            blob.extend(SNAP_MAGIC);
            blob.extend((payload.len() as u32).to_be_bytes());
            blob.extend(digest);
            blob.extend(payload);
            let temp_blob = blob_path.with_extension("pcas.tmp");
            {
                let mut file = OpenOptions::new()
                    .create(true)
                    .truncate(true)
                    .write(true)
                    .open(&temp_blob)?;
                file.write_all(&blob)?;
                file.sync_all()?;
            }
            fs::rename(&temp_blob, &blob_path)?;
            sync_parent(&blob_path)?;
        }

        // Atomically publish the content address only after the PCAS blob is durable.
        let mut pointer = Vec::with_capacity(POINTER_LEN);
        pointer.extend(POINTER_MAGIC);
        pointer.extend(digest);
        let pointer_path = self.path.with_extension("snapshot");
        let pointer_temp = self.path.with_extension("snapshot.tmp");
        {
            let mut file = OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(&pointer_temp)?;
            file.write_all(&pointer)?;
            file.sync_all()?;
        }
        fs::rename(&pointer_temp, &pointer_path)?;
        sync_parent(&pointer_path)?;

        // Snapshot pointer is durable before the WAL is truncated.
        self.file.set_len(0)?;
        self.file.sync_all()?;
        self.file.seek(SeekFrom::Start(0))?;
        self.valid_len = 0;
        self.pending_ids.clear();
        Ok(())
    }
}

fn sync_parent(path: &Path) -> Result<(), StorageError> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        File::open(parent)?.sync_all()?;
    }
    Ok(())
}

fn digest_hex(digest: Digest) -> String {
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn snapshot_blob_path(wal_path: &Path, digest: Digest) -> PathBuf {
    let parent = wal_path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    parent.join(format!("fabric-snapshot-{}.pcas", digest_hex(digest)))
}

fn load_checkpoint(wal_path: &Path) -> Result<Option<SnapshotCheckpoint>, StorageError> {
    let pointer_path = wal_path.with_extension("snapshot");
    if !pointer_path.exists() {
        return Ok(None);
    }
    if fs::metadata(&pointer_path)?.len() != POINTER_LEN as u64 {
        return Err(StorageError::Snapshot);
    }
    let mut pointer = [0u8; POINTER_LEN];
    File::open(&pointer_path)?.read_exact(&mut pointer)?;
    if &pointer[..4] != POINTER_MAGIC {
        return Err(StorageError::Snapshot);
    }
    let digest: [u8; 32] = pointer[4..36].try_into().unwrap();
    let blob_path = snapshot_blob_path(wal_path, digest);
    let mut file = File::open(blob_path)?;
    let len = file.metadata()?.len() as usize;
    if !(SNAP_HEADER..=MAX_FRAME_BYTES * 16 + SNAP_HEADER).contains(&len) {
        return Err(StorageError::Snapshot);
    }
    let mut blob = Vec::with_capacity(len);
    file.read_to_end(&mut blob)?;
    if &blob[..4] != SNAP_MAGIC {
        return Err(StorageError::Snapshot);
    }
    let payload_len = u32::from_be_bytes(blob[4..8].try_into().unwrap()) as usize;
    let blob_digest: [u8; 32] = blob[8..40].try_into().unwrap();
    if payload_len > MAX_FRAME_BYTES * 16
        || blob.len() != SNAP_HEADER + payload_len
        || blob_digest != digest
        || *blake3::hash(&blob[SNAP_HEADER..]).as_bytes() != digest
    {
        return Err(StorageError::Snapshot);
    }
    bincode::deserialize(&blob[SNAP_HEADER..])
        .map(Some)
        .map_err(|_| StorageError::Snapshot)
}

pub fn load_snapshot(wal_path: impl AsRef<Path>) -> Result<Option<DurableState>, StorageError> {
    Ok(load_checkpoint(wal_path.as_ref())?.map(|checkpoint| checkpoint.state))
}

pub fn recover(
    path: impl AsRef<Path>,
    machine: &mut StateMachine,
) -> Result<DurableWal, StorageError> {
    let checkpoint = load_checkpoint(path.as_ref())?;
    if let Some(snapshot) = &checkpoint {
        let bootstrap_trust = machine.durable.trusted_attestations.clone();
        machine.durable = snapshot.state.clone();
        machine.durable.trusted_attestations.extend(bootstrap_trust);
    }

    let (wal, mut records) = DurableWal::open(path)?;
    let wal_len = wal.valid_len();
    let checkpoint_offset = checkpoint.map(|value| value.wal_checkpoint_offset);
    records.sort_by_key(|envelope| (envelope.payload.sender, envelope.payload.sequence));

    for envelope in records {
        let last = machine
            .durable
            .sequences
            .get(&envelope.payload.sender)
            .copied()
            .unwrap_or(0);
        if envelope.payload.sequence <= last {
            let id = envelope
                .id()
                .map_err(|error| StorageError::Replay(error.to_string()))?;
            if !machine.durable.envelopes.contains_key(&id) {
                let phase = if checkpoint_offset == Some(wal_len) {
                    "pre-truncation WAL conflicts with checkpoint"
                } else {
                    "replayed WAL conflicts with checkpoint state"
                };
                return Err(StorageError::Replay(phase.into()));
            }
            continue;
        }
        machine
            .admit(envelope)
            .map_err(|error| StorageError::Replay(error.to_string()))?;
    }
    Ok(wal)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{EnvelopePayload, PeerId, ProofNode, Sig64};
    use ed25519_dalek::{Signer, SigningKey};
    use std::collections::BTreeSet;

    fn envelope(key: &SigningKey, sequence: u64) -> SignedEnvelope {
        let fact = crate::Fact { predicate: "observation".into(), args: vec![] };
        let node = ProofNode::AttestedObservation { fact, attestation_id: [5; 32] };
        let payload = EnvelopePayload {
            protocol: PROTOCOL_ID,
            epoch: 1,
            sender: key.verifying_key().to_bytes(),
            sequence,
            proof_dag: vec![node.clone()],
            target_digest: node.digest(),
        };
        SignedEnvelope {
            signature: Sig64(key.sign(&payload.signing_bytes().unwrap()).to_bytes()),
            payload,
        }
    }

    #[test]
    fn torn_tail_is_truncated_and_interior_crc_corruption_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.wal");
        let key = SigningKey::from_bytes(&[3; 32]);
        let first = envelope(&key, 1);
        let second = envelope(&key, 2);
        {
            let (mut wal, _) = DurableWal::open(&path).unwrap();
            wal.append(&first).unwrap();
            wal.append(&second).unwrap();
        }
        let len = fs::metadata(&path).unwrap().len();
        OpenOptions::new().write(true).open(&path).unwrap().set_len(len - 7).unwrap();
        let (mut wal, recovered) = DurableWal::open(&path).unwrap();
        assert_eq!(recovered, vec![first.clone()]);
        wal.append(&second).unwrap();
        drop(wal);

        let mut file = OpenOptions::new().write(true).open(&path).unwrap();
        file.seek(SeekFrom::Start(WAL_HEADER as u64 + 2)).unwrap();
        file.write_all(&[0xff]).unwrap();
        assert!(matches!(DurableWal::open(&path), Err(StorageError::Corrupt(0))));
    }

    #[test]
    fn checkpoint_refuses_to_truncate_unadmitted_wal_records() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("behind.wal");
        let key = SigningKey::from_bytes(&[12; 32]);
        let envelope = envelope(&key, 1);
        let (mut wal, _) = DurableWal::open(&path).unwrap();
        wal.append(&envelope).unwrap();
        let state = StateMachine::new(BTreeSet::from([key.verifying_key().to_bytes()]));
        assert!(matches!(wal.compact(&state.durable), Err(StorageError::CheckpointBehind)));
        assert!(wal.valid_len() > 0);
    }

    #[test]
    fn checkpoint_is_content_addressed_and_recovery_skips_pre_truncation_records() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.wal");
        let key = SigningKey::from_bytes(&[4; 32]);
        let peer: PeerId = key.verifying_key().to_bytes();
        let mut peers = BTreeSet::new();
        peers.insert(peer);
        let mut state = StateMachine::new(peers);
        state.trust_attestation([5; 32], crate::Fact { predicate: "observation".into(), args: vec![] });
        let record = envelope(&key, 1);
        state.admit(record.clone()).unwrap();

        let (mut wal, _) = DurableWal::open(&path).unwrap();
        wal.append(&record).unwrap();
        let checkpoint_offset = wal.valid_len();
        wal.compact(&state.durable).unwrap();
        assert_eq!(wal.valid_len(), 0);
        let loaded = load_snapshot(&path).unwrap().unwrap();
        assert_eq!(loaded.sequences.get(&peer), Some(&1));

        // Simulate a crash after pointer publication but before WAL truncation.
        let stale_wal = dir.path().join("stale.wal");
        let (mut stale, _) = DurableWal::open(&stale_wal).unwrap();
        stale.append(&record).unwrap();
        drop(stale);
        fs::copy(path.with_extension("snapshot"), stale_wal.with_extension("snapshot")).unwrap();

        let mut recovered = StateMachine::new(BTreeSet::from([peer]));
        recovered.trust_attestation([5; 32], crate::Fact { predicate: "observation".into(), args: vec![] });
        let _wal = recover(&stale_wal, &mut recovered).unwrap();
        assert_eq!(recovered.durable.sequences.get(&peer), Some(&1));
        assert!(checkpoint_offset > 0);
    }
}
