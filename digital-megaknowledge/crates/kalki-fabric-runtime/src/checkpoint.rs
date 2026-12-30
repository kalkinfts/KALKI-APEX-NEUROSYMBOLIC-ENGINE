//! PCAS checkpoint adapter. A full deterministic proof set is durably written
//! and independently verified before the ingress WAL is compacted.
use crate::{
    rules::{PcasEngine, Proof, Rule},
    snapshot::{SignedSnapshot, SnapshotBody},
    wal::FileWal,
    PROTOCOL_ID,
};
use anyhow::{ensure, Context, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    path::Path,
};

pub const PCAS_CHECKPOINT_DOMAIN: &[u8] = b"KALKI-01101983-PCAS-CHECKPOINT-V1\0";
pub const MAX_PCAS_CHECKPOINT_BYTES: usize = 64 * 1024 * 1024;
const HEADER_BYTES: usize = 8;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PcasCheckpointBody {
    pub snapshot: SnapshotBody,
    /// Complete proof store, sorted by proof hash. Derived proofs are retained
    /// so independent restore can validate the exact committed proof DAG.
    pub proofs: Vec<Proof>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PcasCheckpoint {
    pub body: PcasCheckpointBody,
    pub authority_pubkey: [u8; 32],
    pub signature: Vec<u8>,
}

impl PcasCheckpoint {
    pub fn create(
        engine: &PcasEngine,
        mut snapshot: SnapshotBody,
        authority: &SigningKey,
    ) -> Result<Self> {
        ensure!(snapshot.protocol == PROTOCOL_ID, "PCAS checkpoint protocol mismatch");
        let proofs = engine.proofs();
        ensure!(proofs.len() <= 1_000_000, "PCAS proof store exceeds checkpoint capacity");
        ensure!(proofs.windows(2).all(|pair| pair[0].hash < pair[1].hash),
            "PCAS proof export is not strictly ordered");
        snapshot.state_root = proof_store_root(&proofs)?;
        let body = PcasCheckpointBody { snapshot, proofs };
        let message = signing_message(&body)?;
        Ok(Self {
            body,
            authority_pubkey: authority.verifying_key().to_bytes(),
            signature: authority.sign(&message).to_bytes().to_vec(),
        })
    }

    pub fn verify(&self, trusted_authorities: &BTreeSet<[u8; 32]>) -> Result<()> {
        ensure!(self.body.snapshot.protocol == PROTOCOL_ID, "PCAS checkpoint protocol mismatch");
        ensure!(trusted_authorities.contains(&self.authority_pubkey),
            "PCAS checkpoint authority is not trusted");
        ensure!(self.body.proofs.len() <= 1_000_000, "PCAS proof count exceeds checkpoint limit");
        ensure!(self.body.proofs.windows(2).all(|pair| pair[0].hash < pair[1].hash),
            "PCAS proof records are duplicated or not canonically ordered");
        ensure!(proof_store_root(&self.body.proofs)? == self.body.snapshot.state_root,
            "PCAS proof store root mismatch");
        let key = VerifyingKey::from_bytes(&self.authority_pubkey)
            .context("invalid PCAS checkpoint authority key")?;
        let signature = Signature::from_slice(&self.signature)
            .context("invalid PCAS checkpoint signature encoding")?;
        key.verify(&signing_message(&self.body)?, &signature)
            .context("PCAS checkpoint signature rejected")?;
        Ok(())
    }

    /// Restore only into a fresh engine configured with the local source-key
    /// trust policy and exact local rule set. Proof import validates the DAG;
    /// evaluation re-derives local IDB state before the root is accepted.
    pub fn restore_into(
        &self,
        trusted_authorities: &BTreeSet<[u8; 32]>,
        engine: &mut PcasEngine,
        rules: &[Rule],
    ) -> Result<usize> {
        self.verify(trusted_authorities)?;
        ensure!(engine.proofs().is_empty(), "restore target must be an empty PCAS engine");
        let imported = engine.import_peer_proofs(self.body.proofs.clone(), rules)
            .map_err(|error| anyhow::anyhow!("PCAS checkpoint proof DAG rejected: {error}"))?;
        engine.evaluate(rules, 1_024)
            .map_err(|error| anyhow::anyhow!("PCAS checkpoint rule re-evaluation failed: {error}"))?;
        ensure!(proof_store_root(&engine.proofs())? == self.body.snapshot.state_root,
            "restored PCAS state root differs from signed checkpoint");
        Ok(imported)
    }
}

/// Persist the complete PCAS checkpoint first, then compact the WAL using the
/// existing crash-recoverable snapshot/backup protocol. Failure before WAL
/// replacement leaves the original WAL intact.
pub fn checkpoint_and_compact(
    engine: &PcasEngine,
    mut snapshot: SnapshotBody,
    authority: &SigningKey,
    checkpoint_path: &Path,
    wal_snapshot_path: &Path,
    wal: &mut FileWal,
    trusted_authorities: &BTreeSet<[u8; 32]>,
) -> Result<PcasCheckpoint> {
    ensure!(trusted_authorities.contains(&authority.verifying_key().to_bytes()),
        "checkpoint signer is not in the trusted authority set");
    snapshot.covered_wal_offset = wal.valid_offset();
    let checkpoint = PcasCheckpoint::create(engine, snapshot, authority)?;
    write_pcas_checkpoint_atomic(checkpoint_path, &checkpoint)?;
    let wal_snapshot = SignedSnapshot::sign(checkpoint.body.snapshot.clone(), authority)
        .context("sign WAL compaction snapshot")?;
    wal.compact_with_snapshot(wal_snapshot_path, &wal_snapshot, trusted_authorities)
        .context("compact ingress WAL after durable PCAS checkpoint")?;
    Ok(checkpoint)
}

pub fn write_pcas_checkpoint_atomic(path: &Path, checkpoint: &PcasCheckpoint) -> io::Result<()> {
    let bytes = postcard::to_allocvec(checkpoint).map_err(invalid_data)?;
    if bytes.len() > MAX_PCAS_CHECKPOINT_BYTES {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "PCAS checkpoint exceeds size limit"));
    }
    let len = u32::try_from(bytes.len()).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "PCAS checkpoint length overflow"))?;
    let crc = crc32c::crc32c(&bytes);
    if path.exists() { return Err(io::Error::new(io::ErrorKind::AlreadyExists, "PCAS checkpoint generation already exists")); }
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let name = path.file_name().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "checkpoint path has no file name"))?;
    let temp = parent.join(format!(".{}.tmp-{}-{}", name.to_string_lossy(), std::process::id(), checkpoint.body.snapshot.generation));
    let mut file = OpenOptions::new().write(true).create_new(true).open(&temp)?;
    if let Err(error) = file.write_all(&len.to_le_bytes())
        .and_then(|_| file.write_all(&crc.to_le_bytes()))
        .and_then(|_| file.write_all(&bytes))
        .and_then(|_| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&temp);
        return Err(error);
    }
    drop(file);
    if let Err(error) = fs::rename(&temp, path) {
        let _ = fs::remove_file(&temp);
        return Err(error);
    }
    sync_parent(parent)?;
    Ok(())
}

pub fn read_verified_pcas_checkpoint(
    path: &Path,
    trusted_authorities: &BTreeSet<[u8; 32]>,
) -> io::Result<PcasCheckpoint> {
    let mut file = OpenOptions::new().read(true).open(path)?;
    let file_len = file.metadata()?.len();
    if file_len < HEADER_BYTES as u64 || file_len > (MAX_PCAS_CHECKPOINT_BYTES + HEADER_BYTES) as u64 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid PCAS checkpoint file length"));
    }
    let mut header = [0u8; HEADER_BYTES];
    file.read_exact(&mut header)?;
    let len = u32::from_le_bytes(header[..4].try_into().expect("fixed header")) as usize;
    let expected_crc = u32::from_le_bytes(header[4..].try_into().expect("fixed header"));
    if len > MAX_PCAS_CHECKPOINT_BYTES || file_len != (HEADER_BYTES + len) as u64 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "PCAS checkpoint length mismatch"));
    }
    let mut bytes = vec![0u8; len];
    file.read_exact(&mut bytes)?;
    if crc32c::crc32c(&bytes) != expected_crc {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "PCAS checkpoint CRC32C mismatch"));
    }
    let checkpoint: PcasCheckpoint = postcard::from_bytes(&bytes).map_err(invalid_data)?;
    let canonical = postcard::to_allocvec(&checkpoint).map_err(invalid_data)?;
    if canonical != bytes {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "non-canonical PCAS checkpoint encoding"));
    }
    checkpoint.verify(trusted_authorities).map_err(invalid_data)?;
    Ok(checkpoint)
}

pub fn proof_store_root(proofs: &[Proof]) -> Result<[u8; 32]> {
    let bytes = postcard::to_allocvec(proofs).context("encode canonical PCAS proof store")?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(PCAS_CHECKPOINT_DOMAIN);
    hasher.update(&(bytes.len() as u64).to_be_bytes());
    hasher.update(&bytes);
    Ok(*hasher.finalize().as_bytes())
}

fn signing_message(body: &PcasCheckpointBody) -> Result<Vec<u8>> {
    let encoded = postcard::to_allocvec(body).context("encode PCAS checkpoint signing body")?;
    let mut message = Vec::with_capacity(PCAS_CHECKPOINT_DOMAIN.len() + encoded.len());
    message.extend_from_slice(PCAS_CHECKPOINT_DOMAIN);
    message.extend_from_slice(&encoded);
    Ok(message)
}

fn invalid_data(error: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}

#[cfg(unix)]
fn sync_parent(path: &Path) -> io::Result<()> { OpenOptions::new().read(true).open(path)?.sync_all() }
#[cfg(not(unix))]
fn sync_parent(_path: &Path) -> io::Result<()> { Ok(()) }

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::{Fact, FactValue, SignedBaseFact};
    use ed25519_dalek::SigningKey;
    use std::{collections::BTreeMap, path::PathBuf};

    fn metadata() -> SnapshotBody {
        SnapshotBody {
            protocol: PROTOCOL_ID,
            generation: 1,
            state_root: [0; 32],
            covered_wal_offset: 0,
            nonce_watermarks: BTreeMap::new(),
            last_digests: BTreeMap::new(),
            last_hlcs: BTreeMap::new(),
            peer_epochs: BTreeMap::new(),
        }
    }

    #[test]
    fn signed_checkpoint_round_trips_and_restores_verified_pcas_state() {
        let source_key = SigningKey::from_bytes(&[0x51; 32]);
        let authority = SigningKey::from_bytes(&[0x61; 32]);
        let trusted = BTreeSet::from([authority.verifying_key().to_bytes()]);
        let mut source = PcasEngine::default();
        source.register_source_authority(source_key.verifying_key().to_bytes());
        source.insert_signed_base(SignedBaseFact::sign(
            Fact { predicate: "node".into(), terms: vec![FactValue::from("alpha")] },
            1, &source_key,
        )).unwrap();

        let checkpoint = PcasCheckpoint::create(&source, metadata(), &authority).unwrap();
        let path: PathBuf = std::env::temp_dir().join(format!("kalki-pcas-{}-{}.bin",
            std::process::id(), checkpoint.body.snapshot.generation));
        let _ = fs::remove_file(&path);
        write_pcas_checkpoint_atomic(&path, &checkpoint).unwrap();
        let loaded = read_verified_pcas_checkpoint(&path, &trusted).unwrap();

        let mut restored = PcasEngine::default();
        restored.register_source_authority(source_key.verifying_key().to_bytes());
        loaded.restore_into(&trusted, &mut restored, &[]).unwrap();
        assert_eq!(proof_store_root(&restored.proofs()).unwrap(), checkpoint.body.snapshot.state_root);
        let _ = fs::remove_file(path);
    }

    #[test]
    fn pcas_checkpoint_is_durable_before_wal_compaction_and_restores_watermarks() {
        use crate::identity::{peer_node_id, FrameBody, HlcTimestamp, PeerKeyring, SignedFrame};
        use crate::transport::encode_signed_frame;
        use crate::wal::FileWal;
        use std::collections::BTreeMap;

        let dir = tempfile::tempdir().unwrap();
        let peer_key = SigningKey::from_bytes(&[0x71; 32]);
        let authority = SigningKey::from_bytes(&[0x72; 32]);
        let peer_id = 77u64;
        let timestamp = HlcTimestamp { wall_time_ms: 1234, logical_counter: 0, node_id: peer_node_id(peer_id) };
        let frame = SignedFrame::sign(FrameBody {
            protocol: PROTOCOL_ID,
            peer_id,
            key_epoch: 1,
            nonce: 1,
            timestamp,
            previous_digest: [0; 32],
            payload: b"durable-ingress".to_vec(),
        }, &peer_key).unwrap();
        let frame_digest = frame.digest().unwrap();
        let mut keyring = PeerKeyring::default();
        keyring.register_peer(peer_id, 1, peer_key.verifying_key()).unwrap();
        let wal_path = dir.path().join("ingress.wal");
        let (mut wal, _) = FileWal::open_and_recover(&wal_path, &mut keyring).unwrap();
        wal.append_signed(&encode_signed_frame(&frame).unwrap(), &mut keyring).unwrap();

        let source_key = SigningKey::from_bytes(&[0x73; 32]);
        let mut engine = PcasEngine::default();
        engine.register_source_authority(source_key.verifying_key().to_bytes());
        engine.insert_signed_base(SignedBaseFact::sign(
            Fact { predicate: "node".into(), terms: vec![FactValue::from("checkpointed")] },
            1, &source_key,
        )).unwrap();
        let snapshot = SnapshotBody {
            protocol: PROTOCOL_ID,
            generation: 42,
            state_root: [0; 32],
            covered_wal_offset: 0,
            nonce_watermarks: BTreeMap::from([(peer_id, 1)]),
            last_digests: BTreeMap::from([(peer_id, frame_digest)]),
            last_hlcs: BTreeMap::from([(peer_id, timestamp)]),
            peer_epochs: BTreeMap::from([(peer_id, 1)]),
        };
        let trusted = BTreeSet::from([authority.verifying_key().to_bytes()]);
        let checkpoint_path = dir.path().join("pcas-42.bin");
        let snapshot_path = dir.path().join("wal-42.snapshot");
        let checkpoint = checkpoint_and_compact(
            &engine, snapshot, &authority, &checkpoint_path, &snapshot_path, &mut wal, &trusted,
        ).unwrap();
        assert!(checkpoint_path.exists());
        assert_eq!(wal.valid_offset(), 0);

        let mut restored_keyring = PeerKeyring::default();
        restored_keyring.register_peer(peer_id, 1, peer_key.verifying_key()).unwrap();
        let (mut reopened, recovered, signed_snapshot) = FileWal::open_with_snapshot(
            &wal_path, &snapshot_path, &mut restored_keyring, &trusted,
        ).unwrap();
        assert!(recovered.is_empty());
        assert_eq!(signed_snapshot.body.state_root, checkpoint.body.snapshot.state_root);
        assert_eq!(restored_keyring.peer_epoch(peer_id), Some(1));
        assert!(reopened.append_signed(&encode_signed_frame(&frame).unwrap(), &mut restored_keyring).is_err());
        let loaded = read_verified_pcas_checkpoint(&checkpoint_path, &trusted).unwrap();
        assert_eq!(loaded, checkpoint);
    }

    #[test]
    fn checkpoint_rejects_untrusted_authority_and_modified_proof_store() {
        let source_key = SigningKey::from_bytes(&[0x52; 32]);
        let authority = SigningKey::from_bytes(&[0x62; 32]);
        let mut source = PcasEngine::default();
        source.register_source_authority(source_key.verifying_key().to_bytes());
        source.insert_signed_base(SignedBaseFact::sign(
            Fact { predicate: "node".into(), terms: vec![FactValue::from("beta")] },
            1, &source_key,
        )).unwrap();
        let checkpoint = PcasCheckpoint::create(&source, metadata(), &authority).unwrap();
        assert!(checkpoint.verify(&BTreeSet::new()).is_err());
        let trusted = BTreeSet::from([authority.verifying_key().to_bytes()]);
        let mut tampered = checkpoint;
        tampered.body.proofs.clear();
        assert!(tampered.verify(&trusted).is_err());
    }
}
