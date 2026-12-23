//! Signed, immutable snapshot manifests for WAL checkpointing and compaction.
use crate::identity::HlcTimestamp;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    path::Path,
};

pub const SNAPSHOT_DOMAIN: &[u8] = b"KALKI-01101983-SNAPSHOT-V1\0";
pub const MAX_SNAPSHOT_BYTES: usize = 1_048_576;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnapshotBody {
    pub protocol: u64,
    pub generation: u64,
    pub state_root: [u8; 32],
    /// Offset in the pre-compaction WAL covered by this checkpoint.
    pub covered_wal_offset: u64,
    /// Highest committed application nonce for each peer.
    pub nonce_watermarks: BTreeMap<u64, u64>,
    /// Digest of the last committed signed frame for each peer (genesis is zero).
    pub last_digests: BTreeMap<u64, [u8; 32]>,
    /// Last accepted HLC tuple for each peer, including the stable node ID.
    pub last_hlcs: BTreeMap<u64, HlcTimestamp>,
    /// Active key epoch for each peer. Keys themselves remain in the trusted key store.
    pub peer_epochs: BTreeMap<u64, u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedSnapshot {
    pub body: SnapshotBody,
    pub authority_pubkey: [u8; 32],
    pub signature: Vec<u8>,
}

impl SignedSnapshot {
    pub fn sign(body: SnapshotBody, key: &SigningKey) -> Result<Self, postcard::Error> {
        let bytes = postcard::to_allocvec(&body)?;
        let mut message = Vec::with_capacity(SNAPSHOT_DOMAIN.len() + bytes.len());
        message.extend_from_slice(SNAPSHOT_DOMAIN);
        message.extend_from_slice(&bytes);
        Ok(Self {
            body,
            authority_pubkey: key.verifying_key().to_bytes(),
            signature: key.sign(&message).to_bytes().to_vec(),
        })
    }

    pub fn verify(&self, trusted_authorities: &BTreeSet<[u8; 32]>, protocol: u64) -> bool {
        if self.body.protocol != protocol || !trusted_authorities.contains(&self.authority_pubkey) {
            return false;
        }
        let Ok(key) = VerifyingKey::from_bytes(&self.authority_pubkey) else { return false };
        let Ok(bytes) = postcard::to_allocvec(&self.body) else { return false };
        let mut message = Vec::with_capacity(SNAPSHOT_DOMAIN.len() + bytes.len());
        message.extend_from_slice(SNAPSHOT_DOMAIN);
        message.extend_from_slice(&bytes);
        let Ok(signature) = Signature::from_slice(&self.signature) else { return false };
        key.verify(&message, &signature).is_ok()
    }
}

/// Write one immutable snapshot file. The temporary file is fsynced before
/// rename; callers should use generation-specific destination paths.
pub fn write_snapshot_atomic<P: AsRef<Path>>(path: P, snapshot: &SignedSnapshot) -> io::Result<()> {
    let path = path.as_ref();
    if path.exists() {
        return Err(io::Error::new(io::ErrorKind::AlreadyExists, "snapshot generation already exists"));
    }
    let bytes = postcard::to_allocvec(snapshot).map_err(|e|
        io::Error::new(io::ErrorKind::InvalidData, format!("snapshot encoding failed: {e}")))?;
    if bytes.len() > MAX_SNAPSHOT_BYTES {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "snapshot exceeds maximum size"));
    }
    let len = u32::try_from(bytes.len()).map_err(|_|
        io::Error::new(io::ErrorKind::InvalidInput, "snapshot length overflow"))?;
    let crc = crc32c::crc32c(&bytes);
    let mut frame = Vec::with_capacity(8 + bytes.len());
    frame.extend_from_slice(&len.to_le_bytes());
    frame.extend_from_slice(&crc.to_le_bytes());
    frame.extend_from_slice(&bytes);

    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let name = path.file_name().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "snapshot path has no file name"))?;
    let temp = parent.join(format!(".{}.tmp-{}-{}", name.to_string_lossy(), std::process::id(), snapshot.body.generation));
    let mut file = OpenOptions::new().write(true).create_new(true).open(&temp)?;
    if let Err(error) = file.write_all(&frame).and_then(|_| file.sync_all()) {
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

pub fn read_verified_snapshot<P: AsRef<Path>>(
    path: P,
    trusted_authorities: &BTreeSet<[u8; 32]>,
    protocol: u64,
) -> io::Result<SignedSnapshot> {
    let mut file = OpenOptions::new().read(true).open(path)?;
    let file_len = file.metadata()?.len();
    if file_len < 8 || file_len > (MAX_SNAPSHOT_BYTES + 8) as u64 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid snapshot file length"));
    }
    let mut header = [0_u8; 8];
    file.read_exact(&mut header)?;
    let len = u32::from_le_bytes(header[0..4].try_into().expect("fixed header")) as usize;
    let expected_crc = u32::from_le_bytes(header[4..8].try_into().expect("fixed header"));
    if len > MAX_SNAPSHOT_BYTES || file_len != (8 + len) as u64 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "snapshot frame length mismatch"));
    }
    let mut bytes = vec![0_u8; len];
    file.read_exact(&mut bytes)?;
    if crc32c::crc32c(&bytes) != expected_crc {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "snapshot CRC32C mismatch"));
    }
    let snapshot: SignedSnapshot = postcard::from_bytes(&bytes).map_err(|e|
        io::Error::new(io::ErrorKind::InvalidData, format!("snapshot decoding failed: {e}")))?;
    let canonical = postcard::to_allocvec(&snapshot).map_err(|e|
        io::Error::new(io::ErrorKind::InvalidData, format!("snapshot canonical encoding failed: {e}")))?;
    if canonical != bytes {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "non-canonical snapshot encoding"));
    }
    if !snapshot.verify(trusted_authorities, protocol) {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "snapshot authority signature rejected"));
    }
    Ok(snapshot)
}

#[cfg(unix)]
fn sync_parent(path: &Path) -> io::Result<()> { OpenOptions::new().read(true).open(path)?.sync_all() }
#[cfg(not(unix))]
fn sync_parent(_path: &Path) -> io::Result<()> { Ok(()) }

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use std::{fs, path::PathBuf, sync::atomic::{AtomicU64, Ordering}};

    static NEXT: AtomicU64 = AtomicU64::new(1);
    fn path() -> PathBuf {
        std::env::temp_dir().join(format!("kalki-snapshot-{}-{}.bin",
            std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)))
    }

    #[test]
    fn signed_snapshot_round_trips_only_for_pinned_authority() {
        let key = SigningKey::from_bytes(&[21; 32]);
        let snapshot = SignedSnapshot::sign(SnapshotBody {
            protocol: crate::PROTOCOL_ID,
            generation: 1,
            state_root: [4; 32],
            covered_wal_offset: 4096,
            nonce_watermarks: BTreeMap::from([(77, 5)]),
            last_digests: BTreeMap::from([(77, [8; 32])]),
            last_hlcs: BTreeMap::from([(77, HlcTimestamp { wall_time_ms: 5, logical_counter: 0, node_id: crate::identity::peer_node_id(77) })]),
            peer_epochs: BTreeMap::from([(77, 2)]),
        }, &key).unwrap();
        let trusted = BTreeSet::from([key.verifying_key().to_bytes()]);
        let p = path();
        write_snapshot_atomic(&p, &snapshot).unwrap();
        assert_eq!(read_verified_snapshot(&p, &trusted, crate::PROTOCOL_ID).unwrap(), snapshot);
        assert!(read_verified_snapshot(&p, &BTreeSet::new(), crate::PROTOCOL_ID).is_err());
        let _ = fs::remove_file(p);
    }

    #[test]
    fn tampered_snapshot_fails_crc_or_signature_validation() {
        let key = SigningKey::from_bytes(&[22; 32]);
        let snapshot = SignedSnapshot::sign(SnapshotBody {
            protocol: crate::PROTOCOL_ID, generation: 2, state_root: [5; 32],
            covered_wal_offset: 0, nonce_watermarks: BTreeMap::new(), last_digests: BTreeMap::new(), last_hlcs: BTreeMap::new(), peer_epochs: BTreeMap::new(),
        }, &key).unwrap();
        let trusted = BTreeSet::from([key.verifying_key().to_bytes()]);
        let p = path();
        write_snapshot_atomic(&p, &snapshot).unwrap();
        let mut bytes = fs::read(&p).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        fs::write(&p, bytes).unwrap();
        assert!(read_verified_snapshot(&p, &trusted, crate::PROTOCOL_ID).is_err());
        let _ = fs::remove_file(p);
    }
}
