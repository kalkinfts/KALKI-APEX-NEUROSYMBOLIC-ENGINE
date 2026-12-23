//! File-backed authenticated append-only WAL with CRC32C framing.
//! Incomplete final frames are truncated; complete CRC/signature failures fail closed.
use crate::identity::{decode_rotation_control, PeerKeyring, SignedFrame};
use crate::transport::{authenticate_signed_frame, decode_signed_envelope, AuthenticatedFrame, VerifiedFrame, MAX_SIGNED_FRAME_BYTES};
use crate::snapshot::{read_verified_snapshot, write_snapshot_atomic, SignedSnapshot};
use std::{
    fs::{File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    collections::BTreeSet,
};

const HEADER_LEN: u64 = 8;
pub const MAX_WAL_BYTES: u64 = 256 * 1024 * 1024;

fn previous_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".previous");
    PathBuf::from(name)
}

#[cfg(unix)]
fn sync_parent(path: &Path) -> io::Result<()> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    OpenOptions::new().read(true).open(parent)?.sync_all()
}
#[cfg(not(unix))]
fn sync_parent(_path: &Path) -> io::Result<()> { Ok(()) }

fn restore_snapshot_watermarks(
    keyring: &mut PeerKeyring,
    snapshot: &SignedSnapshot,
) -> io::Result<()> {
    for (peer_id, nonce) in &snapshot.body.nonce_watermarks {
        let epoch = snapshot.body.peer_epochs.get(peer_id).copied().ok_or_else(||
            io::Error::new(io::ErrorKind::InvalidData, "snapshot nonce watermark lacks peer epoch"))?;
        let digest = snapshot.body.last_digests.get(peer_id).copied().ok_or_else(||
            io::Error::new(io::ErrorKind::InvalidData, "snapshot nonce watermark lacks predecessor digest"))?;
        let last_hlc = snapshot.body.last_hlcs.get(peer_id).copied().ok_or_else(||
            io::Error::new(io::ErrorKind::InvalidData, "snapshot nonce watermark lacks HLC"))?;
        keyring.restore_watermark(*peer_id, epoch, *nonce, digest, last_hlc).map_err(|e|
            io::Error::new(io::ErrorKind::PermissionDenied, format!("snapshot replay watermark rejected: {e}")))?;
    }
    Ok(())
}

/// Distinguish a compacted suffix from the original complete WAL after a
/// crash around the two-file rename. A complete record at/below the signed
/// snapshot watermark means replay must start at genesis; otherwise seed the
/// keyring from the snapshot before authenticating the suffix.
fn wal_is_compacted_suffix(
    path: &Path,
    watermarks: &std::collections::BTreeMap<u64, u64>,
) -> io::Result<bool> {
    let mut file = OpenOptions::new().read(true).open(path)?;
    let file_len = file.metadata()?.len();
    let mut cursor = 0_u64;
    while cursor + HEADER_LEN <= file_len {
        let mut header = [0_u8; 8];
        file.read_exact(&mut header)?;
        let len = u32::from_le_bytes(header[0..4].try_into().expect("fixed header")) as usize;
        let crc = u32::from_le_bytes(header[4..8].try_into().expect("fixed header"));
        if len > MAX_SIGNED_FRAME_BYTES { return Err(io::Error::new(io::ErrorKind::InvalidData, "WAL frame exceeds maximum size")); }
        let end = cursor.checked_add(HEADER_LEN).and_then(|n| n.checked_add(len as u64))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "WAL frame length overflow"))?;
        if end > file_len { break; }
        let mut bytes = vec![0_u8; len];
        file.read_exact(&mut bytes)?;
        if crc32c::crc32c(&bytes) != crc {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "WAL CRC32C mismatch while selecting snapshot recovery mode"));
        }
        let signed: SignedFrame = postcard::from_bytes(&bytes).map_err(|e|
            io::Error::new(io::ErrorKind::InvalidData, format!("invalid WAL envelope: {e}")))?;
        if signed.body.nonce <= watermarks.get(&signed.body.peer_id).copied().unwrap_or(0) {
            return Ok(false);
        }
        cursor = end;
    }
    Ok(true)
}

pub struct FileWal {
    file: Option<File>,
    path: PathBuf,
    valid_offset: u64,
    poisoned: bool,
    live_frames: Vec<Vec<u8>>,
}

impl FileWal {
    /// Recover complete authenticated frames. Keyring changes are staged and
    /// committed only if the entire durable prefix verifies successfully.
    pub fn open_and_recover<P: AsRef<Path>>(
        path: P,
        keyring: &mut PeerKeyring,
    ) -> io::Result<(Self, Vec<AuthenticatedFrame>)> {
        let path = path.as_ref().to_path_buf();
        let backup = previous_path(&path);
        if !path.exists() && backup.exists() {
            std::fs::rename(&backup, &path)?;
            sync_parent(&path)?;
        }
        let existed = path.exists();
        let mut file = OpenOptions::new().read(true).write(true).create(true).truncate(false).open(&path)?;
        if !existed { sync_parent(&path)?; }
        let file_len = file.metadata()?.len();
        if file_len > MAX_WAL_BYTES {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "WAL exceeds configured storage budget"));
        }
        let mut cursor = 0_u64;
        let mut staged_keyring = keyring.clone();
        let mut recovered = Vec::new();
        let mut live_frames = Vec::new();
        file.seek(SeekFrom::Start(0))?;

        while cursor < file_len {
            let remaining = file_len - cursor;
            if remaining < HEADER_LEN {
                file.set_len(cursor)?;
                file.sync_all()?;
                break;
            }

            let mut header = [0_u8; 8];
            file.read_exact(&mut header)?;
            let payload_len = u32::from_le_bytes(header[0..4].try_into().expect("fixed header")) as usize;
            let expected_crc = u32::from_le_bytes(header[4..8].try_into().expect("fixed header"));
            if payload_len > MAX_SIGNED_FRAME_BYTES {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "WAL frame exceeds maximum size"));
            }
            let frame_end = cursor.checked_add(HEADER_LEN)
                .and_then(|n| n.checked_add(payload_len as u64))
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "WAL frame length overflow"))?;
            if frame_end > file_len {
                file.set_len(cursor)?;
                file.sync_all()?;
                break;
            }

            let mut bytes = vec![0_u8; payload_len];
            file.read_exact(&mut bytes)?;
            if crc32c::crc32c(&bytes) != expected_crc {
                return Err(io::Error::new(io::ErrorKind::InvalidData,
                    format!("complete WAL frame CRC32C mismatch at offset {cursor}")));
            }

            let signed = decode_signed_envelope(&bytes).map_err(|e|
                io::Error::new(io::ErrorKind::InvalidData, format!("invalid or non-canonical signed WAL envelope: {e}")))?;
            staged_keyring.validate_frame(&signed).map_err(|e|
                io::Error::new(io::ErrorKind::PermissionDenied, format!("WAL identity validation failed: {e}")))?;
            let authenticated = authenticate_signed_frame(&bytes, &mut staged_keyring).map_err(|e|
                io::Error::new(io::ErrorKind::PermissionDenied, format!("WAL authentication failed: {e}")))?;
            if let Some(rotation) = decode_rotation_control(&signed.body.payload).map_err(|e|
                io::Error::new(io::ErrorKind::InvalidData, format!("invalid rotation control payload: {e}")))? {
                if rotation.body.peer_id != signed.body.peer_id
                    || rotation.body.old_epoch != signed.body.key_epoch
                    || rotation.body.activation_nonce != signed.body.nonce {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "rotation control does not match signed frame envelope"));
                }
                staged_keyring.rotate(&rotation).map_err(|e|
                    io::Error::new(io::ErrorKind::PermissionDenied, format!("durable key rotation rejected: {e}")))?;
            }
            live_frames.push(authenticated.wire_bytes().to_vec());
            recovered.push(authenticated);
            cursor = frame_end;
        }

        file.seek(SeekFrom::End(0))?;
        *keyring = staged_keyring;
        if backup.exists() {
            std::fs::remove_file(&backup)?;
            sync_parent(&path)?;
        }
        Ok((Self { file: Some(file), path, valid_offset: cursor, poisoned: false, live_frames }, recovered))
    }

    /// Commit a frame previously verified at the QUIC boundary. The WAL
    /// revalidates against the current keyring, fsyncs the record, and only
    /// then advances nonce, HLC and predecessor-digest state.
    pub fn append_verified(
        &mut self,
        verified: &VerifiedFrame,
        keyring: &mut PeerKeyring,
    ) -> io::Result<(u64, AuthenticatedFrame)> {
        self.append_signed(verified.wire_bytes(), keyring)
    }

    /// Validate identity/replay state before writing, then fsync the complete
    /// CRC32C frame before advancing the in-memory nonce watermark.
    pub fn append_signed(
        &mut self,
        wire_bytes: &[u8],
        keyring: &mut PeerKeyring,
    ) -> io::Result<(u64, AuthenticatedFrame)> {
        if self.poisoned {
            return Err(io::Error::other("WAL is poisoned; reopen and recover"));
        }
        if wire_bytes.len() > MAX_SIGNED_FRAME_BYTES {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "signed frame exceeds maximum size"));
        }
        let signed = decode_signed_envelope(wire_bytes).map_err(|e|
            io::Error::new(io::ErrorKind::InvalidData, format!("invalid or non-canonical signed WAL envelope: {e}")))?;
        keyring.validate_frame(&signed).map_err(|e|
            io::Error::new(io::ErrorKind::PermissionDenied, format!("WAL identity validation failed: {e}")))?;
        let rotation = decode_rotation_control(&signed.body.payload).map_err(|e|
            io::Error::new(io::ErrorKind::InvalidData, format!("invalid rotation control payload: {e}")))?;
        if let Some(rotation) = &rotation {
            if rotation.body.peer_id != signed.body.peer_id
                || rotation.body.old_epoch != signed.body.key_epoch
                || rotation.body.activation_nonce != signed.body.nonce {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "rotation control does not match signed frame envelope"));
            }
            keyring.validate_rotation(rotation).map_err(|e|
                io::Error::new(io::ErrorKind::PermissionDenied, format!("key rotation validation failed: {e}")))?;
        }

        let len = u32::try_from(wire_bytes.len()).map_err(|_|
            io::Error::new(io::ErrorKind::InvalidInput, "WAL frame length overflow"))?;
        let crc = crc32c::crc32c(wire_bytes);
        let mut frame = Vec::with_capacity(8 + wire_bytes.len());
        frame.extend_from_slice(&len.to_le_bytes());
        frame.extend_from_slice(&crc.to_le_bytes());
        frame.extend_from_slice(wire_bytes);

        if self.valid_offset.saturating_add(frame.len() as u64) > MAX_WAL_BYTES {
            return Err(io::Error::new(io::ErrorKind::WouldBlock, "WAL capacity reached; signed snapshot compaction required"));
        }
        let file = self.file.as_mut().ok_or_else(|| io::Error::other("WAL file is not open"))?;
        if let Err(error) = file.write_all(&frame).and_then(|_| file.sync_data()) {
            self.poisoned = true;
            return Err(error);
        }
        let authenticated = match authenticate_signed_frame(wire_bytes, keyring) {
            Ok(frame) => frame,
            Err(error) => {
                self.poisoned = true;
                return Err(io::Error::new(io::ErrorKind::PermissionDenied,
                    format!("durable frame could not advance identity state: {error}")));
            }
        };
        if let Some(rotation) = rotation {
            if let Err(error) = keyring.rotate(&rotation) {
                self.poisoned = true;
                return Err(io::Error::new(io::ErrorKind::PermissionDenied,
                    format!("durable key rotation could not be applied: {error}")));
            }
        }
        self.valid_offset += frame.len() as u64;
        self.live_frames.push(wire_bytes.to_vec());
        Ok((self.valid_offset, authenticated))
    }

    pub fn valid_offset(&self) -> u64 { self.valid_offset }
    pub fn sync_all(&self) -> io::Result<()> {
        self.file.as_ref().ok_or_else(|| io::Error::other("WAL file is not open"))?.sync_all()
    }

    /// Compact only after a trusted authority signs a checkpoint that covers
    /// the exact current WAL offset. The snapshot is durable before the WAL
    /// replacement begins. A previous-file fallback handles interruption
    /// between the two atomic renames.
    pub fn compact_with_snapshot(
        &mut self,
        snapshot_path: &Path,
        snapshot: &SignedSnapshot,
        trusted_authorities: &BTreeSet<[u8; 32]>,
    ) -> io::Result<()> {
        if self.poisoned { return Err(io::Error::other("WAL is poisoned")); }
        if !snapshot.verify(trusted_authorities, crate::PROTOCOL_ID) {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "snapshot authority signature rejected"));
        }
        if snapshot.body.covered_wal_offset != self.valid_offset {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "snapshot does not cover current WAL offset"));
        }
        for peer_id in snapshot.body.nonce_watermarks.keys() {
            if !snapshot.body.peer_epochs.contains_key(peer_id)
                || !snapshot.body.last_digests.contains_key(peer_id)
                || !snapshot.body.last_hlcs.contains_key(peer_id) {
                return Err(io::Error::new(io::ErrorKind::InvalidInput,
                    "snapshot nonce watermark lacks peer epoch, predecessor digest or HLC"));
            }
        }
        self.sync_all()?;
        let mut retained = Vec::new();
        for bytes in &self.live_frames {
            let signed: SignedFrame = postcard::from_bytes(bytes).map_err(|e|
                io::Error::new(io::ErrorKind::InvalidData, format!("invalid in-memory WAL envelope: {e}")))?;
            let covered = snapshot.body.nonce_watermarks.get(&signed.body.peer_id).copied().unwrap_or(0);
            if signed.body.nonce > covered { retained.push(bytes.clone()); }
        }

        let parent = self.path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
        let name = self.path.file_name().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "WAL path has no file name"))?;
        let temp = parent.join(format!(".{}.compact-{}-{}.tmp", name.to_string_lossy(),
            std::process::id(), snapshot.body.generation));
        let backup = previous_path(&self.path);
        if backup.exists() {
            return Err(io::Error::new(io::ErrorKind::AlreadyExists, "previous WAL backup must be recovered before compaction"));
        }
        if temp.exists() { std::fs::remove_file(&temp)?; }
        if snapshot_path.exists() {
            let existing = read_verified_snapshot(snapshot_path, trusted_authorities, crate::PROTOCOL_ID)?;
            if existing != *snapshot {
                return Err(io::Error::new(io::ErrorKind::AlreadyExists, "snapshot path contains a different generation"));
            }
        } else {
            write_snapshot_atomic(snapshot_path, snapshot)?;
        }

        let mut replacement = OpenOptions::new().write(true).create_new(true).open(&temp)?;
        let mut new_offset = 0_u64;
        let write_result = (|| -> io::Result<()> {
            for bytes in &retained {
                let len = u32::try_from(bytes.len()).map_err(|_|
                    io::Error::new(io::ErrorKind::InvalidInput, "WAL frame length overflow"))?;
                let crc = crc32c::crc32c(bytes);
                replacement.write_all(&len.to_le_bytes())?;
                replacement.write_all(&crc.to_le_bytes())?;
                replacement.write_all(bytes)?;
                new_offset += 8 + bytes.len() as u64;
            }
            replacement.sync_all()
        })();
        if let Err(error) = write_result {
            drop(replacement);
            let _ = std::fs::remove_file(&temp);
            return Err(error);
        }
        drop(replacement);
        self.poisoned = true;
        drop(self.file.take());

        if let Err(error) = std::fs::rename(&self.path, &backup) {
            self.file = Some(OpenOptions::new().read(true).write(true).open(&self.path)?);
            self.poisoned = false;
            let _ = std::fs::remove_file(&temp);
            return Err(error);
        }
        sync_parent(&self.path)?;
        if let Err(error) = std::fs::rename(&temp, &self.path) {
            let _ = std::fs::rename(&backup, &self.path);
            sync_parent(&self.path)?;
            self.file = Some(OpenOptions::new().read(true).write(true).open(&self.path)?);
            self.poisoned = false;
            let _ = std::fs::remove_file(&temp);
            return Err(error);
        }
        sync_parent(&self.path)?;
        std::fs::remove_file(&backup)?;
        sync_parent(&self.path)?;
        self.file = Some(OpenOptions::new().read(true).write(true).open(&self.path)?);
        self.file.as_mut().expect("reopened WAL").seek(SeekFrom::End(0))?;
        self.valid_offset = new_offset;
        self.live_frames = retained;
        self.poisoned = false;
        Ok(())
    }

    /// Load a signed checkpoint, restore replay watermarks against already
    /// provisioned peer keys, then authenticate the retained WAL suffix.
    pub fn open_with_snapshot<P: AsRef<Path>, S: AsRef<Path>>(
        path: P,
        snapshot_path: S,
        keyring: &mut PeerKeyring,
        trusted_authorities: &BTreeSet<[u8; 32]>,
    ) -> io::Result<(Self, Vec<AuthenticatedFrame>, SignedSnapshot)> {
        let snapshot = read_verified_snapshot(snapshot_path, trusted_authorities, crate::PROTOCOL_ID)?;
        let path = path.as_ref();
        let checkpoint_first = path.exists()
            && wal_is_compacted_suffix(path, &snapshot.body.nonce_watermarks)?;
        if checkpoint_first {
            restore_snapshot_watermarks(keyring, &snapshot)?;
        }
        let (wal, records) = Self::open_and_recover(path, keyring)?;
        if !checkpoint_first {
            // The previous-file fallback or pre-rename crash retains the
            // complete old WAL. Replay it from genesis, then join the signed
            // checkpoint monotonically.
            restore_snapshot_watermarks(keyring, &snapshot)?;
        }
        Ok((wal, records, snapshot))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::{peer_node_id, FrameBody, HlcTimestamp, SignedFrame};
    use crate::transport::encode_signed_frame;
    use ed25519_dalek::SigningKey;
    use std::{fs, path::PathBuf, sync::atomic::{AtomicU64, Ordering}};

    static NEXT: AtomicU64 = AtomicU64::new(1);
    fn path(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!("kalki-wal-{label}-{}-{}.bin",
            std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)))
    }
    fn signed_with_previous(key: &SigningKey, nonce: u64, payload: &[u8], previous_digest: [u8; 32]) -> Vec<u8> {
        let frame = SignedFrame::sign(FrameBody {
            protocol: crate::PROTOCOL_ID, peer_id: 77, key_epoch: 1, nonce,
            timestamp: HlcTimestamp { wall_time_ms: nonce, logical_counter: 0, node_id: peer_node_id(77) },
            previous_digest, payload: payload.to_vec(),
        }, key).unwrap();
        encode_signed_frame(&frame).unwrap()
    }
    fn signed(key: &SigningKey, nonce: u64, payload: &[u8]) -> Vec<u8> {
        signed_with_previous(key, nonce, payload, [0; 32])
    }
    fn digest(bytes: &[u8]) -> [u8; 32] {
        postcard::from_bytes::<SignedFrame>(bytes).unwrap().digest().unwrap()
    }
    fn keyring(key: &SigningKey) -> PeerKeyring {
        let mut ring = PeerKeyring::default();
        ring.register_peer(77, 1, key.verifying_key()).unwrap();
        ring
    }

    #[test]
    fn truncates_every_incomplete_final_frame_cut() {
        let key = SigningKey::from_bytes(&[11; 32]);
        let p = path("torn");
        let first = signed(&key, 1, b"first");
        let second = signed_with_previous(&key, 2, b"second", digest(&first));
        let (offset, _) = {
            let mut ring = keyring(&key);
            let (mut wal, _) = FileWal::open_and_recover(&p, &mut ring).unwrap();
            let (offset, _) = wal.append_signed(&first, &mut ring).unwrap();
            wal.append_signed(&second, &mut ring).unwrap();
            (offset, wal.valid_offset())
        };
        let all = fs::read(&p).unwrap();
        for cut in (offset as usize)..all.len() {
            fs::write(&p, &all[..cut]).unwrap();
            let mut ring = keyring(&key);
            let (wal, records) = FileWal::open_and_recover(&p, &mut ring).unwrap();
            assert_eq!(records.len(), 1);
            assert_eq!(wal.valid_offset(), offset);
            assert_eq!(fs::metadata(&p).unwrap().len(), offset);
        }
        let _ = fs::remove_file(p);
    }

    #[test]
    fn verified_quic_frame_is_committed_only_after_wal_sync() {
        use crate::transport::verify_signed_frame;
        let key = SigningKey::from_bytes(&[24; 32]);
        let p = path("verified-commit");
        let mut ring = keyring(&key);
        let (mut wal, _) = FileWal::open_and_recover(&p, &mut ring).unwrap();
        let bytes = signed(&key, 1, b"authenticated payload");
        let verified = verify_signed_frame(&bytes, &ring).unwrap();
        assert_eq!(ring.peer_epoch(77), Some(1));
        let (offset, committed) = wal.append_verified(&verified, &mut ring).unwrap();
        assert_eq!(offset, wal.valid_offset());
        assert_eq!(committed.nonce, 1);
        assert!(wal.append_verified(&verified, &mut ring).is_err());
        drop(wal);
        let _ = fs::remove_file(p);
    }

    #[test]
    fn rejects_replay_before_durable_append() {
        let key = SigningKey::from_bytes(&[12; 32]);
        let p = path("replay");
        let mut ring = keyring(&key);
        let (mut wal, _) = FileWal::open_and_recover(&p, &mut ring).unwrap();
        let bytes = signed(&key, 1, b"once");
        wal.append_signed(&bytes, &mut ring).unwrap();
        let committed = wal.valid_offset();
        assert!(wal.append_signed(&bytes, &mut ring).is_err());
        assert_eq!(wal.valid_offset(), committed);
        drop(wal);
        let _ = fs::remove_file(p);
    }


    #[test]
    fn epoch_rotation_is_durable_and_replayed_before_new_epoch_frames() {
        use crate::identity::{encode_rotation_control, KeyRotationBody, SignedKeyRotation};
        let old = SigningKey::from_bytes(&[18; 32]);
        let new = SigningKey::from_bytes(&[19; 32]);
        let p = path("rotation");
        let mut ring = keyring(&old);
        let (mut wal, _) = FileWal::open_and_recover(&p, &mut ring).unwrap();
        let rotation = SignedKeyRotation::sign(KeyRotationBody {
            protocol: crate::PROTOCOL_ID, peer_id: 77, old_epoch: 1, new_epoch: 2,
            activation_nonce: 1, new_public_key: new.verifying_key().to_bytes(),
        }, &old).unwrap();
        let control = encode_rotation_control(&rotation).unwrap();
        let control_frame = SignedFrame::sign(FrameBody {
            protocol: crate::PROTOCOL_ID, peer_id: 77, key_epoch: 1, nonce: 1,
            timestamp: HlcTimestamp { wall_time_ms: 1, logical_counter: 0, node_id: peer_node_id(77) },
            previous_digest: [0; 32], payload: control,
        }, &old).unwrap();
        let control_bytes = encode_signed_frame(&control_frame).unwrap();
        wal.append_signed(&control_bytes, &mut ring).unwrap();
        assert_eq!(ring.peer_epoch(77), Some(2));
        let next = SignedFrame::sign(FrameBody {
            protocol: crate::PROTOCOL_ID, peer_id: 77, key_epoch: 2, nonce: 2,
            timestamp: HlcTimestamp { wall_time_ms: 2, logical_counter: 0, node_id: peer_node_id(77) },
            previous_digest: digest(&control_bytes), payload: b"new epoch".to_vec(),
        }, &new).unwrap();
        wal.append_signed(&encode_signed_frame(&next).unwrap(), &mut ring).unwrap();
        drop(wal);

        let mut recovered_ring = keyring(&old);
        let (_recovered, records) = FileWal::open_and_recover(&p, &mut recovered_ring).unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(recovered_ring.peer_epoch(77), Some(2));
        let _ = fs::remove_file(p);
    }

    #[test]
    fn rejects_noncanonical_signed_frame_before_wal_mutation() {
        let key = SigningKey::from_bytes(&[13; 32]);
        let p = path("noncanonical");
        let mut ring = keyring(&key);
        let (mut wal, _) = FileWal::open_and_recover(&p, &mut ring).unwrap();
        let mut bytes = signed(&key, 1, b"canonical");
        bytes.push(0);
        assert!(wal.append_signed(&bytes, &mut ring).is_err());
        assert_eq!(wal.valid_offset(), 0);
        drop(wal);
        assert_eq!(fs::metadata(&p).unwrap().len(), 0);
        let _ = fs::remove_file(p);
    }

    #[test]
    fn signed_snapshot_compacts_wal_and_restores_replay_watermark() {
        use crate::snapshot::{SnapshotBody, SignedSnapshot};
        let key = SigningKey::from_bytes(&[14; 32]);
        let authority = SigningKey::from_bytes(&[15; 32]);
        let trusted = BTreeSet::from([authority.verifying_key().to_bytes()]);
        let p = path("compact");
        let snapshot_path = p.with_extension("snapshot-1");
        let mut ring = keyring(&key);
        let (mut wal, _) = FileWal::open_and_recover(&p, &mut ring).unwrap();
        let first = signed(&key, 1, b"first");
        let second = signed_with_previous(&key, 2, b"second", digest(&first));
        wal.append_signed(&first, &mut ring).unwrap();
        wal.append_signed(&second, &mut ring).unwrap();
        let old_size = wal.valid_offset();
        let snapshot = SignedSnapshot::sign(SnapshotBody {
            protocol: crate::PROTOCOL_ID, generation: 1, state_root: [6; 32],
            covered_wal_offset: old_size,
            nonce_watermarks: std::collections::BTreeMap::from([(77, 1)]),
            last_digests: std::collections::BTreeMap::from([(77, digest(&first))]),
            last_hlcs: std::collections::BTreeMap::from([(77, HlcTimestamp { wall_time_ms: 1, logical_counter: 0, node_id: peer_node_id(77) })]),
            peer_epochs: std::collections::BTreeMap::from([(77, 1)]),
        }, &authority).unwrap();
        wal.compact_with_snapshot(&snapshot_path, &snapshot, &trusted).unwrap();
        assert!(wal.valid_offset() < old_size);
        drop(wal);

        let mut restored_ring = keyring(&key);
        let (mut restored, records, loaded) =
            FileWal::open_with_snapshot(&p, &snapshot_path, &mut restored_ring, &trusted).unwrap();
        assert_eq!(loaded.body.generation, 1);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].nonce, 2);
        assert!(restored.append_signed(&first, &mut restored_ring).is_err());
        restored.append_signed(&signed_with_previous(&key, 3, b"third", digest(&second)), &mut restored_ring).unwrap();
        drop(restored);
        let _ = fs::remove_file(p);
        let _ = fs::remove_file(snapshot_path);
    }

    #[test]
    fn interrupted_compaction_restores_previous_wal_and_applies_snapshot_watermark() {
        use crate::snapshot::{write_snapshot_atomic, SnapshotBody, SignedSnapshot};
        let key = SigningKey::from_bytes(&[16; 32]);
        let authority = SigningKey::from_bytes(&[17; 32]);
        let trusted = BTreeSet::from([authority.verifying_key().to_bytes()]);
        let p = path("interrupted");
        let snapshot_path = p.with_extension("snapshot-2");
        let mut ring = keyring(&key);
        let (mut wal, _) = FileWal::open_and_recover(&p, &mut ring).unwrap();
        let first = signed(&key, 1, b"one");
        wal.append_signed(&first, &mut ring).unwrap();
        let second = signed_with_previous(&key, 2, b"two", digest(&first));
        wal.append_signed(&second, &mut ring).unwrap();
        let covered = wal.valid_offset();
        drop(wal);
        let snapshot = SignedSnapshot::sign(SnapshotBody {
            protocol: crate::PROTOCOL_ID, generation: 2, state_root: [7; 32],
            covered_wal_offset: covered,
            nonce_watermarks: std::collections::BTreeMap::from([(77, 2)]),
            last_digests: std::collections::BTreeMap::from([(77, digest(&second))]),
            last_hlcs: std::collections::BTreeMap::from([(77, HlcTimestamp { wall_time_ms: 2, logical_counter: 0, node_id: peer_node_id(77) })]),
            peer_epochs: std::collections::BTreeMap::from([(77, 1)]),
        }, &authority).unwrap();
        write_snapshot_atomic(&snapshot_path, &snapshot).unwrap();
        std::fs::rename(&p, previous_path(&p)).unwrap();

        let mut restored_ring = keyring(&key);
        let (mut recovered, records, _) =
            FileWal::open_with_snapshot(&p, &snapshot_path, &mut restored_ring, &trusted).unwrap();
        assert_eq!(records.len(), 2);
        assert!(recovered.append_signed(&signed(&key, 1, b"replay"), &mut restored_ring).is_err());
        recovered.append_signed(&signed_with_previous(&key, 3, b"three", digest(&second)), &mut restored_ring).unwrap();
        drop(recovered);
        let _ = fs::remove_file(p);
        let _ = fs::remove_file(snapshot_path);
    }

    #[test]
    fn complete_crc_corruption_fails_closed_without_truncation() {
        let key = SigningKey::from_bytes(&[13; 32]);
        let p = path("corrupt");
        let mut ring = keyring(&key);
        let (mut wal, _) = FileWal::open_and_recover(&p, &mut ring).unwrap();
        wal.append_signed(&signed(&key, 1, b"durable"), &mut ring).unwrap();
        drop(wal);
        let mut bytes = fs::read(&p).unwrap();
        bytes[8] ^= 0x80;
        fs::write(&p, &bytes).unwrap();
        let mut ring = keyring(&key);
        assert!(FileWal::open_and_recover(&p, &mut ring).is_err());
        assert_eq!(fs::read(&p).unwrap(), bytes);
        let _ = fs::remove_file(p);
    }
}
