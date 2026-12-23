//! File-backed authenticated append-only WAL with CRC32C framing.
//! Incomplete final frames are truncated; complete CRC/signature failures fail closed.
use crate::identity::{PeerKeyring, SignedFrame};
use crate::transport::{authenticate_signed_frame, AuthenticatedFrame, MAX_SIGNED_FRAME_BYTES};
use std::{
    fs::{File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    path::Path,
};

const HEADER_LEN: u64 = 8;

pub struct FileWal {
    file: File,
    valid_offset: u64,
    poisoned: bool,
}

impl FileWal {
    /// Recover complete authenticated frames. Keyring changes are staged and
    /// committed only if the entire durable prefix verifies successfully.
    pub fn open_and_recover<P: AsRef<Path>>(
        path: P,
        keyring: &mut PeerKeyring,
    ) -> io::Result<(Self, Vec<AuthenticatedFrame>)> {
        let mut file = OpenOptions::new().read(true).write(true).create(true).open(path)?;
        let file_len = file.metadata()?.len();
        let mut cursor = 0_u64;
        let mut staged_keyring = keyring.clone();
        let mut recovered = Vec::new();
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

            let signed: SignedFrame = postcard::from_bytes(&bytes).map_err(|e|
                io::Error::new(io::ErrorKind::InvalidData, format!("invalid signed WAL envelope: {e}")))?;
            staged_keyring.validate_frame(&signed).map_err(|e|
                io::Error::new(io::ErrorKind::PermissionDenied, format!("WAL identity validation failed: {e}")))?;
            let authenticated = authenticate_signed_frame(&bytes, &mut staged_keyring).map_err(|e|
                io::Error::new(io::ErrorKind::PermissionDenied, format!("WAL authentication failed: {e}")))?;
            recovered.push(authenticated);
            cursor = frame_end;
        }

        file.seek(SeekFrom::End(0))?;
        *keyring = staged_keyring;
        Ok((Self { file, valid_offset: cursor, poisoned: false }, recovered))
    }

    /// Validate identity/replay state before writing, then fsync the complete
    /// CRC32C frame before advancing the in-memory nonce watermark.
    pub fn append_signed(
        &mut self,
        wire_bytes: &[u8],
        keyring: &mut PeerKeyring,
    ) -> io::Result<(u64, AuthenticatedFrame)> {
        if self.poisoned {
            return Err(io::Error::new(io::ErrorKind::Other, "WAL is poisoned; reopen and recover"));
        }
        if wire_bytes.len() > MAX_SIGNED_FRAME_BYTES {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "signed frame exceeds maximum size"));
        }
        let signed: SignedFrame = postcard::from_bytes(wire_bytes).map_err(|e|
            io::Error::new(io::ErrorKind::InvalidData, format!("invalid signed WAL envelope: {e}")))?;
        keyring.validate_frame(&signed).map_err(|e|
            io::Error::new(io::ErrorKind::PermissionDenied, format!("WAL identity validation failed: {e}")))?;

        let len = u32::try_from(wire_bytes.len()).map_err(|_|
            io::Error::new(io::ErrorKind::InvalidInput, "WAL frame length overflow"))?;
        let crc = crc32c::crc32c(wire_bytes);
        let mut frame = Vec::with_capacity(8 + wire_bytes.len());
        frame.extend_from_slice(&len.to_le_bytes());
        frame.extend_from_slice(&crc.to_le_bytes());
        frame.extend_from_slice(wire_bytes);

        if let Err(error) = self.file.write_all(&frame).and_then(|_| self.file.sync_data()) {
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
        self.valid_offset += frame.len() as u64;
        Ok((self.valid_offset, authenticated))
    }

    pub fn valid_offset(&self) -> u64 { self.valid_offset }
    pub fn sync_all(&self) -> io::Result<()> { self.file.sync_all() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::{FrameBody, SignedFrame};
    use crate::transport::encode_signed_frame;
    use ed25519_dalek::SigningKey;
    use std::{fs, path::PathBuf, sync::atomic::{AtomicU64, Ordering}};

    static NEXT: AtomicU64 = AtomicU64::new(1);
    fn path(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!("kalki-wal-{label}-{}-{}.bin",
            std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)))
    }
    fn signed(key: &SigningKey, nonce: u64, payload: &[u8]) -> Vec<u8> {
        let frame = SignedFrame::sign(FrameBody {
            protocol: crate::PROTOCOL_ID, peer_id: 77, key_epoch: 1, nonce,
            previous_digest: [0; 32], payload: payload.to_vec(),
        }, key).unwrap();
        encode_signed_frame(&frame).unwrap()
    }
    fn keyring(key: &SigningKey) -> PeerKeyring {
        let mut ring = PeerKeyring::default();
        ring.register_peer(77, 1, key.verifying_key());
        ring
    }

    #[test]
    fn truncates_every_incomplete_final_frame_cut() {
        let key = SigningKey::from_bytes(&[11; 32]);
        let p = path("torn");
        let first = signed(&key, 1, b"first");
        let second = signed(&key, 2, b"second");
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
