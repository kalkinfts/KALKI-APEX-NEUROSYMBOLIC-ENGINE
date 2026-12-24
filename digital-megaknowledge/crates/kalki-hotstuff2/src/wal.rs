//! Append-only consensus WAL. A record is fsynced before a vote or lock is
//! acknowledged. Incomplete final frames are truncated; complete corruption
//! fails closed. CRC32C detects accidental corruption; signatures provide
//! authenticity and must be verified by the consensus engine on replay.
use serde::{Deserialize, Serialize};
use std::{
    fs::{File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

const HEADER: usize = 8;
const MAX_RECORD: usize = 8 * 1024 * 1024;
const MAX_WAL: u64 = 512 * 1024 * 1024;

use crate::{QuorumCertificate, Vote};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum WalRecord {
    Vote(Vote),
    Locked(QuorumCertificate),
    HighQc(QuorumCertificate),
    ViewAdvanced(crate::TimeoutCertificate),
    EpochSynchronized(crate::EpochSyncCertificate),
    Committed(Box<crate::StateTransitionProposal>),
}

pub struct ConsensusWal {
    file: File,
    path: PathBuf,
    offset: u64,
}

impl ConsensusWal {
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() { std::fs::create_dir_all(parent)?; }
        }
        let (records, offset) = read_records(&path, true)?;
        let _ = records;
        let mut file = OpenOptions::new().create(true).truncate(false).read(true).write(true).open(&path)?;
        file.seek(SeekFrom::Start(offset))?;
        Ok(Self { file, path, offset })
    }

    pub fn append(&mut self, record: &WalRecord) -> io::Result<u64> {
        let bytes = postcard::to_allocvec(record)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        if bytes.is_empty() || bytes.len() > MAX_RECORD {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "consensus WAL record exceeds limit"));
        }
        let len = u32::try_from(bytes.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "WAL record length overflow"))?;
        let crc = crc32c::crc32c(&bytes);
        let mut frame = Vec::with_capacity(HEADER + bytes.len());
        frame.extend_from_slice(&len.to_be_bytes());
        frame.extend_from_slice(&crc.to_be_bytes());
        frame.extend_from_slice(&bytes);
        if self.offset.saturating_add(frame.len() as u64) > MAX_WAL {
            return Err(io::Error::new(io::ErrorKind::WouldBlock, "consensus WAL capacity reached"));
        }
        self.file.write_all(&frame)?;
        self.file.sync_data()?;
        self.offset += frame.len() as u64;
        Ok(self.offset)
    }

    pub fn offset(&self) -> u64 { self.offset }
    pub fn path(&self) -> &Path { &self.path }

    pub fn recover_records(path: impl AsRef<Path>) -> io::Result<Vec<WalRecord>> {
        read_records(path.as_ref(), true).map(|v| v.0)
    }
}

fn read_records(path: &Path, truncate_partial: bool) -> io::Result<(Vec<WalRecord>, u64)> {
    if !path.exists() { return Ok((Vec::new(), 0)); }
    let mut file = OpenOptions::new().read(true).write(truncate_partial).open(path)?;
    let len = file.metadata()?.len();
    if len > MAX_WAL { return Err(io::Error::new(io::ErrorKind::InvalidData, "consensus WAL exceeds maximum size")); }
    let mut records = Vec::new();
    let mut offset = 0_u64;
    while offset < len {
        if len - offset < HEADER as u64 {
            if truncate_partial { file.set_len(offset)?; file.sync_all()?; break; }
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "partial WAL header"));
        }
        let mut header = [0_u8; HEADER];
        file.read_exact(&mut header)?;
        let size = u32::from_be_bytes(header[..4].try_into().expect("fixed header")) as usize;
        let expected_crc = u32::from_be_bytes(header[4..].try_into().expect("fixed header"));
        if size == 0 || size > MAX_RECORD {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid consensus WAL record length"));
        }
        let end = offset.checked_add(HEADER as u64).and_then(|n| n.checked_add(size as u64))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "WAL offset overflow"))?;
        if end > len {
            if truncate_partial { file.set_len(offset)?; file.sync_all()?; break; }
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "partial WAL record"));
        }
        let mut bytes = vec![0_u8; size];
        file.read_exact(&mut bytes)?;
        if crc32c::crc32c(&bytes) != expected_crc {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "consensus WAL CRC32C mismatch"));
        }
        let record: WalRecord = postcard::from_bytes(&bytes)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("invalid WAL record: {e}")))?;
        let canonical = postcard::to_allocvec(&record)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("WAL canonical re-encode failed: {e}")))?;
        if canonical != bytes { return Err(io::Error::new(io::ErrorKind::InvalidData, "non-canonical WAL record")); }
        records.push(record);
        offset = end;
    }
    Ok((records, offset))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn incomplete_tail_is_truncated_and_complete_crc_corruption_fails_closed() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("node.wal");
        let mut wal = ConsensusWal::open(&path).unwrap();
        wal.append(&WalRecord::ViewAdvanced(crate::TimeoutCertificate { chain_id: [42; 32], validator_set_hash: [43; 32], epoch: 1, target_view: 3, votes: Vec::new() })).unwrap();
        drop(wal);
        let original = std::fs::metadata(&path).unwrap().len();
        OpenOptions::new().append(true).open(&path).unwrap().write_all(&[0, 0, 0]).unwrap();
        let wal = ConsensusWal::open(&path).unwrap();
        assert_eq!(wal.offset(), original);
        drop(wal);
        let mut bytes = std::fs::read(&path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        std::fs::write(&path, bytes).unwrap();
        assert!(ConsensusWal::open(&path).is_err());
    }
}
