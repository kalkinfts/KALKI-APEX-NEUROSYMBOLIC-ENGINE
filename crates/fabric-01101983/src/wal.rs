use crate::{MAX_FRAME_BYTES, PARTITION_COUNT};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};
use thiserror::Error;
use sha2::{Digest, Sha256};

const HEADER_BYTES: u64 = 16;

#[derive(Debug, Error)]
pub enum WalError {
    #[error("WAL I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("snapshot encoding or decoding failed: {0}")]
    Snapshot(String),
    #[error("snapshot exceeds the configured size limit")]
    SnapshotTooLarge,
    #[error("snapshot version or SHA-256 integrity check failed")]
    SnapshotIntegrity,
    #[error("partition index {0} is outside 0..16")]
    InvalidPartition(usize),
    #[error("WAL frame in partition {partition} exceeds the maximum: {len}")]
    OversizedFrame { partition: usize, len: usize },
    #[error("WAL corruption in partition {partition} at byte offset {offset}")]
    Corruption { partition: usize, offset: u64 },
    #[error("WAL must be recovered before append or compaction")]
    RecoveryRequired,
    #[error("WAL sequence discontinuity in partition {partition}: expected {expected}, got {got}")]
    SequenceGap { partition: usize, expected: u64, got: u64 },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SnapshotFile {
    version: u32,
    state: Vec<u8>,
    applied_offsets: [u64; PARTITION_COUNT],
    digest: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalRecord {
    pub partition: usize,
    pub offset: u64,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recovery {
    /// Opaque application snapshot bytes. The caller owns their schema and
    /// must validate them before using them as state.
    pub snapshot_state: Option<Vec<u8>>,
    /// Only records strictly newer than the snapshot watermark are returned.
    pub replay_records: Vec<WalRecord>,
}

pub struct PartitionedWal {
    root: PathBuf,
    snapshot_state: Option<Vec<u8>>,
    base_offsets: [u64; PARTITION_COUNT],
    current_offsets: [u64; PARTITION_COUNT],
    recovered: bool,
}

impl PartitionedWal {
    pub fn open(root: impl AsRef<Path>) -> Result<Self, WalError> {
        let root = root.as_ref().to_path_buf();
        fs::create_dir_all(&root)?;
        let snapshot_path = root.join("state.snapshot.json");
        let (snapshot_state, base_offsets) = if snapshot_path.exists() {
            let bytes = fs::read(&snapshot_path)?;
            let snapshot: SnapshotFile = serde_json::from_slice(&bytes)
                .map_err(|e| WalError::Snapshot(e.to_string()))?;
            if snapshot.version != 1 || snapshot.digest != snapshot_digest(snapshot.version, &snapshot.state, &snapshot.applied_offsets) {
                return Err(WalError::SnapshotIntegrity);
            }
            (Some(snapshot.state), snapshot.applied_offsets)
        } else {
            (None, [0; PARTITION_COUNT])
        };

        for partition in 0..PARTITION_COUNT {
            let path = wal_path(&root, partition);
            if !path.exists() {
                File::create(path)?;
            }
        }

        Ok(Self {
            root,
            snapshot_state,
            base_offsets,
            current_offsets: base_offsets,
            recovered: false,
        })
    }

    pub fn append(&mut self, partition: usize, payload: &[u8]) -> Result<u64, WalError> {
        if !self.recovered { return Err(WalError::RecoveryRequired); }
        if partition >= PARTITION_COUNT {
            return Err(WalError::InvalidPartition(partition));
        }
        if payload.len() > MAX_FRAME_BYTES {
            return Err(WalError::OversizedFrame { partition, len: payload.len() });
        }

        let offset = self.current_offsets[partition]
            .checked_add(1)
            .ok_or(WalError::SequenceGap {
                partition,
                expected: u64::MAX,
                got: 0,
            })?;
        let len = u32::try_from(payload.len()).map_err(|_| WalError::OversizedFrame {
            partition,
            len: payload.len(),
        })?;
        let checksum = checksum(offset, len, payload);
        self.recovered = false;
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(wal_path(&self.root, partition))?;

        file.write_all(&offset.to_le_bytes())?;
        file.write_all(&len.to_le_bytes())?;
        file.write_all(&checksum.to_le_bytes())?;
        file.write_all(payload)?;
        file.sync_data()?;
        self.current_offsets[partition] = offset;
        self.recovered = true;
        Ok(offset)
    }

    /// Atomically persists the application snapshot and its 16 WAL watermarks,
    /// then truncates the logs. If a crash occurs after rename but before every
    /// truncate, recovery skips all records covered by the snapshot.
    pub fn checkpoint_and_compact(&mut self, state: &[u8]) -> Result<(), WalError> {
        if !self.recovered { return Err(WalError::RecoveryRequired); }
        if state.len() > MAX_FRAME_BYTES { return Err(WalError::SnapshotTooLarge); }
        let version = 1;
        let state_bytes = state.to_vec();
        let digest = snapshot_digest(version, &state_bytes, &self.current_offsets);
        let snapshot = SnapshotFile {
            version,
            state: state_bytes,
            applied_offsets: self.current_offsets,
            digest,
        };
        let bytes = serde_json::to_vec(&snapshot)
            .map_err(|e| WalError::Snapshot(e.to_string()))?;
        let temporary = self.root.join("state.snapshot.json.tmp");
        let destination = self.root.join("state.snapshot.json");
        {
            let mut file = File::create(&temporary)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
        }
        fs::rename(&temporary, &destination)?;
        File::open(&self.root)?.sync_all()?;

        for partition in 0..PARTITION_COUNT {
            let file = OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(wal_path(&self.root, partition))?;
            file.sync_all()?;
        }
        self.snapshot_state = Some(state.to_vec());
        self.base_offsets = self.current_offsets;
        Ok(())
    }

    /// Recovers the snapshot and validates every complete WAL record. A short
    /// final header/payload is a torn tail and is truncated. A complete frame
    /// with a bad CRC, an invalid sequence, or an oversized length halts recovery.
    pub fn recover(&mut self) -> Result<Recovery, WalError> {
        self.current_offsets = self.base_offsets;
        self.recovered = false;
        let mut replay_records = Vec::new();
        for partition in 0..PARTITION_COUNT {
            let path = wal_path(&self.root, partition);
            let mut file = OpenOptions::new().read(true).write(true).open(path)?;
            let file_len = file.metadata()?.len();
            let mut cursor = 0u64;
            let mut last_seen = 0u64;

            while cursor < file_len {
                let remaining = file_len - cursor;
                if remaining < HEADER_BYTES {
                    file.set_len(cursor)?;
                    file.sync_all()?;
                    break;
                }

                file.seek(SeekFrom::Start(cursor))?;
                let mut header = [0u8; HEADER_BYTES as usize];
                file.read_exact(&mut header)?;
                let offset = u64::from_le_bytes(header[0..8].try_into().unwrap());
                let len = u32::from_le_bytes(header[8..12].try_into().unwrap());
                let expected_crc = u32::from_le_bytes(header[12..16].try_into().unwrap());
                let len_usize = len as usize;

                if len_usize > MAX_FRAME_BYTES {
                    return Err(WalError::OversizedFrame { partition, len: len_usize });
                }
                let frame_bytes = HEADER_BYTES + u64::from(len);
                if cursor + frame_bytes > file_len {
                    file.set_len(cursor)?;
                    file.sync_all()?;
                    break;
                }
                if offset == 0 || offset <= last_seen {
                    return Err(WalError::Corruption { partition, offset: cursor });
                }

                let mut payload = vec![0u8; len_usize];
                file.read_exact(&mut payload)?;
                if checksum(offset, len, &payload) != expected_crc {
                    return Err(WalError::Corruption { partition, offset: cursor });
                }

                if offset > self.base_offsets[partition] {
                    let expected = self.current_offsets[partition].checked_add(1).ok_or(
                        WalError::SequenceGap { partition, expected: u64::MAX, got: offset }
                    )?;
                    if offset != expected {
                        return Err(WalError::SequenceGap { partition, expected, got: offset });
                    }
                    self.current_offsets[partition] = offset;
                    replay_records.push(WalRecord { partition, offset, payload });
                }
                last_seen = offset;
                cursor += frame_bytes;
            }
        }

        self.recovered = true;
        Ok(Recovery {
            snapshot_state: self.snapshot_state.clone(),
            replay_records,
        })
    }

    pub fn watermarks(&self) -> [u64; PARTITION_COUNT] {
        self.current_offsets
    }
}

fn wal_path(root: &Path, partition: usize) -> PathBuf {
    root.join(format!("wal_part_{partition:02}.log"))
}

fn checksum(offset: u64, len: u32, payload: &[u8]) -> u32 {
    let mut frame = Vec::with_capacity(12 + payload.len());
    frame.extend_from_slice(&offset.to_le_bytes());
    frame.extend_from_slice(&len.to_le_bytes());
    frame.extend_from_slice(payload);
    crc32c::crc32c(&frame)
}

fn snapshot_digest(version: u32, state: &[u8], offsets: &[u64; PARTITION_COUNT]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"FABRIC-01101983-PCAS-SNAPSHOT-V1");
    hash.update(version.to_be_bytes());
    hash.update((state.len() as u64).to_be_bytes());
    hash.update(state);
    for offset in offsets { hash.update(offset.to_be_bytes()); }
    hash.finalize().into()
}
