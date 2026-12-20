use crossbeam_queue::ArrayQueue;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use thiserror::Error;

const MAGIC: &[u8; 8] = b"KALWAL01";
const HEADER_LEN: usize = 8 + 4 + 32;

#[derive(Debug, Error)]
pub enum OverflowError {
    #[error("payload exceeds configured maximum")]
    PayloadTooLarge,
    #[error("bounded memory queue is full")]
    QueueFull,
    #[error("durable WAL capacity is exhausted")]
    WalFull,
    #[error("WAL is corrupt: {0}")]
    CorruptWal(String),
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IngestReceipt {
    pub digest: [u8; 32],
    pub payload_len: usize,
    pub wal_offset: u64,
}

pub struct OverflowMatrix {
    queue: ArrayQueue<Arc<[u8]>>,
    queued_bytes: AtomicUsize,
    max_queued_bytes: usize,
    max_payload_bytes: usize,
    max_wal_bytes: u64,
    writer: Mutex<File>,
}

impl OverflowMatrix {
    pub fn open(
        path: impl AsRef<Path>,
        queue_capacity: usize,
        max_queued_bytes: usize,
        max_payload_bytes: usize,
        max_wal_bytes: u64,
    ) -> Result<Self, OverflowError> {
        if queue_capacity == 0
            || max_queued_bytes == 0
            || max_payload_bytes == 0
            || max_wal_bytes < HEADER_LEN as u64
        {
            return Err(OverflowError::CorruptWal(
                "all capacity limits must be nonzero and WAL must fit a record header".into(),
            ));
        }

        let mut file = OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(path)?;
        let mut queue = ArrayQueue::new(queue_capacity);
        let mut queued_bytes = 0usize;
        let mut offset = 0u64;
        file.seek(SeekFrom::Start(0))?;

        loop {
            let mut header = [0u8; HEADER_LEN];
            match file.read_exact(&mut header) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
                    let len = file.metadata()?.len();
                    if offset != len {
                        return Err(OverflowError::CorruptWal(
                            "truncated record header or payload".into(),
                        ));
                    }
                    break;
                }
                Err(error) => return Err(OverflowError::Io(error)),
            }

            if &header[..8] != MAGIC {
                return Err(OverflowError::CorruptWal("invalid record magic".into()));
            }
            let payload_len =
                u32::from_le_bytes(header[8..12].try_into().expect("fixed header")) as usize;
            if payload_len > max_payload_bytes {
                return Err(OverflowError::CorruptWal(
                    "record exceeds configured payload maximum".into(),
                ));
            }
            let mut payload = vec![0u8; payload_len];
            file.read_exact(&mut payload)
                .map_err(|_| OverflowError::CorruptWal("truncated record payload".into()))?;
            let expected = &header[12..44];
            let actual = blake3::hash(&payload);
            if actual.as_bytes() != expected {
                return Err(OverflowError::CorruptWal("payload digest mismatch".into()));
            }
            queued_bytes = queued_bytes
                .checked_add(payload_len)
                .ok_or_else(|| OverflowError::CorruptWal("queued byte count overflow".into()))?;
            if queued_bytes > max_queued_bytes || queue.push(Arc::from(payload)).is_err() {
                return Err(OverflowError::CorruptWal(
                    "recovery backlog exceeds configured queue limits".into(),
                ));
            }
            offset = offset
                .checked_add((HEADER_LEN + payload_len) as u64)
                .ok_or_else(|| OverflowError::CorruptWal("WAL offset overflow".into()))?;
        }

        file.seek(SeekFrom::End(0))?;
        if file.metadata()?.len() > max_wal_bytes {
            return Err(OverflowError::WalFull);
        }

        Ok(Self {
            queue,
            queued_bytes: AtomicUsize::new(queued_bytes),
            max_queued_bytes,
            max_payload_bytes,
            max_wal_bytes,
            writer: Mutex::new(file),
        })
    }

    /// Durably appends before publishing the payload to consumers. Producer
    /// serialization makes the capacity check + append + queue publication
    /// atomic with respect to other producers; consumers can only free slots.
    pub fn ingest(&self, payload: &[u8]) -> Result<IngestReceipt, OverflowError> {
        if payload.len() > self.max_payload_bytes || payload.len() > u32::MAX as usize {
            return Err(OverflowError::PayloadTooLarge);
        }

        let mut file = self
            .writer
            .lock()
            .map_err(|_| OverflowError::CorruptWal("writer lock poisoned".into()))?;
        if self.queue.is_full() {
            return Err(OverflowError::QueueFull);
        }

        let queued = self.queued_bytes.load(Ordering::Acquire);
        let next_queued = queued
            .checked_add(payload.len())
            .ok_or(OverflowError::QueueFull)?;
        if next_queued > self.max_queued_bytes {
            return Err(OverflowError::QueueFull);
        }

        let record_len = (HEADER_LEN + payload.len()) as u64;
        let offset = file.metadata()?.len();
        if offset
            .checked_add(record_len)
            .filter(|n| *n <= self.max_wal_bytes)
            .is_none()
        {
            return Err(OverflowError::WalFull);
        }

        let digest = *blake3::hash(payload).as_bytes();
        file.write_all(MAGIC)?;
        file.write_all(&(payload.len() as u32).to_le_bytes())?;
        file.write_all(&digest)?;
        file.write_all(payload)?;
        file.sync_data()?;

        let item: Arc<[u8]> = Arc::from(payload);
        self.queued_bytes.fetch_add(payload.len(), Ordering::AcqRel);
        if let Err(item) = self.queue.push(item) {
            self.queued_bytes.fetch_sub(item.len(), Ordering::AcqRel);
            return Err(OverflowError::QueueFull);
        }

        Ok(IngestReceipt {
            digest,
            payload_len: payload.len(),
            wal_offset: offset,
        })
    }

    pub fn pop(&self) -> Option<Arc<[u8]>> {
        let item = self.queue.pop()?;
        self.queued_bytes.fetch_sub(item.len(), Ordering::AcqRel);
        Some(item)
    }

    pub fn queued_len(&self) -> usize {
        self.queue.len()
    }

    pub fn queued_bytes(&self) -> usize {
        self.queued_bytes.load(Ordering::Acquire)
    }

    pub fn wal_bytes(&self) -> Result<u64, OverflowError> {
        let file = self
            .writer
            .lock()
            .map_err(|_| OverflowError::CorruptWal("writer lock poisoned".into()))?;
        Ok(file.metadata()?.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn path() -> std::path::PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("kalki-overflow-{nonce}.wal"))
    }

    #[test]
    fn persists_before_ack_and_recovers_backlog() {
        let path = path();
        let matrix = OverflowMatrix::open(&path, 4, 1024, 512, 8192).unwrap();
        let receipt = matrix.ingest(b"durable-event").unwrap();
        assert_eq!(receipt.payload_len, 13);
        assert_eq!(matrix.queued_len(), 1);
        drop(matrix);

        let recovered = OverflowMatrix::open(&path, 4, 1024, 512, 8192).unwrap();
        assert_eq!(recovered.pop().unwrap().as_ref(), b"durable-event");
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn rejects_queue_overflow_without_acknowledging() {
        let path = path();
        let matrix = OverflowMatrix::open(&path, 1, 8, 8, 8192).unwrap();
        matrix.ingest(b"12345678").unwrap();
        assert!(matches!(matrix.ingest(b"x"), Err(OverflowError::QueueFull)));
        assert_eq!(matrix.queued_len(), 1);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn rejects_corrupted_wal_on_recovery() {
        let path = path();
        {
            let matrix = OverflowMatrix::open(&path, 4, 1024, 512, 8192).unwrap();
            matrix.ingest(b"integrity").unwrap();
        }
        let mut bytes = std::fs::read(&path).unwrap();
        *bytes.last_mut().unwrap() ^= 0x01;
        std::fs::write(&path, bytes).unwrap();
        assert!(matches!(
            OverflowMatrix::open(&path, 4, 1024, 512, 8192),
            Err(OverflowError::CorruptWal(_))
        ));
        std::fs::remove_file(path).unwrap();
    }
}
