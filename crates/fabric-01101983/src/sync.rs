//! Durable staging for peer-supplied envelope batches.
//!
//! This module intentionally does not claim cryptographic envelope admission:
//! the current crate has no SignedEnvelope decoder or proof-DAG admission engine.
//! mTLS authenticates the peer transport; candidate envelopes are persisted as
//! untrusted records for a future verifier, never promoted to admitted state.
use crate::{
    transport::SyncService,
    wal::{PartitionedWal, WalError},
    MAX_FRAME_BYTES, PARTITION_COUNT, PROTOCOL_DOMAIN,
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use thiserror::Error;
use tokio::sync::Mutex;

const MAX_BATCH_ENVELOPES: usize = 128;
const QUARANTINE_PARTITION: usize = PARTITION_COUNT - 1;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct EnvelopeSyncBatch {
    /// Base64-encoded serialized SignedEnvelope candidates. Decoding checks
    /// transport representation only; signatures and proof DAGs are NOT verified.
    pub envelopes: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
struct WalSyncSummary {
    protocol: &'static str,
    mode: &'static str,
    partition_watermarks: [u64; PARTITION_COUNT],
}

#[derive(Debug, Clone, Serialize)]
struct StagedBatchReceipt {
    status: &'static str,
    wal_partition: usize,
    wal_offset: u64,
    batch_sha256: String,
    envelope_count: usize,
    decoded_bytes: usize,
}

#[derive(Debug, Error)]
pub enum BatchError {
    #[error("invalid batch JSON: {0}")]
    Json(String),
    #[error("batch must contain between 1 and {MAX_BATCH_ENVELOPES} envelopes")]
    Count,
    #[error("envelope {0} has invalid base64")]
    Base64(usize),
    #[error("envelope {0} is empty or exceeds the frame limit")]
    EnvelopeSize(usize),
    #[error("aggregate decoded batch exceeds the frame limit")]
    BatchSize,
    #[error("WAL append failed: {0}")]
    Wal(#[from] WalError),
    #[error("summary serialization failed: {0}")]
    Summary(String),
}

#[derive(Clone)]
pub struct WalSyncService {
    wal: Arc<Mutex<PartitionedWal>>,
}

impl WalSyncService {
    pub fn new(wal: Arc<Mutex<PartitionedWal>>) -> Self {
        Self { wal }
    }
}

#[async_trait::async_trait]
impl SyncService for WalSyncService {
    async fn build_sync_summary(&self) -> Result<Vec<u8>, String> {
        let wal = self.wal.lock().await;
        serde_json::to_vec(&WalSyncSummary {
            protocol: PROTOCOL_DOMAIN,
            mode: "durable-untrusted-staging",
            partition_watermarks: wal.watermarks(),
        })
        .map_err(|e| BatchError::Summary(e.to_string()).to_string())
    }

    async fn ingest_envelope_batch(&self, batch: &[u8]) -> Result<Vec<u8>, String> {
        if batch.len() > MAX_FRAME_BYTES {
            return Err(BatchError::BatchSize.to_string());
        }
        let decoded: EnvelopeSyncBatch =
            serde_json::from_slice(batch).map_err(|e| BatchError::Json(e.to_string()).to_string())?;
        if decoded.envelopes.is_empty() || decoded.envelopes.len() > MAX_BATCH_ENVELOPES {
            return Err(BatchError::Count.to_string());
        }

        let mut decoded_bytes = 0usize;
        for (index, encoded) in decoded.envelopes.iter().enumerate() {
            let bytes = STANDARD
                .decode(encoded.as_bytes())
                .map_err(|_| BatchError::Base64(index).to_string())?;
            if bytes.is_empty() || bytes.len() > MAX_FRAME_BYTES {
                return Err(BatchError::EnvelopeSize(index).to_string());
            }
            decoded_bytes = decoded_bytes
                .checked_add(bytes.len())
                .ok_or_else(|| BatchError::BatchSize.to_string())?;
            if decoded_bytes > MAX_FRAME_BYTES {
                return Err(BatchError::BatchSize.to_string());
            }
        }

        // One WAL frame makes the whole received batch durable atomically.
        // It is intentionally staged in the reserved partition and is not
        // exposed as accepted/admitted until a real envelope verifier exists.
        let digest = Sha256::digest(batch);
        let mut partition_hash = [0u8; 32];
        partition_hash.copy_from_slice(&digest);
        let partition = QUARANTINE_PARTITION;
        let mut wal = self.wal.lock().await;
        let offset = wal.append(partition, batch).map_err(BatchError::from).map_err(|e| e.to_string())?;

        serde_json::to_vec(&StagedBatchReceipt {
            status: "durably_staged_unverified",
            wal_partition: partition,
            wal_offset: offset,
            batch_sha256: hex::encode(partition_hash),
            envelope_count: decoded.envelopes.len(),
            decoded_bytes,
        })
        .map_err(|e| e.to_string())
    }
}
