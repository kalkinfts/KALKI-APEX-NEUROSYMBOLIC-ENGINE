//! Typed, validated application snapshot layered over the crash-safe WAL checkpoint.
//! Fact bytes are admitted canonical encodings; this module checks their digest and
//! the envelope-to-WAL index before the caller asks the WAL to atomically compact.
use crate::{
    governance::{GovernanceError, GovernanceState},
    wal::{PartitionedWal, WalError},
    MAX_FRAME_BYTES, PARTITION_COUNT,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use thiserror::Error;

const SNAPSHOT_SCHEMA: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdmittedFact {
    pub digest: [u8; 32],
    pub canonical_bytes: Vec<u8>,
}

impl AdmittedFact {
    pub fn from_canonical_bytes(canonical_bytes: Vec<u8>) -> Self {
        let digest = fact_digest(&canonical_bytes);
        Self { digest, canonical_bytes }
    }

    fn validate(&self) -> Result<(), SnapshotError> {
        if self.canonical_bytes.is_empty()
            || self.digest != fact_digest(&self.canonical_bytes)
        {
            return Err(SnapshotError::InvalidFact);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvelopeIndexEntry {
    pub event_id: [u8; 32],
    pub partition: u8,
    pub wal_offset: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FabricStateSnapshot {
    pub schema_version: u32,
    pub governance: GovernanceState,
    pub facts: Vec<AdmittedFact>,
    pub envelope_index: Vec<EnvelopeIndexEntry>,
}

#[derive(Debug, Error)]
pub enum SnapshotError {
    #[error("snapshot encoding failed: {0}")]
    Codec(String),
    #[error("snapshot exceeds the configured maximum")]
    TooLarge,
    #[error("snapshot schema version is unsupported")]
    Version,
    #[error("snapshot contains an invalid or duplicate fact")]
    InvalidFact,
    #[error("snapshot contains an invalid or duplicate envelope index entry")]
    InvalidEnvelopeIndex,
    #[error("snapshot envelope index exceeds the WAL watermark")]
    WatermarkMismatch,
    #[error("governance snapshot is invalid: {0}")]
    Governance(#[from] GovernanceError),
    #[error("WAL checkpoint failed: {0}")]
    Wal(#[from] WalError),
}

impl FabricStateSnapshot {
    pub fn new(
        governance: GovernanceState,
        facts: Vec<AdmittedFact>,
        envelope_index: Vec<EnvelopeIndexEntry>,
    ) -> Self {
        Self { schema_version: SNAPSHOT_SCHEMA, governance, facts, envelope_index }
    }

    pub fn validate(&self, watermarks: &[u64; PARTITION_COUNT]) -> Result<(), SnapshotError> {
        if self.schema_version != SNAPSHOT_SCHEMA {
            return Err(SnapshotError::Version);
        }
        // Re-run the governance deserializer's invariant checks; don't trust
        // an already-instantiated value merely because it came from a snapshot.
        let gov_bytes = serde_json::to_vec(&self.governance)
            .map_err(|e| SnapshotError::Codec(e.to_string()))?;
        GovernanceState::from_snapshot(&gov_bytes)?;

        let mut fact_ids = BTreeSet::new();
        for fact in &self.facts {
            fact.validate()?;
            if !fact_ids.insert(fact.digest) {
                return Err(SnapshotError::InvalidFact);
            }
        }

        let mut event_ids = BTreeSet::new();
        for entry in &self.envelope_index {
            let partition = usize::from(entry.partition);
            if partition >= PARTITION_COUNT || entry.wal_offset == 0
                || !event_ids.insert(entry.event_id)
            {
                return Err(SnapshotError::InvalidEnvelopeIndex);
            }
            if entry.wal_offset > watermarks[partition] {
                return Err(SnapshotError::WatermarkMismatch);
            }
        }
        Ok(())
    }

    pub fn encode(&self, watermarks: &[u64; PARTITION_COUNT]) -> Result<Vec<u8>, SnapshotError> {
        self.validate(watermarks)?;
        let bytes = serde_json::to_vec(self)
            .map_err(|e| SnapshotError::Codec(e.to_string()))?;
        if bytes.len() > MAX_FRAME_BYTES {
            return Err(SnapshotError::TooLarge);
        }
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8], watermarks: &[u64; PARTITION_COUNT]) -> Result<Self, SnapshotError> {
        if bytes.len() > MAX_FRAME_BYTES {
            return Err(SnapshotError::TooLarge);
        }
        let snapshot: Self = serde_json::from_slice(bytes)
            .map_err(|e| SnapshotError::Codec(e.to_string()))?;
        snapshot.validate(watermarks)?;
        Ok(snapshot)
    }
}

/// WAL snapshot replacement is atomic and fsynced before any partition log is
/// truncated. The WAL's own offset watermarks prevent replaying compacted entries.
pub fn compact_verified_state(
    wal: &mut PartitionedWal,
    snapshot: &FabricStateSnapshot,
) -> Result<(), SnapshotError> {
    let watermarks = wal.watermarks();
    let bytes = snapshot.encode(&watermarks)?;
    wal.checkpoint_and_compact(&bytes)?;
    Ok(())
}

/// Restores a typed application snapshot from the WAL recovery payload.
pub fn restore_verified_state(
    bytes: &[u8],
    watermarks: &[u64; PARTITION_COUNT],
) -> Result<FabricStateSnapshot, SnapshotError> {
    FabricStateSnapshot::decode(bytes, watermarks)
}

fn fact_digest(bytes: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"FABRIC-01101983-ADMITTED-FACT-V1");
    hash.update((bytes.len() as u64).to_be_bytes());
    hash.update(bytes);
    hash.finalize().into()
}
