//! Authenticated peer identity and replay protection primitives.
//!
//! This crate does not implement discovery, transport encryption, consensus,
//! or zero-knowledge proof verification. It provides a small signed handshake
//! primitive for those separately reviewed adapters.

use redb::ReadableTable;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use std::collections::HashMap;

pub const PROTOCOL_VERSION: u16 = 1;
const DOMAIN: &[u8] = b"KALKI-MESH-HELLO-V1\0";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerHello {
    pub protocol_version: u16,
    pub node_id: String,
    pub nonce: u64,
    pub issued_at_ms: u64,
    pub capabilities_digest: [u8; 32],
    pub signature: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MeshError {
    UnsupportedVersion,
    InvalidNodeId,
    InvalidSignature,
    ClockSkew,
    Replay,
    InvalidPublicKey,
    Storage(String),
}

impl PeerHello {
    pub fn sign(
        key: &SigningKey,
        nonce: u64,
        issued_at_ms: u64,
        capabilities_digest: [u8; 32],
    ) -> Self {
        let public_key = key.verifying_key().to_bytes();
        let node_id = blake3::hash(&public_key).to_hex().to_string();
        let mut hello = Self {
            protocol_version: PROTOCOL_VERSION,
            node_id,
            nonce,
            issued_at_ms,
            capabilities_digest,
            signature: Vec::new(),
        };
        hello.signature = key.sign(&hello.signing_bytes()).to_bytes().to_vec();
        hello
    }

    fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(DOMAIN.len() + 2 + 64 + 8 + 8 + 32);
        out.extend_from_slice(DOMAIN);
        out.extend_from_slice(&self.protocol_version.to_be_bytes());
        out.extend_from_slice(&(self.node_id.len() as u16).to_be_bytes());
        out.extend_from_slice(self.node_id.as_bytes());
        out.extend_from_slice(&self.nonce.to_be_bytes());
        out.extend_from_slice(&self.issued_at_ms.to_be_bytes());
        out.extend_from_slice(&self.capabilities_digest);
        out
    }

    pub fn verify(
        &self,
        public_key: &[u8; 32],
        now_ms: u64,
        max_clock_skew_ms: u64,
    ) -> Result<(), MeshError> {
        if self.protocol_version != PROTOCOL_VERSION {
            return Err(MeshError::UnsupportedVersion);
        }
        let key = VerifyingKey::from_bytes(public_key).map_err(|_| MeshError::InvalidPublicKey)?;
        let expected_id = blake3::hash(public_key).to_hex().to_string();
        if self.node_id != expected_id {
            return Err(MeshError::InvalidNodeId);
        }
        if self.issued_at_ms.abs_diff(now_ms) > max_clock_skew_ms {
            return Err(MeshError::ClockSkew);
        }
        let signature = Signature::from_slice(&self.signature).map_err(|_| MeshError::InvalidSignature)?;
        key.verify(&self.signing_bytes(), &signature).map_err(|_| MeshError::InvalidSignature)
    }
}

/// In-memory monotonic nonce fence. Persist this state before trusting a
/// peer across process restarts; this type alone is not durable replay defense.
#[derive(Debug, Default)]
pub struct ReplayWindow {
    highest_nonce: HashMap<String, u64>,
}

impl ReplayWindow {
    pub fn accept(
        &mut self,
        hello: &PeerHello,
        public_key: &[u8; 32],
        now_ms: u64,
        max_clock_skew_ms: u64,
    ) -> Result<(), MeshError> {
        hello.verify(public_key, now_ms, max_clock_skew_ms)?;
        if self.highest_nonce.get(&hello.node_id).is_some_and(|last| hello.nonce <= *last) {
            return Err(MeshError::Replay);
        }
        self.highest_nonce.insert(hello.node_id.clone(), hello.nonce);
        Ok(())
    }
}

/// A signed claim about one exact computation. This is an integrity receipt,
/// not proof that the node executed honestly or correctly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComputeReceipt {
    pub protocol_version: u16,
    pub node_id: String,
    pub sequence: u64,
    pub issued_at_ms: u64,
    pub task_digest: [u8; 32],
    pub code_digest: [u8; 32],
    pub input_digest: [u8; 32],
    pub output_digest: [u8; 32],
    pub policy_digest: [u8; 32],
    pub signature: Vec<u8>,
}

impl ComputeReceipt {
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        key: &SigningKey,
        sequence: u64,
        issued_at_ms: u64,
        task_digest: [u8; 32],
        code_digest: [u8; 32],
        input_digest: [u8; 32],
        output_digest: [u8; 32],
        policy_digest: [u8; 32],
    ) -> Self {
        let public_key = key.verifying_key().to_bytes();
        let mut receipt = Self {
            protocol_version: PROTOCOL_VERSION,
            node_id: blake3::hash(&public_key).to_hex().to_string(),
            sequence,
            issued_at_ms,
            task_digest,
            code_digest,
            input_digest,
            output_digest,
            policy_digest,
            signature: Vec::new(),
        };
        receipt.signature = key.sign(&receipt.signing_bytes()).to_bytes().to_vec();
        receipt
    }

    fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(b"KALKI-COMPUTE-RECEIPT-V1\0");
        out.extend_from_slice(&self.protocol_version.to_be_bytes());
        out.extend_from_slice(&(self.node_id.len() as u16).to_be_bytes());
        out.extend_from_slice(self.node_id.as_bytes());
        out.extend_from_slice(&self.sequence.to_be_bytes());
        out.extend_from_slice(&self.issued_at_ms.to_be_bytes());
        out.extend_from_slice(&self.task_digest);
        out.extend_from_slice(&self.code_digest);
        out.extend_from_slice(&self.input_digest);
        out.extend_from_slice(&self.output_digest);
        out.extend_from_slice(&self.policy_digest);
        out
    }

    pub fn verify(&self, public_key: &[u8; 32]) -> Result<(), MeshError> {
        if self.protocol_version != PROTOCOL_VERSION {
            return Err(MeshError::UnsupportedVersion);
        }
        let key = VerifyingKey::from_bytes(public_key).map_err(|_| MeshError::InvalidPublicKey)?;
        if self.node_id != blake3::hash(public_key).to_hex().to_string() {
            return Err(MeshError::InvalidNodeId);
        }
        let signature = Signature::from_slice(&self.signature).map_err(|_| MeshError::InvalidSignature)?;
        key.verify(&self.signing_bytes(), &signature).map_err(|_| MeshError::InvalidSignature)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProofVerificationError {
    UnsupportedProofSystem,
    InvalidVerificationKey,
    InvalidProof,
    VerifierUnavailable,
}

/// Plug in a pinned, audited proof verifier. A success means only that the
/// selected verifier accepted the exact public-input statement it was given.
pub trait ProofVerifier {
    fn verify(
        &self,
        proof_system_id: &str,
        verification_key_digest: &[u8; 32],
        public_inputs_digest: &[u8; 32],
        proof_bytes: &[u8],
    ) -> Result<(), ProofVerificationError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> SigningKey {
        SigningKey::from_bytes(&[7_u8; 32])
    }

    #[test]
    fn verifies_signed_peer_identity_and_capabilities() {
        let key = key();
        let hello = PeerHello::sign(&key, 1, 10_000, [3_u8; 32]);
        assert_eq!(hello.verify(&key.verifying_key().to_bytes(), 10_001, 5), Ok(()));
    }

    #[test]
    fn rejects_tampered_capabilities() {
        let key = key();
        let mut hello = PeerHello::sign(&key, 1, 10_000, [3_u8; 32]);
        hello.capabilities_digest = [4_u8; 32];
        assert_eq!(hello.verify(&key.verifying_key().to_bytes(), 10_000, 0), Err(MeshError::InvalidSignature));
    }

    #[test]
    fn rejects_replayed_or_non_monotonic_nonce() {
        let key = key();
        let public = key.verifying_key().to_bytes();
        let mut replay = ReplayWindow::default();
        let first = PeerHello::sign(&key, 8, 10_000, [0_u8; 32]);
        let duplicate = PeerHello::sign(&key, 8, 10_001, [0_u8; 32]);
        assert_eq!(replay.accept(&first, &public, 10_000, 2), Ok(()));
        assert_eq!(replay.accept(&duplicate, &public, 10_001, 2), Err(MeshError::Replay));
    }

    #[test]
    fn rejects_stale_handshake() {
        let key = key();
        let hello = PeerHello::sign(&key, 1, 1_000, [0_u8; 32]);
        assert_eq!(hello.verify(&key.verifying_key().to_bytes(), 10_000, 100), Err(MeshError::ClockSkew));
    }

    #[test]
    fn compute_receipt_binds_task_code_input_output_and_policy() {
        let key = key();
        let public = key.verifying_key().to_bytes();
        let mut receipt = ComputeReceipt::sign(
            &key, 3, 10_000, [1; 32], [2; 32], [3; 32], [4; 32], [5; 32],
        );
        assert_eq!(receipt.verify(&public), Ok(()));
        receipt.output_digest = [9; 32];
        assert_eq!(receipt.verify(&public), Err(MeshError::InvalidSignature));
    }
}


/// Durable, process-restart-safe monotonic nonce fence backed by redb.
///
/// The database transaction serializes concurrent updates. A nonce is accepted
/// only after its authenticated hello is verified and the durable write commits.
pub struct DurableReplayWindow {
    database: redb::Database,
}

const REPLAY_TABLE: redb::TableDefinition<&str, u64> =
    redb::TableDefinition::new("kalki_mesh_peer_replay_v1");

impl DurableReplayWindow {
    pub fn open(path: impl AsRef<std::path::Path>) -> Result<Self, MeshError> {
        let database = redb::Database::create(path)
            .map_err(|error| MeshError::Storage(error.to_string()))?;
        Ok(Self { database })
    }

    pub fn accept(
        &mut self,
        hello: &PeerHello,
        public_key: &[u8; 32],
        now_ms: u64,
        max_clock_skew_ms: u64,
    ) -> Result<(), MeshError> {
        hello.verify(public_key, now_ms, max_clock_skew_ms)?;

        let write_txn = self.database.begin_write()
            .map_err(|error| MeshError::Storage(error.to_string()))?;
        {
            let mut table = write_txn.open_table(REPLAY_TABLE)
                .map_err(|error| MeshError::Storage(error.to_string()))?;
            let previous = table.get(hello.node_id.as_str())
                .map_err(|error| MeshError::Storage(error.to_string()))?
                .map(|value| value.value());

            if previous.is_some_and(|last| hello.nonce <= last) {
                return Err(MeshError::Replay);
            }

            table.insert(hello.node_id.as_str(), hello.nonce)
                .map_err(|error| MeshError::Storage(error.to_string()))?;
        }
        write_txn.commit().map_err(|error| MeshError::Storage(error.to_string()))?;
        Ok(())
    }
}


#[cfg(test)]
mod durable_replay_tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn durable_replay_fence_survives_process_restart() {
        let key = SigningKey::from_bytes(&[19_u8; 32]);
        let public = key.verifying_key().to_bytes();
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let path = std::env::temp_dir().join(format!(
            "kalki-replay-{}-{nonce}.redb",
            std::process::id()
        ));
        let first = PeerHello::sign(&key, 41, 50_000, [8_u8; 32]);
        {
            let mut store = DurableReplayWindow::open(&path).unwrap();
            assert_eq!(store.accept(&first, &public, 50_000, 0), Ok(()));
        }
        {
            let mut reopened = DurableReplayWindow::open(&path).unwrap();
            assert_eq!(
                reopened.accept(&first, &public, 50_000, 0),
                Err(MeshError::Replay)
            );
            let next = PeerHello::sign(&key, 42, 50_001, [8_u8; 32]);
            assert_eq!(reopened.accept(&next, &public, 50_001, 0), Ok(()));
        }
        let _ = std::fs::remove_file(path);
    }
}


pub mod sovereign_ledger;
pub use sovereign_ledger::{Approval, LedgerError, LedgerHead, SovereignLedger, TransitionProofVerifier};
