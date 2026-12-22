//! Crash-recoverable, append-only sovereign state ledger.
//!
//! This is a user-space durable commit log. It is deliberately not described
//! as a kernel hook: Linux eBPF/XDP does not intercept arbitrary syscalls or
//! make filesystem writes durable. A separate LSM/cgroup policy boundary is
//! required for kernel-mediated authorization.

use crate::ProofVerificationError;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use redb::ReadableTable;
use std::collections::BTreeSet;

const DOMAIN: &[u8] = b"KALKI-SKEDRP-TRANSITION-V1\0";
const RECORDS: redb::TableDefinition<u64, &str> =
    redb::TableDefinition::new("kalki_sovereign_records_v1");
const META: redb::TableDefinition<&str, &str> =
    redb::TableDefinition::new("kalki_sovereign_meta_v1");

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LedgerError {
    Storage(String),
    InvalidSequence,
    StaleHead,
    InvalidQuorum,
    UntrustedSigner,
    DuplicateSigner,
    InvalidSignature,
    InvalidProof,
    VerifierUnavailable,
    CorruptRecord,
}

#[derive(Debug, Clone)]
pub struct Approval {
    pub public_key: [u8; 32],
    pub signature: Vec<u8>,
}

pub trait TransitionProofVerifier {
    fn verify_transition(
        &self,
        proof_system: &str,
        verification_key_digest: &[u8; 32],
        public_inputs_digest: &[u8; 32],
        proof: &[u8],
    ) -> Result<(), ProofVerificationError>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerHead {
    pub sequence: u64,
    pub root: [u8; 32],
}

/// Canonical public-input digest. Callers cannot choose arbitrary public
/// inputs: the proof statement is bound to the exact sequence, prior root,
/// next root, verifier key, proof system, and active policy digest.
pub fn transition_public_inputs_digest(
    sequence: u64,
    previous_root: &[u8; 32],
    next_root: &[u8; 32],
    verification_key_digest: &[u8; 32],
    policy_digest: &[u8; 32],
    proof_system: &str,
) -> [u8; 32] {
    let mut bytes = Vec::with_capacity(192);
    bytes.extend_from_slice(b"KALKI-SKEDRP-PUBLIC-INPUTS-V1\0");
    bytes.extend_from_slice(&sequence.to_be_bytes());
    bytes.extend_from_slice(previous_root);
    bytes.extend_from_slice(next_root);
    bytes.extend_from_slice(verification_key_digest);
    bytes.extend_from_slice(policy_digest);
    bytes.extend_from_slice(blake3::hash(proof_system.as_bytes()).as_bytes());
    *blake3::hash(&bytes).as_bytes()
}

pub struct SovereignLedger {
    database: redb::Database,
}

impl SovereignLedger {
    pub fn open(path: impl AsRef<std::path::Path>) -> Result<Self, LedgerError> {
        let database = redb::Database::create(path)
            .map_err(|e| LedgerError::Storage(e.to_string()))?;
        let ledger = Self { database };
        ledger.initialize()?;
        Ok(ledger)
    }

    fn initialize(&self) -> Result<(), LedgerError> {
        let tx = self.database.begin_write()
            .map_err(|e| LedgerError::Storage(e.to_string()))?;
        {
            let _records = tx.open_table(RECORDS)
                .map_err(|e| LedgerError::Storage(e.to_string()))?;
            let mut meta = tx.open_table(META)
                .map_err(|e| LedgerError::Storage(e.to_string()))?;
            if meta.get("sequence").map_err(|e| LedgerError::Storage(e.to_string()))?.is_none() {
                meta.insert("sequence", "0").map_err(|e| LedgerError::Storage(e.to_string()))?;
                let genesis_root = hex::encode([0_u8; 32]);
                meta.insert("root", genesis_root.as_str())
                    .map_err(|e| LedgerError::Storage(e.to_string()))?;
            }
        }
        tx.commit().map_err(|e| LedgerError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn head(&self) -> Result<LedgerHead, LedgerError> {
        let tx = self.database.begin_read()
            .map_err(|e| LedgerError::Storage(e.to_string()))?;
        let meta = tx.open_table(META)
            .map_err(|e| LedgerError::Storage(e.to_string()))?;
        let sequence = meta.get("sequence")
            .map_err(|e| LedgerError::Storage(e.to_string()))?
            .ok_or(LedgerError::CorruptRecord)?
            .value().parse().map_err(|_| LedgerError::CorruptRecord)?;
        let root_text = meta.get("root")
            .map_err(|e| LedgerError::Storage(e.to_string()))?
            .ok_or(LedgerError::CorruptRecord)?;
        let root_vec = hex::decode(root_text.value()).map_err(|_| LedgerError::CorruptRecord)?;
        let root: [u8; 32] = root_vec.try_into().map_err(|_| LedgerError::CorruptRecord)?;
        Ok(LedgerHead { sequence, root })
    }

    /// Append a state transition only after proof verification and a distinct,
    /// trusted Ed25519 quorum. The sequence and previous root are checked again
    /// inside the serialized redb write transaction.
    #[allow(clippy::too_many_arguments)]
    pub fn append_transition<V: TransitionProofVerifier>(
        &self,
        sequence: u64,
        new_state_root: [u8; 32],
        proof_system: &str,
        verification_key_digest: [u8; 32],
        public_inputs_digest: [u8; 32],
        policy_digest: [u8; 32],
        proof: &[u8],
        approvals: &[Approval],
        trusted_signers: &BTreeSet<[u8; 32]>,
        quorum: usize,
        verifier: &V,
    ) -> Result<LedgerHead, LedgerError> {
        if quorum < 3 || trusted_signers.len() < quorum {
            return Err(LedgerError::InvalidQuorum);
        }
        let snapshot = self.head()?;
        if sequence != snapshot.sequence.checked_add(1).ok_or(LedgerError::InvalidSequence)? {
            return Err(LedgerError::InvalidSequence);
        }
        let expected_public_inputs = transition_public_inputs_digest(
            sequence, &snapshot.root, &new_state_root, &verification_key_digest,
            &policy_digest, proof_system,
        );
        if public_inputs_digest != expected_public_inputs {
            return Err(LedgerError::InvalidProof);
        }
        verifier.verify_transition(
            proof_system,
            &verification_key_digest,
            &expected_public_inputs,
            proof,
        ).map_err(|e| match e {
            ProofVerificationError::VerifierUnavailable => LedgerError::VerifierUnavailable,
            _ => LedgerError::InvalidProof,
        })?;

        let write = self.database.begin_write()
            .map_err(|e| LedgerError::Storage(e.to_string()))?;
        let result;
        {
            let mut records = write.open_table(RECORDS)
                .map_err(|e| LedgerError::Storage(e.to_string()))?;
            let mut meta = write.open_table(META)
                .map_err(|e| LedgerError::Storage(e.to_string()))?;
            let current_sequence: u64 = meta.get("sequence")
                .map_err(|e| LedgerError::Storage(e.to_string()))?
                .ok_or(LedgerError::CorruptRecord)?
                .value().parse().map_err(|_| LedgerError::CorruptRecord)?;
            let previous_root_text = {
                let root_text = meta.get("root")
                    .map_err(|e| LedgerError::Storage(e.to_string()))?
                    .ok_or(LedgerError::CorruptRecord)?;
                root_text.value().to_owned()
            };
            let previous_vec = hex::decode(previous_root_text).map_err(|_| LedgerError::CorruptRecord)?;
            let previous_root: [u8; 32] = previous_vec.try_into().map_err(|_| LedgerError::CorruptRecord)?;
            if sequence != current_sequence.checked_add(1).ok_or(LedgerError::InvalidSequence)?
                || previous_root != snapshot.root
            {
                return Err(LedgerError::StaleHead);
            }

            let mut message = Vec::with_capacity(160);
            message.extend_from_slice(DOMAIN);
            message.extend_from_slice(&sequence.to_be_bytes());
            message.extend_from_slice(&previous_root);
            message.extend_from_slice(&new_state_root);
            message.extend_from_slice(&verification_key_digest);
            message.extend_from_slice(&expected_public_inputs);
            message.extend_from_slice(&policy_digest);
            message.extend_from_slice(blake3::hash(proof).as_bytes());

            let mut seen = BTreeSet::new();
            for approval in approvals {
                if !trusted_signers.contains(&approval.public_key) {
                    return Err(LedgerError::UntrustedSigner);
                }
                if !seen.insert(approval.public_key) {
                    return Err(LedgerError::DuplicateSigner);
                }
                let key = VerifyingKey::from_bytes(&approval.public_key)
                    .map_err(|_| LedgerError::InvalidSignature)?;
                let signature = Signature::from_slice(&approval.signature)
                    .map_err(|_| LedgerError::InvalidSignature)?;
                key.verify(&message, &signature).map_err(|_| LedgerError::InvalidSignature)?;
            }
            if seen.len() < quorum {
                return Err(LedgerError::InvalidQuorum);
            }

            let mut record = message;
            record.extend_from_slice(&(seen.len() as u32).to_be_bytes());
            for approval in approvals {
                record.extend_from_slice(&approval.public_key);
                record.extend_from_slice(&(approval.signature.len() as u32).to_be_bytes());
                record.extend_from_slice(&approval.signature);
            }
            let next_root = *blake3::hash(&record).as_bytes();
            let record_hex = hex::encode(record);
            records.insert(sequence, record_hex.as_str())
                .map_err(|e| LedgerError::Storage(e.to_string()))?;
            let sequence_text = sequence.to_string();
            let next_root_text = hex::encode(next_root);
            meta.insert("sequence", sequence_text.as_str())
                .map_err(|e| LedgerError::Storage(e.to_string()))?;
            meta.insert("root", next_root_text.as_str())
                .map_err(|e| LedgerError::Storage(e.to_string()))?;
            result = LedgerHead { sequence, root: next_root };
        }
        write.commit().map_err(|e| LedgerError::Storage(e.to_string()))?;
        Ok(result)
    }

    pub fn verify_chain(&self) -> Result<LedgerHead, LedgerError> {
        let tx = self.database.begin_read()
            .map_err(|e| LedgerError::Storage(e.to_string()))?;
        let records = tx.open_table(RECORDS)
            .map_err(|e| LedgerError::Storage(e.to_string()))?;
        let meta = tx.open_table(META)
            .map_err(|e| LedgerError::Storage(e.to_string()))?;
        let sequence: u64 = meta.get("sequence")
            .map_err(|e| LedgerError::Storage(e.to_string()))?
            .ok_or(LedgerError::CorruptRecord)?
            .value().parse().map_err(|_| LedgerError::CorruptRecord)?;
        let mut root = [0_u8; 32];
        for index in 1..=sequence {
            let encoded = records.get(index)
                .map_err(|e| LedgerError::Storage(e.to_string()))?
                .ok_or(LedgerError::CorruptRecord)?;
            let bytes = hex::decode(encoded.value()).map_err(|_| LedgerError::CorruptRecord)?;
            let prev_offset = DOMAIN.len() + 8;
            if bytes.len() < prev_offset + 32
                || &bytes[..DOMAIN.len()] != DOMAIN
                || u64::from_be_bytes(bytes[DOMAIN.len()..prev_offset].try_into()
                    .map_err(|_| LedgerError::CorruptRecord)?) != index
                || bytes[prev_offset..prev_offset + 32] != root
            {
                return Err(LedgerError::CorruptRecord);
            }
            root = *blake3::hash(&bytes).as_bytes();
        }
        let stored = meta.get("root")
            .map_err(|e| LedgerError::Storage(e.to_string()))?
            .ok_or(LedgerError::CorruptRecord)?;
        let stored_vec = hex::decode(stored.value()).map_err(|_| LedgerError::CorruptRecord)?;
        let stored_root: [u8; 32] = stored_vec.try_into().map_err(|_| LedgerError::CorruptRecord)?;
        if root != stored_root {
            return Err(LedgerError::CorruptRecord);
        }
        Ok(LedgerHead { sequence, root })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use std::{collections::BTreeSet, time::{SystemTime, UNIX_EPOCH}};

    struct AcceptProof;
    impl TransitionProofVerifier for AcceptProof {
        fn verify_transition(&self, _: &str, _: &[u8;32], _: &[u8;32], proof: &[u8])
            -> Result<(), ProofVerificationError> {
            if proof == b"test-proof" { Ok(()) } else { Err(ProofVerificationError::InvalidProof) }
        }
    }

    #[test]
    fn requires_three_distinct_trusted_signers_and_survives_reopen() {
        let keys: Vec<_> = (1_u8..=3).map(|v| SigningKey::from_bytes(&[v;32])).collect();
        let trusted: BTreeSet<_> = keys.iter().map(|k| k.verifying_key().to_bytes()).collect();
        let path = std::env::temp_dir().join(format!(
            "kalki-ledger-{}-{}.redb",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
        ));
        let ledger = SovereignLedger::open(&path).unwrap();
        let head = ledger.head().unwrap();
        let policy_digest = [5_u8; 32];
        let public_inputs = transition_public_inputs_digest(
            1, &head.root, &[9_u8; 32], &[7_u8; 32], &policy_digest, "test-proof-system",
        );
        let mut message = Vec::new();
        message.extend_from_slice(DOMAIN);
        message.extend_from_slice(&1_u64.to_be_bytes());
        message.extend_from_slice(&head.root);
        message.extend_from_slice(&[9_u8;32]);
        message.extend_from_slice(&[7_u8;32]);
        message.extend_from_slice(&public_inputs);
        message.extend_from_slice(&policy_digest);
        message.extend_from_slice(blake3::hash(b"test-proof").as_bytes());
        let approvals: Vec<_> = keys.iter().map(|k| Approval {
            public_key: k.verifying_key().to_bytes(),
            signature: k.sign(&message).to_bytes().to_vec(),
        }).collect();
        let next = ledger.append_transition(
            1, [9;32], "test-proof-system", [7;32], public_inputs, policy_digest, b"test-proof",
            &approvals, &trusted, 3, &AcceptProof,
        ).unwrap();
        assert_eq!(next.sequence, 1);
        drop(ledger);
        let reopened = SovereignLedger::open(&path).unwrap();
        assert_eq!(reopened.verify_chain().unwrap(), next);
        let _ = std::fs::remove_file(path);
    }


    fn signed_test_approval(key: &SigningKey, head: &LedgerHead) -> Approval {
        let policy_digest = [5_u8; 32];
        let public_inputs = transition_public_inputs_digest(
            1, &head.root, &[9_u8; 32], &[7_u8; 32], &policy_digest, "test-proof-system",
        );
        let mut message = Vec::new();
        message.extend_from_slice(DOMAIN);
        message.extend_from_slice(&1_u64.to_be_bytes());
        message.extend_from_slice(&head.root);
        message.extend_from_slice(&[9_u8; 32]);
        message.extend_from_slice(&[7_u8; 32]);
        message.extend_from_slice(&public_inputs);
        message.extend_from_slice(&policy_digest);
        message.extend_from_slice(blake3::hash(b"test-proof").as_bytes());
        Approval {
            public_key: key.verifying_key().to_bytes(),
            signature: key.sign(&message).to_bytes().to_vec(),
        }
    }

    fn rejection_test_path(label: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "kalki-ledger-{label}-{}-{}.redb",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
        ))
    }

    #[test]
    fn rejects_duplicate_signer_with_valid_proof_and_signatures() {
        let keys: Vec<_> = (1_u8..=3).map(|v| SigningKey::from_bytes(&[v; 32])).collect();
        let trusted = keys.iter().map(|k| k.verifying_key().to_bytes()).collect();
        let path = rejection_test_path("duplicate");
        let ledger = SovereignLedger::open(&path).unwrap();
        let before = ledger.head().unwrap();
        let approvals = vec![
            signed_test_approval(&keys[0], &before),
            signed_test_approval(&keys[0], &before),
            signed_test_approval(&keys[1], &before),
        ];
        let public_inputs = transition_public_inputs_digest(
            1, &before.root, &[9; 32], &[7; 32], &[5; 32], "test-proof-system",
        );
        assert_eq!(
            ledger.append_transition(
                1, [9; 32], "test-proof-system", [7; 32], public_inputs, [5; 32],
                b"test-proof", &approvals, &trusted, 3, &AcceptProof,
            ),
            Err(LedgerError::DuplicateSigner)
        );
        assert_eq!(ledger.head().unwrap(), before);
        drop(ledger);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn rejects_untrusted_signer_even_with_valid_signature() {
        let keys: Vec<_> = (1_u8..=3).map(|v| SigningKey::from_bytes(&[v; 32])).collect();
        let outsider = SigningKey::from_bytes(&[99; 32]);
        let trusted = keys.iter().map(|k| k.verifying_key().to_bytes()).collect();
        let path = rejection_test_path("untrusted");
        let ledger = SovereignLedger::open(&path).unwrap();
        let before = ledger.head().unwrap();
        let approvals = vec![
            signed_test_approval(&keys[0], &before),
            signed_test_approval(&keys[1], &before),
            signed_test_approval(&outsider, &before),
        ];
        let public_inputs = transition_public_inputs_digest(
            1, &before.root, &[9; 32], &[7; 32], &[5; 32], "test-proof-system",
        );
        assert_eq!(
            ledger.append_transition(
                1, [9; 32], "test-proof-system", [7; 32], public_inputs, [5; 32],
                b"test-proof", &approvals, &trusted, 3, &AcceptProof,
            ),
            Err(LedgerError::UntrustedSigner)
        );
        assert_eq!(ledger.head().unwrap(), before);
        drop(ledger);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn rejects_tampered_ed25519_signature() {
        let keys: Vec<_> = (1_u8..=3).map(|v| SigningKey::from_bytes(&[v; 32])).collect();
        let trusted = keys.iter().map(|k| k.verifying_key().to_bytes()).collect();
        let path = rejection_test_path("tampered");
        let ledger = SovereignLedger::open(&path).unwrap();
        let before = ledger.head().unwrap();
        let mut approvals: Vec<_> = keys.iter()
            .map(|key| signed_test_approval(key, &before))
            .collect();
        approvals[0].signature[0] ^= 0x80;
        let public_inputs = transition_public_inputs_digest(
            1, &before.root, &[9; 32], &[7; 32], &[5; 32], "test-proof-system",
        );
        assert_eq!(
            ledger.append_transition(
                1, [9; 32], "test-proof-system", [7; 32], public_inputs, [5; 32],
                b"test-proof", &approvals, &trusted, 3, &AcceptProof,
            ),
            Err(LedgerError::InvalidSignature)
        );
        assert_eq!(ledger.head().unwrap(), before);
        drop(ledger);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn rejects_invalid_proof_without_mutating_durable_state() {
        let keys: Vec<_> = (1_u8..=3).map(|v| SigningKey::from_bytes(&[v; 32])).collect();
        let trusted = keys.iter().map(|key| key.verifying_key().to_bytes()).collect();
        let path = rejection_test_path("invalid-proof");
        let ledger = SovereignLedger::open(&path).unwrap();
        let before = ledger.head().unwrap();
        let approvals = vec![
            Approval { public_key: keys[0].verifying_key().to_bytes(), signature: vec![0; 64] },
            Approval { public_key: keys[1].verifying_key().to_bytes(), signature: vec![0; 64] },
            Approval { public_key: keys[2].verifying_key().to_bytes(), signature: vec![0; 64] },
        ];
        let public_inputs = transition_public_inputs_digest(
            1, &before.root, &[1; 32], &[2; 32], &[4; 32], "x",
        );
        assert_eq!(
            ledger.append_transition(
                1, [1; 32], "x", [2; 32], public_inputs, [4; 32],
                b"bad", &approvals, &trusted, 3, &AcceptProof,
            ),
            Err(LedgerError::InvalidProof)
        );
        assert_eq!(ledger.head().unwrap(), before, "a rejected proof must not mutate the durable head");
        assert_eq!(ledger.verify_chain().unwrap(), before);
        drop(ledger);
        let _ = std::fs::remove_file(path);
    }
}
