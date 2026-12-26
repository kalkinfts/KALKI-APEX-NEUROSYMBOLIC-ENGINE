//! M-of-N governance for epoch rotation and signer quarantine.
//! Decisions are accepted only after a strict-majority quorum of the current,
//! non-quarantined authority roster signs the same domain-separated proposal.
//! The decision is WAL-persisted before in-memory governance state is changed.

use crate::{wal::{PartitionedWal, WalError, WalRecord}, PROTOCOL_DOMAIN, PARTITION_COUNT};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use thiserror::Error;

pub const GOVERNANCE_WAL_PARTITION: usize = PARTITION_COUNT - 2;
const GOVERNANCE_DOMAIN: &[u8] = b"KALKI-01101983-GOVERNANCE-V1";

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PubKeyBytes(pub [u8; 32]);

impl PubKeyBytes {
    fn verifying_key(&self) -> Result<VerifyingKey, GovernanceError> {
        VerifyingKey::from_bytes(&self.0).map_err(|_| GovernanceError::InvalidKey)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum GovernanceAction {
    RotateEpoch {
        next_epoch: u64,
        authorities: Vec<PubKeyBytes>,
        threshold: usize,
    },
    QuarantineSigner {
        signer: PubKeyBytes,
        reason_code: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GovernanceApproval {
    pub signer: PubKeyBytes,
    /// Raw Ed25519 signature bytes. Length is checked before parsing.
    pub signature: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GovernanceProposal {
    pub protocol: String,
    pub epoch: u64,
    pub sequence: u64,
    pub action: GovernanceAction,
    pub approvals: Vec<GovernanceApproval>,
}

impl GovernanceProposal {
    pub fn new(epoch: u64, sequence: u64, action: GovernanceAction) -> Self {
        Self {
            protocol: PROTOCOL_DOMAIN.to_string(),
            epoch,
            sequence,
            action,
            approvals: Vec::new(),
        }
    }

    /// Stable proposal digest: signatures are excluded, approval order cannot
    /// alter the object being authorized, and the protocol domain is explicit.
    pub fn proposal_digest(&self) -> Result<[u8; 32], GovernanceError> {
        let action = serde_json::to_vec(&self.action)
            .map_err(|e| GovernanceError::Codec(e.to_string()))?;
        let mut hash = Sha256::new();
        hash.update(GOVERNANCE_DOMAIN);
        hash.update((self.protocol.len() as u64).to_be_bytes());
        hash.update(self.protocol.as_bytes());
        hash.update(self.epoch.to_be_bytes());
        hash.update(self.sequence.to_be_bytes());
        hash.update((action.len() as u64).to_be_bytes());
        hash.update(action);
        Ok(hash.finalize().into())
    }

    pub fn approve(&mut self, key: &SigningKey) -> Result<(), GovernanceError> {
        let signer = PubKeyBytes(key.verifying_key().to_bytes());
        let digest = self.proposal_digest()?;
        let mut payload = Vec::with_capacity(GOVERNANCE_DOMAIN.len() + digest.len());
        payload.extend_from_slice(GOVERNANCE_DOMAIN);
        payload.extend_from_slice(&digest);
        self.approvals.push(GovernanceApproval {
            signer,
            signature: key.sign(&payload).to_bytes().to_vec(),
        });
        self.approvals.sort_by(|a, b| a.signer.cmp(&b.signer));
        Ok(())
    }
}

#[derive(Debug, Error)]
pub enum GovernanceError {
    #[error("governance policy requires a strict-majority threshold over at least three authorities")]
    InvalidThreshold,
    #[error("invalid Ed25519 public key")]
    InvalidKey,
    #[error("proposal protocol domain mismatch")]
    ProtocolMismatch,
    #[error("proposal epoch mismatch: expected {expected}, got {got}")]
    EpochMismatch { expected: u64, got: u64 },
    #[error("governance sequence mismatch: expected {expected}, got {got}")]
    SequenceMismatch { expected: u64, got: u64 },
    #[error("proposal does not have a valid distinct-authority quorum")]
    QuorumNotMet,
    #[error("duplicate approval from one authority")]
    DuplicateApproval,
    #[error("approval signer is not an active authority")]
    UnauthorizedAuthority,
    #[error("approval signature is invalid")]
    InvalidApproval,
    #[error("invalid governance action: {0}")]
    InvalidAction(String),
    #[error("governance proposal encoding failed: {0}")]
    Codec(String),
    #[error("governance WAL failure: {0}")]
    Wal(#[from] WalError),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GovernanceState {
    pub epoch: u64,
    pub authorities: BTreeSet<PubKeyBytes>,
    pub threshold: usize,
    pub quarantined: BTreeSet<PubKeyBytes>,
    pub next_sequence: u64,
}

impl GovernanceState {
    pub fn new(
        epoch: u64,
        authorities: BTreeSet<PubKeyBytes>,
        threshold: usize,
    ) -> Result<Self, GovernanceError> {
        validate_threshold(authorities.len(), threshold)?;
        Ok(Self {
            epoch,
            authorities,
            threshold,
            quarantined: BTreeSet::new(),
            next_sequence: 1,
        })
    }

    /// Serialize the full governance state for inclusion in a PCAS snapshot.
    pub fn snapshot_bytes(&self) -> Result<Vec<u8>, GovernanceError> {
        serde_json::to_vec(self).map_err(|e| GovernanceError::Codec(e.to_string()))
    }

    /// Restore a governance state from the application snapshot bytes after the
    /// WAL has verified the outer PCAS digest and offset watermarks.
    pub fn from_snapshot(bytes: &[u8]) -> Result<Self, GovernanceError> {
        let state: Self = serde_json::from_slice(bytes)
            .map_err(|e| GovernanceError::Codec(e.to_string()))?;
        validate_threshold(state.authorities.len(), state.threshold)?;
        if state.next_sequence == 0
            || !state.quarantined.is_subset(&state.authorities)
            || state.authorities.iter().any(|key| key.verifying_key().is_err())
        {
            return Err(GovernanceError::InvalidAction("invalid governance snapshot state".into()));
        }
        Ok(state)
    }

    pub fn active_authorities(&self) -> BTreeSet<PubKeyBytes> {
        self.authorities.difference(&self.quarantined).cloned().collect()
    }

    /// Verify quorum, persist the signed decision, then mutate governance state.
    pub fn apply_durable(
        &mut self,
        proposal: GovernanceProposal,
        wal: &mut PartitionedWal,
    ) -> Result<(), GovernanceError> {
        self.validate(&proposal)?;
        let encoded = serde_json::to_vec(&proposal)
            .map_err(|e| GovernanceError::Codec(e.to_string()))?;
        wal.append(GOVERNANCE_WAL_PARTITION, &encoded)?;
        self.apply_verified(proposal)
    }

    /// Replay only after the WAL has completed its own CRC/sequence recovery.
    /// Every decision is cryptographically re-verified against the state that
    /// existed immediately before that decision.
    pub fn replay(&mut self, records: &[WalRecord]) -> Result<usize, GovernanceError> {
        let mut count = 0;
        for record in records.iter().filter(|r| r.partition == GOVERNANCE_WAL_PARTITION) {
            let proposal: GovernanceProposal = serde_json::from_slice(&record.payload)
                .map_err(|e| GovernanceError::Codec(e.to_string()))?;
            self.validate(&proposal)?;
            self.apply_verified(proposal)?;
            count += 1;
        }
        Ok(count)
    }

    pub fn validate(&self, proposal: &GovernanceProposal) -> Result<(), GovernanceError> {
        if proposal.protocol != PROTOCOL_DOMAIN {
            return Err(GovernanceError::ProtocolMismatch);
        }
        if proposal.epoch != self.epoch {
            return Err(GovernanceError::EpochMismatch {
                expected: self.epoch,
                got: proposal.epoch,
            });
        }
        if self.next_sequence == u64::MAX {
            return Err(GovernanceError::InvalidAction("governance sequence exhausted".into()));
        }
        if proposal.sequence != self.next_sequence {
            return Err(GovernanceError::SequenceMismatch {
                expected: self.next_sequence,
                got: proposal.sequence,
            });
        }

        let active = self.active_authorities();
        let digest = proposal.proposal_digest()?;
        let mut seen = BTreeSet::new();
        let mut valid = 0usize;
        for approval in &proposal.approvals {
            if !seen.insert(approval.signer.clone()) {
                return Err(GovernanceError::DuplicateApproval);
            }
            if !active.contains(&approval.signer) {
                return Err(GovernanceError::UnauthorizedAuthority);
            }
            let signature_bytes: [u8; 64] = approval.signature.as_slice()
                .try_into().map_err(|_| GovernanceError::InvalidApproval)?;
            let signature = Signature::from_bytes(&signature_bytes);
            let mut payload = Vec::with_capacity(GOVERNANCE_DOMAIN.len() + digest.len());
            payload.extend_from_slice(GOVERNANCE_DOMAIN);
            payload.extend_from_slice(&digest);
            approval.signer.verifying_key()?.verify(&payload, &signature)
                .map_err(|_| GovernanceError::InvalidApproval)?;
            valid += 1;
        }
        if valid < self.threshold {
            return Err(GovernanceError::QuorumNotMet);
        }

        match &proposal.action {
            GovernanceAction::RotateEpoch { next_epoch, authorities, threshold } => {
                if *next_epoch != self.epoch.checked_add(1).ok_or_else(|| GovernanceError::InvalidAction("epoch overflow".into()))? {
                    return Err(GovernanceError::InvalidAction("epoch must advance by exactly one".into()));
                }
                let roster: BTreeSet<_> = authorities.iter().cloned().collect();
                if roster.len() != authorities.len() {
                    return Err(GovernanceError::InvalidAction("new authority roster contains duplicates".into()));
                }
                validate_threshold(roster.len(), *threshold)?;
                for key in &roster { key.verifying_key()?; }
            }
            GovernanceAction::QuarantineSigner { signer, reason_code } => {
                if !self.authorities.contains(signer) || self.quarantined.contains(signer) {
                    return Err(GovernanceError::InvalidAction("signer is unknown or already quarantined".into()));
                }
                if reason_code.is_empty() || reason_code.len() > 64 {
                    return Err(GovernanceError::InvalidAction("reason code must be 1..64 bytes".into()));
                }
                if active.len().saturating_sub(1) < self.threshold {
                    return Err(GovernanceError::InvalidAction("quarantine would leave fewer active authorities than the current quorum".into()));
                }
            }
        }
        Ok(())
    }

    fn apply_verified(&mut self, proposal: GovernanceProposal) -> Result<(), GovernanceError> {
        match proposal.action {
            GovernanceAction::RotateEpoch { next_epoch, authorities, threshold } => {
                self.epoch = next_epoch;
                self.authorities = authorities.into_iter().collect();
                self.threshold = threshold;
                self.quarantined.clear();
            }
            GovernanceAction::QuarantineSigner { signer, .. } => {
                self.quarantined.insert(signer);
            }
        }
        self.next_sequence = self.next_sequence.checked_add(1)
            .ok_or_else(|| GovernanceError::InvalidAction("governance sequence overflow".into()))?;
        Ok(())
    }
}

fn validate_threshold(authority_count: usize, threshold: usize) -> Result<(), GovernanceError> {
    if authority_count < 3 || threshold <= authority_count / 2 || threshold > authority_count {
        return Err(GovernanceError::InvalidThreshold);
    }
    Ok(())
}
