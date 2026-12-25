//! Threshold-authorized, monotonic epoch transitions for the 01101983 fabric.
//! This is governance authorization, not BFT consensus or an HSM-backed key store.
use anyhow::{ensure, Context, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const GOVERNANCE_DOMAIN: &[u8] = b"KALKI-01101983-EPOCH-GOVERNANCE-V1\\0";
pub const MAX_GOVERNANCE_MEMBERS: usize = 256;

/// A proposal is signed by the currently active governance set. Approvals are
/// keyed by public key, so one key cannot count more than once.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct EpochTransition {
    pub from_epoch: u64,
    pub to_epoch: u64,
    pub next_members: BTreeSet<[u8; 32]>,
    pub next_threshold: usize,
    pub approvals: std::collections::BTreeMap<[u8; 32], Vec<u8>>,
}

impl EpochTransition {
    pub fn unsigned(
        from_epoch: u64,
        to_epoch: u64,
        next_members: BTreeSet<[u8; 32]>,
        next_threshold: usize,
    ) -> Self {
        Self { from_epoch, to_epoch, next_members, next_threshold, approvals: Default::default() }
    }

    /// Deterministic approval payload excludes the approval map itself.
    pub fn approval_message(&self) -> Result<Vec<u8>> {
        let payload = (
            GOVERNANCE_DOMAIN,
            self.from_epoch,
            self.to_epoch,
            &self.next_members,
            self.next_threshold,
        );
        postcard::to_allocvec(&payload).context("encode canonical epoch transition")
    }

    pub fn sign_approval(&self, key: &SigningKey) -> Vec<u8> {
        key.sign(&self.approval_message().expect("bounded governance payload serializes")).to_bytes().to_vec()
    }

    pub fn set_approvals(&mut self, approvals: std::collections::BTreeMap<[u8; 32], Vec<u8>>) {
        self.approvals = approvals;
    }
}

/// Current governance authority. State changes only after every supplied
/// approval is validated and the threshold is met.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct GovernanceState {
    epoch: u64,
    members: BTreeSet<[u8; 32]>,
    threshold: usize,
}

impl GovernanceState {
    pub fn new(epoch: u64, members: BTreeSet<[u8; 32]>, threshold: usize) -> Result<Self> {
        validate_policy(&members, threshold)?;
        Ok(Self { epoch, members, threshold })
    }

    pub fn epoch(&self) -> u64 { self.epoch }
    pub fn members(&self) -> &BTreeSet<[u8; 32]> { &self.members }
    pub fn threshold(&self) -> usize { self.threshold }

    pub fn apply(&mut self, transition: &EpochTransition) -> Result<()> {
        let expected_next = self.epoch.checked_add(1).context("governance epoch exhausted")?;
        ensure!(transition.from_epoch == self.epoch, "stale or future governance transition");
        ensure!(transition.to_epoch == expected_next, "epoch transition must advance exactly one epoch");
        validate_policy(&transition.next_members, transition.next_threshold)?;
        ensure!(!transition.approvals.is_empty(), "epoch transition has no approvals");
        ensure!(transition.approvals.len() <= self.members.len(), "approval count exceeds active governance set");

        let message = transition.approval_message()?;
        let mut valid = 0usize;
        for (public_key, signature_bytes) in &transition.approvals {
            ensure!(self.members.contains(public_key), "approval signer is not an active governance member");
            ensure!(signature_bytes.len() == 64, "Ed25519 approval must be exactly 64 bytes");
            let key = VerifyingKey::from_bytes(public_key).context("invalid governance public key")?;
            let signature = Signature::from_slice(signature_bytes).context("invalid governance signature encoding")?;
            key.verify(&message, &signature).context("governance approval signature rejected")?;
            valid = valid.checked_add(1).context("approval count overflow")?;
        }
        ensure!(valid >= self.threshold, "governance quorum not reached");
        self.epoch = transition.to_epoch;
        self.members = transition.next_members.clone();
        self.threshold = transition.next_threshold;
        Ok(())
    }
}

fn validate_policy(members: &BTreeSet<[u8; 32]>, threshold: usize) -> Result<()> {
    ensure!(!members.is_empty(), "governance membership cannot be empty");
    ensure!(members.len() <= MAX_GOVERNANCE_MEMBERS, "governance membership exceeds configured bound");
    ensure!(threshold > 0 && threshold <= members.len(), "threshold must be within membership size");
    for member in members {
        VerifyingKey::from_bytes(member).context("governance membership contains invalid Ed25519 key")?;
    }
    Ok(())
}
