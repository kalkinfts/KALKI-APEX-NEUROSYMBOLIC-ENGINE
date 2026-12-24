//! KALKI HotStuff-2 consensus primitives.
//!
//! This crate implements authenticated validator sets, phase-separated votes,
//! quorum-certificate verification, two-phase certificate validation and a
//! durable vote/lock WAL. It is a protocol kernel, not yet a complete
//! production HotStuff-2 deployment: the paper-specific epoch pacemaker,
//! distributed status-certificate collection, network reactor, application
//! executor, and FROST DKG/signing adapter remain separate integration gates.

mod wal;
pub mod pacemaker;
pub mod status;
pub mod collectors;

pub use wal::{ConsensusWal, WalRecord};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

pub const EPOCH_DST: u64 = 0x0110_1983;
const VOTE_DOMAIN: &[u8] = b"KALKI-HOTSTUFF2-VOTE-V1\0";
const QC_DOMAIN: &[u8] = b"KALKI-HOTSTUFF2-QC-V1\0";
const MAX_VALIDATORS: usize = 1024;
const MAX_VOTES_PER_CERTIFICATE: usize = 1024;
const MAX_PAYLOAD_BYTES: usize = 1_048_576;
const MAX_PROOF_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ConsensusError {
    #[error("invalid validator set")]
    InvalidValidatorSet,
    #[error("unknown validator")]
    UnknownValidator,
    #[error("invalid signature")]
    InvalidSignature,
    #[error("invalid quorum certificate")]
    InvalidCertificate,
    #[error("insufficient quorum")]
    InsufficientQuorum,
    #[error("duplicate validator vote")]
    DuplicateVote,
    #[error("wrong epoch or protocol domain")]
    WrongDomain,
    #[error("invalid proposal")]
    InvalidProposal,
    #[error("unsafe proposal relative to locked certificate")]
    UnsafeProposal,
    #[error("conflicting vote already persisted for this view")]
    DoubleVote,
    #[error("invalid phase transition")]
    InvalidPhase,
    #[error("resource limit exceeded")]
    ResourceLimit,
    #[error("WAL I/O error: {0}")]
    Wal(String),
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ValidatorSet {
    pub chain_id: [u8; 32],
    pub epoch: u64,
    pub members: BTreeMap<u32, [u8; 32]>,
}

impl ValidatorSet {
    pub fn new(chain_id: [u8; 32], epoch: u64, members: BTreeMap<u32, [u8; 32]>) -> Result<Self, ConsensusError> {
        let n = members.len();
        if chain_id == [0; 32] || epoch == 0 || !(4..=MAX_VALIDATORS).contains(&n) || !(n - 1).is_multiple_of(3) {
            return Err(ConsensusError::InvalidValidatorSet);
        }
        for key in members.values() {
            VerifyingKey::from_bytes(key).map_err(|_| ConsensusError::InvalidValidatorSet)?;
        }
        Ok(Self { chain_id, epoch, members })
    }

    pub fn validator_set_hash(&self) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(b"KALKI-HOTSTUFF2-VALIDATOR-SET-V1\\0");
        h.update(&self.chain_id);
        h.update(&self.epoch.to_be_bytes());
        for (id, key) in &self.members {
            h.update(&id.to_be_bytes());
            h.update(key);
        }
        *h.finalize().as_bytes()
    }

    pub fn f(&self) -> usize { (self.members.len() - 1) / 3 }
    pub fn quorum(&self) -> usize { 2 * self.f() + 1 }
    pub fn leader(&self, view: u64) -> u32 {
        let index = (view % self.members.len() as u64) as usize;
        *self.members.keys().nth(index).expect("non-empty validated validator set")
    }

    pub fn verify_vote(&self, vote: &Vote) -> Result<(), ConsensusError> {
        if vote.body.epoch_dst != EPOCH_DST || vote.body.epoch != self.epoch
            || vote.body.chain_id != self.chain_id || vote.body.validator_set_hash != self.validator_set_hash() {
            return Err(ConsensusError::WrongDomain);
        }
        let bytes = self.members.get(&vote.body.validator_id).ok_or(ConsensusError::UnknownValidator)?;
        let key = VerifyingKey::from_bytes(bytes).map_err(|_| ConsensusError::InvalidValidatorSet)?;
        let sig = Signature::from_slice(&vote.signature).map_err(|_| ConsensusError::InvalidSignature)?;
        let encoded = postcard::to_allocvec(&vote.body).map_err(|_| ConsensusError::InvalidSignature)?;
        let mut message = Vec::with_capacity(VOTE_DOMAIN.len() + encoded.len());
        message.extend_from_slice(VOTE_DOMAIN);
        message.extend_from_slice(&encoded);
        key.verify(&message, &sig).map_err(|_| ConsensusError::InvalidSignature)
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum VotePhase { Prepare, Vote2 }

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct VoteBody {
    pub epoch_dst: u64,
    pub chain_id: [u8; 32],
    pub validator_set_hash: [u8; 32],
    pub epoch: u64,
    pub view: u64,
    pub height: u64,
    pub phase: VotePhase,
    pub block_hash: [u8; 32],
    /// Prepare votes sign the block hash; Vote2 votes sign the prepare-QC digest.
    pub subject_hash: [u8; 32],
    pub validator_id: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Vote {
    pub body: VoteBody,
    pub signature: Vec<u8>,
}

impl Vote {
    pub fn sign(body: VoteBody, key: &SigningKey) -> Result<Self, ConsensusError> {
        let encoded = postcard::to_allocvec(&body).map_err(|_| ConsensusError::InvalidSignature)?;
        let mut message = Vec::with_capacity(VOTE_DOMAIN.len() + encoded.len());
        message.extend_from_slice(VOTE_DOMAIN);
        message.extend_from_slice(&encoded);
        Ok(Self { body, signature: key.sign(&message).to_bytes().to_vec() })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct QuorumCertificate {
    pub chain_id: [u8; 32],
    pub validator_set_hash: [u8; 32],
    pub epoch: u64,
    pub view: u64,
    pub height: u64,
    pub phase: VotePhase,
    pub block_hash: [u8; 32],
    pub subject_hash: [u8; 32],
    pub votes: Vec<Vote>,
}

impl QuorumCertificate {
    pub fn verify(&self, validators: &ValidatorSet) -> Result<(), ConsensusError> {
        if self.epoch != validators.epoch || self.chain_id != validators.chain_id
            || self.validator_set_hash != validators.validator_set_hash()
            || self.votes.len() > MAX_VOTES_PER_CERTIFICATE
            || (self.phase == VotePhase::Prepare && self.subject_hash != self.block_hash) {
            return Err(ConsensusError::InvalidCertificate);
        }
        if self.votes.len() < validators.quorum() { return Err(ConsensusError::InsufficientQuorum); }
        let mut seen = BTreeSet::new();
        let mut previous_id = None;
        for vote in &self.votes {
            if vote.body.chain_id != self.chain_id || vote.body.validator_set_hash != self.validator_set_hash
                || vote.body.epoch != self.epoch || vote.body.view != self.view
                || vote.body.height != self.height || vote.body.phase != self.phase
                || vote.body.block_hash != self.block_hash || vote.body.subject_hash != self.subject_hash {
                return Err(ConsensusError::InvalidCertificate);
            }
            if !seen.insert(vote.body.validator_id) { return Err(ConsensusError::DuplicateVote); }
            if previous_id.is_some_and(|previous| previous >= vote.body.validator_id) {
                return Err(ConsensusError::InvalidCertificate);
            }
            previous_id = Some(vote.body.validator_id);
            validators.verify_vote(vote)?;
        }
        if seen.len() < validators.quorum() { return Err(ConsensusError::InsufficientQuorum); }
        Ok(())
    }

    pub fn digest(&self) -> Result<[u8; 32], ConsensusError> {
        let bytes = postcard::to_allocvec(self).map_err(|_| ConsensusError::InvalidCertificate)?;
        let mut h = blake3::Hasher::new();
        h.update(QC_DOMAIN);
        h.update(&bytes);
        Ok(*h.finalize().as_bytes())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct StateTransitionProposal {
    pub proposer_id: u32,
    pub epoch_dst: u64,
    pub chain_id: [u8; 32],
    pub validator_set_hash: [u8; 32],
    pub epoch: u64,
    pub nonce: u64,
    pub view: u64,
    pub height: u64,
    pub parent_hash: [u8; 32],
    pub canonical_payload: Vec<u8>,
    pub zk_proof_receipt: Vec<u8>,
    pub public_inputs_hash: [u8; 32],
    pub timestamp_ms: u64,
    pub transition_version: u32,
    pub justify_qc: QuorumCertificate,
    pub high_double_certificate: Option<TwoPhaseCertificate>,
    pub signature: Vec<u8>,
}

impl StateTransitionProposal {
    pub fn block_hash(&self) -> Result<[u8; 32], ConsensusError> {
        if self.epoch_dst != EPOCH_DST || self.nonce == 0 || self.canonical_payload.len() > MAX_PAYLOAD_BYTES
            || self.zk_proof_receipt.len() > MAX_PROOF_BYTES || self.transition_version == 0 {
            return Err(ConsensusError::InvalidProposal);
        }
        let mut h = blake3::Hasher::new();
        h.update(b"KALKI-HOTSTUFF2-BLOCK-V1\0");
        h.update(&self.epoch_dst.to_be_bytes());
        h.update(&self.chain_id);
        h.update(&self.validator_set_hash);
        h.update(&self.epoch.to_be_bytes());
        h.update(&self.nonce.to_be_bytes());
        h.update(&self.view.to_be_bytes());
        h.update(&self.height.to_be_bytes());
        h.update(&self.parent_hash);
        h.update(&self.transition_version.to_be_bytes());
        h.update(&(self.canonical_payload.len() as u64).to_be_bytes());
        h.update(&self.canonical_payload);
        h.update(&(self.zk_proof_receipt.len() as u64).to_be_bytes());
        h.update(&self.zk_proof_receipt);
        h.update(&self.public_inputs_hash);
        h.update(&self.timestamp_ms.to_be_bytes());
        Ok(*h.finalize().as_bytes())
    }

    pub fn sign(&mut self, key: &SigningKey) -> Result<(), ConsensusError> {
        let hash = self.block_hash()?;
        let qc_digest = self.justify_qc.digest()?;
        let (double_prepare_digest, double_vote2_digest) = match &self.high_double_certificate {
            Some(certificate) => (certificate.prepare_qc.digest()?, certificate.vote2_qc.digest()?),
            None => ([0; 32], [0; 32]),
        };
        let mut message = b"KALKI-HOTSTUFF2-PROPOSAL-V1\\0".to_vec();
        message.extend_from_slice(&self.proposer_id.to_be_bytes());
        message.extend_from_slice(&self.view.to_be_bytes());
        message.extend_from_slice(&hash);
        message.extend_from_slice(&qc_digest);
        message.extend_from_slice(&double_prepare_digest);
        message.extend_from_slice(&double_vote2_digest);
        self.signature = key.sign(&message).to_bytes().to_vec();
        Ok(())
    }

    /// Caller-supplied canonical decoder and proof verifier are mandatory.
    /// This prevents a syntactically valid envelope from being mistaken for
    /// proof that its payload is canonical CBOR or its zkVM receipt is valid.
    pub fn validate_with(
        &self,
        validators: &ValidatorSet,
        canonical_payload_check: impl FnOnce(&[u8]) -> bool,
        zk_receipt_check: impl FnOnce(&[u8], &[u8; 32], &[u8; 32]) -> bool,
    ) -> Result<[u8; 32], ConsensusError> {
        if self.epoch != validators.epoch || self.epoch_dst != EPOCH_DST
            || self.chain_id != validators.chain_id || self.validator_set_hash != validators.validator_set_hash()
            || self.height == 0 || validators.leader(self.view) != self.proposer_id
            || !canonical_payload_check(&self.canonical_payload) {
            return Err(ConsensusError::InvalidProposal);
        }
        self.justify_qc.verify(validators)?;
        if self.justify_qc.block_hash != self.parent_hash
            || self.justify_qc.height.checked_add(1) != Some(self.height)
            || self.justify_qc.view >= self.view {
            return Err(ConsensusError::InvalidProposal);
        }
        if let Some(double_certificate) = &self.high_double_certificate {
            double_certificate.verify(validators)?;
            if double_certificate.prepare_qc.block_hash != self.parent_hash
                || double_certificate.prepare_qc.height.checked_add(1) != Some(self.height)
                || double_certificate.prepare_qc.view >= self.view {
                return Err(ConsensusError::InvalidCertificate);
            }
        }
        let hash = self.block_hash()?;
        let proposer_key_bytes = validators.members.get(&self.proposer_id).ok_or(ConsensusError::UnknownValidator)?;
        let proposer_key = VerifyingKey::from_bytes(proposer_key_bytes).map_err(|_| ConsensusError::InvalidValidatorSet)?;
        let signature = Signature::from_slice(&self.signature).map_err(|_| ConsensusError::InvalidSignature)?;
        let qc_digest = self.justify_qc.digest()?;
        let (double_prepare_digest, double_vote2_digest) = match &self.high_double_certificate {
            Some(certificate) => (certificate.prepare_qc.digest()?, certificate.vote2_qc.digest()?),
            None => ([0; 32], [0; 32]),
        };
        let mut message = b"KALKI-HOTSTUFF2-PROPOSAL-V1\\0".to_vec();
        message.extend_from_slice(&self.proposer_id.to_be_bytes());
        message.extend_from_slice(&self.view.to_be_bytes());
        message.extend_from_slice(&hash);
        message.extend_from_slice(&qc_digest);
        message.extend_from_slice(&double_prepare_digest);
        message.extend_from_slice(&double_vote2_digest);
        proposer_key.verify(&message, &signature).map_err(|_| ConsensusError::InvalidSignature)?;
        if !zk_receipt_check(&self.zk_proof_receipt, &self.public_inputs_hash, &hash) {
            return Err(ConsensusError::InvalidProposal);
        }
        Ok(hash)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TwoPhaseCertificate {
    pub prepare_qc: QuorumCertificate,
    pub vote2_qc: QuorumCertificate,
}

impl TwoPhaseCertificate {
    pub fn verify(&self, validators: &ValidatorSet) -> Result<(), ConsensusError> {
        self.prepare_qc.verify(validators)?;
        self.vote2_qc.verify(validators)?;
        let prepare_digest = self.prepare_qc.digest()?;
        if self.prepare_qc.phase != VotePhase::Prepare
            || self.vote2_qc.phase != VotePhase::Vote2
            || self.prepare_qc.epoch != self.vote2_qc.epoch
            || self.prepare_qc.view != self.vote2_qc.view
            || self.prepare_qc.height != self.vote2_qc.height
            || self.prepare_qc.block_hash != self.vote2_qc.block_hash
            || self.vote2_qc.subject_hash != prepare_digest {
            return Err(ConsensusError::InvalidCertificate);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TimeoutVote {
    pub chain_id: [u8; 32],
    pub validator_set_hash: [u8; 32],
    pub epoch: u64,
    pub target_view: u64,
    pub validator_id: u32,
    pub signature: Vec<u8>,
}

impl TimeoutVote {
    pub fn sign(validators: &ValidatorSet, target_view: u64, validator_id: u32, key: &SigningKey) -> Self {
        let message = timeout_message(validators.chain_id, validators.validator_set_hash(), validators.epoch, target_view);
        Self {
            chain_id: validators.chain_id, validator_set_hash: validators.validator_set_hash(),
            epoch: validators.epoch, target_view, validator_id,
            signature: key.sign(&message).to_bytes().to_vec()
        }
    }

    pub fn verify(&self, validators: &ValidatorSet) -> Result<(), ConsensusError> {
        if self.chain_id != validators.chain_id
            || self.validator_set_hash != validators.validator_set_hash()
            || self.epoch != validators.epoch
            || self.target_view == 0
            || !self.target_view.is_multiple_of((validators.f() + 1) as u64)
        {
            return Err(ConsensusError::WrongDomain);
        }
        let key_bytes = validators.members.get(&self.validator_id).ok_or(ConsensusError::UnknownValidator)?;
        let key = VerifyingKey::from_bytes(key_bytes).map_err(|_| ConsensusError::InvalidValidatorSet)?;
        let signature = Signature::from_slice(&self.signature).map_err(|_| ConsensusError::InvalidSignature)?;
        key.verify(&timeout_message(self.chain_id, self.validator_set_hash, self.epoch, self.target_view), &signature)
            .map_err(|_| ConsensusError::InvalidSignature)
    }
}

fn timeout_message(chain_id: [u8; 32], validator_set_hash: [u8; 32], epoch: u64, view: u64) -> Vec<u8> {
    let mut out = b"KALKI-HOTSTUFF2-TIMEOUT-V1\\0".to_vec();
    out.extend_from_slice(&EPOCH_DST.to_be_bytes());
    out.extend_from_slice(&chain_id);
    out.extend_from_slice(&validator_set_hash);
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(&view.to_be_bytes());
    out
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TimeoutCertificate {
    pub chain_id: [u8; 32],
    pub validator_set_hash: [u8; 32],
    pub epoch: u64,
    pub target_view: u64,
    pub votes: Vec<TimeoutVote>,
}

impl TimeoutCertificate {
    pub fn verify(&self, validators: &ValidatorSet) -> Result<(), ConsensusError> {
        if self.epoch != validators.epoch || self.chain_id != validators.chain_id
            || self.validator_set_hash != validators.validator_set_hash()
            || self.target_view == 0
            || !self.target_view.is_multiple_of((validators.f() + 1) as u64)
            || self.votes.len() > MAX_VOTES_PER_CERTIFICATE
        {
            return Err(ConsensusError::InvalidCertificate);
        }
        if self.votes.len() < validators.quorum() {
            return Err(ConsensusError::InsufficientQuorum);
        }
        let mut seen = BTreeSet::new();
        let mut previous_id = None;
        for vote in &self.votes {
            if vote.target_view != self.target_view
                || !seen.insert(vote.validator_id)
                || previous_id.is_some_and(|previous| previous >= vote.validator_id)
            {
                return Err(ConsensusError::InvalidCertificate);
            }
            previous_id = Some(vote.validator_id);
            vote.verify(validators)?;
        }
        Ok(())
    }
}


const EPOCH_WISH_DOMAIN: &[u8] = b"KALKI-HOTSTUFF2-EPOCH-WISH-V1\0";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct EpochWish {
    pub chain_id: [u8; 32],
    pub validator_set_hash: [u8; 32],
    pub epoch: u64,
    pub target_view: u64,
    pub validator_id: u32,
    pub signature: Vec<u8>,
}

impl EpochWish {
    pub fn sign(validators: &ValidatorSet, target_view: u64, validator_id: u32, key: &SigningKey) -> Self {
        let mut message = EPOCH_WISH_DOMAIN.to_vec();
        message.extend_from_slice(&EPOCH_DST.to_be_bytes());
        message.extend_from_slice(&validators.chain_id);
        message.extend_from_slice(&validators.validator_set_hash());
        message.extend_from_slice(&validators.epoch.to_be_bytes());
        message.extend_from_slice(&target_view.to_be_bytes());
        message.extend_from_slice(&validator_id.to_be_bytes());
        Self {
            chain_id: validators.chain_id,
            validator_set_hash: validators.validator_set_hash(),
            epoch: validators.epoch,
            target_view,
            validator_id,
            signature: key.sign(&message).to_bytes().to_vec(),
        }
    }

    pub fn verify(&self, validators: &ValidatorSet) -> Result<(), ConsensusError> {
        if self.chain_id != validators.chain_id
            || self.validator_set_hash != validators.validator_set_hash()
            || self.epoch != validators.epoch
            || self.target_view == 0
            || !self.target_view.is_multiple_of((validators.f() + 1) as u64)
        {
            return Err(ConsensusError::WrongDomain);
        }
        let key_bytes = validators.members.get(&self.validator_id).ok_or(ConsensusError::UnknownValidator)?;
        let key = VerifyingKey::from_bytes(key_bytes).map_err(|_| ConsensusError::InvalidValidatorSet)?;
        let mut message = EPOCH_WISH_DOMAIN.to_vec();
        message.extend_from_slice(&EPOCH_DST.to_be_bytes());
        message.extend_from_slice(&self.chain_id);
        message.extend_from_slice(&self.validator_set_hash);
        message.extend_from_slice(&self.epoch.to_be_bytes());
        message.extend_from_slice(&self.target_view.to_be_bytes());
        message.extend_from_slice(&self.validator_id.to_be_bytes());
        let signature = Signature::from_slice(&self.signature).map_err(|_| ConsensusError::InvalidSignature)?;
        key.verify(&message, &signature).map_err(|_| ConsensusError::InvalidSignature)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct EpochSyncCertificate {
    pub chain_id: [u8; 32],
    pub validator_set_hash: [u8; 32],
    pub epoch: u64,
    pub target_view: u64,
    pub wishes: Vec<EpochWish>,
}

impl EpochSyncCertificate {
    /// Verifies 2f+1 distinct signed wishes for an (f+1)-view epoch boundary.
    pub fn verify(&self, validators: &ValidatorSet) -> Result<(), ConsensusError> {
        if self.chain_id != validators.chain_id
            || self.validator_set_hash != validators.validator_set_hash()
            || self.epoch != validators.epoch
            || self.target_view == 0
            || !self.target_view.is_multiple_of((validators.f() + 1) as u64)
            || self.wishes.len() > MAX_VOTES_PER_CERTIFICATE
        {
            return Err(ConsensusError::InvalidCertificate);
        }
        if self.wishes.len() < validators.quorum() {
            return Err(ConsensusError::InsufficientQuorum);
        }
        let mut seen = BTreeSet::new();
        let mut previous_id = None;
        for wish in &self.wishes {
            if wish.target_view != self.target_view
                || !seen.insert(wish.validator_id)
                || previous_id.is_some_and(|previous| previous >= wish.validator_id)
            {
                return Err(ConsensusError::InvalidCertificate);
            }
            previous_id = Some(wish.validator_id);
            wish.verify(validators)?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct LockState {
    pub high_qc: Option<QuorumCertificate>,
    pub locked_qc: Option<QuorumCertificate>,
    pub current_view: u64,
    pub committed_height: u64,
    pub committed_hash: [u8; 32],
}

impl Default for LockState {
    fn default() -> Self {
        Self { high_qc: None, locked_qc: None, current_view: 1, committed_height: 0, committed_hash: [0; 32] }
    }
}

pub struct HotStuff2Core {
    pub validator_id: u32,
    pub validators: ValidatorSet,
    pub state: LockState,
    voted_prepare: BTreeMap<u64, [u8; 32]>,
    voted_vote2: BTreeMap<u64, [u8; 32]>,
}

impl HotStuff2Core {
    pub fn new(validator_id: u32, validators: ValidatorSet, state: LockState) -> Result<Self, ConsensusError> {
        if !validators.members.contains_key(&validator_id) {
            return Err(ConsensusError::UnknownValidator);
        }
        if state.current_view == 0 {
            return Err(ConsensusError::InvalidProposal);
        }
        if let Some(qc) = &state.high_qc {
            qc.verify(&validators)?;
            if qc.phase != VotePhase::Prepare {
                return Err(ConsensusError::InvalidPhase);
            }
        }
        if let Some(qc) = &state.locked_qc {
            qc.verify(&validators)?;
            if qc.phase != VotePhase::Prepare {
                return Err(ConsensusError::InvalidPhase);
            }
        }
        if let (Some(high), Some(locked)) = (&state.high_qc, &state.locked_qc) {
            if high.view < locked.view
                || (high.view == locked.view && high.block_hash != locked.block_hash)
            {
                return Err(ConsensusError::InvalidCertificate);
            }
        }
        Ok(Self {
            validator_id,
            validators,
            state,
            voted_prepare: BTreeMap::new(),
            voted_vote2: BTreeMap::new(),
        })
    }

    /// Rebuild safety-critical state from the authenticated, durable WAL prefix.
    /// Every QC and vote is re-verified; conflicting local votes fail closed.
    /// Rebuild safety-critical state from the authenticated durable WAL prefix.
    /// Application payload and zkVM checks are repeated for every committed decision.
    pub fn recover(
        validator_id: u32,
        validators: ValidatorSet,
        records: &[WalRecord],
        mut canonical_payload_check: impl FnMut(&[u8]) -> bool,
        mut zk_receipt_check: impl FnMut(&[u8], &[u8; 32], &[u8; 32]) -> bool,
    ) -> Result<Self, ConsensusError> {
        let mut core = Self::new(validator_id, validators, LockState::default())?;
        for record in records {
            match record {
                WalRecord::Vote(vote) => {
                    core.validators.verify_vote(vote)?;
                    if vote.body.validator_id != validator_id { continue; }
                    let votes = match vote.body.phase {
                        VotePhase::Prepare => &mut core.voted_prepare,
                        VotePhase::Vote2 => &mut core.voted_vote2,
                    };
                    if let Some(existing) = votes.insert(vote.body.view, vote.body.subject_hash) {
                        if existing != vote.body.subject_hash { return Err(ConsensusError::DoubleVote); }
                    }
                }
                WalRecord::Locked(qc) => {
                    qc.verify(&core.validators)?;
                    if core.state.locked_qc.as_ref().is_none_or(|old| qc.view >= old.view) {
                        core.state.locked_qc = Some(qc.clone());
                    }
                }
                WalRecord::HighQc(qc) => {
                    qc.verify(&core.validators)?;
                    if core.state.high_qc.as_ref().is_none_or(|old| qc.view > old.view) {
                        core.state.high_qc = Some(qc.clone());
                    }
                }
                WalRecord::ViewAdvanced(tc) => {
                    tc.verify(&core.validators)?;
                    if tc.target_view < core.state.current_view { return Err(ConsensusError::InvalidCertificate); }
                    core.state.current_view = tc.target_view;
                }
                WalRecord::EpochSynchronized(certificate) => {
                    certificate.verify(&core.validators)?;
                    if certificate.target_view < core.state.current_view {
                        return Err(ConsensusError::InvalidCertificate);
                    }
                    core.state.current_view = certificate.target_view;
                }
                WalRecord::Committed(proposal) => {
                    proposal.validate_with(
                        &core.validators,
                        |bytes| canonical_payload_check(bytes),
                        |receipt, inputs, block| zk_receipt_check(receipt, inputs, block),
                    )?;
                    let proof = proposal.high_double_certificate.as_ref().ok_or(ConsensusError::InvalidCertificate)?;
                    proof.verify(&core.validators)?;
                    let height = proof.prepare_qc.height;
                    if height <= core.state.committed_height {
                        if height == core.state.committed_height
                            && proof.prepare_qc.block_hash == core.state.committed_hash {
                            continue;
                        }
                        return Err(ConsensusError::InvalidCertificate);
                    }
                    if height != core.state.committed_height + 1
                        || proof.prepare_qc.block_hash != proposal.parent_hash {
                        return Err(ConsensusError::InvalidCertificate);
                    }
                    core.state.committed_height = height;
                    core.state.committed_hash = proof.prepare_qc.block_hash;
                    core.state.current_view = core.state.current_view.max(proposal.view);
                }
            }
        }
        Ok(core)
    }

    pub fn advance_view(
        &mut self,
        certificate: &TimeoutCertificate,
        wal: &mut ConsensusWal,
    ) -> Result<(), ConsensusError> {
        certificate.verify(&self.validators)?;
        if certificate.target_view <= self.state.current_view { return Ok(()); }
        wal.append(&WalRecord::ViewAdvanced(certificate.clone()))
            .map_err(|e| ConsensusError::Wal(e.to_string()))?;
        self.state.current_view = certificate.target_view;
        Ok(())
    }

    /// Persist an epoch synchronization certificate before advancing the
    /// consensus core's authoritative view.
    pub fn advance_epoch(
        &mut self,
        certificate: &EpochSyncCertificate,
        wal: &mut ConsensusWal,
    ) -> Result<(), ConsensusError> {
        certificate.verify(&self.validators)?;
        if certificate.target_view <= self.state.current_view {
            return Ok(());
        }
        wal.append(&WalRecord::EpochSynchronized(certificate.clone()))
            .map_err(|e| ConsensusError::Wal(e.to_string()))?;
        self.state.current_view = certificate.target_view;
        Ok(())
    }

    pub fn vote_prepare(
        &mut self,
        proposal: &StateTransitionProposal,
        key: &SigningKey,
        wal: &mut ConsensusWal,
        canonical_payload_check: impl FnOnce(&[u8]) -> bool,
        zk_receipt_check: impl FnOnce(&[u8], &[u8; 32], &[u8; 32]) -> bool,
    ) -> Result<Vote, ConsensusError> {
        if proposal.view != self.state.current_view
            || self.validators.leader(proposal.view) != proposal.proposer_id
            || self.validators.members.get(&self.validator_id) != Some(&key.verifying_key().to_bytes()) {
            return Err(ConsensusError::InvalidProposal);
        }
        let block_hash = proposal.validate_with(&self.validators, canonical_payload_check, zk_receipt_check)?;
        if let Some(locked) = &self.state.locked_qc {
            let safe = proposal.justify_qc.view >= locked.view
                && (proposal.parent_hash == locked.block_hash || proposal.justify_qc.view > locked.view);
            if !safe { return Err(ConsensusError::UnsafeProposal); }
        }
        if self.voted_prepare.contains_key(&proposal.view) {
            return Err(ConsensusError::DoubleVote);
        }
        let body = VoteBody {
            epoch_dst: EPOCH_DST, chain_id: self.validators.chain_id,
            validator_set_hash: self.validators.validator_set_hash(), epoch: proposal.epoch, view: proposal.view,
            height: proposal.height, phase: VotePhase::Prepare, block_hash,
            subject_hash: block_hash, validator_id: self.validator_id,
        };
        let vote = Vote::sign(body, key)?;
        wal.append(&WalRecord::Locked(proposal.justify_qc.clone())).map_err(|e| ConsensusError::Wal(e.to_string()))?;
        wal.append(&WalRecord::Vote(vote.clone())).map_err(|e| ConsensusError::Wal(e.to_string()))?;
        self.voted_prepare.insert(proposal.view, block_hash);
        self.state.locked_qc = Some(proposal.justify_qc.clone());
        Ok(vote)
    }

    pub fn vote2(
        &mut self,
        prepare_qc: &QuorumCertificate,
        key: &SigningKey,
        wal: &mut ConsensusWal,
    ) -> Result<Vote, ConsensusError> {
        prepare_qc.verify(&self.validators)?;
        if prepare_qc.phase != VotePhase::Prepare || prepare_qc.view != self.state.current_view
            || self.validators.members.get(&self.validator_id) != Some(&key.verifying_key().to_bytes()) {
            return Err(ConsensusError::InvalidPhase);
        }
        let qc_digest = prepare_qc.digest()?;
        if self.voted_vote2.contains_key(&prepare_qc.view) { return Err(ConsensusError::DoubleVote); }
        let body = VoteBody {
            epoch_dst: EPOCH_DST, chain_id: self.validators.chain_id,
            validator_set_hash: self.validators.validator_set_hash(), epoch: prepare_qc.epoch, view: prepare_qc.view,
            height: prepare_qc.height, phase: VotePhase::Vote2,
            block_hash: prepare_qc.block_hash, subject_hash: qc_digest,
            validator_id: self.validator_id,
        };
        let vote = Vote::sign(body, key)?;
        wal.append(&WalRecord::Locked(prepare_qc.clone())).map_err(|e| ConsensusError::Wal(e.to_string()))?;
        wal.append(&WalRecord::Vote(vote.clone())).map_err(|e| ConsensusError::Wal(e.to_string()))?;
        self.voted_vote2.insert(prepare_qc.view, qc_digest);
        self.state.locked_qc = Some(prepare_qc.clone());
        Ok(vote)
    }

    pub fn install_prepare_qc(&mut self, qc: QuorumCertificate, wal: &mut ConsensusWal) -> Result<(), ConsensusError> {
        qc.verify(&self.validators)?;
        if qc.phase != VotePhase::Prepare { return Err(ConsensusError::InvalidPhase); }
        if self.state.high_qc.as_ref().is_none_or(|old| qc.view > old.view) {
            wal.append(&WalRecord::HighQc(qc.clone())).map_err(|e| ConsensusError::Wal(e.to_string()))?;
            self.state.high_qc = Some(qc);
        }
        Ok(())
    }

    /// Commit a parent only when a valid two-phase certificate is carried
    /// by a signed proposal in a later view. A bare certificate is not enough.
    pub fn commit_parent_from_proposal(
        &mut self,
        proposal: &StateTransitionProposal,
        wal: &mut ConsensusWal,
        canonical_payload_check: impl FnOnce(&[u8]) -> bool,
        zk_receipt_check: impl FnOnce(&[u8], &[u8; 32], &[u8; 32]) -> bool,
    ) -> Result<(), ConsensusError> {
        proposal.validate_with(&self.validators, canonical_payload_check, zk_receipt_check)?;
        let proof = proposal.high_double_certificate.as_ref().ok_or(ConsensusError::InvalidCertificate)?;
        proof.verify(&self.validators)?;
        let height = proof.prepare_qc.height;
        if height <= self.state.committed_height { return Ok(()); }
        if height != self.state.committed_height + 1 || proof.prepare_qc.block_hash != proposal.parent_hash {
            return Err(ConsensusError::InvalidCertificate);
        }
        wal.append(&WalRecord::Committed(Box::new(proposal.clone())))
            .map_err(|e| ConsensusError::Wal(e.to_string()))?;
        self.state.committed_height = height;
        self.state.committed_hash = proof.prepare_qc.block_hash;
        self.state.current_view = self.state.current_view.max(proposal.view);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use std::collections::BTreeMap;
    use tempfile::tempdir;

    fn validators() -> (ValidatorSet, Vec<SigningKey>) {
        let keys: Vec<_> = (1..=4).map(|i| SigningKey::from_bytes(&[i; 32])).collect();
        let members = keys.iter().enumerate().map(|(i, k)| (i as u32, k.verifying_key().to_bytes())).collect::<BTreeMap<_, _>>();
        (ValidatorSet::new([42; 32], 1, members).unwrap(), keys)
    }

    fn qc(set: &ValidatorSet, keys: &[SigningKey], view: u64, height: u64, phase: VotePhase, block: [u8;32], subject: [u8;32]) -> QuorumCertificate {
        let votes = keys.iter().take(set.quorum()).enumerate().map(|(id,key)| Vote::sign(VoteBody {
            epoch_dst:EPOCH_DST, chain_id:set.chain_id, validator_set_hash:set.validator_set_hash(), epoch:set.epoch, view, height, phase, block_hash:block, subject_hash:subject, validator_id:id as u32
        }, key).unwrap()).collect();
        QuorumCertificate { chain_id:set.chain_id, validator_set_hash:set.validator_set_hash(), epoch:set.epoch, view, height, phase, block_hash:block, subject_hash:subject, votes }
    }

    #[test]
    fn quorum_is_two_f_plus_one_and_rejects_duplicate_signers() {
        let (set, keys) = validators();
        assert_eq!((set.f(), set.quorum()), (1, 3));
        let good = qc(&set, &keys, 1, 1, VotePhase::Prepare, [9;32], [9;32]);
        good.verify(&set).unwrap();
        let mut bad = good.clone();
        bad.votes[2] = bad.votes[0].clone();
        assert_eq!(bad.verify(&set), Err(ConsensusError::DuplicateVote));
    }

    #[test]
    fn certificate_rejects_wrong_domain_and_tampered_vote() {
        let (set, keys) = validators();
        let mut bad = qc(&set, &keys, 1, 1, VotePhase::Prepare, [9;32], [9;32]);
        bad.votes[0].body.epoch_dst ^= 1;
        assert!(bad.verify(&set).is_err());
        let mut bad = qc(&set, &keys, 1, 1, VotePhase::Prepare, [9;32], [9;32]);
        bad.votes[0].signature[0] ^= 1;
        assert_eq!(bad.verify(&set), Err(ConsensusError::InvalidSignature));
    }

    #[test]
    fn two_phase_certificate_binds_vote2_to_prepare_qc() {
        let (set, keys) = validators();
        let prepare = qc(&set, &keys, 1, 1, VotePhase::Prepare, [9;32], [9;32]);
        let second = qc(&set, &keys, 1, 1, VotePhase::Vote2, [9;32], prepare.digest().unwrap());
        TwoPhaseCertificate { prepare_qc:prepare, vote2_qc:second }.verify(&set).unwrap();
    }

    #[test]
    fn minority_partition_cannot_form_a_quorum_certificate() {
        let (set, keys) = validators();
        let mut partial = qc(&set, &keys[..2], 1, 1, VotePhase::Prepare, [9;32], [9;32]);
        assert_eq!(partial.votes.len(), 2);
        assert_eq!(partial.verify(&set), Err(ConsensusError::InsufficientQuorum));
        partial.votes.push(Vote::sign(VoteBody {
            epoch_dst:EPOCH_DST, chain_id:set.chain_id, validator_set_hash:set.validator_set_hash(), epoch:1, view:1, height:1, phase:VotePhase::Prepare,
            block_hash:[9;32], subject_hash:[9;32], validator_id:2
        }, &keys[2]).unwrap());
        partial.verify(&set).unwrap();
    }

    #[test]
    fn honest_replicas_refuse_conflicting_proposal_after_durable_vote() {
        let (set, keys) = validators();
        let genesis = qc(&set, &keys, 0, 0, VotePhase::Prepare, [1;32], [1;32]);
        let make_proposal = |payload: u8| {
            let mut proposal = StateTransitionProposal {
                proposer_id:set.leader(1), epoch_dst:EPOCH_DST, chain_id:set.chain_id, validator_set_hash:set.validator_set_hash(), epoch:1, nonce:1, view:1, height:1,
                parent_hash:[1;32], canonical_payload:vec![payload], zk_proof_receipt:vec![4],
                public_inputs_hash:[5;32], timestamp_ms:10, transition_version:1,
                justify_qc:genesis.clone(), high_double_certificate:None, signature:Vec::new()
            };
            proposal.sign(&keys[1]).unwrap();
            proposal
        };
        let first = make_proposal(10);
        let conflicting = make_proposal(11);
        let dir = tempdir().unwrap();
        let mut votes = Vec::new();
        for validator_id in 1_u32..=3 {
            let path = dir.path().join(format!("validator-{validator_id}.wal"));
            let mut wal = ConsensusWal::open(path).unwrap();
            let mut core = HotStuff2Core::new(validator_id, set.clone(), LockState::default()).unwrap();
            let vote = core.vote_prepare(&first, &keys[validator_id as usize], &mut wal, |_| true, |_,_,_| true).unwrap();
            assert_eq!(core.vote_prepare(&conflicting, &keys[validator_id as usize], &mut wal, |_| true, |_,_,_| true), Err(ConsensusError::DoubleVote));
            votes.push(vote);
        }
        let certificate = QuorumCertificate {
            chain_id:set.chain_id, validator_set_hash:set.validator_set_hash(), epoch:1, view:1, height:1, phase:VotePhase::Prepare,
            block_hash:first.block_hash().unwrap(), subject_hash:first.block_hash().unwrap(), votes
        };
        certificate.verify(&set).unwrap();
    }

    #[test]
    fn signed_proposal_rejects_payload_mutation() {
        let (set, keys) = validators();
        let genesis = qc(&set, &keys, 0, 0, VotePhase::Prepare, [1;32], [1;32]);
        let mut proposal = StateTransitionProposal {
            proposer_id:set.leader(1), epoch_dst:EPOCH_DST, chain_id:set.chain_id, validator_set_hash:set.validator_set_hash(), epoch:1, nonce:1, view:1, height:1,
            parent_hash:[1;32], canonical_payload:vec![1], zk_proof_receipt:vec![2],
            public_inputs_hash:[3;32], timestamp_ms:4, transition_version:1,
            justify_qc:genesis, high_double_certificate:None, signature:Vec::new()
        };
        proposal.sign(&keys[1]).unwrap();
        proposal.canonical_payload[0] ^= 1;
        assert_eq!(proposal.validate_with(&set, |_| true, |_,_,_| true), Err(ConsensusError::InvalidSignature));
        let mut replay = proposal.clone();
        replay.chain_id = [99; 32];
        assert_eq!(replay.validate_with(&set, |_| true, |_,_,_| true), Err(ConsensusError::InvalidProposal));
    }

    #[test]
    fn vote_persists_lock_before_signature_and_recovers_no_double_vote() {
        let (set, keys) = validators();
        let genesis = qc(&set, &keys, 0, 0, VotePhase::Prepare, [1;32], [1;32]);
        let mut proposal = StateTransitionProposal {
            proposer_id: set.leader(1), epoch_dst:EPOCH_DST, chain_id:set.chain_id, validator_set_hash:set.validator_set_hash(), epoch:1, nonce:1, view:1, height:1,
            parent_hash:[1;32], canonical_payload:vec![1,2,3], zk_proof_receipt:vec![4],
            public_inputs_hash:[5;32], timestamp_ms:10, transition_version:1,
            justify_qc:genesis, high_double_certificate:None, signature:Vec::new()
        };
        proposal.sign(&keys[1]).unwrap();
        let dir = tempdir().unwrap();
        let path = dir.path().join("node.wal");
        let mut wal = ConsensusWal::open(&path).unwrap();
        let mut core = HotStuff2Core::new(0, set.clone(), LockState::default()).unwrap();
        let vote = core.vote_prepare(&proposal, &keys[0], &mut wal, |_| true, |_,_,_| true).unwrap();
        set.verify_vote(&vote).unwrap();
        let records = ConsensusWal::recover_records(&path).unwrap();
        assert!(matches!(records.first(), Some(WalRecord::Locked(_))));
        let mut recovered = HotStuff2Core::recover(0, set, &records, |_| true, |_,_,_| true).unwrap();
        assert_eq!(recovered.state.locked_qc.as_ref().unwrap().block_hash, [1;32]);
        assert_eq!(recovered.vote_prepare(&proposal, &keys[0], &mut wal, |_| true, |_,_,_| true), Err(ConsensusError::DoubleVote));
    }

    #[test]
    fn vote_is_durable_before_method_returns() {
        let (set, keys) = validators();
        let dir = tempdir().unwrap();
        let mut wal = ConsensusWal::open(dir.path().join("consensus.wal")).unwrap();
        let vote = Vote::sign(VoteBody {
            epoch_dst:EPOCH_DST, chain_id:set.chain_id, validator_set_hash:set.validator_set_hash(), epoch:1, view:1, height:1, phase:VotePhase::Prepare,
            block_hash:[7;32], subject_hash:[7;32], validator_id:0
        }, &keys[0]).unwrap();
        wal.append(&WalRecord::Vote(vote.clone())).unwrap();
        let recovered = ConsensusWal::recover_records(dir.path().join("consensus.wal")).unwrap();
        assert_eq!(recovered, vec![WalRecord::Vote(vote)]);
        assert_eq!(set.quorum(), 3);
    }
}


#[cfg(test)]
mod epoch_sync_tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use std::collections::BTreeMap;
    use tempfile::tempdir;

    fn fixture() -> (ValidatorSet, Vec<SigningKey>) {
        let keys: Vec<_> = (1..=4).map(|i| SigningKey::from_bytes(&[i; 32])).collect();
        let members = keys.iter().enumerate()
            .map(|(i, key)| (i as u32, key.verifying_key().to_bytes()))
            .collect::<BTreeMap<_, _>>();
        (ValidatorSet::new([42; 32], 1, members).unwrap(), keys)
    }

    fn certificate(set: &ValidatorSet, keys: &[SigningKey], target_view: u64) -> EpochSyncCertificate {
        let wishes = keys.iter().take(set.quorum()).enumerate()
            .map(|(id, key)| EpochWish::sign(set, target_view, id as u32, key))
            .collect();
        EpochSyncCertificate {
            chain_id: set.chain_id,
            validator_set_hash: set.validator_set_hash(),
            epoch: set.epoch,
            target_view,
            wishes,
        }
    }

    #[test]
    fn epoch_sync_requires_quorum_at_the_f_plus_one_boundary() {
        let (set, keys) = fixture();
        let certificate = certificate(&set, &keys, 2); // f=1, epoch length f+1=2
        assert_eq!(certificate.verify(&set), Ok(()));
    }

    #[test]
    fn epoch_sync_rejects_tampered_wish_and_insufficient_quorum() {
        let (set, keys) = fixture();
        let mut tampered = certificate(&set, &keys, 2);
        tampered.wishes[0].signature[0] ^= 1;
        assert_eq!(tampered.verify(&set), Err(ConsensusError::InvalidSignature));

        let mut minority = certificate(&set, &keys, 2);
        minority.wishes.pop();
        assert_eq!(minority.verify(&set), Err(ConsensusError::InsufficientQuorum));
    }

    #[test]
    fn epoch_sync_rejects_non_boundary_and_duplicate_wishes() {
        let (set, keys) = fixture();
        let non_boundary = certificate(&set, &keys, 3);
        assert_eq!(non_boundary.verify(&set), Err(ConsensusError::InvalidCertificate));

        let mut duplicate = certificate(&set, &keys, 4);
        duplicate.wishes[2] = duplicate.wishes[0].clone();
        assert_eq!(duplicate.verify(&set), Err(ConsensusError::InvalidCertificate));
    }

    #[test]
    fn epoch_sync_is_durable_before_pacemaker_advances() {
        let (set, keys) = fixture();
        let mut core = HotStuff2Core::new(0, set.clone(), LockState::default()).unwrap();
        let dir = tempdir().unwrap();
        let path = dir.path().join("epoch-sync.wal");
        let mut wal = ConsensusWal::open(&path).unwrap();
        let mut pacemaker = pacemaker::Pacemaker::new(1, 100, 10_000).unwrap();
        let mut collector = pacemaker.begin_epoch_sync(&core, 2).unwrap();
        for (id, key) in keys.iter().take(set.quorum()).enumerate() {
            let wish = EpochWish::sign(&set, 2, id as u32, key);
            let result = pacemaker.collect_epoch_wish(&mut collector, wish, &mut core, &mut wal).unwrap();
            if id + 1 < set.quorum() { assert!(result.is_none()); } else { assert!(result.is_some()); }
        }
        assert_eq!(pacemaker.current_view(), 2);
        assert_eq!(core.state.current_view, 2);
        let records = ConsensusWal::recover_records(&path).unwrap();
        assert!(matches!(records.as_slice(), [WalRecord::EpochSynchronized(_)]));
        let recovered = HotStuff2Core::recover(0, set, &records, |_| true, |_, _, _| true).unwrap();
        assert_eq!(recovered.state.current_view, 2);
    }
}
