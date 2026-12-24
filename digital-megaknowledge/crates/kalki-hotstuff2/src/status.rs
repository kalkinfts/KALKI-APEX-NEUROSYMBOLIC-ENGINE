//! Authenticated HotStuff-2 status reports for safe view-change proposals.
use crate::{
    ConsensusError, HotStuff2Core, QuorumCertificate, StateTransitionProposal,
    ValidatorSet, Vote, ConsensusWal,
};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

const STATUS_DOMAIN: &[u8] = b"KALKI-HOTSTUFF2-STATUS-V1\0";

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct StatusReport {
    pub chain_id: [u8; 32],
    pub validator_set_hash: [u8; 32],
    pub epoch: u64,
    pub target_view: u64,
    pub validator_id: u32,
    /// The sender's durable lock when it entered target_view.
    pub locked_qc: Option<QuorumCertificate>,
    pub signature: Vec<u8>,
}

impl StatusReport {
    pub fn sign(
        validators: &ValidatorSet,
        target_view: u64,
        validator_id: u32,
        locked_qc: Option<QuorumCertificate>,
        key: &SigningKey,
    ) -> Result<Self, ConsensusError> {
        if target_view == 0
            || validators.members.get(&validator_id) != Some(&key.verifying_key().to_bytes())
        {
            return Err(ConsensusError::InvalidProposal);
        }
        validate_lock(validators, target_view, locked_qc.as_ref())?;
        let mut report = Self {
            chain_id: validators.chain_id,
            validator_set_hash: validators.validator_set_hash(),
            epoch: validators.epoch,
            target_view,
            validator_id,
            locked_qc,
            signature: Vec::new(),
        };
        report.signature = key.sign(&report.signing_message()?).to_bytes().to_vec();
        Ok(report)
    }

    fn signing_message(&self) -> Result<Vec<u8>, ConsensusError> {
        let lock_digest = self.locked_qc.as_ref().map(QuorumCertificate::digest).transpose()?;
        Ok(status_message(
            self.chain_id, self.validator_set_hash, self.epoch,
            self.target_view, self.validator_id, lock_digest,
        ))
    }

    fn verify(&self, validators: &ValidatorSet, target_view: u64) -> Result<(), ConsensusError> {
        if self.chain_id != validators.chain_id
            || self.validator_set_hash != validators.validator_set_hash()
            || self.epoch != validators.epoch
            || self.target_view != target_view
        {
            return Err(ConsensusError::WrongDomain);
        }
        validate_lock(validators, target_view, self.locked_qc.as_ref())?;
        let key_bytes = validators.members.get(&self.validator_id)
            .ok_or(ConsensusError::UnknownValidator)?;
        let key = VerifyingKey::from_bytes(key_bytes)
            .map_err(|_| ConsensusError::InvalidValidatorSet)?;
        let signature = Signature::from_slice(&self.signature)
            .map_err(|_| ConsensusError::InvalidSignature)?;
        key.verify(&self.signing_message()?, &signature)
            .map_err(|_| ConsensusError::InvalidSignature)
    }
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct StatusCertificate {
    pub chain_id: [u8; 32],
    pub validator_set_hash: [u8; 32],
    pub epoch: u64,
    pub target_view: u64,
    /// Canonically ordered by strictly increasing validator_id.
    pub reports: Vec<StatusReport>,
}

impl StatusCertificate {
    /// Verifies 2f+1 signed lock reports and returns the highest-ranked lock.
    /// Conflicting certificates at the same view are rejected rather than
    /// resolved by arrival order.
    pub fn highest_lock(
        &self,
        validators: &ValidatorSet,
    ) -> Result<Option<QuorumCertificate>, ConsensusError> {
        if self.chain_id != validators.chain_id
            || self.validator_set_hash != validators.validator_set_hash()
            || self.epoch != validators.epoch
            || self.target_view == 0
            || self.reports.len() > super::MAX_VOTES_PER_CERTIFICATE
        {
            return Err(ConsensusError::InvalidCertificate);
        }
        if self.reports.len() < validators.quorum() {
            return Err(ConsensusError::InsufficientQuorum);
        }

        let mut previous_id = None;
        let mut highest: Option<QuorumCertificate> = None;
        for report in &self.reports {
            if previous_id.is_some_and(|previous| previous >= report.validator_id) {
                return Err(ConsensusError::InvalidCertificate);
            }
            previous_id = Some(report.validator_id);
            report.verify(validators, self.target_view)?;
            if let Some(candidate) = &report.locked_qc {
                match &highest {
                    None => highest = Some(candidate.clone()),
                    Some(current) if candidate.view > current.view => highest = Some(candidate.clone()),
                    Some(current) if candidate.view == current.view
                        && (candidate.block_hash != current.block_hash
                            || candidate.height != current.height) =>
                    {
                        return Err(ConsensusError::InvalidCertificate);
                    }
                    _ => {}
                }
            }
        }
        Ok(highest)
    }
}

fn validate_lock(
    validators: &ValidatorSet,
    target_view: u64,
    locked_qc: Option<&QuorumCertificate>,
) -> Result<(), ConsensusError> {
    if let Some(qc) = locked_qc {
        qc.verify(validators)?;
        if qc.phase != crate::VotePhase::Prepare || qc.view >= target_view {
            return Err(ConsensusError::InvalidCertificate);
        }
    }
    Ok(())
}

fn status_message(
    chain_id: [u8; 32],
    validator_set_hash: [u8; 32],
    epoch: u64,
    target_view: u64,
    validator_id: u32,
    lock_digest: Option<[u8; 32]>,
) -> Vec<u8> {
    let mut message = STATUS_DOMAIN.to_vec();
    message.extend_from_slice(&crate::EPOCH_DST.to_be_bytes());
    message.extend_from_slice(&chain_id);
    message.extend_from_slice(&validator_set_hash);
    message.extend_from_slice(&epoch.to_be_bytes());
    message.extend_from_slice(&target_view.to_be_bytes());
    message.extend_from_slice(&validator_id.to_be_bytes());
    match lock_digest {
        Some(digest) => {
            message.push(1);
            message.extend_from_slice(&digest);
        }
        None => message.push(0),
    }
    message
}

impl HotStuff2Core {
    /// Build a signed report from this validator's recovered in-memory lock state.
    /// The caller cannot substitute an arbitrary lock certificate through this API.
    pub fn create_status_report(
        &self,
        target_view: u64,
        key: &SigningKey,
    ) -> Result<StatusReport, ConsensusError> {
        if target_view != self.state.current_view {
            return Err(ConsensusError::InvalidProposal);
        }
        StatusReport::sign(
            &self.validators,
            target_view,
            self.validator_id,
            self.state.locked_qc.clone(),
            key,
        )
    }

    /// Admit a view-change proposal only when it respects the highest lock
    /// proven by a 2f+1 status certificate for this exact target view.
    /// The ordinary local lock check and durable vote path remain mandatory.
    pub fn vote_prepare_with_status(
        &mut self,
        proposal: &StateTransitionProposal,
        status: &StatusCertificate,
        key: &SigningKey,
        wal: &mut ConsensusWal,
        canonical_payload_check: impl FnOnce(&[u8]) -> bool,
        zk_receipt_check: impl FnOnce(&[u8], &[u8; 32], &[u8; 32]) -> bool,
    ) -> Result<Vote, ConsensusError> {
        if status.target_view != proposal.view {
            return Err(ConsensusError::InvalidCertificate);
        }
        if let Some(highest_lock) = status.highest_lock(&self.validators)? {
            if proposal.justify_qc.view < highest_lock.view
                || (proposal.justify_qc.view == highest_lock.view
                    && (proposal.justify_qc.block_hash != highest_lock.block_hash
                        || proposal.justify_qc.height != highest_lock.height))
            {
                return Err(ConsensusError::UnsafeProposal);
            }
        }
        self.vote_prepare(
            proposal, key, wal, canonical_payload_check, zk_receipt_check,
        )
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        ConsensusError, HotStuff2Core, LockState, QuorumCertificate, StateTransitionProposal,
        ValidatorSet, Vote, VoteBody, VotePhase, EPOCH_DST,
    };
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

    fn qc(set: &ValidatorSet, keys: &[SigningKey], view: u64, block: [u8; 32]) -> QuorumCertificate {
        let votes = keys.iter().take(set.quorum()).enumerate().map(|(id, key)| {
            Vote::sign(VoteBody {
                epoch_dst: EPOCH_DST, chain_id: set.chain_id,
                validator_set_hash: set.validator_set_hash(), epoch: set.epoch,
                view, height: view, phase: VotePhase::Prepare,
                block_hash: block, subject_hash: block, validator_id: id as u32,
            }, key).unwrap()
        }).collect();
        QuorumCertificate {
            chain_id: set.chain_id, validator_set_hash: set.validator_set_hash(),
            epoch: set.epoch, view, height: view, phase: VotePhase::Prepare,
            block_hash: block, subject_hash: block, votes,
        }
    }

    fn report(set: &ValidatorSet, keys: &[SigningKey], id: u32, target_view: u64, lock: Option<QuorumCertificate>) -> crate::status::StatusReport {
        crate::status::StatusReport::sign(set, target_view, id, lock, &keys[id as usize]).unwrap()
    }

    fn status(set: &ValidatorSet, keys: &[SigningKey], target_view: u64, lock: Option<QuorumCertificate>) -> crate::status::StatusCertificate {
        crate::status::StatusCertificate {
            chain_id: set.chain_id, validator_set_hash: set.validator_set_hash(),
            epoch: set.epoch, target_view,
            reports: (0..set.quorum()).map(|id| report(set, keys, id as u32, target_view, lock.clone())).collect(),
        }
    }

    fn proposal(set: &ValidatorSet, keys: &[SigningKey], view: u64, parent: [u8; 32], justify: QuorumCertificate) -> StateTransitionProposal {
        let proposer = set.leader(view);
        let mut proposal = StateTransitionProposal {
            proposer_id: proposer, epoch_dst: EPOCH_DST, chain_id: set.chain_id,
            validator_set_hash: set.validator_set_hash(), epoch: set.epoch,
            nonce: view, view, height: justify.height + 1, parent_hash: parent,
            canonical_payload: vec![1], zk_proof_receipt: vec![2],
            public_inputs_hash: [3; 32], timestamp_ms: 4, transition_version: 1,
            justify_qc: justify, high_double_certificate: None, signature: Vec::new(),
        };
        proposal.sign(&keys[proposer as usize]).unwrap();
        proposal
    }

    #[test]
    fn status_certificate_requires_quorum_and_selects_the_highest_lock() {
        let (set, keys) = fixture();
        let low = qc(&set, &keys, 0, [1; 32]);
        let high = qc(&set, &keys, 1, [2; 32]);
        let reports = (0..3).map(|id| report(&set, &keys, id, 2, Some(if id == 0 { low.clone() } else { high.clone() }))).collect();
        let certificate = crate::status::StatusCertificate {
            chain_id: set.chain_id, validator_set_hash: set.validator_set_hash(),
            epoch: set.epoch, target_view: 2, reports,
        };
        assert_eq!(certificate.highest_lock(&set).unwrap().unwrap().block_hash, [2; 32]);
    }

    #[test]
    fn status_certificate_rejects_duplicate_or_tampered_reports() {
        let (set, keys) = fixture();
        let lock = qc(&set, &keys, 1, [2; 32]);
        let mut duplicate = status(&set, &keys, 2, Some(lock.clone()));
        duplicate.reports[2] = duplicate.reports[0].clone();
        assert_eq!(duplicate.highest_lock(&set), Err(ConsensusError::InvalidCertificate));

        let mut tampered = status(&set, &keys, 2, Some(lock));
        tampered.reports[0].signature[0] ^= 1;
        assert_eq!(tampered.highest_lock(&set), Err(ConsensusError::InvalidSignature));
    }

    #[test]
    fn core_constructor_rejects_unverified_initial_lock_and_high_qc() {
        let (set, keys) = fixture();
        let mut invalid_lock = qc(&set, &keys, 1, [7; 32]);
        invalid_lock.votes[0].signature[0] ^= 1;
        let lock_state = LockState {
            locked_qc: Some(invalid_lock),
            current_view: 2,
            ..LockState::default()
        };
        assert!(matches!(
            HotStuff2Core::new(0, set.clone(), lock_state),
            Err(ConsensusError::InvalidSignature)
        ));

        let mut invalid_high = qc(&set, &keys, 1, [8; 32]);
        invalid_high.votes[0].signature[0] ^= 1;
        let high_state = LockState {
            high_qc: Some(invalid_high),
            current_view: 2,
            ..LockState::default()
        };
        assert!(matches!(
            HotStuff2Core::new(0, set.clone(), high_state),
            Err(ConsensusError::InvalidSignature)
        ));

        let contradictory_state = LockState {
            high_qc: Some(qc(&set, &keys, 1, [1; 32])),
            locked_qc: Some(qc(&set, &keys, 1, [2; 32])),
            current_view: 2,
            ..LockState::default()
        };
        assert!(matches!(
            HotStuff2Core::new(0, set.clone(), contradictory_state),
            Err(ConsensusError::InvalidCertificate)
        ));

        let invalid_view = LockState { current_view: 0, ..LockState::default() };
        assert!(matches!(
            HotStuff2Core::new(0, set, invalid_view),
            Err(ConsensusError::InvalidProposal)
        ));
    }

    #[test]
    fn validator_status_report_is_derived_from_local_lock_state() {
        let (set, keys) = fixture();
        let lock = qc(&set, &keys, 1, [7; 32]);
        let dir = tempdir().unwrap();
        let path = dir.path().join("validator.wal");
        let mut wal = crate::ConsensusWal::open(&path).unwrap();
        wal.append(&crate::WalRecord::Locked(lock.clone())).unwrap();
        wal.append(&crate::WalRecord::ViewAdvanced(crate::TimeoutCertificate {
            chain_id: set.chain_id,
            validator_set_hash: set.validator_set_hash(),
            epoch: set.epoch,
            target_view: 2,
            votes: (0..set.quorum()).map(|id| crate::TimeoutVote::sign(&set, 2, id as u32, &keys[id])).collect(),
        })).unwrap();
        drop(wal);
        let records = crate::ConsensusWal::recover_records(&path).unwrap();
        let core = HotStuff2Core::recover(0, set, &records, |_| true, |_, _, _| true).unwrap();
        let report = core.create_status_report(2, &keys[0]).unwrap();
        assert_eq!(report.locked_qc, Some(lock));
        assert_eq!(core.create_status_report(3, &keys[0]), Err(ConsensusError::InvalidProposal));
        assert_eq!(core.create_status_report(2, &keys[1]), Err(ConsensusError::InvalidProposal));
    }

    #[test]
    fn leader_must_justify_the_highest_lock_in_the_status_certificate() {
        let (set, keys) = fixture();
        let highest = qc(&set, &keys, 1, [7; 32]);
        let certificate = status(&set, &keys, 2, Some(highest.clone()));
        let dir = tempdir().unwrap();
        let path = dir.path().join("validator.wal");
        let mut wal = crate::ConsensusWal::open(&path).unwrap();
        let state = LockState {
            current_view: 2,
            ..LockState::default()
        };
        let mut core = HotStuff2Core::new(0, set.clone(), state).unwrap();

        let unsafe_proposal = proposal(&set, &keys, 2, [8; 32], qc(&set, &keys, 1, [8; 32]));
        assert_eq!(
            core.vote_prepare_with_status(&unsafe_proposal, &certificate, &keys[0], &mut wal, |_| true, |_, _, _| true),
            Err(ConsensusError::UnsafeProposal)
        );

        let safe_proposal = proposal(&set, &keys, 2, [7; 32], highest);
        let vote = core.vote_prepare_with_status(&safe_proposal, &certificate, &keys[0], &mut wal, |_| true, |_, _, _| true).unwrap();
        set.verify_vote(&vote).unwrap();
    }
}
