//! HotStuff-2 status reports and leader reconciliation tests.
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
    fn leader_must_justify_the_highest_lock_in_the_status_certificate() {
        let (set, keys) = fixture();
        let genesis = qc(&set, &keys, 0, [1; 32]);
        let highest = qc(&set, &keys, 1, [7; 32]);
        let certificate = status(&set, &keys, 2, Some(highest.clone()));
        let dir = tempdir().unwrap();
        let path = dir.path().join("validator.wal");
        let mut wal = crate::ConsensusWal::open(&path).unwrap();
        let mut core = HotStuff2Core::new(0, set.clone(), LockState::default()).unwrap();

        let unsafe_proposal = proposal(&set, &keys, 2, [8; 32], qc(&set, &keys, 1, [8; 32]));
        assert_eq!(
            core.vote_prepare_with_status(&unsafe_proposal, &certificate, &keys[0], &mut wal, |_| true, |_, _, _| true),
            Err(ConsensusError::UnsafeProposal)
        );

        let safe_proposal = proposal(&set, &keys, 2, [7; 32], highest);
        let vote = core.vote_prepare_with_status(&safe_proposal, &certificate, &keys[0], &mut wal, |_| true, |_, _, _| true).unwrap();
        set.verify_vote(&vote).unwrap();
        let _ = genesis;
    }
}
