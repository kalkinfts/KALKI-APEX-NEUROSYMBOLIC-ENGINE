//! Bounded, deterministic quorum collectors for the HotStuff-2 pacemaker.
use crate::{
    ConsensusError, EpochSyncCertificate, EpochWish, TimeoutCertificate, TimeoutVote, ValidatorSet,
};
use std::collections::BTreeMap;

fn validate_target(validators: &ValidatorSet, target_view: u64) -> Result<(), ConsensusError> {
    if target_view == 0 || !target_view.is_multiple_of((validators.f() + 1) as u64) {
        return Err(ConsensusError::InvalidCertificate);
    }
    Ok(())
}

#[derive(Clone, Debug)]
pub struct EpochSyncCollector {
    chain_id: [u8; 32],
    validator_set_hash: [u8; 32],
    epoch: u64,
    target_view: u64,
    quorum: usize,
    wishes: BTreeMap<u32, EpochWish>,
}

impl EpochSyncCollector {
    pub fn new(validators: &ValidatorSet, target_view: u64) -> Result<Self, ConsensusError> {
        validate_target(validators, target_view)?;
        Ok(Self {
            chain_id: validators.chain_id,
            validator_set_hash: validators.validator_set_hash(),
            epoch: validators.epoch,
            target_view,
            quorum: validators.quorum(),
            wishes: BTreeMap::new(),
        })
    }

    pub fn add_wish(
        &mut self,
        wish: EpochWish,
        validators: &ValidatorSet,
    ) -> Result<Option<EpochSyncCertificate>, ConsensusError> {
        if self.chain_id != validators.chain_id
            || self.validator_set_hash != validators.validator_set_hash()
            || self.epoch != validators.epoch
            || wish.target_view != self.target_view
        {
            return Err(ConsensusError::WrongDomain);
        }
        wish.verify(validators)?;
        if self.wishes.contains_key(&wish.validator_id) {
            return Err(ConsensusError::InvalidCertificate);
        }
        if self.wishes.len() >= self.quorum {
            return Ok(None);
        }
        self.wishes.insert(wish.validator_id, wish);
        if self.wishes.len() != self.quorum {
            return Ok(None);
        }
        let certificate = EpochSyncCertificate {
            chain_id: self.chain_id,
            validator_set_hash: self.validator_set_hash,
            epoch: self.epoch,
            target_view: self.target_view,
            wishes: self.wishes.values().cloned().collect(),
        };
        certificate.verify(validators)?;
        Ok(Some(certificate))
    }

    pub fn collected(&self) -> usize {
        self.wishes.len()
    }

    pub fn target_view(&self) -> u64 {
        self.target_view
    }

    /// Rebuild the quorum certificate after a transient WAL failure without
    /// requiring the same validator messages to be submitted again.
    pub fn certificate(&self, validators: &ValidatorSet) -> Result<Option<EpochSyncCertificate>, ConsensusError> {
        if self.wishes.len() < self.quorum {
            return Ok(None);
        }
        let certificate = EpochSyncCertificate {
            chain_id: self.chain_id,
            validator_set_hash: self.validator_set_hash,
            epoch: self.epoch,
            target_view: self.target_view,
            wishes: self.wishes.values().cloned().collect(),
        };
        certificate.verify(validators)?;
        Ok(Some(certificate))
    }
}

#[derive(Clone, Debug)]
pub struct TimeoutCollector {
    chain_id: [u8; 32],
    validator_set_hash: [u8; 32],
    epoch: u64,
    target_view: u64,
    quorum: usize,
    votes: BTreeMap<u32, TimeoutVote>,
}

impl TimeoutCollector {
    pub fn new(validators: &ValidatorSet, target_view: u64) -> Result<Self, ConsensusError> {
        validate_target(validators, target_view)?;
        Ok(Self {
            chain_id: validators.chain_id,
            validator_set_hash: validators.validator_set_hash(),
            epoch: validators.epoch,
            target_view,
            quorum: validators.quorum(),
            votes: BTreeMap::new(),
        })
    }

    pub fn add_vote(
        &mut self,
        vote: TimeoutVote,
        validators: &ValidatorSet,
    ) -> Result<Option<TimeoutCertificate>, ConsensusError> {
        if self.chain_id != validators.chain_id
            || self.validator_set_hash != validators.validator_set_hash()
            || self.epoch != validators.epoch
            || vote.target_view != self.target_view
        {
            return Err(ConsensusError::WrongDomain);
        }
        vote.verify(validators)?;
        if self.votes.contains_key(&vote.validator_id) {
            return Err(ConsensusError::InvalidCertificate);
        }
        if self.votes.len() >= self.quorum {
            return Ok(None);
        }
        self.votes.insert(vote.validator_id, vote);
        if self.votes.len() != self.quorum {
            return Ok(None);
        }
        let certificate = TimeoutCertificate {
            chain_id: self.chain_id,
            validator_set_hash: self.validator_set_hash,
            epoch: self.epoch,
            target_view: self.target_view,
            votes: self.votes.values().cloned().collect(),
        };
        certificate.verify(validators)?;
        Ok(Some(certificate))
    }

    pub fn collected(&self) -> usize {
        self.votes.len()
    }

    pub fn target_view(&self) -> u64 {
        self.target_view
    }

    /// Rebuild the timeout certificate after a transient WAL failure.
    pub fn certificate(&self, validators: &ValidatorSet) -> Result<Option<TimeoutCertificate>, ConsensusError> {
        if self.votes.len() < self.quorum {
            return Ok(None);
        }
        let certificate = TimeoutCertificate {
            chain_id: self.chain_id,
            validator_set_hash: self.validator_set_hash,
            epoch: self.epoch,
            target_view: self.target_view,
            votes: self.votes.values().cloned().collect(),
        };
        certificate.verify(validators)?;
        Ok(Some(certificate))
    }
}

#[cfg(test)]
mod tests {
    use crate::collectors::{EpochSyncCollector, TimeoutCollector};
    use crate::{EpochWish, TimeoutVote, ValidatorSet};
    use ed25519_dalek::SigningKey;
    use std::collections::BTreeMap;

    fn fixture() -> (ValidatorSet, Vec<SigningKey>) {
        let keys: Vec<_> = (1..=4).map(|i| SigningKey::from_bytes(&[i; 32])).collect();
        let members = keys.iter().enumerate()
            .map(|(i, key)| (i as u32, key.verifying_key().to_bytes()))
            .collect::<BTreeMap<_, _>>();
        (ValidatorSet::new([42; 32], 1, members).unwrap(), keys)
    }

    #[test]
    fn epoch_collector_emits_sorted_certificate_only_at_quorum() {
        let (set, keys) = fixture();
        let mut collector = EpochSyncCollector::new(&set, 2).unwrap();
        for (id, key) in keys.iter().take(2).enumerate() {
            let wish = EpochWish::sign(&set, 2, id as u32, key);
            assert!(collector.add_wish(wish, &set).unwrap().is_none());
        }
        let wish = EpochWish::sign(&set, 2, 2, &keys[2]);
        let certificate = collector.add_wish(wish, &set).unwrap().unwrap();
        certificate.verify(&set).unwrap();
        assert_eq!(certificate.wishes.iter().map(|wish| wish.validator_id).collect::<Vec<_>>(), vec![0, 1, 2]);
    }

    #[test]
    fn timeout_collector_emits_sorted_certificate_only_at_quorum() {
        let (set, keys) = fixture();
        let mut collector = TimeoutCollector::new(&set, 2).unwrap();
        for (id, key) in keys.iter().take(2).enumerate() {
            let vote = TimeoutVote::sign(&set, 2, id as u32, key);
            assert!(collector.add_vote(vote, &set).unwrap().is_none());
        }
        let vote = TimeoutVote::sign(&set, 2, 2, &keys[2]);
        let certificate = collector.add_vote(vote, &set).unwrap().unwrap();
        certificate.verify(&set).unwrap();
        assert_eq!(certificate.votes.iter().map(|vote| vote.validator_id).collect::<Vec<_>>(), vec![0, 1, 2]);
    }

    #[test]
    fn collectors_reject_duplicate_tampered_and_wrong_view_messages() {
        let (set, keys) = fixture();
        let mut epoch = EpochSyncCollector::new(&set, 2).unwrap();
        let wish = EpochWish::sign(&set, 2, 0, &keys[0]);
        epoch.add_wish(wish.clone(), &set).unwrap();
        assert!(epoch.add_wish(wish, &set).is_err());
        let mut tampered = EpochWish::sign(&set, 2, 1, &keys[1]);
        tampered.signature[0] ^= 1;
        assert!(epoch.add_wish(tampered, &set).is_err());
        let wrong_view = EpochWish::sign(&set, 4, 2, &keys[2]);
        assert!(epoch.add_wish(wrong_view, &set).is_err());

        let mut timeout = TimeoutCollector::new(&set, 2).unwrap();
        let vote = TimeoutVote::sign(&set, 2, 0, &keys[0]);
        timeout.add_vote(vote.clone(), &set).unwrap();
        assert!(timeout.add_vote(vote, &set).is_err());
        let mut tampered_vote = TimeoutVote::sign(&set, 2, 1, &keys[1]);
        tampered_vote.signature[0] ^= 1;
        assert!(timeout.add_vote(tampered_vote, &set).is_err());
        let wrong_view_vote = TimeoutVote::sign(&set, 4, 2, &keys[2]);
        assert!(timeout.add_vote(wrong_view_vote, &set).is_err());
    }

    #[test]
    fn collectors_reject_non_epoch_boundary_targets() {
        let (set, _) = fixture();
        assert!(EpochSyncCollector::new(&set, 3).is_err());
        assert!(TimeoutCollector::new(&set, 3).is_err());
    }
}
