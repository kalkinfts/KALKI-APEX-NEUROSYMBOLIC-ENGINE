//! Authenticated timeout-certificate view advancement.
//!
//! This is the bounded pacemaker primitive. The full HotStuff-2 epoch-view
//! synchronization protocol (t+1-view epochs and responsive double-certificate
//! fast path) is not yet implemented by this module.
use crate::{ConsensusError, ConsensusWal, EpochSyncCertificate, TimeoutCertificate, ValidatorSet, WalRecord};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pacemaker {
    current_view: u64,
    base_timeout_ms: u64,
    max_timeout_ms: u64,
}

impl Pacemaker {
    pub fn new(current_view: u64, base_timeout_ms: u64, max_timeout_ms: u64) -> Result<Self, ConsensusError> {
        if current_view == 0 || base_timeout_ms == 0 || max_timeout_ms < base_timeout_ms {
            return Err(ConsensusError::InvalidProposal);
        }
        Ok(Self { current_view, base_timeout_ms, max_timeout_ms })
    }

    pub fn current_view(&self) -> u64 { self.current_view }

    pub fn timeout_for_view(&self, view: u64) -> u64 {
        let exponent = view.saturating_sub(1).min(63) as u32;
        self.base_timeout_ms.saturating_mul(1_u64.checked_shl(exponent).unwrap_or(u64::MAX))
            .min(self.max_timeout_ms)
    }

    /// Advances only on an authenticated HotStuff-2 epoch synchronization
    /// certificate. The certificate is fsynced before the local view changes.
    pub fn advance_epoch(
        &mut self,
        certificate: &EpochSyncCertificate,
        validators: &ValidatorSet,
        wal: &mut ConsensusWal,
    ) -> Result<(), ConsensusError> {
        certificate.verify(validators)?;
        if certificate.target_view <= self.current_view {
            return Ok(());
        }
        wal.append(&WalRecord::EpochSynchronized(certificate.clone()))
            .map_err(|e| ConsensusError::Wal(e.to_string()))?;
        self.current_view = certificate.target_view;
        Ok(())
    }

    pub fn advance(
        &mut self,
        certificate: &TimeoutCertificate,
        validators: &ValidatorSet,
        wal: &mut ConsensusWal,
    ) -> Result<(), ConsensusError> {
        certificate.verify(validators)?;
        if certificate.target_view <= self.current_view { return Ok(()); }
        wal.append(&WalRecord::ViewAdvanced(certificate.clone()))
            .map_err(|e| ConsensusError::Wal(e.to_string()))?;
        self.current_view = certificate.target_view;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collectors::{EpochSyncCollector, TimeoutCollector};
    use crate::{EpochWish, HotStuff2Core, LockState, TimeoutVote};
    use ed25519_dalek::SigningKey;
    use std::{collections::BTreeMap, fs};
    use tempfile::tempdir;

    #[test]
    fn timeout_certificate_requires_quorum_and_advances_monotonically() {
        let keys: Vec<_> = (1..=4).map(|i| SigningKey::from_bytes(&[i; 32])).collect();
        let members = keys.iter().enumerate().map(|(i,k)| (i as u32,k.verifying_key().to_bytes())).collect::<BTreeMap<_,_>>();
        let validators = ValidatorSet::new([42;32],1,members).unwrap();
        let tc = TimeoutCertificate { chain_id:validators.chain_id, validator_set_hash:validators.validator_set_hash(), epoch:1,target_view:2,votes:keys.iter().take(3).enumerate().map(|(i,k)| TimeoutVote::sign(&validators,2,i as u32,k)).collect() };
        let dir = tempdir().unwrap();
        let path = dir.path().join("pacemaker.wal");
        let mut wal = ConsensusWal::open(&path).unwrap();
        let mut pm = Pacemaker::new(1,100,10_000).unwrap();
        pm.advance(&tc,&validators,&mut wal).unwrap();
        assert_eq!(pm.current_view(),2);
        assert_eq!(pm.timeout_for_view(2),200);
        drop(wal);
        assert!(!fs::read(path).unwrap().is_empty());
    }
    #[test]
    fn epoch_wish_collection_advances_core_and_pacemaker_after_wal() {
        let keys: Vec<_> = (1..=4).map(|i| SigningKey::from_bytes(&[i; 32])).collect();
        let members = keys.iter().enumerate().map(|(i, k)| (i as u32, k.verifying_key().to_bytes())).collect::<BTreeMap<_, _>>();
        let validators = ValidatorSet::new([42; 32], 1, members).unwrap();
        let mut core = HotStuff2Core::new(0, validators.clone(), LockState::default()).unwrap();
        let mut pacemaker = Pacemaker::new(1, 100, 10_000).unwrap();
        let mut collector = pacemaker.begin_epoch_sync(&core, 2).unwrap();
        let dir = tempdir().unwrap();
        let path = dir.path().join("epoch-sync.wal");
        let mut wal = ConsensusWal::open(&path).unwrap();

        for id in 0..2 {
            let wish = EpochWish::sign(&validators, 2, id, &keys[id as usize]);
            assert!(pacemaker.collect_epoch_wish(&mut collector, wish, &mut core, &mut wal).unwrap().is_none());
        }
        let wish = EpochWish::sign(&validators, 2, 2, &keys[2]);
        let certificate = pacemaker.collect_epoch_wish(&mut collector, wish, &mut core, &mut wal).unwrap().unwrap();
        certificate.verify(&validators).unwrap();
        assert_eq!(pacemaker.current_view(), 2);
        assert_eq!(core.state.current_view, 2);
        let records = ConsensusWal::recover_records(&path).unwrap();
        assert!(matches!(records.as_slice(), [WalRecord::EpochSynchronized(_)]));
    }

    #[test]
    fn timeout_vote_collection_advances_core_and_pacemaker_after_wal() {
        let keys: Vec<_> = (1..=4).map(|i| SigningKey::from_bytes(&[i; 32])).collect();
        let members = keys.iter().enumerate().map(|(i, k)| (i as u32, k.verifying_key().to_bytes())).collect::<BTreeMap<_, _>>();
        let validators = ValidatorSet::new([42; 32], 1, members).unwrap();
        let mut core = HotStuff2Core::new(0, validators.clone(), LockState::default()).unwrap();
        let mut pacemaker = Pacemaker::new(1, 100, 10_000).unwrap();
        let mut collector = pacemaker.begin_timeout_collection(&core, 2).unwrap();
        let dir = tempdir().unwrap();
        let path = dir.path().join("timeout.wal");
        let mut wal = ConsensusWal::open(&path).unwrap();

        for id in 0..2 {
            let vote = TimeoutVote::sign(&validators, 2, id, &keys[id as usize]);
            assert!(pacemaker.collect_timeout_vote(&mut collector, vote, &mut core, &mut wal).unwrap().is_none());
        }
        let vote = TimeoutVote::sign(&validators, 2, 2, &keys[2]);
        let certificate = pacemaker.collect_timeout_vote(&mut collector, vote, &mut core, &mut wal).unwrap().unwrap();
        certificate.verify(&validators).unwrap();
        assert_eq!(pacemaker.current_view(), 2);
        assert_eq!(core.state.current_view, 2);
        let records = ConsensusWal::recover_records(&path).unwrap();
        assert!(matches!(records.as_slice(), [WalRecord::ViewAdvanced(_)]));
    }

    #[test]
    fn pacemaker_refuses_to_collect_when_its_view_differs_from_core() {
        let keys: Vec<_> = (1..=4).map(|i| SigningKey::from_bytes(&[i; 32])).collect();
        let members = keys.iter().enumerate().map(|(i, k)| (i as u32, k.verifying_key().to_bytes())).collect::<BTreeMap<_, _>>();
        let validators = ValidatorSet::new([42; 32], 1, members).unwrap();
        let state = LockState { current_view: 2, ..LockState::default() };
        let core = HotStuff2Core::new(0, validators, state).unwrap();
        let pacemaker = Pacemaker::new(1, 100, 10_000).unwrap();
        assert!(pacemaker.begin_epoch_sync(&core, 2).is_err());
    }

}
