//! Authenticated timeout-certificate view advancement.
//!
//! This is the bounded pacemaker primitive. The full HotStuff-2 epoch-view
//! synchronization protocol (t+1-view epochs and responsive double-certificate
//! fast path) is not yet implemented by this module.
use crate::collectors::{EpochSyncCollector, TimeoutCollector};
use crate::{
    ConsensusError, ConsensusWal, EpochSyncCertificate, EpochWish, HotStuff2Core,
    TimeoutCertificate, TimeoutVote, ValidatorSet, WalRecord,
};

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

    fn ensure_core_view(&self, core: &HotStuff2Core) -> Result<(), ConsensusError> {
        if self.current_view != core.state.current_view {
            return Err(ConsensusError::InvalidCertificate);
        }
        Ok(())
    }

    pub fn begin_epoch_sync(
        &self,
        core: &HotStuff2Core,
        target_view: u64,
    ) -> Result<EpochSyncCollector, ConsensusError> {
        self.ensure_core_view(core)?;
        if target_view <= self.current_view {
            return Err(ConsensusError::InvalidCertificate);
        }
        EpochSyncCollector::new(&core.validators, target_view)
    }

    pub fn begin_timeout_collection(
        &self,
        core: &HotStuff2Core,
        target_view: u64,
    ) -> Result<TimeoutCollector, ConsensusError> {
        self.ensure_core_view(core)?;
        if target_view <= self.current_view {
            return Err(ConsensusError::InvalidCertificate);
        }
        TimeoutCollector::new(&core.validators, target_view)
    }

    /// Collect an authenticated epoch wish. When quorum is reached, the
    /// certificate is fsynced into the core WAL before either view advances.
    pub fn collect_epoch_wish(
        &mut self,
        collector: &mut EpochSyncCollector,
        wish: EpochWish,
        core: &mut HotStuff2Core,
        wal: &mut ConsensusWal,
    ) -> Result<Option<EpochSyncCertificate>, ConsensusError> {
        self.ensure_core_view(core)?;
        if collector.target_view() <= self.current_view {
            return Err(ConsensusError::InvalidCertificate);
        }
        let certificate = collector.add_wish(wish, &core.validators)?;
        if let Some(certificate) = certificate {
            core.advance_epoch(&certificate, wal)?;
            self.current_view = core.state.current_view;
            Ok(Some(certificate))
        } else {
            Ok(None)
        }
    }

    /// Retry a completed epoch certificate after a transient WAL write error.
    pub fn advance_collected_epoch(
        &mut self,
        collector: &EpochSyncCollector,
        core: &mut HotStuff2Core,
        wal: &mut ConsensusWal,
    ) -> Result<bool, ConsensusError> {
        self.ensure_core_view(core)?;
        let Some(certificate) = collector.certificate(&core.validators)? else {
            return Ok(false);
        };
        core.advance_epoch(&certificate, wal)?;
        self.current_view = core.state.current_view;
        Ok(true)
    }

    pub fn collect_timeout_vote(
        &mut self,
        collector: &mut TimeoutCollector,
        vote: TimeoutVote,
        core: &mut HotStuff2Core,
        wal: &mut ConsensusWal,
    ) -> Result<Option<TimeoutCertificate>, ConsensusError> {
        self.ensure_core_view(core)?;
        if collector.target_view() <= self.current_view {
            return Err(ConsensusError::InvalidCertificate);
        }
        let certificate = collector.add_vote(vote, &core.validators)?;
        if let Some(certificate) = certificate {
            core.advance_view(&certificate, wal)?;
            self.current_view = core.state.current_view;
            Ok(Some(certificate))
        } else {
            Ok(None)
        }
    }

    /// Retry a completed timeout certificate after a transient WAL write error.
    pub fn advance_collected_timeout(
        &mut self,
        collector: &TimeoutCollector,
        core: &mut HotStuff2Core,
        wal: &mut ConsensusWal,
    ) -> Result<bool, ConsensusError> {
        self.ensure_core_view(core)?;
        let Some(certificate) = collector.certificate(&core.validators)? else {
            return Ok(false);
        };
        core.advance_view(&certificate, wal)?;
        self.current_view = core.state.current_view;
        Ok(true)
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
