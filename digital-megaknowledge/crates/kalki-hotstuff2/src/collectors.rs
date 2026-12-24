//! Test-first quorum collectors for HotStuff-2 pacemaker messages.
#[cfg(test)]
mod tests {
    use crate::{
        EpochSyncCollector, EpochWish, TimeoutCollector, TimeoutVote, ValidatorSet,
    };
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
        for id in 0..2 {
            let wish = EpochWish::sign(&set, 2, id, &keys[id as usize]);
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
        for id in 0..2 {
            let vote = TimeoutVote::sign(&set, 2, id, &keys[id as usize]);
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
