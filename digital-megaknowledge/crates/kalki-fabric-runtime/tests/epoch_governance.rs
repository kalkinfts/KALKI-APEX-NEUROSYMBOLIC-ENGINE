use ed25519_dalek::SigningKey;
use kalki_fabric_runtime::governance::{EpochTransition, GovernanceState};
use std::collections::{BTreeMap, BTreeSet};

fn key(seed: u8) -> SigningKey { SigningKey::from_bytes(&[seed; 32]) }
fn members(keys: &[&SigningKey]) -> BTreeSet<[u8; 32]> {
    keys.iter().map(|key| key.verifying_key().to_bytes()).collect()
}
fn transition(
    state: &GovernanceState,
    signers: &[&SigningKey],
    next: BTreeSet<[u8; 32]>,
    threshold: usize,
) -> EpochTransition {
    let mut proposal = EpochTransition::unsigned(state.epoch(), state.epoch() + 1, next, threshold);
    let approvals: BTreeMap<_, _> = signers.iter().map(|key| {
        (key.verifying_key().to_bytes(), proposal.sign_approval(key))
    }).collect();
    proposal.set_approvals(approvals);
    proposal
}

#[test]
fn threshold_transition_requires_distinct_authorized_signers() {
    let a=key(1); let b=key(2); let c=key(3); let d=key(4);
    let mut state=GovernanceState::new(7, members(&[&a,&b,&c]), 2).unwrap();
    let next=members(&[&b,&c,&d]);
    let approved=transition(&state,&[&a,&b],next.clone(),2);
    state.apply(&approved).unwrap();
    assert_eq!(state.epoch(),8);
    assert_eq!(state.members(),&next);
    assert_eq!(state.threshold(),2);
}

#[test]
fn below_threshold_and_nonmember_approvals_are_rejected_without_mutation() {
    let a=key(11); let b=key(12); let outsider=key(13); let d=key(14);
    let mut state=GovernanceState::new(2,members(&[&a,&b]),2).unwrap();
    let before=state.clone();
    let insufficient=transition(&state,&[&a],members(&[&d]),1);
    assert!(state.apply(&insufficient).is_err());
    assert_eq!(state,before);
    let outsider_only=transition(&state,&[&a,&outsider],members(&[&d]),1);
    assert!(state.apply(&outsider_only).is_err());
    assert_eq!(state,before);
}

#[test]
fn stale_skipped_epoch_and_tampered_proposal_are_rejected() {
    let a=key(21); let b=key(22); let c=key(23);
    let mut state=GovernanceState::new(4,members(&[&a,&b]),2).unwrap();
    let mut skipped=EpochTransition::unsigned(4,6,members(&[&c]),1);
    skipped.set_approvals([(a.verifying_key().to_bytes(),skipped.sign_approval(&a)),
                           (b.verifying_key().to_bytes(),skipped.sign_approval(&b))].into());
    assert!(state.apply(&skipped).is_err());
    let mut tampered=transition(&state,&[&a,&b],members(&[&c]),1);
    tampered.next_threshold=2;
    assert!(state.apply(&tampered).is_err());
    assert_eq!(state.epoch(),4);
}

#[test]
fn threshold_and_membership_bounds_are_enforced() {
    let a=key(31);
    assert!(GovernanceState::new(0,BTreeSet::new(),0).is_err());
    assert!(GovernanceState::new(0,members(&[&a]),2).is_err());
    let mut state=GovernanceState::new(0,members(&[&a]),1).unwrap();
    let invalid=transition(&state,&[&a],BTreeSet::new(),1);
    assert!(state.apply(&invalid).is_err());
}
