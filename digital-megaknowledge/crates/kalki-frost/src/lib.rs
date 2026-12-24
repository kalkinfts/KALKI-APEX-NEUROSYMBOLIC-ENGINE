//! Participant-side FROST(ristretto255, SHA-512) DKG and signing primitives.
//!
//! Each instance owns only one participant's secrets. The caller must provide
//! authenticated consistent broadcast for DKG Round 1 and authenticated,
//! confidential point-to-point delivery for Round 2. Networking, encrypted
//! durable key storage, and nonce persistence policy are deliberately outside
//! this crate and are mandatory deployment integrations.

use frost_ristretto255 as frost;
use std::collections::{BTreeMap, BTreeSet};
use rand_core::OsRng;
use thiserror::Error;

pub use frost::{keys::{KeyPackage, PublicKeyPackage}, Identifier};

#[derive(Debug, Error)]
pub enum FrostProtocolError {
    #[error("invalid participant configuration")]
    InvalidConfiguration,
    #[error("unknown or unexpected participant")]
    UnexpectedParticipant,
    #[error("duplicate message from participant")]
    DuplicateMessage,
    #[error("wrong protocol phase")]
    WrongPhase,
    #[error("incomplete participant round: expected {expected}, received {received}")]
    IncompleteRound { expected: usize, received: usize },
    #[error("FROST operation failed: {0}")]
    Frost(String),
    #[error("serialization failed: {0}")]
    Serialization(String),
    #[error("signature verification failed")]
    InvalidSignature,
}

fn identifier(value: u16) -> Result<Identifier, FrostProtocolError> {
    if value == 0 { return Err(FrostProtocolError::InvalidConfiguration); }
    value.try_into().map_err(|e: frost::Error| FrostProtocolError::Frost(e.to_string()))
}

/// Local DKG Round-1 state. Never transmit this value or its secret package.
pub struct DkgRound1 {
    own_id: Identifier,
    participant_ids: BTreeSet<Identifier>,
    secret: Option<frost::keys::dkg::round1::SecretPackage>,
    received: BTreeMap<Identifier, frost::keys::dkg::round1::Package>,
}

impl DkgRound1 {
    /// Start one participant. All peers must agree on the same identifiers,
    /// threshold, and DKG session before calling this method.
    pub fn begin(own_id: u16, participant_ids: &[u16], threshold: u16)
        -> Result<(Self, Vec<u8>), FrostProtocolError>
    {
        let own_id = identifier(own_id)?;
        let mut ids = BTreeSet::new();
        for value in participant_ids {
            if !ids.insert(identifier(*value)?) {
                return Err(FrostProtocolError::InvalidConfiguration);
            }
        }
        let n = u16::try_from(ids.len()).map_err(|_| FrostProtocolError::InvalidConfiguration)?;
        if n < 2 || threshold < 2 || threshold > n || !ids.contains(&own_id) {
            return Err(FrostProtocolError::InvalidConfiguration);
        }
        let rng = OsRng;
        let (secret, package) = frost::keys::dkg::part1(own_id, n, threshold, rng)
            .map_err(|e| FrostProtocolError::Frost(e.to_string()))?;
        let encoded = package.serialize()
            .map_err(|e| FrostProtocolError::Serialization(e.to_string()))?;
        Ok((Self { own_id, participant_ids: ids, secret: Some(secret), received: BTreeMap::new() }, encoded))
    }

    /// Accept one package from an authenticated peer on a consistent broadcast.
    pub fn accept_broadcast(&mut self, sender_id: u16, encoded: &[u8])
        -> Result<(), FrostProtocolError>
    {
        let sender = identifier(sender_id)?;
        if sender == self.own_id || !self.participant_ids.contains(&sender) {
            return Err(FrostProtocolError::UnexpectedParticipant);
        }
        if self.received.contains_key(&sender) {
            return Err(FrostProtocolError::DuplicateMessage);
        }
        let package = frost::keys::dkg::round1::Package::deserialize(encoded)
            .map_err(|e| FrostProtocolError::Serialization(e.to_string()))?;
        self.received.insert(sender, package);
        Ok(())
    }

    /// Complete DKG part 2. Returned packages are individually addressed.
    pub fn into_round2(mut self) -> Result<DkgRound2, FrostProtocolError> {
        let expected = self.participant_ids.len() - 1;
        if self.received.len() != expected {
            return Err(FrostProtocolError::IncompleteRound { expected, received: self.received.len() });
        }
        let secret = self.secret.take().ok_or(FrostProtocolError::WrongPhase)?;
        let (round2_secret, outgoing) = frost::keys::dkg::part2(secret, &self.received)
            .map_err(|e| FrostProtocolError::Frost(e.to_string()))?;
        let mut encoded_outgoing = BTreeMap::new();
        for (recipient, package) in outgoing {
            let bytes = package.serialize()
                .map_err(|e| FrostProtocolError::Serialization(e.to_string()))?;
            encoded_outgoing.insert(recipient, bytes);
        }
        Ok(DkgRound2 {
            own_id: self.own_id,
            participant_ids: self.participant_ids,
            round1_packages: self.received,
            secret: round2_secret,
            received: BTreeMap::new(),
            outgoing: encoded_outgoing,
        })
    }
}

/// Local DKG Round-2 state. Secret material remains on this participant.
pub struct DkgRound2 {
    own_id: Identifier,
    participant_ids: BTreeSet<Identifier>,
    round1_packages: BTreeMap<Identifier, frost::keys::dkg::round1::Package>,
    secret: frost::keys::dkg::round2::SecretPackage,
    received: BTreeMap<Identifier, frost::keys::dkg::round2::Package>,
    outgoing: BTreeMap<Identifier, Vec<u8>>,
}

impl DkgRound2 {
    /// Obtain the package for one intended recipient; encrypt it in transport.
    pub fn package_for(&self, recipient_id: u16) -> Result<&[u8], FrostProtocolError> {
        let recipient = identifier(recipient_id)?;
        self.outgoing.get(&recipient).map(Vec::as_slice)
            .ok_or(FrostProtocolError::UnexpectedParticipant)
    }

    /// Accept a confidential, authenticated package from an expected peer.
    pub fn accept_private_package(&mut self, sender_id: u16, encoded: &[u8])
        -> Result<(), FrostProtocolError>
    {
        let sender = identifier(sender_id)?;
        if sender == self.own_id || !self.participant_ids.contains(&sender) {
            return Err(FrostProtocolError::UnexpectedParticipant);
        }
        if self.received.contains_key(&sender) {
            return Err(FrostProtocolError::DuplicateMessage);
        }
        let package = frost::keys::dkg::round2::Package::deserialize(encoded)
            .map_err(|e| FrostProtocolError::Serialization(e.to_string()))?;
        self.received.insert(sender, package);
        Ok(())
    }

    /// Finish DKG part 3 after receiving all n-1 peer packages.
    pub fn finish(self) -> Result<(KeyPackage, PublicKeyPackage), FrostProtocolError> {
        let expected = self.participant_ids.len() - 1;
        if self.received.len() != expected {
            return Err(FrostProtocolError::IncompleteRound { expected, received: self.received.len() });
        }
        frost::keys::dkg::part3(&self.secret, &self.round1_packages, &self.received)
            .map_err(|e| FrostProtocolError::Frost(e.to_string()))
    }
}

/// Non-Clone one-shot signing nonce. Destroy it after any attempted signing.
pub struct OneShotSigningNonce(frost::round1::SigningNonces);

/// Generate a local nonce and return only its public commitment for transport.
pub fn begin_signing(key_package: &KeyPackage)
    -> Result<(OneShotSigningNonce, Vec<u8>), FrostProtocolError>
{
    let mut rng = OsRng;
    let (nonces, commitments) = frost::round1::commit(key_package.signing_share(), &mut rng);
    let encoded = commitments.serialize()
        .map_err(|e| FrostProtocolError::Serialization(e.to_string()))?;
    Ok((OneShotSigningNonce(nonces), encoded))
}

pub fn decode_signing_commitment(bytes: &[u8])
    -> Result<frost::round1::SigningCommitments, FrostProtocolError>
{
    frost::round1::SigningCommitments::deserialize(bytes)
        .map_err(|e| FrostProtocolError::Serialization(e.to_string()))
}

/// Consumes the nonce wrapper, so this API cannot reuse it for another signing.
pub fn sign_once(nonce: OneShotSigningNonce, signing_package: &frost::SigningPackage,
                 key_package: &KeyPackage) -> Result<Vec<u8>, FrostProtocolError>
{
    let share = frost::round2::sign(signing_package, &nonce.0, key_package)
        .map_err(|e| FrostProtocolError::Frost(e.to_string()))?;
    Ok(share.serialize())
}

/// Aggregate shares and verify the final signature before returning its bytes.
pub fn aggregate_signature(
    message: &[u8],
    commitments: BTreeMap<Identifier, frost::round1::SigningCommitments>,
    encoded_shares: BTreeMap<Identifier, Vec<u8>>,
    public_key_package: &PublicKeyPackage,
) -> Result<Vec<u8>, FrostProtocolError> {
    if commitments.len() < 2 || encoded_shares.len() != commitments.len() {
        return Err(FrostProtocolError::InvalidConfiguration);
    }
    let mut shares = BTreeMap::new();
    for (participant, bytes) in encoded_shares {
        let share = frost::round2::SignatureShare::deserialize(&bytes)
            .map_err(|e| FrostProtocolError::Serialization(e.to_string()))?;
        shares.insert(participant, share);
    }
    let signing_package = frost::SigningPackage::new(commitments, message);
    let signature = frost::aggregate(&signing_package, &shares, public_key_package)
        .map_err(|e| FrostProtocolError::Frost(e.to_string()))?;
    public_key_package.verifying_key().verify(message, &signature)
        .map_err(|_| FrostProtocolError::InvalidSignature)?;
    signature.serialize().map_err(|e| FrostProtocolError::Serialization(e.to_string()))
}


#[cfg(test)]
mod tests {
    use super::*;

    /// Exercises the upstream cryptographic DKG and 3-of-4 signing protocol.
    /// Package delivery is in-process here; this is conformance coverage, not
    /// evidence of authenticated distributed networking.
    #[test]
    fn four_party_dkg_and_three_of_four_signature_round_trip() {
        let ids = [1_u16, 2, 3, 4];
        let mut r1 = BTreeMap::new();
        let mut r1_wire = BTreeMap::new();
        for id in ids {
            let (state, package) = DkgRound1::begin(id, &ids, 3).unwrap();
            r1.insert(id, state);
            r1_wire.insert(id, package);
        }
        for id in ids {
            for sender in ids {
                if sender != id {
                    r1.get_mut(&id).unwrap()
                        .accept_broadcast(sender, &r1_wire[&sender]).unwrap();
                }
            }
        }

        let mut r2 = BTreeMap::new();
        for id in ids {
            r2.insert(id, r1.remove(&id).unwrap().into_round2().unwrap());
        }
        for id in ids {
            for sender in ids {
                if sender != id {
                    let package = r2[&sender].package_for(id).unwrap().to_vec();
                    r2.get_mut(&id).unwrap()
                        .accept_private_package(sender, &package).unwrap();
                }
            }
        }

        let mut key_packages = BTreeMap::new();
        let mut group_public = None;
        for id in ids {
            let (key, public) = r2.remove(&id).unwrap().finish().unwrap();
            if let Some(expected) = &group_public {
                assert_eq!(expected, &public);
            } else {
                group_public = Some(public.clone());
            }
            key_packages.insert(id, key);
        }
        let group_public: PublicKeyPackage = group_public.unwrap();

        let message = b"KALKI 01101983 threshold authorization";
        let dir = tempfile::tempdir().unwrap();
        let journal = NonceJournal::open(dir.path().join("frost-nonces.redb")).unwrap();
        let mut nonces = BTreeMap::new();
        let mut commitments = BTreeMap::new();
        for id in [1_u16, 2, 4] {
            let participant = identifier(id).unwrap();
            let session_id = [id as u8; 32];
            let (nonce, encoded) = begin_signing_durable(&journal, session_id, &key_packages[&id]).unwrap();
            nonces.insert(id, nonce);
            commitments.insert(participant, decode_signing_commitment(&encoded).unwrap());
        }
        let signing_package = frost::SigningPackage::new(commitments.clone(), message);
        let mut shares = BTreeMap::new();
        for id in [1_u16, 2, 4] {
            let participant = identifier(id).unwrap();
            let share = sign_once_durable(&journal, nonces.remove(&id).unwrap(), &signing_package, &key_packages[&id]).unwrap();
            shares.insert(participant, share);
        }
        let signature = aggregate_signature(message, commitments, shares, &group_public).unwrap();
        let signature = frost::Signature::deserialize(&signature).unwrap();
        group_public.verifying_key().verify(message, &signature).unwrap();
    }


    #[test]
    fn nonce_session_is_burned_across_restart_and_cannot_be_reused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nonce-journal.redb");
        let session_id = [0x42; 32];
        let commitment_digest = [0xA7; 32];

        let journal = NonceJournal::open(&path).unwrap();
        journal.reserve(session_id, commitment_digest).unwrap();
        assert_eq!(journal.state(session_id).unwrap(), Some(NonceSessionState::Issued));
        drop(journal);

        let journal = NonceJournal::open(&path).unwrap();
        assert_eq!(journal.state(session_id).unwrap(), Some(NonceSessionState::Issued));
        assert!(journal.reserve(session_id, commitment_digest).is_err());
        journal.mark_consumed(session_id).unwrap();
        assert_eq!(journal.state(session_id).unwrap(), Some(NonceSessionState::Consumed));
        assert!(journal.mark_consumed(session_id).is_err());
        assert!(journal.mark_aborted(session_id).is_err());
    }

    #[test]
    fn dkg_rejects_duplicate_round_one_sender() {
        let ids = [1_u16, 2, 3];
        let (mut participant, _) = DkgRound1::begin(1, &ids, 2).unwrap();
        let (_, package) = DkgRound1::begin(2, &ids, 2).unwrap();
        participant.accept_broadcast(2, &package).unwrap();
        assert!(matches!(
            participant.accept_broadcast(2, &package),
            Err(FrostProtocolError::DuplicateMessage)
        ));
    }

    #[test]
    fn dkg_refuses_to_advance_without_all_round_one_packages() {
        let ids = [1_u16, 2, 3];
        let (participant, _) = DkgRound1::begin(1, &ids, 2).unwrap();
        assert!(matches!(
            participant.into_round2(),
            Err(FrostProtocolError::IncompleteRound { expected: 2, received: 0 })
        ));
    }
}
