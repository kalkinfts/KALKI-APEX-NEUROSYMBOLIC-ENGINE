//! Application-layer Ed25519 identity, epoch rotation and replay protection.
//! Private keys are supplied by the caller (TPM/HSM/OS keystore integration is external).
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const PROTOCOL_DOMAIN: &[u8] = b"KALKI-01101983-AUTH-FRAME-V1\0";
pub const ROTATION_CONTROL_PREFIX: &[u8] = b"KALKI-01101983-ROTATION-CONTROL-V1\0";
pub const MAX_NONCE_ADVANCE: u64 = 65_536;
pub const MAX_REGISTERED_PEERS: usize = 4_096;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct FrameBody {
    pub protocol: u64,
    pub peer_id: u64,
    pub key_epoch: u64,
    pub nonce: u64,
    pub previous_digest: [u8; 32],
    pub payload: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedFrame {
    pub body: FrameBody,
    pub signature: Vec<u8>,
}

impl SignedFrame {
    pub fn sign(body: FrameBody, key: &SigningKey) -> Result<Self, postcard::Error> {
        let bytes = postcard::to_allocvec(&body)?;
        let mut message = Vec::with_capacity(PROTOCOL_DOMAIN.len() + bytes.len());
        message.extend_from_slice(PROTOCOL_DOMAIN);
        message.extend_from_slice(&bytes);
        Ok(Self { body, signature: key.sign(&message).to_bytes().to_vec() })
    }

    pub fn verify_signature(&self, key: &VerifyingKey) -> Result<(), IdentityError> {
        if self.body.protocol != crate::PROTOCOL_ID { return Err(IdentityError::WrongProtocol); }
        if self.body.payload.len() > 256 * 1024 { return Err(IdentityError::PayloadTooLarge); }
        let bytes = postcard::to_allocvec(&self.body).map_err(|_| IdentityError::Encoding)?;
        let mut message = Vec::with_capacity(PROTOCOL_DOMAIN.len() + bytes.len());
        message.extend_from_slice(PROTOCOL_DOMAIN);
        message.extend_from_slice(&bytes);
        let signature = Signature::from_slice(&self.signature).map_err(|_| IdentityError::BadSignature)?;
        key.verify(&message, &signature).map_err(|_| IdentityError::BadSignature)
    }

    pub fn digest(&self) -> Result<[u8; 32], IdentityError> {
        let bytes = postcard::to_allocvec(self).map_err(|_| IdentityError::Encoding)?;
        let mut h = blake3::Hasher::new();
        h.update(b"KALKI-01101983-SIGNED-FRAME-DIGEST-V1\0");
        h.update(&bytes);
        Ok(*h.finalize().as_bytes())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct KeyRotationBody {
    pub protocol: u64,
    pub peer_id: u64,
    pub old_epoch: u64,
    pub new_epoch: u64,
    pub activation_nonce: u64,
    pub new_public_key: [u8; 32],
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedKeyRotation {
    pub body: KeyRotationBody,
    pub signature: Vec<u8>,
}
impl SignedKeyRotation {
    pub fn sign(body: KeyRotationBody, old_key: &SigningKey) -> Result<Self, postcard::Error> {
        let mut bytes = b"KALKI-01101983-KEY-ROTATION-V1\0".to_vec();
        bytes.extend_from_slice(&postcard::to_allocvec(&body)?);
        Ok(Self { body, signature: old_key.sign(&bytes).to_bytes().to_vec() })
    }
}

pub fn encode_rotation_control(rotation: &SignedKeyRotation) -> Result<Vec<u8>, postcard::Error> {
    let encoded = postcard::to_allocvec(rotation)?;
    let mut payload = Vec::with_capacity(ROTATION_CONTROL_PREFIX.len() + encoded.len());
    payload.extend_from_slice(ROTATION_CONTROL_PREFIX);
    payload.extend_from_slice(&encoded);
    Ok(payload)
}

pub fn decode_rotation_control(payload: &[u8]) -> Result<Option<SignedKeyRotation>, IdentityError> {
    if !payload.starts_with(ROTATION_CONTROL_PREFIX) { return Ok(None); }
    let encoded = &payload[ROTATION_CONTROL_PREFIX.len()..];
    let rotation: SignedKeyRotation = postcard::from_bytes(encoded).map_err(|_| IdentityError::Encoding)?;
    let canonical = postcard::to_allocvec(&rotation).map_err(|_| IdentityError::Encoding)?;
    if canonical != encoded { return Err(IdentityError::Encoding); }
    Ok(Some(rotation))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdentityError {
    UnknownPeer, WrongProtocol, WrongEpoch, BadSignature, Replay, InvalidRotation,
    PayloadTooLarge, Encoding, NonceWindowExceeded, ChainMismatch, PeerLimitExceeded,
}
impl std::fmt::Display for IdentityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { write!(f, "{self:?}") }
}
impl std::error::Error for IdentityError {}

#[derive(Clone)]
struct PeerKeys {
    active_epoch: u64,
    keys: BTreeMap<u64, VerifyingKey>,
    last_nonce: u64,
    last_digest: [u8; 32],
}

#[derive(Clone, Default)]
pub struct PeerKeyring { peers: BTreeMap<u64, PeerKeys> }

impl PeerKeyring {
    pub fn register_peer(&mut self, peer_id: u64, epoch: u64, key: VerifyingKey) -> Result<(), IdentityError> {
        if !self.peers.contains_key(&peer_id) && self.peers.len() >= MAX_REGISTERED_PEERS {
            return Err(IdentityError::PeerLimitExceeded);
        }
        self.peers.insert(peer_id, PeerKeys {
            active_epoch: epoch, keys: BTreeMap::from([(epoch, key)]), last_nonce: 0, last_digest: [0; 32],
        });
        Ok(())
    }

    /// Authenticate, authorize by registered peer key, then atomically advance
    /// the peer's monotonic nonce watermark. Call before WAL deserialization/append.
    pub fn validate_frame(&self, frame: &SignedFrame) -> Result<(), IdentityError> {
        let peer = self.peers.get(&frame.body.peer_id).ok_or(IdentityError::UnknownPeer)?;
        if frame.body.protocol != crate::PROTOCOL_ID { return Err(IdentityError::WrongProtocol); }
        if frame.body.key_epoch != peer.active_epoch { return Err(IdentityError::WrongEpoch); }
        if frame.body.nonce <= peer.last_nonce { return Err(IdentityError::Replay); }
        if frame.body.nonce.saturating_sub(peer.last_nonce) > MAX_NONCE_ADVANCE {
            return Err(IdentityError::NonceWindowExceeded);
        }
        if frame.body.previous_digest != peer.last_digest { return Err(IdentityError::ChainMismatch); }
        let key = peer.keys.get(&peer.active_epoch).ok_or(IdentityError::WrongEpoch)?;
        frame.verify_signature(key)
    }

    pub fn authenticate_frame(&mut self, frame: &SignedFrame) -> Result<[u8; 32], IdentityError> {
        self.validate_frame(frame)?;
        let digest = frame.digest()?;
        let peer = self.peers.get_mut(&frame.body.peer_id).ok_or(IdentityError::UnknownPeer)?;
        peer.last_nonce = frame.body.nonce;
        peer.last_digest = digest;
        Ok(digest)
    }

    /// Validate an old-key-authorized epoch transition without mutating state.
    pub fn validate_rotation(&self, rotation: &SignedKeyRotation) -> Result<(), IdentityError> {
        let b = &rotation.body;
        if b.protocol != crate::PROTOCOL_ID { return Err(IdentityError::WrongProtocol); }
        let peer = self.peers.get(&b.peer_id).ok_or(IdentityError::UnknownPeer)?;
        if b.old_epoch != peer.active_epoch || b.new_epoch <= b.old_epoch
            || b.activation_nonce < peer.last_nonce { return Err(IdentityError::InvalidRotation); }
        if b.activation_nonce.saturating_sub(peer.last_nonce) > MAX_NONCE_ADVANCE {
            return Err(IdentityError::NonceWindowExceeded);
        }
        let old_key = peer.keys.get(&peer.active_epoch).ok_or(IdentityError::WrongEpoch)?;
        let mut bytes = b"KALKI-01101983-KEY-ROTATION-V1\0".to_vec();
        bytes.extend_from_slice(&postcard::to_allocvec(b).map_err(|_| IdentityError::Encoding)?);
        let signature = Signature::from_slice(&rotation.signature).map_err(|_| IdentityError::BadSignature)?;
        old_key.verify(&bytes, &signature).map_err(|_| IdentityError::BadSignature)?;
        VerifyingKey::from_bytes(&b.new_public_key).map_err(|_| IdentityError::InvalidRotation)?;
        Ok(())
    }

    /// Apply a rotation after its signed control frame has been durably committed.
    pub fn rotate(&mut self, rotation: &SignedKeyRotation) -> Result<(), IdentityError> {
        self.validate_rotation(rotation)?;
        let b = &rotation.body;
        let peer = self.peers.get_mut(&b.peer_id).ok_or(IdentityError::UnknownPeer)?;
        let new_key = VerifyingKey::from_bytes(&b.new_public_key).map_err(|_| IdentityError::InvalidRotation)?;
        peer.keys.clear();
        peer.keys.insert(b.new_epoch, new_key);
        peer.active_epoch = b.new_epoch;
        peer.last_nonce = peer.last_nonce.max(b.activation_nonce);
        Ok(())
    }

    /// Restore a nonce watermark only after the enclosing signed snapshot has
    /// been verified by the caller. The configured key for the epoch must
    /// already be present; this method never installs or trusts a new key.
    pub fn restore_watermark(
        &mut self,
        peer_id: u64,
        epoch: u64,
        nonce: u64,
        digest: [u8; 32],
    ) -> Result<(), IdentityError> {
        let peer = self.peers.get_mut(&peer_id).ok_or(IdentityError::UnknownPeer)?;
        if peer.active_epoch != epoch { return Err(IdentityError::WrongEpoch); }
        if nonce < peer.last_nonce { return Ok(()); }
        if nonce == peer.last_nonce && peer.last_digest != digest {
            return Err(IdentityError::ChainMismatch);
        }
        peer.last_nonce = nonce;
        peer.last_digest = digest;
        Ok(())
    }

    pub fn peer_epoch(&self, peer_id: u64) -> Option<u64> {
        self.peers.get(&peer_id).map(|p| p.active_epoch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn key(n: u8) -> SigningKey { SigningKey::from_bytes(&[n; 32]) }
    fn body(epoch:u64, nonce:u64) -> FrameBody {
        FrameBody { protocol:crate::PROTOCOL_ID, peer_id:42, key_epoch:epoch, nonce,
            previous_digest:[0;32], payload:b"fact".to_vec() }
    }

    #[test]
    fn authenticates_frame_and_rejects_replay() {
        let signing=key(1);
        let mut ring=PeerKeyring::default();
        ring.register_peer(42,1,signing.verifying_key()).unwrap();
        let frame=SignedFrame::sign(body(1,1),&signing).unwrap();
        assert!(ring.authenticate_frame(&frame).is_ok());
        assert_eq!(ring.authenticate_frame(&frame),Err(IdentityError::Replay));
    }

    #[test]
    fn rotates_epoch_only_with_old_key_authorization() {
        let old=key(1); let new=key(2);
        let mut ring=PeerKeyring::default();
        ring.register_peer(42,1,old.verifying_key()).unwrap();
        let rotation=SignedKeyRotation::sign(KeyRotationBody {
            protocol:crate::PROTOCOL_ID, peer_id:42, old_epoch:1, new_epoch:2,
            activation_nonce:5, new_public_key:new.verifying_key().to_bytes(),
        },&old).unwrap();
        ring.rotate(&rotation).unwrap();
        assert_eq!(ring.peer_epoch(42),Some(2));
        let fresh=SignedFrame::sign(body(2,6),&new).unwrap();
        assert!(ring.authenticate_frame(&fresh).is_ok());
        let stale=SignedFrame::sign(body(1,7),&old).unwrap();
        assert_eq!(ring.authenticate_frame(&stale),Err(IdentityError::WrongEpoch));
    }

    #[test]
    fn rejects_valid_signature_with_wrong_predecessor_digest() {
        let signing = key(10);
        let mut ring = PeerKeyring::default();
        ring.register_peer(42, 1, signing.verifying_key()).unwrap();
        let first = SignedFrame::sign(body(1, 1), &signing).unwrap();
        ring.authenticate_frame(&first).unwrap();
        let second = SignedFrame::sign(body(1, 2), &signing).unwrap();
        assert_eq!(ring.authenticate_frame(&second), Err(IdentityError::ChainMismatch));
    }

    #[test]
    fn rejects_unbounded_nonce_jump() {
        let signing = key(9);
        let mut ring = PeerKeyring::default();
        ring.register_peer(42, 1, signing.verifying_key()).unwrap();
        let frame = SignedFrame::sign(body(1, MAX_NONCE_ADVANCE + 1), &signing).unwrap();
        assert_eq!(ring.authenticate_frame(&frame), Err(IdentityError::NonceWindowExceeded));
    }

    #[test]
    fn rejects_invalid_rotation_signature() {
        let old=key(1); let attacker=key(3); let new=key(2);
        let mut ring=PeerKeyring::default();
        ring.register_peer(42,1,old.verifying_key()).unwrap();
        let rotation=SignedKeyRotation::sign(KeyRotationBody {
            protocol:crate::PROTOCOL_ID, peer_id:42, old_epoch:1, new_epoch:2,
            activation_nonce:5, new_public_key:new.verifying_key().to_bytes(),
        },&attacker).unwrap();
        assert_eq!(ring.rotate(&rotation),Err(IdentityError::BadSignature));
    }
}
