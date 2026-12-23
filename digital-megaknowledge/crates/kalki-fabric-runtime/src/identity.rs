//! Application-layer Ed25519 identity, epoch rotation and replay protection.
//! Private keys are supplied by the caller (TPM/HSM/OS keystore integration is external).
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const PROTOCOL_DOMAIN: &[u8] = b"KALKI-01101983-AUTH-FRAME-V1\0";
pub const ROTATION_CONTROL_PREFIX: &[u8] = b"KALKI-01101983-ROTATION-CONTROL-V1\0";
pub const MAX_NONCE_ADVANCE: u64 = 65_536;
pub const MAX_REGISTERED_PEERS: usize = 4_096;
pub const MAX_FUTURE_SKEW_MS: u64 = 300_000;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct HlcTimestamp {
    pub wall_time_ms: u64,
    pub logical_counter: u32,
    pub node_id: [u8; 32],
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CertificateBinding {
    pub peer_id: u64,
    pub key_epoch: u64,
    pub certificate_digest: [u8; 32],
    pub signature: Vec<u8>,
}

impl CertificateBinding {
    pub fn sign(
        peer_id: u64,
        key_epoch: u64,
        leaf_certificate_der: &[u8],
        signing_key: &SigningKey,
    ) -> Self {
        let certificate_digest = certificate_digest(leaf_certificate_der);
        let message = certificate_binding_message(peer_id, key_epoch, certificate_digest);
        Self {
            peer_id,
            key_epoch,
            certificate_digest,
            signature: signing_key.sign(&message).to_bytes().to_vec(),
        }
    }

    pub fn verify(
        &self,
        expected_peer_id: u64,
        expected_epoch: u64,
        leaf_certificate_der: &[u8],
        keyring: &PeerKeyring,
    ) -> Result<(), IdentityError> {
        if self.peer_id != expected_peer_id || self.key_epoch != expected_epoch
            || self.certificate_digest != certificate_digest(leaf_certificate_der) {
            return Err(IdentityError::CertificateMismatch);
        }
        let message = certificate_binding_message(
            self.peer_id, self.key_epoch, self.certificate_digest,
        );
        keyring.verify_peer_signature(self.peer_id, self.key_epoch, &message, &self.signature)
    }
}

fn certificate_digest(leaf_certificate_der: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"KALKI-01101983-X509-LEAF-DER-V1\0");
    hasher.update(&(leaf_certificate_der.len() as u64).to_be_bytes());
    hasher.update(leaf_certificate_der);
    *hasher.finalize().as_bytes()
}

fn certificate_binding_message(peer_id: u64, epoch: u64, digest: [u8; 32]) -> Vec<u8> {
    let mut message = b"KALKI-01101983-X509-ED25519-BINDING-V1\0".to_vec();
    message.extend_from_slice(&peer_id.to_be_bytes());
    message.extend_from_slice(&epoch.to_be_bytes());
    message.extend_from_slice(&digest);
    message
}

pub fn peer_node_id(peer_id: u64) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"KALKI-01101983-PEER-NODE-ID-V1\0");
    hasher.update(&peer_id.to_be_bytes());
    *hasher.finalize().as_bytes()
}

#[derive(Clone, Debug)]
pub struct HlcClock { node_id: [u8; 32], last: HlcTimestamp }

impl HlcClock {
    pub fn new(node_id: [u8; 32]) -> Self {
        Self { node_id, last: HlcTimestamp { wall_time_ms: 0, logical_counter: 0, node_id } }
    }
    pub fn tick(&mut self, now_ms: u64) -> HlcTimestamp {
        if now_ms > self.last.wall_time_ms {
            self.last.wall_time_ms = now_ms;
            self.last.logical_counter = 0;
        } else { self.advance_logical(); }
        self.last.node_id = self.node_id;
        self.last
    }
    pub fn observe(&mut self, remote: HlcTimestamp, now_ms: u64) -> HlcTimestamp {
        let wall = now_ms.max(self.last.wall_time_ms).max(remote.wall_time_ms);
        let logical = if wall == self.last.wall_time_ms && wall == remote.wall_time_ms {
            self.last.logical_counter.max(remote.logical_counter).checked_add(1)
        } else if wall == self.last.wall_time_ms {
            self.last.logical_counter.checked_add(1)
        } else if wall == remote.wall_time_ms {
            remote.logical_counter.checked_add(1)
        } else { Some(0) };
        self.last.wall_time_ms = wall;
        self.last.logical_counter = match logical {
            Some(value) => value,
            None => { self.last.wall_time_ms = self.last.wall_time_ms.saturating_add(1); 0 }
        };
        self.last.node_id = self.node_id;
        self.last
    }
    fn advance_logical(&mut self) {
        self.last.logical_counter = match self.last.logical_counter.checked_add(1) {
            Some(value) => value,
            None => { self.last.wall_time_ms = self.last.wall_time_ms.saturating_add(1); 0 }
        };
    }
    pub fn last(&self) -> HlcTimestamp { self.last }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct FrameBody {
    pub protocol: u64,
    pub peer_id: u64,
    pub key_epoch: u64,
    pub nonce: u64,
    pub timestamp: HlcTimestamp,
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
    if canonical.as_slice() != encoded { return Err(IdentityError::Encoding); }
    Ok(Some(rotation))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdentityError {
    UnknownPeer, WrongProtocol, WrongEpoch, BadSignature, Replay, InvalidRotation,
    PayloadTooLarge, Encoding, NonceWindowExceeded, ChainMismatch, PeerLimitExceeded, PeerAlreadyRegistered, ClockRegression, ClockSkew, WrongNodeId, CertificateMismatch,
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
    node_id: [u8; 32],
    last_hlc: Option<HlcTimestamp>,
}

#[derive(Clone, Default)]
pub struct PeerKeyring {
    peers: BTreeMap<u64, PeerKeys>,
    certificate_pins: BTreeMap<(u64, u64), [u8; 32]>,
}

impl PeerKeyring {
    pub fn register_peer(&mut self, peer_id: u64, epoch: u64, key: VerifyingKey) -> Result<(), IdentityError> {
        self.register_peer_with_node_id(peer_id, epoch, key, peer_node_id(peer_id))
    }

    pub fn register_peer_with_node_id(&mut self, peer_id: u64, epoch: u64, key: VerifyingKey,
        node_id: [u8; 32]) -> Result<(), IdentityError> {
        if self.peers.contains_key(&peer_id) { return Err(IdentityError::PeerAlreadyRegistered); }
        if self.peers.len() >= MAX_REGISTERED_PEERS { return Err(IdentityError::PeerLimitExceeded); }
        if epoch == 0 { return Err(IdentityError::InvalidRotation); }
        self.peers.insert(peer_id, PeerKeys {
            active_epoch: epoch, keys: BTreeMap::from([(epoch, key)]), last_nonce: 0,
            last_digest: [0; 32], node_id, last_hlc: None,
        });
        Ok(())
    }

    /// Bind an operator-provisioned peer key to the exact TLS leaf certificate.
    /// The binding itself must be signed by the currently registered Ed25519 key.
    pub fn bind_peer_certificate(
        &mut self,
        binding: &CertificateBinding,
        leaf_certificate_der: &[u8],
    ) -> Result<(), IdentityError> {
        binding.verify(binding.peer_id, binding.key_epoch, leaf_certificate_der, self)?;
        self.certificate_pins.insert(
            (binding.peer_id, binding.key_epoch),
            certificate_digest(leaf_certificate_der),
        );
        Ok(())
    }

    /// Require a previously verified Ed25519 certificate binding for this peer epoch.
    pub fn verify_peer_certificate(
        &self,
        peer_id: u64,
        epoch: u64,
        leaf_certificate_der: &[u8],
    ) -> Result<(), IdentityError> {
        if self.peer_epoch(peer_id) != Some(epoch) { return Err(IdentityError::WrongEpoch); }
        let expected = self.certificate_pins.get(&(peer_id, epoch))
            .ok_or(IdentityError::CertificateMismatch)?;
        if *expected != certificate_digest(leaf_certificate_der) {
            return Err(IdentityError::CertificateMismatch);
        }
        Ok(())
    }

    /// Authenticate, authorize by registered peer key, then atomically advance
    /// the peer's monotonic nonce watermark. Call before WAL deserialization/append.
    pub fn validate_frame(&self, frame: &SignedFrame) -> Result<(), IdentityError> {
        let now_ms = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default().as_millis().min(u64::MAX as u128) as u64;
        self.validate_frame_at(frame, now_ms)
    }

    pub fn validate_frame_at(&self, frame: &SignedFrame, now_ms: u64) -> Result<(), IdentityError> {
        let peer = self.peers.get(&frame.body.peer_id).ok_or(IdentityError::UnknownPeer)?;
        if frame.body.protocol != crate::PROTOCOL_ID { return Err(IdentityError::WrongProtocol); }
        if frame.body.key_epoch != peer.active_epoch { return Err(IdentityError::WrongEpoch); }
        if frame.body.nonce <= peer.last_nonce { return Err(IdentityError::Replay); }
        if frame.body.nonce.saturating_sub(peer.last_nonce) > MAX_NONCE_ADVANCE {
            return Err(IdentityError::NonceWindowExceeded);
        }
        if frame.body.previous_digest != peer.last_digest { return Err(IdentityError::ChainMismatch); }
        if frame.body.timestamp.node_id != peer.node_id { return Err(IdentityError::WrongNodeId); }
        if frame.body.timestamp.wall_time_ms > now_ms.saturating_add(MAX_FUTURE_SKEW_MS) {
            return Err(IdentityError::ClockSkew);
        }
        if peer.last_hlc.is_some_and(|last| frame.body.timestamp <= last) {
            return Err(IdentityError::ClockRegression);
        }
        let key = peer.keys.get(&peer.active_epoch).ok_or(IdentityError::WrongEpoch)?;
        frame.verify_signature(key)
    }

    pub fn authenticate_frame(&mut self, frame: &SignedFrame) -> Result<[u8; 32], IdentityError> {
        self.validate_frame(frame)?;
        let digest = frame.digest()?;
        let peer = self.peers.get_mut(&frame.body.peer_id).ok_or(IdentityError::UnknownPeer)?;
        peer.last_nonce = frame.body.nonce;
        peer.last_digest = digest;
        peer.last_hlc = Some(frame.body.timestamp);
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
        self.certificate_pins.retain(|(peer_id, _), _| *peer_id != b.peer_id);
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
        &mut self, peer_id: u64, epoch: u64, nonce: u64,
        digest: [u8; 32], last_hlc: HlcTimestamp,
    ) -> Result<(), IdentityError> {
        let peer = self.peers.get_mut(&peer_id).ok_or(IdentityError::UnknownPeer)?;
        if epoch < peer.active_epoch && nonce <= peer.last_nonce { return Ok(()); }
        if peer.active_epoch != epoch { return Err(IdentityError::WrongEpoch); }
        if last_hlc.node_id != peer.node_id { return Err(IdentityError::WrongNodeId); }
        if nonce < peer.last_nonce { return Ok(()); }
        if nonce == peer.last_nonce && (peer.last_digest != digest || peer.last_hlc != Some(last_hlc)) {
            return Err(IdentityError::ChainMismatch);
        }
        peer.last_nonce = nonce;
        peer.last_digest = digest;
        peer.last_hlc = Some(last_hlc);
        Ok(())
    }

    pub fn verify_peer_signature(
        &self,
        peer_id: u64,
        epoch: u64,
        message: &[u8],
        signature_bytes: &[u8],
    ) -> Result<(), IdentityError> {
        let peer = self.peers.get(&peer_id).ok_or(IdentityError::UnknownPeer)?;
        if peer.active_epoch != epoch { return Err(IdentityError::WrongEpoch); }
        let key = peer.keys.get(&epoch).ok_or(IdentityError::WrongEpoch)?;
        let signature = Signature::from_slice(signature_bytes).map_err(|_| IdentityError::BadSignature)?;
        key.verify(message, &signature).map_err(|_| IdentityError::BadSignature)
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
            timestamp: HlcTimestamp { wall_time_ms: nonce, logical_counter: 0, node_id: peer_node_id(42) },
            previous_digest:[0;32], payload:b"fact".to_vec() }
    }

    #[test]
    fn binds_tls_leaf_certificate_to_registered_ed25519_peer_epoch() {
        let signing = key(14);
        let certificate = b"test leaf certificate DER";
        let binding = CertificateBinding::sign(42, 1, certificate, &signing);
        let mut ring = PeerKeyring::default();
        ring.register_peer(42, 1, signing.verifying_key()).unwrap();
        ring.bind_peer_certificate(&binding, certificate).unwrap();
        assert!(ring.verify_peer_certificate(42, 1, certificate).is_ok());
        assert_eq!(ring.verify_peer_certificate(42, 1, b"different certificate"),
            Err(IdentityError::CertificateMismatch));
        let mut altered = binding;
        altered.signature[0] ^= 1;
        assert!(ring.bind_peer_certificate(&altered, certificate).is_err());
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
        let old_certificate = b"old leaf certificate";
        let old_binding = CertificateBinding::sign(42, 1, old_certificate, &old);
        ring.bind_peer_certificate(&old_binding, old_certificate).unwrap();
        let rotation=SignedKeyRotation::sign(KeyRotationBody {
            protocol:crate::PROTOCOL_ID, peer_id:42, old_epoch:1, new_epoch:2,
            activation_nonce:5, new_public_key:new.verifying_key().to_bytes(),
        },&old).unwrap();
        ring.rotate(&rotation).unwrap();
        assert_eq!(ring.peer_epoch(42),Some(2));
        assert_eq!(ring.verify_peer_certificate(42, 1, old_certificate), Err(IdentityError::WrongEpoch));
        let new_certificate = b"new leaf certificate";
        let new_binding = CertificateBinding::sign(42, 2, new_certificate, &new);
        ring.bind_peer_certificate(&new_binding, new_certificate).unwrap();
        assert!(ring.verify_peer_certificate(42, 2, new_certificate).is_ok());
        let fresh=SignedFrame::sign(body(2,6),&new).unwrap();
        assert!(ring.authenticate_frame(&fresh).is_ok());
        let stale=SignedFrame::sign(body(1,7),&old).unwrap();
        assert_eq!(ring.authenticate_frame(&stale),Err(IdentityError::WrongEpoch));
    }

    #[test]
    fn certificate_binding_pins_leaf_der_to_active_ed25519_peer_key() {
        let signing = key(31);
        let mut ring = PeerKeyring::default();
        ring.register_peer(42, 1, signing.verifying_key()).unwrap();
        let leaf_der = b"test-x509-leaf-certificate-der";
        let binding = CertificateBinding::sign(42, 1, leaf_der, &signing);
        assert!(binding.verify(42, 1, leaf_der, &ring).is_ok());
        assert_eq!(binding.verify(42, 1, b"different-leaf", &ring), Err(IdentityError::CertificateMismatch));
        assert_eq!(binding.verify(99, 1, leaf_der, &ring), Err(IdentityError::CertificateMismatch));
        assert_eq!(binding.verify(42, 2, leaf_der, &ring), Err(IdentityError::CertificateMismatch));
    }

    #[test]
    fn hlc_clock_survives_wall_clock_regression_and_observes_remote_time() {
        let node = peer_node_id(42);
        let mut clock = HlcClock::new(node);
        let first = clock.tick(100);
        let second = clock.tick(90);
        assert!(second > first);
        assert_eq!(second.wall_time_ms, 100);
        let remote = HlcTimestamp { wall_time_ms: 100, logical_counter: 7, node_id: peer_node_id(99) };
        let observed = clock.observe(remote, 80);
        assert_eq!(observed.wall_time_ms, 100);
        assert_eq!(observed.logical_counter, 8);
        assert_eq!(observed.node_id, node);
    }

    #[test]
    fn rejects_future_hlc_and_wrong_node_identity() {
        let signing = key(11);
        let mut ring = PeerKeyring::default();
        ring.register_peer(42, 1, signing.verifying_key()).unwrap();
        let mut future = body(1, 1);
        future.timestamp.wall_time_ms = MAX_FUTURE_SKEW_MS + 1;
        let frame = SignedFrame::sign(future, &signing).unwrap();
        assert_eq!(ring.validate_frame_at(&frame, 0), Err(IdentityError::ClockSkew));
        let mut wrong_node = body(1, 1);
        wrong_node.timestamp.node_id = [99; 32];
        let frame = SignedFrame::sign(wrong_node, &signing).unwrap();
        assert_eq!(ring.validate_frame_at(&frame, 0), Err(IdentityError::WrongNodeId));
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
    fn deterministic_clock_checks_reject_future_skew_and_hlc_regression() {
        let signing = key(15);
        let now = 10_000_u64;
        let mut future_ring = PeerKeyring::default();
        future_ring.register_peer(42, 1, signing.verifying_key()).unwrap();
        let future = SignedFrame::sign(FrameBody {
            protocol: crate::PROTOCOL_ID, peer_id: 42, key_epoch: 1, nonce: 1,
            timestamp: HlcTimestamp {
                wall_time_ms: now + MAX_FUTURE_SKEW_MS + 1,
                logical_counter: 0, node_id: peer_node_id(42),
            },
            previous_digest: [0; 32], payload: b"future".to_vec(),
        }, &signing).unwrap();
        assert_eq!(future_ring.validate_frame_at(&future, now), Err(IdentityError::ClockSkew));

        let mut ring = PeerKeyring::default();
        ring.register_peer(42, 1, signing.verifying_key()).unwrap();
        let first = SignedFrame::sign(body(1, 1), &signing).unwrap();
        ring.authenticate_frame(&first).unwrap();
        let second = SignedFrame::sign(FrameBody {
            protocol: crate::PROTOCOL_ID, peer_id: 42, key_epoch: 1, nonce: 2,
            timestamp: first.body.timestamp,
            previous_digest: first.digest().unwrap(), payload: b"regressed".to_vec(),
        }, &signing).unwrap();
        assert_eq!(ring.validate_frame_at(&second, now), Err(IdentityError::ClockRegression));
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
