//! Deterministic network fault simulator for partition healing and fork detection.
//! This is a test harness, not a consensus protocol or a replacement for runtime admission.
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SimEnvelope {
    pub epoch: u64,
    pub sequence: u64,
    pub sender: [u8; 32],
    pub payload_digest: [u8; 32],
    signature: [u8; 64],
}

impl SimEnvelope {
    pub fn sign(key: &SigningKey, epoch: u64, sequence: u64, payload: &[u8]) -> Self {
        let sender = key.verifying_key().to_bytes();
        let payload_digest: [u8; 32] = Sha256::digest(payload).into();
        let mut envelope = Self {
            epoch,
            sequence,
            sender,
            payload_digest,
            signature: [0; 64],
        };
        envelope.signature = key.sign(&envelope.signing_bytes()).to_bytes();
        envelope
    }

    fn signing_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(8 + 8 + 32 + 32 + 16);
        bytes.extend_from_slice(b"01101983:sim:");
        bytes.extend_from_slice(&self.epoch.to_be_bytes());
        bytes.extend_from_slice(&self.sequence.to_be_bytes());
        bytes.extend_from_slice(&self.sender);
        bytes.extend_from_slice(&self.payload_digest);
        bytes
    }

    fn verify(&self) -> bool {
        let Ok(key) = VerifyingKey::from_bytes(&self.sender) else { return false };
        key.verify(&self.signing_bytes(), &Signature::from_bytes(&self.signature)).is_ok()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SimError {
    InvalidSignature,
    UnauthorizedSigner,
    ByzantineFork { epoch: u64, sequence: u64 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SimDisposition { Accepted, Duplicate }

pub struct SimNode {
    trusted_signers: BTreeSet<[u8; 32]>,
    slots: BTreeMap<([u8; 32], u64, u64), [u8; 32]>,
}

impl SimNode {
    pub fn new(trusted_signers: BTreeSet<[u8; 32]>) -> Self {
        Self { trusted_signers, slots: BTreeMap::new() }
    }

    pub fn ingest(&mut self, envelope: SimEnvelope) -> Result<SimDisposition, SimError> {
        if !envelope.verify() { return Err(SimError::InvalidSignature); }
        if !self.trusted_signers.contains(&envelope.sender) {
            return Err(SimError::UnauthorizedSigner);
        }
        let slot = (envelope.sender, envelope.epoch, envelope.sequence);
        match self.slots.get(&slot) {
            Some(existing) if existing == &envelope.payload_digest => Ok(SimDisposition::Duplicate),
            Some(_) => Err(SimError::ByzantineFork {
                epoch: envelope.epoch,
                sequence: envelope.sequence,
            }),
            None => {
                self.slots.insert(slot, envelope.payload_digest);
                Ok(SimDisposition::Accepted)
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum NetworkError { UnknownNode, LinkDown }

/// A deterministic directed-message simulator with explicit links and queued delivery.
pub struct NetworkSimulator {
    nodes: BTreeMap<String, SimNode>,
    links: BTreeSet<(String, String)>,
    pending: VecDeque<(String, SimEnvelope)>,
}

impl NetworkSimulator {
    pub fn new(nodes: BTreeMap<String, SimNode>) -> Self {
        Self { nodes, links: BTreeSet::new(), pending: VecDeque::new() }
    }

    pub fn connect(&mut self, left: &str, right: &str) {
        self.links.insert((left.to_owned(), right.to_owned()));
        self.links.insert((right.to_owned(), left.to_owned()));
    }

    pub fn partition(&mut self, left: &str, right: &str) {
        self.links.remove(&(left.to_owned(), right.to_owned()));
        self.links.remove(&(right.to_owned(), left.to_owned()));
    }

    pub fn heal_all(&mut self) {
        let names: Vec<_> = self.nodes.keys().cloned().collect();
        for left in &names {
            for right in &names {
                if left != right { self.links.insert((left.clone(), right.clone())); }
            }
        }
    }

    pub fn send(&mut self, from: &str, to: &str, envelope: SimEnvelope) -> Result<(), NetworkError> {
        if !self.nodes.contains_key(from) || !self.nodes.contains_key(to) {
            return Err(NetworkError::UnknownNode);
        }
        if !self.links.contains(&(from.to_owned(), to.to_owned())) {
            return Err(NetworkError::LinkDown);
        }
        self.pending.push_back((to.to_owned(), envelope));
        Ok(())
    }

    pub fn deliver_all(&mut self) -> Vec<(String, Result<SimDisposition, SimError>)> {
        let mut results = Vec::with_capacity(self.pending.len());
        while let Some((destination, envelope)) = self.pending.pop_front() {
            let result = self.nodes.get_mut(&destination)
                .map(|node| node.ingest(envelope))
                .unwrap_or(Err(SimError::UnauthorizedSigner));
            results.push((destination, result));
        }
        results
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;

    #[test]
    fn partition_blocks_delivery_and_healed_link_restores_it() {
        let signer = SigningKey::generate(&mut OsRng);
        let trusted = BTreeSet::from([signer.verifying_key().to_bytes()]);
        let nodes = BTreeMap::from([
            ("node-a".to_owned(), SimNode::new(trusted.clone())),
            ("node-b".to_owned(), SimNode::new(trusted)),
        ]);
        let mut network = NetworkSimulator::new(nodes);
        network.connect("node-a", "node-b");
        network.partition("node-a", "node-b");
        let event = SimEnvelope::sign(&signer, 1, 1, b"partition-heal");
        assert_eq!(network.send("node-a", "node-b", event.clone()), Err(NetworkError::LinkDown));
        assert!(network.deliver_all().is_empty());

        network.heal_all();
        network.send("node-a", "node-b", event).unwrap();
        assert_eq!(network.deliver_all(), vec![("node-b".into(), Ok(SimDisposition::Accepted))]);
    }

    #[test]
    fn conflicting_signed_events_at_one_sender_slot_are_detected_as_byzantine_fork() {
        let signer = SigningKey::generate(&mut OsRng);
        let trusted = BTreeSet::from([signer.verifying_key().to_bytes()]);
        let nodes = BTreeMap::from([
            ("node-a".to_owned(), SimNode::new(trusted.clone())),
            ("node-b".to_owned(), SimNode::new(trusted)),
        ]);
        let mut network = NetworkSimulator::new(nodes);
        network.connect("node-a", "node-b");
        let first = SimEnvelope::sign(&signer, 4, 9, b"branch-left");
        let fork = SimEnvelope::sign(&signer, 4, 9, b"branch-right");
        network.send("node-a", "node-b", first).unwrap();
        assert_eq!(network.deliver_all()[0].1, Ok(SimDisposition::Accepted));
        network.send("node-a", "node-b", fork).unwrap();
        assert_eq!(
            network.deliver_all()[0].1,
            Err(SimError::ByzantineFork { epoch: 4, sequence: 9 })
        );
    }
}
