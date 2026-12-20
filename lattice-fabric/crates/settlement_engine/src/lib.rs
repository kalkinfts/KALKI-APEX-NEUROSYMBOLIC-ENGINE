use blake3::Hasher;
use thiserror::Error;

const LEAF_DOMAIN: &[u8] = b"KALKI-LATTICE-TICK-LEAF-V1";
const NODE_DOMAIN: &[u8] = b"KALKI-LATTICE-MERKLE-NODE-V1";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SettlementError {
    #[error("tick must advance monotonically")]
    TickOutOfOrder,
    #[error("tick exceeds the channel limit")]
    ChannelExhausted,
    #[error("Merkle proof is malformed or does not match the committed root")]
    InvalidMerkleProof,
    #[error("settlement amount overflow")]
    AmountOverflow,
    #[error("channel escrow is insufficient")]
    InsufficientEscrow,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MerkleProof {
    /// Zero-based leaf position in the committed, padded binary tree.
    pub leaf_index: u64,
    /// Number of real leaves in the committed tree.
    pub leaf_count: u64,
    /// Sibling hashes from leaf level to root level.
    pub siblings: Vec<[u8; 32]>,
}

#[derive(Clone, Debug)]
pub struct MicroPaymentChannel {
    pub channel_id: [u8; 32],
    pub merkle_root: [u8; 32],
    pub max_ticks: u64,
    pub rate_per_tick: u128,
    pub last_settled_tick: u64,
    pub escrow_remaining: u128,
}

impl MicroPaymentChannel {
    /// Verify one committed tick in O(log N) hash operations, independent of the
    /// gap since the previous settlement. The Merkle root must be anchored by
    /// the channel's authenticated setup/contract state.
    ///
    /// This proves inclusion of (channel, tick, preimage, receipt_digest), not
    /// correctness of the execution or authenticity of a TEE quote. Those claims
    /// require a separate, independently verified zkVM/attestation result.
    pub fn verify_and_settle_tick(
        &mut self,
        tick_index: u64,
        preimage: [u8; 32],
        receipt_digest: [u8; 32],
        proof: &MerkleProof,
    ) -> Result<u128, SettlementError> {
        if tick_index <= self.last_settled_tick {
            return Err(SettlementError::TickOutOfOrder);
        }
        if tick_index > self.max_ticks {
            return Err(SettlementError::ChannelExhausted);
        }
        if !verify_inclusion(
            self.channel_id,
            tick_index,
            preimage,
            receipt_digest,
            proof,
            self.merkle_root,
        ) {
            return Err(SettlementError::InvalidMerkleProof);
        }

        let elapsed_ticks = tick_index - self.last_settled_tick;
        let due = u128::from(elapsed_ticks)
            .checked_mul(self.rate_per_tick)
            .ok_or(SettlementError::AmountOverflow)?;
        if due > self.escrow_remaining {
            return Err(SettlementError::InsufficientEscrow);
        }

        self.last_settled_tick = tick_index;
        self.escrow_remaining -= due;
        Ok(due)
    }
}

pub fn tick_leaf(
    channel_id: [u8; 32],
    tick_index: u64,
    preimage: [u8; 32],
    receipt_digest: [u8; 32],
) -> [u8; 32] {
    let mut hasher = Hasher::new();
    hasher.update(LEAF_DOMAIN);
    hasher.update(&channel_id);
    hasher.update(&tick_index.to_le_bytes());
    hasher.update(&preimage);
    hasher.update(&receipt_digest);
    *hasher.finalize().as_bytes()
}

pub fn merkle_parent(left: [u8; 32], right: [u8; 32]) -> [u8; 32] {
    let mut hasher = Hasher::new();
    hasher.update(NODE_DOMAIN);
    hasher.update(&left);
    hasher.update(&right);
    *hasher.finalize().as_bytes()
}

pub fn verify_inclusion(
    channel_id: [u8; 32],
    tick_index: u64,
    preimage: [u8; 32],
    receipt_digest: [u8; 32],
    proof: &MerkleProof,
    expected_root: [u8; 32],
) -> bool {
    if proof.leaf_count == 0 || proof.leaf_index >= proof.leaf_count {
        return false;
    }
    let expected_depth = (u64::BITS - (proof.leaf_count - 1).leading_zeros()) as usize;
    if proof.siblings.len() != expected_depth {
        return false;
    }

    let mut index = proof.leaf_index;
    let mut current = tick_leaf(channel_id, tick_index, preimage, receipt_digest);
    for sibling in &proof.siblings {
        current = if index & 1 == 0 {
            merkle_parent(current, *sibling)
        } else {
            merkle_parent(*sibling, current)
        };
        index >>= 1;
    }
    current == expected_root
}

#[cfg(test)]
mod tests {
    use super::*;

    fn two_leaf_tree(
        channel: [u8; 32],
        first: (u64, [u8; 32], [u8; 32]),
        second: (u64, [u8; 32], [u8; 32]),
    ) -> ([u8; 32], MerkleProof, MerkleProof) {
        let left = tick_leaf(channel, first.0, first.1, first.2);
        let right = tick_leaf(channel, second.0, second.1, second.2);
        (
            merkle_parent(left, right),
            MerkleProof {
                leaf_index: 0,
                leaf_count: 2,
                siblings: vec![right],
            },
            MerkleProof {
                leaf_index: 1,
                leaf_count: 2,
                siblings: vec![left],
            },
        )
    }

    #[test]
    fn settles_included_tick_and_charges_only_delta() {
        let channel_id = [7; 32];
        let preimage = [8; 32];
        let receipt = [9; 32];
        let (root, _, proof) = two_leaf_tree(
            channel_id,
            (1, [1; 32], [2; 32]),
            (9, preimage, receipt),
        );
        let mut channel = MicroPaymentChannel {
            channel_id,
            merkle_root: root,
            max_ticks: 9,
            rate_per_tick: 3,
            last_settled_tick: 1,
            escrow_remaining: 100,
        };

        assert_eq!(
            channel.verify_and_settle_tick(9, preimage, receipt, &proof),
            Ok(24)
        );
        assert_eq!(channel.last_settled_tick, 9);
        assert_eq!(channel.escrow_remaining, 76);
    }

    #[test]
    fn rejects_replay_and_bad_root_without_mutating_state() {
        let channel_id = [7; 32];
        let preimage = [8; 32];
        let receipt = [9; 32];
        let (root, _, proof) = two_leaf_tree(
            channel_id,
            (1, [1; 32], [2; 32]),
            (2, preimage, receipt),
        );
        let mut channel = MicroPaymentChannel {
            channel_id,
            merkle_root: root,
            max_ticks: 2,
            rate_per_tick: 1,
            last_settled_tick: 2,
            escrow_remaining: 10,
        };
        assert_eq!(
            channel.verify_and_settle_tick(2, preimage, receipt, &proof),
            Err(SettlementError::TickOutOfOrder)
        );
        assert_eq!(
            channel.verify_and_settle_tick(1, preimage, receipt, &proof),
            Err(SettlementError::InvalidMerkleProof)
        );
        assert_eq!(channel.last_settled_tick, 2);
        assert_eq!(channel.escrow_remaining, 10);
    }

    #[test]
    fn rejects_overspend_without_mutating_state() {
        let channel_id = [7; 32];
        let preimage = [8; 32];
        let receipt = [9; 32];
        let (root, _, proof) = two_leaf_tree(
            channel_id,
            (1, [1; 32], [2; 32]),
            (9, preimage, receipt),
        );
        let mut channel = MicroPaymentChannel {
            channel_id,
            merkle_root: root,
            max_ticks: 9,
            rate_per_tick: 100,
            last_settled_tick: 1,
            escrow_remaining: 5,
        };
        assert_eq!(
            channel.verify_and_settle_tick(9, preimage, receipt, &proof),
            Err(SettlementError::InsufficientEscrow)
        );
        assert_eq!(channel.last_settled_tick, 1);
        assert_eq!(channel.escrow_remaining, 5);
    }
}
