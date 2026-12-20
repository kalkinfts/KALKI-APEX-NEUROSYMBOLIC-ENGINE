use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ChannelError {
    #[error("voucher nonce must increase")]
    StaleNonce,
    #[error("cumulative amount cannot decrease")]
    AmountRegression,
    #[error("signature is invalid")]
    InvalidSignature,
    #[error("channel identifier mismatch")]
    WrongChannel,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Voucher {
    pub channel_id: [u8; 32],
    pub nonce: u64,
    pub cumulative_amount: u128,
    pub state_hash: [u8; 32],
    pub signature: [u8; 64],
}

impl Voucher {
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"KALKI-LATTICE-VOUCHER-V1");
        h.update(self.channel_id);
        h.update(self.nonce.to_le_bytes());
        h.update(self.cumulative_amount.to_le_bytes());
        h.update(self.state_hash);
        h.finalize().into()
    }

    pub fn verify(
        &self,
        channel: &[u8; 32],
        previous_nonce: u64,
        previous_amount: u128,
        buyer: &VerifyingKey,
    ) -> Result<(), ChannelError> {
        if &self.channel_id != channel {
            return Err(ChannelError::WrongChannel);
        }
        if self.nonce <= previous_nonce {
            return Err(ChannelError::StaleNonce);
        }
        if self.cumulative_amount < previous_amount {
            return Err(ChannelError::AmountRegression);
        }
        let sig = Signature::from_bytes(&self.signature);
        buyer
            .verify(&self.signing_digest(), &sig)
            .map_err(|_| ChannelError::InvalidSignature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SECRET_KEY_LENGTH;
    use ed25519_dalek::{Signer, SigningKey};

    fn signed_voucher() -> (Voucher, SigningKey) {
        let sk = SigningKey::from_bytes(&[7u8; SECRET_KEY_LENGTH]);
        let mut v = Voucher {
            channel_id: [9; 32],
            nonce: 1,
            cumulative_amount: 42,
            state_hash: [3; 32],
            signature: [0; 64],
        };
        v.signature = sk.sign(&v.signing_digest()).to_bytes();
        (v, sk)
    }

    #[test]
    fn accepts_valid_monotonic_voucher() {
        let (v, sk) = signed_voucher();
        assert_eq!(v.verify(&[9; 32], 0, 0, &sk.verifying_key()), Ok(()));
    }

    #[test]
    fn rejects_replay_and_amount_regression() {
        let (v, sk) = signed_voucher();
        assert_eq!(
            v.verify(&[9; 32], 1, 0, &sk.verifying_key()),
            Err(ChannelError::StaleNonce)
        );
        assert_eq!(
            v.verify(&[9; 32], 0, 43, &sk.verifying_key()),
            Err(ChannelError::AmountRegression)
        );
    }

    #[test]
    fn rejects_wrong_channel() {
        let (v, sk) = signed_voucher();
        assert_eq!(
            v.verify(&[8; 32], 0, 0, &sk.verifying_key()),
            Err(ChannelError::WrongChannel)
        );
    }
}
