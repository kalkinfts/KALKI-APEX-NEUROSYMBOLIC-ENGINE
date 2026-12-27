//! Canonical EVM dust observation encoding.
//!
//! The canonical byte sequence is the artifact submitted to the existing OIDC
//! artifact verifier. Its SHA-256 digest is therefore the SLSA subject digest.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use utopia_01101983::{Fact, Term};

pub const OBSERVATION_VERSION: u8 = 1;
const U256_MAX_DECIMAL: &str =
    "115792089237316195423570985008687907853269984665640564039457584007913129639935";

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ObservationError {
    #[error("unsupported observation version")]
    UnsupportedVersion,
    #[error("chain id is outside the supported signed Datalog range")]
    ChainIdOutOfBounds,
    #[error("block height is outside the supported signed Datalog range")]
    BlockHeightOutOfBounds,
    #[error("observation nonce is outside the supported signed Datalog range")]
    NonceOutOfBounds,
    #[error("invalid canonical EVM address")]
    InvalidAddress,
    #[error("invalid canonical token contract")]
    InvalidToken,
    #[error("amount must be a positive canonical U256 decimal string")]
    InvalidAmount,
    #[error("canonical field exceeds the u16 length limit")]
    FieldTooLong,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CanonicalObservation {
    pub version: u8,
    pub chain_id: u64,
    pub address: String,
    pub token_contract: String,
    pub amount_str: String,
    pub block_height: u64,
    pub observation_nonce: u64,
}

impl CanonicalObservation {
    pub fn validate(&self) -> Result<(), ObservationError> {
        if self.version != OBSERVATION_VERSION {
            return Err(ObservationError::UnsupportedVersion);
        }
        if self.chain_id > i64::MAX as u64 {
            return Err(ObservationError::ChainIdOutOfBounds);
        }
        if self.block_height > i64::MAX as u64 {
            return Err(ObservationError::BlockHeightOutOfBounds);
        }
        if self.observation_nonce > i64::MAX as u64 {
            return Err(ObservationError::NonceOutOfBounds);
        }
        if !is_canonical_evm_address(&self.address) {
            return Err(ObservationError::InvalidAddress);
        }
        if self.token_contract != "NATIVE" && !is_canonical_evm_address(&self.token_contract) {
            return Err(ObservationError::InvalidToken);
        }
        if !is_canonical_u256(&self.amount_str) {
            return Err(ObservationError::InvalidAmount);
        }
        Ok(())
    }

    /// Canonical format:
    /// version:u8 | chain_id:u64-LE |
    /// address_len:u16-LE | address:UTF-8 |
    /// token_len:u16-LE | token:UTF-8 |
    /// amount_len:u16-LE | amount:ASCII |
    /// block_height:u64-LE | observation_nonce:u64-LE.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, ObservationError> {
        self.validate()?;
        let address = self.address.as_bytes();
        let token = self.token_contract.as_bytes();
        let amount = self.amount_str.as_bytes();

        let address_len = u16::try_from(address.len()).map_err(|_| ObservationError::FieldTooLong)?;
        let token_len = u16::try_from(token.len()).map_err(|_| ObservationError::FieldTooLong)?;
        let amount_len = u16::try_from(amount.len()).map_err(|_| ObservationError::FieldTooLong)?;

        let mut out = Vec::with_capacity(
            1 + 8 + 2 + address.len() + 2 + token.len() + 2 + amount.len() + 8 + 8,
        );
        out.push(self.version);
        out.extend_from_slice(&self.chain_id.to_le_bytes());
        out.extend_from_slice(&address_len.to_le_bytes());
        out.extend_from_slice(address);
        out.extend_from_slice(&token_len.to_le_bytes());
        out.extend_from_slice(token);
        out.extend_from_slice(&amount_len.to_le_bytes());
        out.extend_from_slice(amount);
        out.extend_from_slice(&self.block_height.to_le_bytes());
        out.extend_from_slice(&self.observation_nonce.to_le_bytes());
        Ok(out)
    }

    /// SHA-256, matching the existing OIDC receipt and SLSA subject contract.
    pub fn compute_artifact_sha256(&self) -> Result<[u8; 32], ObservationError> {
        Ok(Sha256::digest(self.to_canonical_bytes()?).into())
    }

    pub fn to_datalog_fact(&self) -> Result<Fact, ObservationError> {
        self.validate()?;
        Ok(Fact {
            predicate: "evm_dust".to_owned(),
            args: vec![
                Term::Int(self.chain_id as i64),
                Term::Atom(self.address.clone()),
                Term::Atom(self.token_contract.clone()),
                Term::Atom(self.amount_str.clone()),
                Term::Int(self.block_height as i64),
                Term::Int(self.observation_nonce as i64),
            ],
        })
    }
}

fn is_canonical_evm_address(value: &str) -> bool {
    value.len() == 42
        && value.starts_with("0x")
        && value[2..].bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_canonical_u256(value: &str) -> bool {
    if value.is_empty() || value.len() > 78 || !value.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if value == "0" || (value.len() > 1 && value.starts_with('0')) {
        return false;
    }
    value.len() < U256_MAX_DECIMAL.len()
        || (value.len() == U256_MAX_DECIMAL.len() && value <= U256_MAX_DECIMAL)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn observation() -> CanonicalObservation {
        CanonicalObservation {
            version: OBSERVATION_VERSION,
            chain_id: 1,
            address: "0x1234567890abcdef1234567890abcdef12345678".into(),
            token_contract: "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48".into(),
            amount_str: "50000".into(),
            block_height: 19_000_000,
            observation_nonce: 7,
        }
    }

    #[test]
    fn canonical_encoding_is_deterministic_and_hashes_with_sha256() {
        let value = observation();
        assert_eq!(value.to_canonical_bytes().unwrap(), value.to_canonical_bytes().unwrap());
        assert_eq!(
            hex::encode(value.compute_artifact_sha256().unwrap()),
            hex::encode(Sha256::digest(value.to_canonical_bytes().unwrap()))
        );
    }

    #[test]
    fn rejects_noncanonical_addresses_and_amounts() {
        let mut value = observation();
        value.address = "0x1234567890ABCDEF1234567890ABCDEF12345678".into();
        assert_eq!(value.validate(), Err(ObservationError::InvalidAddress));

        let mut value = observation();
        value.amount_str = "0005".into();
        assert_eq!(value.validate(), Err(ObservationError::InvalidAmount));

        let mut value = observation();
        value.amount_str = format!("{}0", U256_MAX_DECIMAL);
        assert_eq!(value.validate(), Err(ObservationError::InvalidAmount));
    }

    #[test]
    fn rejects_values_that_cannot_be_represented_as_datalog_integers() {
        let mut value = observation();
        value.observation_nonce = i64::MAX as u64 + 1;
        assert_eq!(value.to_datalog_fact(), Err(ObservationError::NonceOutOfBounds));
    }

    #[test]
    fn maps_to_the_actual_utopia_fact_and_term_types() {
        let fact = observation().to_datalog_fact().unwrap();
        assert_eq!(fact.predicate, "evm_dust");
        assert_eq!(fact.args.len(), 6);
        assert_eq!(fact.args[0], Term::Int(1));
    }
}
