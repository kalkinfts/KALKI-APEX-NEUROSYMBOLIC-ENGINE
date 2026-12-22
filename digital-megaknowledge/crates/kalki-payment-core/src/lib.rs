//! Deterministic, non-custodial payment-intake domain core.
//!
//! This crate deliberately does not connect to banks, Stripe, Postfix, Redis,
//! an HSM, or customer funds. It provides fixed-point validation, canonical
//! envelope hashing, and a fail-closed outbox state machine for integration
//! behind separately reviewed adapters.

use serde::{Deserialize, Serialize};

pub const MAX_TX_ID_BYTES: usize = 128;
pub const MAX_DESTINATION_REF_BYTES: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaymentIntent {
    pub tx_id: String,
    pub sender_domain: String,
    pub nonce: u64,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    pub amount_minor: u128,
    pub tax_withheld_minor: u128,
    pub payer_country_numeric: u16,
    pub payee_country_numeric: u16,
    /// Opaque token/reference only; never store raw account credentials here.
    pub destination_ref: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    /// Explicitly configured codes; this is not a statutory allowlist.
    pub allowed_countries: Vec<u16>,
    pub max_amount_minor: u128,
    pub max_tax_rate_bps: u32,
    pub max_envelope_ttl_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RejectReason {
    InvalidTransactionId,
    InvalidSenderDomain,
    InvalidNonce,
    InvalidTimeWindow,
    Expired,
    FutureTimestamp,
    ZeroAmount,
    AmountOverPolicyLimit,
    CountryNotAllowed,
    TaxExceedsAmount,
    TaxRateOverPolicyLimit,
    InvalidDestinationReference,
    ArithmeticOverflow,
}

impl PaymentIntent {
    pub fn validate(&self, policy: &Policy, now_ms: u64) -> Result<(), RejectReason> {
        if self.tx_id.is_empty() || self.tx_id.len() > MAX_TX_ID_BYTES {
            return Err(RejectReason::InvalidTransactionId);
        }
        if self.sender_domain.is_empty()
            || self.sender_domain.len() > 253
            || !self.sender_domain.is_ascii()
            || self.sender_domain.bytes().any(|b| b.is_ascii_whitespace())
        {
            return Err(RejectReason::InvalidSenderDomain);
        }
        if self.nonce == 0 {
            return Err(RejectReason::InvalidNonce);
        }
        if self.created_at_ms > now_ms {
            return Err(RejectReason::FutureTimestamp);
        }
        if self.expires_at_ms < now_ms || self.expires_at_ms < self.created_at_ms {
            return Err(RejectReason::Expired);
        }
        let ttl = self.expires_at_ms - self.created_at_ms;
        if ttl == 0 || ttl > policy.max_envelope_ttl_ms {
            return Err(RejectReason::InvalidTimeWindow);
        }
        if self.amount_minor == 0 {
            return Err(RejectReason::ZeroAmount);
        }
        if self.amount_minor > policy.max_amount_minor {
            return Err(RejectReason::AmountOverPolicyLimit);
        }
        if !policy.allowed_countries.contains(&self.payer_country_numeric)
            || !policy.allowed_countries.contains(&self.payee_country_numeric)
        {
            return Err(RejectReason::CountryNotAllowed);
        }
        if self.tax_withheld_minor >= self.amount_minor {
            return Err(RejectReason::TaxExceedsAmount);
        }
        let rate_scaled = self.tax_withheld_minor.checked_mul(10_000)
            .ok_or(RejectReason::ArithmeticOverflow)?;
        let max_tax_scaled = self.amount_minor
            .checked_mul(u128::from(policy.max_tax_rate_bps))
            .ok_or(RejectReason::ArithmeticOverflow)?;
        if rate_scaled > max_tax_scaled {
            return Err(RejectReason::TaxRateOverPolicyLimit);
        }
        if self.destination_ref.is_empty()
            || self.destination_ref.len() > MAX_DESTINATION_REF_BYTES
            || !self.destination_ref.is_ascii()
        {
            return Err(RejectReason::InvalidDestinationReference);
        }
        Ok(())
    }

    /// Stable, versioned binary encoding. Do not replace with Debug or
    /// unordered-map JSON serialization for signature or idempotency inputs.
    pub fn canonical_bytes(&self, policy_hash: &[u8; 32]) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(b"KALKI-PAYMENT-IR\0\x01");
        out.extend_from_slice(policy_hash);
        push_string(&mut out, &self.tx_id);
        push_string(&mut out, &self.sender_domain);
        out.extend_from_slice(&self.nonce.to_be_bytes());
        out.extend_from_slice(&self.created_at_ms.to_be_bytes());
        out.extend_from_slice(&self.expires_at_ms.to_be_bytes());
        out.extend_from_slice(&self.amount_minor.to_be_bytes());
        out.extend_from_slice(&self.tax_withheld_minor.to_be_bytes());
        out.extend_from_slice(&self.payer_country_numeric.to_be_bytes());
        out.extend_from_slice(&self.payee_country_numeric.to_be_bytes());
        push_string(&mut out, &self.destination_ref);
        out
    }

    pub fn idempotency_digest(&self, policy_hash: &[u8; 32]) -> [u8; 32] {
        *blake3::hash(&self.canonical_bytes(policy_hash)).as_bytes()
    }
}

fn push_string(out: &mut Vec<u8>, value: &str) {
    let bytes = value.as_bytes();
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum OutboxState {
    Received,
    Verified,
    CanaryShadow,
    ReadyForDispatch,
    Dispatching,
    Dispatched,
    Settled,
    Rejected,
    Quarantined,
    UnknownNeedsReconciliation,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransitionError {
    TerminalState,
    InvalidTransition { from: OutboxState, to: OutboxState },
}

impl OutboxState {
    pub fn transition(self, next: Self) -> Result<Self, TransitionError> {
        use OutboxState::*;
        let allowed = matches!(
            (self, next),
            (Received, Verified | Rejected | Quarantined)
                | (Verified, CanaryShadow | ReadyForDispatch | Rejected | Quarantined)
                | (CanaryShadow, ReadyForDispatch | Rejected | Quarantined)
                | (ReadyForDispatch, Dispatching | Rejected | Quarantined)
                | (Dispatching, Dispatched | UnknownNeedsReconciliation | Rejected)
                | (Dispatched, Settled | UnknownNeedsReconciliation)
                | (UnknownNeedsReconciliation, Settled | Rejected | Quarantined)
        );
        if allowed {
            Ok(next)
        } else if matches!(self, Settled | Rejected | Quarantined) {
            Err(TransitionError::TerminalState)
        } else {
            Err(TransitionError::InvalidTransition { from: self, to: next })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> Policy {
        Policy {
            allowed_countries: vec![480, 250, 276, 702, 826],
            max_amount_minor: 50_000_000,
            max_tax_rate_bps: 2_000,
            max_envelope_ttl_ms: 300_000,
        }
    }

    fn intent() -> PaymentIntent {
        PaymentIntent {
            tx_id: "tx-001".into(),
            sender_domain: "treasury.example".into(),
            nonce: 1,
            created_at_ms: 1_000,
            expires_at_ms: 60_000,
            amount_minor: 100_000,
            tax_withheld_minor: 1_500,
            payer_country_numeric: 480,
            payee_country_numeric: 250,
            destination_ref: "beneficiary-token-01".into(),
        }
    }

    #[test]
    fn accepts_valid_fixed_point_intent() {
        assert_eq!(intent().validate(&policy(), 2_000), Ok(()));
    }

    #[test]
    fn rejects_expired_or_future_intents() {
        assert_eq!(intent().validate(&policy(), 70_000), Err(RejectReason::Expired));
        let mut future = intent();
        future.created_at_ms = 3_000;
        assert_eq!(future.validate(&policy(), 2_000), Err(RejectReason::FutureTimestamp));
    }

    #[test]
    fn rejects_unapproved_country_and_amount() {
        let mut p = intent();
        p.payee_country_numeric = 999;
        assert_eq!(p.validate(&policy(), 2_000), Err(RejectReason::CountryNotAllowed));
        let mut p = intent();
        p.amount_minor = 50_000_001;
        assert_eq!(p.validate(&policy(), 2_000), Err(RejectReason::AmountOverPolicyLimit));
    }

    #[test]
    fn rejects_fractional_basis_point_over_policy_cap() {
        let mut p = intent();
        p.amount_minor = 10_000;
        p.tax_withheld_minor = 2_001;
        assert_eq!(p.validate(&policy(), 2_000), Err(RejectReason::TaxRateOverPolicyLimit));
    }

    #[test]
    fn rejects_tax_rate_multiplication_overflow() {
        let mut p = intent();
        p.amount_minor = u128::MAX;
        p.tax_withheld_minor = u128::MAX - 1;
        assert_eq!(p.validate(&policy(), 2_000), Err(RejectReason::AmountOverPolicyLimit));
        let mut p = intent();
        p.amount_minor = 1;
        p.tax_withheld_minor = u128::MAX;
        assert_eq!(p.validate(&policy(), 2_000), Err(RejectReason::TaxExceedsAmount));
    }

    #[test]
    fn canonical_digest_is_stable_and_policy_bound() {
        let p = intent();
        let a = p.idempotency_digest(&[1; 32]);
        assert_eq!(a, p.idempotency_digest(&[1; 32]));
        assert_ne!(a, p.idempotency_digest(&[2; 32]));
    }

    #[test]
    fn blocks_dispatch_before_verification() {
        assert!(matches!(
            OutboxState::Received.transition(OutboxState::Dispatching),
            Err(TransitionError::InvalidTransition { .. })
        ));
    }

    #[test]
    fn timeout_requires_reconciliation_not_replay() {
        assert_eq!(
            OutboxState::Dispatching.transition(OutboxState::UnknownNeedsReconciliation),
            Ok(OutboxState::UnknownNeedsReconciliation)
        );
        assert!(matches!(
            OutboxState::UnknownNeedsReconciliation.transition(OutboxState::Dispatching),
            Err(TransitionError::InvalidTransition { .. })
        ));
    }

    #[test]
    fn terminal_states_cannot_be_reopened() {
        assert_eq!(
            OutboxState::Settled.transition(OutboxState::ReadyForDispatch),
            Err(TransitionError::TerminalState)
        );
    }
}
