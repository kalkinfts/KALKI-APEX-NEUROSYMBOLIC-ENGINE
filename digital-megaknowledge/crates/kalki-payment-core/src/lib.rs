//! Deterministic, non-custodial payment-intake domain core.
//!
//! This crate deliberately does not connect to banks, Stripe, Postfix, Redis,
//! an HSM, or customer funds. It provides fixed-point validation, canonical
//! envelope hashing, and a fail-closed outbox state machine for integration
//! behind separately reviewed adapters.

pub mod pain001;
pub mod stateful_admission;

use serde::{Deserialize, Serialize};

pub const MAX_TX_ID_BYTES: usize = 128;
pub const MAX_DESTINATION_REF_BYTES: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaymentIntent {
    pub tx_id: String,
    pub sender_domain: String,
    /// Set only from receiving-MTA DKIM+DMARC verification, never message headers.
    pub authentication_passed: bool,
    pub nonce: u64,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    pub amount_minor: u128,
    pub tax_withheld_minor: u128,
    pub vat_exempt: bool,
    /// Count of distinct trusted signatures already verified over this IR digest.
    pub verified_signer_count: u32,
    pub payer_country_numeric: u16,
    pub payee_country_numeric: u16,
    /// Opaque token/reference only; never store raw account credentials here.
    pub destination_ref: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    /// Explicitly configured codes; this is not a statutory allowlist.
    pub allowed_countries: Vec<u16>,
    pub trusted_sender_domains: Vec<String>,
    pub max_amount_minor: u128,
    pub tax_rate_bps: u32,
    pub threshold_minor: u128,
    pub signatures_below: u32,
    pub signatures_at_or_above: u32,
    pub max_envelope_ttl_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RejectReason {
    InvalidTransactionId,
    InvalidSenderDomain,
    AuthenticationFailed,
    InsufficientSignatures,
    InvalidNonce,
    InvalidTimeWindow,
    Expired,
    FutureTimestamp,
    ZeroAmount,
    AmountOverPolicyLimit,
    CountryNotAllowed,
    TaxExceedsAmount,
    TaxMismatch,
    InvalidDestinationReference,
    ArithmeticOverflow,
}

fn valid_dns_domain(domain: &str) -> bool {
    if domain.is_empty() || domain.len() > 253 || !domain.is_ascii() || domain != domain.to_ascii_lowercase() {
        return false;
    }
    domain.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
            && label.as_bytes().last().is_some_and(u8::is_ascii_alphanumeric)
            && label.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

impl PaymentIntent {
    pub fn validate(&self, policy: &Policy, now_ms: u64) -> Result<(), RejectReason> {
        if self.tx_id.is_empty() || self.tx_id.len() > MAX_TX_ID_BYTES {
            return Err(RejectReason::InvalidTransactionId);
        }
        if !valid_dns_domain(&self.sender_domain) {
            return Err(RejectReason::InvalidSenderDomain);
        }
        if !self.authentication_passed {
            return Err(RejectReason::AuthenticationFailed);
        }
        if !policy.trusted_sender_domains.iter().any(|d| d == &self.sender_domain) {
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
        let required_signers = if self.amount_minor >= policy.threshold_minor {
            policy.signatures_at_or_above
        } else {
            policy.signatures_below
        };
        if self.verified_signer_count < required_signers {
            return Err(RejectReason::InsufficientSignatures);
        }
        if self.tax_withheld_minor >= self.amount_minor {
            return Err(RejectReason::TaxExceedsAmount);
        }
        let expected_tax = if self.payer_country_numeric == self.payee_country_numeric || self.vat_exempt {
            0
        } else {
            self.amount_minor
                .checked_mul(u128::from(policy.tax_rate_bps))
                .and_then(|value| value.checked_add(9_999))
                .ok_or(RejectReason::ArithmeticOverflow)?
                / 10_000
        };
        if self.tax_withheld_minor != expected_tax {
            return Err(RejectReason::TaxMismatch);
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
        out.push(u8::from(self.authentication_passed));
        out.extend_from_slice(&self.nonce.to_be_bytes());
        out.extend_from_slice(&self.created_at_ms.to_be_bytes());
        out.extend_from_slice(&self.expires_at_ms.to_be_bytes());
        out.extend_from_slice(&self.amount_minor.to_be_bytes());
        out.extend_from_slice(&self.tax_withheld_minor.to_be_bytes());
        out.push(u8::from(self.vat_exempt));
        out.extend_from_slice(&self.verified_signer_count.to_be_bytes());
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
            trusted_sender_domains: vec!["treasury.example".into()],
            max_amount_minor: 50_000_000,
            tax_rate_bps: 2_000,
            threshold_minor: 1_000_000,
            signatures_below: 1,
            signatures_at_or_above: 2,
            max_envelope_ttl_ms: 300_000,
        }
    }

    fn intent() -> PaymentIntent {
        PaymentIntent {
            tx_id: "tx-001".into(),
            sender_domain: "treasury.example".into(),
            authentication_passed: true,
            nonce: 1,
            created_at_ms: 1_000,
            expires_at_ms: 60_000,
            amount_minor: 100_000,
            tax_withheld_minor: 20_000,
            vat_exempt: false,
            verified_signer_count: 1,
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
        assert_eq!(p.validate(&policy(), 2_000), Err(RejectReason::TaxMismatch));
    }

    #[test]
    fn rejects_tax_equal_to_or_greater_than_gross_amount() {
        let mut p = intent();
        p.tax_withheld_minor = p.amount_minor;
        assert_eq!(p.validate(&policy(), 2_000), Err(RejectReason::TaxExceedsAmount));
    }

    #[test]
    fn rejects_untrusted_sender_and_failed_mta_authentication() {
        let mut p = intent();
        p.sender_domain = "attacker.example".into();
        assert_eq!(p.validate(&policy(), 2_000), Err(RejectReason::InvalidSenderDomain));
        let mut p = intent();
        p.authentication_passed = false;
        assert_eq!(p.validate(&policy(), 2_000), Err(RejectReason::AuthenticationFailed));
    }

    #[test]
    fn enforces_distinct_signer_count_at_threshold() {
        let mut p = intent();
        p.amount_minor = 1_000_000;
        p.tax_withheld_minor = 200_000;
        p.verified_signer_count = 1;
        assert_eq!(p.validate(&policy(), 2_000), Err(RejectReason::InsufficientSignatures));
        p.verified_signer_count = 2;
        assert_eq!(p.validate(&policy(), 2_000), Ok(()));
    }

    #[test]
    fn same_country_tax_is_zero_and_exemption_is_explicit() {
        let mut p = intent();
        p.payer_country_numeric = p.payee_country_numeric;
        p.tax_withheld_minor = 0;
        assert_eq!(p.validate(&policy(), 2_000), Ok(()));
        let mut p = intent();
        p.vat_exempt = true;
        p.tax_withheld_minor = 0;
        assert_eq!(p.validate(&policy(), 2_000), Ok(()));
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
