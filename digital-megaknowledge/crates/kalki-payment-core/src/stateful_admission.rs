//! PostgreSQL-serialized stateful admission and proof-carrying receipt envelope.
//!
//! The kernel and receipt signer are injected interfaces. No guessed Lean ABI,
//! software test key, SMTP listener, HSM, or settlement network is embedded here.
//! Production callers must supply independently verified implementations.

use crate::PaymentIntent;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use sqlx::{PgPool, Row};
use std::fmt;

#[derive(Debug)]
pub enum AdmissionError {
    Database(sqlx::Error),
    InvalidInput(&'static str),
    PolicyMismatch,
    UnknownEntity,
    DisabledEntity,
    NonceMismatch,
    KernelRejected,
    KernelFailure(String),
    ReceiptSigningFailure(String),
    ArithmeticOverflow,
    SerializationFailure,
    ReservationRejected,
    InvalidApprovalSignature,
}

impl fmt::Display for AdmissionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for AdmissionError {}
impl From<sqlx::Error> for AdmissionError {
    fn from(value: sqlx::Error) -> Self { Self::Database(value) }
}

#[derive(Debug, Clone)]
pub struct AdmissionSnapshot {
    pub entity_id: String,
    pub rolling_24h_volume_minor: u128,
    pub last_nonce: u64,
    pub rolling_cap_minor: u128,
    pub multisig_threshold_minor: u128,
    pub signatures_below_threshold: u32,
    pub signatures_at_threshold: u32,
    pub policy_hash: [u8; 32],
    pub current_time_ms: u64,
}

#[derive(Debug, Clone)]
pub struct KernelDecision {
    pub admitted: bool,
    pub kernel_build_hash: [u8; 32],
    pub theorem_id: String,
}

/// Implement with the pinned Lean build through a generated C shim.
/// Never construct Lean heap objects directly in Rust.
pub trait StatefulKernel: Send + Sync {
    fn evaluate(
        &self,
        intent: &PaymentIntent,
        snapshot: &AdmissionSnapshot,
        verified_signer_count: u32,
    ) -> Result<KernelDecision, String>;
}

/// Implement with a PKCS#11/HSM-backed signing key in production.
/// Test-only signers must never be configured in a live deployment.
#[derive(Debug, Clone)]
pub struct ApprovalSignature {
    pub signer_id: String,
    pub signature: Vec<u8>,
}

pub trait ReceiptSigner: Send + Sync {
    fn key_id(&self) -> &str;
    fn sign_digest(&self, digest: &[u8; 32]) -> Result<Vec<u8>, String>;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifiedApprovalReceipt {
    pub signer_id: String,
    pub signature_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdmissionReceipt {
    pub schema_version: u32,
    pub transaction_id: String,
    pub entity_id: String,
    pub idempotency_digest_hex: String,
    pub envelope_digest_hex: String,
    pub state_before_digest_hex: String,
    pub state_after_digest_hex: String,
    pub policy_digest_hex: String,
    pub kernel_build_digest_hex: String,
    pub theorem_id: String,
    pub rolling_window_ms: u64,
    pub rolling_volume_before_minor: String,
    pub transaction_amount_minor: String,
    pub rolling_volume_after_minor: String,
    pub nonce_before: u64,
    pub nonce_after: u64,
    pub decision_time_ms: u64,
    pub decision: String,
    pub verified_signer_ids: Vec<String>,
    pub verified_approvals: Vec<VerifiedApprovalReceipt>,
}

#[derive(Debug, Clone)]
pub struct AdmissionResult {
    pub idempotency_digest: [u8; 32],
    pub receipt_digest: [u8; 32],
    pub receipt_signature: Vec<u8>,
    pub receipt_key_id: String,
    pub receipt: AdmissionReceipt,
}

pub struct StatefulAdmissionService<K, S> {
    pub db: PgPool,
    pub kernel: K,
    pub signer: S,
    pub expected_policy_hash: [u8; 32],
    pub trusted_signers: HashMap<String, VerifyingKey>,
    pub canary_mode: bool,
}

fn parse_u128(row_value: String) -> Result<u128, AdmissionError> {
    row_value.parse().map_err(|_| AdmissionError::InvalidInput("database numeric outside u128 domain"))
}

fn state_digest(
    entity_id: &str,
    rolling_volume: u128,
    nonce: u64,
    policy_hash: &[u8; 32],
) -> [u8; 32] {
    let mut bytes = Vec::with_capacity(128);
    bytes.extend_from_slice(b"KALKI-PCSE-STATE\0\x01");
    bytes.extend_from_slice(&(entity_id.len() as u32).to_be_bytes());
    bytes.extend_from_slice(entity_id.as_bytes());
    bytes.extend_from_slice(&rolling_volume.to_be_bytes());
    bytes.extend_from_slice(&nonce.to_be_bytes());
    bytes.extend_from_slice(policy_hash);
    *blake3::hash(&bytes).as_bytes()
}


/// Independently verifies the receipt signature, canonical envelope, state
/// transition, and every distinct Ed25519 approval recorded in the receipt.
pub fn verify_admission_receipt(
    receipt: &AdmissionReceipt,
    receipt_signature: &[u8],
    receipt_verifying_key: &VerifyingKey,
    intent: &PaymentIntent,
    policy_hash: &[u8; 32],
    trusted_signers: &HashMap<String, VerifyingKey>,
) -> Result<[u8; 32], AdmissionError> {
    if receipt.schema_version != 1
        || receipt.decision != "ADMITTED"
        || receipt.transaction_id != intent.tx_id
        || receipt.policy_digest_hex != hex::encode(policy_hash)
        || receipt.rolling_window_ms != 86_400_000
        || receipt.theorem_id.is_empty()
    {
        return Err(AdmissionError::SerializationFailure);
    }

    let envelope_digest = *blake3::hash(&intent.canonical_bytes(policy_hash)).as_bytes();
    if receipt.envelope_digest_hex != hex::encode(envelope_digest)
        || receipt.idempotency_digest_hex != hex::encode(envelope_digest)
    {
        return Err(AdmissionError::SerializationFailure);
    }

    let before_volume: u128 = receipt.rolling_volume_before_minor.parse()
        .map_err(|_| AdmissionError::SerializationFailure)?;
    let amount: u128 = receipt.transaction_amount_minor.parse()
        .map_err(|_| AdmissionError::SerializationFailure)?;
    let after_volume: u128 = receipt.rolling_volume_after_minor.parse()
        .map_err(|_| AdmissionError::SerializationFailure)?;
    if amount != intent.amount_minor
        || before_volume.checked_add(amount) != Some(after_volume)
        || receipt.nonce_after != receipt.nonce_before.checked_add(1)
            .ok_or(AdmissionError::ArithmeticOverflow)?
    {
        return Err(AdmissionError::SerializationFailure);
    }

    let before = state_digest(&receipt.entity_id, before_volume, receipt.nonce_before, policy_hash);
    let after = state_digest(&receipt.entity_id, after_volume, receipt.nonce_after, policy_hash);
    if receipt.state_before_digest_hex != hex::encode(before)
        || receipt.state_after_digest_hex != hex::encode(after)
    {
        return Err(AdmissionError::SerializationFailure);
    }

    let mut seen = HashSet::new();
    for approval in &receipt.verified_approvals {
        if !seen.insert(approval.signer_id.clone()) {
            return Err(AdmissionError::InvalidApprovalSignature);
        }
        let key = trusted_signers.get(&approval.signer_id)
            .ok_or(AdmissionError::InvalidApprovalSignature)?;
        let bytes = hex::decode(&approval.signature_hex)
            .map_err(|_| AdmissionError::InvalidApprovalSignature)?;
        let signature = Signature::from_slice(&bytes)
            .map_err(|_| AdmissionError::InvalidApprovalSignature)?;
        key.verify(&envelope_digest, &signature)
            .map_err(|_| AdmissionError::InvalidApprovalSignature)?;
    }
    let mut receipt_ids = receipt.verified_signer_ids.clone();
    receipt_ids.sort();
    let mut approval_ids: Vec<String> = receipt.verified_approvals.iter()
        .map(|a| a.signer_id.clone()).collect();
    approval_ids.sort();
    if receipt_ids != approval_ids || receipt_ids.len() != seen.len() {
        return Err(AdmissionError::InvalidApprovalSignature);
    }

    let bytes = serde_json::to_vec(receipt)
        .map_err(|_| AdmissionError::SerializationFailure)?;
    let digest = *blake3::hash(&bytes).as_bytes();
    let signature = Signature::from_slice(receipt_signature)
        .map_err(|_| AdmissionError::ReceiptSigningFailure("invalid receipt signature encoding".into()))?;
    receipt_verifying_key.verify(&digest, &signature)
        .map_err(|_| AdmissionError::ReceiptSigningFailure("receipt signature mismatch".into()))?;
    Ok(digest)
}

impl<K: StatefulKernel, S: ReceiptSigner> StatefulAdmissionService<K, S> {
    /// Evaluates and reserves one intent while holding the per-entity PostgreSQL
    /// policy row lock. Reservation and outbox receipt commit atomically.
    pub async fn admit(
        &self,
        entity_id: &str,
        intent: &PaymentIntent,
        approvals: &[ApprovalSignature],
    ) -> Result<AdmissionResult, AdmissionError> {
        if entity_id.is_empty() || entity_id.len() > 128 {
            return Err(AdmissionError::InvalidInput("invalid entity id"));
        }
        if intent.nonce == 0 || intent.amount_minor == 0 {
            return Err(AdmissionError::InvalidInput("nonce and amount must be positive"));
        }
        if intent.tx_id.is_empty() || intent.tx_id.len() > 128 {
            return Err(AdmissionError::InvalidInput("invalid transaction id"));
        }

        // Verify unique Ed25519 identities over the canonical envelope before
        // entering the serialized DB critical section. Never trust a count in email IR.
        let envelope_bytes = intent.canonical_bytes(&self.expected_policy_hash);
        let envelope_digest = *blake3::hash(&envelope_bytes).as_bytes();
        let mut seen_signers = HashSet::new();
        let mut verified_signer_ids = Vec::new();
        for approval in approvals {
            if !seen_signers.insert(approval.signer_id.clone()) {
                return Err(AdmissionError::InvalidApprovalSignature);
            }
            let key = self.trusted_signers.get(&approval.signer_id)
                .ok_or(AdmissionError::InvalidApprovalSignature)?;
            let signature = Signature::from_slice(&approval.signature)
                .map_err(|_| AdmissionError::InvalidApprovalSignature)?;
            key.verify(&envelope_digest, &signature)
                .map_err(|_| AdmissionError::InvalidApprovalSignature)?;
            verified_signer_ids.push(approval.signer_id.clone());
        }
        verified_signer_ids.sort();
        let verified_signer_count = u32::try_from(verified_signer_ids.len())
            .map_err(|_| AdmissionError::InvalidInput("too many approvals"))?;

        let mut tx = self.db.begin().await?;

        // Lock the policy row first. Every admission for this entity serializes
        // on this row before observing rolling spend or advancing the nonce.
        let row = sqlx::query(
            r#"
            SELECT p.rolling_cap_minor::text AS rolling_cap,
                   p.multisig_threshold_minor::text AS multisig_threshold,
                   p.signers_below_threshold,
                   p.signers_at_threshold,
                   p.last_nonce::text AS last_nonce,
                   encode(p.policy_hash, 'hex') AS policy_hash_hex,
                   p.enabled
            FROM entity_velocity_policy p
            WHERE p.entity_id = $1
            FOR UPDATE OF p
            "#,
        )
        .bind(entity_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(AdmissionError::UnknownEntity)?;

        let enabled: bool = row.try_get("enabled")?;
        if !enabled { return Err(AdmissionError::DisabledEntity); }

        let policy_hex: String = row.try_get("policy_hash_hex")?;
        let policy_bytes = hex::decode(policy_hex).map_err(|_| AdmissionError::PolicyMismatch)?;
        if policy_bytes.as_slice() != self.expected_policy_hash {
            return Err(AdmissionError::PolicyMismatch);
        }

        let time_row = sqlx::query("SELECT clock_timestamp()::text AS admission_time")
            .fetch_one(&mut *tx).await?;
        let admission_time: String = time_row.try_get("admission_time")?;
        let snapshot_row = sqlx::query(
            r#"SELECT COALESCE(SUM(amount_minor), 0)::text AS rolling_volume,
                      (extract(epoch FROM $1::timestamptz) * 1000)::bigint AS now_ms
               FROM entity_velocity_reservation
               WHERE entity_id = $2 AND active = true
                 AND reserved_at > $1::timestamptz - INTERVAL '24 hours'
                 AND reserved_at <= $1::timestamptz"#,
        ).bind(&admission_time).bind(entity_id).fetch_one(&mut *tx).await?;
        let rolling = parse_u128(snapshot_row.try_get("rolling_volume")?)?;
        let cap = parse_u128(row.try_get("rolling_cap")?)?;
        let threshold = parse_u128(row.try_get("multisig_threshold")?)?;
        let last_nonce: u64 = row.try_get::<String, _>("last_nonce")?
            .parse().map_err(|_| AdmissionError::InvalidInput("invalid ledger nonce"))?;
        let now_ms: i64 = snapshot_row.try_get("now_ms")?;
        let current_time_ms = u64::try_from(now_ms)
            .map_err(|_| AdmissionError::InvalidInput("database clock before Unix epoch"))?;

        if intent.nonce != last_nonce.checked_add(1).ok_or(AdmissionError::ArithmeticOverflow)? {
            return Err(AdmissionError::NonceMismatch);
        }
        let projected = rolling.checked_add(intent.amount_minor)
            .ok_or(AdmissionError::ArithmeticOverflow)?;

        let snapshot = AdmissionSnapshot {
            entity_id: entity_id.to_owned(),
            rolling_24h_volume_minor: rolling,
            last_nonce,
            rolling_cap_minor: cap,
            multisig_threshold_minor: threshold,
            signatures_below_threshold: row.try_get::<i32, _>("signers_below_threshold")?
                .try_into().map_err(|_| AdmissionError::InvalidInput("negative signer threshold"))?,
            signatures_at_threshold: row.try_get::<i32, _>("signers_at_threshold")?
                .try_into().map_err(|_| AdmissionError::InvalidInput("negative signer threshold"))?,
            policy_hash: self.expected_policy_hash,
            current_time_ms,
        };

        let decision = self.kernel.evaluate(intent, &snapshot, verified_signer_count)
            .map_err(AdmissionError::KernelFailure)?;
        if !decision.admitted { return Err(AdmissionError::KernelRejected); }

        // Independently recompute the critical cumulative predicates before
        // asking SQL to reserve. The database function repeats these checks.
        let required = if projected >= threshold {
            snapshot.signatures_at_threshold
        } else {
            snapshot.signatures_below_threshold
        };
        if projected > cap || verified_signer_count < required {
            return Err(AdmissionError::KernelRejected);
        }

        let idempotency_digest = envelope_digest;
        let before_digest = state_digest(entity_id, rolling, last_nonce, &self.expected_policy_hash);
        let after_digest = state_digest(entity_id, projected, intent.nonce, &self.expected_policy_hash);

        let receipt = AdmissionReceipt {
            schema_version: 1,
            transaction_id: intent.tx_id.clone(),
            entity_id: entity_id.to_owned(),
            idempotency_digest_hex: hex::encode(idempotency_digest),
            envelope_digest_hex: hex::encode(envelope_digest),
            state_before_digest_hex: hex::encode(before_digest),
            state_after_digest_hex: hex::encode(after_digest),
            policy_digest_hex: hex::encode(self.expected_policy_hash),
            kernel_build_digest_hex: hex::encode(decision.kernel_build_hash),
            theorem_id: decision.theorem_id,
            rolling_window_ms: 86_400_000,
            rolling_volume_before_minor: rolling.to_string(),
            transaction_amount_minor: intent.amount_minor.to_string(),
            rolling_volume_after_minor: projected.to_string(),
            nonce_before: last_nonce,
            nonce_after: intent.nonce,
            decision_time_ms: current_time_ms,
            decision: "ADMITTED".to_owned(),
            verified_signer_ids: verified_signer_ids.clone(),
            verified_approvals: approvals.iter().map(|approval| VerifiedApprovalReceipt {
                signer_id: approval.signer_id.clone(),
                signature_hex: hex::encode(&approval.signature),
            }).collect(),
        };
        let receipt_payload = serde_json::to_value(&receipt)
            .map_err(|_| AdmissionError::SerializationFailure)?;
        let receipt_bytes = serde_json::to_vec(&receipt)
            .map_err(|_| AdmissionError::SerializationFailure)?;
        let receipt_digest = *blake3::hash(&receipt_bytes).as_bytes();
        let receipt_signature = self.signer.sign_digest(&receipt_digest)
            .map_err(AdmissionError::ReceiptSigningFailure)?;
        let signer_key_id = self.signer.key_id().to_owned();
        let verified_key_ids = verified_signer_ids.join(",");

        let reserved: bool = sqlx::query_scalar(
            "SELECT kalki_reserve_stateful_velocity($1, $2, $3::numeric, $4::numeric, $5, $6::timestamptz)",
        )
        .bind(entity_id)
        .bind(&intent.tx_id)
        .bind(intent.nonce.to_string())
        .bind(intent.amount_minor.to_string())
        .bind(i32::try_from(verified_signer_count)
            .map_err(|_| AdmissionError::InvalidInput("signer count exceeds database integer"))?)
        .bind(&admission_time)
        .fetch_one(&mut *tx)
        .await?;
        if !reserved { return Err(AdmissionError::ReservationRejected); }

        let canonical_ir = serde_json::to_value(intent)
            .map_err(|_| AdmissionError::SerializationFailure)?;
        let outbox_state = if self.canary_mode { "CANARY_SHADOW" } else { "VERIFIED" };
        sqlx::query(
            r#"
            INSERT INTO payment_outbox (
                tx_id, entity_id, sender_domain, sender_nonce, idempotency_key,
                canonical_ir, canonical_ir_hash, policy_hash, proof_artifact_hash,
                signature_key_id, amount_minor, tax_withheld_minor, destination_ref,
                state, receipt_payload, receipt_digest, receipt_signature,
                receipt_key_id, state_before_hash, state_after_hash,
                kernel_build_hash, theorem_id
            ) VALUES (
                $1, $2, $3, $4::numeric, $5, $6, $7, $8, $9, $10,
                $11::numeric, $12::numeric, $13, $14, $15, $16, $17,
                $18, $19, $20, $21, $22
            )
            "#,
        )
        .bind(&intent.tx_id)
        .bind(entity_id)
        .bind(&intent.sender_domain)
        .bind(intent.nonce.to_string())
        .bind(idempotency_digest.as_slice())
        .bind(canonical_ir)
        .bind(envelope_digest.as_slice())
        .bind(self.expected_policy_hash.as_slice())
        .bind(receipt_digest.as_slice())
        .bind(&verified_key_ids)
        .bind(intent.amount_minor.to_string())
        .bind(intent.tax_withheld_minor.to_string())
        .bind(&intent.destination_ref)
        .bind(outbox_state)
        .bind(receipt_payload)
        .bind(receipt_digest.as_slice())
        .bind(&receipt_signature)
        .bind(&signer_key_id)
        .bind(before_digest.as_slice())
        .bind(after_digest.as_slice())
        .bind(decision.kernel_build_hash.as_slice())
        .bind(&receipt.theorem_id)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(AdmissionResult {
            idempotency_digest,
            receipt_digest,
            receipt_signature,
            receipt_key_id: signer_key_id,
            receipt,
        })
    }
}
