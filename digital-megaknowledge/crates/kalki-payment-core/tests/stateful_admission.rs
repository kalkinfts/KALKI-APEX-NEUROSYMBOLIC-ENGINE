use ed25519_dalek::{Signer, SigningKey};
use kalki_payment_core::stateful_admission::{
    verify_admission_receipt, AdmissionSnapshot, ApprovalSignature, KernelDecision, ReceiptSigner,
    StatefulAdmissionService, StatefulKernel,
};
use kalki_payment_core::PaymentIntent;
use sqlx::postgres::PgPoolOptions;
use sqlx::Row;
use std::collections::HashMap;

struct TestKernel;
impl StatefulKernel for TestKernel {
    fn evaluate(
        &self,
        p: &PaymentIntent,
        s: &AdmissionSnapshot,
        verified_signer_count: u32,
    ) -> Result<KernelDecision, String> {
        let projected = s.rolling_24h_volume_minor.checked_add(p.amount_minor)
            .ok_or_else(|| "overflow".to_owned())?;
        let required = if projected >= s.multisig_threshold_minor {
            s.signatures_at_threshold
        } else {
            s.signatures_below_threshold
        };
        Ok(KernelDecision {
            admitted: p.nonce == s.last_nonce + 1
                && p.authentication_passed
                && p.expires_at_ms >= s.current_time_ms
                && projected <= s.rolling_cap_minor
                && verified_signer_count >= required,
            kernel_build_hash: [0x42; 32],
            theorem_id: "test-only-stateful-invariant".to_owned(),
        })
    }
}

// Deterministic test double only. Never use this signer in a deployed service.
struct TestReceiptSigner(SigningKey);
impl ReceiptSigner for TestReceiptSigner {
    fn key_id(&self) -> &str { "TEST-ONLY-NOT-A-REAL-KEY" }
    fn sign_digest(&self, digest: &[u8; 32]) -> Result<Vec<u8>, String> {
        Ok(self.0.sign(digest).to_bytes().to_vec())
    }
}

fn intent(tx_id: &str, nonce: u64) -> PaymentIntent {
    PaymentIntent {
        tx_id: tx_id.to_owned(),
        sender_domain: "treasury.example".to_owned(),
        authentication_passed: true,
        nonce,
        created_at_ms: 1,
        expires_at_ms: u64::MAX,
        amount_minor: 600_000,
        tax_withheld_minor: 90_000,
        vat_exempt: false,
        payer_country_numeric: 480,
        payee_country_numeric: 250,
        destination_ref: "opaque-beneficiary-reference".to_owned(),
    }
}

fn approval(
    intent: &PaymentIntent,
    policy_hash: &[u8; 32],
    signer_id: &str,
    key: &SigningKey,
) -> ApprovalSignature {
    let digest = blake3::hash(&intent.canonical_bytes(policy_hash));
    ApprovalSignature {
        signer_id: signer_id.to_owned(),
        signature: key.sign(digest.as_bytes()).to_bytes().to_vec(),
    }
}

#[tokio::test]
async fn concurrent_same_entity_admissions_cannot_bypass_rolling_threshold() {
    let Ok(url) = std::env::var("DATABASE_URL") else {
        eprintln!("skipping PostgreSQL integration test: DATABASE_URL is not set");
        return;
    };
    let pool = PgPoolOptions::new().max_connections(8).connect(&url).await.unwrap();
    let entity = format!("pcse-race-{}", std::process::id());
    let policy_hash = [0x31; 32];
    let key1 = SigningKey::from_bytes(&[0x11; 32]);
    let key2 = SigningKey::from_bytes(&[0x22; 32]);
    let receipt_key = SigningKey::from_bytes(&[0x33; 32]);
    let mut trusted_signers = HashMap::new();
    trusted_signers.insert("treasury-key-1".to_owned(), key1.verifying_key());
    trusted_signers.insert("treasury-key-2".to_owned(), key2.verifying_key());

    sqlx::query("DELETE FROM payment_outbox WHERE entity_id = $1")
        .bind(&entity).execute(&pool).await.unwrap();
    sqlx::query("DELETE FROM entity_velocity_reservation WHERE entity_id = $1")
        .bind(&entity).execute(&pool).await.unwrap();
    sqlx::query("DELETE FROM entity_velocity_policy WHERE entity_id = $1")
        .bind(&entity).execute(&pool).await.unwrap();
    sqlx::query(
        r#"INSERT INTO entity_velocity_policy (
            entity_id, rolling_cap_minor, multisig_threshold_minor,
            signers_below_threshold, signers_at_threshold, last_nonce,
            policy_hash, enabled
        ) VALUES ($1, 5000000, 1000000, 1, 2, 0, $2, true)"#,
    )
    .bind(&entity).bind(policy_hash.as_slice()).execute(&pool).await.unwrap();

    let service = std::sync::Arc::new(StatefulAdmissionService {
        db: pool.clone(),
        kernel: TestKernel,
        signer: TestReceiptSigner(receipt_key.clone()),
        expected_policy_hash: policy_hash,
        trusted_signers,
        canary_mode: true,
    });

    let intent_a = intent("race-a", 1);
    let approvals_a = vec![approval(&intent_a, &policy_hash, "treasury-key-1", &key1)];
    let a_service = service.clone();
    let a_entity = entity.clone();
    let a = tokio::spawn(async move {
        a_service.admit(&a_entity, &intent_a, &approvals_a).await
    });

    let intent_b = intent("race-b", 2);
    let approvals_b = vec![approval(&intent_b, &policy_hash, "treasury-key-1", &key1)];
    let b_service = service.clone();
    let b_entity = entity.clone();
    let b = tokio::spawn(async move {
        b_service.admit(&b_entity, &intent_b, &approvals_b).await
    });

    let ra = a.await.unwrap();
    let rb = b.await.unwrap();
    assert_ne!(ra.is_ok(), rb.is_ok(), "exactly one unapproved concurrent reservation may commit");

    let row = sqlx::query(
        "SELECT last_nonce::text AS nonce, COALESCE(SUM(amount_minor),0)::text AS volume FROM entity_velocity_policy p LEFT JOIN entity_velocity_reservation r USING (entity_id) WHERE p.entity_id = $1 AND (r.active IS NULL OR r.reserved_at > clock_timestamp() - INTERVAL '24 hours') GROUP BY p.last_nonce"
    ).bind(&entity).fetch_one(&pool).await.unwrap();
    let nonce: String = row.get("nonce");
    let volume: String = row.get("volume");
    assert_eq!(nonce, "1");
    assert_eq!(volume, "600000");

    let rejected_intent = intent("crossing-rejected", 2);
    let rejected_approval = vec![approval(&rejected_intent, &policy_hash, "treasury-key-1", &key1)];
    let rejected = service.admit(&entity, &rejected_intent, &rejected_approval).await;
    assert!(rejected.is_err());

    let admitted_intent = intent("crossing-approved", 2);
    let admitted_approvals = vec![
        approval(&admitted_intent, &policy_hash, "treasury-key-1", &key1),
        approval(&admitted_intent, &policy_hash, "treasury-key-2", &key2),
    ];
    let admitted = service.admit(&entity, &admitted_intent, &admitted_approvals).await.unwrap();
    let verified_digest = verify_admission_receipt(
        &admitted.receipt,
        &admitted.receipt_signature,
        &receipt_key.verifying_key(),
        &admitted_intent,
        &policy_hash,
        &service.trusted_signers,
    ).unwrap();
    assert_eq!(verified_digest, admitted.receipt_digest);

    let mut tampered_intent = admitted_intent.clone();
    tampered_intent.amount_minor += 1;
    assert!(verify_admission_receipt(
        &admitted.receipt,
        &admitted.receipt_signature,
        &receipt_key.verifying_key(),
        &tampered_intent,
        &policy_hash,
        &service.trusted_signers,
    ).is_err());

    let final_row = sqlx::query(
        "SELECT COALESCE(SUM(amount_minor),0)::text AS volume FROM entity_velocity_reservation WHERE entity_id = $1 AND active = true AND reserved_at > clock_timestamp() - INTERVAL '24 hours'"
    ).bind(&entity).fetch_one(&pool).await.unwrap();
    let final_volume: String = final_row.get("volume");
    assert_eq!(final_volume, "1200000");

    sqlx::query("DELETE FROM payment_outbox WHERE entity_id = $1").bind(&entity).execute(&pool).await.unwrap();
    sqlx::query("DELETE FROM entity_velocity_reservation WHERE entity_id = $1").bind(&entity).execute(&pool).await.unwrap();
    sqlx::query("DELETE FROM entity_velocity_policy WHERE entity_id = $1").bind(&entity).execute(&pool).await.unwrap();
}
