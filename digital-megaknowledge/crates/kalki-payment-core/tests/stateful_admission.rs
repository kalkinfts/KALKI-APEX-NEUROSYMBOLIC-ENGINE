use kalki_payment_core::stateful_admission::{
    AdmissionSnapshot, KernelDecision, ReceiptSigner, StatefulAdmissionService, StatefulKernel,
};
use kalki_payment_core::PaymentIntent;
use sqlx::postgres::PgPoolOptions;
use sqlx::Row;

struct TestKernel;
impl StatefulKernel for TestKernel {
    fn evaluate(&self, p: &PaymentIntent, s: &AdmissionSnapshot) -> Result<KernelDecision, String> {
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
                && p.verified_signer_count >= required,
            kernel_build_hash: [0x42; 32],
            theorem_id: "test-only-stateful-invariant".to_owned(),
        })
    }
}

// Deterministic test double only. Never use this signer in a deployed service.
struct TestSigner;
impl ReceiptSigner for TestSigner {
    fn key_id(&self) -> &str { "TEST-ONLY-NOT-A-REAL-KEY" }
    fn sign_digest(&self, digest: &[u8; 32]) -> Result<Vec<u8>, String> {
        Ok(blake3::hash(digest).as_bytes().to_vec())
    }
}

fn intent(tx_id: &str, nonce: u64, signers: u32) -> PaymentIntent {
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
        verified_signer_count: signers,
        payer_country_numeric: 480,
        payee_country_numeric: 250,
        destination_ref: "opaque-beneficiary-reference".to_owned(),
    }
}

#[tokio::test]
async fn concurrent_same_entity_admissions_cannot_bypass_rolling_threshold() {
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL is required for this integration test");
    let pool = PgPoolOptions::new().max_connections(8).connect(&url).await.unwrap();
    let entity = format!("pcse-race-{}", std::process::id());
    let policy_hash = [0x31; 32];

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
        signer: TestSigner,
        expected_policy_hash: policy_hash,
        canary_mode: true,
    });

    let a_service = service.clone();
    let a_entity = entity.clone();
    let a = tokio::spawn(async move {
        a_service.admit(&a_entity, &intent("race-a", 1, 1)).await
    });
    let b_service = service.clone();
    let b_entity = entity.clone();
    let b = tokio::spawn(async move {
        b_service.admit(&b_entity, &intent("race-b", 2, 1)).await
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

    // The next transaction crosses the cumulative threshold. One signer fails;
    // two distinct, independently verified signers (represented by count here)
    // are required by the injected test kernel and SQL reservation function.
    let rejected = service.admit(&entity, &intent("crossing-rejected", 2, 1)).await;
    assert!(rejected.is_err());
    let admitted = service.admit(&entity, &intent("crossing-approved", 2, 2)).await;
    assert!(admitted.is_ok());

    let final_row = sqlx::query(
        "SELECT COALESCE(SUM(amount_minor),0)::text AS volume FROM entity_velocity_reservation WHERE entity_id = $1 AND active = true AND reserved_at > clock_timestamp() - INTERVAL '24 hours'"
    ).bind(&entity).fetch_one(&pool).await.unwrap();
    let final_volume: String = final_row.get("volume");
    assert_eq!(final_volume, "1200000");

    sqlx::query("DELETE FROM payment_outbox WHERE entity_id = $1").bind(&entity).execute(&pool).await.unwrap();
    sqlx::query("DELETE FROM entity_velocity_reservation WHERE entity_id = $1").bind(&entity).execute(&pool).await.unwrap();
    sqlx::query("DELETE FROM entity_velocity_policy WHERE entity_id = $1").bind(&entity).execute(&pool).await.unwrap();
}
