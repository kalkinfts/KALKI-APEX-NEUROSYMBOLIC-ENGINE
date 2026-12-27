//! Binding of canonical observation bytes to verified SLSA provenance.

use crate::{
    dsse::{verify_slsa_dsse, DsseError, EvidenceLeaf},
    oidc::WorkflowIdentityReceipt,
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use thiserror::Error;

use super::observation::{CanonicalObservation, ObservationError};

#[derive(Debug, Error)]
pub enum BindingError {
    #[error("SLSA/DSSE verification failed: {0}")]
    Dsse(#[from] DsseError),
    #[error("canonical observation is invalid: {0}")]
    Observation(#[from] ObservationError),
    #[error("OIDC artifact byte length does not match canonical observation")]
    ArtifactLengthMismatch,
    #[error("OIDC/SLSA artifact SHA-256 does not match canonical observation")]
    ArtifactDigestMismatch,
    #[error("DSSE payload base64 is malformed")]
    PayloadEncoding,
    #[error("DSSE payload JSON is malformed")]
    PayloadJson,
    #[error("verified leaf payload digest does not match its payload bytes")]
    PayloadDigestMismatch,
    #[error("SLSA subject does not contain the canonical observation SHA-256")]
    SubjectDigestMismatch,
}

/// Verify DSSE/SLSA with the repository's existing verifier, then bind the
/// exact canonical observation bytes to the OIDC artifact digest and SLSA subject.
///
/// The receipt must have been produced by OidcVerifier::verify_artifact using
/// the exact bytes returned by CanonicalObservation::to_canonical_bytes().
pub fn verify_observation_binding(
    receipt: &WorkflowIdentityReceipt,
    envelope_bytes: &[u8],
    trusted_attestors: &BTreeMap<String, [u8; 32]>,
    allowed_builders: &[String],
    observation: &CanonicalObservation,
) -> Result<EvidenceLeaf, BindingError> {
    let canonical_bytes = observation.to_canonical_bytes()?;
    if receipt.artifact_bytes() != canonical_bytes.len() {
        return Err(BindingError::ArtifactLengthMismatch);
    }

    let expected_digest = hex::encode(Sha256::digest(&canonical_bytes));
    if !receipt.artifact_sha256().eq_ignore_ascii_case(&expected_digest) {
        return Err(BindingError::ArtifactDigestMismatch);
    }

    // This performs the existing DSSE PAE Ed25519 verification and binds
    // the SLSA subject/source/workflow/builder to the OIDC-verified receipt.
    let leaf = verify_slsa_dsse(receipt, envelope_bytes, trusted_attestors, allowed_builders)?;

    if !leaf.artifact_sha256.eq_ignore_ascii_case(&expected_digest) {
        return Err(BindingError::ArtifactDigestMismatch);
    }

    let payload = STANDARD
        .decode(leaf.dsse_payload_base64.as_bytes())
        .map_err(|_| BindingError::PayloadEncoding)?;
    let payload_digest = hex::encode(Sha256::digest(&payload));
    if !leaf.dsse_payload_sha256.eq_ignore_ascii_case(&payload_digest) {
        return Err(BindingError::PayloadDigestMismatch);
    }

    let statement: Value =
        serde_json::from_slice(&payload).map_err(|_| BindingError::PayloadJson)?;
    let subjects = statement
        .get("subject")
        .and_then(Value::as_array)
        .ok_or(BindingError::SubjectDigestMismatch)?;
    let subject_matches = subjects.iter().any(|subject| {
        subject
            .get("digest")
            .and_then(|digest| digest.get("sha256"))
            .and_then(Value::as_str)
            .is_some_and(|digest| digest.eq_ignore_ascii_case(&expected_digest))
    });
    if !subject_matches {
        return Err(BindingError::SubjectDigestMismatch);
    }

    Ok(leaf)
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::oidc::WorkflowIdentityReceipt;
    use base64::engine::general_purpose::STANDARD;
    use ed25519_dalek::{Signer, SigningKey};
    use rand::rngs::OsRng;
    use serde_json::json;

    fn observation() -> CanonicalObservation {
        CanonicalObservation {
            version: 1,
            chain_id: 1,
            address: "0x1234567890abcdef1234567890abcdef12345678".into(),
            token_contract: "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48".into(),
            amount_str: "50000".into(),
            block_height: 19_000_000,
            observation_nonce: 7,
        }
    }

    fn pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"DSSEv1 ");
        out.extend_from_slice(payload_type.len().to_string().as_bytes());
        out.push(b' ');
        out.extend_from_slice(payload_type.as_bytes());
        out.push(b' ');
        out.extend_from_slice(payload.len().to_string().as_bytes());
        out.push(b' ');
        out.extend_from_slice(payload);
        out
    }

    fn signed_slsa(
        observation: &CanonicalObservation,
        key: &SigningKey,
    ) -> (WorkflowIdentityReceipt, Vec<u8>, BTreeMap<String, [u8; 32]>) {
        let canonical = observation.to_canonical_bytes().unwrap();
        let artifact_sha256 = hex::encode(Sha256::digest(&canonical));
        let statement = json!({
            "_type": "https://in-toto.io/Statement/v1",
            "subject": [{
                "name": "dust-observation.bin",
                "digest": { "sha256": artifact_sha256 }
            }],
            "predicateType": "https://slsa.dev/provenance/v1",
            "predicate": {
                "buildDefinition": {
                    "externalParameters": {
                        "workflow": {
                            "repository": "kalkinfts/example",
                            "ref": "refs/heads/main"
                        },
                        "source": {
                            "uri": "https://github.com/kalkinfts/example",
                            "digest": { "gitCommit": "0123456789abcdef" }
                        }
                    }
                },
                "runDetails": {
                    "builder": { "id": "https://github.com/actions/runner" }
                }
            }
        });
        let payload = serde_json::to_vec(&statement).unwrap();
        let payload_type = "application/vnd.in-toto+json";
        let signature = key.sign(&pae(payload_type, &payload));
        let envelope = json!({
            "payloadType": payload_type,
            "payload": STANDARD.encode(&payload),
            "signatures": [{
                "keyid": "test-attestor",
                "sig": STANDARD.encode(signature.to_bytes())
            }]
        });
        let receipt = WorkflowIdentityReceipt {
            oidc_verified: (),
            repository: "kalkinfts/example".into(),
            workflow_ref: "kalkinfts/example/.github/workflows/release.yml@refs/heads/main".into(),
            commit_sha: "0123456789abcdef".into(),
            artifact_sha256,
            artifact_bytes: canonical.len(),
        };
        let trusted = BTreeMap::from([(
            "test-attestor".into(),
            key.verifying_key().to_bytes(),
        )]);
        (receipt, serde_json::to_vec(&envelope).unwrap(), trusted)
    }

    #[test]
    fn binds_canonical_observation_to_verified_slsa_subject() {
        let observation = observation();
        let key = SigningKey::generate(&mut OsRng);
        let (receipt, envelope, trusted) = signed_slsa(&observation, &key);
        let leaf = verify_observation_binding(
            &receipt,
            &envelope,
            &trusted,
            &["https://github.com/actions/runner".into()],
            &observation,
        )
        .unwrap();

        assert_eq!(leaf.artifact_sha256, receipt.artifact_sha256());
        assert_eq!(leaf.dsse_payload_sha256.len(), 64);
        assert_eq!(leaf.attestor_key_id, "test-attestor");
    }

    #[test]
    fn rejects_observation_bytes_that_differ_from_oidc_verified_artifact() {
        let original = observation();
        let key = SigningKey::generate(&mut OsRng);
        let (receipt, envelope, trusted) = signed_slsa(&original, &key);
        let mut altered = original;
        altered.amount_str = "50001".into();

        let result = verify_observation_binding(
            &receipt,
            &envelope,
            &trusted,
            &["https://github.com/actions/runner".into()],
            &altered,
        );
        assert!(matches!(result, Err(BindingError::ArtifactLengthMismatch) | Err(BindingError::ArtifactDigestMismatch)));
    }

    #[test]
    fn rejects_untrusted_dsse_attestor_before_returning_a_bound_leaf() {
        let observation = observation();
        let key = SigningKey::generate(&mut OsRng);
        let (receipt, envelope, _) = signed_slsa(&observation, &key);
        let result = verify_observation_binding(
            &receipt,
            &envelope,
            &BTreeMap::new(),
            &["https://github.com/actions/runner".into()],
            &observation,
        );
        assert!(matches!(result, Err(BindingError::Dsse(DsseError::UntrustedAttestor))));
    }
}
