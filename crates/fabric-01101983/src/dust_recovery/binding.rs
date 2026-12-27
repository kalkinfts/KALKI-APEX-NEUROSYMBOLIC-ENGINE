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
