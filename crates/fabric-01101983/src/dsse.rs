//! DSSE/in-toto SLSA provenance verification.
//! OIDC authenticates workflow identity; this module separately verifies a
//! DSSE signature from an explicitly trusted attestor and binds it to the
//! OIDC identity and exact artifact digest.
use crate::oidc::WorkflowIdentityReceipt;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use thiserror::Error;

const DSSE_PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";
const STATEMENT_TYPE: &str = "https://in-toto.io/Statement/v1";
const SLSA_PREDICATE_TYPE: &str = "https://slsa.dev/provenance/v1";
const MAX_DSSE_BYTES: usize = 1_048_576;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct DsseEnvelope {
    #[serde(rename = "payloadType")]
    pub payload_type: String,
    pub payload: String,
    pub signatures: Vec<DsseSignature>,
}
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct DsseSignature { pub keyid: String, pub sig: String }

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EvidenceLeaf {
    pub leaf_id: String,
    pub predicate: String,
    pub repository: String,
    pub commit_sha: String,
    pub workflow_ref: String,
    pub artifact_sha256: String,
    pub builder_id: String,
    pub attestor_key_id: String,
    pub attestor_pubkey_hex: String,
    pub dsse_payload_sha256: String,
    pub dsse_payload_base64: String,
    pub attestor_signature_base64: String,
}

#[derive(Debug, Error)]
pub enum DsseError {
    #[error("DSSE envelope exceeds the configured size limit")] TooLarge,
    #[error("invalid DSSE envelope: {0}")] Envelope(String),
    #[error("DSSE payload type is not in-toto JSON")] PayloadType,
    #[error("no signature from an explicitly trusted attestor")] UntrustedAttestor,
    #[error("DSSE signature verification failed")] InvalidSignature,
    #[error("in-toto statement or SLSA predicate type is unsupported")] PredicateType,
    #[error("SLSA subject digest does not match the OIDC-verified artifact")] ArtifactMismatch,
    #[error("SLSA source repository or commit does not match OIDC claims")] SourceMismatch,
    #[error("SLSA workflow identity does not match OIDC claims")] WorkflowMismatch,
    #[error("SLSA builder is not allowlisted")] BuilderDenied,
    #[error("required SLSA provenance field is missing or malformed: {0}")] MissingField(&'static str),
}

fn pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload_type.len() + payload.len() + 64);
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

fn str_field<'a>(value: &'a serde_json::Value, path: &[&str]) -> Option<&'a str> {
    path.iter().try_fold(value, |v, key| v.get(*key))?.as_str()
}

/// Verify SLSA v1 against OIDC-verified GitHub workflow claims.
/// trusted_attestors maps DSSE key IDs to pinned Ed25519 public keys.
/// allowed_builders is an explicit builder allowlist.
pub fn verify_slsa_dsse(
    receipt: &WorkflowIdentityReceipt,
    envelope_bytes: &[u8],
    trusted_attestors: &BTreeMap<String, [u8; 32]>,
    allowed_builders: &[String],
) -> Result<EvidenceLeaf, DsseError> {
    receipt.assert_oidc_verified();
    if envelope_bytes.len() > MAX_DSSE_BYTES { return Err(DsseError::TooLarge); }
    let envelope: DsseEnvelope = serde_json::from_slice(envelope_bytes)
        .map_err(|e| DsseError::Envelope(e.to_string()))?;
    if envelope.payload_type != DSSE_PAYLOAD_TYPE { return Err(DsseError::PayloadType); }
    let payload = STANDARD.decode(envelope.payload.as_bytes())
        .map_err(|e| DsseError::Envelope(e.to_string()))?;
    if payload.len() > MAX_DSSE_BYTES { return Err(DsseError::TooLarge); }

    let signing_input = pae(&envelope.payload_type, &payload);
    let mut verified: Option<(String, [u8; 32], String)> = None;
    for signature in &envelope.signatures {
        let Some(public_key) = trusted_attestors.get(&signature.keyid) else { continue; };
        let signature_bytes = STANDARD.decode(signature.sig.as_bytes())
            .map_err(|e| DsseError::Envelope(e.to_string()))?;
        let signature_array: [u8; 64] = signature_bytes.as_slice()
            .try_into().map_err(|_| DsseError::InvalidSignature)?;
        let key = VerifyingKey::from_bytes(public_key).map_err(|_| DsseError::InvalidSignature)?;
        if key.verify(&signing_input, &Signature::from_bytes(&signature_array)).is_ok() {
            verified = Some((signature.keyid.clone(), *public_key, signature.sig.clone()));
            break;
        }
    }
    let (attestor_key_id, attestor_key, attestor_signature_base64) = verified.ok_or(DsseError::UntrustedAttestor)?;

    let statement: serde_json::Value = serde_json::from_slice(&payload)
        .map_err(|e| DsseError::Envelope(e.to_string()))?;
    if str_field(&statement, &["_type"]) != Some(STATEMENT_TYPE)
        || str_field(&statement, &["predicateType"]) != Some(SLSA_PREDICATE_TYPE)
    { return Err(DsseError::PredicateType); }

    let subjects = statement.get("subject").and_then(|v| v.as_array())
        .ok_or(DsseError::MissingField("subject"))?;
    let expected_digest = receipt.artifact_sha256.to_ascii_lowercase();
    let digest_bytes = hex::decode(&expected_digest).map_err(|_| DsseError::ArtifactMismatch)?;
    if digest_bytes.len() != 32 { return Err(DsseError::ArtifactMismatch); }
    let subject_matches = subjects.iter().any(|subject| {
        subject.get("digest").and_then(|d| d.get("sha256"))
            .and_then(|v| v.as_str())
            .is_some_and(|digest| digest.eq_ignore_ascii_case(&expected_digest))
    });
    if !subject_matches { return Err(DsseError::ArtifactMismatch); }

    let repository = str_field(&statement, &["predicate", "buildDefinition", "externalParameters", "workflow", "repository"])
        .ok_or(DsseError::MissingField("workflow.repository"))?;
    let workflow_ref = str_field(&statement, &["predicate", "buildDefinition", "externalParameters", "workflow", "ref"])
        .ok_or(DsseError::MissingField("workflow.ref"))?;
    let source_uri = str_field(&statement, &["predicate", "buildDefinition", "externalParameters", "source", "uri"])
        .ok_or(DsseError::MissingField("source.uri"))?;
    let source_commit = str_field(&statement, &["predicate", "buildDefinition", "externalParameters", "source", "digest", "gitCommit"])
        .ok_or(DsseError::MissingField("source.digest.gitCommit"))?;
    if repository != receipt.repository
        || source_uri.trim_end_matches('/') != format!("https://github.com/{}", receipt.repository)
        || source_commit != receipt.commit_sha
    { return Err(DsseError::SourceMismatch); }

    let expected_ref = receipt.workflow_ref.rsplit_once('@').map(|(_, r)| r)
        .ok_or(DsseError::MissingField("OIDC workflow_ref"))?;
    if workflow_ref != expected_ref { return Err(DsseError::WorkflowMismatch); }

    let builder_id = str_field(&statement, &["predicate", "runDetails", "builder", "id"])
        .ok_or(DsseError::MissingField("runDetails.builder.id"))?;
    if !allowed_builders.iter().any(|allowed| allowed == builder_id) {
        return Err(DsseError::BuilderDenied);
    }

    Ok(EvidenceLeaf {
        leaf_id: {
            let mut hash = Sha256::new();
            hash.update(b"FABRIC-01101983-SLSA-DSSE-LEAF-V1");
            hash.update(&payload);
            hex::encode(hash.finalize())
        },
        predicate: SLSA_PREDICATE_TYPE.into(),
        repository: receipt.repository.clone(),
        commit_sha: receipt.commit_sha.clone(),
        workflow_ref: receipt.workflow_ref.clone(),
        artifact_sha256: expected_digest,
        builder_id: builder_id.into(),
        attestor_key_id,
        attestor_pubkey_hex: hex::encode(attestor_key),
        dsse_payload_sha256: hex::encode(Sha256::digest(&payload)),
        dsse_payload_base64: STANDARD.encode(&payload),
        attestor_signature_base64,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use rand::rngs::OsRng;
    use serde_json::json;

    fn signed_envelope(key: &SigningKey, statement: serde_json::Value) -> Vec<u8> {
        let payload = serde_json::to_vec(&statement).unwrap();
        let input = pae(DSSE_PAYLOAD_TYPE, &payload);
        let envelope = DsseEnvelope {
            payload_type: DSSE_PAYLOAD_TYPE.into(),
            payload: STANDARD.encode(payload),
            signatures: vec![DsseSignature {
                keyid: "builder-key-1".into(),
                sig: STANDARD.encode(key.sign(&input).to_bytes()),
            }],
        };
        serde_json::to_vec(&envelope).unwrap()
    }

    fn fixture() -> (WorkflowIdentityReceipt, serde_json::Value) {
        let receipt = WorkflowIdentityReceipt {
            oidc_verified: (),
            repository: "kalkinfts/example".into(),
            workflow_ref: "kalkinfts/example/.github/workflows/release.yml@refs/heads/main".into(),
            commit_sha: "0123456789abcdef".into(),
            artifact_sha256: "aa".repeat(32),
            artifact_bytes: 123,
        };
        let statement = json!({
            "_type": STATEMENT_TYPE,
            "subject": [{"name":"release.tar","digest":{"sha256":format!("AA{}", "AA".repeat(31))}}],
            "predicateType": SLSA_PREDICATE_TYPE,
            "predicate": {
                "buildDefinition": {"externalParameters": {
                    "workflow":{"repository":"kalkinfts/example","ref":"refs/heads/main"},
                    "source":{"uri":"https://github.com/kalkinfts/example","digest":{"gitCommit":"0123456789abcdef"}}
                }},
                "runDetails":{"builder":{"id":"https://github.com/actions/runner"}}
            }
        });
        (receipt, statement)
    }

    #[test]
    fn verifies_dsse_signature_and_binds_slsa_to_oidc_identity_and_artifact() {
        let key = SigningKey::generate(&mut OsRng);
        let (receipt, statement) = fixture();
        let envelope = signed_envelope(&key, statement);
        let trusted = BTreeMap::from([("builder-key-1".into(), key.verifying_key().to_bytes())]);
        let result = verify_slsa_dsse(&receipt, &envelope, &trusted, &["https://github.com/actions/runner".into()]).unwrap();
        assert_eq!(result.repository, receipt.repository);
        assert_eq!(result.artifact_sha256, "aa".repeat(32));
    }

    #[test]
    fn rejects_validly_signed_provenance_for_a_different_artifact() {
        let key = SigningKey::generate(&mut OsRng);
        let (receipt, mut statement) = fixture();
        statement["subject"][0]["digest"]["sha256"] = json!("deadbeef");
        let envelope = signed_envelope(&key, statement);
        let trusted = BTreeMap::from([("builder-key-1".into(), key.verifying_key().to_bytes())]);
        assert!(matches!(verify_slsa_dsse(&receipt, &envelope, &trusted, &["https://github.com/actions/runner".into()]), Err(DsseError::ArtifactMismatch)));
    }

    #[test]
    fn rejects_untrusted_attestor_even_when_statement_is_well_formed() {
        let key = SigningKey::generate(&mut OsRng);
        let (receipt, statement) = fixture();
        let envelope = signed_envelope(&key, statement);
        assert!(matches!(verify_slsa_dsse(&receipt, &envelope, &BTreeMap::new(), &[]), Err(DsseError::UntrustedAttestor)));
    }
}
