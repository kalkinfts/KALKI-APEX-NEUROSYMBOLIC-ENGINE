//! GitHub webhook authentication and signed repository evidence normalization.
//!
//! HMAC authenticates the raw webhook delivery to this bridge. It does not
//! prove that a commit built successfully or that a release artifact exists;
//! those are separate observations and must be independently supplied.
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

const WEBHOOK_DOMAIN: &[u8] = b"KALKI-01101983-GITHUB-WEBHOOK-V1\\0";
const EVIDENCE_DOMAIN: &[u8] = b"KALKI-01101983-GITHUB-EVIDENCE-V1\\0";
const MAX_WEBHOOK_BYTES: usize = 1_048_576;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GitHubBridgeError {
    WeakWebhookSecret,
    InvalidSignatureHeader,
    InvalidWebhookSignature,
    WebhookTooLarge,
    InvalidJson,
    UnsupportedEvent,
    MissingField(&'static str),
    InvalidField(&'static str),
    UnknownBridgeSigner,
    InvalidEvidenceSignature,
    FieldTooLong,
}

impl std::fmt::Display for GitHubBridgeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for GitHubBridgeError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitHubEvidence {
    pub repository: String,
    pub event_name: String,
    pub delivery_id: String,
    pub ref_name: String,
    pub commit_sha: String,
    pub tree_sha: Option<String>,
    pub workflow_run_id: Option<u64>,
    pub ci_conclusion: Option<String>,
    pub payload_sha256: [u8; 32],
    pub bridge_id: String,
}

impl GitHubEvidence {
    /// Verify GitHub's X-Hub-Signature-256 against the exact raw request body,
    /// then normalize only supported push and workflow_run observations.
    pub fn verify_and_normalize(
        secret: &[u8],
        signature_header: &str,
        event_name: &str,
        delivery_id: &str,
        raw_body: &[u8],
        bridge_id: &str,
    ) -> Result<Self, GitHubBridgeError> {
        if secret.len() < 32 { return Err(GitHubBridgeError::WeakWebhookSecret); }
        if raw_body.is_empty() || raw_body.len() > MAX_WEBHOOK_BYTES {
            return Err(GitHubBridgeError::WebhookTooLarge);
        }
        let encoded = signature_header.strip_prefix("sha256=")
            .ok_or(GitHubBridgeError::InvalidSignatureHeader)?;
        let expected = decode_hex_32(encoded).ok_or(GitHubBridgeError::InvalidSignatureHeader)?;
        let actual = hmac_sha256(secret, raw_body);
        if !constant_time_eq(&expected, &actual) {
            return Err(GitHubBridgeError::InvalidWebhookSignature);
        }
        validate_text(delivery_id)?;
        validate_text(bridge_id)?;
        let payload: Value = serde_json::from_slice(raw_body).map_err(|_| GitHubBridgeError::InvalidJson)?;
        let repository = string_at(&payload, &["repository", "full_name"])
            .ok_or(GitHubBridgeError::MissingField("repository.full_name"))?;
        if !repository.contains('/') || repository.chars().any(char::is_whitespace) {
            return Err(GitHubBridgeError::InvalidField("repository.full_name"));
        }
        let (ref_name, commit_sha, tree_sha, workflow_run_id, ci_conclusion) = match event_name {
            "push" => {
                let ref_name = string_at(&payload, &["ref"])
                    .ok_or(GitHubBridgeError::MissingField("ref"))?;
                let commit_sha = string_at(&payload, &["after"])
                    .ok_or(GitHubBridgeError::MissingField("after"))?;
                validate_git_sha(&commit_sha, "after")?;
                let tree_sha = string_at(&payload, &["head_commit", "tree", "sha"])
                    .or_else(|| string_at(&payload, &["head_commit", "tree", "id"]));
                if let Some(tree) = &tree_sha { validate_git_sha(tree, "head_commit.tree")?; }
                (ref_name, commit_sha, tree_sha, None, None)
            }
            "workflow_run" => {
                let run = payload.get("workflow_run").ok_or(GitHubBridgeError::MissingField("workflow_run"))?;
                let ref_name = run.get("head_branch").and_then(Value::as_str)
                    .ok_or(GitHubBridgeError::MissingField("workflow_run.head_branch"))?.to_owned();
                let commit_sha = run.get("head_sha").and_then(Value::as_str)
                    .ok_or(GitHubBridgeError::MissingField("workflow_run.head_sha"))?.to_owned();
                validate_git_sha(&commit_sha, "workflow_run.head_sha")?;
                let run_id = run.get("id").and_then(Value::as_u64)
                    .ok_or(GitHubBridgeError::MissingField("workflow_run.id"))?;
                let conclusion = run.get("conclusion").and_then(Value::as_str).map(str::to_owned);
                (ref_name, commit_sha, None, Some(run_id), conclusion)
            }
            _ => return Err(GitHubBridgeError::UnsupportedEvent),
        };
        validate_text(&repository)?;
        validate_text(&ref_name)?;
        Ok(Self {
            repository,
            event_name: event_name.to_owned(),
            delivery_id: delivery_id.to_owned(),
            ref_name,
            commit_sha,
            tree_sha,
            workflow_run_id,
            ci_conclusion,
            payload_sha256: Sha256::digest(raw_body).into(),
            bridge_id: bridge_id.to_owned(),
        })
    }

    /// True only for an explicitly completed successful workflow_run event.
    /// A push event or an in-progress run is never treated as a passing build.
    pub fn ci_succeeded(&self) -> bool {
        self.event_name == "workflow_run" && self.ci_conclusion.as_deref() == Some("success")
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>, GitHubBridgeError> {
        let mut out = Vec::new();
        out.extend_from_slice(EVIDENCE_DOMAIN);
        put_string(&mut out, &self.repository)?;
        put_string(&mut out, &self.event_name)?;
        put_string(&mut out, &self.delivery_id)?;
        put_string(&mut out, &self.ref_name)?;
        put_string(&mut out, &self.commit_sha)?;
        put_optional_string(&mut out, self.tree_sha.as_deref())?;
        match self.workflow_run_id {
            Some(value) => { out.push(1); out.extend_from_slice(&value.to_be_bytes()); }
            None => out.push(0),
        }
        put_optional_string(&mut out, self.ci_conclusion.as_deref())?;
        out.extend_from_slice(&self.payload_sha256);
        put_string(&mut out, &self.bridge_id)?;
        Ok(out)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedGitHubEvidence {
    pub evidence: GitHubEvidence,
    pub signature: [u8; 64],
}

impl SignedGitHubEvidence {
    pub fn sign(evidence: GitHubEvidence, key: &SigningKey) -> Result<Self, GitHubBridgeError> {
        let signature = key.sign(&evidence.canonical_bytes()?).to_bytes();
        Ok(Self { evidence, signature })
    }

    pub fn verify(&self, trusted_bridges: &BTreeMap<String, VerifyingKey>) -> Result<(), GitHubBridgeError> {
        let key = trusted_bridges.get(&self.evidence.bridge_id)
            .ok_or(GitHubBridgeError::UnknownBridgeSigner)?;
        key.verify(&self.evidence.canonical_bytes()?, &Signature::from_bytes(&self.signature))
            .map_err(|_| GitHubBridgeError::InvalidEvidenceSignature)
    }
}

fn string_at(value: &Value, path: &[&str]) -> Option<String> {
    let mut current = value;
    for part in path { current = current.get(*part)?; }
    current.as_str().map(str::to_owned)
}

fn validate_text(value: &str) -> Result<(), GitHubBridgeError> {
    if value.trim().is_empty() { return Err(GitHubBridgeError::InvalidField("empty text")); }
    if value.len() > 4096 { return Err(GitHubBridgeError::FieldTooLong); }
    Ok(())
}

fn validate_git_sha(value: &str, field: &'static str) -> Result<(), GitHubBridgeError> {
    let valid_len = value.len() == 40 || value.len() == 64;
    if !valid_len || !value.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) {
        return Err(GitHubBridgeError::InvalidField(field));
    }
    Ok(())
}

fn put_string(out: &mut Vec<u8>, value: &str) -> Result<(), GitHubBridgeError> {
    validate_text(value)?;
    let len = u32::try_from(value.len()).map_err(|_| GitHubBridgeError::FieldTooLong)?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(value.as_bytes());
    Ok(())
}

fn put_optional_string(out: &mut Vec<u8>, value: Option<&str>) -> Result<(), GitHubBridgeError> {
    match value {
        Some(text) => { out.push(1); put_string(out, text) }
        None => { out.push(0); Ok(()) }
    }
}

fn decode_hex_32(value: &str) -> Option<[u8; 32]> {
    if value.len() != 64 { return None; }
    let mut out = [0u8; 32];
    for (index, pair) in value.as_bytes().chunks_exact(2).enumerate() {
        let high = hex_nibble(pair[0])?;
        let low = hex_nibble(pair[1])?;
        out[index] = (high << 4) | low;
    }
    Some(out)
}

fn hex_nibble(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}

fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let digest = Sha256::digest(key);
        key_block[..32].copy_from_slice(&digest);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(64 + message.len());
    let mut outer = Vec::with_capacity(96);
    for byte in key_block {
        inner.push(byte ^ 0x36);
        outer.push(byte ^ 0x5c);
    }
    inner.extend_from_slice(message);
    let inner_digest = Sha256::digest(&inner);
    outer.extend_from_slice(&inner_digest);
    Sha256::digest(&outer).into()
}

fn constant_time_eq(left: &[u8; 32], right: &[u8; 32]) -> bool {
    let mut difference = 0u8;
    for index in 0..32 { difference |= left[index] ^ right[index]; }
    difference == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signature(secret: &[u8], body: &[u8]) -> String {
        let digest = hmac_sha256(secret, body);
        let mut output = String::from("sha256=");
        for byte in digest { output.push_str(&format!("{byte:02x}")); }
        output
    }

    #[test]
    fn verifies_push_webhook_and_binds_payload_digest() {
        let secret = [0x5a; 32];
        let body = br#"{"ref":"refs/heads/main","before":"0000000000000000000000000000000000000000","after":"0123456789abcdef0123456789abcdef01234567","repository":{"full_name":"kalkinfts/Infinity-Core"},"head_commit":{"tree":{"sha":"abcdef0123456789abcdef0123456789abcdef01"}}}"#;
        let evidence = GitHubEvidence::verify_and_normalize(
            &secret, &signature(&secret, body), "push", "delivery-001", body, "bridge-eu-1",
        ).unwrap();
        assert_eq!(evidence.repository, "kalkinfts/Infinity-Core");
        assert_eq!(evidence.commit_sha, "0123456789abcdef0123456789abcdef01234567");
        assert_eq!(evidence.tree_sha.as_deref(), Some("abcdef0123456789abcdef0123456789abcdef01"));
        assert!(!evidence.ci_succeeded());
    }

    #[test]
    fn verifies_workflow_run_and_only_marks_success_as_ci_passed() {
        let secret = [0x3c; 32];
        let body = br#"{"repository":{"full_name":"kalkinfts/KALKI-APEX-NEUROSYMBOLIC-ENGINE"},"workflow_run":{"id":1234,"head_branch":"main","head_sha":"0123456789abcdef0123456789abcdef01234567","conclusion":"success"}}"#;
        let evidence = GitHubEvidence::verify_and_normalize(
            &secret, &signature(&secret, body), "workflow_run", "delivery-002", body, "bridge-eu-1",
        ).unwrap();
        assert_eq!(evidence.workflow_run_id, Some(1234));
        assert!(evidence.ci_succeeded());
        let mut changed = evidence.clone();
        changed.ci_conclusion = Some("failure".into());
        assert_ne!(changed.canonical_bytes().unwrap(), evidence.canonical_bytes().unwrap());
    }

    #[test]
    fn rejects_invalid_hmac_unsupported_events_and_malformed_commit_ids() {
        let secret = [0x7d; 32];
        let body = br#"{"repository":{"full_name":"org/repo"},"ref":"refs/heads/main","after":"not-a-sha"}"#;
        assert_eq!(GitHubEvidence::verify_and_normalize(
            &secret, "sha256=0000000000000000000000000000000000000000000000000000000000000000",
            "push", "delivery-003", body, "bridge-1",
        ), Err(GitHubBridgeError::InvalidWebhookSignature));
        assert_eq!(GitHubEvidence::verify_and_normalize(
            &secret, &signature(&secret, body), "issues", "delivery-003", body, "bridge-1",
        ), Err(GitHubBridgeError::UnsupportedEvent));
        assert_eq!(GitHubEvidence::verify_and_normalize(
            &secret, &signature(&secret, body), "push", "delivery-003", body, "bridge-1",
        ), Err(GitHubBridgeError::InvalidField("after")));
    }

    #[test]
    fn bridge_signature_requires_registered_signer_and_covers_all_evidence() {
        let secret = [0x22; 32];
        let body = br#"{"repository":{"full_name":"org/repo"},"workflow_run":{"id":9,"head_branch":"main","head_sha":"0123456789abcdef0123456789abcdef01234567","conclusion":"success"}}"#;
        let evidence = GitHubEvidence::verify_and_normalize(
            &secret, &signature(&secret, body), "workflow_run", "delivery-004", body, "bridge-a",
        ).unwrap();
        let signing = SigningKey::from_bytes(&[0x42; 32]);
        let signed = SignedGitHubEvidence::sign(evidence, &signing).unwrap();
        let trust = BTreeMap::from([("bridge-a".into(), signing.verifying_key())]);
        assert!(signed.verify(&trust).is_ok());
        assert_eq!(signed.verify(&BTreeMap::new()), Err(GitHubBridgeError::UnknownBridgeSigner));
        let mut altered = signed.clone();
        altered.evidence.repository = "attacker/repo".into();
        assert_eq!(altered.verify(&trust), Err(GitHubBridgeError::InvalidEvidenceSignature));
    }
}
