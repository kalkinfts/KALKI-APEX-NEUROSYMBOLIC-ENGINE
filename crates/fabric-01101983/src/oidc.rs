use crate::MAX_FRAME_BYTES;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{sync::Arc, time::Duration};
use thiserror::Error;

#[derive(Debug, Clone)]
pub struct OidcPolicy {
    pub issuer: String,
    pub audience: String,
    pub jwks_url: String,
    pub allowed_repository: String,
    pub allowed_workflow_ref: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct GithubClaims {
    pub iss: String,
    pub aud: String,
    pub sub: String,
    pub exp: usize,
    pub nbf: Option<usize>,
    pub repository: String,
    pub workflow_ref: String,
    pub sha: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ArtifactAttestationRequest {
    pub id_token: String,
    /// Base64-encoded artifact bytes. The digest is computed locally; a caller-
    /// supplied digest is never accepted as proof of artifact contents.
    pub artifact_base64: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct WorkflowIdentityReceipt {
    pub repository: String,
    pub workflow_ref: String,
    pub commit_sha: String,
    pub artifact_sha256: String,
    pub artifact_bytes: usize,
}

#[derive(Debug, Error)]
pub enum OidcError {
    #[error("invalid JWT header or unsupported algorithm")]
    JwtHeader,
    #[error("JWKS request failed: {0}")]
    JwksFetch(String),
    #[error("JWT verification failed: {0}")]
    Jwt(String),
    #[error("repository or workflow is not authorized")]
    PolicyDenied,
    #[error("artifact exceeds the configured frame limit")]
    ArtifactTooLarge,
    #[error("artifact encoding is invalid")]
    ArtifactEncoding,
}

#[derive(Clone)]
pub struct OidcVerifier {
    policy: Arc<OidcPolicy>,
    client: Client,
}

impl OidcVerifier {
    pub fn new(policy: OidcPolicy) -> Self {
        Self {
            policy: Arc::new(policy),
            client: Client::new(),
        }
    }

    /// Fetches the issuer's current JWKS and verifies an RS256-signed GitHub
    /// Actions identity token. A valid token proves workflow identity only.
    pub async fn verify_artifact(
        &self,
        request: ArtifactAttestationRequest,
    ) -> Result<WorkflowIdentityReceipt, OidcError> {
        let artifact = STANDARD
            .decode(request.artifact_base64.as_bytes())
            .map_err(|_| OidcError::ArtifactEncoding)?;
        if artifact.len() > MAX_FRAME_BYTES {
            return Err(OidcError::ArtifactTooLarge);
        }

        let header = decode_header(&request.id_token).map_err(|_| OidcError::JwtHeader)?;
        if header.alg != Algorithm::RS256 {
            return Err(OidcError::JwtHeader);
        }
        let kid = header.kid.as_deref().ok_or(OidcError::JwtHeader)?;

        let jwks: jsonwebtoken::jwk::JwkSet = self
            .client
            .get(&self.policy.jwks_url)
            .timeout(Duration::from_secs(5))
            .send()
            .await
            .map_err(|e| OidcError::JwksFetch(e.to_string()))?
            .error_for_status()
            .map_err(|e| OidcError::JwksFetch(e.to_string()))?
            .json()
            .await
            .map_err(|e| OidcError::JwksFetch(e.to_string()))?;

        let jwk = jwks.find(kid).ok_or(OidcError::JwtHeader)?;
        let key = DecodingKey::from_jwk(jwk).map_err(|e| OidcError::Jwt(e.to_string()))?;
        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_issuer(&[self.policy.issuer.as_str()]);
        validation.set_audience(&[self.policy.audience.as_str()]);
        validation.validate_exp = true;
        validation.validate_nbf = true;

        let claims = decode::<GithubClaims>(&request.id_token, &key, &validation)
            .map_err(|e| OidcError::Jwt(e.to_string()))?
            .claims;

        if claims.iss != self.policy.issuer
            || claims.aud != self.policy.audience
            || claims.repository != self.policy.allowed_repository
            || !claims.sub.starts_with(&format!("repo:{}:", claims.repository))
            || claims.workflow_ref != self.policy.allowed_workflow_ref
            || claims.sha.is_empty()
        {
            return Err(OidcError::PolicyDenied);
        }

        let digest = Sha256::digest(&artifact);
        Ok(WorkflowIdentityReceipt {
            repository: claims.repository,
            workflow_ref: claims.workflow_ref,
            commit_sha: claims.sha,
            artifact_sha256: hex::encode(digest),
            artifact_bytes: artifact.len(),
        })
    }
}
