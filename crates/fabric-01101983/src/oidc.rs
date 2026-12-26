use crate::MAX_FRAME_BYTES;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use reqwest::{header::{CACHE_CONTROL, ETAG, IF_NONE_MATCH}, Client};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{sync::Arc, time::{Duration, Instant}};
use thiserror::Error;
use tokio::sync::Mutex;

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
    pub artifact_base64: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct WorkflowIdentityReceipt {
    #[serde(skip)]
    pub(crate) oidc_verified: (),
    pub(crate) repository: String,
    pub(crate) workflow_ref: String,
    pub(crate) commit_sha: String,
    pub(crate) artifact_sha256: String,
    pub(crate) artifact_bytes: usize,
}

impl WorkflowIdentityReceipt {
    pub fn repository(&self) -> &str { &self.repository }
    pub fn workflow_ref(&self) -> &str { &self.workflow_ref }
    pub fn commit_sha(&self) -> &str { &self.commit_sha }
    pub fn artifact_sha256(&self) -> &str { &self.artifact_sha256 }
    pub fn artifact_bytes(&self) -> usize { self.artifact_bytes }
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

struct CachedJwks {
    keys: Arc<jsonwebtoken::jwk::JwkSet>,
    expires_at: Instant,
    etag: Option<String>,
}

#[derive(Clone)]
pub struct OidcVerifier {
    policy: Arc<OidcPolicy>,
    client: Client,
    cache: Arc<Mutex<Option<CachedJwks>>>,
}

impl OidcVerifier {
    pub fn new(policy: OidcPolicy) -> Self {
        Self {
            policy: Arc::new(policy),
            client: Client::builder()
                .connect_timeout(Duration::from_secs(3))
                .timeout(Duration::from_secs(5))
                .build()
                .expect("static reqwest client configuration is valid"),
            cache: Arc::new(Mutex::new(None)),
        }
    }

    fn cache_ttl(headers: &reqwest::header::HeaderMap) -> Duration {
        let cache_control = headers.get(CACHE_CONTROL).and_then(|v| v.to_str().ok());
        if cache_control.is_some_and(|value| {
            value.split(',').map(str::trim)
                .any(|directive| directive.eq_ignore_ascii_case("no-store")
                    || directive.eq_ignore_ascii_case("no-cache"))
        }) {
            return Duration::ZERO;
        }
        let max_age = cache_control
            .and_then(|v| v.split(',').map(str::trim)
                .find_map(|directive| directive.strip_prefix("max-age="))
                .and_then(|value| value.parse::<u64>().ok()))
            .unwrap_or(300)
            .min(3600);
        Duration::from_secs(max_age)
    }

    /// Single-flight JWKS refresh. Fresh keys are reused; expired keys are
    /// conditionally revalidated with ETag. Unknown kid forces a refresh.
    /// Stale keys are never used after a failed refresh.
    async fn jwks_for(&self, kid: &str) -> Result<Arc<jsonwebtoken::jwk::JwkSet>, OidcError> {
        let url = reqwest::Url::parse(&self.policy.jwks_url)
            .map_err(|e| OidcError::JwksFetch(e.to_string()))?;
        let loopback_host = url.host_str().is_some_and(|host| {
            host.eq_ignore_ascii_case("localhost")
                || host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
        });
        if url.scheme() != "https" && !loopback_host {
            return Err(OidcError::JwksFetch(
                "JWKS endpoint must use HTTPS outside loopback-only tests".into(),
            ));
        }
        let mut cache = self.cache.lock().await;
        if let Some(current) = cache.as_ref() {
            if Instant::now() < current.expires_at && current.keys.find(kid).is_some() {
                return Ok(Arc::clone(&current.keys));
            }
        }

        let old = cache.as_ref();
        let mut request = self.client.get(&self.policy.jwks_url);
        if let Some(etag) = old.and_then(|entry| entry.etag.as_ref()) {
            request = request.header(IF_NONE_MATCH, etag.as_str());
        }
        let response = request.send().await
            .map_err(|e| OidcError::JwksFetch(e.to_string()))?;

        if response.status() == reqwest::StatusCode::NOT_MODIFIED {
            let ttl = Self::cache_ttl(response.headers());
            let current = cache.as_mut().ok_or_else(|| OidcError::JwksFetch(
                "issuer returned 304 without a cached JWKS".into()
            ))?;
            current.expires_at = Instant::now() + ttl;
            if current.keys.find(kid).is_some() {
                return Ok(Arc::clone(&current.keys));
            }
            return Err(OidcError::JwtHeader);
        }

        let response = response.error_for_status()
            .map_err(|e| OidcError::JwksFetch(e.to_string()))?;
        let ttl = Self::cache_ttl(response.headers());
        let etag = response.headers().get(ETAG)
            .and_then(|v| v.to_str().ok()).map(str::to_owned);
        let keys: jsonwebtoken::jwk::JwkSet = response.json().await
            .map_err(|e| OidcError::JwksFetch(e.to_string()))?;
        if keys.find(kid).is_none() {
            *cache = Some(CachedJwks {
                keys: Arc::new(keys),
                expires_at: Instant::now() + ttl,
                etag,
            });
            return Err(OidcError::JwtHeader);
        }
        let keys = Arc::new(keys);
        *cache = Some(CachedJwks {
            keys: Arc::clone(&keys),
            expires_at: Instant::now() + ttl,
            etag,
        });
        Ok(keys)
    }

    /// Starts a process-lifetime refresher. It polls the current key set and
    /// refreshes after the issuer cache TTL expires. Removed keys are not kept
    /// in a grace cache: a successful rotation takes effect immediately, and a
    /// failed refresh never authorizes use of expired keys.
    pub fn start_background_refresh(
        &self,
        interval: Duration,
    ) -> tokio::task::JoinHandle<()> {
        let verifier = self.clone();
        let interval = interval.max(Duration::from_secs(1));
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.tick().await;
            loop {
                ticker.tick().await;
                let kid = {
                    let cache = verifier.cache.lock().await;
                    cache
                        .as_ref()
                        .and_then(|entry| entry.keys.keys.first())
                        .and_then(|key| key.common.key_id.clone())
                        .unwrap_or_default()
                };
                if let Err(error) = verifier.jwks_for(&kid).await {
                    eprintln!("fabric JWKS background refresh failed closed: {error}");
                }
            }
        })
    }

    /// Authenticates GitHub workflow identity and computes an artifact digest.
    /// This receipt is not a signed CI build-provenance attestation.
    pub async fn verify_artifact(
        &self,
        request: ArtifactAttestationRequest,
    ) -> Result<WorkflowIdentityReceipt, OidcError> {
        let artifact = STANDARD.decode(request.artifact_base64.as_bytes())
            .map_err(|_| OidcError::ArtifactEncoding)?;
        if artifact.len() > MAX_FRAME_BYTES {
            return Err(OidcError::ArtifactTooLarge);
        }

        let header = decode_header(&request.id_token).map_err(|_| OidcError::JwtHeader)?;
        if header.alg != Algorithm::RS256 {
            return Err(OidcError::JwtHeader);
        }
        let kid = header.kid.as_deref().ok_or(OidcError::JwtHeader)?;
        let jwks = self.jwks_for(kid).await?;
        let jwk = jwks.find(kid).ok_or(OidcError::JwtHeader)?;
        let key = DecodingKey::from_jwk(jwk).map_err(|e| OidcError::Jwt(e.to_string()))?;
        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_issuer(&[self.policy.issuer.as_str()]);
        validation.set_audience(&[self.policy.audience.as_str()]);
        // GitHub OIDC expiry is a hard boundary for this admission path.
        // jsonwebtoken's default 60-second leeway would accept an already-expired token.
        validation.leeway = 0;
        validation.validate_exp = true;
        validation.validate_nbf = true;

        let claims = decode::<GithubClaims>(&request.id_token, &key, &validation)
            .map_err(|e| OidcError::Jwt(e.to_string()))?.claims;

        let expected_subject_prefix = format!("repo:{}:", self.policy.allowed_repository);
        if claims.iss != self.policy.issuer
            || claims.aud != self.policy.audience
            || claims.repository != self.policy.allowed_repository
            || !claims.sub.starts_with(&expected_subject_prefix)
            || claims.workflow_ref != self.policy.allowed_workflow_ref
            || claims.sha.is_empty()
            || claims.sha.len() > 64
        {
            return Err(OidcError::PolicyDenied);
        }

        let digest = Sha256::digest(&artifact);
        Ok(WorkflowIdentityReceipt {
            oidc_verified: (),
            repository: claims.repository,
            workflow_ref: claims.workflow_ref,
            commit_sha: claims.sha,
            artifact_sha256: hex::encode(digest),
            artifact_bytes: artifact.len(),
        })
    }
}
