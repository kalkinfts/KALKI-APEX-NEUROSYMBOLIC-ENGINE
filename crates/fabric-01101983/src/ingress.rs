use crate::oidc::{ArtifactAttestationRequest, OidcVerifier};
use crate::MAX_FRAME_BYTES;
use axum::{
    extract::{DefaultBodyLimit, State},
    http::StatusCode,
    routing::post,
    Json, Router,
};
use std::{net::TcpListener, sync::Arc};

#[derive(Clone)]
struct IngressState {
    verifier: OidcVerifier,
}

/// Builds the bounded GitHub Actions attestation endpoint.
///
/// POST /v1/attest accepts a GitHub OIDC ID token and base64 artifact bytes.
/// The service verifies RS256 against the issuer's live JWKS and computes the
/// artifact SHA-256 itself. This endpoint authenticates workflow identity and
/// artifact bytes; it does not by itself authorize deployment or actuation.
pub fn router(verifier: OidcVerifier) -> Router {
    Router::new()
        .route("/v1/attest", post(ingest_attestation))
        .layer(DefaultBodyLimit::max(MAX_FRAME_BYTES * 2))
        .with_state(Arc::new(IngressState { verifier }))
}

async fn ingest_attestation(
    State(state): State<Arc<IngressState>>,
    Json(request): Json<ArtifactAttestationRequest>,
) -> Result<Json<crate::oidc::WorkflowIdentityReceipt>, (StatusCode, String)> {
    state
        .verifier
        .verify_artifact(request)
        .await
        .map(Json)
        .map_err(|error| {
            let status = match &error {
                crate::oidc::OidcError::ArtifactTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
                crate::oidc::OidcError::JwksFetch(_) => StatusCode::BAD_GATEWAY,
                _ => StatusCode::UNAUTHORIZED,
            };
            (status, error.to_string())
        })
}


/// Runs the HTTP ingestion service on an already-bound listener.
pub async fn serve(listener: TcpListener, verifier: OidcVerifier) -> std::io::Result<()> {
    listener.set_nonblocking(true)?;
    let listener = tokio::net::TcpListener::from_std(listener)?;
    axum::serve(listener, router(verifier)).await
}
