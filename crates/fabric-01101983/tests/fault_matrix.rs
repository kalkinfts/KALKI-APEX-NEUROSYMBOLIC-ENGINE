use base64::{engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD}, Engine as _};
use fabric_01101983::{
    oidc::{ArtifactAttestationRequest, OidcError, OidcPolicy, OidcVerifier},
    transport::{validate_frame_size, TransportError},
    MAX_FRAME_BYTES, PROTOCOL_DOMAIN,
};

fn verifier() -> OidcVerifier {
    OidcVerifier::new(OidcPolicy {
        issuer: "https://token.actions.githubusercontent.com".into(),
        audience: "fabric-01101983".into(),
        jwks_url: "https://token.actions.githubusercontent.com/.well-known/jwks".into(),
        allowed_repository: "kalkinfts/KALKI-APEX-NEUROSYMBOLIC-ENGINE".into(),
        allowed_workflow_ref: "kalkinfts/KALKI-APEX-NEUROSYMBOLIC-ENGINE/.github/workflows/fault-matrix.yml@refs/heads/main".into(),
    })
}

#[tokio::test]
async fn oversized_artifact_is_rejected_before_jwks_network_access() {
    let request = ArtifactAttestationRequest {
        id_token: "not-a-jwt".into(),
        artifact_base64: STANDARD.encode(vec![0u8; MAX_FRAME_BYTES + 1]),
    };
    let error = verifier().verify_artifact(request).await.unwrap_err();
    assert!(matches!(error, OidcError::ArtifactTooLarge));
}

#[tokio::test]
async fn non_rs256_token_is_rejected_before_jwks_network_access() {
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT","kid":"test"}"#);
    let claims = URL_SAFE_NO_PAD.encode(br#"{"iss":"https://token.actions.githubusercontent.com"}"#);
    let request = ArtifactAttestationRequest {
        id_token: format!("{header}.{claims}.AA"),
        artifact_base64: STANDARD.encode(b"artifact"),
    };
    let error = verifier().verify_artifact(request).await.unwrap_err();
    assert!(matches!(error, OidcError::JwtHeader));
}

#[test]
fn frame_length_is_bounded_before_allocation() {
    assert!(validate_frame_size(MAX_FRAME_BYTES).is_ok());
    assert!(matches!(
        validate_frame_size(MAX_FRAME_BYTES + 1),
        Err(TransportError::FrameTooLarge(_))
    ));
}

#[test]
fn transport_domain_is_the_exact_protocol_alpn() {
    assert_eq!(PROTOCOL_DOMAIN.as_bytes(), b"01101983");
}
