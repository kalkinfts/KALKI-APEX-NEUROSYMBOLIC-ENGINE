use fabric_01101983::{
    ingress,
    oidc::{OidcPolicy, OidcVerifier},
};
use std::{env, error::Error, net::SocketAddr, path::PathBuf, time::Duration};

fn required(name: &str) -> Result<String, Box<dyn Error>> {
    env::var(name).map_err(|_| format!("required environment variable {name} is missing").into())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let policy = OidcPolicy {
        issuer: required("GITHUB_OIDC_ISSUER")?,
        audience: required("GITHUB_OIDC_AUDIENCE")?,
        jwks_url: required("GITHUB_OIDC_JWKS_URL")?,
        allowed_repository: required("FABRIC_ALLOWED_REPOSITORY")?,
        allowed_workflow_ref: required("FABRIC_ALLOWED_WORKFLOW_REF")?,
    };
    let bind: SocketAddr = env::var("FABRIC_HTTPS_INGRESS_BIND")
        .unwrap_or_else(|_| "0.0.0.0:8443".to_string())
        .parse()?;
    let cert = PathBuf::from(required("FABRIC_HTTPS_TLS_CERT")?);
    let key = PathBuf::from(required("FABRIC_HTTPS_TLS_KEY")?);

    let verifier = OidcVerifier::new(policy);
    // Refresh issuer keys in the background; expiry and failed refreshes remain fail-closed.
    let _jwks_refresh = verifier.start_background_refresh(Duration::from_secs(30));

    // TLS terminates in this process. Missing or unreadable key material is fatal;
    // there is no plaintext fallback in this binary.
    let tls = axum_server::tls_rustls::RustlsConfig::from_pem_file(cert, key).await?;
    axum_server::bind_rustls(bind, tls)
        .serve(ingress::router(verifier).into_make_service())
        .await?;
    Ok(())
}
