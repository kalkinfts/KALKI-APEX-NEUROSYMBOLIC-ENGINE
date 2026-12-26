use fabric_01101983::{
    ingress,
    oidc::{OidcPolicy, OidcVerifier},
};
use std::{env, error::Error, net::TcpListener};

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
    let bind = env::var("FABRIC_INGRESS_BIND")
        .unwrap_or_else(|_| "127.0.0.1:8080".to_string());
    let listener = TcpListener::bind(bind)?;
    ingress::serve(listener, OidcVerifier::new(policy)).await?;
    Ok(())
}
