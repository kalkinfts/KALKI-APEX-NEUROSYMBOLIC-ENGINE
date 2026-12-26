use fabric_01101983::{
    ingress,
    oidc::{OidcPolicy, OidcVerifier},
    sync::WalSyncService,
    transport::{run_peer_server, server_endpoint, TlsIdentity},
    wal::PartitionedWal,
};
use std::{
    collections::BTreeSet,
    env,
    error::Error,
    net::{SocketAddr, TcpListener},
    path::PathBuf,
    sync::Arc,
};
use tokio::sync::Mutex;

fn required(name: &str) -> Result<String, Box<dyn Error>> {
    env::var(name).map_err(|_| format!("required environment variable {name} is missing").into())
}

fn parse_fingerprints(value: &str) -> Result<BTreeSet<[u8; 32]>, Box<dyn Error>> {
    let mut result = BTreeSet::new();
    for item in value.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let bytes = hex::decode(item)?;
        let fingerprint: [u8; 32] = bytes
            .try_into()
            .map_err(|_| "each peer SHA-256 fingerprint must be exactly 32 bytes")?;
        result.insert(fingerprint);
    }
    if result.is_empty() {
        return Err("FABRIC_ALLOWED_PEER_SHA256 must contain at least one pinned peer fingerprint".into());
    }
    Ok(result)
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

    let wal_dir = PathBuf::from(env::var("FABRIC_WAL_DIR").unwrap_or_else(|_| "./data/fabric-01101983".into()));
    let mut wal = PartitionedWal::open(wal_dir)?;
    let recovery = wal.recover()?;
    eprintln!(
        "WAL recovered: {} replay records; watermarks={:?}",
        recovery.replay_records.len(),
        wal.watermarks()
    );
    let wal = Arc::new(Mutex::new(wal));

    let tls_identity = TlsIdentity {
        certificate_chain_pem: required("FABRIC_TLS_CERT_CHAIN")?.into(),
        private_key_pem: required("FABRIC_TLS_PRIVATE_KEY")?.into(),
        trusted_ca_pem: required("FABRIC_TLS_TRUSTED_CA")?.into(),
    };
    let peer_pins = parse_fingerprints(&required("FABRIC_ALLOWED_PEER_SHA256")?)?;
    let quic_bind: SocketAddr = env::var("FABRIC_QUIC_BIND")
        .unwrap_or_else(|_| "0.0.0.0:9443".into())
        .parse()?;
    let (endpoint, authorized_peers) = server_endpoint(quic_bind, &tls_identity, peer_pins)?;

    let http_bind = env::var("FABRIC_INGRESS_BIND")
        .unwrap_or_else(|_| "127.0.0.1:8080".into());
    let http_listener = TcpListener::bind(http_bind)?;
    let verifier = OidcVerifier::new(policy);
    let sync_service = Arc::new(WalSyncService::new(wal));

    eprintln!("HTTP OIDC receipt endpoint and QUIC mTLS peer listener are starting");
    let http = ingress::serve(http_listener, verifier);
    let quic = run_peer_server(endpoint, authorized_peers, sync_service);
    tokio::try_join!(
        http,
        async { quic.await.map_err(|e| std::io::Error::other(e.to_string())) }
    )?;
    Ok(())
}
