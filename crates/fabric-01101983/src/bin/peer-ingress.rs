use fabric_01101983::{
    sync::WalSyncService,
    transport::{run_peer_server, server_endpoint, TlsIdentity},
    wal::PartitionedWal,
};
use std::{collections::BTreeSet, env, error::Error, net::SocketAddr, path::PathBuf, sync::Arc};
use tokio::sync::Mutex;

fn required(name: &str) -> Result<String, Box<dyn Error>> {
    env::var(name).map_err(|_| format!("required environment variable {name} is missing").into())
}

fn key32(value: &str) -> Result<[u8; 32], Box<dyn Error>> {
    let bytes = hex::decode(value)?;
    Ok(bytes.try_into().map_err(|_| "FABRIC_SNAPSHOT_MAC_KEY_HEX must encode exactly 32 bytes")?)
}

fn fingerprint_set(value: &str) -> Result<BTreeSet<[u8; 32]>, Box<dyn Error>> {
    let mut pins = BTreeSet::new();
    for item in value.split(';').map(str::trim).filter(|s| !s.is_empty()) {
        let bytes = hex::decode(item)?;
        let pin: [u8; 32] = bytes.try_into().map_err(|_| "peer certificate SHA-256 pin must be 32 bytes")?;
        pins.insert(pin);
    }
    if pins.is_empty() { return Err("at least one authorized peer fingerprint is required".into()); }
    Ok(pins)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let identity = TlsIdentity {
        certificate_chain_pem: PathBuf::from(required("FABRIC_QUIC_TLS_CERT")?),
        private_key_pem: PathBuf::from(required("FABRIC_QUIC_TLS_KEY")?),
        trusted_ca_pem: PathBuf::from(required("FABRIC_QUIC_TRUSTED_CA")?),
    };
    let bind: SocketAddr = env::var("FABRIC_QUIC_BIND")
        .unwrap_or_else(|_| "0.0.0.0:9443".to_owned()).parse()?;
    let pins = fingerprint_set(&required("FABRIC_AUTHORIZED_PEER_SHA256")?)?;
    let data_dir = PathBuf::from(required("FABRIC_WAL_DIR")?);\n    let snapshot_key = key32(&required("FABRIC_SNAPSHOT_MAC_KEY_HEX")?)?;

    // Recovery is mandatory before the staging service can append any peer batch.
    let mut wal = PartitionedWal::open_authenticated(data_dir, snapshot_key)?;
    let recovery = wal.recover()?;
    eprintln!(
        "01101983 QUIC peer ingress recovered {} WAL records; incoming envelopes remain unverified staging",
        recovery.replay_records.len()
    );
    let service = Arc::new(WalSyncService::new(Arc::new(Mutex::new(wal))));
    let (endpoint, authorized) = server_endpoint(bind, &identity, pins)?;
    eprintln!("01101983 mTLS QUIC sync listener bound on {bind}; ALPN=01101983");
    run_peer_server(endpoint, authorized, service).await?;
    Ok(())
}
