//! QUIC transport using rustls mutual TLS and an operator-pinned private CA.
//! CA pinning is performed by an explicit one-entry RootCertStore; no system
//! trust roots are loaded. Application authorization remains a separate gate.
use anyhow::{ensure, Context, Result};
use quinn::{ClientConfig, Endpoint, ServerConfig, TransportConfig};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, net::SocketAddr, sync::Arc};

const ALPN: &[u8] = b"kalki/01101983/1";
pub const MAX_SYNC_FRAME_BYTES: usize = 1_048_576;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyncFrame {
    pub protocol: u64,
    pub snapshot_root: [u8; 32],
    pub known_digests: Vec<[u8; 32]>,
    pub event_frames: Vec<Vec<u8>>,
}

impl SyncFrame {
    pub fn validate(&self) -> Result<()> {
        ensure!(self.protocol == crate::PROTOCOL_ID, "protocol namespace mismatch");
        ensure!(self.known_digests.len() <= 16_384, "inventory item budget exceeded");
        ensure!(self.event_frames.len() <= 4_096, "event batch item budget exceeded");
        ensure!(self.event_frames.iter().all(|frame| frame.len() <= 256 * 1024),
            "event frame byte budget exceeded");
        Ok(())
    }
}

/// Server endpoint requiring a client certificate issued by the pinned CA.
pub fn server_endpoint(
    bind: SocketAddr,
    server_chain: Vec<CertificateDer<'static>>,
    server_key: PrivateKeyDer<'static>,
    pinned_client_ca: CertificateDer<'static>,
) -> Result<Endpoint> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(pinned_client_ca).context("load pinned client CA")?;
    let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots))
        .build().context("require and verify client certificate")?;
    let mut tls = rustls::ServerConfig::builder()
        .with_client_cert_verifier(verifier)
        .with_single_cert(server_chain, server_key)
        .context("configure server certificate")?;
    tls.alpn_protocols = vec![ALPN.to_vec()];
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls)
        .context("create QUIC server crypto")?;
    let mut config = ServerConfig::with_crypto(Arc::new(crypto));
    let mut transport = TransportConfig::default();
    transport.max_concurrent_uni_streams(32_u8.into());
    config.transport_config(Arc::new(transport));
    Endpoint::server(config, bind).context("bind QUIC server")
}

/// Client endpoint that trusts only the explicitly pinned server CA and
/// presents a client certificate for mutual authentication.
pub fn client_endpoint(
    bind: SocketAddr,
    pinned_server_ca: CertificateDer<'static>,
    client_chain: Vec<CertificateDer<'static>>,
    client_key: PrivateKeyDer<'static>,
) -> Result<Endpoint> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(pinned_server_ca).context("load pinned server CA")?;
    let mut tls = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_client_auth_cert(client_chain, client_key)
        .context("configure client identity")?;
    tls.alpn_protocols = vec![ALPN.to_vec()];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
        .context("create QUIC client crypto")?;
    let mut endpoint = Endpoint::client(bind).context("bind QUIC client")?;
    endpoint.set_default_client_config(ClientConfig::new(Arc::new(crypto)));
    Ok(endpoint)
}

pub async fn send_sync_frame(connection: &quinn::Connection, frame: &SyncFrame) -> Result<()> {
    frame.validate()?;
    let bytes = postcard::to_allocvec(frame).context("encode sync frame")?;
    ensure!(bytes.len() <= MAX_SYNC_FRAME_BYTES, "encoded sync frame exceeds byte budget");
    let mut stream = connection.open_uni().await.context("open sync stream")?;
    tokio::io::AsyncWriteExt::write_all(&mut stream, &bytes).await
        .context("write sync frame")?;
    stream.finish().context("finish sync stream")?;
    Ok(())
}

pub async fn receive_sync_frame(connection: &quinn::Connection) -> Result<SyncFrame> {
    let mut stream = connection.accept_uni().await.context("accept sync stream")?;
    let bytes = stream.read_to_end(MAX_SYNC_FRAME_BYTES).await
        .context("read bounded sync frame")?;
    let frame: SyncFrame = postcard::from_bytes(&bytes).context("decode sync frame")?;
    frame.validate()?;
    Ok(frame)
}

/// Bounded deterministic inventory delta. This is a sorted digest-set protocol,
/// not a Merkle Search Tree; it can be replaced by an authenticated MST later.
pub fn missing_digests(
    local: &BTreeSet<[u8; 32]>,
    remote: &BTreeSet<[u8; 32]>,
    budget: usize,
) -> Vec<[u8; 32]> {
    local.difference(remote).take(budget.min(16_384)).copied().collect()
}

pub fn inventory_root(digests: &BTreeSet<[u8; 32]>) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"KALKI-01101983-SORTED-INVENTORY-V1\0");
    h.update(&(digests.len() as u64).to_be_bytes());
    for digest in digests { h.update(digest); }
    *h.finalize().as_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sorted_inventory_delta_is_bounded_and_deterministic() {
        let a = [1_u8; 32]; let b = [2_u8; 32]; let c = [3_u8; 32];
        let local = BTreeSet::from([a, b, c]);
        let remote = BTreeSet::from([b]);
        assert_eq!(missing_digests(&local, &remote, 1), vec![a]);
        assert_eq!(inventory_root(&local), inventory_root(&BTreeSet::from([c, a, b])));
    }

    #[test]
    fn frame_rejects_wrong_namespace() {
        let frame = SyncFrame { protocol: 7, snapshot_root: [0; 32],
            known_digests: vec![], event_frames: vec![] };
        assert!(frame.validate().is_err());
    }
}
