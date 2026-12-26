use crate::{MAX_FRAME_BYTES, PROTOCOL_DOMAIN};
use quinn::{Connection, Endpoint, Incoming, RecvStream, SendStream};
use rustls::{pki_types::{CertificateDer, PrivateKeyDer}, RootCertStore};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, fs::File, io::{self, BufReader}, net::SocketAddr, path::Path, sync::Arc};
use thiserror::Error;
use tokio::{io::{AsyncReadExt, AsyncWriteExt}, sync::Semaphore, time::{timeout, Duration}};

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("I/O or TLS configuration error: {0}")]
    Io(#[from] io::Error),
    #[error("TLS configuration error: {0}")]
    Tls(String),
    #[error("peer presented no client certificate")]
    MissingPeerCertificate,
    #[error("peer certificate fingerprint is not authorized")]
    UnauthorizedPeer,
    #[error("peer did not negotiate ALPN 01101983")]
    AlpnMismatch,
    #[error("frame length {0} exceeds the maximum")]
    FrameTooLarge(usize),
    #[error("invalid frame encoding")]
    InvalidFrame,
    #[error("QUIC frame I/O failed: {0}")]
    FrameIo(String),
    #[error("sync response decoding failed: {0}")]
    ResponseDecode(String),
    #[error("QUIC connection failed: {0}")]
    Connection(String),
}

pub struct TlsIdentity {
    pub certificate_chain_pem: std::path::PathBuf,
    pub private_key_pem: std::path::PathBuf,
    pub trusted_ca_pem: std::path::PathBuf,
}

pub struct AuthenticatedPeer {
    pub connection: Connection,
    pub certificate_sha256: [u8; 32],
}

pub struct BidiFrame {
    pub send: SendStream,
    pub recv: RecvStream,
}

/// TLS 1.3-only QUIC server. TLS validates the client certificate; the
/// fingerprint allowlist performs independent application-level authorization.
pub fn server_endpoint(
    bind: SocketAddr,
    identity: &TlsIdentity,
    authorized_peer_fingerprints: BTreeSet<[u8; 32]>,
) -> Result<(Endpoint, BTreeSet<[u8; 32]>), TransportError> {
    let certs = load_certificates(&identity.certificate_chain_pem)?;
    let key = load_private_key(&identity.private_key_pem)?;
    let roots = load_roots(&identity.trusted_ca_pem)?;
    let provider = ring_provider();
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::clone(&provider),
    )
    .build()
    .map_err(|e| TransportError::Tls(e.to_string()))?;
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| TransportError::Tls(e.to_string()))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key).map_err(|e| TransportError::Tls(e.to_string()))?;
    tls.alpn_protocols = vec![PROTOCOL_DOMAIN.as_bytes().to_vec()];
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls)
        .map_err(|e| TransportError::Tls(e.to_string()))?;
    let endpoint = Endpoint::server(quinn::ServerConfig::with_crypto(Arc::new(crypto)), bind)?;
    Ok((endpoint, authorized_peer_fingerprints))
}

/// Client presents its own certificate and validates the server against the
/// configured CA. The caller also pins the server leaf-certificate fingerprint.
pub fn client_endpoint(bind: SocketAddr, identity: &TlsIdentity) -> Result<Endpoint, TransportError> {
    let certs = load_certificates(&identity.certificate_chain_pem)?;
    let key = load_private_key(&identity.private_key_pem)?;
    let roots = load_roots(&identity.trusted_ca_pem)?;
    let provider = ring_provider();
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| TransportError::Tls(e.to_string()))?
        .with_root_certificates(roots)
        .with_client_auth_cert(certs, key).map_err(|e| TransportError::Tls(e.to_string()))?;
    tls.alpn_protocols = vec![PROTOCOL_DOMAIN.as_bytes().to_vec()];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
        .map_err(|e| TransportError::Tls(e.to_string()))?;
    let mut endpoint = Endpoint::client(bind)?;
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
    Ok(endpoint)
}

pub async fn authenticate_incoming(
    incoming: Incoming,
    authorized_peer_fingerprints: &BTreeSet<[u8; 32]>,
) -> Result<AuthenticatedPeer, TransportError> {
    let connection = incoming.await.map_err(|e| TransportError::Connection(e.to_string()))?;
    let fingerprint = peer_certificate_fingerprint(&connection)?;
    if !authorized_peer_fingerprints.contains(&fingerprint) {
        connection.close(0u32.into(), b"peer not authorized");
        return Err(TransportError::UnauthorizedPeer);
    }
    verify_alpn(&connection)?;
    Ok(AuthenticatedPeer { connection, certificate_sha256: fingerprint })
}

pub async fn authenticate_outgoing(
    endpoint: &Endpoint,
    remote: SocketAddr,
    server_name: &str,
    authorized_server_fingerprints: &BTreeSet<[u8; 32]>,
) -> Result<AuthenticatedPeer, TransportError> {
    let connection = endpoint.connect(remote, server_name)
        .map_err(|e| TransportError::Connection(e.to_string()))?
        .await.map_err(|e| TransportError::Connection(e.to_string()))?;
    let fingerprint = peer_certificate_fingerprint(&connection)?;
    if !authorized_server_fingerprints.contains(&fingerprint) {
        connection.close(0u32.into(), b"server not authorized");
        return Err(TransportError::UnauthorizedPeer);
    }
    verify_alpn(&connection)?;
    Ok(AuthenticatedPeer { connection, certificate_sha256: fingerprint })
}

fn verify_alpn(connection: &Connection) -> Result<(), TransportError> {
    let negotiated = connection.handshake_data()
        .and_then(|data| data.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
        .and_then(|data| data.protocol.clone());
    if negotiated.as_deref() != Some(PROTOCOL_DOMAIN.as_bytes()) {
        return Err(TransportError::AlpnMismatch);
    }
    Ok(())
}

fn peer_certificate_fingerprint(connection: &Connection) -> Result<[u8; 32], TransportError> {
    let identity = connection.peer_identity().ok_or(TransportError::MissingPeerCertificate)?;
    let certificates = identity.downcast::<Vec<CertificateDer<'static>>>()
        .map_err(|_| TransportError::MissingPeerCertificate)?;
    let leaf = certificates.first().ok_or(TransportError::MissingPeerCertificate)?;
    Ok(Sha256::digest(leaf.as_ref()).into())
}

/// Validate a frame length before allocating its payload buffer.
pub fn validate_frame_size(len: usize) -> Result<(), TransportError> {
    if len > MAX_FRAME_BYTES {
        return Err(TransportError::FrameTooLarge(len));
    }
    Ok(())
}

/// Read a length-prefixed frame with a pre-allocation bound.
pub async fn read_frame(recv: &mut RecvStream) -> Result<Vec<u8>, TransportError> {
    let len = recv.read_u32().await.map_err(|e| TransportError::FrameIo(e.to_string()))? as usize;
    validate_frame_size(len)?;
    let mut frame = vec![0u8; len];
    recv.read_exact(&mut frame).await.map_err(|e| TransportError::FrameIo(e.to_string()))?;
    Ok(frame)
}

pub async fn write_frame(send: &mut SendStream, frame: &[u8]) -> Result<(), TransportError> {
    validate_frame_size(frame.len())?;
    let len = u32::try_from(frame.len()).map_err(|_| TransportError::FrameTooLarge(frame.len()))?;
    send.write_u32(len).await.map_err(|e| TransportError::Connection(e.to_string()))?;
    send.write_all(frame).await.map_err(|e| TransportError::Connection(e.to_string()))?;
    send.finish().map_err(|e| TransportError::Connection(e.to_string()))?;
    Ok(())
}

pub async fn accept_bidi(peer: &AuthenticatedPeer) -> Result<BidiFrame, TransportError> {
    let (send, recv) = peer.connection.accept_bi().await
        .map_err(|e| TransportError::Connection(e.to_string()))?;
    Ok(BidiFrame { send, recv })
}

fn load_certificates(path: &Path) -> Result<Vec<CertificateDer<'static>>, TransportError> {
    let mut reader = BufReader::new(File::open(path)?);
    rustls_pemfile::certs(&mut reader).collect::<Result<Vec<_>, _>>()
        .map_err(|e| TransportError::Tls(e.to_string()))
}

fn load_private_key(path: &Path) -> Result<PrivateKeyDer<'static>, TransportError> {
    let mut reader = BufReader::new(File::open(path)?);
    rustls_pemfile::private_key(&mut reader).map_err(|e| TransportError::Tls(e.to_string()))?
        .ok_or_else(|| TransportError::Tls("private key not found in PEM file".into()))
}

fn load_roots(path: &Path) -> Result<RootCertStore, TransportError> {
    let certs = load_certificates(path)?;
    let mut roots = RootCertStore::empty();
    for cert in certs {
        roots.add(cert).map_err(|e| TransportError::Tls(e.to_string()))?;
    }
    Ok(roots)
}


#[derive(Debug, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", content = "payload")]
pub enum SyncRequest {
    /// Request the remote peer's current reconciliation summary.
    Summary,
    /// Submit a bounded, serialized batch of complete signed envelopes.
    EnvelopeBatch(Vec<u8>),
}

#[derive(Debug, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", content = "payload")]
pub enum SyncResponse {
    Summary(Vec<u8>),
    BatchAccepted(Vec<u8>),
    Rejected(String),
}

/// Application state adapter for the QUIC synchronization loop. Implementations
/// must serialize their complete summary and accept only complete signed
/// envelopes; they must not accept unauthenticated fact-only updates.
#[async_trait::async_trait]
pub trait SyncService: Send + Sync + 'static {
    async fn build_sync_summary(&self) -> Result<Vec<u8>, String>;
    async fn ingest_envelope_batch(&self, batch: &[u8]) -> Result<Vec<u8>, String>;
}

/// Accepts authenticated peers continuously and serves one framed sync request
/// per bidirectional stream. Every connection is mTLS-authenticated, then
/// checked against the explicit peer certificate fingerprint allowlist.
pub async fn run_peer_server(
    endpoint: Endpoint,
    authorized_peer_fingerprints: BTreeSet<[u8; 32]>,
    service: Arc<dyn SyncService>,
) -> Result<(), TransportError> {
    let permits = Arc::new(Semaphore::new(64));
    while let Some(incoming) = endpoint.accept().await {
        let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
            drop(incoming);
            continue;
        };
        let allowed = authorized_peer_fingerprints.clone();
        let service = Arc::clone(&service);
        tokio::spawn(async move {
            let _permit = permit;
            let peer = match timeout(
                Duration::from_secs(10),
                authenticate_incoming(incoming, &allowed),
            ).await {
                Ok(Ok(peer)) => peer,
                Ok(Err(error)) => {
                    eprintln!("fabric peer authentication failed: {error}");
                    return;
                }
                Err(_) => {
                    eprintln!("fabric peer authentication timed out");
                    return;
                }
            };

            // Keep the authenticated Connection alive across streams. Dropping
            // the last Connection handle immediately after one response can
            // terminate the QUIC connection before the remote reads that reply.
            loop {
                let mut stream = match timeout(
                    Duration::from_secs(300),
                    accept_bidi(&peer),
                ).await {
                    Ok(Ok(stream)) => stream,
                    Ok(Err(_)) | Err(_) => break,
                };
                let frame = match timeout(
                    Duration::from_secs(10),
                    read_frame(&mut stream.recv),
                ).await {
                    Ok(Ok(frame)) => frame,
                    Ok(Err(error)) => {
                        eprintln!("fabric peer frame read failed: {error}");
                        break;
                    }
                    Err(_) => break,
                };
                let request = match serde_json::from_slice::<SyncRequest>(&frame) {
                    Ok(request) => request,
                    Err(_) => {
                        let rejected = SyncResponse::Rejected("invalid sync request".into());
                        if let Ok(bytes) = serde_json::to_vec(&rejected) {
                            if write_frame(&mut stream.send, &bytes).await.is_err() {
                                break;
                            }
                        }
                        continue;
                    }
                };
                let response = match request {
                    SyncRequest::Summary => {
                        match timeout(Duration::from_secs(30), service.build_sync_summary()).await {
                            Ok(Ok(summary)) => SyncResponse::Summary(summary),
                            Ok(Err(error)) => SyncResponse::Rejected(error),
                            Err(_) => SyncResponse::Rejected("summary operation timed out".into()),
                        }
                    }
                    SyncRequest::EnvelopeBatch(batch) => {
                        match timeout(
                            Duration::from_secs(30),
                            service.ingest_envelope_batch(&batch),
                        ).await {
                            Ok(Ok(ack)) => SyncResponse::BatchAccepted(ack),
                            Ok(Err(error)) => SyncResponse::Rejected(error),
                            Err(_) => SyncResponse::Rejected("envelope ingestion timed out".into()),
                        }
                    }
                };
                let Ok(bytes) = serde_json::to_vec(&response) else {
                    break;
                };
                if write_frame(&mut stream.send, &bytes).await.is_err() {
                    break;
                }
            }
        });
    }
    Ok(())
}

/// Sends one request over an already authenticated QUIC peer connection.
pub async fn request_sync(
    peer: &AuthenticatedPeer,
    request: SyncRequest,
) -> Result<SyncResponse, TransportError> {
    let bytes = serde_json::to_vec(&request)
        .map_err(|e| TransportError::Tls(format!("sync request encoding: {e}")))?;
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(TransportError::FrameTooLarge(bytes.len()));
    }
    let (mut send, mut recv) = peer.connection.open_bi().await
        .map_err(|e| TransportError::Connection(e.to_string()))?;
    write_frame(&mut send, &bytes).await?;
    let response = read_frame(&mut recv).await?;
    serde_json::from_slice(&response)
        .map_err(|e| TransportError::ResponseDecode(e.to_string()))
}


#[allow(deprecated)]
fn ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    // rustls-ring is selected explicitly for QUIC; it does not claim PQ TLS.
    Arc::new(rustls::crypto::ring::default_provider())
}
