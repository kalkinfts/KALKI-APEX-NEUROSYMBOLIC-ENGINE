//! QUIC transport using rustls mutual TLS and an operator-pinned private CA.
//! CA pinning is performed by an explicit one-entry RootCertStore; no system
//! trust roots are loaded. Application authorization remains a separate gate.
use anyhow::{ensure, Context, Result};
use quinn::{ClientConfig, Endpoint, ServerConfig, TransportConfig};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use crate::identity::{CertificateBinding, IdentityError, PeerKeyring, SignedFrame};
use crate::rules::{PcasEngine, Proof, Rule};
use crate::wal::FileWal;
use kalki_partitioned_ledger::{ActorEvent, PartitionedLedger};
use std::{collections::BTreeSet, net::SocketAddr, sync::Arc};

const ALPN: &[u8] = b"kalki/01101983/1";
pub const MAX_SYNC_FRAME_BYTES: usize = 1_048_576;
// The ring provider is retained for broad target portability. It does not
// claim post-quantum key exchange; that requires a separately validated provider.
#[allow(deprecated)]
fn portable_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

pub const MAX_CERT_BINDING_BYTES: usize = 1_024;

/// Extract the TLS-authenticated peer's leaf certificate DER. Quinn's default
/// rustls session exposes the chain as Vec<CertificateDer<'static>>.
pub fn peer_leaf_certificate_der(connection: &quinn::Connection) -> Result<Vec<u8>> {
    let identity = connection.peer_identity().ok_or_else(|| anyhow::anyhow!("peer certificate identity unavailable"))?;
    let certificates = identity.downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>()
        .map_err(|_| anyhow::anyhow!("unexpected QUIC peer identity type"))?;
    ensure!(!certificates.is_empty() && certificates.len() <= 8, "invalid peer certificate chain length");
    let leaf = certificates.first().ok_or_else(|| anyhow::anyhow!("peer leaf certificate missing"))?;
    ensure!(leaf.as_ref().len() <= 64 * 1024, "peer leaf certificate exceeds size limit");
    Ok(leaf.as_ref().to_vec())
}

pub async fn send_certificate_binding(
    connection: &quinn::Connection,
    binding: &CertificateBinding,
) -> Result<()> {
    let bytes = postcard::to_allocvec(binding).context("encode certificate binding")?;
    ensure!(bytes.len() <= MAX_CERT_BINDING_BYTES, "certificate binding exceeds size limit");
    let mut stream = connection.open_uni().await.context("open certificate-binding stream")?;
    stream.write_all(&bytes).await.context("send certificate binding")?;
    stream.finish().context("finish certificate-binding stream")?;
    Ok(())
}

pub async fn receive_certificate_binding(connection: &quinn::Connection) -> Result<CertificateBinding> {
    let mut stream = connection.accept_uni().await.context("accept certificate-binding stream")?;
    let bytes = stream.read_to_end(MAX_CERT_BINDING_BYTES).await.context("read certificate binding")?;
    let binding: CertificateBinding = postcard::from_bytes(&bytes).context("decode certificate binding")?;
    let canonical = postcard::to_allocvec(&binding).context("re-encode certificate binding")?;
    ensure!(canonical.as_slice() == bytes.as_slice(), "non-canonical certificate binding");
    Ok(binding)
}

/// Both peers call this after the TLS 1.3 mutual-certificate handshake and
/// before application streams. Each proves that its allowlisted Ed25519 key
/// controls the exact leaf certificate presented by TLS.
pub async fn authenticate_quic_peer(
    connection: &quinn::Connection,
    local_binding: &CertificateBinding,
    expected_peer_id: u64,
    expected_epoch: u64,
    keyring: &mut PeerKeyring,
) -> Result<()> {
    let exchange = async {
        let ((), remote_binding) = tokio::try_join!(
            send_certificate_binding(connection, local_binding),
            receive_certificate_binding(connection)
        )?;
        let leaf = peer_leaf_certificate_der(connection)?;
        remote_binding.verify(expected_peer_id, expected_epoch, &leaf, keyring)
            .map_err(|e: IdentityError| anyhow::anyhow!("Ed25519 certificate binding rejected: {e}"))?;
        keyring.bind_peer_certificate(&remote_binding, &leaf)
            .map_err(|e| anyhow::anyhow!("could not persist authenticated TLS leaf pin: {e}"))?;
        Ok::<(), anyhow::Error>(())
    }.await;
    if exchange.is_err() {
        connection.close(0_u32.into(), b"peer certificate binding rejected");
    }
    exchange
}

pub async fn connect_authenticated_peer(
    endpoint: &quinn::Endpoint,
    address: std::net::SocketAddr,
    server_name: &str,
    local_binding: &CertificateBinding,
    expected_peer_id: u64,
    expected_epoch: u64,
    keyring: &mut PeerKeyring,
) -> Result<quinn::Connection> {
    let connection = connect_peer(endpoint, address, server_name).await?;
    authenticate_quic_peer(&connection, local_binding, expected_peer_id, expected_epoch, keyring).await?;
    Ok(connection)
}

/// Accept and authenticate the next allowlisted peer without requiring the
/// supervisor to predict which peer will connect first. The signed binding
/// supplies the peer ID/epoch; PeerKeyring remains the authority gate.
pub async fn accept_authenticated_peer_any(
    endpoint: &quinn::Endpoint,
    local_binding: &CertificateBinding,
    keyring: &mut PeerKeyring,
) -> Result<(quinn::Connection, u64, u64)> {
    let connection = accept_peer(endpoint).await?;
    let authentication = async {
        let ((), remote_binding) = tokio::try_join!(
            send_certificate_binding(&connection, local_binding),
            receive_certificate_binding(&connection)
        )?;
        let peer_id = remote_binding.peer_id;
        let epoch = remote_binding.key_epoch;
        let leaf = peer_leaf_certificate_der(&connection)?;
        remote_binding.verify(peer_id, epoch, &leaf, keyring)
            .map_err(|e: IdentityError| anyhow::anyhow!("Ed25519 certificate binding rejected: {e}"))?;
        keyring.bind_peer_certificate(&remote_binding, &leaf)
            .map_err(|e| anyhow::anyhow!("could not persist authenticated TLS leaf pin: {e}"))?;
        Ok::<(u64, u64), anyhow::Error>((peer_id, epoch))
    }.await;
    match authentication {
        Ok((peer_id, epoch)) => Ok((connection, peer_id, epoch)),
        Err(error) => {
            connection.close(0_u32.into(), b"peer certificate binding rejected");
            Err(error)
        }
    }
}

pub async fn accept_authenticated_peer(
    endpoint: &quinn::Endpoint,
    local_binding: &CertificateBinding,
    expected_peer_id: u64,
    expected_epoch: u64,
    keyring: &mut PeerKeyring,
) -> Result<quinn::Connection> {
    let (connection, peer_id, epoch) =
        accept_authenticated_peer_any(endpoint, local_binding, keyring).await?;
    if peer_id != expected_peer_id || epoch != expected_epoch {
        connection.close(0_u32.into(), b"unexpected authenticated peer identity");
        anyhow::bail!("authenticated peer identity did not match expected peer/epoch");
    }
    Ok(connection)
}

pub const MAX_SIGNED_FRAME_BYTES: usize = 262_144 + 2_048;
pub const MAX_SESSION_FRAMES: u32 = 4_096;
pub const MAX_SESSION_BYTES: usize = 16 * 1024 * 1024;

/// Per-connection replication budget. Callers keep one instance for the
/// lifetime of a peer session; exhaustion is a hard admission failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplicationBudget {
    frames_remaining: u32,
    bytes_remaining: usize,
}

impl Default for ReplicationBudget {
    fn default() -> Self {
        Self { frames_remaining: MAX_SESSION_FRAMES, bytes_remaining: MAX_SESSION_BYTES }
    }
}

impl ReplicationBudget {
    pub fn new(max_frames: u32, max_bytes: usize) -> Result<Self> {
        ensure!(max_frames > 0 && max_frames <= MAX_SESSION_FRAMES, "invalid session frame budget");
        ensure!(max_bytes > 0 && max_bytes <= MAX_SESSION_BYTES, "invalid session byte budget");
        Ok(Self { frames_remaining: max_frames, bytes_remaining: max_bytes })
    }

    pub fn admit(&mut self, frame_bytes: usize) -> Result<()> {
        ensure!(self.frames_remaining > 0, "replication frame budget exhausted");
        ensure!(frame_bytes <= self.bytes_remaining, "replication byte budget exhausted");
        self.frames_remaining -= 1;
        self.bytes_remaining -= frame_bytes;
        Ok(())
    }

    pub fn remaining(&self) -> (u32, usize) { (self.frames_remaining, self.bytes_remaining) }
}

/// A frame whose Ed25519 identity, epoch and nonce were verified before
/// callers are allowed to decode its application payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedFrame {
    pub peer_id: u64,
    pub key_epoch: u64,
    pub nonce: u64,
    pub digest: [u8; 32],
    payload: Vec<u8>,
    wire_bytes: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthenticatedFrame {
    pub peer_id: u64,
    pub key_epoch: u64,
    pub nonce: u64,
    pub digest: [u8; 32],
    payload: Vec<u8>,
    wire_bytes: Vec<u8>,
}

macro_rules! frame_payload_accessors {
    ($ty:ty) => {
        impl $ty {
            pub fn decode_payload<T: DeserializeOwned + Serialize>(&self) -> Result<T> {
                let value: T = postcard::from_bytes(&self.payload)
                    .context("decode authenticated application payload")?;
                let canonical = postcard::to_allocvec(&value).context("re-encode authenticated payload")?;
                ensure!(canonical == self.payload, "non-canonical authenticated payload encoding");
                Ok(value)
            }
            pub fn payload_bytes(&self) -> &[u8] { &self.payload }
            pub fn wire_bytes(&self) -> &[u8] { &self.wire_bytes }
        }
    };
}
frame_payload_accessors!(VerifiedFrame);
frame_payload_accessors!(AuthenticatedFrame);

pub(crate) fn decode_signed_envelope(bytes: &[u8]) -> Result<SignedFrame> {
    ensure!(bytes.len() <= MAX_SIGNED_FRAME_BYTES, "signed frame exceeds byte budget");
    let frame: SignedFrame = postcard::from_bytes(bytes).context("decode signed frame envelope")?;
    let canonical = postcard::to_allocvec(&frame).context("re-encode signed frame")?;
    ensure!(canonical.as_slice() == bytes, "non-canonical signed frame encoding");
    ensure!(frame.body.payload.len() <= 256 * 1024, "signed payload exceeds byte budget");
    Ok(frame)
}

/// Verify peer authorization without advancing the durable replay watermark.
/// The resulting frame must be committed through FileWal before it is treated
/// as accepted state.
pub fn verify_signed_frame(bytes: &[u8], keyring: &PeerKeyring) -> Result<VerifiedFrame> {
    let frame = decode_signed_envelope(bytes)?;
    keyring.validate_frame(&frame)
        .map_err(|e: IdentityError| anyhow::anyhow!("application peer authentication failed: {e}"))?;
    let digest = frame.digest().map_err(|e|
        anyhow::anyhow!("signed frame digest failed: {e}"))?;
    Ok(VerifiedFrame {
        peer_id: frame.body.peer_id, key_epoch: frame.body.key_epoch,
        nonce: frame.body.nonce, digest, payload: frame.body.payload,
        wire_bytes: bytes.to_vec(),
    })
}

/// Advance replay state only after a durable WAL record has been recovered or
/// committed. Recovery uses this path after CRC32C validation.
pub(crate) fn authenticate_signed_frame(bytes: &[u8], keyring: &mut PeerKeyring) -> Result<AuthenticatedFrame> {
    let frame = decode_signed_envelope(bytes)?;
    let digest = keyring.authenticate_frame(&frame)
        .map_err(|e: IdentityError| anyhow::anyhow!("application peer authentication failed: {e}"))?;
    Ok(AuthenticatedFrame {
        peer_id: frame.body.peer_id, key_epoch: frame.body.key_epoch,
        nonce: frame.body.nonce, digest, payload: frame.body.payload,
        wire_bytes: bytes.to_vec(),
    })
}

/// Encode one signed application frame with a u32 big-endian stream prefix.
pub fn encode_quic_stream_frame(frame: &SignedFrame) -> Result<Vec<u8>> {
    let payload = encode_signed_frame(frame)?;
    let len = u32::try_from(payload.len()).context("QUIC frame length exceeds u32")?;
    let mut framed = Vec::with_capacity(4 + payload.len());
    framed.extend_from_slice(&len.to_be_bytes());
    framed.extend_from_slice(&payload);
    Ok(framed)
}

/// Validate a complete length-prefixed frame without allocating its payload.
pub fn decode_quic_stream_frame(framed: &[u8]) -> Result<&[u8]> {
    ensure!(framed.len() >= 4, "truncated QUIC frame length prefix");
    let header: [u8; 4] = framed[..4].try_into().expect("four-byte header");
    let len = parse_quic_frame_length(&header, MAX_SIGNED_FRAME_BYTES)?;
    ensure!(framed.len() == len + 4, "QUIC frame length mismatch or trailing bytes");
    Ok(&framed[4..])
}

fn parse_quic_frame_length(header: &[u8; 4], limit: usize) -> Result<usize> {
    let len = u32::from_be_bytes(*header) as usize;
    ensure!(len > 0 && len <= limit && len <= MAX_SIGNED_FRAME_BYTES,
        "QUIC frame length is zero or exceeds configured cap");
    Ok(len)
}

pub fn encode_signed_frame(frame: &SignedFrame) -> Result<Vec<u8>> {
    ensure!(frame.body.payload.len() <= 256 * 1024, "signed payload exceeds byte budget");
    let bytes = postcard::to_allocvec(frame).context("encode signed frame")?;
    ensure!(bytes.len() <= MAX_SIGNED_FRAME_BYTES, "signed frame exceeds byte budget");
    Ok(bytes)
}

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
    let provider = portable_crypto_provider();
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots), provider.clone())
        .build().context("require and verify client certificate")?;
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .context("select TLS 1.3 for QUIC")?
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
    let provider = portable_crypto_provider();
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .context("select TLS 1.3 for QUIC")?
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

/// Complete a QUIC client handshake. TLS certificate validation and ALPN
/// negotiation are enforced by the endpoint configuration.
/// Complete the TLS 1.3 mutual-certificate handshake only. This is not
/// application authorization; use connect_authenticated_peer before streams.
pub async fn connect_peer(
    endpoint: &Endpoint,
    remote: SocketAddr,
    server_name: &str,
) -> Result<quinn::Connection> {
    endpoint.connect(remote, server_name).context("start QUIC peer connection")?
        .await.context("complete QUIC peer handshake")
}

/// Accept the next inbound mutual-TLS QUIC connection.
pub async fn accept_peer(endpoint: &Endpoint) -> Result<quinn::Connection> {
    let incoming = endpoint.accept().await.context("QUIC endpoint is closed")?;
    incoming.await.context("complete inbound QUIC handshake")
}

/// Verify the TLS peer leaf certificate against the Ed25519-signed pin
/// registered for the application peer and active key epoch.
fn verify_connection_certificate(
    connection: &quinn::Connection,
    peer_id: u64,
    epoch: u64,
    keyring: &PeerKeyring,
) -> Result<()> {
    let identity = connection.peer_identity().context("QUIC peer supplied no TLS certificate identity")?;
    let certificates = identity.downcast::<Vec<CertificateDer<'static>>>()
        .map_err(|_| anyhow::anyhow!("QUIC TLS backend returned an unexpected peer identity type"))?;
    let leaf = certificates.first().context("QUIC peer certificate chain is empty")?;
    keyring.verify_peer_certificate(peer_id, epoch, leaf.as_ref())
        .map_err(|error| anyhow::anyhow!("TLS leaf certificate is not bound to the Ed25519 peer key: {error}"))
}

/// Send an Ed25519-signed application frame over a bounded QUIC uni stream.
pub async fn send_signed_frame(
    connection: &quinn::Connection,
    frame: &SignedFrame,
    budget: &mut ReplicationBudget,
) -> Result<()> {
    let framed = encode_quic_stream_frame(frame)?;
    budget.admit(framed.len())?;
    let mut stream = connection.open_uni().await.context("open authenticated QUIC stream")?;
    tokio::io::AsyncWriteExt::write_all(&mut stream, &framed).await
        .context("write length-prefixed authenticated frame")?;
    stream.finish().context("finish authenticated stream")?;
    Ok(())
}

/// Accept a bounded QUIC stream and authenticate its signed envelope before
/// returning opaque application bytes to any downstream decoder.
pub async fn receive_signed_frame(
    connection: &quinn::Connection,
    keyring: &mut PeerKeyring,
    budget: &mut ReplicationBudget,
) -> Result<VerifiedFrame> {
    ensure!(budget.frames_remaining > 0 && budget.bytes_remaining > 4,
        "replication session budget exhausted");
    let limit = MAX_SIGNED_FRAME_BYTES.min(budget.bytes_remaining - 4);
    let mut stream = connection.accept_uni().await.context("accept authenticated QUIC stream")?;
    let mut header = [0_u8; 4];
    stream.read_exact(&mut header).await.context("read QUIC frame length prefix")?;
    let frame_len = parse_quic_frame_length(&header, limit)?;
    let mut bytes = vec![0_u8; frame_len];
    stream.read_exact(&mut bytes).await.context("read bounded signed frame payload")?;
    let trailing = stream.read_to_end(1).await.context("check QUIC frame stream terminator")?;
    ensure!(trailing.is_empty(), "QUIC stream contains trailing bytes after declared frame");
    budget.admit(frame_len + 4)?;
    let envelope = decode_signed_envelope(&bytes)?;
    verify_connection_certificate(connection, envelope.body.peer_id, envelope.body.key_epoch, keyring)?;
    verify_signed_frame(&bytes, keyring)
}

/// Receive a QUIC frame and durably append it before returning an accepted frame.
pub async fn receive_and_commit(
    connection: &quinn::Connection,
    keyring: &mut PeerKeyring,
    budget: &mut ReplicationBudget,
    wal: &mut FileWal,
) -> Result<(u64, AuthenticatedFrame)> {
    let verified = receive_signed_frame(connection, keyring, budget).await?;
    wal.append_verified(&verified, keyring).context("commit authenticated peer frame to WAL")
}

/// Decode an application sync payload only after its signed frame has passed
/// peer allowlist, epoch, signature and nonce checks.
pub fn decode_verified_sync_frame(verified: &VerifiedFrame) -> Result<SyncFrame> {
    let frame: SyncFrame = verified.decode_payload()?;
    frame.validate()?;
    Ok(frame)
}

pub fn decode_authenticated_sync_frame(authenticated: &AuthenticatedFrame) -> Result<SyncFrame> {
    let frame: SyncFrame = authenticated.decode_payload()?;
    frame.validate()?;
    Ok(frame)
}

/// Bounded, canonical proof-DAG payload carried inside a signed application frame.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProvenanceBatch {
    pub protocol: u64,
    pub proofs: Vec<Proof>,
}

impl ProvenanceBatch {
    pub fn validate(&self) -> Result<()> {
        ensure!(self.protocol == crate::PROTOCOL_ID, "provenance protocol namespace mismatch");
        ensure!(self.proofs.len() <= 4_096, "provenance proof count exceeds batch limit");
        Ok(())
    }
}

/// Import only from a frame returned by durable WAL commit/recovery. The
/// Datalog engine independently verifies every signed EDB root and re-derives
/// every positive IDB rule application before atomically mutating its state.
pub fn apply_committed_provenance(
    committed: &AuthenticatedFrame,
    engine: &mut PcasEngine,
    rules: &[Rule],
) -> Result<usize> {
    let batch: ProvenanceBatch = committed.decode_payload()?;
    batch.validate()?;
    let imported = engine.import_peer_proofs(batch.proofs, rules).map_err(|error|
        anyhow::anyhow!("independent provenance verification rejected peer batch: {error}"))?;
    let derived = engine.evaluate(rules, 1_024)
        .map_err(|error| anyhow::anyhow!("local Datalog transition failed after proof import: {error}"))?;
    Ok(imported + derived)
}

/// Validate the complete proof DAG first, persist the accepted records to the
/// per-peer redb actor stream, and only then mutate the in-memory knowledge state.
/// The outer FileWal remains the CRC32C-framed authenticated ingress journal.
pub fn persist_committed_provenance(
    committed: &AuthenticatedFrame,
    engine: &mut PcasEngine,
    rules: &[Rule],
    ledger: &PartitionedLedger,
) -> Result<(Option<ActorEvent>, usize)> {
    let batch: ProvenanceBatch = committed.decode_payload()?;
    batch.validate()?;
    let accepted = engine.validate_peer_proofs(batch.proofs, rules)
        .map_err(|error| anyhow::anyhow!("independent provenance verification rejected peer batch: {error}"))?;
    let event = if accepted.is_empty() {
        None
    } else {
        let durable_batch = ProvenanceBatch { protocol: crate::PROTOCOL_ID, proofs: accepted.clone() };
        let payload = postcard::to_allocvec(&durable_batch).context("encode validated provenance batch")?;
        let actor = format!("peer-{}", committed.peer_id);
        Some(ledger.append(&actor, &payload)
            .context("append verified proof batch to per-peer durable stream")?)
    };

    // The durable commit precedes the deterministic local state transition.
    // Any locally derived IDB facts are reproducible from the persisted signed
    // EDB roots and compiled rules after restart.
    let imported = engine.import_peer_proofs(accepted, rules)
        .map_err(|error| anyhow::anyhow!("durable proof batch could not be applied to local state: {error}"))?;
    let derived = engine.evaluate(rules, 1_024)
        .map_err(|error| anyhow::anyhow!("local Datalog transition failed after durable commit: {error}"))?;
    Ok((event, imported + derived))
}

/// Rebuild an in-memory Datalog state from the durable actor stream. read_range
/// verifies actor sequence and BLAKE3 predecessor links before each proof batch
/// is independently re-verified against the receiver's trust policy and rules.
pub fn replay_provenance_range(
    ledger: &PartitionedLedger,
    actor: &str,
    first_sequence: u64,
    last_sequence: u64,
    engine: &mut PcasEngine,
    rules: &[Rule],
) -> Result<usize> {
    let events = ledger.read_range(actor, first_sequence, last_sequence)
        .context("verify durable provenance actor range")?;
    let mut imported = 0;
    for event in events {
        let batch: ProvenanceBatch = postcard::from_bytes(&event.payload)
            .context("decode durable provenance batch")?;
        let canonical = postcard::to_allocvec(&batch).context("re-encode durable provenance batch")?;
        ensure!(canonical == event.payload, "durable provenance batch is not canonically encoded");
        batch.validate()?;
        imported += engine.import_peer_proofs(batch.proofs, rules)
            .map_err(|error| anyhow::anyhow!("replayed provenance failed independent verification: {error}"))?;
    }
    let derived = engine.evaluate(rules, 1_024)
        .map_err(|error| anyhow::anyhow!("Datalog recovery transition failed: {error}"))?;
    Ok(imported + derived)
}

/// End-to-end ingress: authenticated QUIC frame -> bounded receive -> durable
/// WAL commit -> independent Datalog verification -> state transition.
pub async fn receive_commit_and_apply_provenance(
    connection: &quinn::Connection,
    keyring: &mut PeerKeyring,
    budget: &mut ReplicationBudget,
    wal: &mut FileWal,
    engine: &mut PcasEngine,
    rules: &[Rule],
) -> Result<(u64, usize)> {
    let (offset, committed) = receive_and_commit(connection, keyring, budget, wal).await?;
    let imported = apply_committed_provenance(&committed, engine, rules)?;
    Ok((offset, imported))
}

/// Full durable ingress path: QUIC authentication -> CRC32C WAL commit ->
/// independent proof verification -> per-peer BLAKE3-chained ledger commit ->
/// in-memory state transition.
pub async fn receive_commit_and_persist_provenance(
    connection: &quinn::Connection,
    keyring: &mut PeerKeyring,
    budget: &mut ReplicationBudget,
    wal: &mut FileWal,
    engine: &mut PcasEngine,
    rules: &[Rule],
    ledger: &PartitionedLedger,
) -> Result<(u64, Option<ActorEvent>, usize)> {
    let (offset, committed) = receive_and_commit(connection, keyring, budget, wal).await?;
    let (event, imported) = persist_committed_provenance(&committed, engine, rules, ledger)?;
    Ok((offset, event, imported))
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
    use crate::identity::{peer_node_id, FrameBody, HlcTimestamp};
    #[tokio::test]
    async fn quic_mtls_certificate_binding_and_signed_frame_roundtrip() {
        use crate::identity::{CertificateBinding, PeerKeyring, SignedFrame};
        use ed25519_dalek::SigningKey;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use rustls::RootCertStore;
        use std::time::Duration;

        let server_cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let client_cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let server_der: CertificateDer<'static> = server_cert.cert.der().clone();
        let client_der: CertificateDer<'static> = client_cert.cert.der().clone();
        let server_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(server_cert.key_pair.serialize_der()));
        let client_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(client_cert.key_pair.serialize_der()));

        let mut server_roots = RootCertStore::empty();
        server_roots.add(client_der.clone()).unwrap();
        let mut client_roots = RootCertStore::empty();
        client_roots.add(server_der.clone()).unwrap();

        let server_ep = server_endpoint(
            "127.0.0.1:0".parse().unwrap(), vec![server_der.clone()], server_key, server_roots,
        ).unwrap();
        let client_ep = client_endpoint(
            "127.0.0.1:0".parse().unwrap(), client_roots, vec![client_der.clone()], client_key,
        ).unwrap();
        let server_addr = server_ep.local_addr().unwrap();

        let server_signing = SigningKey::from_bytes(&[31; 32]);
        let client_signing = SigningKey::from_bytes(&[32; 32]);
        let server_binding = CertificateBinding::sign(11, 1, server_der.as_ref(), &server_signing).unwrap();
        let client_binding = CertificateBinding::sign(22, 1, client_der.as_ref(), &client_signing).unwrap();
        let mut server_keyring = PeerKeyring::default();
        server_keyring.register_peer(22, 1, client_signing.verifying_key()).unwrap();
        let mut client_keyring = PeerKeyring::default();
        client_keyring.register_peer(11, 1, server_signing.verifying_key()).unwrap();

        let server_task = tokio::spawn(async move {
            let (connection, peer_id, epoch) =
                accept_authenticated_peer_any(&server_ep, &server_binding, &mut server_keyring).await?;
            let mut budget = ReplicationBudget::default();
            let received = receive_signed_frame(&connection, &mut server_keyring, &mut budget).await?;
            Ok::<_, anyhow::Error>((peer_id, epoch, received.payload))
        });

        let connection = connect_authenticated_peer(
            &client_ep, server_addr, "localhost", &client_binding, 11, 1, &mut client_keyring,
        ).await.unwrap();
        let frame = SignedFrame::sign(FrameBody {
            protocol: crate::PROTOCOL_ID, peer_id: 22, key_epoch: 1, nonce: 1,
            timestamp: HlcTimestamp { wall_time_ms: 1, logical_counter: 0, node_id: peer_node_id(22) },
            previous_digest: [0; 32], payload: b"authenticated-quic-frame".to_vec(),
        }, &client_signing).unwrap();
        let mut send_budget = ReplicationBudget::default();
        send_signed_frame(&connection, &frame, &mut send_budget).await.unwrap();

        let (peer_id, epoch, payload) = tokio::time::timeout(Duration::from_secs(10), server_task)
            .await.unwrap().unwrap().unwrap();
        assert_eq!((peer_id, epoch), (22, 1));
        assert_eq!(payload, b"authenticated-quic-frame");
        connection.close(0_u32.into(), b"test complete");
    }

    #[test]
    fn durable_ingress_persists_partitioned_provenance_and_recovers_state() {
        use crate::identity::{PeerKeyring, SignedFrame};
        use crate::rules::{compile_rules, Fact, SignedBaseFact};
        use ed25519_dalek::SigningKey;
        use kalki_partitioned_ledger::PartitionedLedger;

        let temp = tempfile::tempdir().unwrap();
        let source_key = SigningKey::from_bytes(&[91; 32]);
        let rules = compile_rules("path(X,Y) :- edge(X,Y).").unwrap();
        let mut source = PcasEngine::default();
        source.register_source_authority(source_key.verifying_key().to_bytes());
        let base = SignedBaseFact::sign(
            Fact { predicate: "edge".into(), terms: vec!["a".into(), "b".into()] },
            1, &source_key,
        );
        source.insert_signed_base(base).unwrap();
        // Send only the signed EDB root. The receiver must derive path(X,Y)
        // locally from its own compiled rule set.
        let payload = postcard::to_allocvec(&ProvenanceBatch {
            protocol: crate::PROTOCOL_ID, proofs: source.export_proofs(),
        }).unwrap();
        let peer_key = SigningKey::from_bytes(&[92; 32]);
        let frame = SignedFrame::sign(FrameBody {
            protocol: crate::PROTOCOL_ID, peer_id: 92, key_epoch: 1, nonce: 1,
            timestamp: HlcTimestamp { wall_time_ms: 1, logical_counter: 0, node_id: peer_node_id(92) },
            previous_digest: [0; 32], payload,
        }, &peer_key).unwrap();
        let bytes = encode_signed_frame(&frame).unwrap();
        let mut keyring = PeerKeyring::default();
        keyring.register_peer(92, 1, peer_key.verifying_key()).unwrap();

        let wal_path = temp.path().join("ingress.wal");
        let ledger_path = temp.path().join("actor-ledger.redb");
        let (mut wal, recovered) = FileWal::open_and_recover(&wal_path, &mut keyring).unwrap();
        assert!(recovered.is_empty());
        let (_, committed) = wal.append_signed(&bytes, &mut keyring).unwrap();

        let ledger = PartitionedLedger::open(&ledger_path, 1).unwrap();
        let mut receiver = PcasEngine::default();
        receiver.register_source_authority(source_key.verifying_key().to_bytes());
        let (event, imported) = persist_committed_provenance(&committed, &mut receiver, &rules, &ledger).unwrap();
        assert_eq!(imported, 2);
        let event = event.unwrap();
        assert_eq!(event.actor, "peer-92");
        assert_eq!(event.sequence, 1);
        assert!(receiver.facts().iter().any(|fact| fact.predicate == "path"));
        let live_root = receiver.provenance_root();
        let ledger_root = ledger.verify_all().unwrap();
        drop(wal);
        drop(ledger);

        let reopened = PartitionedLedger::open(&ledger_path, 1).unwrap();
        let mut recovered_engine = PcasEngine::default();
        recovered_engine.register_source_authority(source_key.verifying_key().to_bytes());
        assert_eq!(replay_provenance_range(
            &reopened, "peer-92", 1, 1, &mut recovered_engine, &rules,
        ).unwrap(), 2);
        assert_eq!(recovered_engine.provenance_root(), live_root);
        assert_eq!(reopened.verify_all().unwrap(), ledger_root);
    }

    #[test]
    fn quic_frame_prefix_is_big_endian_bounded_and_exact() {
        let key = ed25519_dalek::SigningKey::from_bytes(&[101; 32]);
        let frame = SignedFrame::sign(FrameBody {
            protocol: crate::PROTOCOL_ID, peer_id: 101, key_epoch: 1, nonce: 1,
            timestamp: HlcTimestamp { wall_time_ms: 1, logical_counter: 0, node_id: peer_node_id(101) },
            previous_digest: [0; 32], payload: b"bounded".to_vec(),
        }, &key).unwrap();
        let encoded = encode_quic_stream_frame(&frame).unwrap();
        assert_eq!(decode_quic_stream_frame(&encoded).unwrap(), encode_signed_frame(&frame).unwrap());
        let mut trailing = encoded.clone(); trailing.push(0);
        assert!(decode_quic_stream_frame(&trailing).is_err());
        assert!(parse_quic_frame_length(&u32::MAX.to_be_bytes(), MAX_SIGNED_FRAME_BYTES).is_err());
    }

    #[test]
    fn sorted_inventory_delta_is_bounded_and_deterministic() {
        let a = [1_u8; 32]; let b = [2_u8; 32]; let c = [3_u8; 32];
        let local = BTreeSet::from([a, b, c]);
        let remote = BTreeSet::from([b]);
        assert_eq!(missing_digests(&local, &remote, 1), vec![a]);
        assert_eq!(inventory_root(&local), inventory_root(&BTreeSet::from([c, a, b])));
    }

    #[test]
    fn verify_does_not_advance_replay_watermark_before_wal_commit() {
        use ed25519_dalek::SigningKey;
        use crate::identity::{FrameBody, PeerKeyring, SignedFrame};
        let signing = SigningKey::from_bytes(&[6_u8; 32]);
        let mut keyring = PeerKeyring::default();
        keyring.register_peer(6, 1, signing.verifying_key()).unwrap();
        let frame = SignedFrame::sign(FrameBody {
            protocol: crate::PROTOCOL_ID, peer_id: 6, key_epoch: 1, nonce: 1,
            timestamp: HlcTimestamp { wall_time_ms: 1, logical_counter: 0, node_id: peer_node_id(6) },
            previous_digest: [0; 32], payload: vec![1, 2, 3],
        }, &signing).unwrap();
        let bytes = encode_signed_frame(&frame).unwrap();
        let verified = verify_signed_frame(&bytes, &keyring).unwrap();
        assert_eq!(verified.nonce, 1);
        assert!(keyring.authenticate_frame(&frame).is_ok());
        assert!(verify_signed_frame(&bytes, &keyring).is_err());
    }

    #[test]
    fn signed_frame_authenticates_before_payload_decode_and_rejects_replay() {
        use ed25519_dalek::SigningKey;
        use crate::identity::{FrameBody, PeerKeyring, SignedFrame};
        let signing = SigningKey::from_bytes(&[7_u8; 32]);
        let mut keyring = PeerKeyring::default();
        keyring.register_peer(9, 1, signing.verifying_key()).unwrap();
        let payload = postcard::to_allocvec(&SyncFrame {
            protocol: crate::PROTOCOL_ID, snapshot_root: [3; 32],
            known_digests: vec![], event_frames: vec![],
        }).unwrap();
        let signed = SignedFrame::sign(FrameBody {
            protocol: crate::PROTOCOL_ID, peer_id: 9, key_epoch: 1, nonce: 1,
            timestamp: HlcTimestamp { wall_time_ms: 1, logical_counter: 0, node_id: peer_node_id(9) },
            previous_digest: [0; 32], payload,
        }, &signing).unwrap();
        let bytes = encode_signed_frame(&signed).unwrap();
        let authenticated = authenticate_signed_frame(&bytes, &mut keyring).unwrap();
        let decoded: SyncFrame = authenticated.decode_payload().unwrap();
        assert_eq!(decoded.protocol, crate::PROTOCOL_ID);
        assert_eq!(authenticated.peer_id, 9);
        assert!(authenticate_signed_frame(&bytes, &mut keyring).is_err());
    }

    #[test]
    fn signed_frame_rejects_unknown_peer_and_oversized_envelope() {
        use ed25519_dalek::SigningKey;
        use crate::identity::{FrameBody, PeerKeyring, SignedFrame};
        let signing = SigningKey::from_bytes(&[8_u8; 32]);
        let signed = SignedFrame::sign(FrameBody {
            protocol: crate::PROTOCOL_ID, peer_id: 99, key_epoch: 1, nonce: 1,
            timestamp: HlcTimestamp { wall_time_ms: 1, logical_counter: 0, node_id: peer_node_id(99) },
            previous_digest: [0; 32], payload: vec![1, 2, 3],
        }, &signing).unwrap();
        let bytes = encode_signed_frame(&signed).unwrap();
        assert!(authenticate_signed_frame(&bytes, &mut PeerKeyring::default()).is_err());
        assert!(authenticate_signed_frame(&vec![0; MAX_SIGNED_FRAME_BYTES + 1],
            &mut PeerKeyring::default()).is_err());
    }

    #[test]
    fn replication_budget_is_bounded_by_frames_and_bytes() {
        let mut budget = ReplicationBudget::new(2, 100).unwrap();
        budget.admit(60).unwrap();
        assert_eq!(budget.remaining(), (1, 40));
        assert!(budget.admit(41).is_err());
        budget.admit(40).unwrap();
        assert!(budget.admit(0).is_err());
    }

    #[test]
    fn frame_rejects_wrong_namespace() {
        let frame = SyncFrame { protocol: 7, snapshot_root: [0; 32],
            known_digests: vec![], event_frames: vec![] };
        assert!(frame.validate().is_err());
    }
}
