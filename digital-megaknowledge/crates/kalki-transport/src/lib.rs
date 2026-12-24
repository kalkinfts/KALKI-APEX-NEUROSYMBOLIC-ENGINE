//! QUIC/TLS 1.3 mutual-auth transport, canonical signed frames and durable replay fencing.
//! TLS certificates authenticate the channel; the frame signature binds peer_id
//! to an independently configured Ed25519 trust registry.
use anyhow::{anyhow,Context,Result};
use ed25519_dalek::{Signature,Signer,SigningKey,Verifier,VerifyingKey};
use quinn::{Connection,Endpoint};
use redb::{Database,ReadableTable,TableDefinition};
use serde::{Deserialize,Serialize};
use std::{collections::BTreeMap,fs::File,io::BufReader,net::SocketAddr,path::{Path,PathBuf},sync::Arc};

pub const GENESIS_NONCE:u64=0x01101983;
pub const PROTOCOL_VERSION:u16=1;
pub const MAX_FRAME_BYTES:usize=1024*1024;
const FRAME_DOMAIN:&[u8]=b"KALKI-UTOPIA3000-QUIC-FRAME-V1\0";
const REPLAY_TABLE:TableDefinition<&str,&[u8]>=TableDefinition::new("kalki_transport_replay_v1");
const REPLAY_META_TABLE:TableDefinition<&str,&[u8]>=TableDefinition::new("kalki_transport_meta_v1");
const ACTIVE_EPOCH_KEY:&str="active_epoch_v1";
const TRUST_REGISTRY_KEY:&str="trust_registry_digest_v1";
const TRUST_REGISTRY_DOMAIN:&[u8]=b"KALKI-TRANSPORT-TRUST-REGISTRY-V1\0";
const REPLAY_WINDOW_BITS:usize=256;

#[derive(Debug,Clone)]
pub struct IdentityFiles { pub certificate_chain:PathBuf, pub private_key:PathBuf, pub trusted_ca:PathBuf }

#[derive(Debug,Clone,Serialize,Deserialize,PartialEq,Eq)]
struct UnsignedFrame { genesis:u64, version:u16, peer_id:u64, epoch:u64, sequence:u64, payload:Vec<u8> }

#[derive(Debug,Clone,Serialize,Deserialize,PartialEq,Eq)]
pub struct SignedFrame { unsigned:UnsignedFrame, signature:Vec<u8> }

impl SignedFrame {
    pub fn sign(peer_id:u64,epoch:u64,sequence:u64,payload:Vec<u8>,key:&SigningKey)->Result<Self> {
        anyhow::ensure!(!payload.is_empty() && payload.len()<=MAX_FRAME_BYTES,"frame payload size invalid");
        anyhow::ensure!(sequence>0,"sequence zero is reserved");
        let unsigned=UnsignedFrame{genesis:GENESIS_NONCE,version:PROTOCOL_VERSION,peer_id,epoch,sequence,payload};
        let bytes=signing_bytes(&unsigned)?;
        Ok(Self{unsigned,signature:key.sign(&bytes).to_bytes().to_vec()})
    }
    pub fn peer_id(&self)->u64 { self.unsigned.peer_id }
    pub fn epoch(&self)->u64 { self.unsigned.epoch }
    pub fn sequence(&self)->u64 { self.unsigned.sequence }
    pub fn payload(&self)->&[u8] { &self.unsigned.payload }
    pub fn verify(&self,expected_peer:u64,key:&VerifyingKey)->Result<()> {
        anyhow::ensure!(self.unsigned.genesis==GENESIS_NONCE,"genesis mismatch");
        anyhow::ensure!(self.unsigned.version==PROTOCOL_VERSION,"unsupported frame version");
        anyhow::ensure!(self.unsigned.peer_id==expected_peer,"peer identity mismatch");
        anyhow::ensure!(self.unsigned.sequence>0,"invalid sequence");
        anyhow::ensure!(!self.unsigned.payload.is_empty() && self.unsigned.payload.len()<=MAX_FRAME_BYTES,"payload size invalid");
        let signature:[u8;64]=self.signature.as_slice().try_into().map_err(|_|anyhow!("signature must be exactly 64 bytes"))?;
        key.verify(&signing_bytes(&self.unsigned)?,&Signature::from_bytes(&signature))
            .map_err(|_|anyhow!("invalid frame signature"))
    }
    pub fn encode(&self)->Result<Vec<u8>> {
        let bytes=postcard::to_allocvec(self)?;
        anyhow::ensure!(bytes.len()<=MAX_FRAME_BYTES,"encoded frame exceeds maximum");
        Ok(bytes)
    }
    pub fn decode(bytes:&[u8])->Result<Self> {
        anyhow::ensure!(!bytes.is_empty() && bytes.len()<=MAX_FRAME_BYTES,"encoded frame size invalid");
        let frame:Self=postcard::from_bytes(bytes)?;
        anyhow::ensure!(postcard::to_allocvec(&frame)?==bytes,"non-canonical frame encoding");
        anyhow::ensure!(frame.unsigned.payload.len()<=MAX_FRAME_BYTES,"payload exceeds maximum");
        Ok(frame)
    }
}
fn signing_bytes(frame:&UnsignedFrame)->Result<Vec<u8>> {
    let mut out=FRAME_DOMAIN.to_vec(); out.extend_from_slice(&postcard::to_allocvec(frame)?); Ok(out)
}

/// A nonce is persisted before a frame is admitted. One writer transaction per
/// redb database serializes concurrent updates and survives process restarts.
pub struct DurableEpochReplay {
    db:Database,
    current_epoch:u64,
    trusted_peers:BTreeMap<u64,VerifyingKey>,
}
impl DurableEpochReplay {
    pub fn open(path:impl AsRef<Path>,current_epoch:u64,trusted_peers:BTreeMap<u64,VerifyingKey>)->Result<Self> {
        let trust_digest=trust_registry_digest(&trusted_peers)?;
        let db=Database::create(path).context("open durable replay database")?;
        let tx=db.begin_write()?;
        {
            let has_legacy_entries={
                let replay=tx.open_table(REPLAY_TABLE)?;
                let has_entries=replay.iter()?.next().transpose()?.is_some();
                has_entries
            };
            let mut meta=tx.open_table(REPLAY_META_TABLE)?;
            let stored_epoch=meta.get(ACTIVE_EPOCH_KEY)?.map(|value|value.value().to_vec());
            let stored_trust=meta.get(TRUST_REGISTRY_KEY)?.map(|value|value.value().to_vec());
            match (stored_epoch,stored_trust) {
                (None,None)=>{
                    anyhow::ensure!(
                        !has_legacy_entries,
                        "legacy replay database has history but no persisted epoch/trust identity; explicit migration required"
                    );
                    meta.insert(ACTIVE_EPOCH_KEY,current_epoch.to_be_bytes().as_slice())?;
                    meta.insert(TRUST_REGISTRY_KEY,trust_digest.as_slice())?;
                }
                (Some(epoch_bytes),Some(trust_bytes))=>{
                    anyhow::ensure!(epoch_bytes.len()==8,"persisted active epoch has invalid encoding");
                    let persisted_epoch=u64::from_be_bytes(epoch_bytes.as_slice().try_into()?);
                    anyhow::ensure!(persisted_epoch==current_epoch,"configured epoch differs from persisted active epoch");
                    anyhow::ensure!(
                        trust_bytes.as_slice()==trust_digest.as_slice(),
                        "configured peer trust registry differs from persisted registry"
                    );
                }
                _=>anyhow::bail!("transport epoch metadata is incomplete; refusing replay admission"),
            }
        }
        tx.commit()?;
        Ok(Self{db,current_epoch,trusted_peers})
    }

    /// Atomically advance the active epoch and replace the peer trust registry.
    ///
    /// Requires exclusive mutable access, so callers must quiesce concurrent frame
    /// admission before rotation. Epochs advance exactly one step; no grace epoch
    /// is accepted by this protocol version.
    pub fn rotate_epoch(
        &mut self,
        next_epoch:u64,
        next_trusted_peers:BTreeMap<u64,VerifyingKey>,
    )->Result<()> {
        let expected_epoch=self.current_epoch.checked_add(1).context("transport epoch exhausted")?;
        anyhow::ensure!(next_epoch==expected_epoch,"transport epoch must advance by exactly one");
        let next_digest=trust_registry_digest(&next_trusted_peers)?;
        let current_digest=trust_registry_digest(&self.trusted_peers)?;
        let tx=self.db.begin_write()?;
        {
            let mut meta=tx.open_table(REPLAY_META_TABLE)?;
            let stored_epoch=meta.get(ACTIVE_EPOCH_KEY)?.context("persisted active epoch missing")?.value().to_vec();
            let stored_trust=meta.get(TRUST_REGISTRY_KEY)?.context("persisted trust registry missing")?.value().to_vec();
            anyhow::ensure!(stored_epoch.as_slice()==self.current_epoch.to_be_bytes().as_slice(),"in-memory epoch differs from persisted epoch");
            anyhow::ensure!(stored_trust.as_slice()==current_digest.as_slice(),"in-memory trust registry differs from persisted registry");
            meta.insert(ACTIVE_EPOCH_KEY,next_epoch.to_be_bytes().as_slice())?;
            meta.insert(TRUST_REGISTRY_KEY,next_digest.as_slice())?;
        }
        tx.commit()?;
        self.current_epoch=next_epoch;
        self.trusted_peers=next_trusted_peers;
        Ok(())
    }

    pub fn accept(&self,frame:&SignedFrame)->Result<()> {
        self.accept_with(frame, || Ok::<(), std::io::Error>(()))
    }

    /// Persist the authenticated event before committing its replay watermark.
    /// The callback must durably append (fsync) the frame to the partition WAL.
    /// If it fails, the replay transaction is dropped and the sequence remains retryable.
    pub fn accept_with<F,E>(&self,frame:&SignedFrame,persist:F)->Result<()>
    where F:FnOnce()->std::result::Result<(),E>, E:std::fmt::Display + Send + Sync + 'static {
        anyhow::ensure!(frame.epoch()==self.current_epoch,"frame epoch is stale or from the future");
        let key=self.trusted_peers.get(&frame.peer_id()).context("unknown peer")?;
        frame.verify(frame.peer_id(),key)?;
        let table_key=format!("{:016x}:{:016x}",frame.peer_id(),frame.epoch());
        let tx=self.db.begin_write()?;
        {
            let mut table=tx.open_table(REPLAY_TABLE)?;
            let previous=table.get(table_key.as_str())?.map(|v|decode_replay_state(v.value())).transpose()?.unwrap_or((0,[0;4]));
            let next=advance_replay_window(previous,frame.sequence())?;
            // WAL durability precedes replay-watermark commit. If the process
            // dies after this append, recovery replays the WAL to rebuild state.
            persist().map_err(|error|anyhow!("durable persistence callback failed: {error}"))?;
            let encoded=encode_replay_state(next);
            table.insert(table_key.as_str(),encoded.as_slice())?;
        }
        tx.commit()?;
        Ok(())
    }
}


fn trust_registry_digest(trusted_peers:&BTreeMap<u64,VerifyingKey>)->Result<[u8;32]> {
    anyhow::ensure!(!trusted_peers.is_empty(),"peer trust registry cannot be empty");
    let count=u32::try_from(trusted_peers.len()).context("peer trust registry is too large")?;
    let mut hasher=blake3::Hasher::new();
    hasher.update(TRUST_REGISTRY_DOMAIN);
    hasher.update(&count.to_be_bytes());
    for (peer_id,key) in trusted_peers {
        hasher.update(&peer_id.to_be_bytes());
        hasher.update(&key.to_bytes());
    }
    Ok(*hasher.finalize().as_bytes())
}

fn decode_replay_state(bytes:&[u8])->Result<(u64,[u64;4])> {
    anyhow::ensure!(bytes.len()==40,"invalid replay-window state");
    let high=u64::from_be_bytes(bytes[..8].try_into()?);
    let mut bits=[0u64;4];
    for (i,chunk) in bytes[8..].as_chunks::<8>().0.iter().enumerate() { bits[i]=u64::from_be_bytes(*chunk); }
    Ok((high,bits))
}
fn encode_replay_state(state:(u64,[u64;4]))->[u8;40] {
    let mut out=[0u8;40]; out[..8].copy_from_slice(&state.0.to_be_bytes());
    for (i,word) in state.1.iter().enumerate() { out[8+i*8..16+i*8].copy_from_slice(&word.to_be_bytes()); }
    out
}
fn advance_replay_window((high,mut bits):(u64,[u64;4]),sequence:u64)->Result<(u64,[u64;4])> {
    anyhow::ensure!(sequence>0,"sequence zero is reserved");
    if high==0 { bits[0]=1; return Ok((sequence,bits)); }
    if sequence>high {
        let shift=usize::try_from(sequence-high).unwrap_or(usize::MAX);
        if shift>=REPLAY_WINDOW_BITS { bits=[0;4]; }
        else if shift>0 {
            let words=shift/64; let rem=shift%64; let old=bits; bits=[0;4];
            for target in (0..4).rev() {
                if target>=words {
                    bits[target]|=old[target-words]<<rem;
                    if rem>0 && target>words { bits[target]|=old[target-words-1]>>(64-rem); }
                }
            }
        }
        bits[0]|=1; return Ok((sequence,bits));
    }
    let distance=usize::try_from(high-sequence).unwrap_or(usize::MAX);
    anyhow::ensure!(distance<REPLAY_WINDOW_BITS,"sequence is outside replay window");
    let word=distance/64; let mask=1u64<<(distance%64);
    anyhow::ensure!(bits[word]&mask==0,"replayed frame");
    bits[word]|=mask; Ok((high,bits))
}

pub fn server_endpoint(bind:SocketAddr,identity:&IdentityFiles)->Result<Endpoint> {
    let (chain,key)=load_identity(identity)?;
    let roots=load_roots(&identity.trusted_ca)?;
    let provider=Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier=rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots),provider.clone())
        .build().context("build mandatory client-certificate verifier")?;
    let mut tls=rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain,key).context("configure server certificate")?;
    tls.alpn_protocols=vec![b"kalki-utopia3000/1".to_vec()];
    let crypto=quinn::crypto::rustls::QuicServerConfig::try_from(tls)
        .context("convert rustls server config to QUIC")?;
    let config=quinn::ServerConfig::with_crypto(Arc::new(crypto));
    Endpoint::server(config,bind).context("bind QUIC server")
}

pub fn client_endpoint(bind:SocketAddr,identity:&IdentityFiles)->Result<Endpoint> {
    let (chain,key)=load_identity(identity)?;
    let roots=load_roots(&identity.trusted_ca)?;
    let provider=Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut tls=rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_client_auth_cert(chain,key).context("configure mandatory client certificate")?;
    tls.alpn_protocols=vec![b"kalki-utopia3000/1".to_vec()];
    let crypto=quinn::crypto::rustls::QuicClientConfig::try_from(tls)
        .context("convert rustls client config to QUIC")?;
    let mut endpoint=Endpoint::client(bind).context("create QUIC client endpoint")?;
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
    Ok(endpoint)
}

fn load_identity(files:&IdentityFiles)->Result<(Vec<rustls::pki_types::CertificateDer<'static>>,rustls::pki_types::PrivateKeyDer<'static>)> {
    let cert_file=File::open(&files.certificate_chain).with_context(||format!("open certificate {}",files.certificate_chain.display()))?;
    let certs=rustls_pemfile::certs(&mut BufReader::new(cert_file)).collect::<std::result::Result<Vec<_>,_>>()?;
    anyhow::ensure!(!certs.is_empty(),"certificate chain is empty");
    let key_file=File::open(&files.private_key).with_context(||format!("open private key {}",files.private_key.display()))?;
    let private=rustls_pemfile::private_key(&mut BufReader::new(key_file))?.context("private key not found in PEM")?;
    Ok((certs,private))
}
fn load_roots(path:&Path)->Result<rustls::RootCertStore> {
    let file=File::open(path).with_context(||format!("open trusted CA {}",path.display()))?;
    let certs=rustls_pemfile::certs(&mut BufReader::new(file)).collect::<std::result::Result<Vec<_>,_>>()?;
    anyhow::ensure!(!certs.is_empty(),"trusted CA bundle is empty");
    let mut roots=rustls::RootCertStore::empty();
    for cert in certs { roots.add(cert).context("add trusted CA certificate")?; }
    Ok(roots)
}


/// Resolve a certificate fingerprint to exactly one configured application peer.
fn peer_id_for_fingerprint(
    fingerprint: &[u8; 32],
    allowed_fingerprints: &BTreeMap<u64, [u8; 32]>,
) -> Result<u64> {
    let mut matches = allowed_fingerprints
        .iter()
        .filter(|(_, expected)| *expected == fingerprint);
    let (peer_id, _) = matches
        .next()
        .context("TLS certificate fingerprint is not authorized")?;
    anyhow::ensure!(
        matches.next().is_none(),
        "TLS certificate fingerprint is ambiguously mapped to multiple peer IDs"
    );
    Ok(*peer_id)
}

fn peer_certificate_fingerprint(connection: &Connection) -> Result<[u8; 32]> {
    let identity = connection
        .peer_identity()
        .context("QUIC peer did not present a certificate")?;
    let certificates = identity
        .downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>()
        .map_err(|_| anyhow!("unexpected rustls peer identity type"))?;
    let leaf = certificates.first().context("peer certificate chain is empty")?;
    Ok(*blake3::hash(leaf.as_ref()).as_bytes())
}

/// Return the application peer ID authenticated by the QUIC TLS certificate.
pub fn authenticated_peer_id(
    connection: &Connection,
    allowed_fingerprints: &BTreeMap<u64, [u8; 32]>,
) -> Result<u64> {
    let fingerprint = peer_certificate_fingerprint(connection)?;
    peer_id_for_fingerprint(&fingerprint, allowed_fingerprints)
}

/// Bind a TLS-authenticated certificate to the expected application peer ID.
pub fn verify_peer_certificate(
    connection: &Connection,
    peer_id: u64,
    allowed_fingerprints: &BTreeMap<u64, [u8; 32]>,
) -> Result<[u8; 32]> {
    let fingerprint = peer_certificate_fingerprint(connection)?;
    let resolved_peer_id = peer_id_for_fingerprint(&fingerprint, allowed_fingerprints)?;
    anyhow::ensure!(
        resolved_peer_id == peer_id,
        "TLS certificate is not authorized for the expected peer ID"
    );
    Ok(fingerprint)
}

/// Production server admission: complete mTLS and resolve the certificate to one peer ID.
pub async fn accept_authenticated(
    endpoint: &Endpoint,
    allowed_fingerprints: &BTreeMap<u64, [u8; 32]>,
) -> Result<(Connection, u64)> {
    let connection = accept(endpoint).await?;
    let peer_id = authenticated_peer_id(&connection, allowed_fingerprints)?;
    Ok((connection, peer_id))
}

/// Production client admission: complete mTLS and pin the remote server identity.
pub async fn connect_authenticated(
    endpoint: &Endpoint,
    remote: SocketAddr,
    server_name: &str,
    expected_peer_id: u64,
    allowed_fingerprints: &BTreeMap<u64, [u8; 32]>,
) -> Result<Connection> {
    let connection = connect(endpoint, remote, server_name).await?;
    verify_peer_certificate(&connection, expected_peer_id, allowed_fingerprints)?;
    Ok(connection)
}

/// Receive a frame only when its claimed peer ID matches the mTLS-authenticated identity.
/// The caller must still pass the frame to DurableEpochReplay for signature and epoch checks.
pub async fn receive_authenticated_frame(
    connection: &Connection,
    authenticated_peer_id: u64,
) -> Result<SignedFrame> {
    let frame = receive_frame(connection).await?;
    anyhow::ensure!(
        frame.peer_id() == authenticated_peer_id,
        "signed frame peer ID differs from the mTLS-authenticated peer"
    );
    Ok(frame)
}

pub async fn connect(endpoint:&Endpoint,remote:SocketAddr,server_name:&str)->Result<Connection> {
    endpoint.connect(remote,server_name).context("start QUIC connection")?.await.context("complete mutual-TLS QUIC handshake")
}
pub async fn accept(endpoint:&Endpoint)->Result<Connection> {
    let incoming=endpoint.accept().await.context("QUIC endpoint closed")?;
    incoming.await.context("complete mutual-TLS QUIC handshake")
}

/// One bounded frame per bidirectional QUIC stream; length prefix is network-order.
pub async fn send_frame(connection:&Connection,frame:&SignedFrame)->Result<()> {
    let bytes=frame.encode()?; let length=u32::try_from(bytes.len())?;
    let (mut send,_recv)=connection.open_bi().await.context("open QUIC stream")?;
    send.write_all(&length.to_be_bytes()).await.context("write frame length")?;
    send.write_all(&bytes).await.context("write frame payload")?;
    send.finish().context("finish QUIC stream")?; Ok(())
}
pub async fn receive_frame(connection:&Connection)->Result<SignedFrame> {
    let (_send,mut recv)=connection.accept_bi().await.context("accept QUIC stream")?;
    let bytes=recv.read_to_end(MAX_FRAME_BYTES+4).await.context("read bounded QUIC frame")?;
    anyhow::ensure!(bytes.len()>=4,"truncated frame length");
    let length=u32::from_be_bytes(bytes[..4].try_into()?) as usize;
    anyhow::ensure!(length>0 && length<=MAX_FRAME_BYTES,"invalid frame length");
    anyhow::ensure!(bytes.len()==length+4,"frame length mismatch or trailing bytes");
    SignedFrame::decode(&bytes[4..])
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;
    fn key(seed:u8)->SigningKey { SigningKey::from_bytes(&[seed;32]) }
    #[test]
    fn signature_binds_genesis_peer_epoch_sequence_and_payload() {
        let signing=key(7); let frame=SignedFrame::sign(9,4,1,b"payload".to_vec(),&signing).unwrap();
        let encoded=frame.encode().unwrap(); let decoded=SignedFrame::decode(&encoded).unwrap();
        assert!(decoded.verify(9,&signing.verifying_key()).is_ok());
        assert!(decoded.verify(10,&signing.verifying_key()).is_err());
        let mut changed=decoded.clone(); changed.unsigned.payload[0]^=1;
        assert!(changed.verify(9,&signing.verifying_key()).is_err());
    }
    #[test]
    fn durable_replay_window_accepts_reordering_but_rejects_duplicates_after_restart() {
        let dir=tempdir().unwrap(); let signing=key(11);
        let trust=BTreeMap::from([(5,signing.verifying_key())]);
        {
            let replay=DurableEpochReplay::open(dir.path().join("replay.redb"),3,trust.clone()).unwrap();
            for seq in [1,3,2] {
                let frame=SignedFrame::sign(5,3,seq,format!("event-{seq}").into_bytes(),&signing).unwrap();
                assert!(replay.accept(&frame).is_ok());
            }
            let duplicate=SignedFrame::sign(5,3,2,b"duplicate".to_vec(),&signing).unwrap();
            assert!(replay.accept(&duplicate).is_err());
        }
        let replay=DurableEpochReplay::open(dir.path().join("replay.redb"),3,trust).unwrap();
        let duplicate=SignedFrame::sign(5,3,1,b"old-duplicate".to_vec(),&signing).unwrap();
        assert!(replay.accept(&duplicate).is_err());
        let stale=SignedFrame::sign(5,2,4,b"old-epoch".to_vec(),&signing).unwrap();
        assert!(replay.accept(&stale).is_err());
    }
}


#[cfg(test)]
mod quic_mtls_tests {
    use super::*;
    use rcgen::{BasicConstraints,CertificateParams,ExtendedKeyUsagePurpose,IsCa,KeyPair,KeyUsagePurpose};
    use std::{collections::BTreeMap,net::SocketAddr,sync::Arc};
    use tempfile::tempdir;

    fn test_identity(directory:&Path)->(IdentityFiles,[u8;32]) {
        let mut ca_params=CertificateParams::default();
        ca_params.is_ca=IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages=vec![KeyUsagePurpose::KeyCertSign,KeyUsagePurpose::CrlSign];
        let ca_key=KeyPair::generate().unwrap();
        let ca_cert=ca_params.self_signed(&ca_key).unwrap();

        let mut leaf_params=CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        leaf_params.extended_key_usages=vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        let leaf_key=KeyPair::generate().unwrap();
        let leaf_cert=leaf_params.signed_by(&leaf_key,&ca_cert,&ca_key).unwrap();
        let ca_path=directory.join("test-ca.pem");
        let cert_path=directory.join("node.pem");
        let key_path=directory.join("node-key.pem");
        std::fs::write(&ca_path,ca_cert.pem()).unwrap();
        std::fs::write(&cert_path,leaf_cert.pem()).unwrap();
        std::fs::write(&key_path,leaf_key.serialize_pem()).unwrap();
        let fingerprint=*blake3::hash(leaf_cert.der().as_ref()).as_bytes();
        (IdentityFiles{certificate_chain:cert_path,private_key:key_path,trusted_ca:ca_path},fingerprint)
    }

    #[tokio::test]
    async fn quic_tls13_requires_both_certificates_and_transfers_signed_frame() {
        let directory=tempdir().unwrap();
        let (identity,fingerprint)=test_identity(directory.path());
        let server=Arc::new(server_endpoint("127.0.0.1:0".parse::<SocketAddr>().unwrap(),&identity).unwrap());
        let address=server.local_addr().unwrap();
        let expected=BTreeMap::from([(55,fingerprint)]);
        let server_expected=expected.clone();
        let server_task=tokio::spawn(async move {
            let connection=accept(&server).await.unwrap();
            let verified=verify_peer_certificate(&connection,55,&server_expected).unwrap();
            let frame=receive_frame(&connection).await.unwrap();
            (verified,frame)
        });

        let client=client_endpoint("127.0.0.1:0".parse().unwrap(),&identity).unwrap();
        let connection=connect(&client,address,"localhost").await.unwrap();
        assert_eq!(verify_peer_certificate(&connection,55,&expected).unwrap(),fingerprint);
        let signing=SigningKey::from_bytes(&[55;32]);
        let frame=SignedFrame::sign(55,7,1,b"mutual-authenticated".to_vec(),&signing).unwrap();
        send_frame(&connection,&frame).await.unwrap();

        let (server_fingerprint,received)=server_task.await.unwrap();
        assert_eq!(server_fingerprint,fingerprint);
        assert_eq!(received,frame);
        received.verify(55,&signing.verifying_key()).unwrap();
    }
    #[tokio::test]
    async fn quic_server_rejects_client_certificate_from_untrusted_ca() -> Result<()> {
        let directory=tempdir().unwrap();
        let server_dir=directory.path().join("server");
        let client_dir=directory.path().join("client");
        std::fs::create_dir_all(&server_dir).unwrap();
        std::fs::create_dir_all(&client_dir).unwrap();
        let (server_identity,_)=test_identity(&server_dir);
        let (mut client_identity,_)=test_identity(&client_dir);
        // The client trusts the server CA, but its own certificate belongs to a different CA.
        client_identity.trusted_ca=server_identity.trusted_ca.clone();
        let server=Arc::new(server_endpoint("127.0.0.1:0".parse().unwrap(),&server_identity).unwrap());
        let address=server.local_addr().unwrap();
        let server_task=tokio::spawn(async move {
            let connection=accept(&server).await?;
            receive_frame(&connection).await
        });
        let client=client_endpoint("127.0.0.1:0".parse().unwrap(),&client_identity).unwrap();
        if let Ok(connection)=connect(&client,address,"localhost").await {
            let signing=SigningKey::from_bytes(&[91;32]);
            let frame=SignedFrame::sign(91,1,1,b"untrusted-client".to_vec(),&signing)?;
            let _=send_frame(&connection,&frame).await;
        }
        assert!(server_task.await.unwrap().is_err());
        Ok(())
    }

}


#[cfg(test)]
mod peer_binding_regression_tests {
    use super::*;

    #[test]
    fn certificate_fingerprint_resolves_to_exactly_one_peer() {
        let fingerprint = [0xA5; 32];
        let registry = BTreeMap::from([(7_u64, fingerprint), (8_u64, [0x5A; 32])]);
        assert_eq!(peer_id_for_fingerprint(&fingerprint, &registry).unwrap(), 7);
    }

    #[test]
    fn unknown_certificate_fingerprint_is_rejected() {
        let registry = BTreeMap::from([(7_u64, [0xA5; 32])]);
        assert!(peer_id_for_fingerprint(&[0x5A; 32], &registry).is_err());
    }

    #[test]
    fn one_certificate_fingerprint_cannot_authorize_multiple_peer_ids() {
        let fingerprint = [0xA5; 32];
        let registry = BTreeMap::from([(7_u64, fingerprint), (8_u64, fingerprint)]);
        assert!(peer_id_for_fingerprint(&fingerprint, &registry).is_err());
    }
}


#[cfg(test)]
mod durable_epoch_rotation_regression_tests {
    use super::*;
    use tempfile::tempdir;

    fn signing(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    #[test]
    fn epoch_and_trust_registry_survive_restart_and_rotation() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("rotation.redb");
        let old_key = signing(101);
        let new_key = signing(102);
        let old_trust = BTreeMap::from([(7_u64, old_key.verifying_key())]);
        let new_trust = BTreeMap::from([(7_u64, new_key.verifying_key())]);

        let mut replay = DurableEpochReplay::open(&path, 1, old_trust.clone()).unwrap();
        let old_frame = SignedFrame::sign(7, 1, 1, b"old-epoch".to_vec(), &old_key).unwrap();
        replay.accept(&old_frame).unwrap();

        replay.rotate_epoch(2, new_trust.clone()).unwrap();
        let new_frame = SignedFrame::sign(7, 2, 1, b"new-epoch".to_vec(), &new_key).unwrap();
        replay.accept(&new_frame).unwrap();
        assert!(replay.accept(&old_frame).is_err());
        drop(replay);

        let reopened = DurableEpochReplay::open(&path, 2, new_trust.clone()).unwrap();
        assert!(reopened.accept(&old_frame).is_err());
        assert!(DurableEpochReplay::open(&path, 1, old_trust.clone()).is_err());
        assert!(DurableEpochReplay::open(&path, 2, old_trust).is_err());
    }

    #[test]
    fn epoch_rotation_must_be_monotonic_and_use_a_nonempty_trust_set() {
        let dir = tempdir().unwrap();
        let key = signing(103);
        let trust = BTreeMap::from([(9_u64, key.verifying_key())]);
        let mut replay = DurableEpochReplay::open(dir.path().join("strict.redb"), 10, trust.clone()).unwrap();

        assert!(replay.rotate_epoch(10, trust.clone()).is_err());
        assert!(replay.rotate_epoch(12, trust.clone()).is_err());
        assert!(replay.rotate_epoch(11, BTreeMap::new()).is_err());
        assert_eq!(replay.current_epoch, 10);
    }

    #[test]
    fn legacy_replay_database_without_epoch_identity_fails_closed() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("legacy.redb");
        let db = Database::create(&path).unwrap();
        let tx = db.begin_write().unwrap();
        {
            let mut table = tx.open_table(REPLAY_TABLE).unwrap();
            let encoded = encode_replay_state((1, [1, 0, 0, 0]));
            table.insert("0000000000000007:0000000000000001", encoded.as_slice()).unwrap();
        }
        tx.commit().unwrap();
        drop(db);

        let key = signing(104);
        let trust = BTreeMap::from([(7_u64, key.verifying_key())]);
        assert!(DurableEpochReplay::open(&path, 1, trust).is_err());
    }
}
