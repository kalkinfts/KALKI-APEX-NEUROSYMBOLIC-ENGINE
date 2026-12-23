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
const REPLAY_TABLE:TableDefinition<&str,u64>=TableDefinition::new("kalki_transport_replay_v1");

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
        anyhow::ensure!(!trusted_peers.is_empty(),"peer trust registry cannot be empty");
        let db=Database::create(path).context("open durable replay database")?;
        Ok(Self{db,current_epoch,trusted_peers})
    }
    pub fn accept(&self,frame:&SignedFrame)->Result<()> {
        anyhow::ensure!(frame.epoch()==self.current_epoch,"frame epoch is stale or from the future");
        let key=self.trusted_peers.get(&frame.peer_id()).context("unknown peer")?;
        frame.verify(frame.peer_id(),key)?;
        let table_key=format!("{:016x}:{:016x}",frame.peer_id(),frame.epoch());
        let tx=self.db.begin_write()?;
        {
            let mut table=tx.open_table(REPLAY_TABLE)?;
            let previous=table.get(table_key.as_str())?.map(|v|v.value()).unwrap_or(0);
            anyhow::ensure!(frame.sequence()>previous,"replayed or out-of-order frame");
            table.insert(table_key.as_str(),frame.sequence())?;
        }
        tx.commit()?;
        Ok(())
    }
}

pub fn server_endpoint(bind:SocketAddr,identity:&IdentityFiles)->Result<Endpoint> {
    let (chain,key)=load_identity(identity)?;
    let roots=load_roots(&identity.trusted_ca)?;
    let verifier=rustls::server::WebPkiClientVerifier::builder(Arc::new(roots)).build()
        .context("build mandatory client-certificate verifier")?;
    let tls=rustls::ServerConfig::builder().with_client_cert_verifier(verifier)
        .with_single_cert(chain,key).context("configure server certificate")?;
    let crypto=quinn::crypto::rustls::QuicServerConfig::try_from(tls)
        .context("convert rustls server config to QUIC")?;
    let config=quinn::ServerConfig::with_crypto(Arc::new(crypto));
    Endpoint::server(config,bind).context("bind QUIC server")
}

pub fn client_endpoint(bind:SocketAddr,identity:&IdentityFiles)->Result<Endpoint> {
    let (chain,key)=load_identity(identity)?;
    let roots=load_roots(&identity.trusted_ca)?;
    let tls=rustls::ClientConfig::builder().with_root_certificates(roots)
        .with_client_auth_cert(chain,key).context("configure mandatory client certificate")?;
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

pub async fn connect(endpoint:&Endpoint,remote:SocketAddr,server_name:&str)->Result<Connection> {
    Ok(endpoint.connect(remote,server_name).context("start QUIC connection")?.await.context("complete mutual-TLS QUIC handshake")?)
}
pub async fn accept(endpoint:&Endpoint)->Result<Connection> {
    let incoming=endpoint.accept().await.context("QUIC endpoint closed")?;
    Ok(incoming.await.context("complete mutual-TLS QUIC handshake")?)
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
    fn durable_epoch_replay_rejects_duplicates_after_reopen() {
        let dir=tempdir().unwrap(); let signing=key(11);
        let trust=BTreeMap::from([(5,signing.verifying_key())]);
        let frame=SignedFrame::sign(5,3,1,b"event".to_vec(),&signing).unwrap();
        {
            let replay=DurableEpochReplay::open(dir.path().join("replay.redb"),3,trust.clone()).unwrap();
            assert!(replay.accept(&frame).is_ok());
            assert!(replay.accept(&frame).is_err());
        }
        let replay=DurableEpochReplay::open(dir.path().join("replay.redb"),3,trust).unwrap();
        assert!(replay.accept(&frame).is_err());
        let stale=SignedFrame::sign(5,2,2,b"old".to_vec(),&signing).unwrap();
        assert!(replay.accept(&stale).is_err());
    }
}
