use crate::{Digest, SignedEnvelope, StateMachine, BUCKETS, MAX_FRAME_BYTES, PROTOCOL_ID};
use quinn::{Connection, Endpoint};
use rustls::{pki_types::{CertificateDer, PrivateKeyDer}, RootCertStore};
use sha2::{Digest as _, Sha256};
use serde::{Deserialize,Serialize};
use std::{collections::BTreeSet, fs::File, io::BufReader, net::SocketAddr, path::Path, sync::Arc};
use thiserror::Error;
use tokio::{io::{AsyncReadExt,AsyncWriteExt},sync::Mutex};

const ALPN:&[u8]=b"01101983";
#[derive(Debug,Error)]
pub enum TransportError {
 #[error("I/O: {0}")] Io(#[from] std::io::Error),
 #[error("TLS configuration: {0}")] Tls(String),
 #[error("QUIC: {0}")] Quic(String),
 #[error("wire protocol mismatch")] Protocol,
 #[error("peer certificate fingerprint is not authorized")] Peer,
 #[error("frame exceeds bound")] Frame,
 #[error("state lock poisoned")] Lock,
 #[error("WAL: {0}")] Wal(String),
}
#[derive(Serialize,Deserialize)]
enum WireFrame {
 Roots{protocol:u32,roots:Box<[Digest;BUCKETS]>},
 DivergentBuckets{protocol:u32,buckets:Vec<u8>},
 FetchBucket{protocol:u32,bucket:u8,after:Option<Digest>},
 BucketPage{protocol:u32,bucket:u8,envelopes:Vec<SignedEnvelope>,next_after:Option<Digest>},
}

fn read_certs(path:impl AsRef<Path>)->Result<Vec<CertificateDer<'static>>,TransportError>{
 let f=File::open(path)?; rustls_pemfile::certs(&mut BufReader::new(f)).collect::<Result<Vec<_>,_>>().map_err(|e|TransportError::Tls(e.to_string()))
}
fn read_key(path:impl AsRef<Path>)->Result<PrivateKeyDer<'static>,TransportError>{
 let f=File::open(path)?; rustls_pemfile::private_key(&mut BufReader::new(f)).map_err(|e|TransportError::Tls(e.to_string()))?.ok_or_else(||TransportError::Tls("no private key in PEM".into()))
}
pub fn server_endpoint(bind:SocketAddr,cert:impl AsRef<Path>,key:impl AsRef<Path>,client_ca:impl AsRef<Path>)->Result<Endpoint,TransportError>{
 let mut roots=RootCertStore::empty(); for c in read_certs(client_ca)?{roots.add(c).map_err(|e|TransportError::Tls(e.to_string()))?;}
 let verifier=rustls::server::WebPkiClientVerifier::builder(Arc::new(roots)).build().map_err(|e|TransportError::Tls(e.to_string()))?;
 let mut tls=rustls::ServerConfig::builder().with_client_cert_verifier(verifier).with_single_cert(read_certs(cert)?,read_key(key)?).map_err(|e|TransportError::Tls(e.to_string()))?;
 tls.alpn_protocols=vec![ALPN.to_vec()];
 let crypto=quinn::crypto::rustls::QuicServerConfig::try_from(tls).map_err(|e|TransportError::Tls(e.to_string()))?;
 let mut cfg=quinn::ServerConfig::with_crypto(Arc::new(crypto));
 cfg.transport_config(Arc::new(quinn::TransportConfig::default()));
 Endpoint::server(cfg,bind).map_err(|e|TransportError::Quic(e.to_string()))
}
pub fn client_endpoint(cert:impl AsRef<Path>,key:impl AsRef<Path>,server_ca:impl AsRef<Path>)->Result<Endpoint,TransportError>{
 let mut roots=RootCertStore::empty(); for c in read_certs(server_ca)?{roots.add(c).map_err(|e|TransportError::Tls(e.to_string()))?;}
 let tls=rustls::ClientConfig::builder().with_root_certificates(roots).with_client_auth_cert(read_certs(cert)?,read_key(key)?).map_err(|e|TransportError::Tls(e.to_string()))?;
 let mut tls=tls; tls.alpn_protocols=vec![ALPN.to_vec()];
 let crypto=quinn::crypto::rustls::QuicClientConfig::try_from(tls).map_err(|e|TransportError::Tls(e.to_string()))?;
 let mut endpoint=Endpoint::client("0.0.0.0:0".parse().unwrap()).map_err(|e|TransportError::Quic(e.to_string()))?;
 endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto))); Ok(endpoint)
}
fn peer_fingerprint(conn:&Connection)->Result<Digest,TransportError>{
 let identity=conn.peer_identity().ok_or(TransportError::Peer)?;
 let chain=identity.downcast::<Vec<CertificateDer<'static>>>().map_err(|_|TransportError::Peer)?;
 let cert=chain.first().ok_or(TransportError::Peer)?;
 Ok(Sha256::digest(cert.as_ref()).into())
}
async fn read_frame<R:tokio::io::AsyncRead+Unpin>(r:&mut R)->Result<WireFrame,TransportError>{
 let mut n=[0u8;4]; r.read_exact(&mut n).await?; let len=u32::from_be_bytes(n) as usize;
 if len==0 || len>MAX_FRAME_BYTES{return Err(TransportError::Frame);}
 let mut b=vec![0u8;len]; r.read_exact(&mut b).await?;
 bincode::deserialize(&b).map_err(|_|TransportError::Protocol)
}
async fn write_frame<W:tokio::io::AsyncWrite+Unpin>(w:&mut W,frame:&WireFrame)->Result<(),TransportError>{
 let b=bincode::serialize(frame).map_err(|_|TransportError::Protocol)?;
 if b.len()>MAX_FRAME_BYTES{return Err(TransportError::Frame);}
 w.write_all(&(b.len() as u32).to_be_bytes()).await?; w.write_all(&b).await?; w.flush().await?; Ok(())
}
async fn handle(conn:Connection,state:Arc<Mutex<StateMachine>>,allowed:BTreeSet<Digest>)->Result<(),TransportError>{
 if !allowed.contains(&peer_fingerprint(&conn)?){return Err(TransportError::Peer);}
 let (mut send,mut recv)=conn.accept_bi().await.map_err(|e|TransportError::Quic(e.to_string()))?;
 let request=read_frame(&mut recv).await?;
 let response={
  let state=state.lock().await;
  match request {
   WireFrame::Roots{protocol,roots}=>{
    if protocol!=PROTOCOL_ID{return Err(TransportError::Protocol);}
    let local=state.bucket_roots();
    let buckets=(0..BUCKETS).filter(|i|roots[*i]!=local[*i]).map(|i|i as u8).collect();
    WireFrame::DivergentBuckets{protocol:PROTOCOL_ID,buckets}
   }
   WireFrame::FetchBucket{protocol,bucket,after}=>{
    if protocol!=PROTOCOL_ID||bucket as usize>=BUCKETS{return Err(TransportError::Protocol);}
    let (envelopes,next_after)=state.export_bucket_page(bucket,after);
    WireFrame::BucketPage{protocol:PROTOCOL_ID,bucket,envelopes,next_after}
   }
   _=>return Err(TransportError::Protocol),
  }
 };
 write_frame(&mut send,&response).await?;
 send.finish().map_err(|e|TransportError::Quic(e.to_string()))?;
 tokio::time::sleep(std::time::Duration::from_millis(100)).await;
 Ok(())
}
pub async fn serve(endpoint:Endpoint,state:Arc<Mutex<StateMachine>>,allowed_client_cert_fingerprints:BTreeSet<Digest>)->Result<(),TransportError>{
 while let Some(connecting)=endpoint.accept().await {
  let state=state.clone(); let allowed=allowed_client_cert_fingerprints.clone();
  tokio::spawn(async move { if let Ok(conn)=connecting.await { if let Err(error)=handle(conn,state,allowed).await { eprintln!("01101983 peer session rejected: {error}"); } }});
 }
 Ok(())
}
async fn exchange(endpoint:&Endpoint,addr:SocketAddr,server_name:&str,expected_server_cert:Digest,frame:&WireFrame)->Result<WireFrame,TransportError>{
 let conn=endpoint.connect(addr,server_name).map_err(|e|TransportError::Quic(e.to_string()))?.await.map_err(|e|TransportError::Quic(e.to_string()))?;
 if peer_fingerprint(&conn)?!=expected_server_cert{return Err(TransportError::Peer);}
 let (mut send,mut recv)=conn.open_bi().await.map_err(|e|TransportError::Quic(e.to_string()))?;
 write_frame(&mut send,frame).await?;send.finish().map_err(|e|TransportError::Quic(e.to_string()))?;
 let response=read_frame(&mut recv).await?;conn.close(0u32.into(),b"frame complete");Ok(response)
}
/// Pull divergent buckets using one bounded envelope per page. Roots only select buckets;
/// every complete envelope is independently verified and WAL-persisted before state commit.
pub async fn sync_once(endpoint:&Endpoint,addr:SocketAddr,server_name:&str,expected_server_cert:Digest,state:Arc<Mutex<StateMachine>>,wal:Arc<Mutex<crate::storage::DurableWal>>)->Result<usize,TransportError>{
 let conn=endpoint.connect(addr,server_name).map_err(|e|TransportError::Quic(e.to_string()))?.await.map_err(|e|TransportError::Quic(e.to_string()))?;
 if peer_fingerprint(&conn)?!=expected_server_cert{return Err(TransportError::Peer);}
 let (mut send,mut recv)=conn.open_bi().await.map_err(|e|TransportError::Quic(e.to_string()))?;
 let roots=state.lock().await.bucket_roots();
 write_frame(&mut send,&WireFrame::Roots{protocol:PROTOCOL_ID,roots:Box::new(roots)}).await?;
 send.finish().map_err(|e|TransportError::Quic(e.to_string()))?;
 let response=read_frame(&mut recv).await?;conn.close(0u32.into(),b"bucket list received");
 let WireFrame::DivergentBuckets{protocol,buckets}=response else{return Err(TransportError::Protocol)};
 if protocol!=PROTOCOL_ID{return Err(TransportError::Protocol);}
 let mut incoming=Vec::new();
 for bucket in buckets {
  let mut cursor=None;
  loop {
   match exchange(endpoint,addr,server_name,expected_server_cert,&WireFrame::FetchBucket{protocol:PROTOCOL_ID,bucket,after:cursor}).await? {
    WireFrame::BucketPage{protocol,bucket:got,envelopes,next_after} if protocol==PROTOCOL_ID&&got==bucket=>{
     incoming.extend(envelopes);cursor=next_after;if cursor.is_none(){break;}
    }
    _=>return Err(TransportError::Protocol),
   }
  }
 }
 incoming.sort_by_key(|e|(e.payload.sender,e.payload.sequence));
 let mut admitted=0;
 for env in incoming {
  let mut guard=state.lock().await;
  if let Ok(id)=env.id(){if guard.durable.envelopes.contains_key(&id){continue;}}
  let mut candidate=guard.clone();
  candidate.admit(env.clone()).map_err(|e|TransportError::Wal(format!("envelope rejected: {e}")))?;
  wal.lock().await.append(&env).map_err(|e|TransportError::Wal(e.to_string()))?;
  guard.durable=candidate.durable;admitted+=1;
 }
 Ok(admitted)
}
#[cfg(test)]
mod tests {
 use super::*;
 use std::{process::Command,fs};
 use tempfile::tempdir;
 use ed25519_dalek::{Signer,SigningKey};
 use crate::{EnvelopePayload,Fact,ProofNode,Sig64,Term};
 fn run(dir:&Path,args:&[&str]) { let status=Command::new("openssl").current_dir(dir).args(args).status().expect("openssl is installed in CI"); assert!(status.success(),"openssl command failed"); }
 fn cert_fingerprint(path:&Path)->Digest {
  let f=File::open(path).unwrap();let cert=rustls_pemfile::certs(&mut BufReader::new(f)).next().unwrap().unwrap();
  Sha256::digest(cert.as_ref()).into()
 }
 #[tokio::test]
 async fn quic_sync_requires_mutual_tls_and_protocol_alpn() {
  let d=tempdir().unwrap();let p=d.path();
  run(p,&["req","-x509","-newkey","rsa:2048","-nodes","-keyout","ca.key","-out","ca.crt","-subj","/CN=FabricTestCA","-days","1"]);
  fs::write(p.join("server.ext"),"subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\n").unwrap();
  fs::write(p.join("client.ext"),"extendedKeyUsage=clientAuth\n").unwrap();
  run(p,&["req","-newkey","rsa:2048","-nodes","-keyout","server.key","-out","server.csr","-subj","/CN=localhost"]);
  run(p,&["x509","-req","-in","server.csr","-CA","ca.crt","-CAkey","ca.key","-CAcreateserial","-out","server.crt","-days","1","-extfile","server.ext"]);
  run(p,&["req","-newkey","rsa:2048","-nodes","-keyout","client.key","-out","client.csr","-subj","/CN=fabric-client"]);
  run(p,&["x509","-req","-in","client.csr","-CA","ca.crt","-CAkey","ca.key","-CAcreateserial","-out","client.crt","-days","1","-extfile","client.ext"]);
  let server_fp=cert_fingerprint(&p.join("server.crt"));let client_fp=cert_fingerprint(&p.join("client.crt"));
  let server=server_endpoint("127.0.0.1:0".parse().unwrap(),p.join("server.crt"),p.join("server.key"),p.join("ca.crt")).unwrap();
  let addr=server.local_addr().unwrap();let mut allowed=BTreeSet::new();allowed.insert(client_fp);
  let signing=SigningKey::from_bytes(&[6;32]);let peer=signing.verifying_key().to_bytes();
  let mut peers=BTreeSet::new();peers.insert(peer);
  let attestation=[0x55;32];
  let mut server_machine=StateMachine::new(peers.clone());
  let observation=Fact{predicate:"ci_passed".into(),args:vec![Term::Atom("repo".into())]};
  server_machine.trust_attestation(attestation,observation.clone());
  let node=ProofNode::AttestedObservation{fact:observation.clone(),attestation_id:attestation};
  let payload=EnvelopePayload{protocol:PROTOCOL_ID,epoch:1,sender:peer,sequence:1,proof_dag:vec![node.clone()],target_digest:node.digest()};
  let envelope=SignedEnvelope{payload:payload.clone(),signature:Sig64(signing.sign(&payload.signing_bytes().unwrap()).to_bytes())};
  server_machine.admit(envelope).unwrap();
  let server_state=Arc::new(Mutex::new(server_machine));
  let task=tokio::spawn(serve(server,server_state.clone(),allowed));
  let client=client_endpoint(p.join("client.crt"),p.join("client.key"),p.join("ca.crt")).unwrap();
  let (client_wal,_)=crate::storage::DurableWal::open(p.join("client.wal")).unwrap();
  let mut client_machine=StateMachine::new(peers);client_machine.trust_attestation(attestation,observation);
  let client_state=Arc::new(Mutex::new(client_machine));
  let count=sync_once(&client,addr,"localhost",server_fp,client_state.clone(),Arc::new(Mutex::new(client_wal))).await.unwrap();
  assert_eq!(count,1);
  assert_eq!(client_state.lock().await.bucket_roots(),server_state.lock().await.bucket_roots());
  task.abort();
 }
}
