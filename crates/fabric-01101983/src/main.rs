use fabric_01101983::{storage,transport,PeerId,StateMachine};
use std::{collections::BTreeSet,env,net::SocketAddr,sync::Arc,time::Duration};
use tokio::sync::Mutex;

#[tokio::main]
async fn main()->anyhow::Result<()> {
 let bind:SocketAddr=env::var("FABRIC_BIND").unwrap_or_else(|_|"0.0.0.0:4433".into()).parse()?;
 let cert=env::var("FABRIC_CERT")?;let key=env::var("FABRIC_KEY")?;let ca=env::var("FABRIC_CLIENT_CA")?;
 let peers=parse_ids("FABRIC_PEERS")?;
 let certs=parse_ids("FABRIC_ALLOWED_CLIENT_CERT_SHA256")?;
 let wal_path=env::var("FABRIC_WAL").unwrap_or_else(|_|"fabric-01101983.wal".into());
 let trusted=parse_ids("FABRIC_TRUSTED_ATTESTATION_IDS")?;
 let mut initial=StateMachine::new(peers);
 for id in trusted{initial.trust_attestation(id);}
 let wal=Arc::new(Mutex::new(storage::recover(&wal_path,&mut initial)?));
 let endpoint=transport::server_endpoint(bind,&cert,&key,&ca)?;
 let state=Arc::new(Mutex::new(initial));
 eprintln!("protocol=01101983 listening={bind}; state recovered; TLS 1.3 mTLS and certificate fingerprint allowlist required");
 let server=tokio::spawn(transport::serve(endpoint,state.clone(),certs));
 if let Ok(peer)=env::var("FABRIC_PEER_ADDR") {
  let peer_addr:SocketAddr=peer.parse()?;
  let server_name=env::var("FABRIC_SERVER_NAME").unwrap_or_else(|_|"localhost".into());
  let server_fingerprint=hex32(&env::var("FABRIC_SERVER_CERT_SHA256")?)?;
  let client=transport::client_endpoint(&cert,&key,&ca)?;
  let interval=env::var("FABRIC_SYNC_INTERVAL_SECS").unwrap_or_else(|_|"30".into()).parse::<u64>()?.max(1);
  loop {
   match transport::sync_once(&client,peer_addr,&server_name,server_fingerprint,state.clone(),wal.clone()).await {
    Ok(n)=>eprintln!("protocol=01101983 sync admitted={n}"),
    Err(e)=>eprintln!("protocol=01101983 sync rejected: {e}"),
   }
   tokio::time::sleep(Duration::from_secs(interval)).await;
  }
 }
 server.await??;
 Ok(())
}
fn parse_ids(name:&str)->anyhow::Result<BTreeSet<PeerId>> {
 let value=env::var(name).unwrap_or_default();
 value.split(',').filter(|s|!s.is_empty()).map(hex32).collect()
}
fn hex32(s:&str)->anyhow::Result<[u8;32]> {
 if s.len()!=64{return Err(anyhow::anyhow!("expected 64 hex characters"));}
 let mut out=[0u8;32];for i in 0..32{out[i]=u8::from_str_radix(&s[i*2..i*2+2],16)?;}Ok(out)
}
