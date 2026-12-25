use fabric_01101983::{storage,transport,PeerId,StateMachine};
use std::{collections::BTreeSet,env,net::SocketAddr,sync::Arc};
use tokio::sync::Mutex;

#[tokio::main]
async fn main()->anyhow::Result<()> {
 let bind:SocketAddr=env::var("FABRIC_BIND").unwrap_or_else(|_|"0.0.0.0:4433".into()).parse()?;
 let cert=env::var("FABRIC_CERT")?;let key=env::var("FABRIC_KEY")?;let ca=env::var("FABRIC_CLIENT_CA")?;
 let peers=parse_ids::<PeerId>("FABRIC_PEERS")?;
 let certs=parse_ids::<[u8;32]>("FABRIC_ALLOWED_CLIENT_CERT_SHA256")?;
 let wal_path=env::var("FABRIC_WAL").unwrap_or_else(|_|"fabric-01101983.wal".into());
 let trusted=parse_ids::<[u8;32]>("FABRIC_TRUSTED_ATTESTATION_IDS")?;
 let mut state=StateMachine::new(peers);
 for id in trusted{state.trust_attestation(id);}
 let _wal=storage::recover(&wal_path,&mut state)?;
 let endpoint=transport::server_endpoint(bind,cert,key,ca)?;
 let state=Arc::new(Mutex::new(state));
 eprintln!("protocol=01101983 listening={bind}; recovered state; mTLS and certificate fingerprint allowlist required");
 transport::serve(endpoint,state,certs).await?;
 Ok(())
}
fn parse_ids<T>(name:&str)->anyhow::Result<BTreeSet<[u8;32]>> {
 let value=env::var(name).unwrap_or_default();
 value.split(',').filter(|s|!s.is_empty()).map(hex32).collect()
}
fn hex32(s:&str)->anyhow::Result<[u8;32]> {
 if s.len()!=64{return Err(anyhow::anyhow!("expected 64 hex characters"));}
 let mut out=[0u8;32];for i in 0..32{out[i]=u8::from_str_radix(&s[i*2..i*2+2],16)?;}Ok(out)
}
