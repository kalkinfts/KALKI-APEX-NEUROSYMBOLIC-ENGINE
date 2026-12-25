use fabric_01101983::{transport,PeerId,StateMachine};
use std::{collections::BTreeSet,env,net::SocketAddr,sync::Arc};
use tokio::sync::Mutex;

#[tokio::main]
async fn main()->anyhow::Result<()> {
 let bind:SocketAddr=env::var("FABRIC_BIND").unwrap_or_else(|_|"0.0.0.0:4433".into()).parse()?;
 let cert=env::var("FABRIC_CERT")?; let key=env::var("FABRIC_KEY")?; let ca=env::var("FABRIC_CLIENT_CA")?;
 let peers=env::var("FABRIC_PEERS").unwrap_or_default().split(',').filter(|s|!s.is_empty()).map(|s|hex32(s)).collect::<anyhow::Result<BTreeSet<PeerId>>>()?;
 let certs=env::var("FABRIC_ALLOWED_CLIENT_CERT_SHA256")?.split(',').filter(|s|!s.is_empty()).map(|s|hex32(s)).collect::<anyhow::Result<BTreeSet<[u8;32]>>>()?;
 let endpoint=transport::server_endpoint(bind,cert,key,ca)?;
 let state=Arc::new(Mutex::new(StateMachine::new(peers)));
 eprintln!("protocol=01101983 listening={bind}; mTLS client certificates and fingerprint allowlist required");
 transport::serve(endpoint,state,certs).await?;
 Ok(())
}
fn hex32(s:&str)->anyhow::Result<[u8;32]> {
 if s.len()!=64{return Err(anyhow::anyhow!("expected 64 hex characters"));}
 let mut out=[0u8;32]; for i in 0..32 {out[i]=u8::from_str_radix(&s[i*2..i*2+2],16)?;} Ok(out)
}
