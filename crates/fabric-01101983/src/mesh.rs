//! Outbound peer scheduler for the 01101983 QUIC mesh.
//! This establishes pinned mTLS sessions and compares peer summaries.
//! It does not claim convergence: sync currently stages untrusted batches only.
use crate::transport::{authenticate_outgoing, client_endpoint, request_sync, SyncRequest, SyncResponse, SyncService, TlsIdentity, TransportError};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, net::SocketAddr, sync::Arc, time::Duration};
use tokio::time::{sleep, timeout};

#[derive(Clone, Debug)]
pub struct PeerTarget {
    pub address: SocketAddr,
    pub server_name: String,
    pub certificate_sha256: [u8; 32],
}
#[derive(Debug, thiserror::Error)]
pub enum MeshConfigError {
    #[error("peer server name cannot be empty")] EmptyServerName,
    #[error("peer entry must be address|server_name|sha256_fingerprint")] InvalidEntry,
    #[error("peer fingerprint must be exactly 32 bytes of hexadecimal")] InvalidFingerprint,
    #[error("peer address is invalid: {0}")] InvalidAddress(String),
}
impl PeerTarget {
    pub fn new(address: SocketAddr, server_name: impl Into<String>, certificate_sha256: [u8; 32]) -> Result<Self, MeshConfigError> {
        let server_name = server_name.into();
        if server_name.trim().is_empty() { return Err(MeshConfigError::EmptyServerName); }
        Ok(Self { address, server_name, certificate_sha256 })
    }
}
/// Parse address|server_name|sha256;... . Empty input enables single-node mode.
pub fn parse_peer_targets(value: &str) -> Result<Vec<PeerTarget>, MeshConfigError> {
    value.split(';').filter(|entry| !entry.trim().is_empty()).map(|entry| {
        let fields = entry.split('|').map(str::trim).collect::<Vec<_>>();
        if fields.len() != 3 { return Err(MeshConfigError::InvalidEntry); }
        let address = fields[0].parse::<SocketAddr>().map_err(|e| MeshConfigError::InvalidAddress(e.to_string()))?;
        let decoded = hex::decode(fields[2]).map_err(|_| MeshConfigError::InvalidFingerprint)?;
        let certificate_sha256 = decoded.try_into().map_err(|_| MeshConfigError::InvalidFingerprint)?;
        PeerTarget::new(address, fields[1], certificate_sha256)
    }).collect()
}
/// Persistent outbound endpoint with one retry loop per peer. Successful sessions
/// poll summaries; failures use capped exponential backoff.
pub async fn run_peer_mesh(identity: &TlsIdentity, local: Arc<dyn SyncService>, peers: Vec<PeerTarget>, poll_interval: Duration, max_backoff: Duration) -> Result<(), TransportError> {
    if peers.is_empty() { return Ok(()); }
    let bind: SocketAddr = "0.0.0.0:0".parse().expect("static socket address");
    let endpoint = Arc::new(client_endpoint(bind, identity)?);
    let mut workers = Vec::with_capacity(peers.len());
    for target in peers {
        let endpoint = Arc::clone(&endpoint);
        let local = Arc::clone(&local);
        workers.push(tokio::spawn(async move {
            let mut backoff = Duration::from_secs(1);
            loop {
                let pins = BTreeSet::from([target.certificate_sha256]);
                let attempt = timeout(Duration::from_secs(15), authenticate_outgoing(&endpoint, target.address, &target.server_name, &pins)).await;
                match attempt {
                    Ok(Ok(peer)) => {
                        backoff = Duration::from_secs(1);
                        let local_summary = local.build_sync_summary().await;
                        let remote_summary = timeout(Duration::from_secs(20), request_sync(&peer, SyncRequest::Summary)).await;
                        match (local_summary, remote_summary) {
                            (Ok(local_bytes), Ok(Ok(SyncResponse::Summary(remote_bytes)))) => {
                                let local_hash: [u8; 32] = Sha256::digest(&local_bytes).into();
                                let remote_hash: [u8; 32] = Sha256::digest(&remote_bytes).into();
                                if local_hash == remote_hash {
                                    eprintln!("fabric mesh peer {} summary_equal", target.address);
                                } else {
                                    eprintln!("fabric mesh peer {} summary_divergent; admission/reconciliation is not enabled", target.address);
                                }
                            }
                            (_, Ok(Ok(SyncResponse::Rejected(reason)))) => eprintln!("fabric mesh peer {} rejected summary: {}", target.address, reason),
                            (_, Ok(Ok(_))) => eprintln!("fabric mesh peer {} returned unexpected sync response", target.address),
                            (_, Ok(Err(error))) => eprintln!("fabric mesh peer {} sync failed: {}", target.address, error),
                            (_, Err(_)) => eprintln!("fabric mesh peer {} summary request timed out", target.address),
                            (Err(error), _) => eprintln!("fabric mesh local summary failed: {}", error),
                        }
                        sleep(poll_interval).await;
                    }
                    Ok(Err(error)) => {
                        eprintln!("fabric mesh peer {} connection failed: {}", target.address, error);
                        sleep(backoff).await;
                        backoff = backoff.saturating_mul(2).min(max_backoff);
                    }
                    Err(_) => {
                        eprintln!("fabric mesh peer {} connection timed out", target.address);
                        sleep(backoff).await;
                        backoff = backoff.saturating_mul(2).min(max_backoff);
                    }
                }
            }
        }));
    }
    for worker in workers {
        if let Err(error) = worker.await { return Err(TransportError::Connection(format!("peer scheduler task failed: {error}"))); }
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses_multiple_pinned_peers() {
        let value = format!("127.0.0.1:9443|node-a|{};127.0.0.1:9444|node-b|{}", "11".repeat(32), "22".repeat(32));
        let peers = parse_peer_targets(&value).unwrap();
        assert_eq!(peers.len(), 2);
        assert_eq!(peers[0].server_name, "node-a");
        assert_eq!(peers[1].certificate_sha256, [0x22; 32]);
    }
    #[test]
    fn rejects_malformed_or_unpinned_peer_entries() {
        assert!(matches!(parse_peer_targets("127.0.0.1:9443|node-a"), Err(MeshConfigError::InvalidEntry)));
        assert!(matches!(parse_peer_targets("127.0.0.1:9443|node-a|abcd"), Err(MeshConfigError::InvalidFingerprint)));
    }
    #[test]
    fn empty_peer_list_is_valid_for_single_node_mode() { assert!(parse_peer_targets("").unwrap().is_empty()); }
}