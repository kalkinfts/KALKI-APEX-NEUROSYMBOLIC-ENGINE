//! Outbound peer scheduler for the 01101983 QUIC mesh.
//! mTLS sessions are pinned per peer. Divergent summaries are not convergence proof.
use crate::transport::{authenticate_outgoing, client_endpoint, request_sync, SyncRequest, SyncResponse, SyncService, TlsIdentity, TransportError};
use sha2::{Digest, Sha256};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, fs, io::Write, net::SocketAddr, path::{Path, PathBuf}, sync::Arc, time::Duration};
use tokio::time::{sleep, timeout};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerTarget { pub address: SocketAddr, pub server_name: String, pub certificate_sha256: [u8; 32] }
#[derive(Debug, thiserror::Error)]
pub enum MeshConfigError {
    #[error("peer server name cannot be empty")] EmptyServerName,
    #[error("peer entry must be address|server_name|sha256_fingerprint")] InvalidEntry,
    #[error("peer fingerprint must be exactly 32 bytes of hexadecimal")] InvalidFingerprint,
    #[error("peer address is invalid: {0}")] InvalidAddress(String),
    #[error("peer address book I/O failed: {0}")] Io(String),
    #[error("peer address book encoding failed: {0}")] Encoding(String),
    #[error("peer address book contains duplicate endpoints")] DuplicatePeer,
}
impl PeerTarget {
    pub fn new(address: SocketAddr, server_name: impl Into<String>, certificate_sha256: [u8; 32]) -> Result<Self, MeshConfigError> {
        let server_name = server_name.into();
        if server_name.trim().is_empty() { return Err(MeshConfigError::EmptyServerName); }
        Ok(Self { address, server_name, certificate_sha256 })
    }
}
/// Versioned inventory; address-book data never grants trust without the pin.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerAddressBook { pub version: u32, pub peers: Vec<PeerTarget> }
impl PeerAddressBook {
    pub fn new(peers: Vec<PeerTarget>) -> Result<Self, MeshConfigError> {
        let mut seen = BTreeSet::new();
        for peer in &peers {
            if peer.server_name.trim().is_empty() { return Err(MeshConfigError::EmptyServerName); }
            if !seen.insert((peer.address, peer.server_name.clone())) { return Err(MeshConfigError::DuplicatePeer); }
        }
        Ok(Self { version: 1, peers })
    }
    pub fn load(path: impl AsRef<Path>) -> Result<Self, MeshConfigError> {
        let bytes = fs::read(path).map_err(|e| MeshConfigError::Io(e.to_string()))?;
        let book: Self = serde_json::from_slice(&bytes).map_err(|e| MeshConfigError::Encoding(e.to_string()))?;
        if book.version != 1 { return Err(MeshConfigError::Encoding("unsupported address-book version".into())); }
        Self::new(book.peers)
    }
    /// Atomic replacement: fsync temporary file, rename, then fsync parent.
    pub fn save_atomic(&self, path: impl AsRef<Path>) -> Result<(), MeshConfigError> {
        let path = path.as_ref();
        let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
        fs::create_dir_all(parent).map_err(|e| MeshConfigError::Io(e.to_string()))?;
        let bytes = serde_json::to_vec(self).map_err(|e| MeshConfigError::Encoding(e.to_string()))?;
        let tmp = PathBuf::from(format!("{}.tmp", path.display()));
        let mut file = fs::File::create(&tmp).map_err(|e| MeshConfigError::Io(e.to_string()))?;
        file.write_all(&bytes).map_err(|e| MeshConfigError::Io(e.to_string()))?;
        file.sync_all().map_err(|e| MeshConfigError::Io(e.to_string()))?;
        fs::rename(&tmp, path).map_err(|e| MeshConfigError::Io(e.to_string()))?;
        fs::File::open(parent).and_then(|dir| dir.sync_all()).map_err(|e| MeshConfigError::Io(e.to_string()))?;
        Ok(())
    }
}
pub fn parse_peer_targets(value: &str) -> Result<Vec<PeerTarget>, MeshConfigError> {
    let peers = value.split(';').filter(|entry| !entry.trim().is_empty()).map(|entry| {
        let fields = entry.split('|').map(str::trim).collect::<Vec<_>>();
        if fields.len() != 3 { return Err(MeshConfigError::InvalidEntry); }
        let address = fields[0].parse::<SocketAddr>().map_err(|e| MeshConfigError::InvalidAddress(e.to_string()))?;
        let decoded = hex::decode(fields[2]).map_err(|_| MeshConfigError::InvalidFingerprint)?;
        let certificate_sha256 = decoded.try_into().map_err(|_| MeshConfigError::InvalidFingerprint)?;
        PeerTarget::new(address, fields[1], certificate_sha256)
    }).collect::<Result<Vec<_>, _>>()?;
    PeerAddressBook::new(peers.clone())?;
    Ok(peers)
}
pub fn retry_backoff(attempt: u32, initial: Duration, maximum: Duration) -> Duration {
    let mut delay = initial.min(maximum);
    for _ in 0..attempt.min(31) {
        delay = delay.checked_mul(2).unwrap_or(maximum).min(maximum);
        if delay == maximum { break; }
    }
    delay
}
pub async fn run_peer_mesh_from_book(identity: &TlsIdentity, local: Arc<dyn SyncService>, path: impl AsRef<Path>, poll_interval: Duration, max_backoff: Duration) -> Result<(), TransportError> {
    let book = PeerAddressBook::load(path).map_err(|e| TransportError::Tls(e.to_string()))?;
    run_peer_mesh(identity, local, book.peers, poll_interval, max_backoff).await
}
pub async fn run_peer_mesh(identity: &TlsIdentity, local: Arc<dyn SyncService>, peers: Vec<PeerTarget>, poll_interval: Duration, max_backoff: Duration) -> Result<(), TransportError> {
    if peers.is_empty() { return Ok(()); }
    let bind: SocketAddr = "0.0.0.0:0".parse().expect("static socket address");
    let endpoint = Arc::new(client_endpoint(bind, identity)?);
    for target in peers {
        let endpoint = Arc::clone(&endpoint);
        let local = Arc::clone(&local);
        tokio::spawn(async move {
            let mut failures = 0u32;
            loop {
                let pins = BTreeSet::from([target.certificate_sha256]);
                let attempt = timeout(Duration::from_secs(15), authenticate_outgoing(&endpoint, target.address, &target.server_name, &pins)).await;
                match attempt {
                    Ok(Ok(peer)) => {
                        failures = 0;
                        match local.build_sync_summary().await {
                            Err(error) => eprintln!("fabric mesh local summary failed: {error}"),
                            Ok(local_bytes) => match timeout(Duration::from_secs(20), request_sync(&peer, SyncRequest::Summary)).await {
                                Ok(Ok(SyncResponse::Summary(remote_bytes))) => {
                                    let local_hash: [u8; 32] = Sha256::digest(&local_bytes).into();
                                    let remote_hash: [u8; 32] = Sha256::digest(&remote_bytes).into();
                                    if local_hash != remote_hash { eprintln!("fabric mesh peer {} summary_divergent; verified reconciliation is not enabled", target.address); }
                                }
                                Ok(Ok(SyncResponse::Rejected(reason))) => eprintln!("fabric mesh peer {} rejected summary: {reason}", target.address),
                                Ok(Ok(_)) => eprintln!("fabric mesh peer {} returned unexpected sync response", target.address),
                                Ok(Err(error)) => eprintln!("fabric mesh peer {} sync failed: {error}", target.address),
                                Err(_) => eprintln!("fabric mesh peer {} summary request timed out", target.address),
                            }
                        }
                        sleep(poll_interval).await;
                    }
                    Ok(Err(error)) => {
                        eprintln!("fabric mesh peer {} connection failed: {error}", target.address);
                        sleep(retry_backoff(failures, Duration::from_secs(1), max_backoff)).await;
                        failures = failures.saturating_add(1);
                    }
                    Err(_) => {
                        eprintln!("fabric mesh peer {} connection timed out", target.address);
                        sleep(retry_backoff(failures, Duration::from_secs(1), max_backoff)).await;
                        failures = failures.saturating_add(1);
                    }
                }
            }
        });
    }
    std::future::pending::<()>().await;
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
    #[test]
    fn peer_book_persists_atomically_and_rejects_duplicate_entries() {
        let dir = tempfile::tempdir().unwrap();
        let peer = PeerTarget::new("127.0.0.1:9443".parse().unwrap(), "node-a", [0x11; 32]).unwrap();
        let book = PeerAddressBook::new(vec![peer.clone()]).unwrap();
        let path = dir.path().join("mesh/peers.json");
        book.save_atomic(&path).unwrap();
        assert_eq!(PeerAddressBook::load(&path).unwrap(), book);
        assert!(matches!(PeerAddressBook::new(vec![peer.clone(), peer]), Err(MeshConfigError::DuplicatePeer)));
    }
    #[test]
    fn retry_backoff_is_exponential_and_capped() {
        let initial = Duration::from_secs(1);
        let maximum = Duration::from_secs(8);
        assert_eq!(retry_backoff(0, initial, maximum), Duration::from_secs(1));
        assert_eq!(retry_backoff(1, initial, maximum), Duration::from_secs(2));
        assert_eq!(retry_backoff(2, initial, maximum), Duration::from_secs(4));
        assert_eq!(retry_backoff(9, initial, maximum), maximum);
    }
}