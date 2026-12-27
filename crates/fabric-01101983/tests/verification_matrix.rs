use base64::{engine::general_purpose::STANDARD, Engine as _};
use fabric_01101983::{
    sync::{EnvelopeSyncBatch, WalSyncService},
    transport::{
        authenticate_outgoing, client_endpoint, request_sync, run_peer_server,
        server_endpoint, SyncRequest, SyncResponse, SyncService, TlsIdentity,
    },
    wal::PartitionedWal,
    PARTITION_COUNT,
};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, net::SocketAddr, sync::Arc};
use tokio::sync::Mutex;

fn test_identity(
    dir: &std::path::Path,
    name: &str,
    ca_cert: &rcgen::Certificate,
    ca_key: &KeyPair,
) -> (TlsIdentity, [u8; 32]) {
    let mut params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    params.distinguished_name.push(DnType::CommonName, name);
    let key = KeyPair::generate().unwrap();
    let cert = params.signed_by(&key, ca_cert, ca_key).unwrap();
    let cert_path = dir.join(format!("{name}.chain.pem"));
    let key_path = dir.join(format!("{name}.key.pem"));
    let ca_path = dir.join("root-ca.pem");
    std::fs::write(&cert_path, format!("{}\n{}", cert.pem(), ca_cert.pem())).unwrap();
    std::fs::write(&key_path, key.serialize_pem()).unwrap();
    std::fs::write(&ca_path, ca_cert.pem()).unwrap();
    let fingerprint = Sha256::digest(cert.der().as_ref()).into();
    (
        TlsIdentity {
            certificate_chain_pem: cert_path,
            private_key_pem: key_path,
            trusted_ca_pem: ca_path,
        },
        fingerprint,
    )
}

#[tokio::test]
async fn network_sync_between_partitioned_peers_durably_stages_unverified_envelopes() {
    let dir = tempfile::tempdir().unwrap();
    let source_dir = dir.path().join("source-peer");
    let receiver_dir = dir.path().join("receiver-peer");

    let mut source_wal = PartitionedWal::open(&source_dir).unwrap();
    source_wal.recover().unwrap();
    source_wal.append(0, b"source-peer-local-state").unwrap();
    assert_eq!(source_wal.watermarks()[0], 1);

    let mut receiver_wal = PartitionedWal::open(&receiver_dir).unwrap();
    receiver_wal.recover().unwrap();
    let receiver_wal = Arc::new(Mutex::new(receiver_wal));
    let receiver_service = WalSyncService::new(Arc::clone(&receiver_wal));

    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    let (server_identity, server_fingerprint) =
        test_identity(dir.path(), "receiver-peer", &ca_cert, &ca_key);
    let (client_identity, client_fingerprint) =
        test_identity(dir.path(), "source-peer", &ca_cert, &ca_key);

    let mut authorized_clients = BTreeSet::new();
    authorized_clients.insert(client_fingerprint);
    let (server, allowed_clients) = server_endpoint(
        "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
        &server_identity,
        authorized_clients,
    )
    .unwrap();
    let server_addr = server.local_addr().unwrap();
    let server_task = tokio::spawn(run_peer_server(
        server,
        allowed_clients,
        Arc::new(receiver_service) as Arc<dyn SyncService>,
    ));

    let client = client_endpoint(
        "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
        &client_identity,
    )
    .unwrap();
    let mut authorized_servers = BTreeSet::new();
    authorized_servers.insert(server_fingerprint);
    let peer = authenticate_outgoing(
        &client,
        server_addr,
        "localhost",
        &authorized_servers,
    )
    .await
    .unwrap();

    // This transport test deliberately sends an opaque candidate. The current
    // sync service only stages bytes; it does NOT claim signature/proof-DAG admission.
    let candidate = br#"{"kind":"signed-envelope-candidate","verification":"not-performed"}"#;
    let batch = EnvelopeSyncBatch {
        envelopes: vec![STANDARD.encode(candidate)],
    };
    let response = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        request_sync(
            &peer,
            SyncRequest::EnvelopeBatch(serde_json::to_vec(&batch).unwrap()),
        ),
    )
    .await
    .unwrap()
    .unwrap();

    let SyncResponse::BatchAccepted(receipt_bytes) = response else {
        panic!("receiver did not acknowledge durable staging");
    };
    let receipt: serde_json::Value = serde_json::from_slice(&receipt_bytes).unwrap();
    assert_eq!(receipt["status"], "durably_staged_unverified");
    assert_eq!(receipt["wal_partition"], (PARTITION_COUNT - 1) as u64);
    assert_eq!(receipt["wal_offset"], 1);
    assert_eq!(receiver_wal.lock().await.watermarks()[PARTITION_COUNT - 1], 1);

    peer.connection.close(0u32.into(), b"test complete");
    client.close(0u32.into(), b"test complete");
    server_task.abort();
}
