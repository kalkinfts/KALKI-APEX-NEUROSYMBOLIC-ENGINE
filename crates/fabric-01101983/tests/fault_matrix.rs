use base64::{engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD}, Engine as _};
use fabric_01101983::{
    oidc::{ArtifactAttestationRequest, OidcError, OidcPolicy, OidcVerifier},
    transport::{
        authenticate_outgoing, client_endpoint, request_sync, run_peer_server,
        server_endpoint, validate_frame_size, SyncRequest, SyncResponse, SyncService,
        TlsIdentity, TransportError,
    },
    MAX_FRAME_BYTES, PROTOCOL_DOMAIN,
};

fn verifier() -> OidcVerifier {
    OidcVerifier::new(OidcPolicy {
        issuer: "https://token.actions.githubusercontent.com".into(),
        audience: "fabric-01101983".into(),
        jwks_url: "https://token.actions.githubusercontent.com/.well-known/jwks".into(),
        allowed_repository: "kalkinfts/KALKI-APEX-NEUROSYMBOLIC-ENGINE".into(),
        allowed_workflow_ref: "kalkinfts/KALKI-APEX-NEUROSYMBOLIC-ENGINE/.github/workflows/fault-matrix.yml@refs/heads/main".into(),
    })
}

#[tokio::test]
async fn oversized_artifact_is_rejected_before_jwks_network_access() {
    let request = ArtifactAttestationRequest {
        id_token: "not-a-jwt".into(),
        artifact_base64: STANDARD.encode(vec![0u8; MAX_FRAME_BYTES + 1]),
    };
    let error = verifier().verify_artifact(request).await.unwrap_err();
    assert!(matches!(error, OidcError::ArtifactTooLarge));
}

#[tokio::test]
async fn non_rs256_token_is_rejected_before_jwks_network_access() {
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT","kid":"test"}"#);
    let claims = URL_SAFE_NO_PAD.encode(br#"{"iss":"https://token.actions.githubusercontent.com"}"#);
    let request = ArtifactAttestationRequest {
        id_token: format!("{header}.{claims}.AA"),
        artifact_base64: STANDARD.encode(b"artifact"),
    };
    let error = verifier().verify_artifact(request).await.unwrap_err();
    assert!(matches!(error, OidcError::JwtHeader));
}

#[test]
fn frame_length_is_bounded_before_allocation() {
    assert!(validate_frame_size(MAX_FRAME_BYTES).is_ok());
    assert!(matches!(
        validate_frame_size(MAX_FRAME_BYTES + 1),
        Err(TransportError::FrameTooLarge(_))
    ));
}

#[test]
fn transport_domain_is_the_exact_protocol_alpn() {
    assert_eq!(PROTOCOL_DOMAIN.as_bytes(), b"01101983");
}


use async_trait::async_trait;
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, net::SocketAddr, sync::Arc};

struct TestSyncService;

#[async_trait]
impl SyncService for TestSyncService {
    async fn build_sync_summary(&self) -> Result<Vec<u8>, String> {
        Ok(b"deterministic-summary".to_vec())
    }

    async fn ingest_envelope_batch(&self, batch: &[u8]) -> Result<Vec<u8>, String> {
        Ok(Sha256::digest(batch).to_vec())
    }
}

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
async fn quic_tls13_mtls_alpn_and_peer_pin_are_enforced() {
    let dir = tempfile::tempdir().unwrap();
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    let (server_identity, server_fingerprint) =
        test_identity(dir.path(), "fabric-server", &ca_cert, &ca_key);
    let (client_identity, client_fingerprint) =
        test_identity(dir.path(), "fabric-client", &ca_cert, &ca_key);

    let mut authorized_clients = BTreeSet::new();
    authorized_clients.insert(client_fingerprint);
    let (server, allowed_clients) = server_endpoint(
        "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
        &server_identity,
        authorized_clients,
    ).unwrap();
    let server_addr = server.local_addr().unwrap();

    let server_task = tokio::spawn(run_peer_server(
        server,
        allowed_clients,
        Arc::new(TestSyncService),
    ));

    let client = client_endpoint(
        "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
        &client_identity,
    ).unwrap();
    let mut authorized_servers = BTreeSet::new();
    authorized_servers.insert(server_fingerprint);
    let peer = authenticate_outgoing(
        &client,
        server_addr,
        "localhost",
        &authorized_servers,
    ).await.unwrap();

    let response = request_sync(&peer, SyncRequest::Summary).await.unwrap();
    assert!(matches!(
        response,
        SyncResponse::Summary(ref bytes) if bytes == b"deterministic-summary"
    ));

    peer.connection.close(0u32.into(), b"test complete");
    client.close(0u32.into(), b"test complete");
    server_task.abort();
}


use fabric_01101983::wal::{PartitionedWal, WalError};
use std::io::{Seek, SeekFrom, Write};

#[test]
fn wal_snapshot_watermarks_replay_only_post_checkpoint_records_and_truncate_torn_tail() {
    let dir = tempfile::tempdir().unwrap();
    let mut wal = PartitionedWal::open(dir.path()).unwrap();
    assert!(matches!(wal.append(0, b"must-recover-first"), Err(WalError::RecoveryRequired)));
    wal.recover().unwrap();

    assert_eq!(wal.append(0, b"record-one").unwrap(), 1);
    wal.checkpoint_and_compact(b"snapshot-v1").unwrap();
    assert_eq!(wal.append(0, b"record-two").unwrap(), 2);
    assert_eq!(wal.append(0, b"record-three").unwrap(), 3);

    let log_path = dir.path().join("wal_part_00.log");
    let clean_len = std::fs::metadata(&log_path).unwrap().len();
    {
        let mut file = std::fs::OpenOptions::new().append(true).open(&log_path).unwrap();
        file.write_all(&[0xAA, 0xBB, 0xCC, 0xDD, 0xEE]).unwrap();
        file.sync_all().unwrap();
    }

    let mut reopened = PartitionedWal::open(dir.path()).unwrap();
    let recovered = reopened.recover().unwrap();
    assert_eq!(recovered.snapshot_state.as_deref(), Some(&b"snapshot-v1"[..]));
    assert_eq!(recovered.replay_records.len(), 2);
    assert_eq!(recovered.replay_records[0].offset, 2);
    assert_eq!(recovered.replay_records[0].payload, b"record-two");
    assert_eq!(recovered.replay_records[1].offset, 3);
    assert_eq!(recovered.replay_records[1].payload, b"record-three");
    assert_eq!(std::fs::metadata(&log_path).unwrap().len(), clean_len);
}

#[test]
fn wal_complete_crc_corruption_halts_recovery_instead_of_truncating() {
    let dir = tempfile::tempdir().unwrap();
    let mut wal = PartitionedWal::open(dir.path()).unwrap();
    wal.recover().unwrap();
    wal.append(4, b"first-complete-record").unwrap();
    wal.append(4, b"second-complete-record").unwrap();

    let log_path = dir.path().join("wal_part_04.log");
    {
        let mut file = std::fs::OpenOptions::new().read(true).write(true).open(&log_path).unwrap();
        file.seek(SeekFrom::Start(16)).unwrap();
        file.write_all(&[0xFF]).unwrap();
        file.sync_all().unwrap();
    }

    let mut reopened = PartitionedWal::open(dir.path()).unwrap();
    let error = reopened.recover().unwrap_err();
    assert!(matches!(error, WalError::Corruption { partition: 4, offset: 0 }));
}
