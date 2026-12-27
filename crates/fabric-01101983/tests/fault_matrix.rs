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

    let response = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        request_sync(&peer, SyncRequest::Summary),
    ).await.unwrap().unwrap();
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


#[tokio::test]
async fn valid_rs256_jwks_token_returns_identity_and_computed_artifact_digest() {
    use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
    use rand::thread_rng;
    use rsa::{
        pkcs8::{EncodePrivateKey, LineEnding},
        traits::PublicKeyParts,
        RsaPrivateKey,
    };
    use serde_json::{json, Value};
    use std::time::{SystemTime, UNIX_EPOCH};

    let private_key = RsaPrivateKey::new(&mut thread_rng(), 2048).unwrap();
    let private_pem = private_key.to_pkcs8_pem(LineEnding::LF).unwrap();
    let modulus = URL_SAFE_NO_PAD.encode(private_key.n().to_bytes_be());
    let exponent = URL_SAFE_NO_PAD.encode(private_key.e().to_bytes_be());
    let jwks: Value = json!({
        "keys": [{
            "kty": "RSA",
            "kid": "fabric-test-key",
            "use": "sig",
            "alg": "RS256",
            "n": modulus,
            "e": exponent
        }]
    });

    let jwks_app = axum::Router::new().route(
        "/jwks",
        axum::routing::get(move || {
            let body = jwks.clone();
            async move { axum::Json(body) }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let jwks_task = tokio::spawn(async move {
        axum::serve(listener, jwks_app).await.unwrap();
    });

    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as usize;
    let claims = fabric_01101983::oidc::GithubClaims {
        iss: "https://token.actions.githubusercontent.com".into(),
        aud: "fabric-01101983".into(),
        sub: "repo:kalkinfts/KALKI-APEX-NEUROSYMBOLIC-ENGINE:ref:refs/heads/main".into(),
        exp: now + 600,
        nbf: Some(now.saturating_sub(5)),
        repository: "kalkinfts/KALKI-APEX-NEUROSYMBOLIC-ENGINE".into(),
        workflow_ref: "kalkinfts/KALKI-APEX-NEUROSYMBOLIC-ENGINE/.github/workflows/fault-matrix.yml@refs/heads/main".into(),
        sha: "0123456789abcdef".into(),
    };
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some("fabric-test-key".into());
    let token = encode(
        &header,
        &claims,
        &EncodingKey::from_rsa_pem(private_pem.as_bytes()).unwrap(),
    ).unwrap();

    let verifier = OidcVerifier::new(OidcPolicy {
        issuer: claims.iss.clone(),
        audience: claims.aud.clone(),
        jwks_url: format!("http://{address}/jwks"),
        allowed_repository: claims.repository.clone(),
        allowed_workflow_ref: claims.workflow_ref.clone(),
    });
    let artifact = b"release-artifact-for-01101983";
    let receipt = verifier.verify_artifact(ArtifactAttestationRequest {
        id_token: token,
        artifact_base64: STANDARD.encode(artifact),
    }).await.unwrap();

    assert_eq!(receipt.repository(), claims.repository);
    assert_eq!(receipt.commit_sha(), claims.sha);
    assert_eq!(receipt.artifact_sha256(), hex::encode(Sha256::digest(artifact)));
    assert_eq!(receipt.artifact_bytes(), artifact.len());
    jwks_task.abort();
}


#[tokio::test]
async fn quic_sync_batch_is_durably_staged_in_wal_without_claiming_admission() {
    use fabric_01101983::sync::{EnvelopeSyncBatch, WalSyncService};
    use fabric_01101983::transport::SyncService;
    use fabric_01101983::wal::PartitionedWal;
    use std::sync::Arc;
    use tokio::sync::Mutex;

    let dir = tempfile::tempdir().unwrap();
    let mut wal = PartitionedWal::open(dir.path()).unwrap();
    wal.recover().unwrap();
    let shared_wal = Arc::new(Mutex::new(wal));
    let service = WalSyncService::new(Arc::clone(&shared_wal));

    let batch = EnvelopeSyncBatch {
        envelopes: vec![STANDARD.encode(b"serialized-signed-envelope-candidate")],
    };
    let encoded_batch = serde_json::to_vec(&batch).unwrap();
    let ack = service.ingest_envelope_batch(&encoded_batch).await.unwrap();
    let receipt: serde_json::Value = serde_json::from_slice(&ack).unwrap();

    assert_eq!(receipt["status"], "durably_staged_unverified");
    assert_eq!(receipt["envelope_count"], 1);
    assert_eq!(receipt["wal_partition"], 15);
    assert_eq!(shared_wal.lock().await.watermarks()[15], 1);

    drop(service);
    drop(shared_wal);
    let mut reopened = PartitionedWal::open(dir.path()).unwrap();
    let recovery = reopened.recover().unwrap();
    assert_eq!(recovery.replay_records.len(), 1);
    assert_eq!(recovery.replay_records[0].partition, 15);
    assert_eq!(recovery.replay_records[0].payload, encoded_batch);
}


#[test]
fn governance_requires_distinct_strict_majority_and_wal_first_quarantine_replays() {
    use fabric_01101983::governance::{
        GovernanceAction, GovernanceError, GovernanceProposal, GovernanceState,
        PubKeyBytes as GovernanceKey, GOVERNANCE_WAL_PARTITION,
    };
    use fabric_01101983::wal::PartitionedWal;
    use ed25519_dalek::SigningKey;
    use rand::rngs::OsRng;
    use std::collections::BTreeSet;

    let mut rng = OsRng;
    let keys: Vec<SigningKey> = (0..4).map(|_| SigningKey::generate(&mut rng)).collect();
    let roster: BTreeSet<GovernanceKey> = keys.iter()
        .map(|key| GovernanceKey(key.verifying_key().to_bytes()))
        .collect();
    let mut state = GovernanceState::new(7, roster.clone(), 3).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let mut wal = PartitionedWal::open(dir.path()).unwrap();
    wal.recover().unwrap();

    let mut under_quorum = GovernanceProposal::new(
        7, 1,
        GovernanceAction::QuarantineSigner {
            signer: GovernanceKey(keys[3].verifying_key().to_bytes()),
            reason_code: "test-compromise".into(),
        },
    );
    under_quorum.approve(&keys[0]).unwrap();
    under_quorum.approve(&keys[1]).unwrap();
    assert!(matches!(
        state.apply_durable(under_quorum, &mut wal),
        Err(GovernanceError::QuorumNotMet)
    ));
    assert_eq!(wal.watermarks()[GOVERNANCE_WAL_PARTITION], 0);

    let mut decision = GovernanceProposal::new(
        7, 1,
        GovernanceAction::QuarantineSigner {
            signer: GovernanceKey(keys[3].verifying_key().to_bytes()),
            reason_code: "test-compromise".into(),
        },
    );
    decision.approve(&keys[0]).unwrap();
    decision.approve(&keys[1]).unwrap();
    decision.approve(&keys[2]).unwrap();
    state.apply_durable(decision.clone(), &mut wal).unwrap();
    assert!(state.quarantined.contains(&GovernanceKey(keys[3].verifying_key().to_bytes())));
    assert_eq!(wal.watermarks()[GOVERNANCE_WAL_PARTITION], 1);

    // The exact same signed decision cannot be replayed as a second command.
    assert!(matches!(
        state.validate(&decision),
        Err(GovernanceError::SequenceMismatch { .. })
    ));

    drop(wal);
    let mut recovered_wal = PartitionedWal::open(dir.path()).unwrap();
    let recovery = recovered_wal.recover().unwrap();
    let mut recovered_state = GovernanceState::new(7, roster, 3).unwrap();
    assert_eq!(recovered_state.replay(&recovery.replay_records).unwrap(), 1);
    assert_eq!(recovered_state.epoch, 7);
    assert!(recovered_state.quarantined.contains(
        &GovernanceKey(keys[3].verifying_key().to_bytes())
    ));

    // Governance state itself survives PCAS compaction with the WAL watermark.
    recovered_wal.checkpoint_and_compact(&recovered_state.snapshot_bytes().unwrap()).unwrap();
    drop(recovered_wal);
    let mut compacted_wal = PartitionedWal::open(dir.path()).unwrap();
    let compacted = compacted_wal.recover().unwrap();
    assert!(compacted.replay_records.is_empty());
    let restored = GovernanceState::from_snapshot(compacted.snapshot_state.as_deref().unwrap()).unwrap();
    assert_eq!(restored.epoch, 7);
    assert_eq!(restored.next_sequence, 2);
    assert!(restored.quarantined.contains(
        &GovernanceKey(keys[3].verifying_key().to_bytes())
    ));
}

#[test]
fn governance_epoch_rotation_rejects_tampered_and_duplicate_votes() {
    use fabric_01101983::governance::{
        GovernanceAction, GovernanceError, GovernanceProposal, GovernanceState,
        PubKeyBytes as GovernanceKey,
    };
    use fabric_01101983::wal::PartitionedWal;
    use ed25519_dalek::SigningKey;
    use rand::rngs::OsRng;
    use std::collections::BTreeSet;

    let mut rng = OsRng;
    let current: Vec<SigningKey> = (0..4).map(|_| SigningKey::generate(&mut rng)).collect();
    let next: Vec<SigningKey> = (0..4).map(|_| SigningKey::generate(&mut rng)).collect();
    let roster: BTreeSet<GovernanceKey> = current.iter()
        .map(|key| GovernanceKey(key.verifying_key().to_bytes()))
        .collect();
    let next_roster: Vec<GovernanceKey> = next.iter()
        .map(|key| GovernanceKey(key.verifying_key().to_bytes()))
        .collect();
    let mut state = GovernanceState::new(11, roster, 3).unwrap();
    let action = GovernanceAction::RotateEpoch {
        next_epoch: 12,
        authorities: next_roster.clone(),
        threshold: 3,
    };
    let mut proposal = GovernanceProposal::new(11, 1, action);
    proposal.approve(&current[0]).unwrap();
    proposal.approve(&current[1]).unwrap();
    proposal.approve(&current[2]).unwrap();

    let mut tampered = proposal.clone();
    tampered.approvals[0].signature[0] ^= 0x80;
    assert!(matches!(state.validate(&tampered), Err(GovernanceError::InvalidApproval)));

    let mut duplicate = proposal.clone();
    duplicate.approvals.push(duplicate.approvals[0].clone());
    assert!(matches!(state.validate(&duplicate), Err(GovernanceError::DuplicateApproval)));

    state.validate(&proposal).unwrap();
    // Proposal digest is stable and independent of approval ordering.
    proposal.approvals.reverse();
    state.validate(&proposal).unwrap();

    let dir = tempfile::tempdir().unwrap();
    let mut wal = PartitionedWal::open(dir.path()).unwrap();
    wal.recover().unwrap();
    state.apply_durable(proposal, &mut wal).unwrap();
    assert_eq!(state.epoch, 12);
    assert_eq!(state.threshold, 3);
    assert_eq!(state.authorities, next_roster.into_iter().collect());
}


#[test]
fn pcas_checkpoint_covers_all_sixteen_partitions_and_rejects_snapshot_tampering() {
    use fabric_01101983::wal::{PartitionedWal, WalError};

    let dir = tempfile::tempdir().unwrap();
    {
        let mut wal = PartitionedWal::open(dir.path()).unwrap();
        wal.recover().unwrap();
        for partition in 0..16 {
            assert_eq!(wal.append(partition, format!("before-{partition}").as_bytes()).unwrap(), 1);
        }
        wal.checkpoint_and_compact(b"pcas-state-at-sixteen-watermarks").unwrap();
        for partition in 0..16 {
            assert_eq!(wal.append(partition, format!("after-{partition}").as_bytes()).unwrap(), 2);
        }
    }

    let mut reopened = PartitionedWal::open(dir.path()).unwrap();
    let recovery = reopened.recover().unwrap();
    assert_eq!(recovery.snapshot_state.as_deref(), Some(&b"pcas-state-at-sixteen-watermarks"[..]));
    assert_eq!(recovery.replay_records.len(), 16);
    for (partition, record) in recovery.replay_records.iter().enumerate() {
        assert_eq!(record.partition, partition);
        assert_eq!(record.offset, 2);
        assert_eq!(record.payload, format!("after-{partition}").as_bytes());
    }

    let snapshot_path = dir.path().join("state.snapshot.json");
    let mut snapshot: serde_json::Value = serde_json::from_slice(&std::fs::read(&snapshot_path).unwrap()).unwrap();
    let first_digest_byte = snapshot["digest"][0].as_u64().unwrap();
    snapshot["digest"][0] = serde_json::json!((first_digest_byte + 1) % 256);
    std::fs::write(&snapshot_path, serde_json::to_vec(&snapshot).unwrap()).unwrap();
    assert!(matches!(
        PartitionedWal::open(dir.path()),
        Err(WalError::SnapshotIntegrity)
    ));
}


#[test]
fn wal_uses_castagnoli_crc32c_known_vector() {
    assert_eq!(crc32c::crc32c(b"123456789"), 0xe306_9283);
}


#[test]
fn typed_fabric_snapshot_validates_governance_facts_and_envelope_watermarks() {
    use ed25519_dalek::SigningKey;
    use fabric_01101983::{
        governance::{GovernanceState, PubKeyBytes},
        snapshot::{compact_verified_state, restore_verified_state, AdmittedFact, EnvelopeIndexEntry, FabricStateSnapshot, SnapshotError},
        wal::PartitionedWal,
    };
    use rand::rngs::OsRng;
    use std::collections::BTreeSet;

    let mut rng = OsRng;
    let authorities: BTreeSet<_> = (0..3)
        .map(|_| PubKeyBytes(SigningKey::generate(&mut rng).verifying_key().to_bytes()))
        .collect();
    let governance = GovernanceState::new(3, authorities, 2).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let mut wal = PartitionedWal::open(dir.path()).unwrap();
    wal.recover().unwrap();
    wal.append(2, b"admitted-envelope-record").unwrap();

    let event_id = [0x42; 32];
    let snapshot = FabricStateSnapshot::new(
        governance,
        vec![AdmittedFact::from_canonical_bytes(b"fact:host-healthy:edge-1".to_vec())],
        vec![EnvelopeIndexEntry { event_id, partition: 2, wal_offset: 1 }],
    );
    compact_verified_state(&mut wal, &snapshot).unwrap();
    drop(wal);

    let mut reopened = PartitionedWal::open(dir.path()).unwrap();
    let recovery = reopened.recover().unwrap();
    assert!(recovery.replay_records.is_empty());
    let restored = restore_verified_state(
        recovery.snapshot_state.as_deref().unwrap(),
        &reopened.watermarks(),
    ).unwrap();
    assert_eq!(restored.governance.epoch, 3);
    assert_eq!(restored.facts.len(), 1);
    assert_eq!(restored.envelope_index[0].event_id, event_id);

    let invalid = FabricStateSnapshot::new(
        restored.governance.clone(),
        restored.facts.clone(),
        vec![EnvelopeIndexEntry { event_id: [0x99; 32], partition: 2, wal_offset: 99 }],
    );
    assert!(matches!(invalid.encode(&reopened.watermarks()), Err(SnapshotError::WatermarkMismatch)));
}

#[test]
fn typed_fabric_snapshot_rejects_fact_digest_tampering_and_duplicate_ids() {
    use ed25519_dalek::SigningKey;
    use fabric_01101983::{
        governance::{GovernanceState, PubKeyBytes},
        snapshot::{AdmittedFact, FabricStateSnapshot, SnapshotError},
        PARTITION_COUNT,
    };
    use rand::rngs::OsRng;
    use std::collections::BTreeSet;
    let mut rng = OsRng;
    let roster: BTreeSet<_> = (0..3).map(|_| PubKeyBytes(SigningKey::generate(&mut rng).verifying_key().to_bytes())).collect();
    let gov = GovernanceState::new(1, roster, 2).unwrap();
    let fact = AdmittedFact::from_canonical_bytes(b"canonical-fact".to_vec());
    let mut forged = fact.clone();
    forged.canonical_bytes[0] ^= 1;
    let watermarks = [0u64; PARTITION_COUNT];
    let forged_snapshot = FabricStateSnapshot::new(gov.clone(), vec![forged], vec![]);
    assert!(matches!(forged_snapshot.encode(&watermarks), Err(SnapshotError::InvalidFact)));
    let duplicate_snapshot = FabricStateSnapshot::new(gov, vec![fact.clone(), fact], vec![]);
    assert!(matches!(duplicate_snapshot.encode(&watermarks), Err(SnapshotError::InvalidFact)));
}

#[tokio::test]
async fn expired_github_oidc_jwt_is_rejected_after_live_jwks_verification() {
    use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
    use rand::thread_rng;
    use rsa::{pkcs8::{EncodePrivateKey, LineEnding}, traits::PublicKeyParts, RsaPrivateKey};
    use serde_json::{json, Value};
    use std::time::{SystemTime, UNIX_EPOCH};

    let private = RsaPrivateKey::new(&mut thread_rng(), 2048).unwrap();
    let pem = private.to_pkcs8_pem(LineEnding::LF).unwrap();
    let jwks: Value = json!({"keys":[{"kty":"RSA","kid":"expired-key","use":"sig","alg":"RS256","n":URL_SAFE_NO_PAD.encode(private.n().to_bytes_be()),"e":URL_SAFE_NO_PAD.encode(private.e().to_bytes_be())}]});
    let app = axum::Router::new().route("/jwks", axum::routing::get(move || { let body = jwks.clone(); async move { axum::Json(body) }}));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });

    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as usize;
    let claims = fabric_01101983::oidc::GithubClaims {
        iss: "https://token.actions.githubusercontent.com".into(),
        aud: "fabric-01101983".into(),
        sub: "repo:kalkinfts/KALKI-APEX-NEUROSYMBOLIC-ENGINE:ref:refs/heads/main".into(),
        exp: now.saturating_sub(60), nbf: Some(now.saturating_sub(120)),
        repository: "kalkinfts/KALKI-APEX-NEUROSYMBOLIC-ENGINE".into(),
        workflow_ref: "kalkinfts/KALKI-APEX-NEUROSYMBOLIC-ENGINE/.github/workflows/fault-matrix.yml@refs/heads/main".into(),
        sha: "expired-commit".into(),
    };
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some("expired-key".into());
    let token = encode(&header, &claims, &EncodingKey::from_rsa_pem(pem.as_bytes()).unwrap()).unwrap();
    let verifier = OidcVerifier::new(OidcPolicy {
        issuer: claims.iss, audience: claims.aud, jwks_url: format!("http://{address}/jwks"),
        allowed_repository: claims.repository, allowed_workflow_ref: claims.workflow_ref,
    });
    let error = verifier.verify_artifact(ArtifactAttestationRequest {
        id_token: token, artifact_base64: STANDARD.encode(b"artifact"),
    }).await.unwrap_err();
    assert!(matches!(error, OidcError::Jwt(_)));
    task.abort();
}

#[test]
fn wal_recovery_rejects_out_of_order_sync_offsets_instead_of_skipping_a_gap() {
    use fabric_01101983::wal::{PartitionedWal, WalError};
    use std::io::Write;
    let dir = tempfile::tempdir().unwrap();
    let mut wal = PartitionedWal::open(dir.path()).unwrap();
    wal.recover().unwrap();
    drop(wal);

    // Inject a complete, CRC-valid record at offset 2 while offset 1 is absent.
    // This is the durable-log boundary used by sync staging: a gap is fatal,
    // never silently interpreted as a successfully applied envelope.
    let payload = b"out-of-order-envelope-candidate";
    let offset = 2u64;
    let len = payload.len() as u32;
    let mut checksum_input = Vec::new();
    checksum_input.extend_from_slice(&offset.to_le_bytes());
    checksum_input.extend_from_slice(&len.to_le_bytes());
    checksum_input.extend_from_slice(payload);
    let checksum = crc32c::crc32c(&checksum_input);
    let path = dir.path().join("wal_part_00.log");
    let mut file = std::fs::OpenOptions::new().append(true).open(path).unwrap();
    file.write_all(&offset.to_le_bytes()).unwrap();
    file.write_all(&len.to_le_bytes()).unwrap();
    file.write_all(&checksum.to_le_bytes()).unwrap();
    file.write_all(payload).unwrap();
    file.sync_all().unwrap();
    drop(file);

    let mut reopened = PartitionedWal::open(dir.path()).unwrap();
    assert!(matches!(reopened.recover(), Err(WalError::SequenceGap { partition: 0, expected: 1, got: 2 })));
}


#[test]
fn keyed_snapshot_authentication_rejects_wrong_key_and_tampering() {
    use fabric_01101983::wal::{PartitionedWal, WalError};

    let dir = tempfile::tempdir().unwrap();
    let key = [0xA7; 32];
    {
        let mut wal = PartitionedWal::open_authenticated(dir.path(), key).unwrap();
        wal.recover().unwrap();
        wal.append(3, b"authenticated-record").unwrap();
        wal.checkpoint_and_compact(b"authenticated-state").unwrap();
        // Leave a post-checkpoint WAL record so failed snapshot authentication
        // can be shown not to mutate or truncate the durable tail.
        wal.append(3, b"post-checkpoint-record").unwrap();
    }

    // A keyed snapshot must never be accepted by the legacy unkeyed opener.
    assert!(matches!(
        PartitionedWal::open(dir.path()),
        Err(WalError::SnapshotAuth)
    ));
    assert!(matches!(
        PartitionedWal::open_authenticated(dir.path(), [0xB8; 32]),
        Err(WalError::SnapshotAuth)
    ));

    let snapshot_path = dir.path().join("state.snapshot.json");
    let mut snapshot: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&snapshot_path).unwrap()).unwrap();
    snapshot["state"][0] = serde_json::json!(0xFF);
    std::fs::write(&snapshot_path, serde_json::to_vec(&snapshot).unwrap()).unwrap();

    let wal_path = dir.path().join("wal_part_03.log");
    let wal_len_before = std::fs::metadata(&wal_path).unwrap().len();
    assert!(matches!(
        PartitionedWal::open_authenticated(dir.path(), key),
        Err(WalError::SnapshotAuth)
    ));
    assert_eq!(std::fs::metadata(&wal_path).unwrap().len(), wal_len_before);
}
