use anyhow::Context;
use ed25519_dalek::SigningKey;
use kalki_fabric_runtime::{
    identity::{peer_node_id, CertificateBinding, FrameBody, HlcTimestamp, PeerKeyring, SignedFrame},
    rules::{compile_rules, Fact, PcasEngine, SignedBaseFact},
    snapshot::{SnapshotBody, SignedSnapshot},
    transport::{
        accept_authenticated_peer_any, client_endpoint, connect_authenticated_peer,
        encode_signed_frame, receive_commit_and_persist_provenance, send_signed_frame,
        ReplicationBudget, ProvenanceBatch,
    },
    wal::FileWal,
    PROTOCOL_ID,
};
use kalki_partitioned_ledger::PartitionedLedger;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::{collections::{BTreeMap, BTreeSet}, time::Duration};

#[tokio::test]
async fn authenticated_quic_to_durable_provenance_survives_snapshot_restart() {
    let temp = tempfile::tempdir().unwrap();
    let wal_path = temp.path().join("partition.wal");
    let snapshot_path = temp.path().join("partition.snapshot.1");
    let ledger_path = temp.path().join("partition-events.redb");

    let server_cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let client_cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let server_der: CertificateDer<'static> = server_cert.cert.der().clone();
    let client_der: CertificateDer<'static> = client_cert.cert.der().clone();
    let server_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(server_cert.key_pair.serialize_der()));
    let client_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(client_cert.key_pair.serialize_der()));

    let server_endpoint = kalki_fabric_runtime::transport::server_endpoint(
        "127.0.0.1:0".parse().unwrap(),
        vec![server_der.clone()],
        server_key,
        client_der.clone(),
    ).unwrap();
    let client_endpoint = client_endpoint(
        "127.0.0.1:0".parse().unwrap(),
        server_der.clone(),
        vec![client_der.clone()],
        client_key,
    ).unwrap();
    let server_address = server_endpoint.local_addr().unwrap();

    let server_signing = SigningKey::from_bytes(&[71; 32]);
    let peer_signing = SigningKey::from_bytes(&[72; 32]);
    let source_signing = SigningKey::from_bytes(&[73; 32]);
    let snapshot_authority = SigningKey::from_bytes(&[74; 32]);
    let server_binding = CertificateBinding::sign(11, 1, server_der.as_ref(), &server_signing);
    let peer_binding = CertificateBinding::sign(22, 1, client_der.as_ref(), &peer_signing);

    let rules = compile_rules("path(X,Y) :- edge(X,Y).").unwrap();
    let mut source = PcasEngine::default();
    source.register_source_authority(source_signing.verifying_key().to_bytes());
    source.insert_signed_base(SignedBaseFact::sign(
        Fact { predicate: "edge".into(), terms: vec!["port-a".into(), "warehouse-b".into()] },
        1,
        &source_signing,
    )).unwrap();
    let payload = postcard::to_allocvec(&ProvenanceBatch {
        protocol: PROTOCOL_ID,
        proofs: source.export_proofs(),
    }).unwrap();

    let timestamp = HlcTimestamp {
        wall_time_ms: 1_700_000_000_000,
        logical_counter: 0,
        node_id: peer_node_id(22),
    };
    let frame = SignedFrame::sign(FrameBody {
        protocol: PROTOCOL_ID,
        peer_id: 22,
        key_epoch: 1,
        nonce: 1,
        timestamp,
        previous_digest: [0; 32],
        payload,
    }, &peer_signing).unwrap();
    let frame_digest = frame.digest().unwrap();
    let peer_public_key = peer_signing.verifying_key();
    let server_peer_public_key = peer_public_key.clone();
    let source_public_key = source_signing.verifying_key().to_bytes();
    let server_wal_path = wal_path.clone();
    let server_snapshot_path = snapshot_path.clone();
    let server_ledger_path = ledger_path.clone();
    let server_rules = rules.clone();
    let trusted_snapshot_authorities = BTreeSet::from([snapshot_authority.verifying_key().to_bytes()]);
    let server_trusted_authorities = trusted_snapshot_authorities.clone();
    let wire_bytes = encode_signed_frame(&frame).unwrap();

    let server_task = tokio::spawn(async move {
        let mut peer_keyring = PeerKeyring::default();
        peer_keyring.register_peer(22, 1, server_peer_public_key).unwrap();
        let (connection, peer_id, epoch) = accept_authenticated_peer_any(
            &server_endpoint,
            &server_binding,
            &mut peer_keyring,
        ).await?;
        let (mut wal, recovered) = FileWal::open_and_recover(&server_wal_path, &mut peer_keyring)?;
        anyhow::ensure!(recovered.is_empty(), "test WAL unexpectedly contains recovered frames");
        let ledger = PartitionedLedger::open(&server_ledger_path, 1)?;
        let mut receiver = PcasEngine::default();
        receiver.register_source_authority(source_public_key);
        let mut budget = ReplicationBudget::default();
        let (offset, event, applied) = receive_commit_and_persist_provenance(
            &connection,
            &mut peer_keyring,
            &mut budget,
            &mut wal,
            &mut receiver,
            &server_rules,
            &ledger,
        ).await?;
        let event = event.context("accepted provenance batch did not create a durable event")?;
        let state_root = receiver.provenance_root();
        let snapshot = SignedSnapshot::sign(SnapshotBody {
            protocol: PROTOCOL_ID,
            generation: 1,
            state_root,
            covered_wal_offset: wal.valid_offset(),
            nonce_watermarks: BTreeMap::from([(22, 1)]),
            last_digests: BTreeMap::from([(22, frame_digest)]),
            last_hlcs: BTreeMap::from([(22, timestamp)]),
            peer_epochs: BTreeMap::from([(22, 1)]),
        }, &snapshot_authority)?;
        wal.compact_with_snapshot(
            &server_snapshot_path,
            &snapshot,
            &server_trusted_authorities,
        )?;
        connection.close(0_u32.into(), b"verified pipeline test complete");
        anyhow::ensure!(offset > 0 && applied == 2, "unexpected committed transition result");
        Ok::<_, anyhow::Error>((peer_id, epoch, event, state_root, applied))
    });

    let mut client_keyring = PeerKeyring::default();
    client_keyring.register_peer(11, 1, server_signing.verifying_key()).unwrap();
    let connection = connect_authenticated_peer(
        &client_endpoint,
        server_address,
        "localhost",
        &peer_binding,
        11,
        1,
        &mut client_keyring,
    ).await.unwrap();
    let mut send_budget = ReplicationBudget::default();
    send_signed_frame(&connection, &frame, &mut send_budget).await.unwrap();
    let (peer_id, epoch, event, live_root, applied) =
        tokio::time::timeout(Duration::from_secs(15), server_task)
            .await.unwrap().unwrap().unwrap();
    assert_eq!((peer_id, epoch), (22, 1));
    assert_eq!(event.actor, "peer-22");
    assert_eq!(event.sequence, 1);
    assert_eq!(applied, 2);
    connection.close(0_u32.into(), b"client complete");

    // Restart from the authority-signed snapshot and the retained WAL suffix.
    let mut recovered_keyring = PeerKeyring::default();
    recovered_keyring.register_peer(22, 1, peer_public_key).unwrap();
    let (mut recovered_wal, recovered_frames, loaded_snapshot) = FileWal::open_with_snapshot(
        &wal_path,
        &snapshot_path,
        &mut recovered_keyring,
        &trusted_snapshot_authorities,
    ).unwrap();
    assert!(recovered_frames.is_empty());
    assert_eq!(loaded_snapshot.body.state_root, live_root);
    assert!(recovered_wal.append_signed(&wire_bytes, &mut recovered_keyring).is_err());
    drop(recovered_wal);

    // Rebuild application knowledge from the independent durable actor stream.
    let ledger = PartitionedLedger::open(&ledger_path, 1).unwrap();
    let mut recovered_engine = PcasEngine::default();
    recovered_engine.register_source_authority(source_public_key);
    let replayed = kalki_fabric_runtime::transport::replay_provenance_range(
        &ledger,
        "peer-22",
        1,
        1,
        &mut recovered_engine,
        &rules,
    ).unwrap();
    assert_eq!(replayed, 2);
    assert_eq!(recovered_engine.provenance_root(), live_root);
    assert!(recovered_engine.facts().iter().any(|fact| fact.predicate == "path"));
    ledger.verify_all().unwrap();
}
