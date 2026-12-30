use super::*;
use kalki_datalog::{Atom, Literal, PatternTerm, Term};
use kalki_fabric_runtime::{
    identity::{peer_node_id, FrameBody, HlcClock, SignedFrame},
    transport::encode_signed_frame,
    PROTOCOL_ID,
};
use std::time::{SystemTime, UNIX_EPOCH};

fn spec() -> InvariantSpec {
    InvariantSpec {
        window_ns: 10_000,
        max_events_per_window: 8,
        max_abs_delta: 100,
        require_closed_flow_conservation: true,
        max_retained_events: 32,
    }
}

fn keyring_and_frame() -> (PeerKeyring, Vec<u8>) {
    use ed25519_dalek::SigningKey;
    let key = SigningKey::from_bytes(&[77; 32]);
    let mut ring = PeerKeyring::default();
    ring.register_peer(77, 1, key.verifying_key()).unwrap();
    let mut clock = HlcClock::new(peer_node_id(77));
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let frame = SignedFrame::sign(
        FrameBody {
            protocol: PROTOCOL_ID,
            peer_id: 77,
            key_epoch: 1,
            nonce: 1,
            timestamp: clock.tick(now),
            previous_digest: [0; 32],
            payload: b"verified-observation".to_vec(),
        },
        &key,
    )
    .unwrap();
    (ring, encode_signed_frame(&frame).unwrap())
}

fn open(dir: &Path, ring: PeerKeyring) -> UnifiedOrchestrator {
    UnifiedOrchestrator::open(
        dir.join("evidence.redb"),
        dir.join("fabric.wal"),
        dir.join("pcas.redb"),
        1983,
        spec(),
        ring,
    )
    .unwrap()
}

#[test]
fn datalog_execution_persists_and_recovers_adaptive_metrics() {
    let dir = tempfile::tempdir().unwrap();
    let (ring, _) = keyring_and_frame();
    let mut orchestrator = open(dir.path(), ring);
    let fact = Fact {
        predicate: 1,
        terms: vec![Term::Symbol(1)],
    };
    let rule = Rule {
        id: 1,
        head: Atom {
            predicate: 2,
            terms: vec![PatternTerm::Var(0)],
        },
        body: vec![Literal::Positive(Atom {
            predicate: 1,
            terms: vec![PatternTerm::Var(0)],
        })],
    };
    let response = orchestrator
        .orchestrate(Operation::DatalogEvaluation {
            base_facts: vec![fact],
            rules: vec![rule],
            max_rounds: 8,
        })
        .unwrap();
    assert_eq!(response.metrics.successes, 1);
    assert_eq!(response.route.historical_success_rate_ppm, 500_000);
    assert!(!response.route.fallback_permitted);
    assert_eq!(response.ledger_head.sequence, 1);
    drop(orchestrator);

    let (ring, _) = keyring_and_frame();
    let recovered = open(dir.path(), ring);
    assert_eq!(
        recovered
            .memory()
            .metrics(OperationKind::DatalogEvaluation)
            .successes,
        1
    );
    assert_eq!(recovered.evidence_head().unwrap().sequence, 1);
}

#[test]
fn signed_fabric_admission_uses_real_wal_and_replay_rejection() {
    let dir = tempfile::tempdir().unwrap();
    let (ring, frame) = keyring_and_frame();
    let mut orchestrator = open(dir.path(), ring);
    let admitted = orchestrator
        .orchestrate(Operation::FabricAdmission {
            signed_frame: frame.clone(),
        })
        .unwrap();
    assert!(matches!(
        admitted.result,
        OperationResult::Fabric {
            peer_id: 77,
            nonce: 1,
            ..
        }
    ));
    assert!(orchestrator
        .orchestrate(Operation::FabricAdmission {
            signed_frame: frame
        })
        .is_err());
    assert_eq!(
        orchestrator
            .memory()
            .metrics(OperationKind::FabricAdmission)
            .successes,
        1
    );
    assert_eq!(
        orchestrator
            .memory()
            .metrics(OperationKind::FabricAdmission)
            .failures,
        1
    );
    assert_eq!(orchestrator.evidence_head().unwrap().sequence, 2);
}

#[test]
fn pcas_observation_is_delegated_to_durable_pcas_runtime() {
    let dir = tempfile::tempdir().unwrap();
    let (ring, _) = keyring_and_frame();
    let mut orchestrator = open(dir.path(), ring);
    let input = ObservationInput {
        timestamp_ns: 10,
        stream_id: "orchestration-test".into(),
        idempotency_key: [1; 16],
        flow_id: [2; 16],
        delta: 40,
        closes_flow: false,
    };
    let response = orchestrator
        .orchestrate(Operation::PcasObservation { input })
        .unwrap();
    assert!(matches!(
        response.result,
        OperationResult::Pcas {
            outcome: RuntimeOutcome::Admitted { .. }
        }
    ));
}

#[test]
fn seeded_simulation_is_repeatable_and_not_a_fabric_fallback() {
    let dir = tempfile::tempdir().unwrap();
    let (ring, _) = keyring_and_frame();
    let mut orchestrator = open(dir.path(), ring);
    let operation = Operation::NetworkSimulation {
        seed: 1983,
        frame: b"frame".to_vec(),
        fault: FaultConfig {
            drop_rate: 0.0,
            replay_rate: 0.0,
        },
    };
    let first = orchestrator.orchestrate(operation.clone()).unwrap();
    let second = orchestrator.orchestrate(operation).unwrap();
    assert_eq!(first.result, second.result);
    assert_eq!(
        orchestrator
            .memory()
            .metrics(OperationKind::NetworkSimulation)
            .successes,
        2
    );
}

#[test]
fn endpoint_fallback_requires_exact_manifest_identity() {
    use kalki_hyperbolic_router::fallback::{Locality, RouteCandidate};
    let router = AdaptiveRouter;
    let candidates = vec![
        RouteCandidate {
            id: "remote".into(),
            locality: Locality::Remote,
            priority: 1,
            available: true,
            manifest_digest: [7; 32],
            observed_p95_latency_ms: 1,
        },
        RouteCandidate {
            id: "edge".into(),
            locality: Locality::LocalEdge,
            priority: 1,
            available: true,
            manifest_digest: [8; 32],
            observed_p95_latency_ms: 2,
        },
    ];
    let selected = router.select_endpoint(&candidates, [7; 32], 20).unwrap();
    assert_eq!(selected.selected_id, "remote");
    assert_eq!(selected.skipped_manifest_mismatch, vec!["edge"]);
}
