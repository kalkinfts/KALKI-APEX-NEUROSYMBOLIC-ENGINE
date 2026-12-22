//! Bounded streaming observation engine for PCAS.
//!
//! Events are processed in timestamp order. The engine keeps only the active
//! time window and a bounded idempotency horizon. Violations include the exact
//! retained counterexample events and a deterministic SHA-256 trace digest.
//! This is a deterministic observer, not a claim of universal invariant
//! inference: invariant classes and thresholds are explicitly configured.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, VecDeque};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Observation {
    pub sequence: u64,
    pub timestamp_ns: u64,
    pub stream_id: String,
    pub idempotency_key: [u8; 16],
    pub flow_id: [u8; 16],
    pub delta: i128,
    pub closes_flow: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvariantSpec {
    pub window_ns: u64,
    pub max_events_per_window: usize,
    pub max_abs_delta: i128,
    pub require_closed_flow_conservation: bool,
    pub max_retained_events: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ObserverError {
    InvalidSpec,
    EmptyStreamId,
    TimestampRegression { previous_ns: u64, received_ns: u64 },
    SequenceOverflow,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ViolationKind {
    DuplicateIdempotencyKey { first_sequence: u64 },
    EventRateExceeded { observed: usize, maximum: usize },
    DeltaMagnitudeExceeded { observed: i128, maximum: i128 },
    FlowConservationFailed { flow_id: [u8; 16], net_delta: i128 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvariantViolation {
    pub kind: ViolationKind,
    pub event_sequences: Vec<u64>,
    pub trace_digest: [u8; 32],
    pub counterexample: Vec<Observation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservationReport {
    pub accepted: bool,
    pub sequence: u64,
    pub violations: Vec<InvariantViolation>,
    pub active_window_events: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpecDrift {
    pub field: &'static str,
    pub expected: i128,
    pub observed: i128,
}

pub struct ObserverEngine {
    spec: InvariantSpec,
    events: VecDeque<Observation>,
    idempotency: BTreeMap<[u8; 16], VecDeque<u64>>,
    last_timestamp_ns: Option<u64>,
    next_sequence: u64,
}

impl ObserverEngine {
    pub fn new(spec: InvariantSpec) -> Result<Self, ObserverError> {
        if spec.window_ns == 0 || spec.max_events_per_window == 0
            || spec.max_abs_delta < 0 || spec.max_retained_events < spec.max_events_per_window
        {
            return Err(ObserverError::InvalidSpec);
        }
        Ok(Self {
            spec,
            events: VecDeque::new(),
            idempotency: BTreeMap::new(),
            last_timestamp_ns: None,
            next_sequence: 1,
        })
    }

    /// Compare a newly observed specification to the active one. This does not
    /// silently mutate policy; callers must explicitly approve spec replacement.
    pub fn diff_spec(&self, candidate: &InvariantSpec) -> Result<Vec<SpecDrift>, ObserverError> {
        if candidate.window_ns == 0 || candidate.max_events_per_window == 0
            || candidate.max_abs_delta < 0 || candidate.max_retained_events < candidate.max_events_per_window
        {
            return Err(ObserverError::InvalidSpec);
        }
        let mut drift = Vec::new();
        macro_rules! compare {
            ($field:ident) => {
                if self.spec.$field != candidate.$field {
                    drift.push(SpecDrift {
                        field: stringify!($field),
                        expected: self.spec.$field as i128,
                        observed: candidate.$field as i128,
                    });
                }
            };
        }
        compare!(window_ns);
        compare!(max_events_per_window);
        compare!(max_abs_delta);
        compare!(require_closed_flow_conservation);
        compare!(max_retained_events);
        Ok(drift)
    }

    pub fn ingest(
        &mut self,
        timestamp_ns: u64,
        stream_id: impl Into<String>,
        idempotency_key: [u8; 16],
        flow_id: [u8; 16],
        delta: i128,
        closes_flow: bool,
    ) -> Result<ObservationReport, ObserverError> {
        let stream_id = stream_id.into();
        if stream_id.trim().is_empty() {
            return Err(ObserverError::EmptyStreamId);
        }
        if let Some(previous) = self.last_timestamp_ns {
            if timestamp_ns < previous {
                return Err(ObserverError::TimestampRegression {
                    previous_ns: previous,
                    received_ns: timestamp_ns,
                });
            }
        }
        let sequence = self.next_sequence;
        self.next_sequence = self.next_sequence.checked_add(1)
            .ok_or(ObserverError::SequenceOverflow)?;
        let event = Observation {
            sequence, timestamp_ns, stream_id, idempotency_key, flow_id, delta, closes_flow,
        };

        let cutoff = timestamp_ns.saturating_sub(self.spec.window_ns);
        while self.events.front().is_some_and(|old| old.timestamp_ns < cutoff) {
            if let Some(old) = self.events.pop_front() {
                self.remove_idempotency_sequence(old.idempotency_key, old.sequence);
            }
        }
        while self.events.len() >= self.spec.max_retained_events {
            if let Some(old) = self.events.pop_front() {
                self.idempotency.remove(&old.idempotency_key);
            }
        }

        let duplicate = self.idempotency.get(&idempotency_key)
            .and_then(|sequences| sequences.front()).copied();
        self.idempotency.entry(idempotency_key).or_default().push_back(sequence);
        self.events.push_back(event.clone());
        self.last_timestamp_ns = Some(timestamp_ns);

        let mut violations = Vec::new();
        if let Some(first_sequence) = duplicate {
            violations.push(self.violation(
                ViolationKind::DuplicateIdempotencyKey { first_sequence },
                vec![first_sequence, sequence],
            ));
        }

        let window_events: Vec<Observation> = self.events.iter()
            .filter(|item| item.timestamp_ns >= cutoff)
            .cloned()
            .collect();
        if window_events.len() > self.spec.max_events_per_window {
            violations.push(self.violation(
                ViolationKind::EventRateExceeded {
                    observed: window_events.len(),
                    maximum: self.spec.max_events_per_window,
                },
                window_events.iter().map(|item| item.sequence).collect(),
            ));
        }

        if delta.unsigned_abs() > self.spec.max_abs_delta as u128 {
            violations.push(self.violation(
                ViolationKind::DeltaMagnitudeExceeded {
                    observed: delta,
                    maximum: self.spec.max_abs_delta,
                },
                vec![sequence],
            ));
        }

        if self.spec.require_closed_flow_conservation && closes_flow {
            let flow_events: Vec<Observation> = self.events.iter()
                .filter(|item| item.flow_id == flow_id)
                .cloned()
                .collect();
            let net_delta = flow_events.iter().try_fold(0_i128, |sum, item| sum.checked_add(item.delta));
            match net_delta {
                Some(0) => {}
                Some(net) => violations.push(self.violation(
                    ViolationKind::FlowConservationFailed { flow_id, net_delta: net },
                    flow_events.iter().map(|item| item.sequence).collect(),
                )),
                None => violations.push(self.violation(
                    ViolationKind::FlowConservationFailed { flow_id, net_delta: i128::MAX },
                    flow_events.iter().map(|item| item.sequence).collect(),
                )),
            }
        }

        Ok(ObservationReport {
            accepted: violations.is_empty(),
            sequence,
            violations,
            active_window_events: window_events.len(),
        })
    }


    fn remove_idempotency_sequence(&mut self, key: [u8; 16], sequence: u64) {
        let mut remove_key = false;
        if let Some(sequences) = self.idempotency.get_mut(&key) {
            if sequences.front() == Some(&sequence) {
                sequences.pop_front();
            }
            remove_key = sequences.is_empty();
        }
        if remove_key {
            self.idempotency.remove(&key);
        }
    }

    fn violation(&self, kind: ViolationKind, sequences: Vec<u64>) -> InvariantViolation {
        let counterexample: Vec<Observation> = self.events.iter()
            .filter(|event| sequences.contains(&event.sequence))
            .cloned()
            .collect();
        let mut hasher = Sha256::new();
        hasher.update(b"KALKI-PCAS-OBSERVATION-TRACE-V1\0");
        for event in &counterexample {
            hasher.update(&event.sequence.to_be_bytes());
            hasher.update(&event.timestamp_ns.to_be_bytes());
            hasher.update(&(event.stream_id.len() as u64).to_be_bytes());
            hasher.update(event.stream_id.as_bytes());
            hasher.update(&event.idempotency_key);
            hasher.update(&event.flow_id);
            hasher.update(&event.delta.to_be_bytes());
            hasher.update(&[u8::from(event.closes_flow)]);
        }
        InvariantViolation {
            kind,
            event_sequences: sequences,
            trace_digest: hasher.finalize().into(),
            counterexample,
        }
    }

    pub fn active_events(&self) -> impl Iterator<Item = &Observation> {
        self.events.iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> InvariantSpec {
        InvariantSpec {
            window_ns: 1_000,
            max_events_per_window: 3,
            max_abs_delta: 100,
            require_closed_flow_conservation: true,
            max_retained_events: 16,
        }
    }

    fn key(n: u8) -> [u8; 16] { [n; 16] }

    #[test]
    fn detects_duplicate_idempotency_key_and_returns_counterexample() {
        let mut observer = ObserverEngine::new(spec()).unwrap();
        let first = observer.ingest(10, "payments", key(1), key(9), 10, false).unwrap();
        assert!(first.accepted);
        let second = observer.ingest(11, "payments", key(1), key(9), -10, true).unwrap();
        assert!(!second.accepted);
        assert!(matches!(second.violations[0].kind,
            ViolationKind::DuplicateIdempotencyKey { first_sequence: 1 }));
        assert_eq!(second.violations[0].counterexample.len(), 2);
        assert_ne!(second.violations[0].trace_digest, [0; 32]);
    }

    #[test]
    fn detects_rate_bound_and_emits_exact_window_trace() {
        let mut observer = ObserverEngine::new(spec()).unwrap();
        observer.ingest(1, "mesh", key(1), key(8), 0, false).unwrap();
        observer.ingest(2, "mesh", key(2), key(8), 0, false).unwrap();
        observer.ingest(3, "mesh", key(3), key(8), 0, false).unwrap();
        let report = observer.ingest(4, "mesh", key(4), key(8), 0, false).unwrap();
        assert!(!report.accepted);
        assert!(report.violations.iter().any(|v|
            matches!(v.kind, ViolationKind::EventRateExceeded { observed: 4, maximum: 3 })));
        assert_eq!(report.violations.last().unwrap().counterexample.len(), 4);
    }

    #[test]
    fn closed_flow_must_conserve_signed_delta() {
        let mut observer = ObserverEngine::new(spec()).unwrap();
        observer.ingest(1, "ledger", key(1), key(7), 50, false).unwrap();
        let report = observer.ingest(2, "ledger", key(2), key(7), -20, true).unwrap();
        assert!(!report.accepted);
        assert!(report.violations.iter().any(|v|
            matches!(v.kind, ViolationKind::FlowConservationFailed { net_delta: 30, .. })));
    }

    #[test]
    fn balanced_flow_is_admitted_and_window_prunes_old_events() {
        let mut observer = ObserverEngine::new(spec()).unwrap();
        observer.ingest(1, "ledger", key(1), key(6), 50, false).unwrap();
        let report = observer.ingest(2, "ledger", key(2), key(6), -50, true).unwrap();
        assert!(report.accepted);
        observer.ingest(2_000, "ledger", key(3), key(6), 0, false).unwrap();
        assert_eq!(observer.active_events().count(), 1);
    }

    #[test]
    fn specification_drift_is_explicit_and_timestamp_regression_fails_closed() {
        let mut observer = ObserverEngine::new(spec()).unwrap();
        let mut changed = spec();
        changed.max_events_per_window = 4;
        let drift = observer.diff_spec(&changed).unwrap();
        assert_eq!(drift.len(), 1);
        assert_eq!(drift[0].field, "max_events_per_window");
        observer.ingest(10, "mesh", key(1), key(1), 0, false).unwrap();
        assert_eq!(observer.ingest(9, "mesh", key(2), key(1), 0, false),
            Err(ObserverError::TimestampRegression { previous_ns: 10, received_ns: 9 }));
    } 
    #[test]
    fn duplicate_key_remains_tracked_until_its_latest_retained_event_expires() {
        let mut observer = ObserverEngine::new(spec()).unwrap();
        observer.ingest(1, "payments", key(5), key(9), 0, false).unwrap();
        let duplicate = observer.ingest(2, "payments", key(5), key(9), 0, false).unwrap();
        assert!(!duplicate.accepted);
        observer.ingest(2_000, "payments", key(6), key(9), 0, false).unwrap();
        let reused_after_horizon = observer.ingest(2_001, "payments", key(5), key(9), 0, false).unwrap();
        assert!(reused_after_horizon.accepted);
    }

    #[test]
    fn retained_capacity_must_cover_the_rate_window_bound() {
        let mut invalid = spec();
        invalid.max_retained_events = 2;
        assert!(matches!(ObserverEngine::new(invalid), Err(ObserverError::InvalidSpec)));
    }

    #[test]
    fn duplicate_reports_first_retained_occurrence_and_survives_first_prune() {
        let mut observer = ObserverEngine::new(spec()).unwrap();
        observer.ingest(1, "payments", key(4), key(9), 0, false).unwrap();
        observer.ingest(900, "payments", key(4), key(9), 0, false).unwrap();
        let third = observer.ingest(950, "payments", key(4), key(9), 0, false).unwrap();
        assert!(matches!(third.violations[0].kind,
            ViolationKind::DuplicateIdempotencyKey { first_sequence: 1 }));
        observer.ingest(1_500, "payments", key(6), key(9), 0, false).unwrap();
        let fourth = observer.ingest(1_501, "payments", key(4), key(9), 0, false).unwrap();
        assert!(matches!(fourth.violations[0].kind,
            ViolationKind::DuplicateIdempotencyKey { first_sequence: 2 }));
    }

}
