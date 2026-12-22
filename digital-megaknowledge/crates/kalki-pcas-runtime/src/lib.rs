//! Durable observation-to-verdict runtime with deterministic recovery.
//!
//! Input frames are persisted before observer state is mutated. A crash after
//! input persistence is recovered by replaying the input and completing its
//! missing verdict frame. Existing verdicts are compared byte-semantically
//! (after typed binary decoding) against deterministic replay output.

use anyhow::{bail, ensure, Context, Result};
use kalki_event_ledger::{CausalFrame, EventLedger, LedgerHead};
use kalki_observer::{InvariantSpec, ObservationReport, ObserverEngine};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::{atomic::{AtomicBool, Ordering}, Mutex};

pub const SPEC_KIND: u16 = 0x1000;
pub const INPUT_KIND: u16 = 0x1001;
pub const VERDICT_KIND: u16 = 0x1002;
pub const REJECTION_KIND: u16 = 0x1003;
const REPLAY_CHUNK: u64 = 100_000;
type PendingOutcome = Option<(u64, std::result::Result<ObservationReport, String>)>;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ObservationInput {
    pub timestamp_ns: u64,
    pub stream_id: String,
    pub idempotency_key: [u8; 16],
    pub flow_id: [u8; 16],
    pub delta: i128,
    pub closes_flow: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VerdictRecord {
    pub input_frame_sequence: u64,
    pub report: ObservationReport,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RejectionRecord {
    pub input_frame_sequence: u64,
    pub error: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuntimeOutcome {
    Admitted { input_frame_sequence: u64, report: ObservationReport },
    Denied { input_frame_sequence: u64, report: ObservationReport },
    Invalid { input_frame_sequence: u64, error: String },
}

pub struct PcasRuntime {
    ledger: EventLedger,
    observer: Mutex<ObserverEngine>,
    poisoned: AtomicBool,
}

impl PcasRuntime {
    /// Open and deterministically recover the observer from the durable ledger.
    pub fn open(path: impl AsRef<Path>, epoch: u32, spec: InvariantSpec) -> Result<Self> {
        let mut observer = ObserverEngine::new(spec.clone()).map_err(|error| anyhow::anyhow!("invalid observer specification: {error:?}"))?;
        let ledger = EventLedger::open(path, epoch)?;
        ledger.verify_chain().context("verify PCAS ledger before replay")?;
        let mut head = ledger.head()?;
        if head.sequence == 0 {
            ledger.append("pcas-runtime", SPEC_KIND, &bincode::serialize(&spec)?)?;
            head = ledger.head()?;
        } else {
            let frame = ledger.replay_range(1, 1)?.into_iter().next().context("missing PCAS spec frame")?;
            ensure!(frame.kind == SPEC_KIND, "PCAS ledger is missing its initial invariant-spec frame");
            let stored_spec: InvariantSpec = bincode::deserialize(&frame.payload)?;
            ensure!(stored_spec == spec, "active invariant specification differs from the durable ledger contract");
        }
        let mut pending: PendingOutcome = None;
        let mut first = 2_u64;
        while first <= head.sequence {
            let last = head.sequence.min(first.saturating_add(REPLAY_CHUNK - 1));
            for frame in ledger.replay_range(first, last)? {
                Self::replay_frame(&mut observer, &mut pending, frame)?;
            }
            first = last.saturating_add(1);
        }
        if let Some((input_frame_sequence, outcome)) = pending {
            Self::append_outcome(&ledger, input_frame_sequence, outcome)?;
        }
        Ok(Self { ledger, observer: Mutex::new(observer), poisoned: AtomicBool::new(false) })
    }

    /// Persist the input first, then evaluate, then persist the exact verdict.
    pub fn ingest(&self, actor: &str, input: ObservationInput) -> Result<RuntimeOutcome> {
        ensure!(!self.poisoned.load(Ordering::Acquire), "runtime is poisoned after an incomplete durable verdict; reopen to recover");
        let mut observer = self.observer.lock().map_err(|_| anyhow::anyhow!("observer mutex poisoned"))?;
        let payload = bincode::serialize(&input)?;
        let input_frame = self.ledger.append(actor, INPUT_KIND, &payload)?;
        let outcome = Self::evaluate(&mut observer, &input);
        if let Err(error) = Self::append_outcome(&self.ledger, input_frame.sequence, outcome.clone()) {
            self.poisoned.store(true, Ordering::Release);
            return Err(error).context("persist verdict; runtime marked poisoned until recovery");
        }
        Ok(match outcome {
            Ok(report) if report.accepted => RuntimeOutcome::Admitted { input_frame_sequence: input_frame.sequence, report },
            Ok(report) => RuntimeOutcome::Denied { input_frame_sequence: input_frame.sequence, report },
            Err(error) => RuntimeOutcome::Invalid { input_frame_sequence: input_frame.sequence, error },
        })
    }

    pub fn verify(&self) -> Result<LedgerHead> { self.ledger.verify_chain() }
    pub fn head(&self) -> Result<LedgerHead> { self.ledger.head() }

    fn evaluate(observer: &mut ObserverEngine, input: &ObservationInput) -> std::result::Result<ObservationReport, String> {
        observer.ingest(
            input.timestamp_ns,
            input.stream_id.clone(),
            input.idempotency_key,
            input.flow_id,
            input.delta,
            input.closes_flow,
        ).map_err(|error| format!("{error:?}"))
    }

    fn append_outcome(
        ledger: &EventLedger,
        input_frame_sequence: u64,
        outcome: std::result::Result<ObservationReport, String>,
    ) -> Result<CausalFrame> {
        match outcome {
            Ok(report) => {
                let record = VerdictRecord { input_frame_sequence, report };
                ledger.append("pcas-runtime", VERDICT_KIND, &bincode::serialize(&record)?)
            }
            Err(error) => {
                let record = RejectionRecord { input_frame_sequence, error };
                ledger.append("pcas-runtime", REJECTION_KIND, &bincode::serialize(&record)?)
            }
        }
    }

    fn replay_frame(
        observer: &mut ObserverEngine,
        pending: &mut PendingOutcome,
        frame: CausalFrame,
    ) -> Result<()> {
        match frame.kind {
            INPUT_KIND => {
                ensure!(pending.is_none(), "input frame {} appeared before prior verdict", frame.sequence);
                let input: ObservationInput = bincode::deserialize(&frame.payload)
                    .with_context(|| format!("decode observation input frame {}", frame.sequence))?;
                *pending = Some((frame.sequence, Self::evaluate(observer, &input)));
            }
            VERDICT_KIND => {
                let (input_sequence, expected) = pending.take().context("verdict without preceding input")?;
                let actual: VerdictRecord = bincode::deserialize(&frame.payload)?;
                ensure!(actual.input_frame_sequence == input_sequence, "verdict input sequence mismatch");
                match expected {
                    Ok(report) => ensure!(actual.report == report, "deterministic replay verdict mismatch at frame {}", frame.sequence),
                    Err(_) => bail!("accepted verdict exists for a rejected replay input at frame {}", frame.sequence),
                }
            }
            REJECTION_KIND => {
                let (input_sequence, expected) = pending.take().context("rejection without preceding input")?;
                let actual: RejectionRecord = bincode::deserialize(&frame.payload)?;
                ensure!(actual.input_frame_sequence == input_sequence, "rejection input sequence mismatch");
                match expected {
                    Err(error) => ensure!(actual.error == error, "deterministic replay rejection mismatch at frame {}", frame.sequence),
                    Ok(_) => bail!("rejection exists for an accepted replay input at frame {}", frame.sequence),
                }
            }
            other => bail!("unknown PCAS runtime frame kind {other:#06x} at sequence {}", frame.sequence),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kalki_event_ledger::EventLedger;

    fn spec() -> InvariantSpec {
        InvariantSpec {
            window_ns: 10_000,
            max_events_per_window: 8,
            max_abs_delta: 100,
            require_closed_flow_conservation: true,
            max_retained_events: 32,
        }
    }
    fn input(ts: u64, key: u8, delta: i128, close: bool) -> ObservationInput {
        ObservationInput {
            timestamp_ns: ts,
            stream_id: "payments".into(),
            idempotency_key: [key; 16],
            flow_id: [7; 16],
            delta,
            closes_flow: close,
        }
    }

    #[test]
    fn persists_input_and_verdict_and_replays_identically_after_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pcas.redb");
        let runtime = PcasRuntime::open(&path, 1983, spec()).unwrap();
        let result = runtime.ingest("edge-mu", input(10, 1, 40, false)).unwrap();
        assert!(matches!(result, RuntimeOutcome::Admitted { .. }));
        assert_eq!(runtime.head().unwrap().sequence, 3);
        runtime.verify().unwrap();
        drop(runtime);
        let recovered = PcasRuntime::open(&path, 1983, spec()).unwrap();
        assert_eq!(recovered.head().unwrap().sequence, 3);
        recovered.verify().unwrap();
    }

    #[test]
    fn crash_after_input_append_recovers_missing_verdict_exactly_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pcas.redb");
        let event = input(10, 1, 40, false);
        let ledger = EventLedger::open(&path, 1983).unwrap();
        ledger.append("pcas-runtime", SPEC_KIND, &bincode::serialize(&spec()).unwrap()).unwrap();
        ledger.append("edge-mu", INPUT_KIND, &bincode::serialize(&event).unwrap()).unwrap();
        drop(ledger);
        let recovered = PcasRuntime::open(&path, 1983, spec()).unwrap();
        assert_eq!(recovered.head().unwrap().sequence, 3);
        drop(recovered);
        let reopened = PcasRuntime::open(&path, 1983, spec()).unwrap();
        assert_eq!(reopened.head().unwrap().sequence, 3, "recovery must not append duplicate verdicts");
    }

    #[test]
    fn counterexample_is_preserved_in_durable_verdict_frame() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pcas.redb");
        let runtime = PcasRuntime::open(&path, 1983, spec()).unwrap();
        runtime.ingest("edge-mu", input(10, 1, 60, false)).unwrap();
        let result = runtime.ingest("edge-mu", input(11, 2, -20, true)).unwrap();
        match result {
            RuntimeOutcome::Admitted { .. } => panic!("non-conserving flow should be denied"),
            RuntimeOutcome::Denied { report, .. } => {
                assert!(!report.accepted);
                assert_eq!(report.violations[0].counterexample.len(), 2);
            }
            RuntimeOutcome::Invalid { error, .. } => panic!("unexpected invalid input: {error}"),
        }
        let frames = runtime.ledger.replay_range(1, 5).unwrap();
        let verdict: VerdictRecord = bincode::deserialize(&frames[4].payload).unwrap();
        assert!(!verdict.report.accepted);
        assert_eq!(verdict.report.violations[0].counterexample.len(), 2);
        assert_ne!(verdict.report.violations[0].trace_digest, [0; 32]);
    }

    #[test]
    fn reopening_with_a_different_invariant_spec_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pcas.redb");
        let runtime = PcasRuntime::open(&path, 1983, spec()).unwrap();
        drop(runtime);
        let mut changed = spec();
        changed.max_abs_delta = 99;
        assert!(PcasRuntime::open(&path, 1983, changed).is_err());
    }

    #[test]
    fn timestamp_regression_is_a_durable_rejection_and_does_not_poison_replay() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pcas.redb");
        let runtime = PcasRuntime::open(&path, 1983, spec()).unwrap();
        runtime.ingest("edge-mu", input(100, 1, 0, false)).unwrap();
        let result = runtime.ingest("edge-mu", input(99, 2, 0, false)).unwrap();
        assert!(matches!(result, RuntimeOutcome::Rejected { .. }));
        drop(runtime);
        let reopened = PcasRuntime::open(&path, 1983, spec()).unwrap();
        assert_eq!(reopened.head().unwrap().sequence, 5);
    }
}
