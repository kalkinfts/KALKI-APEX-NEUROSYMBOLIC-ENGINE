//! Unified orchestration over existing 01101983 workspace components.
//!
//! Each operation has a distinct typed route. Failure never falls through to
//! a semantically different operation. Outcomes and failures are appended to
//! the durable PCAS event ledger before the caller receives a response.
//! Adaptive metrics are reconstructed from that ledger on every open.

use anyhow::{anyhow, ensure, Context, Result};
use blake3::Hasher;
use kalki_datalog::{DatalogEngine, Fact, Rule};
use kalki_event_ledger::{EventLedger, LedgerHead};
use kalki_fabric_runtime::{identity::PeerKeyring, transport::AuthenticatedFrame, wal::FileWal};
use kalki_hyperbolic_router::fallback::{
    select_local_first, FallbackError, RouteCandidate, RouteDecision as EndpointDecision,
};
use kalki_observer::InvariantSpec;
use kalki_pcas_runtime::{ObservationInput, PcasRuntime, RuntimeOutcome};
use kalki_simulation::{DeterministicHarness, FaultConfig};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, path::Path, time::Instant};

pub const ORCHESTRATION_EVIDENCE_KIND: u16 = 0x7101;
const EVIDENCE_DOMAIN: &[u8] = b"KALKI-01101983-ORCHESTRATION-EVIDENCE-V1\0";
const MAX_DATALOG_ROUNDS: usize = 100_000;
const MAX_REQUEST_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[repr(u16)]
pub enum OperationKind {
    DatalogEvaluation = 1,
    FabricAdmission = 2,
    NetworkSimulation = 3,
    PcasObservation = 4,
}

#[derive(Debug, Clone)]
pub enum Operation {
    DatalogEvaluation {
        base_facts: Vec<Fact>,
        rules: Vec<Rule>,
        max_rounds: usize,
    },
    FabricAdmission {
        signed_frame: Vec<u8>,
    },
    NetworkSimulation {
        seed: u64,
        frame: Vec<u8>,
        fault: FaultConfig,
    },
    PcasObservation {
        input: ObservationInput,
    },
}

impl Operation {
    pub fn kind(&self) -> OperationKind {
        match self {
            Self::DatalogEvaluation { .. } => OperationKind::DatalogEvaluation,
            Self::FabricAdmission { .. } => OperationKind::FabricAdmission,
            Self::NetworkSimulation { .. } => OperationKind::NetworkSimulation,
            Self::PcasObservation { .. } => OperationKind::PcasObservation,
        }
    }

    fn request_digest(&self) -> [u8; 32] {
        let mut h = Hasher::new();
        h.update(b"KALKI-01101983-ORCHESTRATION-REQUEST-V1\0");
        h.update(&(self.kind() as u16).to_be_bytes());
        match self {
            Self::DatalogEvaluation {
                base_facts,
                rules,
                max_rounds,
            } => {
                h.update(&(*max_rounds as u64).to_be_bytes());
                for fact in base_facts {
                    h.update(&fact.digest());
                }
                for rule in rules {
                    let bytes = format!("{rule:?}");
                    h.update(&(bytes.len() as u64).to_be_bytes());
                    h.update(bytes.as_bytes());
                }
            }
            Self::FabricAdmission { signed_frame } => {
                h.update(&(signed_frame.len() as u64).to_be_bytes());
                h.update(signed_frame);
            }
            Self::NetworkSimulation { seed, frame, fault } => {
                h.update(&seed.to_be_bytes());
                h.update(&(frame.len() as u64).to_be_bytes());
                h.update(frame);
                h.update(&fault.drop_rate.to_bits().to_be_bytes());
                h.update(&fault.replay_rate.to_bits().to_be_bytes());
            }
            Self::PcasObservation { input } => {
                h.update(&input.timestamp_ns.to_be_bytes());
                h.update(&(input.stream_id.len() as u64).to_be_bytes());
                h.update(input.stream_id.as_bytes());
                h.update(&input.idempotency_key);
                h.update(&input.flow_id);
                h.update(&input.delta.to_be_bytes());
                h.update(&[u8::from(input.closes_flow)]);
            }
        }
        *h.finalize().as_bytes()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OperationResult {
    Datalog {
        rounds: usize,
        fact_count: usize,
        state_root: [u8; 32],
    },
    Fabric {
        wal_offset: u64,
        peer_id: u64,
        key_epoch: u64,
        nonce: u64,
        frame_digest: [u8; 32],
    },
    Simulation {
        delivered_count: usize,
        delivered_digests: Vec<[u8; 32]>,
        virtual_time_ms: u64,
    },
    Pcas {
        outcome: RuntimeOutcome,
    },
}

impl OperationResult {
    fn digest(&self) -> [u8; 32] {
        let mut h = Hasher::new();
        h.update(b"KALKI-01101983-ORCHESTRATION-RESULT-V1\0");
        match self {
            Self::Datalog {
                rounds,
                fact_count,
                state_root,
            } => {
                h.update(&[1]);
                h.update(&(*rounds as u64).to_be_bytes());
                h.update(&(*fact_count as u64).to_be_bytes());
                h.update(state_root);
            }
            Self::Fabric {
                wal_offset,
                peer_id,
                key_epoch,
                nonce,
                frame_digest,
            } => {
                h.update(&[2]);
                h.update(&wal_offset.to_be_bytes());
                h.update(&peer_id.to_be_bytes());
                h.update(&key_epoch.to_be_bytes());
                h.update(&nonce.to_be_bytes());
                h.update(frame_digest);
            }
            Self::Simulation {
                delivered_count,
                delivered_digests,
                virtual_time_ms,
            } => {
                h.update(&[3]);
                h.update(&(*delivered_count as u64).to_be_bytes());
                h.update(&virtual_time_ms.to_be_bytes());
                for digest in delivered_digests {
                    h.update(digest);
                }
            }
            Self::Pcas { outcome } => {
                h.update(&[4]);
                h.update(format!("{outcome:?}").as_bytes());
            }
        }
        *h.finalize().as_bytes()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EvidenceRecord {
    pub operation: OperationKind,
    pub request_digest: [u8; 32],
    pub result_digest: [u8; 32],
    pub succeeded: bool,
    pub latency_us: u64,
    pub evidence_hash: [u8; 32],
}

impl EvidenceRecord {
    fn seal(
        operation: OperationKind,
        request_digest: [u8; 32],
        result_digest: [u8; 32],
        succeeded: bool,
        latency_us: u64,
    ) -> Self {
        let mut h = Hasher::new();
        h.update(EVIDENCE_DOMAIN);
        h.update(&(operation as u16).to_be_bytes());
        h.update(&request_digest);
        h.update(&result_digest);
        h.update(&[u8::from(succeeded)]);
        h.update(&latency_us.to_be_bytes());
        let evidence_hash = *h.finalize().as_bytes();
        Self {
            operation,
            request_digest,
            result_digest,
            succeeded,
            latency_us,
            evidence_hash,
        }
    }

    fn verify(&self) -> bool {
        Self::seal(
            self.operation,
            self.request_digest,
            self.result_digest,
            self.succeeded,
            self.latency_us,
        )
        .evidence_hash
            == self.evidence_hash
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OperationMetrics {
    pub successes: u64,
    pub failures: u64,
    pub average_latency_us: u64,
}

impl OperationMetrics {
    pub fn success_rate_ppm(self) -> u32 {
        let total = self.successes.saturating_add(self.failures);
        if total == 0 {
            500_000
        } else {
            ((self.successes as u128 * 1_000_000) / total as u128) as u32
        }
    }

    fn record(&mut self, evidence: &EvidenceRecord) -> Result<()> {
        if evidence.succeeded {
            self.successes = self
                .successes
                .checked_add(1)
                .context("success counter overflow")?;
        } else {
            self.failures = self
                .failures
                .checked_add(1)
                .context("failure counter overflow")?;
        }
        let total = self.successes.saturating_add(self.failures);
        self.average_latency_us = if total == 1 {
            evidence.latency_us
        } else {
            ((self.average_latency_us as u128 * 9 + evidence.latency_us as u128) / 10)
                .min(u64::MAX as u128) as u64
        };
        Ok(())
    }
}

#[derive(Debug, Default, Clone)]
pub struct PersistentMemory {
    metrics: BTreeMap<OperationKind, OperationMetrics>,
    last_sequence: u64,
}

impl PersistentMemory {
    fn recover(ledger: &EventLedger) -> Result<Self> {
        let head = ledger
            .verify_chain()
            .context("verify orchestration evidence ledger")?;
        let mut memory = Self::default();
        if head.sequence == 0 {
            return Ok(memory);
        }
        ensure!(
            head.sequence <= 100_000,
            "orchestration ledger recovery exceeds 100000-frame bound"
        );
        for frame in ledger.replay_range(1, head.sequence)? {
            if frame.kind != ORCHESTRATION_EVIDENCE_KIND {
                continue;
            }
            let evidence: EvidenceRecord =
                bincode::deserialize(&frame.payload).context("decode orchestration evidence")?;
            ensure!(
                evidence.verify(),
                "orchestration evidence digest mismatch at ledger frame {}",
                frame.sequence
            );
            memory
                .metrics
                .entry(evidence.operation)
                .or_default()
                .record(&evidence)?;
            memory.last_sequence = frame.sequence;
        }
        Ok(memory)
    }

    pub fn metrics(&self, operation: OperationKind) -> OperationMetrics {
        self.metrics.get(&operation).copied().unwrap_or_default()
    }

    pub fn last_sequence(&self) -> u64 {
        self.last_sequence
    }

    fn record(&mut self, evidence: &EvidenceRecord, sequence: u64) -> Result<()> {
        self.metrics
            .entry(evidence.operation)
            .or_default()
            .record(evidence)?;
        self.last_sequence = sequence;
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperationRoute {
    pub operation: OperationKind,
    pub historical_success_rate_ppm: u32,
    pub fallback_permitted: bool,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct AdaptiveRouter;

impl AdaptiveRouter {
    pub fn route(&self, operation: OperationKind, memory: &PersistentMemory) -> OperationRoute {
        OperationRoute {
            operation,
            historical_success_rate_ppm: memory.metrics(operation).success_rate_ppm(),
            fallback_permitted: false,
        }
    }

    pub fn select_endpoint(
        &self,
        candidates: &[RouteCandidate],
        required_manifest_digest: [u8; 32],
        max_p95_latency_ms: u64,
    ) -> std::result::Result<EndpointDecision, FallbackError> {
        select_local_first(candidates, required_manifest_digest, max_p95_latency_ms)
    }
}

pub struct FabricIngress {
    wal: FileWal,
    keyring: PeerKeyring,
}

impl FabricIngress {
    pub fn open(path: impl AsRef<Path>, mut keyring: PeerKeyring) -> Result<Self> {
        let (wal, _recovered) = FileWal::open_and_recover(path, &mut keyring)
            .context("open and authenticate fabric WAL")?;
        Ok(Self { wal, keyring })
    }

    pub fn admit(&mut self, signed_frame: &[u8]) -> Result<(u64, AuthenticatedFrame)> {
        self.wal
            .append_signed(signed_frame, &mut self.keyring)
            .context("durably admit signed frame")
    }

    pub fn wal_offset(&self) -> u64 {
        self.wal.valid_offset()
    }
}

pub struct UnifiedOrchestrator {
    router: AdaptiveRouter,
    ledger: EventLedger,
    memory: PersistentMemory,
    fabric: FabricIngress,
    pcas: PcasRuntime,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrchestrationResponse {
    pub result: OperationResult,
    pub evidence: EvidenceRecord,
    pub route: OperationRoute,
    pub metrics: OperationMetrics,
    pub ledger_head: LedgerHead,
}

impl UnifiedOrchestrator {
    pub fn open(
        evidence_ledger_path: impl AsRef<Path>,
        fabric_wal_path: impl AsRef<Path>,
        pcas_ledger_path: impl AsRef<Path>,
        epoch: u32,
        pcas_spec: InvariantSpec,
        keyring: PeerKeyring,
    ) -> Result<Self> {
        let ledger = EventLedger::open(evidence_ledger_path, epoch)?;
        let memory = PersistentMemory::recover(&ledger)?;
        let fabric = FabricIngress::open(fabric_wal_path, keyring)?;
        let pcas = PcasRuntime::open(pcas_ledger_path, epoch, pcas_spec)?;
        Ok(Self {
            router: AdaptiveRouter,
            ledger,
            memory,
            fabric,
            pcas,
        })
    }

    pub fn orchestrate(&mut self, operation: Operation) -> Result<OrchestrationResponse> {
        let kind = operation.kind();
        let route = self.router.route(kind, &self.memory);
        let request_digest = operation.request_digest();
        let started = Instant::now();
        let execution = self.execute(operation);
        let latency_us = started.elapsed().as_micros().min(u64::MAX as u128) as u64;

        let (result, succeeded, result_digest) = match execution {
            Ok(result) => {
                let digest = result.digest();
                (Some(result), true, digest)
            }
            Err(error) => {
                let mut h = Hasher::new();
                h.update(b"KALKI-01101983-ORCHESTRATION-ERROR-V1\0");
                h.update(error.to_string().as_bytes());
                (None, false, *h.finalize().as_bytes())
            }
        };

        let evidence =
            EvidenceRecord::seal(kind, request_digest, result_digest, succeeded, latency_us);
        let payload = bincode::serialize(&evidence)?;
        let frame = self
            .ledger
            .append("kalki-orchestrator", ORCHESTRATION_EVIDENCE_KIND, &payload)
            .context("persist orchestration evidence")?;
        self.memory.record(&evidence, frame.sequence)?;
        let metrics = self.memory.metrics(kind);
        let ledger_head = self.ledger.head()?;

        match result {
            Some(result) => Ok(OrchestrationResponse {
                result,
                evidence,
                route,
                metrics,
                ledger_head,
            }),
            None => Err(anyhow!(
                "operation {:?} failed; failure evidence persisted at ledger sequence {} (digest {})",
                kind,
                frame.sequence,
                hex::encode(evidence.evidence_hash)
            )),
        }
    }

    fn execute(&mut self, operation: Operation) -> Result<OperationResult> {
        match operation {
            Operation::DatalogEvaluation {
                base_facts,
                rules,
                max_rounds,
            } => {
                ensure!(
                    max_rounds > 0 && max_rounds <= MAX_DATALOG_ROUNDS,
                    "Datalog round budget outside 1..={MAX_DATALOG_ROUNDS}"
                );
                let mut engine = DatalogEngine::new();
                for rule in rules {
                    engine
                        .add_rule(rule)
                        .map_err(|error| anyhow!("Datalog rule rejected: {error:?}"))?;
                }
                for fact in base_facts {
                    engine.insert_base_fact(fact);
                }
                let rounds = engine
                    .run_fixpoint(max_rounds)
                    .map_err(|error| anyhow!("Datalog evaluation failed: {error:?}"))?;
                Ok(OperationResult::Datalog {
                    rounds,
                    fact_count: engine.all_facts().count(),
                    state_root: engine.state_root(),
                })
            }
            Operation::FabricAdmission { signed_frame } => {
                ensure!(
                    signed_frame.len() <= MAX_REQUEST_BYTES,
                    "signed frame exceeds request budget"
                );
                let (offset, authenticated) = self.fabric.admit(&signed_frame)?;
                Ok(OperationResult::Fabric {
                    wal_offset: offset,
                    peer_id: authenticated.peer_id,
                    key_epoch: authenticated.key_epoch,
                    nonce: authenticated.nonce,
                    frame_digest: authenticated.digest,
                })
            }
            Operation::NetworkSimulation { seed, frame, fault } => {
                ensure!(
                    frame.len() <= MAX_REQUEST_BYTES,
                    "simulation frame exceeds request budget"
                );
                let mut harness = DeterministicHarness::new(seed);
                let delivered = harness
                    .intercept_outbound(frame, fault)
                    .map_err(|error| anyhow!("simulation rejected: {error}"))?;
                let delivered_digests = delivered
                    .iter()
                    .map(|bytes| *blake3::hash(bytes).as_bytes())
                    .collect();
                Ok(OperationResult::Simulation {
                    delivered_count: delivered.len(),
                    delivered_digests,
                    virtual_time_ms: harness.virtual_time_ms(),
                })
            }
            Operation::PcasObservation { input } => {
                let outcome = self.pcas.ingest("kalki-orchestrator", input)?;
                Ok(OperationResult::Pcas { outcome })
            }
        }
    }

    pub fn memory(&self) -> &PersistentMemory {
        &self.memory
    }

    pub fn evidence_head(&self) -> Result<LedgerHead> {
        self.ledger.verify_chain()
    }
}

#[cfg(test)]
mod tests;
