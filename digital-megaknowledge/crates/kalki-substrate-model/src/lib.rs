//! Deterministic mathematical models for KALKI substrate workflows.
//!
//! This crate turns design-scale targets into measurable budgets and state
//! transitions. It does not claim that target capacity or external hardware
//! has been provisioned.

use std::collections::BTreeSet;

/// Decimal exabyte target: 1 EB = 10^18 bytes.
pub const KALKI_MEMORY_TARGET_BYTES: u128 = 3_000_u128 * 1_000_000_000_000_000_000_u128;
pub const REFERENCE_FREQUENCY_HZ: u64 = 963;
const NANOS_PER_SECOND: u128 = 1_000_000_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModelError {
    EmptyTierName,
    DuplicateTierName(String),
    UsedExceedsCapacity(String),
    ZeroReplicationFactor,
    ArithmeticOverflow,
    InvalidTransition { from: RepairPhase, to: RepairPhase },
    MissingEvidence,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryTier {
    pub name: String,
    pub capacity_bytes: u128,
    pub used_bytes: u128,
    pub read_latency_ns: u64,
    pub write_cost_units: u64,
}

impl MemoryTier {
    pub fn free_bytes(&self) -> Result<u128, ModelError> {
        if self.name.trim().is_empty() { return Err(ModelError::EmptyTierName); }
        if self.used_bytes > self.capacity_bytes {
            return Err(ModelError::UsedExceedsCapacity(self.name.clone()));
        }
        Ok(self.capacity_bytes - self.used_bytes)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapacityReport {
    pub target_bytes: u128,
    pub raw_free_bytes: u128,
    pub logical_free_bytes: u128,
    pub replication_factor: u32,
    pub target_gap_bytes: u128,
    pub target_met: bool,
}

/// Computes a logical-capacity budget from explicitly supplied tier telemetry.
/// Replication is conservatively charged as N complete copies; no compression,
/// deduplication, or erasure-coding gain is assumed.
pub fn capacity_report(
    tiers: &[MemoryTier],
    target_bytes: u128,
    replication_factor: u32,
) -> Result<CapacityReport, ModelError> {
    if replication_factor == 0 { return Err(ModelError::ZeroReplicationFactor); }
    let mut names = BTreeSet::new();
    let mut raw_free_bytes = 0_u128;
    for tier in tiers {
        if !names.insert(tier.name.clone()) {
            return Err(ModelError::DuplicateTierName(tier.name.clone()));
        }
        raw_free_bytes = raw_free_bytes.checked_add(tier.free_bytes()?)
            .ok_or(ModelError::ArithmeticOverflow)?;
    }
    let logical_free_bytes = raw_free_bytes / u128::from(replication_factor);
    let target_gap_bytes = target_bytes.saturating_sub(logical_free_bytes);
    Ok(CapacityReport {
        target_bytes, raw_free_bytes, logical_free_bytes, replication_factor,
        target_gap_bytes, target_met: logical_free_bytes >= target_bytes,
    })
}

/// Exact rational tick schedule. Deadline(n) = floor(n * 1e9 / 963) ns;
/// this avoids accumulating a rounded floating-point period.
pub fn reference_deadline_ns(tick: u64) -> Result<u128, ModelError> {
    u128::from(tick).checked_mul(NANOS_PER_SECOND)
        .map(|v| v / u128::from(REFERENCE_FREQUENCY_HZ))
        .ok_or(ModelError::ArithmeticOverflow)
}

/// Signed phase/deadline error in nanoseconds, positive when observation is late.
pub fn reference_phase_error_ns(tick: u64, observed_ns: u128) -> Result<i128, ModelError> {
    let deadline = reference_deadline_ns(tick)?;
    let delta = observed_ns.abs_diff(deadline);
    let signed = i128::try_from(delta).map_err(|_| ModelError::ArithmeticOverflow)?;
    Ok(if observed_ns >= deadline { signed } else { -signed })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RepairPhase { Observed, Diagnosed, Planned, Validated, Applied, Verified, RolledBack }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepairRecord {
    pub phase: RepairPhase,
    pub evidence_digests: Vec<[u8; 32]>,
}

impl RepairRecord {
    pub fn new(observation_digest: [u8; 32]) -> Result<Self, ModelError> {
        if observation_digest == [0; 32] { return Err(ModelError::MissingEvidence); }
        Ok(Self { phase: RepairPhase::Observed, evidence_digests: vec![observation_digest] })
    }

    /// Advance one edge in the repair state machine. Every transition is
    /// evidence-carrying; rollback is permitted only after an applied change.
    pub fn advance(&mut self, next: RepairPhase, evidence: [u8; 32]) -> Result<(), ModelError> {
        if evidence == [0; 32] { return Err(ModelError::MissingEvidence); }
        let allowed = matches!(
            (self.phase, next),
            (RepairPhase::Observed, RepairPhase::Diagnosed)
                | (RepairPhase::Diagnosed, RepairPhase::Planned)
                | (RepairPhase::Planned, RepairPhase::Validated)
                | (RepairPhase::Validated, RepairPhase::Applied)
                | (RepairPhase::Applied, RepairPhase::Verified)
                | (RepairPhase::Applied, RepairPhase::RolledBack)
        );
        if !allowed {
            return Err(ModelError::InvalidTransition { from: self.phase, to: next });
        }
        self.evidence_digests.push(evidence);
        self.phase = next;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tier(name: &str, capacity: u128, used: u128) -> MemoryTier {
        MemoryTier { name: name.into(), capacity_bytes: capacity, used_bytes: used,
            read_latency_ns: 100, write_cost_units: 1 }
    }

    #[test]
    fn memory_target_is_a_decimal_3000_eb_budget_not_a_capacity_claim() {
        assert_eq!(KALKI_MEMORY_TARGET_BYTES, 3_000_000_000_000_000_000_000_u128);
        let report = capacity_report(&[tier("ram", 1000, 200), tier("object", 900, 100)], 1000, 2).unwrap();
        assert_eq!(report.raw_free_bytes, 1600);
        assert_eq!(report.logical_free_bytes, 800);
        assert_eq!(report.target_gap_bytes, 200);
        assert!(!report.target_met);
    }

    #[test]
    fn capacity_rejects_overcommit_duplicate_tiers_and_zero_replication() {
        assert_eq!(tier("bad", 10, 11).free_bytes(), Err(ModelError::UsedExceedsCapacity("bad".into())));
        assert_eq!(capacity_report(&[tier("x", 10, 0), tier("x", 10, 0)], 1, 1),
            Err(ModelError::DuplicateTierName("x".into())));
        assert_eq!(capacity_report(&[], 1, 0), Err(ModelError::ZeroReplicationFactor));
    }

    #[test]
    fn reference_963_hz_deadlines_use_rational_integer_arithmetic() {
        assert_eq!(reference_deadline_ns(963).unwrap(), 1_000_000_000);
        assert_eq!(reference_deadline_ns(1926).unwrap(), 2_000_000_000);
        assert_eq!(reference_phase_error_ns(963, 1_000_000_100).unwrap(), 100);
        assert_eq!(reference_phase_error_ns(963, 999_999_900).unwrap(), -100);
    }

    #[test]
    fn repair_requires_evidence_and_follows_only_validated_edges() {
        let digest = [7; 32];
        let mut record = RepairRecord::new(digest).unwrap();
        assert!(matches!(record.advance(RepairPhase::Applied, digest),
            Err(ModelError::InvalidTransition { .. })));
        record.advance(RepairPhase::Diagnosed, digest).unwrap();
        record.advance(RepairPhase::Planned, digest).unwrap();
        record.advance(RepairPhase::Validated, digest).unwrap();
        record.advance(RepairPhase::Applied, digest).unwrap();
        record.advance(RepairPhase::RolledBack, digest).unwrap();
        assert_eq!(record.phase, RepairPhase::RolledBack);
        assert_eq!(record.evidence_digests.len(), 6);
    }

    #[test]
    fn zero_evidence_cannot_advance_repair() {
        let mut record = RepairRecord::new([1; 32]).unwrap();
        assert_eq!(record.advance(RepairPhase::Diagnosed, [0; 32]), Err(ModelError::MissingEvidence));
    }
}
