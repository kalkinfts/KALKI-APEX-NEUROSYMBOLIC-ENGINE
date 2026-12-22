//! Deterministic local-first model/tool endpoint fallback.
//!
//! Selection is based on measured health, manifest identity, latency budget,
//! locality class and explicit priority. It does not infer endpoint health or
//! silently accept a different model/tool manifest.

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Locality {
    LocalEdge,
    LocalNode,
    Regional,
    Remote,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteCandidate {
    pub id: String,
    pub locality: Locality,
    pub priority: u16,
    pub available: bool,
    pub manifest_digest: [u8; 32],
    pub observed_p95_latency_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FallbackError {
    EmptyCandidateId,
    DuplicateCandidateId,
    NoEligibleEndpoint,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteDecision {
    pub selected_id: String,
    pub locality: Locality,
    pub observed_p95_latency_ms: u64,
    pub manifest_digest: [u8; 32],
    pub skipped_unavailable: Vec<String>,
    pub skipped_manifest_mismatch: Vec<String>,
    pub skipped_latency_budget: Vec<String>,
}

/// Choose the closest eligible endpoint first, then explicit priority, measured
/// p95 latency, and stable endpoint ID. Only endpoints with the exact required
/// manifest digest are eligible; failover cannot silently swap model weights.
pub fn select_local_first(
    candidates: &[RouteCandidate],
    required_manifest_digest: [u8; 32],
    max_p95_latency_ms: u64,
) -> Result<RouteDecision, FallbackError> {
    let mut ids = std::collections::BTreeSet::new();
    let mut eligible = Vec::new();
    let mut skipped_unavailable = Vec::new();
    let mut skipped_manifest_mismatch = Vec::new();
    let mut skipped_latency_budget = Vec::new();

    for candidate in candidates {
        if candidate.id.trim().is_empty() {
            return Err(FallbackError::EmptyCandidateId);
        }
        if !ids.insert(candidate.id.clone()) {
            return Err(FallbackError::DuplicateCandidateId);
        }
        if !candidate.available {
            skipped_unavailable.push(candidate.id.clone());
        } else if candidate.manifest_digest != required_manifest_digest {
            skipped_manifest_mismatch.push(candidate.id.clone());
        } else if candidate.observed_p95_latency_ms > max_p95_latency_ms {
            skipped_latency_budget.push(candidate.id.clone());
        } else {
            eligible.push(candidate);
        }
    }

    eligible.sort_by(|left, right| {
        (
            left.locality,
            left.priority,
            left.observed_p95_latency_ms,
            left.id.as_str(),
        ).cmp(&(
            right.locality,
            right.priority,
            right.observed_p95_latency_ms,
            right.id.as_str(),
        ))
    });
    let selected = eligible.first().ok_or(FallbackError::NoEligibleEndpoint)?;
    Ok(RouteDecision {
        selected_id: selected.id.clone(),
        locality: selected.locality,
        observed_p95_latency_ms: selected.observed_p95_latency_ms,
        manifest_digest: selected.manifest_digest,
        skipped_unavailable,
        skipped_manifest_mismatch,
        skipped_latency_budget,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidate(id: &str, locality: Locality, available: bool, digest: [u8; 32], p95: u64) -> RouteCandidate {
        RouteCandidate {
            id: id.into(), locality, priority: 10, available,
            manifest_digest: digest, observed_p95_latency_ms: p95,
        }
    }

    #[test]
    fn local_edge_precedes_remote_even_when_remote_is_faster() {
        let required = [7; 32];
        let routes = vec![
            candidate("remote", Locality::Remote, true, required, 2),
            candidate("edge", Locality::LocalEdge, true, required, 12),
            candidate("node", Locality::LocalNode, true, required, 5),
        ];
        let selected = select_local_first(&routes, required, 50).unwrap();
        assert_eq!(selected.selected_id, "edge");
    }

    #[test]
    fn falls_back_only_to_same_signed_manifest_identity() {
        let required = [8; 32];
        let routes = vec![
            candidate("local-down", Locality::LocalEdge, false, required, 1),
            candidate("local-stale-model", Locality::LocalNode, true, [9; 32], 2),
            candidate("regional", Locality::Regional, true, required, 20),
        ];
        let selected = select_local_first(&routes, required, 30).unwrap();
        assert_eq!(selected.selected_id, "regional");
        assert_eq!(selected.skipped_unavailable, vec!["local-down"]);
        assert_eq!(selected.skipped_manifest_mismatch, vec!["local-stale-model"]);
    }

    #[test]
    fn refuses_over_budget_remote_fallback_and_duplicate_ids() {
        let required = [1; 32];
        let slow = vec![candidate("remote", Locality::Remote, true, required, 101)];
        assert_eq!(select_local_first(&slow, required, 100), Err(FallbackError::NoEligibleEndpoint));
        let duplicate = vec![
            candidate("same", Locality::LocalEdge, true, required, 1),
            candidate("same", Locality::Remote, true, required, 2),
        ];
        assert_eq!(select_local_first(&duplicate, required, 100), Err(FallbackError::DuplicateCandidateId));
    }

    #[test]
    fn priority_then_latency_then_id_are_deterministic() {
        let required = [2; 32];
        let mut a = candidate("b", Locality::LocalNode, true, required, 4);
        let mut b = candidate("a", Locality::LocalNode, true, required, 4);
        a.priority = 1;
        b.priority = 1;
        let routes = vec![a, b];
        assert_eq!(select_local_first(&routes, required, 10).unwrap().selected_id, "a");
    }
}
