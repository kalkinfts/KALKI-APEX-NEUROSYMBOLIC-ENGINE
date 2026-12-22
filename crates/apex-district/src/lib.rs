//! Deterministic CPU reference for graph districting and event-triggered sync gates.
//!
//! This is a reproducible baseline, not a spectral eigensolver or a convergence proof.
//! Partitioning uses deterministic degree ordering and balanced greedy assignment.
//! The Lyapunov check is a heuristic alarm whose assumptions must be validated separately.

use std::cmp::Reverse;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Edge {
    pub left: usize,
    pub right: usize,
    pub weight: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DistrictError {
    EmptyGraph,
    InvalidDistrictCount,
    EndpointOutOfRange,
    SelfLoop,
    WeightOverflow,
    ArithmeticOverflow,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Partition {
    /// District index for each vertex, in original vertex order.
    pub assignment: Vec<usize>,
    pub district_loads: Vec<usize>,
    pub cut_weight: u128,
    pub total_edge_weight: u128,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WeightedGraph {
    node_count: usize,
    edges: Vec<Edge>,
}

impl WeightedGraph {
    pub fn new(node_count: usize, edges: Vec<Edge>) -> Result<Self, DistrictError> {
        if node_count == 0 {
            return Err(DistrictError::EmptyGraph);
        }
        for edge in &edges {
            if edge.left >= node_count || edge.right >= node_count {
                return Err(DistrictError::EndpointOutOfRange);
            }
            if edge.left == edge.right {
                return Err(DistrictError::SelfLoop);
            }
        }
        Ok(Self { node_count, edges })
    }

    /// Deterministic balanced greedy partitioning.
    ///
    /// Vertices are seeded by descending weighted degree, then assigned by
    /// descending degree. Each next vertex goes to the least-loaded district;
    /// ties prefer the district with the greatest already-assigned edge weight.
    /// This provides a portable baseline, not a globally optimal normalized cut.
    pub fn partition(&self, district_count: usize) -> Result<Partition, DistrictError> {
        if district_count == 0 || district_count > self.node_count {
            return Err(DistrictError::InvalidDistrictCount);
        }

        let mut adjacency = vec![Vec::<(usize, u64)>::new(); self.node_count];
        let mut degree = vec![0_u128; self.node_count];
        let mut total_edge_weight = 0_u128;
        for edge in &self.edges {
            adjacency[edge.left].push((edge.right, edge.weight));
            adjacency[edge.right].push((edge.left, edge.weight));
            degree[edge.left] = degree[edge.left]
                .checked_add(u128::from(edge.weight))
                .ok_or(DistrictError::WeightOverflow)?;
            degree[edge.right] = degree[edge.right]
                .checked_add(u128::from(edge.weight))
                .ok_or(DistrictError::WeightOverflow)?;
            total_edge_weight = total_edge_weight
                .checked_add(u128::from(edge.weight))
                .ok_or(DistrictError::WeightOverflow)?;
        }

        let mut order: Vec<usize> = (0..self.node_count).collect();
        order.sort_by_key(|&node| (Reverse(degree[node]), node));

        let mut assignment = vec![usize::MAX; self.node_count];
        let mut district_loads = vec![0_usize; district_count];

        // Seed every district with one high-degree vertex to avoid empty districts.
        for (district, &node) in order.iter().take(district_count).enumerate() {
            assignment[node] = district;
            district_loads[district] = 1;
        }

        for &node in order.iter().skip(district_count) {
            let mut affinity = vec![0_u128; district_count];
            for &(neighbor, weight) in &adjacency[node] {
                let assigned = assignment[neighbor];
                if assigned != usize::MAX {
                    affinity[assigned] = affinity[assigned]
                        .checked_add(u128::from(weight))
                        .ok_or(DistrictError::WeightOverflow)?;
                }
            }

            let mut selected = 0;
            for candidate in 1..district_count {
                let candidate_key = (
                    district_loads[candidate],
                    Reverse(affinity[candidate]),
                    candidate,
                );
                let selected_key = (
                    district_loads[selected],
                    Reverse(affinity[selected]),
                    selected,
                );
                if candidate_key < selected_key {
                    selected = candidate;
                }
            }
            assignment[node] = selected;
            district_loads[selected] += 1;
        }

        let mut cut_weight = 0_u128;
        for edge in &self.edges {
            if assignment[edge.left] != assignment[edge.right] {
                cut_weight = cut_weight
                    .checked_add(u128::from(edge.weight))
                    .ok_or(DistrictError::WeightOverflow)?;
            }
        }

        Ok(Partition {
            assignment,
            district_loads,
            cut_weight,
            total_edge_weight,
        })
    }
}

/// Evaluates a deterministic event-triggered synchronization alarm.
///
/// alpha_q16 is a non-negative Q16.16 coefficient. delta_v and grad_norm_sq
/// must use the same documented energy units. This function does not prove
/// convergence; it only implements the configured threshold policy.
pub fn should_sync(
    delta_v: i128,
    grad_norm_sq: u128,
    alpha_q16: u64,
    measured_flux: u64,
    spectral_threshold: u64,
) -> Result<bool, DistrictError> {
    if measured_flux > spectral_threshold {
        return Ok(true);
    }
    let scaled = grad_norm_sq
        .checked_mul(u128::from(alpha_q16))
        .ok_or(DistrictError::ArithmeticOverflow)?
        >> 16;
    let bound = i128::try_from(scaled).map_err(|_| DistrictError::ArithmeticOverflow)?;
    Ok(delta_v > -bound)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_graph() -> WeightedGraph {
        WeightedGraph::new(
            6,
            vec![
                Edge {
                    left: 0,
                    right: 1,
                    weight: 9,
                },
                Edge {
                    left: 1,
                    right: 2,
                    weight: 8,
                },
                Edge {
                    left: 0,
                    right: 2,
                    weight: 7,
                },
                Edge {
                    left: 3,
                    right: 4,
                    weight: 9,
                },
                Edge {
                    left: 4,
                    right: 5,
                    weight: 8,
                },
                Edge {
                    left: 3,
                    right: 5,
                    weight: 7,
                },
                Edge {
                    left: 2,
                    right: 3,
                    weight: 1,
                },
            ],
        )
        .unwrap()
    }

    #[test]
    fn partition_is_deterministic_and_covers_every_vertex() {
        let graph = sample_graph();
        let first = graph.partition(2).unwrap();
        let second = graph.partition(2).unwrap();
        assert_eq!(first, second);
        assert_eq!(first.assignment.len(), 6);
        assert!(first.assignment.iter().all(|district| *district < 2));
    }

    #[test]
    fn partition_is_balanced_and_reports_cut() {
        let result = sample_graph().partition(2).unwrap();
        assert_eq!(result.district_loads.iter().sum::<usize>(), 6);
        assert!(result.district_loads.iter().all(|load| *load == 3));
        assert!(result.cut_weight <= result.total_edge_weight);
    }

    #[test]
    fn invalid_graphs_and_district_counts_are_rejected() {
        assert_eq!(
            WeightedGraph::new(0, vec![]),
            Err(DistrictError::EmptyGraph)
        );
        assert_eq!(
            WeightedGraph::new(
                2,
                vec![Edge {
                    left: 0,
                    right: 2,
                    weight: 1
                }]
            ),
            Err(DistrictError::EndpointOutOfRange)
        );
        assert_eq!(
            WeightedGraph::new(
                2,
                vec![Edge {
                    left: 1,
                    right: 1,
                    weight: 1
                }]
            ),
            Err(DistrictError::SelfLoop)
        );
        assert_eq!(
            sample_graph().partition(0),
            Err(DistrictError::InvalidDistrictCount)
        );
        assert_eq!(
            sample_graph().partition(7),
            Err(DistrictError::InvalidDistrictCount)
        );
    }

    #[test]
    fn sync_gate_triggers_on_flux_or_lyapunov_threshold() {
        assert_eq!(should_sync(-10, 100, 6554, 1, 10), Ok(false));
        assert_eq!(should_sync(0, 100, 6554, 1, 10), Ok(true));
        assert_eq!(should_sync(-100, 1, 6554, 11, 10), Ok(true));
    }

    #[test]
    fn sync_gate_rejects_overflowing_threshold_math() {
        assert_eq!(
            should_sync(0, u128::MAX, u64::MAX, 0, 10),
            Err(DistrictError::ArithmeticOverflow)
        );
    }
}
