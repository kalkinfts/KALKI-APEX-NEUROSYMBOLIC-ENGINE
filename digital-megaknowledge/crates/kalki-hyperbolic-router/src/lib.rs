//! Greedy routing over a supplied Poincare-disk embedding.
//!
//! This crate implements local geodesic next-hop selection. It does not
//! discover peers, compute embeddings, run Ricci flow, or guarantee O(log N)
//! paths for arbitrary topologies. Such bounds require a graph-generation
//! model and embedding-quality assumptions that must be measured separately.

pub mod fallback;

use std::collections::{BTreeSet, HashMap, HashSet};

const DISK_EPSILON: f64 = 1.0e-12;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DiskPoint {
    pub x: f64,
    pub y: f64,
}

impl DiskPoint {
    pub fn new(x: f64, y: f64) -> Result<Self, RouteError> {
        let point = Self { x, y };
        if !point.is_valid() {
            return Err(RouteError::InvalidEmbedding);
        }
        Ok(point)
    }

    fn norm_squared(self) -> f64 {
        self.x.mul_add(self.x, self.y * self.y)
    }

    fn is_valid(self) -> bool {
        self.x.is_finite()
            && self.y.is_finite()
            && self.norm_squared() < 1.0 - DISK_EPSILON
    }

    /// Poincare-disk geodesic distance:
    /// acosh(1 + 2 |u-v|^2 / ((1-|u|^2)(1-|v|^2))).
    pub fn distance(self, other: Self) -> Result<f64, RouteError> {
        if !self.is_valid() || !other.is_valid() {
            return Err(RouteError::InvalidEmbedding);
        }
        let dx = self.x - other.x;
        let dy = self.y - other.y;
        let euclidean_sq = dx.mul_add(dx, dy * dy);
        let denominator = (1.0 - self.norm_squared()) * (1.0 - other.norm_squared());
        if !denominator.is_finite() || denominator <= 0.0 {
            return Err(RouteError::NumericalFailure);
        }
        let argument = 1.0 + 2.0 * euclidean_sq / denominator;
        let distance = argument.acosh();
        if !distance.is_finite() {
            return Err(RouteError::NumericalFailure);
        }
        Ok(distance)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteError {
    InvalidNodeId,
    InvalidEmbedding,
    NumericalFailure,
    UnknownNode,
    NoProgress,
    HopLimitExceeded,
    DuplicateNode,
}

#[derive(Debug, Clone)]
struct Node {
    point: DiskPoint,
    neighbors: BTreeSet<String>,
}

#[derive(Debug, Default, Clone)]
pub struct HyperbolicTopology {
    nodes: HashMap<String, Node>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Route {
    pub nodes: Vec<String>,
    pub geodesic_distances: Vec<f64>,
}

impl HyperbolicTopology {
    pub fn insert_node(
        &mut self,
        id: impl Into<String>,
        point: DiskPoint,
    ) -> Result<(), RouteError> {
        let id = id.into();
        if id.is_empty() || id.len() > 128 {
            return Err(RouteError::InvalidNodeId);
        }
        if !point.is_valid() {
            return Err(RouteError::InvalidEmbedding);
        }
        if self.nodes.contains_key(&id) {
            return Err(RouteError::DuplicateNode);
        }
        self.nodes.insert(id, Node { point, neighbors: BTreeSet::new() });
        Ok(())
    }

    pub fn connect(&mut self, left: &str, right: &str) -> Result<(), RouteError> {
        if left == right {
            return Err(RouteError::InvalidNodeId);
        }
        if !self.nodes.contains_key(left) || !self.nodes.contains_key(right) {
            return Err(RouteError::UnknownNode);
        }
        self.nodes.get_mut(left).ok_or(RouteError::UnknownNode)?
            .neighbors.insert(right.to_owned());
        self.nodes.get_mut(right).ok_or(RouteError::UnknownNode)?
            .neighbors.insert(left.to_owned());
        Ok(())
    }

    pub fn route(
        &self,
        source: &str,
        destination: &str,
        max_hops: usize,
    ) -> Result<Route, RouteError> {
        let target = self.nodes.get(destination).ok_or(RouteError::UnknownNode)?.point;
        let mut current = source.to_owned();
        let mut visited = HashSet::new();
        let mut nodes = vec![current.clone()];
        let mut distances = vec![
            self.nodes.get(source).ok_or(RouteError::UnknownNode)?.point.distance(target)?
        ];

        if source == destination {
            return Ok(Route { nodes, geodesic_distances: distances });
        }

        for _ in 0..max_hops {
            if !visited.insert(current.clone()) {
                return Err(RouteError::NoProgress);
            }
            let current_node = self.nodes.get(&current).ok_or(RouteError::UnknownNode)?;
            let current_distance = current_node.point.distance(target)?;
            let mut best: Option<(String, f64)> = None;

            for neighbor_id in &current_node.neighbors {
                if visited.contains(neighbor_id) {
                    continue;
                }
                let neighbor = self.nodes.get(neighbor_id).ok_or(RouteError::UnknownNode)?;
                let distance = neighbor.point.distance(target)?;
                if distance + 1.0e-12 < current_distance
                    && best.as_ref().is_none_or(|(_, best_distance)| distance < *best_distance)
                {
                    best = Some((neighbor_id.clone(), distance));
                }
            }

            let (next, next_distance) = best.ok_or(RouteError::NoProgress)?;
            current = next;
            nodes.push(current.clone());
            distances.push(next_distance);
            if current == destination {
                return Ok(Route { nodes, geodesic_distances: distances });
            }
        }
        Err(RouteError::HopLimitExceeded)
    }

    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    pub fn degree(&self, node: &str) -> Result<usize, RouteError> {
        Ok(self.nodes.get(node).ok_or(RouteError::UnknownNode)?.neighbors.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hyperbolic_distance_is_symmetric_and_zero_on_identity() {
        let a = DiskPoint::new(0.1, 0.2).unwrap();
        let b = DiskPoint::new(-0.3, 0.1).unwrap();
        assert_eq!(a.distance(a).unwrap(), 0.0);
        assert!((a.distance(b).unwrap() - b.distance(a).unwrap()).abs() < 1.0e-12);
    }

    #[test]
    fn rejects_non_finite_and_outside_disk_coordinates() {
        assert_eq!(DiskPoint::new(f64::NAN, 0.0), Err(RouteError::InvalidEmbedding));
        assert_eq!(DiskPoint::new(1.0, 0.0), Err(RouteError::InvalidEmbedding));
        assert_eq!(DiskPoint::new(f64::INFINITY, 0.0), Err(RouteError::InvalidEmbedding));
    }

    #[test]
    fn greedy_route_makes_strict_geodesic_progress() {
        let mut topology = HyperbolicTopology::default();
        topology.insert_node("a", DiskPoint::new(-0.6, 0.0).unwrap()).unwrap();
        topology.insert_node("b", DiskPoint::new(-0.2, 0.0).unwrap()).unwrap();
        topology.insert_node("c", DiskPoint::new(0.2, 0.0).unwrap()).unwrap();
        topology.insert_node("d", DiskPoint::new(0.6, 0.0).unwrap()).unwrap();
        topology.connect("a", "b").unwrap();
        topology.connect("b", "c").unwrap();
        topology.connect("c", "d").unwrap();

        let route = topology.route("a", "d", 3).unwrap();
        assert_eq!(route.nodes, vec!["a", "b", "c", "d"]);
        assert!(route.geodesic_distances.windows(2).all(|w| w[1] < w[0]));
    }

    #[test]
    fn returns_no_progress_at_a_greedy_local_minimum() {
        let mut topology = HyperbolicTopology::default();
        topology.insert_node("source", DiskPoint::new(-0.2, 0.0).unwrap()).unwrap();
        topology.insert_node("target", DiskPoint::new(0.8, 0.0).unwrap()).unwrap();
        topology.insert_node("detour", DiskPoint::new(-0.8, 0.0).unwrap()).unwrap();
        topology.connect("source", "detour").unwrap();
        assert_eq!(topology.route("source", "target", 10), Err(RouteError::NoProgress));
    }

    #[test]
    fn enforces_hop_limit() {
        let mut topology = HyperbolicTopology::default();
        topology.insert_node("a", DiskPoint::new(-0.6, 0.0).unwrap()).unwrap();
        topology.insert_node("b", DiskPoint::new(-0.2, 0.0).unwrap()).unwrap();
        topology.insert_node("c", DiskPoint::new(0.2, 0.0).unwrap()).unwrap();
        topology.connect("a", "b").unwrap();
        topology.connect("b", "c").unwrap();
        assert_eq!(topology.route("a", "c", 1), Err(RouteError::HopLimitExceeded));
    }
}
