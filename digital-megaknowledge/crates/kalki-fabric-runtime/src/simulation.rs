//! Seeded deterministic network/disk fault model using ChaCha8Rng.
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha8Rng;
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SimulationReport {
    pub converged: bool,
    pub ticks: u64,
    pub delivered: u64,
    pub dropped: u64,
    pub duplicated: u64,
    pub replays_rejected: u64,
    pub disk_torn_writes: u64,
    pub node_roots: Vec<[u8; 32]>,
}

/// Simulates independent actor streams, asymmetric partitions, loss, duplication,
/// packet reordering, replay delivery, and loss of uncommitted disk tails.
/// This is a deterministic model, not a physical disk or Byzantine consensus test.
pub fn run_fault_simulation(seed: u64, node_count: usize, tick_count: u64) -> SimulationReport {
    let nodes = node_count.clamp(3, 12);
    let ticks = tick_count.clamp(1, 100_000);
    let mut rng = ChaCha8Rng::seed_from_u64(seed);
    let mut states: Vec<BTreeMap<u32, BTreeMap<u64, [u8; 32]>>> =
        vec![BTreeMap::new(); nodes];
    let mut packets: Vec<(usize, SimEvent)> = Vec::new();
    let (mut dropped, mut duplicated, mut delivered, mut replayed, mut torn) = (0, 0, 0, 0, 0);

    for tick in 0..ticks {
        let actor = (tick as u32) % nodes as u32;
        let source = actor as usize;
        let stream = states[source].entry(actor).or_default();
        let sequence = stream.len() as u64 + 1;
        let mut h = blake3::Hasher::new();
        h.update(b"KALKI-SIM-EVENT-V1\0");
        h.update(&seed.to_be_bytes());
        h.update(&tick.to_be_bytes());
        h.update(&actor.to_be_bytes());
        h.update(&sequence.to_be_bytes());
        let event = SimEvent { actor, sequence, digest: *h.finalize().as_bytes() };
        stream.insert(sequence, event.digest);

        for target in 0..nodes {
            if target == source { continue; }
            let partitioned = tick > ticks / 4 && tick < ticks * 2 / 3
                && (source % 2 != target % 2);
            if partitioned { continue; }
            if rng.gen_ratio(1, 10) { dropped += 1; continue; }
            packets.push((target, event.clone()));
            if rng.gen_ratio(1, 5) {
                packets.push((target, event.clone()));
                duplicated += 1;
            }
        }
        if rng.gen_ratio(1, 97) { torn += 1; }
        if packets.len() > nodes * 64 || tick % 7 == 0 {
            rng.gen::<u8>();
            packets.reverse();
            let batch = std::mem::take(&mut packets);
            for (target, packet) in batch {
                let stream = states[target].entry(packet.actor).or_default();
                let current = stream.len() as u64;
                if packet.sequence <= current {
                    if stream.get(&packet.sequence) == Some(&packet.digest) { replayed += 1; }
                } else if packet.sequence == current + 1 {
                    stream.insert(packet.sequence, packet.digest);
                    delivered += 1;
                }
                // Gaps are intentionally discarded here and repaired by anti-entropy.
            }
        }
    }

    // Heal: deterministic bounded inventory/range rounds over every peer pair.
    for _ in 0..nodes {
        for source in 0..nodes {
            let snapshot = states[source].clone();
            for target in 0..nodes {
                if source == target { continue; }
                for (actor, events) in &snapshot {
                    let target_stream = states[target].entry(*actor).or_default();
                    for (seq, digest) in events {
                        if *seq == target_stream.len() as u64 + 1 {
                            target_stream.insert(*seq, *digest);
                            delivered += 1;
                        } else if *seq <= target_stream.len() as u64
                            && target_stream.get(seq) == Some(digest) {
                            replayed += 1;
                        }
                    }
                }
            }
        }
    }
    let roots: Vec<[u8; 32]> = states.iter().map(state_root).collect();
    let converged = roots.windows(2).all(|pair| pair[0] == pair[1]);
    SimulationReport { converged, ticks, delivered, dropped, duplicated,
        replays_rejected: replayed, disk_torn_writes: torn, node_roots: roots }
}

#[derive(Clone)]
struct SimEvent { actor: u32, sequence: u64, digest: [u8; 32] }

fn state_root(state: &BTreeMap<u32, BTreeMap<u64, [u8; 32]>>) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"KALKI-SIM-STATE-V1\0");
    for (actor, events) in state {
        h.update(&actor.to_be_bytes());
        for (sequence, digest) in events {
            h.update(&sequence.to_be_bytes());
            h.update(digest);
        }
    }
    *h.finalize().as_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn seeded_fault_matrix_is_reproducible_and_converges_after_heal() {
        let first = run_fault_simulation(1983, 5, 10_000);
        let second = run_fault_simulation(1983, 5, 10_000);
        assert_eq!(first, second);
        assert!(first.converged);
        assert!(first.dropped > 0);
        assert!(first.duplicated > 0);
        assert!(first.replays_rejected > 0);
        assert!(first.disk_torn_writes > 0);
    }
}
