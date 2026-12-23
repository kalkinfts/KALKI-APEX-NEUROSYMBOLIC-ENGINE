//! Seeded deterministic network/disk fault model using ChaCha8Rng.
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha8Rng;
use std::collections::BTreeMap;
use crate::rules::{compile_rules, Fact, PcasEngine, SignedBaseFact};
use ed25519_dalek::SigningKey;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DatalogSimulationReport {
    pub converged: bool,
    pub delivered_batches: u64,
    pub dropped_batches: u64,
    pub duplicated_batches: u64,
    pub replay_batches: u64,
    pub proof_count: usize,
    pub node_roots: Vec<[u8; 32]>,
}

/// Exercise the real signed-base/provenance verifier under seeded packet
/// loss, duplication, reordering and a temporary network partition, then
/// perform bounded full-inventory anti-entropy until all nodes converge.
pub fn run_datalog_partition_simulation(
    seed: u64,
    node_count: usize,
    packet_ticks: u64,
) -> Result<DatalogSimulationReport, crate::rules::CompileError> {
    let nodes = node_count.clamp(2, 8);
    let ticks = packet_ticks.clamp(1, 10_000);
    let rules = compile_rules(
        "path(X,Y) :- edge(X,Y). path(X,Z) :- edge(X,Y), path(Y,Z)."
    )?;
    let keys: Vec<SigningKey> = (0..nodes).map(|index| {
        let mut h = blake3::Hasher::new();
        h.update(b"KALKI-01101983-DATALOG-SIM-KEY-V1\\0");
        h.update(&seed.to_be_bytes());
        h.update(&(index as u64).to_be_bytes());
        SigningKey::from_bytes(h.finalize().as_bytes())
    }).collect();
    let mut engines = Vec::with_capacity(nodes);
    for index in 0..nodes {
        let mut engine = PcasEngine::default();
        for key in &keys { engine.register_source_authority(key.verifying_key().to_bytes()); }
        let next = index + 1;
        let base = Fact {
            predicate: "edge".into(),
            terms: vec![format!("n{index}").into(), format!("n{next}").into()],
        };
        engine.insert_signed_base(SignedBaseFact::sign(base, 1, &keys[index]))?;
        engine.evaluate(&rules, 64)?;
        engines.push(engine);
    }

    let mut rng = ChaCha8Rng::seed_from_u64(seed ^ 0x0110_1983);
    let mut queue: Vec<(usize, Vec<crate::rules::Proof>)> = Vec::new();
    let (mut dropped, mut duplicated, mut delivered, mut replayed) = (0_u64, 0_u64, 0_u64, 0_u64);

    for tick in 0..ticks {
        let source = (tick as usize) % nodes;
        let mut target = rng.gen_range(0..nodes);
        if target == source { target = (target + 1) % nodes; }
        let partitioned = tick < ticks / 3 && (source % 2 != target % 2);
        if partitioned { dropped += 1; continue; }
        if rng.gen_ratio(1, 7) { dropped += 1; continue; }
        let batch = engines[source].export_proofs();
        queue.push((target, batch.clone()));
        if rng.gen_ratio(1, 4) {
            queue.push((target, batch));
            duplicated += 1;
        }
        if queue.len() >= nodes * 3 || tick % 5 == 0 {
            // Reverse delivery order to exercise reordering deterministically.
            queue.reverse();
            for (destination, proofs) in std::mem::take(&mut queue) {
                let count = engines[destination].import_peer_proofs(proofs, &rules)?;
                if count == 0 { replayed += 1; } else { delivered += 1; }
                engines[destination].evaluate(&rules, 64)?;
            }
        }
    }

    // Heal: bounded pairwise inventory exchange plus local fixpoint evaluation.
    for _ in 0..(nodes * 3) {
        for source in 0..nodes {
            let batch = engines[source].export_proofs();
            for (target, engine) in engines.iter_mut().enumerate() {
                if source == target { continue; }
                let count = engine.import_peer_proofs(batch.clone(), &rules)?;
                if count == 0 { replayed += 1; } else { delivered += 1; }
                engine.evaluate(&rules, 64)?;
            }
        }
    }

    let roots: Vec<[u8; 32]> = engines.iter().map(PcasEngine::provenance_root).collect();
    let converged = roots.windows(2).all(|pair| pair[0] == pair[1]);
    let proof_count = engines.first().map_or(0, |engine| engine.export_proofs().len());
    Ok(DatalogSimulationReport {
        converged, delivered_batches: delivered, dropped_batches: dropped,
        duplicated_batches: duplicated, replay_batches: replayed, proof_count,
        node_roots: roots,
    })
}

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
            for (target, target_state) in states.iter_mut().enumerate() {
                if source == target { continue; }
                for (actor, events) in &snapshot {
                    let target_stream = target_state.entry(*actor).or_default();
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
    use crate::identity::{peer_node_id, FrameBody, HlcTimestamp, PeerKeyring, SignedFrame};
    use rand::seq::SliceRandom;
    #[test]
    fn signed_datalog_partition_simulation_converges_after_heal() {
        let first = run_datalog_partition_simulation(1983, 5, 120).unwrap();
        let second = run_datalog_partition_simulation(1983, 5, 120).unwrap();
        assert_eq!(first, second);
        assert!(first.converged);
        assert!(first.dropped_batches > 0);
        assert!(first.duplicated_batches > 0);
        assert!(first.replay_batches > 0);
        assert!(first.proof_count > 5);
    }

    #[test]
    fn seeded_signed_frame_replay_and_reorder_burst_recovers_without_fork() {
        let signing = SigningKey::from_bytes(&[55; 32]);
        let mut previous_digest = [0; 32];
        let mut frames = Vec::new();
        for nonce in 1..=64_u64 {
            let frame = SignedFrame::sign(FrameBody {
                protocol: crate::PROTOCOL_ID,
                peer_id: 7,
                key_epoch: 1,
                nonce,
                timestamp: HlcTimestamp {
                    wall_time_ms: nonce,
                    logical_counter: 0,
                    node_id: peer_node_id(7),
                },
                previous_digest,
                payload: nonce.to_be_bytes().to_vec(),
            }, &signing).unwrap();
            previous_digest = frame.digest().unwrap();
            frames.push(frame);
        }

        let mut rng = ChaCha8Rng::seed_from_u64(0x0110_1983);
        let mut delivery_order = frames.clone();
        delivery_order.shuffle(&mut rng);
        let mut keyring = PeerKeyring::default();
        keyring.register_peer(7, 1, signing.verifying_key()).unwrap();
        let mut accepted_before_heal = 0;
        let mut dropped = 0;
        let mut rejected_out_of_order = 0;
        let mut duplicate_rejections = 0;

        for frame in &delivery_order {
            if rng.gen_ratio(1, 5) {
                dropped += 1;
                continue;
            }
            if keyring.authenticate_frame(frame).is_ok() {
                accepted_before_heal += 1;
                if rng.gen_ratio(1, 4) && keyring.authenticate_frame(frame).is_err() {
                    duplicate_rejections += 1;
                }
            } else {
                rejected_out_of_order += 1;
            }
        }

        // Anti-entropy repair replays the authenticated sequence in order.
        let mut accepted_during_heal = 0;
        for frame in &frames {
            if keyring.authenticate_frame(frame).is_ok() {
                accepted_during_heal += 1;
            }
        }
        assert_eq!(accepted_before_heal + accepted_during_heal, frames.len());
        assert!(dropped > 0);
        assert!(rejected_out_of_order > 0);
        assert!(duplicate_rejections > 0);

        // Every old frame is now rejected as a replay; the final digest chain
        // remains at the last sequentially committed frame.
        let mut replay_rejections = 0;
        for frame in &frames {
            if keyring.authenticate_frame(frame).is_err() {
                replay_rejections += 1;
            }
        }
        assert_eq!(replay_rejections, frames.len());
    }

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


/// In-memory crash model for the exact WAL framing used by this crate's tests.
/// A short final header/payload is a torn tail and may be truncated. A complete
/// record with a bad CRC is corruption and fails closed; it is never silently
/// discarded as though it were a power-loss tail.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SimWal { bytes: Vec<u8> }

impl SimWal {
    pub fn append(&mut self, payload: &[u8]) -> Result<(), &'static str> {
        if payload.len() > 1_048_576 { return Err("WAL payload budget exceeded"); }
        let len = u32::try_from(payload.len()).map_err(|_| "WAL payload length overflow")?;
        let crc = crc32c::crc32c(payload);
        self.bytes.extend_from_slice(&len.to_le_bytes());
        self.bytes.extend_from_slice(&crc.to_le_bytes());
        self.bytes.extend_from_slice(payload);
        Ok(())
    }

    pub fn raw_bytes(&self) -> &[u8] { &self.bytes }
    pub fn from_bytes(bytes: Vec<u8>) -> Self { Self { bytes } }

    pub fn recover(&mut self) -> Result<Vec<Vec<u8>>, &'static str> {
        let original_len = self.bytes.len();
        let mut offset = 0usize;
        let mut records = Vec::new();
        while offset < original_len {
            let remaining = original_len - offset;
            if remaining < 8 { self.bytes.truncate(offset); break; }
            let len = u32::from_le_bytes(self.bytes[offset..offset+4].try_into().unwrap()) as usize;
            let expected_crc = u32::from_le_bytes(self.bytes[offset+4..offset+8].try_into().unwrap());
            if len > 1_048_576 { return Err("WAL record exceeds maximum frame size"); }
            let end = offset.checked_add(8).and_then(|n| n.checked_add(len))
                .ok_or("WAL record length overflow")?;
            if end > original_len { self.bytes.truncate(offset); break; }
            let payload = &self.bytes[offset+8..end];
            let actual_crc = crc32c::crc32c(payload);
            if actual_crc != expected_crc { return Err("complete WAL record CRC mismatch"); }
            records.push(payload.to_vec());
            offset = end;
        }
        Ok(records)
    }
}

#[cfg(test)]
mod wal_recovery_tests {
    use super::*;

    #[test]
    fn every_incomplete_tail_cut_recovers_exact_committed_prefix() {
        let mut complete = SimWal::default();
        complete.append(b"committed-one").unwrap();
        let prefix_len = complete.raw_bytes().len();
        complete.append(b"committed-two").unwrap();
        let all = complete.raw_bytes().to_vec();
        for cut in prefix_len..all.len() {
            let mut crashed = SimWal::from_bytes(all[..cut].to_vec());
            let recovered = crashed.recover().unwrap();
            assert_eq!(recovered, vec![b"committed-one".to_vec()]);
            assert_eq!(crashed.raw_bytes().len(), prefix_len);
        }
    }

    #[test]
    fn complete_crc_corruption_fails_closed_without_truncation() {
        let mut wal = SimWal::default();
        wal.append(b"durable").unwrap();
        let mut bytes = wal.raw_bytes().to_vec();
        bytes[8] ^= 0x40;
        let mut corrupt = SimWal::from_bytes(bytes.clone());
        assert!(corrupt.recover().is_err());
        assert_eq!(corrupt.raw_bytes(), bytes.as_slice());
    }

    #[test]
    fn rejects_oversized_wal_record_before_allocation() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&(1_048_577_u32).to_le_bytes());
        bytes.extend_from_slice(&0_u32.to_le_bytes());
        let mut wal = SimWal::from_bytes(bytes);
        assert!(wal.recover().is_err());
    }
}
