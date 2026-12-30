use anyhow::{Context, Result};
use redb::{Database, ReadableTable, TableDefinition};
use std::path::Path;
use serde::{Deserialize, Serialize};

const NODES: TableDefinition<u64, &[u8; 32]> = TableDefinition::new("kalki_mmr_nodes_v1");
const META: TableDefinition<&[u8; 1], &[u8]> = TableDefinition::new("kalki_mmr_meta_v1");
const META_KEY: [u8; 1] = [0];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MmrPeak {
    pub height: u8,
    pub position: u64,
    pub hash: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MmrProof {
    pub leaf_index: u64,
    pub leaf_hash: [u8; 32],
    pub mountain_height: u8,
    pub mountain_index: usize,
    pub siblings: Vec<[u8; 32]>,
    pub peaks: Vec<MmrPeak>,
}

impl MmrProof {
    pub fn verify(&self, expected_root: &[u8; 32]) -> bool {
        let Some(total_leaves) = validate_peaks(&self.peaks) else { return false; };
        if self.leaf_index >= total_leaves
            || self.siblings.len() != self.mountain_height as usize
            || self.mountain_index >= self.peaks.len()
        {
            return false;
        }
        let peak = &self.peaks[self.mountain_index];
        if peak.height != self.mountain_height {
            return false;
        }
        let mut current = self.leaf_hash;
        let local_index = match mountain_leaf_start(&self.peaks, self.mountain_index) {
            Some(start) if self.leaf_index >= start => self.leaf_index - start,
            _ => return false,
        };
        let mountain_width = match 1u64.checked_shl(self.mountain_height as u32) {
            Some(width) => width,
            None => return false,
        };
        if local_index >= mountain_width {
            return false;
        }
        for (level, sibling) in self.siblings.iter().enumerate() {
            current = if (local_index >> level) & 1 == 0 {
                parent_hash(level as u8, &current, sibling)
            } else {
                parent_hash(level as u8, sibling, &current)
            };
        }
        let mut peaks = self.peaks.clone();
        peaks[self.mountain_index].hash = current;
        bag_peaks(&peaks) == *expected_root
    }

    pub fn verify_value(&self, value: &[u8], expected_root: &[u8; 32]) -> bool {
        self.leaf_hash == hash_leaf(value) && self.verify(expected_root)
    }
}

pub struct MerkleMountainRange {
    db: Database,
}

impl MerkleMountainRange {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let db = Database::create(path).context("opening MMR database")?;
        let tx = db.begin_write()?;
        {
            let _ = tx.open_table(NODES)?;
            let mut meta = tx.open_table(META)?;
            if meta.get(&META_KEY)?.is_none() {
                meta.insert(&META_KEY, encode_meta(0, &[]).as_slice())?;
            }
        }
        tx.commit()?;
        Ok(Self { db })
    }

    pub fn len(&self) -> Result<u64> {
        Ok(self.read_meta()?.0)
    }

    pub fn is_empty(&self) -> Result<bool> {
        Ok(self.len()? == 0)
    }

    pub fn root(&self) -> Result<[u8; 32]> {
        let (_, peaks) = self.read_meta()?;
        Ok(bag_peaks(&peaks))
    }

    /// Append one value. The leaf, all newly merged parents, and metadata commit atomically.
    pub fn append(&self, value: &[u8]) -> Result<([u8; 32], u64)> {
        let tx = self.db.begin_write()?;
        let (index, root);
        {
            let mut nodes = tx.open_table(NODES)?;
            let mut meta_table = tx.open_table(META)?;
            let (count, mut peaks) = {
                let raw = meta_table.get(&META_KEY)?.context("MMR metadata missing")?;
                decode_meta(raw.value())?
            };
            anyhow::ensure!(count < u64::MAX / 2, "MMR leaf count exhausted");
            let leaf_position = mmr_size(count)?;
            let mut current = hash_leaf(value);
            nodes.insert(leaf_position, &current)?;
            let mut current_position = leaf_position;
            let mut current_height = 0u8;

            while peaks.last().is_some_and(|peak| peak.height == current_height) {
                let left = peaks.pop().context("MMR peak underflow")?;
                current_height = current_height.checked_add(1).context("MMR height overflow")?;
                current_position = current_position.checked_add(1).context("MMR position overflow")?;
                current = parent_hash(current_height - 1, &left.hash, &current);
                nodes.insert(current_position, &current)?;
            }
            peaks.push(MmrPeak { height: current_height, position: current_position, hash: current });
            let next_count = count.checked_add(1).context("MMR leaf count overflow")?;
            meta_table.insert(&META_KEY, encode_meta(next_count, &peaks).as_slice())?;
            index = count;
            root = bag_peaks(&peaks);
        }
        tx.commit()?;
        Ok((root, index))
    }

    pub fn prove(&self, leaf_index: u64) -> Result<MmrProof> {
        let tx = self.db.begin_read()?;
        let nodes = tx.open_table(NODES)?;
        let meta = tx.open_table(META)?;
        let raw = meta.get(&META_KEY)?.context("MMR metadata missing")?;
        let (count, peaks) = decode_meta(raw.value())?;
        anyhow::ensure!(leaf_index < count, "MMR leaf index out of range");

        let (mountain_index, start_leaf, height, start_position) =
            locate_mountain(count, leaf_index).context("MMR mountain not found")?;
        let leaf_position = start_position
            .checked_add(postorder_prefix_nodes(leaf_index - start_leaf)?)
            .context("MMR leaf position overflow")?;
        let leaf = nodes.get(leaf_position)?.context("MMR leaf node missing")?;
        let leaf_hash = *leaf.value();
        let local_index = leaf_index - start_leaf;
        let mut siblings = Vec::with_capacity(height as usize);

        for level in 0..height {
            let width = 1u64.checked_shl(level as u32).context("MMR subtree width overflow")?;
            let block_start = ((local_index / width) ^ 1)
                .checked_mul(width).context("MMR sibling index overflow")?;
            let local_position = postorder_prefix_nodes(block_start)?
                .checked_add((1u64 << (level as u32 + 1)) - 2)
                .context("MMR sibling position overflow")?;
            let sibling_position = start_position
                .checked_add(local_position).context("MMR sibling position overflow")?;
            let sibling = nodes.get(sibling_position)?.context("MMR sibling node missing")?;
            siblings.push(*sibling.value());
        }

        Ok(MmrProof {
            leaf_index,
            leaf_hash,
            mountain_height: height,
            mountain_index,
            siblings,
            peaks,
        })
    }

    fn read_meta(&self) -> Result<(u64, Vec<MmrPeak>)> {
        let tx = self.db.begin_read()?;
        let table = tx.open_table(META)?;
        let raw = table.get(&META_KEY)?.context("MMR metadata missing")?;
        decode_meta(raw.value())
    }
}

fn mmr_size(leaves: u64) -> Result<u64> {
    leaves.checked_mul(2)
        .and_then(|n| n.checked_sub(leaves.count_ones() as u64))
        .context("MMR size overflow")
}

fn postorder_prefix_nodes(leaves: u64) -> Result<u64> {
    mmr_size(leaves)
}

fn locate_mountain(count: u64, target: u64) -> Option<(usize, u64, u8, u64)> {
    let mut start_leaf = 0u64;
    let mut index = 0usize;
    for height in (0..64).rev() {
        let width = 1u64 << height;
        if count & width != 0 {
            if target >= start_leaf && target < start_leaf + width {
                return Some((index, start_leaf, height as u8, mmr_size(start_leaf).ok()?));
            }
            start_leaf += width;
            index += 1;
        }
    }
    None
}

fn mountain_leaf_start(peaks: &[MmrPeak], target_index: usize) -> Option<u64> {
    let mut start = 0u64;
    for (index, peak) in peaks.iter().enumerate() {
        if index == target_index { return Some(start); }
        start = start.checked_add(1u64.checked_shl(peak.height as u32)?)?;
    }
    None
}

fn hash_leaf(value: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"KALKI_MMR_LEAF_V1");
    h.update(&(value.len() as u64).to_be_bytes());
    h.update(value);
    *h.finalize().as_bytes()
}

fn parent_hash(child_height: u8, left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"KALKI_MMR_PARENT_V1");
    h.update(&[child_height]);
    h.update(left);
    h.update(right);
    *h.finalize().as_bytes()
}

fn bag_peaks(peaks: &[MmrPeak]) -> [u8; 32] {
    if peaks.is_empty() {
        return *blake3::hash(b"KALKI_MMR_EMPTY_V2").as_bytes();
    }
    let leaf_count = peaks.iter().fold(0u64, |count, peak| {
        count.saturating_add(1u64.checked_shl(peak.height as u32).unwrap_or(u64::MAX))
    });
    let mut h = blake3::Hasher::new();
    h.update(b"KALKI_MMR_BAG_V2");
    h.update(&leaf_count.to_be_bytes());
    for peak in peaks {
        h.update(&[peak.height]);
        h.update(&peak.position.to_be_bytes());
        h.update(&peak.hash);
    }
    *h.finalize().as_bytes()
}

fn validate_peaks(peaks: &[MmrPeak]) -> Option<u64> {
    if peaks.len() > 64 { return None; }
    let mut start_leaf = 0u64;
    let mut previous_height = None;
    for peak in peaks {
        if previous_height.is_some_and(|height| height <= peak.height) { return None; }
        let width = 1u64.checked_shl(peak.height as u32)?;
        let end_leaf = start_leaf.checked_add(width)?;
        let expected_position = mmr_size(end_leaf).ok()?.checked_sub(1)?;
        if peak.position != expected_position { return None; }
        start_leaf = end_leaf;
        previous_height = Some(peak.height);
    }
    Some(start_leaf)
}

fn encode_meta(count: u64, peaks: &[MmrPeak]) -> Vec<u8> {
    let mut out = Vec::with_capacity(9 + peaks.len() * 41);
    out.extend_from_slice(&count.to_be_bytes());
    out.push(peaks.len() as u8);
    for peak in peaks {
        out.push(peak.height);
        out.extend_from_slice(&peak.position.to_be_bytes());
        out.extend_from_slice(&peak.hash);
    }
    out
}

fn decode_meta(raw: &[u8]) -> Result<(u64, Vec<MmrPeak>)> {
    anyhow::ensure!(raw.len() >= 9, "MMR metadata truncated");
    let count = u64::from_be_bytes(raw[..8].try_into()?);
    let peak_count = raw[8] as usize;
    anyhow::ensure!(raw.len() == 9 + peak_count * 41, "MMR metadata length mismatch");
    let mut peaks = Vec::with_capacity(peak_count);
    let mut offset = 9;
    for _ in 0..peak_count {
        let height = raw[offset];
        let position = u64::from_be_bytes(raw[offset + 1..offset + 9].try_into()?);
        let hash = raw[offset + 9..offset + 41].try_into()?;
        peaks.push(MmrPeak { height, position, hash });
        offset += 41;
    }
    anyhow::ensure!(peaks.len() == count.count_ones() as usize, "MMR peak count invariant failed");
    let mut start_leaf = 0u64;
    let mut previous_height = None;
    for peak in &peaks {
        anyhow::ensure!(
            previous_height.is_none_or(|height| height > peak.height),
            "MMR peak heights are not strictly descending"
        );
        let width = 1u64.checked_shl(peak.height as u32).context("MMR peak width overflow")?;
        let end_leaf = start_leaf.checked_add(width).context("MMR peak leaf range overflow")?;
        let expected_position = mmr_size(end_leaf)?.checked_sub(1).context("MMR peak position underflow")?;
        anyhow::ensure!(peak.position == expected_position, "MMR peak position invariant failed");
        start_leaf = end_leaf;
        previous_height = Some(peak.height);
    }
    anyhow::ensure!(start_leaf == count, "MMR peak widths do not equal leaf count");
    Ok((count, peaks))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn append_prove_and_tamper() {
        let dir = tempfile::tempdir().unwrap();
        let mmr = MerkleMountainRange::open(dir.path().join("mmr.redb")).unwrap();
        let values: Vec<Vec<u8>> = (0..19).map(|i| format!("commercial-event-{i}").into_bytes()).collect();
        for value in &values { mmr.append(value).unwrap(); }
        let root = mmr.root().unwrap();
        for (index, value) in values.iter().enumerate() {
            let proof = mmr.prove(index as u64).unwrap();
            assert!(proof.verify_value(value, &root), "proof failed for leaf {index}");
            assert!(!proof.verify_value(b"tampered", &root));
            let mut changed_position = proof.clone();
            changed_position.peaks[0].position = changed_position.peaks[0].position.saturating_add(1);
            assert!(!changed_position.verify(&root));
            let mut changed_shape = proof.clone();
            changed_shape.peaks[0].height ^= 1;
            assert!(!changed_shape.verify(&root));
        }
        assert!(mmr.prove(19).is_err());
    }

    #[test]
    fn append_is_durable_and_root_changes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mmr.redb");
        let root;
        {
            let mmr = MerkleMountainRange::open(&path).unwrap();
            assert!(mmr.is_empty().unwrap());
            mmr.append(b"first").unwrap();
            root = mmr.append(b"second").unwrap().0;
        }
        let reopened = MerkleMountainRange::open(&path).unwrap();
        assert_eq!(reopened.len().unwrap(), 2);
        assert_eq!(reopened.root().unwrap(), root);
        assert!(reopened.prove(0).unwrap().verify_value(b"first", &root));
    }
}
