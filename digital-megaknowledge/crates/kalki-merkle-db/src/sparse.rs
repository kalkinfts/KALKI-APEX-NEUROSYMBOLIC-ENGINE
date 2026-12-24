use anyhow::{Context, Result};
use redb::{Database, ReadableTable, TableDefinition};
use std::path::Path;

/// A 256-level sparse Merkle map with domain-separated leaf, branch and empty hashes.
/// All leaf and path-node mutations plus the root update share one redb write transaction.
const LEAVES: TableDefinition<&[u8; 32], &[u8]> = TableDefinition::new("kalki_smt_leaves_v1");
const NODES: TableDefinition<&[u8; 34], &[u8; 32]> = TableDefinition::new("kalki_smt_nodes_v1");
const ROOTS: TableDefinition<&[u8; 1], &[u8; 32]> = TableDefinition::new("kalki_smt_roots_v1");
const ROOT_KEY: [u8; 1] = [0];
const MAX_VALUE_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SparseMerkleProof {
    pub key: [u8; 32],
    pub value: Option<Vec<u8>>,
    /// Sibling hashes in leaf-to-root order (256 entries).
    pub siblings: Vec<[u8; 32]>,
}

impl SparseMerkleProof {
    pub fn verify(&self, expected_root: &[u8; 32]) -> bool {
        if self.siblings.len() != 256 {
            return false;
        }
        let empty = empty_hashes();
        let mut current = match &self.value {
            Some(value) => leaf_hash(&self.key, value),
            None => empty[256],
        };
        for (index, sibling) in self.siblings.iter().enumerate() {
            let depth = 256 - index;
            current = if bit(&self.key, depth - 1) == 0 {
                branch_hash((depth - 1) as u16, &current, sibling)
            } else {
                branch_hash((depth - 1) as u16, sibling, &current)
            };
        }
        &current == expected_root
    }
}

pub struct SparseMerkleStore {
    db: Database,
}

impl SparseMerkleStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let db = Database::create(path).context("opening sparse Merkle database")?;
        let tx = db.begin_write()?;
        {
            let _ = tx.open_table(LEAVES)?;
            let _ = tx.open_table(NODES)?;
            let mut roots = tx.open_table(ROOTS)?;
            if roots.get(&ROOT_KEY)?.is_none() {
                roots.insert(&ROOT_KEY, &empty_hashes()[0])?;
            }
        }
        tx.commit()?;
        Ok(Self { db })
    }

    pub fn root(&self) -> Result<[u8; 32]> {
        let tx = self.db.begin_read()?;
        let roots = tx.open_table(ROOTS)?;
        let guard = roots.get(&ROOT_KEY)?.context("sparse Merkle root missing")?;
        Ok(*guard.value())
    }

    pub fn get(&self, key: &[u8; 32]) -> Result<Option<Vec<u8>>> {
        let tx = self.db.begin_read()?;
        let leaves = tx.open_table(LEAVES)?;
        Ok(leaves.get(key)?.map(|guard| guard.value().to_vec()))
    }

    pub fn insert(&self, key: [u8; 32], value: Vec<u8>) -> Result<[u8; 32]> {
        anyhow::ensure!(value.len() <= MAX_VALUE_BYTES, "sparse Merkle value exceeds 1 MiB");
        self.update(key, Some(value))
    }

    pub fn remove(&self, key: [u8; 32]) -> Result<[u8; 32]> {
        self.update(key, None)
    }

    fn update(&self, key: [u8; 32], value: Option<Vec<u8>>) -> Result<[u8; 32]> {
        let empty = empty_hashes();
        let tx = self.db.begin_write()?;
        let new_root;
        {
            let mut leaves = tx.open_table(LEAVES)?;
            let mut nodes = tx.open_table(NODES)?;
            let mut roots = tx.open_table(ROOTS)?;

            let mut current = match value.as_ref() {
                Some(bytes) => {
                    leaves.insert(&key, bytes.as_slice())?;
                    leaf_hash(&key, bytes)
                }
                None => {
                    leaves.remove(&key)?;
                    empty[256]
                }
            };

            let leaf_address = node_address(256, &key);
            if current == empty[256] {
                nodes.remove(&leaf_address)?;
            } else {
                nodes.insert(&leaf_address, &current)?;
            }

            for depth in (1..=256).rev() {
                let sibling_address = sibling_address(depth, &key);
                let sibling = nodes
                    .get(&sibling_address)?
                    .map(|guard| *guard.value())
                    .unwrap_or(empty[depth]);
                current = if bit(&key, depth - 1) == 0 {
                    branch_hash((depth - 1) as u16, &current, &sibling)
                } else {
                    branch_hash((depth - 1) as u16, &sibling, &current)
                };

                let parent_address = node_address(depth - 1, &key);
                if current == empty[depth - 1] {
                    nodes.remove(&parent_address)?;
                } else {
                    nodes.insert(&parent_address, &current)?;
                }
            }
            roots.insert(&ROOT_KEY, &current)?;
            new_root = current;
        }
        tx.commit()?;
        Ok(new_root)
    }

    pub fn prove(&self, key: [u8; 32]) -> Result<SparseMerkleProof> {
        let tx = self.db.begin_read()?;
        let leaves = tx.open_table(LEAVES)?;
        let nodes = tx.open_table(NODES)?;
        let value = leaves.get(&key)?.map(|guard| guard.value().to_vec());
        let empty = empty_hashes();
        let mut siblings = Vec::with_capacity(256);
        for depth in (1..=256).rev() {
            let address = sibling_address(depth, &key);
            let hash = nodes
                .get(&address)?
                .map(|guard| *guard.value())
                .unwrap_or(empty[depth]);
            siblings.push(hash);
        }
        Ok(SparseMerkleProof { key, value, siblings })
    }

    pub fn verify(&self, proof: &SparseMerkleProof) -> Result<bool> {
        Ok(proof.verify(&self.root()?))
    }
}

fn bit(key: &[u8; 32], index: usize) -> u8 {
    (key[index / 8] >> (7 - (index % 8))) & 1
}

fn node_address(depth: usize, key: &[u8; 32]) -> [u8; 34] {
    let mut address = [0u8; 34];
    address[..2].copy_from_slice(&(depth as u16).to_be_bytes());
    let whole = depth / 8;
    let remainder = depth % 8;
    address[2..2 + whole].copy_from_slice(&key[..whole]);
    if remainder != 0 {
        address[2 + whole] = key[whole] & (0xff << (8 - remainder));
    }
    address
}

fn sibling_address(depth: usize, key: &[u8; 32]) -> [u8; 34] {
    let mut sibling = *key;
    let bit_index = depth - 1;
    sibling[bit_index / 8] ^= 1 << (7 - (bit_index % 8));
    node_address(depth, &sibling)
}

fn leaf_hash(key: &[u8; 32], value: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"KALKI_SMT_LEAF_V1");
    hasher.update(key);
    hasher.update(&(value.len() as u64).to_be_bytes());
    hasher.update(value);
    *hasher.finalize().as_bytes()
}

fn branch_hash(depth: u16, left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"KALKI_SMT_BRANCH_V1");
    hasher.update(&depth.to_be_bytes());
    hasher.update(left);
    hasher.update(right);
    *hasher.finalize().as_bytes()
}

fn empty_hashes() -> [[u8; 32]; 257] {
    let mut hashes = [[0u8; 32]; 257];
    hashes[256] = *blake3::hash(b"KALKI_SMT_EMPTY_LEAF_V1").as_bytes();
    for depth in (0..256).rev() {
        hashes[depth] = branch_hash(depth as u16, &hashes[depth + 1], &hashes[depth + 1]);
    }
    hashes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inclusion_and_non_inclusion_proofs_verify() {
        let dir = tempfile::tempdir().unwrap();
        let store = SparseMerkleStore::open(dir.path().join("smt.redb")).unwrap();
        let key = [0x42; 32];
        let absent = [0x24; 32];
        let root = store.insert(key, b"authenticated-value".to_vec()).unwrap();

        let inclusion = store.prove(key).unwrap();
        assert_eq!(inclusion.value.as_deref(), Some(b"authenticated-value".as_slice()));
        assert!(inclusion.verify(&root));
        assert!(store.verify(&inclusion).unwrap());

        let non_inclusion = store.prove(absent).unwrap();
        assert!(non_inclusion.value.is_none());
        assert!(non_inclusion.verify(&root));

        let mut tampered = inclusion;
        tampered.value = Some(b"tampered".to_vec());
        assert!(!tampered.verify(&root));
    }

    #[test]
    fn updates_and_deletes_change_root_and_old_proofs_fail() {
        let dir = tempfile::tempdir().unwrap();
        let store = SparseMerkleStore::open(dir.path().join("smt.redb")).unwrap();
        let key = [0x80; 32];
        let first = store.insert(key, b"one".to_vec()).unwrap();
        let old_proof = store.prove(key).unwrap();
        let second = store.insert(key, b"two".to_vec()).unwrap();
        assert_ne!(first, second);
        assert!(!old_proof.verify(&second));
        assert!(store.prove(key).unwrap().verify(&second));
        let deleted = store.remove(key).unwrap();
        assert_ne!(second, deleted);
        let proof = store.prove(key).unwrap();
        assert!(proof.value.is_none());
        assert!(proof.verify(&deleted));
        assert_eq!(deleted, empty_hashes()[0]);
    }

    #[test]
    fn state_survives_reopen_and_multiple_keys_share_paths() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("smt.redb");
        let a = [0x00; 32];
        let b = [0x80; 32];
        let expected;
        {
            let store = SparseMerkleStore::open(&path).unwrap();
            store.insert(a, b"alpha".to_vec()).unwrap();
            expected = store.insert(b, b"beta".to_vec()).unwrap();
            assert_eq!(store.get(&a).unwrap().as_deref(), Some(b"alpha".as_slice()));
        }
        let reopened = SparseMerkleStore::open(&path).unwrap();
        assert_eq!(reopened.root().unwrap(), expected);
        assert!(reopened.prove(a).unwrap().verify(&expected));
        assert!(reopened.prove(b).unwrap().verify(&expected));
    }

    #[test]
    fn oversized_values_are_rejected_without_state_change() {
        let dir = tempfile::tempdir().unwrap();
        let store = SparseMerkleStore::open(dir.path().join("smt.redb")).unwrap();
        let before = store.root().unwrap();
        assert!(store.insert([1; 32], vec![0; MAX_VALUE_BYTES + 1]).is_err());
        assert_eq!(store.root().unwrap(), before);
    }
}
