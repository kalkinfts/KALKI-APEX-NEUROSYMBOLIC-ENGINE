pub mod mmr;
pub mod sparse;

use anyhow::{Context, Result};
use redb::{Database, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use std::path::Path;

const NODES: TableDefinition<&[u8; 32], &[u8]> = TableDefinition::new("kalki_nodes");
const MAX_ARTIFACT_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DagArtifact {
    pub wit_spec: String,
    pub source_reference: String,
    pub source_code: String,
    pub wasm_bytes: Vec<u8>,
    pub dependencies: Vec<[u8; 32]>,
}

pub struct MerkleGraphStore { db: Database }

impl MerkleGraphStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let db = Database::create(path).context("opening redb store")?;
        let tx = db.begin_write()?;
        { let _ = tx.open_table(NODES)?; }
        tx.commit()?;
        Ok(Self { db })
    }

    pub fn insert_artifact(&self, artifact: &DagArtifact) -> Result<[u8; 32]> {
        let estimated = artifact.wit_spec.len().checked_add(artifact.source_reference.len())
            .and_then(|n| n.checked_add(artifact.source_code.len()))
            .and_then(|n| n.checked_add(artifact.wasm_bytes.len()))
            .and_then(|n| n.checked_add(artifact.dependencies.len().saturating_mul(32)))
            .ok_or_else(|| anyhow::anyhow!("artifact size overflow"))?;
        anyhow::ensure!(estimated <= MAX_ARTIFACT_BYTES, "artifact exceeds 32 MiB limit");
        let bytes = bincode::serialize(artifact)?;
        anyhow::ensure!(bytes.len() <= MAX_ARTIFACT_BYTES, "serialized artifact exceeds 32 MiB limit");
        let hash = *blake3::hash(&bytes).as_bytes();
        let tx = self.db.begin_write()?;
        {
            let mut table = tx.open_table(NODES)?;
            for dependency in &artifact.dependencies {
                anyhow::ensure!(table.get(dependency)?.is_some(),
                    "DAG dependency {} is missing", dependency.iter().map(|b| format!("{b:02x}")).collect::<String>());
            }
            table.insert(&hash, bytes.as_slice())?;
        }
        tx.commit()?;
        Ok(hash)
    }

    pub fn resolve_zero_copy<F, R>(&self, hash: &[u8; 32], f: F) -> Result<Option<R>>
    where F: FnOnce(&[u8]) -> Result<R> {
        let tx = self.db.begin_read()?;
        let table = tx.open_table(NODES)?;
        match table.get(hash)? {
            Some(guard) => {
                let bytes = guard.value();
                anyhow::ensure!(blake3::hash(bytes).as_bytes() == hash, "Merkle content hash mismatch");
                Ok(Some(f(bytes)?))
            }
            None => Ok(None),
        }
    }

    pub fn contains(&self, hash: &[u8; 32]) -> Result<bool> {
        let tx = self.db.begin_read()?;
        let table = tx.open_table(NODES)?;
        Ok(table.get(hash)?.is_some())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inserts_deduplicates_by_content_and_resolves_under_guard() {
        let dir = tempfile::tempdir().unwrap();
        let store = MerkleGraphStore::open(dir.path().join("graph.redb")).unwrap();
        let item = DagArtifact { wit_spec: "wit".into(), source_reference: "md".into(),
            source_code: "code".into(), wasm_bytes: vec![], dependencies: vec![] };
        let a = store.insert_artifact(&item).unwrap();
        let b = store.insert_artifact(&item).unwrap();
        assert_eq!(a, b);
        let value = store.resolve_zero_copy(&a, |raw| {
            let decoded: DagArtifact = bincode::deserialize(raw)?;
            Ok(decoded.source_code)
        }).unwrap();
        assert_eq!(value.unwrap(), "code");
    }

    #[test]
    fn rejects_artifacts_with_missing_dependencies() {
        let dir = tempfile::tempdir().unwrap();
        let store = MerkleGraphStore::open(dir.path().join("graph.redb")).unwrap();
        let item = DagArtifact { wit_spec: "wit".into(), source_reference: "md".into(),
            source_code: "dependent".into(), wasm_bytes: vec![], dependencies: vec![[9; 32]] };
        assert!(store.insert_artifact(&item).is_err());
    }

    #[test]
    fn missing_hash_is_not_found() {
        let dir = tempfile::tempdir().unwrap();
        let store = MerkleGraphStore::open(dir.path().join("graph.redb")).unwrap();
        assert!(!store.contains(&[7; 32]).unwrap());
    }
}
