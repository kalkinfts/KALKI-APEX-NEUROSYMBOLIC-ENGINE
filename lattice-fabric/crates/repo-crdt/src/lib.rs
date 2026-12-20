use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Version {
    pub physical_ms: u64,
    pub logical: u32,
    pub actor: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Register {
    pub version: Version,
    pub value: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestState {
    entries: BTreeMap<String, Register>,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CrdtError {
    #[error("manifest key is empty or exceeds 512 bytes")]
    InvalidKey,
    #[error("actor identifier is empty or exceeds 128 bytes")]
    InvalidActor,
    #[error("value exceeds 1 MiB")]
    ValueTooLarge,
    #[error("serialized state exceeds 16 MiB")]
    StateTooLarge,
    #[error("invalid serialized state: {0}")]
    InvalidEncoding(String),
}

impl ManifestState {
    pub fn set(
        &mut self,
        key: impl Into<String>,
        value: impl Into<String>,
        version: Version,
    ) -> Result<(), CrdtError> {
        let key = key.into();
        let value = value.into();
        validate_key(&key)?;
        validate_version(&version)?;
        if value.len() > 1024 * 1024 {
            return Err(CrdtError::ValueTooLarge);
        }
        self.merge_register(
            key,
            Register {
                version,
                value: Some(value),
            },
        );
        Ok(())
    }

    pub fn remove(&mut self, key: impl Into<String>, version: Version) -> Result<(), CrdtError> {
        let key = key.into();
        validate_key(&key)?;
        validate_version(&version)?;
        self.merge_register(
            key,
            Register {
                version,
                value: None,
            },
        );
        Ok(())
    }

    fn merge_register(&mut self, key: String, incoming: Register) {
        match self.entries.get(&key) {
            Some(existing) if existing.version >= incoming.version => {}
            _ => {
                self.entries.insert(key, incoming);
            }
        }
    }

    /// Join-semilattice merge: per key, select the maximum total-order version.
    /// Version ordering is (physical_ms, logical, actor), so ties converge.
    pub fn merge(&mut self, other: &Self) {
        for (key, incoming) in &other.entries {
            self.merge_register(key.clone(), incoming.clone());
        }
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.entries.get(key).and_then(|r| r.value.as_deref())
    }

    pub fn version(&self, key: &str) -> Option<&Version> {
        self.entries.get(key).map(|r| &r.version)
    }

    pub fn to_json(&self) -> Result<Vec<u8>, CrdtError> {
        let bytes =
            serde_json::to_vec(self).map_err(|e| CrdtError::InvalidEncoding(e.to_string()))?;
        if bytes.len() > 16 * 1024 * 1024 {
            return Err(CrdtError::StateTooLarge);
        }
        Ok(bytes)
    }

    pub fn from_json(bytes: &[u8]) -> Result<Self, CrdtError> {
        if bytes.len() > 16 * 1024 * 1024 {
            return Err(CrdtError::StateTooLarge);
        }
        let state: Self =
            serde_json::from_slice(bytes).map_err(|e| CrdtError::InvalidEncoding(e.to_string()))?;
        for (key, register) in &state.entries {
            validate_key(key)?;
            validate_version(&register.version)?;
            if register
                .value
                .as_ref()
                .is_some_and(|v| v.len() > 1024 * 1024)
            {
                return Err(CrdtError::ValueTooLarge);
            }
        }
        Ok(state)
    }
}

fn validate_key(key: &str) -> Result<(), CrdtError> {
    if key.is_empty() || key.len() > 512 {
        Err(CrdtError::InvalidKey)
    } else {
        Ok(())
    }
}

fn validate_version(version: &Version) -> Result<(), CrdtError> {
    if version.actor.is_empty() || version.actor.len() > 128 {
        Err(CrdtError::InvalidActor)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn version(ms: u64, logical: u32, actor: &str) -> Version {
        Version {
            physical_ms: ms,
            logical,
            actor: actor.into(),
        }
    }

    #[test]
    fn merge_is_commutative_associative_and_idempotent() {
        let mut a = ManifestState::default();
        a.set("service/a", "v1", version(1, 0, "a")).unwrap();
        let mut b = ManifestState::default();
        b.set("service/a", "v2", version(2, 0, "b")).unwrap();
        let mut c = ManifestState::default();
        c.set("service/b", "v3", version(3, 0, "c")).unwrap();

        let mut ab = a.clone();
        ab.merge(&b);
        let mut ba = b.clone();
        ba.merge(&a);
        assert_eq!(ab, ba);

        let mut left = ab.clone();
        left.merge(&c);
        let mut bc = b.clone();
        bc.merge(&c);
        let mut right = a.clone();
        right.merge(&bc);
        assert_eq!(left, right);

        let before = left.clone();
        left.merge(&left.clone());
        assert_eq!(left, before);
    }

    #[test]
    fn tombstone_wins_by_version_and_prevents_resurrection() {
        let mut value = ManifestState::default();
        value
            .set("feature/x", "enabled", version(1, 0, "a"))
            .unwrap();
        let mut deleted = ManifestState::default();
        deleted.remove("feature/x", version(2, 0, "b")).unwrap();

        value.merge(&deleted);
        assert_eq!(value.get("feature/x"), None);

        let mut stale = ManifestState::default();
        stale
            .set("feature/x", "enabled", version(1, 9, "z"))
            .unwrap();
        value.merge(&stale);
        assert_eq!(value.get("feature/x"), None);
    }

    #[test]
    fn actor_tie_breaker_makes_equal_clock_updates_converge() {
        let mut a = ManifestState::default();
        a.set("key", "alpha", version(7, 3, "a")).unwrap();
        let mut b = ManifestState::default();
        b.set("key", "beta", version(7, 3, "b")).unwrap();
        a.merge(&b);
        b.merge(&a);
        assert_eq!(a, b);
        assert_eq!(a.get("key"), Some("beta"));
    }

    #[test]
    fn json_roundtrip_is_canonical_and_bounded() {
        let mut state = ManifestState::default();
        state
            .set("service", "stable", version(42, 2, "node-1"))
            .unwrap();
        let encoded = state.to_json().unwrap();
        let decoded = ManifestState::from_json(&encoded).unwrap();
        assert_eq!(decoded, state);
    }
}
