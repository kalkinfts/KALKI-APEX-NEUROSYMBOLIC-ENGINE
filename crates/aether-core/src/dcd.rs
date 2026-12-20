//! Deterministic software model for CXL Dynamic Capacity Device extent leases.
//!
//! This module models extent ownership and generation checks. It does NOT
//! configure a physical CXL DCD, issue mailbox commands, or coordinate kernel
//! region provisioning. A hardware backend must implement those operations.
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtentLease {
    pub extent_id: u64,
    pub host_id: String,
    pub generation: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DcdError {
    InvalidConfiguration,
    InvalidHost,
    CapacityExhausted,
    UnknownExtent,
    LeaseMismatch,
    GenerationExhausted,
}

#[derive(Clone, Debug)]
struct Owner {
    host_id: String,
    generation: u64,
}

/// A deterministic, in-memory DCD extent ownership model.
pub struct ExtentPool {
    extent_bytes: u64,
    total_extents: u64,
    next_generation: u64,
    owners: BTreeMap<u64, Owner>,
}

impl ExtentPool {
    pub fn new(total_bytes: u64, extent_bytes: u64) -> Result<Self, DcdError> {
        if extent_bytes == 0 || total_bytes == 0 || !total_bytes.is_multiple_of(extent_bytes) {
            return Err(DcdError::InvalidConfiguration);
        }
        Ok(Self {
            extent_bytes,
            total_extents: total_bytes / extent_bytes,
            next_generation: 1,
            owners: BTreeMap::new(),
        })
    }

    pub fn extent_bytes(&self) -> u64 {
        self.extent_bytes
    }
    pub fn total_extents(&self) -> u64 {
        self.total_extents
    }
    pub fn allocated_extents(&self) -> usize {
        self.owners.len()
    }

    pub fn allocate(&mut self, host_id: &str, count: usize) -> Result<Vec<ExtentLease>, DcdError> {
        if host_id.is_empty() || host_id.len() > 128 || !host_id.is_ascii() {
            return Err(DcdError::InvalidHost);
        }
        if count == 0 {
            return Ok(Vec::new());
        }
        let free: Vec<u64> = (0..self.total_extents)
            .filter(|id| !self.owners.contains_key(id))
            .take(count)
            .collect();
        if free.len() != count {
            return Err(DcdError::CapacityExhausted);
        }

        let end_generation = self
            .next_generation
            .checked_add(count as u64)
            .ok_or(DcdError::GenerationExhausted)?;
        let mut leases = Vec::with_capacity(count);
        for (offset, extent_id) in free.into_iter().enumerate() {
            let generation = self.next_generation + offset as u64;
            self.owners.insert(
                extent_id,
                Owner {
                    host_id: host_id.to_owned(),
                    generation,
                },
            );
            leases.push(ExtentLease {
                extent_id,
                host_id: host_id.to_owned(),
                generation,
            });
        }
        self.next_generation = end_generation;
        Ok(leases)
    }

    /// Release requires the exact host and generation; stale leases cannot free
    /// a newly reassigned extent.
    pub fn release(&mut self, lease: &ExtentLease) -> Result<(), DcdError> {
        let owner = self
            .owners
            .get(&lease.extent_id)
            .ok_or(DcdError::UnknownExtent)?;
        if owner.host_id != lease.host_id || owner.generation != lease.generation {
            return Err(DcdError::LeaseMismatch);
        }
        self.owners.remove(&lease.extent_id);
        Ok(())
    }

    /// Atomic ownership transfer in the software model. Hardware DCD backends
    /// must make the corresponding kernel/device operation transactional.
    pub fn transfer(
        &mut self,
        lease: &ExtentLease,
        new_host: &str,
    ) -> Result<ExtentLease, DcdError> {
        if new_host.is_empty() || new_host.len() > 128 || !new_host.is_ascii() {
            return Err(DcdError::InvalidHost);
        }
        let owner = self
            .owners
            .get(&lease.extent_id)
            .ok_or(DcdError::UnknownExtent)?;
        if owner.host_id != lease.host_id || owner.generation != lease.generation {
            return Err(DcdError::LeaseMismatch);
        }
        let generation = self.next_generation;
        self.next_generation = self
            .next_generation
            .checked_add(1)
            .ok_or(DcdError::GenerationExhausted)?;
        self.owners.insert(
            lease.extent_id,
            Owner {
                host_id: new_host.to_owned(),
                generation,
            },
        );
        Ok(ExtentLease {
            extent_id: lease.extent_id,
            host_id: new_host.to_owned(),
            generation,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocates_and_transfers_extents_with_new_generation() {
        let mut pool = ExtentPool::new(1024, 256).unwrap();
        let lease = pool.allocate("host-a", 2).unwrap();
        assert_eq!(
            lease.iter().map(|x| x.extent_id).collect::<Vec<_>>(),
            vec![0, 1]
        );
        let moved = pool.transfer(&lease[0], "host-b").unwrap();
        assert_eq!(moved.extent_id, lease[0].extent_id);
        assert_ne!(moved.generation, lease[0].generation);
        assert_eq!(pool.release(&lease[0]), Err(DcdError::LeaseMismatch));
        pool.release(&moved).unwrap();
        assert_eq!(pool.allocated_extents(), 1);
    }

    #[test]
    fn capacity_failure_is_atomic() {
        let mut pool = ExtentPool::new(512, 256).unwrap();
        assert_eq!(pool.allocate("host-a", 3), Err(DcdError::CapacityExhausted));
        assert_eq!(pool.allocated_extents(), 0);
    }

    #[test]
    fn rejects_bad_extent_geometry_and_host() {
        assert_eq!(
            ExtentPool::new(1000, 256).err(),
            Some(DcdError::InvalidConfiguration)
        );
        let mut pool = ExtentPool::new(512, 256).unwrap();
        assert_eq!(pool.allocate("", 1), Err(DcdError::InvalidHost));
    }
}
