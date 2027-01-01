use std::convert::TryFrom;

pub const MAX_CANONICAL_BYTES: usize = 10 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CanonicalError {
    LengthOverflow,
    SnapshotTooLarge,
}

/// Deliberately explicit encoding API: floating-point serialization methods do not exist.
/// Canonical state types must implement this trait using the integer and byte methods only.
pub trait CanonicalEncode {
    fn canonical_encode(&self) -> Result<Vec<u8>, CanonicalError>;
}

#[derive(Default)]
pub struct CanonicalWriter {
    bytes: Vec<u8>,
}

impl CanonicalWriter {
    pub fn new() -> Self {
        Self { bytes: Vec::new() }
    }

    fn reserve(&self, additional: usize) -> Result<(), CanonicalError> {
        if self
            .bytes
            .len()
            .checked_add(additional)
            .filter(|n| *n <= MAX_CANONICAL_BYTES)
            .is_none()
        {
            return Err(CanonicalError::SnapshotTooLarge);
        }
        Ok(())
    }

    pub fn write_u8(&mut self, value: u8) -> Result<(), CanonicalError> {
        self.reserve(1)?;
        self.bytes.push(value);
        Ok(())
    }

    pub fn write_u32(&mut self, value: u32) -> Result<(), CanonicalError> {
        self.write_raw(&value.to_le_bytes())
    }

    pub fn write_u64(&mut self, value: u64) -> Result<(), CanonicalError> {
        self.write_raw(&value.to_le_bytes())
    }

    pub fn write_i64(&mut self, value: i64) -> Result<(), CanonicalError> {
        self.write_raw(&value.to_le_bytes())
    }

    pub fn write_bytes(&mut self, value: &[u8]) -> Result<(), CanonicalError> {
        let len = u32::try_from(value.len()).map_err(|_| CanonicalError::LengthOverflow)?;
        self.write_u32(len)?;
        self.write_raw(value)
    }

    pub fn write_raw(&mut self, value: &[u8]) -> Result<(), CanonicalError> {
        self.reserve(value.len())?;
        self.bytes.extend_from_slice(value);
        Ok(())
    }

    pub fn finish(self) -> Vec<u8> {
        self.bytes
    }
}
