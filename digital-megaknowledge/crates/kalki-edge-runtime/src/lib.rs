//! Small deterministic fixed-point diagonal state-space runtime.
//!
//! This is a bounded telemetry/inference primitive, not a Mamba/Jamba model,
//! tokenizer, transformer replacement, or claim of constant memory for a
//! complete model. State and coefficient storage are O(state_dim).

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EdgeError {
    EmptyState,
    DimensionMismatch,
    DimensionTooLarge,
}

#[derive(Debug, Clone)]
pub struct QuantizedDiagonalSsm {
    a_q15: Vec<i16>,
    b_q15: Vec<i16>,
    state_q15: Vec<i32>,
}

impl QuantizedDiagonalSsm {
    pub const MAX_STATE_DIM: usize = 256;

    pub fn new(a_q15: Vec<i16>, b_q15: Vec<i16>) -> Result<Self, EdgeError> {
        if a_q15.is_empty() || b_q15.is_empty() {
            return Err(EdgeError::EmptyState);
        }
        if a_q15.len() != b_q15.len() {
            return Err(EdgeError::DimensionMismatch);
        }
        if a_q15.len() > Self::MAX_STATE_DIM {
            return Err(EdgeError::DimensionTooLarge);
        }
        let state_q15 = vec![0; a_q15.len()];
        Ok(Self { a_q15, b_q15, state_q15 })
    }

    /// One deterministic Q15 recurrence step. Multiplication is widened to
    /// i64 and the final state is saturated to i32 to avoid wraparound.
    pub fn step(&mut self, input_q15: &[i16]) -> Result<&[i32], EdgeError> {
        if input_q15.len() != self.state_q15.len() {
            return Err(EdgeError::DimensionMismatch);
        }
        for (i, input) in input_q15.iter().enumerate() {
            let recurrent = i64::from(self.a_q15[i]) * i64::from(self.state_q15[i]);
            let driven = i64::from(self.b_q15[i]) * i64::from(*input);
            let sum = recurrent.saturating_add(driven);
            let rounded = if sum >= 0 {
                sum.saturating_add(1 << 14) >> 15
            } else {
                sum.saturating_sub(1 << 14) >> 15
            };
            self.state_q15[i] = rounded.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32;
        }
        Ok(&self.state_q15)
    }

    pub fn state(&self) -> &[i32] {
        &self.state_q15
    }

    /// Upper bound for owned vector payloads; excludes allocator metadata.
    pub fn payload_bytes(&self) -> usize {
        self.a_q15.len() * 2 + self.b_q15.len() * 2 + self.state_q15.len() * 4
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recurrence_is_deterministic_and_dimension_bounded() {
        let mut left = QuantizedDiagonalSsm::new(vec![16_384, 8_192], vec![16_384, 16_384]).unwrap();
        let mut right = left.clone();
        for input in [[1_000, 2_000], [3_000, -1_000], [500, 500]] {
            assert_eq!(left.step(&input).unwrap(), right.step(&input).unwrap());
        }
        assert_eq!(left.payload_bytes(), 16);
    }

    #[test]
    fn rejects_wrong_input_dimension_without_mutating_state() {
        let mut model = QuantizedDiagonalSsm::new(vec![16_384], vec![16_384]).unwrap();
        assert_eq!(model.step(&[1, 2]), Err(EdgeError::DimensionMismatch));
        assert_eq!(model.state(), &[0]);
    }

    #[test]
    fn rejects_empty_or_oversized_state() {
        assert_eq!(QuantizedDiagonalSsm::new(vec![], vec![]).err(), Some(EdgeError::EmptyState));
        let oversized = vec![0; QuantizedDiagonalSsm::MAX_STATE_DIM + 1];
        assert_eq!(QuantizedDiagonalSsm::new(oversized.clone(), oversized).err(), Some(EdgeError::DimensionTooLarge));
    }

    #[test]
    fn saturates_instead_of_wrapping() {
        let mut model = QuantizedDiagonalSsm::new(vec![i16::MAX], vec![i16::MAX]).unwrap();
        for _ in 0..10 {
            model.step(&[i16::MAX]).unwrap();
        }
        assert!(model.state()[0] >= 0);
    }
}
