//! Deterministic scalar Q16.48 LayerNorm reference.
//!
//! This module defines arithmetic and rounding semantics for future CUDA kernels.
//! It is not a GPU implementation and makes no performance or distributed-execution claim.
use crate::{isqrt_u128, ArithmeticError, FRACTIONAL_BITS, Q16_48};

const SCALE_U128: u128 = 1_u128 << FRACTIONAL_BITS;
const INV_SQRT_NUMERATOR: u128 = 1_u128 << (2 * FRACTIONAL_BITS);

/// Computes one LayerNorm row using deterministic integer arithmetic.
///
/// Rounding contract:
/// - mean: signed integer division, truncating toward zero;
/// - variance: exact raw-square accumulation, integer division by element count,
///   then conversion from Q32.96 to Q16.48 by flooring;
/// - square root and reciprocal: floor integer operations;
/// - Q16.48 multiplication: arithmetic right shift (floor for negative values).
///
/// The epsilon must be strictly positive and expressed in Q16.48.
pub fn layer_norm_q16_48(
    input: &[Q16_48],
    gamma: &[Q16_48],
    beta: &[Q16_48],
    epsilon: Q16_48,
) -> Result<Vec<Q16_48>, ArithmeticError> {
    if input.is_empty() {
        return Err(ArithmeticError::EmptyInput);
    }
    if gamma.len() != input.len() || beta.len() != input.len() {
        return Err(ArithmeticError::LengthMismatch);
    }
    if epsilon.raw() <= 0 {
        return Err(ArithmeticError::NonPositiveEpsilon);
    }

    let count = i128::try_from(input.len()).map_err(|_| ArithmeticError::IntermediateOverflow)?;
    let sum = input.iter().try_fold(0_i128, |acc, value| {
        acc.checked_add(i128::from(value.raw()))
            .ok_or(ArithmeticError::IntermediateOverflow)
    })?;
    let mean = sum / count;

    // Keep squared differences in Q32.96 until after averaging. This avoids
    // per-element truncation and preserves the reference's stated rounding.
    let squared_sum = input.iter().try_fold(0_u128, |acc, value| {
        let diff = i128::from(value.raw()) - mean;
        let magnitude = diff.unsigned_abs();
        let square = magnitude
            .checked_mul(magnitude)
            .ok_or(ArithmeticError::IntermediateOverflow)?;
        acc.checked_add(square)
            .ok_or(ArithmeticError::IntermediateOverflow)
    })?;
    let count_u128 = u128::try_from(count).map_err(|_| ArithmeticError::IntermediateOverflow)?;
    let mean_square_q32_96 = squared_sum / count_u128;
    // Variance may exceed the signed Q16.48 value range even when every input
    // is representable. Keep it unsigned and widened through sqrt preparation.
    let variance_raw = mean_square_q32_96 >> FRACTIONAL_BITS;
    let variance_with_epsilon = variance_raw
        .checked_add(epsilon.raw() as u128)
        .ok_or(ArithmeticError::IntermediateOverflow)?;
    if variance_with_epsilon == 0 {
        return Err(ArithmeticError::NonPositiveEpsilon);
    }

    // sqrt(Q16.48 variance) represented in Q16.48 is
    // floor(sqrt(variance_raw * 2^48)).
    let sqrt_input = variance_with_epsilon
        .checked_mul(SCALE_U128)
        .ok_or(ArithmeticError::IntermediateOverflow)?;
    let sqrt_raw = isqrt_u128(sqrt_input);
    if sqrt_raw == 0 {
        return Err(ArithmeticError::IntermediateOverflow);
    }
    let inv_std_raw = INV_SQRT_NUMERATOR / sqrt_raw;
    let inv_std_raw =
        i128::try_from(inv_std_raw).map_err(|_| ArithmeticError::IntermediateOverflow)?;

    input
        .iter()
        .zip(gamma)
        .zip(beta)
        .map(|((value, scale), bias)| {
            let diff = i128::from(value.raw()) - mean;
            let normalized_product = diff
                .checked_mul(inv_std_raw)
                .ok_or(ArithmeticError::IntermediateOverflow)?;
            let normalized_raw = normalized_product >> FRACTIONAL_BITS;
            let affine_product = normalized_raw
                .checked_mul(i128::from(scale.raw()))
                .ok_or(ArithmeticError::IntermediateOverflow)?;
            let affine_raw = (affine_product >> FRACTIONAL_BITS)
                .checked_add(i128::from(bias.raw()))
                .ok_or(ArithmeticError::IntermediateOverflow)?;
            i64::try_from(affine_raw)
                .map(Q16_48)
                .map_err(|_| ArithmeticError::ResultOutOfRange)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn q(value: i64) -> Q16_48 {
        Q16_48::from_integer(value).unwrap()
    }

    #[test]
    fn constant_row_maps_to_beta() {
        let input = [q(7), q(7), q(7)];
        let gamma = [q(1); 3];
        let beta = [q(-2), q(0), q(3)];
        assert_eq!(
            layer_norm_q16_48(&input, &gamma, &beta, q(1)).unwrap(),
            beta
        );
    }

    #[test]
    fn normalized_symmetric_row_is_antisymmetric() {
        let input = [q(-1), q(0), q(1)];
        let gamma = [q(1); 3];
        let beta = [Q16_48::ZERO; 3];
        let output = layer_norm_q16_48(&input, &gamma, &beta, Q16_48(1)).unwrap();
        assert_eq!(output[1], Q16_48::ZERO);
        assert!(output[0].raw() < 0);
        assert!(output[2].raw() > 0);
        let negative = output[0].raw().unsigned_abs();
        let positive = output[2].raw().unsigned_abs();
        assert!(negative.abs_diff(positive) <= 1);
    }

    #[test]
    fn affine_scale_and_bias_are_applied() {
        let input = [q(-1), q(0), q(1)];
        let gamma = [q(2); 3];
        let beta = [q(3); 3];
        let output = layer_norm_q16_48(&input, &gamma, &beta, Q16_48(1)).unwrap();
        assert_eq!(output[1], q(3));
        assert!(output[0].raw() < q(3).raw());
        assert!(output[2].raw() > q(3).raw());
    }

    #[test]
    fn rejects_empty_mismatched_and_nonpositive_epsilon() {
        assert_eq!(
            layer_norm_q16_48(&[], &[], &[], q(1)),
            Err(ArithmeticError::EmptyInput)
        );
        assert_eq!(
            layer_norm_q16_48(&[q(1)], &[], &[q(0)], q(1)),
            Err(ArithmeticError::LengthMismatch)
        );
        assert_eq!(
            layer_norm_q16_48(&[q(1)], &[q(1)], &[q(0)], Q16_48::ZERO),
            Err(ArithmeticError::NonPositiveEpsilon)
        );
    }

    #[test]
    fn extreme_input_is_handled_without_float_conversion() {
        let input = [Q16_48(i64::MIN), Q16_48(i64::MAX)];
        let gamma = [q(1); 2];
        let beta = [Q16_48::ZERO; 2];
        let output = layer_norm_q16_48(&input, &gamma, &beta, q(1)).unwrap();
        assert!(output[0].raw() < 0);
        assert!(output[1].raw() > 0);
        assert!(u128::from(output[0].raw().unsigned_abs()) <= (1_u128 << 49));
    }
}
