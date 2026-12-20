//! Deterministic scalar Q16.48 attention-score reference.
//!
//! This module implements a checked dot product and optional Q16.48 scale.
//! It does not implement softmax, masking, KV cache, or a fused GPU attention kernel.
use crate::{ArithmeticError, Q16_48, FRACTIONAL_BITS};

/// Computes floor(sum(lhs[i].raw * rhs[i].raw) / 2^48).
///
/// Products are accumulated exactly in checked i128 Q32.96 space, then shifted
/// once after the full dot product. This avoids order-dependent per-term rounding.
pub fn dot_product_q16_48(lhs: &[Q16_48], rhs: &[Q16_48]) -> Result<Q16_48, ArithmeticError> {
    if lhs.len() != rhs.len() {
        return Err(ArithmeticError::LengthMismatch);
    }
    if lhs.is_empty() {
        return Ok(Q16_48::ZERO);
    }

    let accumulator = lhs.iter().zip(rhs).try_fold(0_i128, |acc, (left, right)| {
        let product = i128::from(left.raw())
            .checked_mul(i128::from(right.raw()))
            .ok_or(ArithmeticError::IntermediateOverflow)?;
        acc.checked_add(product)
            .ok_or(ArithmeticError::IntermediateOverflow)
    })?;
    let result = accumulator >> FRACTIONAL_BITS;
    i64::try_from(result)
        .map(Q16_48)
        .map_err(|_| ArithmeticError::ResultOutOfRange)
}

/// Computes a scaled Q16.48 attention score from query and key vectors.
///
/// The dot product is rounded once using arithmetic right shift; the scale
/// multiplication is then rounded once using the same floor convention.
pub fn scaled_attention_score_q16_48(
    query: &[Q16_48],
    key: &[Q16_48],
    scale: Q16_48,
) -> Result<Q16_48, ArithmeticError> {
    let dot = dot_product_q16_48(query, key)?;
    let product = i128::from(dot.raw())
        .checked_mul(i128::from(scale.raw()))
        .ok_or(ArithmeticError::IntermediateOverflow)?;
    let scaled = product >> FRACTIONAL_BITS;
    i64::try_from(scaled)
        .map(Q16_48)
        .map_err(|_| ArithmeticError::ResultOutOfRange)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn q(value: i64) -> Q16_48 {
        Q16_48::from_integer(value).unwrap()
    }

    #[test]
    fn dot_product_matches_integer_vector_example() {
        assert_eq!(
            dot_product_q16_48(&[q(1), q(2), q(3)], &[q(4), q(5), q(6)]),
            Ok(q(32))
        );
    }

    #[test]
    fn dot_product_is_order_independent_for_exact_accumulation() {
        let a = [q(1), q(2), q(3), q(4)];
        let b = [q(7), q(-2), q(5), q(1)];
        let lhs = dot_product_q16_48(&a, &b).unwrap();
        let mut reversed_a = a;
        let mut reversed_b = b;
        reversed_a.reverse();
        reversed_b.reverse();
        assert_eq!(lhs, dot_product_q16_48(&reversed_a, &reversed_b).unwrap());
    }

    #[test]
    fn scaled_score_applies_q16_48_scale() {
        assert_eq!(
            scaled_attention_score_q16_48(&[q(2), q(3)], &[q(4), q(5)], q(1)),
            Ok(q(23))
        );
        assert_eq!(
            scaled_attention_score_q16_48(&[q(2), q(3)], &[q(4), q(5)], q(2)),
            Ok(q(46))
        );
    }

    #[test]
    fn empty_dot_is_zero_and_mismatched_shapes_fail() {
        assert_eq!(dot_product_q16_48(&[], &[]), Ok(Q16_48::ZERO));
        assert_eq!(
            dot_product_q16_48(&[q(1)], &[]),
            Err(ArithmeticError::LengthMismatch)
        );
    }

    #[test]
    fn large_accumulation_reports_overflow_instead_of_wrapping() {
        let lhs = [Q16_48(i64::MAX), Q16_48(i64::MAX)];
        let rhs = [Q16_48(i64::MAX), Q16_48(i64::MAX)];
        assert_eq!(
            dot_product_q16_48(&lhs, &rhs),
            Err(ArithmeticError::IntermediateOverflow)
        );
    }
}
