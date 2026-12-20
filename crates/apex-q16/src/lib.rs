//! Bit-exact Q16.16 reference semantics for deterministic tensor kernels.
//! Products use signed i64 intermediates, arithmetic-floor rescaling, then
//! two's-complement wrapping to i32. Reduction order is explicitly sequential.
#![forbid(unsafe_code)]

pub const FRACTIONAL_BITS: u32 = 16;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct Q16(pub i32);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ShapeError {
    DimensionOverflow,
    LeftLength { expected: usize, actual: usize },
    RightLength { expected: usize, actual: usize },
}

impl Q16 {
    pub const ZERO: Self = Self(0);
    pub const ONE: Self = Self(1 << FRACTIONAL_BITS);

    pub const fn from_raw(raw: i32) -> Self {
        Self(raw)
    }

    /// Convert an integer, wrapping into the signed Q16.16 representation.
    pub const fn from_integer(value: i32) -> Self {
        Self(value.wrapping_shl(FRACTIONAL_BITS))
    }

    pub const fn raw(self) -> i32 {
        self.0
    }

    /// Q16.16 addition modulo 2^32.
    pub const fn wrapping_add(self, rhs: Self) -> Self {
        Self(self.0.wrapping_add(rhs.0))
    }

    /// Q16.16 multiplication:
    /// floor((a_raw * b_raw) / 2^16), then wrap to signed 32-bit.
    pub fn wrapping_mul_floor(self, rhs: Self) -> Self {
        let product = i64::from(self.0) * i64::from(rhs.0);
        Self((product >> FRACTIONAL_BITS) as i32)
    }
}

/// Row-major C[M,N] = A[M,K] * B[K,N].
/// Each output uses the exact sequential k=0..K-1 accumulation order.
pub fn matmul(a: &[Q16], b: &[Q16], m: usize, n: usize, k: usize) -> Result<Vec<Q16>, ShapeError> {
    let a_len = m.checked_mul(k).ok_or(ShapeError::DimensionOverflow)?;
    let b_len = k.checked_mul(n).ok_or(ShapeError::DimensionOverflow)?;
    let c_len = m.checked_mul(n).ok_or(ShapeError::DimensionOverflow)?;
    if a.len() != a_len {
        return Err(ShapeError::LeftLength {
            expected: a_len,
            actual: a.len(),
        });
    }
    if b.len() != b_len {
        return Err(ShapeError::RightLength {
            expected: b_len,
            actual: b.len(),
        });
    }

    let mut c = vec![Q16::ZERO; c_len];
    for row in 0..m {
        for col in 0..n {
            let mut acc = Q16::ZERO;
            for inner in 0..k {
                acc = acc.wrapping_add(a[row * k + inner].wrapping_mul_floor(b[inner * n + col]));
            }
            c[row * n + col] = acc;
        }
    }
    Ok(c)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reference_mul(a: i32, b: i32) -> i32 {
        ((i64::from(a) * i64::from(b)) >> 16) as i32
    }

    #[test]
    fn one_and_fraction_products_are_exact() {
        assert_eq!(Q16::ONE.wrapping_mul_floor(Q16::ONE), Q16::ONE);
        assert_eq!(
            Q16::from_raw(32_768)
                .wrapping_mul_floor(Q16::from_raw(32_768))
                .raw(),
            16_384
        );
    }

    #[test]
    fn negative_products_use_floor_not_truncation() {
        assert_eq!(Q16::from_raw(-1).wrapping_mul_floor(Q16::ONE).raw(), -1);
        assert_eq!(
            Q16::from_raw(-1).wrapping_mul_floor(Q16::from_raw(1)).raw(),
            -1
        );
    }

    #[test]
    fn min_integer_and_extreme_products_match_i64_reference() {
        let values = [i32::MIN, i32::MIN + 1, -65_537, -1, 0, 1, 65_537, i32::MAX];
        for &a in &values {
            for &b in &values {
                assert_eq!(
                    Q16::from_raw(a).wrapping_mul_floor(Q16::from_raw(b)).raw(),
                    reference_mul(a, b),
                    "a={a}, b={b}"
                );
            }
        }
    }

    #[test]
    fn wrapping_add_is_modulo_two_to_32() {
        assert_eq!(
            Q16::from_raw(i32::MAX).wrapping_add(Q16::from_raw(1)).raw(),
            i32::MIN
        );
    }

    #[test]
    fn matrix_product_uses_sequential_accumulation() {
        let a = [
            Q16::ONE,
            Q16::from_integer(2),
            Q16::from_integer(3),
            Q16::ONE,
        ];
        let b = [
            Q16::ONE,
            Q16::from_integer(4),
            Q16::from_integer(2),
            Q16::ONE,
        ];
        let c = matmul(&a, &b, 2, 2, 2).unwrap();
        assert_eq!(
            c,
            vec![
                Q16::from_integer(5),
                Q16::from_integer(6),
                Q16::from_integer(5),
                Q16::from_integer(13),
            ]
        );
    }

    #[test]
    fn rejects_wrong_matrix_shapes() {
        assert_eq!(
            matmul(&[Q16::ONE], &[], 1, 2, 1),
            Err(ShapeError::RightLength {
                expected: 2,
                actual: 0
            })
        );
    }

    #[test]
    fn rejects_dimension_overflow() {
        assert_eq!(
            matmul(&[], &[], usize::MAX, 1, 2),
            Err(ShapeError::DimensionOverflow)
        );
    }
}
