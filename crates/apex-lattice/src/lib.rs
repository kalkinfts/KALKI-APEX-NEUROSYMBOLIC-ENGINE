//! Q16.48 integer-lattice reference semantics.
//! Wrapping addition is associative in Z/(2^64)Z. Checked accumulation is
//! available when callers require a non-overflowing signed mathematical sum.
#![forbid(unsafe_code)]

pub mod attention;
pub mod layernorm;

pub const FRACTIONAL_BITS: u32 = 48;
pub const SCALE: i128 = 1_i128 << FRACTIONAL_BITS;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct Q16_48(pub i64);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArithmeticError {
    SumOverflow,
    ResultOutOfRange,
    IntegerOutOfRange,
    EmptyInput,
    LengthMismatch,
    NonPositiveEpsilon,
    IntermediateOverflow,
}

impl Q16_48 {
    pub const ZERO: Self = Self(0);
    pub const ONE: Self = Self(1_i64 << FRACTIONAL_BITS);

    pub const fn from_raw(raw: i64) -> Self {
        Self(raw)
    }

    pub const fn raw(self) -> i64 {
        self.0
    }

    pub fn from_integer(value: i64) -> Result<Self, ArithmeticError> {
        let raw = i128::from(value)
            .checked_mul(SCALE)
            .ok_or(ArithmeticError::IntegerOutOfRange)?;
        i64::try_from(raw)
            .map(Self)
            .map_err(|_| ArithmeticError::IntegerOutOfRange)
    }

    /// Associative modulo-2^64 addition; not an unbounded mathematical sum.
    pub const fn wrapping_add(self, rhs: Self) -> Self {
        Self(self.0.wrapping_add(rhs.0))
    }

    /// Checked signed sum; never silently wraps.
    pub fn checked_sum(values: &[Self]) -> Result<Self, ArithmeticError> {
        let total = values.iter().try_fold(0_i128, |acc, value| {
            acc.checked_add(i128::from(value.0))
                .ok_or(ArithmeticError::SumOverflow)
        })?;
        i64::try_from(total)
            .map(Self)
            .map_err(|_| ArithmeticError::ResultOutOfRange)
    }

    /// floor((a_raw * b_raw) / 2^48), then wrap to signed i64.
    pub fn wrapping_mul_floor(self, rhs: Self) -> Self {
        let product = i128::from(self.0) * i128::from(rhs.0);
        Self((product >> FRACTIONAL_BITS) as i64)
    }
}

/// Restoring base-4 integer square root: returns floor(sqrt(n)).
pub fn isqrt_u128(n: u128) -> u128 {
    let mut remainder = n;
    let mut root = 0_u128;
    let mut bit = 1_u128 << 126;
    while bit > remainder {
        bit >>= 2;
    }
    while bit != 0 {
        if remainder >= root + bit {
            remainder -= root + bit;
            root = (root >> 1) + bit;
        } else {
            root >>= 1;
        }
        bit >>= 2;
    }
    root
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conversion_enforces_q16_48_range() {
        assert_eq!(Q16_48::from_integer(1), Ok(Q16_48::ONE));
        assert_eq!(
            Q16_48::from_integer(32_768),
            Err(ArithmeticError::IntegerOutOfRange)
        );
        assert_eq!(
            Q16_48::from_integer(-32_769),
            Err(ArithmeticError::IntegerOutOfRange)
        );
    }

    #[test]
    fn modular_addition_is_associative_at_extremes() {
        let xs = [
            Q16_48(i64::MIN),
            Q16_48(i64::MAX),
            Q16_48(-1),
            Q16_48(0),
            Q16_48(1),
        ];
        for a in xs {
            for b in xs {
                for c in xs {
                    assert_eq!(
                        a.wrapping_add(b).wrapping_add(c),
                        a.wrapping_add(b.wrapping_add(c))
                    );
                }
            }
        }
    }

    #[test]
    fn modular_sum_is_permutation_invariant() {
        let a = [Q16_48(i64::MAX), Q16_48(9), Q16_48(i64::MIN), Q16_48(-17)];
        let b = [Q16_48(-17), Q16_48(i64::MIN), Q16_48(i64::MAX), Q16_48(9)];
        let fold = |xs: &[Q16_48]| xs.iter().copied().fold(Q16_48::ZERO, Q16_48::wrapping_add);
        assert_eq!(fold(&a), fold(&b));
    }

    #[test]
    fn checked_sum_rejects_overflow() {
        assert_eq!(
            Q16_48::checked_sum(&[Q16_48(i64::MAX), Q16_48(1)]),
            Err(ArithmeticError::ResultOutOfRange)
        );
    }

    #[test]
    fn multiplication_uses_i128_and_floor_rounding() {
        assert_eq!(Q16_48::ONE.wrapping_mul_floor(Q16_48::ONE), Q16_48::ONE);
        assert_eq!(Q16_48(-1).wrapping_mul_floor(Q16_48(1)), Q16_48(-1));
        assert_eq!(
            Q16_48::from_integer(2)
                .unwrap()
                .wrapping_mul_floor(Q16_48::from_integer(3).unwrap()),
            Q16_48::from_integer(6).unwrap()
        );
    }

    #[test]
    fn integer_square_root_handles_boundaries() {
        for n in 0_u128..10_000 {
            let r = isqrt_u128(n);
            assert!(r * r <= n);
            assert!((r + 1) * (r + 1) > n);
        }
        assert_eq!(isqrt_u128(u128::MAX), u64::MAX as u128);
        assert_eq!(isqrt_u128((u64::MAX as u128).pow(2)), u64::MAX as u128);
    }
}
