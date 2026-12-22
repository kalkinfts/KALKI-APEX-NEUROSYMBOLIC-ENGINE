#![cfg_attr(target_arch = "wasm32", no_std)]

//! Minimal allocation-free Q15 recurrence primitive for WASM and bare-metal
//! targets. This is a scalar kernel, not a complete neural-network runtime.

/// Compute one saturated Q15 diagonal state update without allocation.
///
/// The intermediate sum uses i64 so the two i16 products cannot overflow.
/// Rounding is symmetric around zero and rounds exact half-way values away
/// from zero; the result saturates to i32.
#[inline]
pub fn q15_step(a_q15: i16, b_q15: i16, state_q15: i32, input_q15: i16) -> i32 {
    let recurrent = i64::from(a_q15) * i64::from(state_q15);
    let driven = i64::from(b_q15) * i64::from(input_q15);
    let sum = recurrent.saturating_add(driven);
    let rounded = if sum >= 0 {
        sum.saturating_add(1 << 14) >> 15
    } else {
        -sum.saturating_neg().saturating_add(1 << 14).saturating_div(1 << 15)
    };
    if rounded > i64::from(i32::MAX) {
        i32::MAX
    } else if rounded < i64::from(i32::MIN) {
        i32::MIN
    } else {
        rounded as i32
    }
}

/// Stable scalar ABI for WASM hosts and embedded callers.
// SAFETY: This function has a fixed C ABI and no pointer arguments; the symbol is unique.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn kalki_q15_step(
    a_q15: i16,
    b_q15: i16,
    state_q15: i32,
    input_q15: i16,
) -> i32 {
    q15_step(a_q15, b_q15, state_q15, input_q15)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_zero_and_identity_recurrence() {
        assert_eq!(q15_step(0, 0, 0, 0), 0);
        assert_eq!(q15_step(32_767, 0, 12_345, 0), 12_345);
    }

    #[test]
    fn applies_input_gain_with_q15_rounding() {
        assert_eq!(q15_step(0, 16_384, 0, 2_000), 1_000);
        assert_eq!(q15_step(0, 16_384, 0, -2_000), -1_000);
    }

    #[test]
    fn rounds_negative_halfway_values_away_from_zero() {
        assert_eq!(q15_step(0, 1, 0, -16_384), -1);
        assert_eq!(q15_step(0, 1, 0, 16_384), 1);
    }

    #[test]
    fn saturates_extreme_state_without_wrapping() {
        assert_eq!(q15_step(i16::MIN, i16::MIN, i32::MIN, i16::MIN), i32::MAX);
        assert_eq!(q15_step(i16::MIN, i16::MIN, i32::MAX, i16::MAX), i32::MIN);
    }

    #[test]
    fn exported_abi_matches_safe_rust_function() {
        assert_eq!(kalki_q15_step(16_384, 8_192, 4_000, 2_000), q15_step(16_384, 8_192, 4_000, 2_000));
    }
}

#[cfg(all(not(test), target_arch = "wasm32"))]
#[panic_handler]
fn kernel_panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
