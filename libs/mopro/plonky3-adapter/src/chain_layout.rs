//! Checked base-domain and hiding-domain sizes for the fixed chain.
pub const MIN_TRACE_HEIGHT: usize = 256;
// BabyBear has two-adicity 27; hiding and blowup together require a domain sixteen times the base.
pub const MAX_BASE_HEIGHT: usize = 1 << 23;
pub fn checked_trace_height(real_rows: usize) -> Result<usize, &'static str> {
    if real_rows == 0 {
        return Err("a committed trace requires real rows");
    }
    let height = real_rows
        .checked_next_power_of_two()
        .ok_or("trace height overflow")?
        .max(MIN_TRACE_HEIGHT);
    if height > MAX_BASE_HEIGHT {
        return Err("trace exceeds BabyBear hiding domain");
    }
    Ok(height)
}
pub fn checked_product(left: usize, right: usize) -> Result<usize, &'static str> {
    left.checked_mul(right).ok_or("trace size overflow")
}
pub fn trace_height(real_rows: usize) -> usize {
    checked_trace_height(real_rows).expect("valid committed trace height")
}
pub fn degree_bits(real_rows: usize) -> Result<(usize, usize), &'static str> {
    let base = checked_trace_height(real_rows)?.trailing_zeros() as usize;
    Ok((base, base + 1))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn checked_domains() {
        for c in [1, 2, 3, 127, 128, 129, 2048] {
            assert_eq!(
                checked_trace_height(c).unwrap(),
                c.next_power_of_two().max(256)
            );
            assert_eq!(degree_bits(c).unwrap().1, degree_bits(c).unwrap().0 + 1);
        }
        assert!(checked_trace_height(0).is_err());
        assert!(checked_trace_height(usize::MAX).is_err());
        assert!(checked_trace_height(MAX_BASE_HEIGHT + 1).is_err());
        assert!(checked_product(usize::MAX, 2).is_err());
    }
}
