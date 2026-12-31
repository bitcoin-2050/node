//! The readers of numbers in option values and texts.

use std::str::FromStr;

/// What is skipped before a number.
const ATOI_WHITESPACE: &[u8] = b" \x0c\n\r\t\x0b";

/// The integer `atoi` would read at the start of `text`, saturated at the bounds of `i64`; 0 when
/// there is none.
#[must_use]
pub fn atoi_i64(text: &[u8]) -> i64 {
    let digits_start = trim_atoi_whitespace(text);
    let Some(unsigned_part) = strip_one_plus(digits_start) else {
        return 0;
    };
    let (is_negative, digits) = match unsigned_part.split_first() {
        Some((b'-', rest)) => (true, rest),
        _ => (false, unsigned_part),
    };
    let digit_count = digits
        .iter()
        .take_while(|byte| byte.is_ascii_digit())
        .count();
    let Some(leading_digits) = digits.get(..digit_count) else {
        return 0;
    };
    if leading_digits.is_empty() {
        return 0;
    }
    saturated_value(leading_digits, is_negative)
}

/// The same, saturated at the bounds of `i32`.
#[must_use]
pub fn atoi_i32(text: &[u8]) -> i32 {
    let wide = atoi_i64(text);
    i32::try_from(wide).unwrap_or(if wide < 0 { i32::MIN } else { i32::MAX })
}

fn trim_atoi_whitespace(text: &[u8]) -> &[u8] {
    let start = text
        .iter()
        .position(|byte| !ATOI_WHITESPACE.contains(byte))
        .unwrap_or(text.len());
    let end = text
        .iter()
        .rposition(|byte| !ATOI_WHITESPACE.contains(byte))
        .map_or(start, |last| last.saturating_add(1));
    text.get(start..end).unwrap_or_default()
}

/// One leading `+` taken off; `None` for `+-`, which the node reads as 0.
fn strip_one_plus(text: &[u8]) -> Option<&[u8]> {
    let Some(rest) = text.strip_prefix(b"+") else {
        return Some(text);
    };
    if rest.starts_with(b"-") {
        return None;
    }
    Some(rest)
}

fn saturated_value(digits: &[u8], is_negative: bool) -> i64 {
    const DECIMAL_RADIX: i128 = 10;
    let bound = if is_negative {
        -i128::from(i64::MIN)
    } else {
        i128::from(i64::MAX)
    };
    let mut magnitude: i128 = 0;
    for digit in digits {
        let digit_value = i128::from(digit.saturating_sub(b'0'));
        magnitude = magnitude
            .saturating_mul(DECIMAL_RADIX)
            .saturating_add(digit_value);
        if magnitude > bound {
            return if is_negative { i64::MIN } else { i64::MAX };
        }
    }
    let signed = if is_negative { -magnitude } else { magnitude };
    i64::try_from(signed).unwrap_or(if is_negative { i64::MIN } else { i64::MAX })
}

/// The reading of a switch's value: empty is true, otherwise what `atoi` reads is compared with 0.
#[must_use]
pub fn interpret_bool(value: &[u8]) -> bool {
    value.is_empty() || atoi_i32(value) != 0
}

/// The integer the whole of `text` spells in base 16, or `None`: no prefix, no sign.
#[must_use]
pub fn to_integral<T: FromStr>(text: &[u8]) -> Option<T> {
    if text.starts_with(b"+") {
        return None;
    }
    let text = std::str::from_utf8(text).ok()?;
    text.parse::<T>().ok()
}

/// The integer the whole of `text` spells in base 16, or `None`: no prefix, no sign.
#[must_use]
pub fn to_integral_hex(text: &[u8]) -> Option<u64> {
    const HEX_RADIX: u32 = 16;
    if text.starts_with(b"+") {
        return None;
    }
    let text = std::str::from_utf8(text).ok()?;
    u64::from_str_radix(text, HEX_RADIX).ok()
}

#[cfg(test)]
mod tests {
    use super::{atoi_i32, atoi_i64, interpret_bool, to_integral, to_integral_hex};

    #[test]
    fn passing_atoi_reads_a_leading_number() {
        assert_eq!(atoi_i64(b"12abc"), 12);
        assert_eq!(atoi_i64(b"  -7 "), -7);
        assert_eq!(atoi_i64(b"+5"), 5);
        assert_eq!(atoi_i32(b"900"), 900);
    }

    #[test]
    fn breaking_atoi_reads_zero_where_there_is_no_number() {
        for text in [
            b"".as_slice(),
            b"abc",
            b"+-1",
            b"++1",
            b"-",
            b"--1",
            b" + 1",
        ] {
            assert_eq!(atoi_i64(text), 0, "{text:?}");
        }
    }

    #[test]
    fn breaking_to_integral_refuses_any_extra_byte() {
        assert_eq!(to_integral::<u16>(b"+1"), None);
        assert_eq!(to_integral::<u16>(b"-1"), None);
        assert_eq!(to_integral::<u16>(b"65536"), None);
        assert_eq!(to_integral::<u16>(b" 1"), None);
        assert_eq!(to_integral::<u16>(b"1x"), None);
        assert_eq!(to_integral_hex(b"0x1f"), None);
    }

    #[test]
    fn neutral_surrounding_whitespace_changes_nothing_for_atoi() {
        assert_eq!(atoi_i64(b"\t\n 42 \r"), atoi_i64(b"42"));
    }

    #[test]
    fn inverse_saturation_goes_to_the_bound_of_the_sign() {
        assert_eq!(atoi_i64(b"99999999999999999999"), i64::MAX);
        assert_eq!(atoi_i64(b"-99999999999999999999"), i64::MIN);
        assert_eq!(atoi_i32(b"4294967297"), i32::MAX);
        assert_eq!(atoi_i32(b"-4294967297"), i32::MIN);
        assert_eq!(atoi_i64(b"-9223372036854775808"), i64::MIN);
    }

    #[test]
    fn derived_interpret_bool_is_as_expected() {
        assert!(interpret_bool(b""));
        assert!(interpret_bool(b"1"));
        assert!(interpret_bool(b"2"));
        assert!(!interpret_bool(b"0"));
        assert!(!interpret_bool(b"true"));
        assert!(!interpret_bool(b"yes"));
        assert_eq!(to_integral::<u8>(b"255"), Some(255));
        assert_eq!(to_integral_hex(b"1F"), Some(31));
    }
}
