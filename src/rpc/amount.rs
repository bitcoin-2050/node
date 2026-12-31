//! Amounts in bitcoins, read: a JSON number or string, an optional `-`, a whole part without
//! leading zero, an optional fraction, an optional exponent.

use serde_json::Value;

use crate::rpc::protocol::{RpcError, RpcErrorCode};

/// Decimals an amount carries: satoshis.
const AMOUNT_DECIMALS: i64 = 8;
/// The largest amount: the `primitives` crate's one definition.
pub use bitcoin2050_primitives::constants::MAX_MONEY_SATS;
/// The largest magnitude a fixed-point value may reach: 10^18 - 1.
const FIXED_POINT_UPPER_BOUND: i64 = 999_999_999_999_999_999;
/// The decimal exponent a fixed-point value must stay below.
const FIXED_POINT_EXPONENT_LIMIT: i64 = 18;
/// The base of the digits.
const DECIMAL_RADIX: i64 = 10;

/// Satoshis from a JSON number or string of bitcoins.
///
/// # Errors
///
/// [`RpcErrorCode::TypeError`] with the message: not a number nor a string, not a fixed-point
/// amount, or out of `[0, MAX_MONEY]`.
pub fn amount_from_value(value: &Value) -> Result<i64, RpcError> {
    amount_from_value_with_decimals(value, AMOUNT_DECIMALS)
}

/// An amount read from a JSON number or text with at most `decimals` decimals.
///
/// # Errors
///
/// As [`amount_from_value`].
pub fn amount_from_value_with_decimals(value: &Value, decimals: i64) -> Result<i64, RpcError> {
    let text = match value {
        Value::Number(number) => number.to_string(),
        Value::String(text) => text.clone(),
        Value::Null | Value::Bool(_) | Value::Array(_) | Value::Object(_) => {
            return Err(type_error("Amount is not a number or string"));
        }
    };
    let Some(amount_sats) = parse_fixed_point(&text, decimals) else {
        return Err(type_error("Invalid amount"));
    };
    if !(0..=MAX_MONEY_SATS).contains(&amount_sats) {
        return Err(type_error("Amount out of range"));
    }
    Ok(amount_sats)
}

fn type_error(message: &str) -> RpcError {
    RpcError::new(RpcErrorCode::TypeError, message)
}

/// The digits read so far: their value without the zeros that end them, and how many zeros end them
/// (kept apart so that `0.00000001000` does not overflow).
#[derive(Debug, Default)]
struct Mantissa {
    value: i64,
    trailing_zeros: i64,
}

impl Mantissa {
    /// `None` when the value would pass the upper bound.
    fn push_digit(&mut self, digit: u8) -> Option<()> {
        if digit == 0 {
            self.trailing_zeros = self.trailing_zeros.checked_add(1)?;
            return Some(());
        }
        for _ in 0..=self.trailing_zeros {
            if self.value > FIXED_POINT_UPPER_BOUND / DECIMAL_RADIX {
                return None;
            }
            self.value = self.value.checked_mul(DECIMAL_RADIX)?;
        }
        self.value = self.value.checked_add(i64::from(digit))?;
        self.trailing_zeros = 0;
        Some(())
    }
}

/// A reader over the text, one byte at a time.
struct Cursor<'text> {
    bytes: &'text [u8],
    position: usize,
}

impl Cursor<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.position).copied()
    }

    /// Steps over the next byte if it is `expected`.
    fn take(&mut self, expected: u8) -> bool {
        if self.peek() != Some(expected) {
            return false;
        }
        self.position = self.position.saturating_add(1);
        true
    }

    /// The next byte's digit value, stepped over, if it is a digit.
    fn take_digit(&mut self) -> Option<u8> {
        let byte = self.peek().filter(u8::is_ascii_digit)?;
        self.position = self.position.saturating_add(1);
        Some(byte.saturating_sub(b'0'))
    }

    fn is_at_end(&self) -> bool {
        self.position >= self.bytes.len()
    }
}

/// `text` times 10^`decimals` as an integer, or `None` when the text is not a fixed-point number,
/// carries more than `decimals` decimals, or reaches 10^18.
pub(crate) fn parse_fixed_point(text: &str, decimals: i64) -> Option<i64> {
    let mut cursor = Cursor {
        bytes: text.as_bytes(),
        position: 0,
    };
    let is_negative = cursor.take(b'-');
    let mut mantissa = Mantissa::default();
    read_whole_part(&mut cursor, &mut mantissa)?;
    let fraction_digits = read_fraction(&mut cursor, &mut mantissa)?;
    let written_exponent = read_exponent(&mut cursor)?;
    if !cursor.is_at_end() {
        return None;
    }
    let exponent = written_exponent
        .checked_sub(fraction_digits)?
        .checked_add(mantissa.trailing_zeros)?
        .checked_add(decimals)?;
    let magnitude = scale_to_fixed_point(mantissa.value, exponent)?;
    if is_negative {
        return magnitude.checked_neg();
    }
    Some(magnitude)
}

/// A single `0`, or digits that do not start with `0`.
fn read_whole_part(cursor: &mut Cursor<'_>, mantissa: &mut Mantissa) -> Option<()> {
    if cursor.take(b'0') {
        return Some(());
    }
    let first_digit = cursor.take_digit()?;
    mantissa.push_digit(first_digit)?;
    while let Some(digit) = cursor.take_digit() {
        mantissa.push_digit(digit)?;
    }
    Some(())
}

/// After a `.`, at least one digit; the count of digits read.
fn read_fraction(cursor: &mut Cursor<'_>, mantissa: &mut Mantissa) -> Option<i64> {
    if !cursor.take(b'.') {
        return Some(0);
    }
    let first_digit = cursor.take_digit()?;
    mantissa.push_digit(first_digit)?;
    let mut fraction_digits: i64 = 1;
    while let Some(digit) = cursor.take_digit() {
        mantissa.push_digit(digit)?;
        fraction_digits = fraction_digits.checked_add(1)?;
    }
    Some(fraction_digits)
}

/// After an `e` or `E`, an optional sign and at least one digit; zero when absent.
fn read_exponent(cursor: &mut Cursor<'_>) -> Option<i64> {
    if !cursor.take(b'e') && !cursor.take(b'E') {
        return Some(0);
    }
    let is_negative = if cursor.take(b'+') {
        false
    } else {
        cursor.take(b'-')
    };
    let mut exponent = i64::from(cursor.take_digit()?);
    while let Some(digit) = cursor.take_digit() {
        if exponent > FIXED_POINT_UPPER_BOUND / DECIMAL_RADIX {
            return None;
        }
        exponent = exponent
            .checked_mul(DECIMAL_RADIX)?
            .checked_add(i64::from(digit))?;
    }
    if is_negative {
        return exponent.checked_neg();
    }
    Some(exponent)
}

/// `mantissa` times 10^`exponent`, when the exponent is in `[0, 18)` and the result stays within
/// the upper bound.
fn scale_to_fixed_point(mantissa: i64, exponent: i64) -> Option<i64> {
    if !(0..FIXED_POINT_EXPONENT_LIMIT).contains(&exponent) {
        return None;
    }
    let mut value = mantissa;
    for _ in 0..exponent {
        if value > FIXED_POINT_UPPER_BOUND / DECIMAL_RADIX {
            return None;
        }
        value = value.checked_mul(DECIMAL_RADIX)?;
    }
    if value > FIXED_POINT_UPPER_BOUND {
        return None;
    }
    Some(value)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn passing_plain_decimal_and_exponent_amounts_are_read() {
        assert_eq!(amount_from_value(&json!("0.1")), Ok(10_000_000));
        assert_eq!(amount_from_value(&json!("0.00001")), Ok(1_000));
        assert_eq!(amount_from_value(&json!("1e-5")), Ok(1_000));
        assert_eq!(amount_from_value(&json!("1E+2")), Ok(10_000_000_000));
        assert_eq!(amount_from_value(&json!(0.00001)), Ok(1_000));
        assert_eq!(amount_from_value(&json!("0.00000001000")), Ok(1));
        assert_eq!(amount_from_value(&json!(0)), Ok(0));
    }

    #[test]
    fn breaking_malformed_amounts_get_the_messages() {
        let invalid = Err(type_error("Invalid amount"));
        for text in [
            "",
            "-",
            ".5",
            "1.",
            "01",
            "1e",
            "1e+",
            "1.5x",
            " 1",
            "0x10",
            "1.123456789",
        ] {
            assert_eq!(amount_from_value(&json!(text)), invalid, "{text:?}");
        }
        assert_eq!(
            amount_from_value(&json!("-1")),
            Err(type_error("Amount out of range"))
        );
        assert_eq!(
            amount_from_value(&json!("21000000.00000001")),
            Err(type_error("Amount out of range"))
        );
        assert_eq!(
            amount_from_value(&json!(true)),
            Err(type_error("Amount is not a number or string"))
        );
    }

    #[test]
    fn neutral_trailing_zeros_and_exponent_spelling_do_not_change_the_amount() {
        let reference = amount_from_value(&json!("1.5"));
        for text in ["1.50000000000", "15e-1", "0.15E1", "150000000e-8", "1.5e0"] {
            assert_eq!(amount_from_value(&json!(text)), reference, "{text:?}");
        }
    }

    #[test]
    fn inverse_a_negative_amount_parses_to_the_opposite_before_the_range_check() {
        assert_eq!(
            parse_fixed_point("-0.5", AMOUNT_DECIMALS),
            Some(-50_000_000)
        );
        assert_eq!(parse_fixed_point("0.5", AMOUNT_DECIMALS), Some(50_000_000));
        assert_eq!(parse_fixed_point("-0", AMOUNT_DECIMALS), Some(0));
    }

    #[test]
    fn derived_the_fixed_point_bounds_are_as_expected() {
        assert_eq!(
            parse_fixed_point("9999999999.99999999", AMOUNT_DECIMALS),
            Some(FIXED_POINT_UPPER_BOUND)
        );
        assert_eq!(parse_fixed_point("10000000000", AMOUNT_DECIMALS), None);
        assert_eq!(
            parse_fixed_point("1e9", AMOUNT_DECIMALS),
            Some(100_000_000_000_000_000)
        );
        assert_eq!(parse_fixed_point("1e10", AMOUNT_DECIMALS), None);
        assert_eq!(parse_fixed_point("1e-9", AMOUNT_DECIMALS), None);
        assert_eq!(
            parse_fixed_point("1e99999999999999999999", AMOUNT_DECIMALS),
            None
        );
        assert_eq!(amount_from_value(&json!("21000000")), Ok(MAX_MONEY_SATS));
    }
}
