//! Whole numbers as nodes read them in an address or in a descriptor's number: digits, after a minus sign for a
//! negative one. The standard reader also takes a plus sign.

use std::str::FromStr;

/// The number `text` writes, and nothing else than a number of that type.
pub(crate) fn read_whole_number<Number: FromStr>(text: &str) -> Option<Number> {
    if text.starts_with('+') {
        return None;
    }
    text.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::read_whole_number;

    #[test]
    fn passing_digits_are_a_number() {
        assert_eq!(read_whole_number::<u32>("2140"), Some(2140));
        assert_eq!(read_whole_number::<i32>("-5"), Some(-5));
    }

    #[test]
    fn breaking_a_sign_a_space_or_a_letter_is_no_number() {
        for text in ["+1", "", " 1", "1 ", "1a", "--1", "4294967296"] {
            assert_eq!(read_whole_number::<u32>(text), None, "{text}");
        }
        assert_eq!(read_whole_number::<u32>("-1"), None);
    }
}
