//! BIP32 derivation paths.

use std::fmt::Write as _;

/// The bit that marks a hardened child (BIP32, `BIP32_HARDENED_FLAG`).
pub const HARDENED_FLAG: u32 = 0x8000_0000;

/// One step of a derivation path: an index, hardened or not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ChildNumber(u32);

impl ChildNumber {
    /// The step as encoded: the hardened flag in the top bit.
    #[must_use]
    pub const fn from_encoded(encoded: u32) -> ChildNumber {
        ChildNumber(encoded)
    }

    /// The unhardened child `index` (below 2^31; the flag bit of a larger one is dropped).
    #[must_use]
    pub const fn normal(index: u32) -> ChildNumber {
        ChildNumber(index & !HARDENED_FLAG)
    }

    /// The hardened child `index`.
    #[must_use]
    pub const fn hardened(index: u32) -> ChildNumber {
        ChildNumber(index | HARDENED_FLAG)
    }

    /// The step as encoded in an extended key and a PSBT.
    #[must_use]
    pub const fn encoded(self) -> u32 {
        self.0
    }

    /// Whether the step is hardened.
    #[must_use]
    pub const fn is_hardened(self) -> bool {
        self.0 & HARDENED_FLAG != 0
    }

    /// The index without the flag.
    #[must_use]
    pub const fn index(self) -> u32 {
        self.0 & !HARDENED_FLAG
    }
}

/// How hardened steps are written
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HardenedMarker {
    /// `h`.
    Letter,
    /// `'`.
    Apostrophe,
}

impl HardenedMarker {
    /// The character written after a hardened index.
    #[must_use]
    pub const fn character(self) -> char {
        match self {
            HardenedMarker::Letter => 'h',
            HardenedMarker::Apostrophe => '\'',
        }
    }
}

/// A derivation path: its steps, in order.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct KeyPath {
    steps: Vec<ChildNumber>,
}

impl KeyPath {
    /// The empty path.
    #[must_use]
    pub const fn empty() -> KeyPath {
        KeyPath { steps: Vec::new() }
    }

    /// A path of `steps`.
    #[must_use]
    pub fn from_steps(steps: Vec<ChildNumber>) -> KeyPath {
        KeyPath { steps }
    }

    #[must_use]
    pub fn steps(&self) -> &[ChildNumber] {
        &self.steps
    }

    /// Appends `step`.
    pub fn push(&mut self, step: ChildNumber) {
        self.steps.push(step);
    }

    /// This path followed by `other`.
    #[must_use]
    pub fn joined(&self, other: &KeyPath) -> KeyPath {
        let mut steps = self.steps.clone();
        steps.extend_from_slice(&other.steps);
        KeyPath { steps }
    }

    /// Whether any step is hardened.
    #[must_use]
    pub fn has_hardened_step(&self) -> bool {
        self.steps.iter().any(|step| step.is_hardened())
    }

    /// The position of the last hardened step, if any.
    #[must_use]
    pub fn last_hardened_position(&self) -> Option<usize> {
        self.steps.iter().rposition(|step| step.is_hardened())
    }

    /// The path written as `/i/j'…`.
    #[must_use]
    pub fn to_suffix(&self, marker: HardenedMarker) -> String {
        let mut text = String::new();
        for step in &self.steps {
            // Writing to a String cannot fail.
            write!(text, "/{}", step.index()).ok();
            if step.is_hardened() {
                text.push(marker.character());
            }
        }
        text
    }

    /// The path written as `m/i/j'…`, as `getaddressinfo` shows it.
    #[must_use]
    pub fn to_master_path(&self, marker: HardenedMarker) -> String {
        format!("m{}", self.to_suffix(marker))
    }
}

/// Why one element of a path was refused, with the message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyPathError {
    /// The text.
    pub message: String,
}

/// One path element: a decimal index below 2^31, then `'` or `h` when hardened. Returns the step
/// and the marker it used, if hardened.
///
/// # Errors
///
/// [`KeyPathError`] with the message.
pub fn parse_key_path_element(
    element: &str,
) -> Result<(ChildNumber, Option<HardenedMarker>), KeyPathError> {
    if element.is_empty() {
        return Err(KeyPathError {
            message: format!("Key path value '{element}' is not valid"),
        });
    }
    let (digits, marker) = match element.as_bytes().last() {
        Some(b'\'') => (
            element.get(..element.len().saturating_sub(1)).unwrap_or(""),
            Some(HardenedMarker::Apostrophe),
        ),
        Some(b'h') => (
            element.get(..element.len().saturating_sub(1)).unwrap_or(""),
            Some(HardenedMarker::Letter),
        ),
        Some(_) | None => (element, None),
    };
    let Some(number) = parse_decimal_u32(digits) else {
        return Err(KeyPathError {
            message: format!("Key path value '{element}' is not a valid uint32"),
        });
    };
    if number >= HARDENED_FLAG {
        return Err(KeyPathError {
            message: format!("Key path value {number} is out of range"),
        });
    }
    let step = match marker {
        Some(_) => ChildNumber::hardened(number),
        None => ChildNumber::normal(number),
    };
    Ok((step, marker))
}

/// A path of its own, such as `m/84h/0h`, the `m` said or not; a last `/` changes nothing.
#[must_use]
pub fn parse_key_path(text: &str) -> Option<KeyPath> {
    let mut path = KeyPath::default();
    let text = text.strip_suffix('/').unwrap_or(text);
    if text.is_empty() {
        return Some(path);
    }
    for (position, element) in text.split('/').enumerate() {
        if position == 0 && element == "m" {
            continue;
        }
        let (step, _marker) = parse_key_path_element(element).ok()?;
        path.push(step);
    }
    Some(path)
}

/// A decimal `u32`: digits only, an optional leading `+` refused like any other sign, no overflow.
fn parse_decimal_u32(digits: &str) -> Option<u32> {
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    digits.parse::<u32>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passing_a_hardened_and_a_normal_element_parse() {
        assert_eq!(
            parse_key_path_element("84h"),
            Ok((ChildNumber::hardened(84), Some(HardenedMarker::Letter)))
        );
        assert_eq!(
            parse_key_path_element("1'"),
            Ok((ChildNumber::hardened(1), Some(HardenedMarker::Apostrophe)))
        );
        assert_eq!(
            parse_key_path_element("7"),
            Ok((ChildNumber::normal(7), None))
        );
    }

    #[test]
    fn breaking_bad_elements_get_the_messages() {
        assert_eq!(
            parse_key_path_element("").unwrap_err().message,
            "Key path value '' is not valid"
        );
        assert_eq!(
            parse_key_path_element("x1").unwrap_err().message,
            "Key path value 'x1' is not a valid uint32"
        );
        assert_eq!(
            parse_key_path_element("-1").unwrap_err().message,
            "Key path value '-1' is not a valid uint32"
        );
        assert_eq!(
            parse_key_path_element("2147483648").unwrap_err().message,
            "Key path value 2147483648 is out of range"
        );
        assert_eq!(
            parse_key_path_element("4294967296h").unwrap_err().message,
            "Key path value '4294967296h' is not a valid uint32"
        );
    }

    #[test]
    fn neutral_the_marker_does_not_change_the_step() {
        let (letter, _) = parse_key_path_element("44h").unwrap();
        let (apostrophe, _) = parse_key_path_element("44'").unwrap();
        assert_eq!(letter, apostrophe);
    }

    #[test]
    fn inverse_a_path_written_then_read_is_the_same() {
        let path = KeyPath::from_steps(vec![
            ChildNumber::hardened(86),
            ChildNumber::hardened(1),
            ChildNumber::hardened(0),
            ChildNumber::normal(1),
        ]);
        let written = path.to_suffix(HardenedMarker::Letter);
        assert_eq!(written, "/86h/1h/0h/1");
        let mut read = KeyPath::empty();
        for element in written.split('/').skip(1) {
            read.push(parse_key_path_element(element).unwrap().0);
        }
        assert_eq!(read, path);
    }

    #[test]
    fn derived_the_last_hardened_position_and_the_master_path() {
        let path = KeyPath::from_steps(vec![
            ChildNumber::hardened(84),
            ChildNumber::hardened(1),
            ChildNumber::normal(0),
        ]);
        assert_eq!(path.last_hardened_position(), Some(1));
        assert_eq!(
            path.to_master_path(HardenedMarker::Apostrophe),
            "m/84'/1'/0"
        );
        assert!(!KeyPath::empty().has_hardened_step());
    }
}
