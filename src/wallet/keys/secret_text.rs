//! A text that holds a private key.

use std::fmt;
use std::ops::Deref;

use zeroize::Zeroize;

use crate::secret_bytes;

/// A text that holds a private key, or anything else that only its owner may read: wiped when it goes, and never printed. One that grows wipes the place
/// that it leaves.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretText(String);

impl SecretText {
    /// An empty text with room for `room_bytes`.
    #[must_use]
    pub fn with_room(room_bytes: usize) -> SecretText {
        SecretText(String::with_capacity(room_bytes))
    }

    /// The text of `parts`, one after the other.
    #[must_use]
    pub fn of_parts(parts: &[&str]) -> SecretText {
        let mut text = SecretText::with_room(parts.iter().map(|part| part.len()).sum());
        for part in parts {
            text.push_str(part);
        }
        text
    }

    /// Adds `part` at the end.
    pub fn push_str(&mut self, part: &str) {
        if self.0.capacity().saturating_sub(self.0.len()) < part.len() {
            let mut bytes = std::mem::take(&mut self.0).into_bytes();
            secret_bytes::make_room(&mut bytes, part.len());
            // They are those of a text.
            self.0 = String::from_utf8(bytes).unwrap_or_default();
        }
        self.0.push_str(part);
    }

    /// Adds `character` at the end.
    pub fn push(&mut self, character: char) {
        self.push_str(character.encode_utf8(&mut [0; char::MAX_LEN_UTF8]));
    }

    /// The text where it stands, which whoever takes it wipes.
    #[must_use]
    pub fn into_string(mut self) -> String {
        std::mem::take(&mut self.0)
    }
}

/// `text` where it stands: no copy of it is made.
impl From<String> for SecretText {
    fn from(text: String) -> SecretText {
        SecretText(text)
    }
}

impl Deref for SecretText {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl Drop for SecretText {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl PartialEq<&str> for SecretText {
    fn eq(&self, other: &&str) -> bool {
        self.0 == **other
    }
}

impl fmt::Debug for SecretText {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SecretText(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::SecretText;

    #[test]
    fn passing_a_text_is_its_parts_one_after_the_other() {
        let text = SecretText::of_parts(&["wpkh(", "a key", ")"]);

        assert_eq!(&*text, "wpkh(a key)");
        assert_eq!(text.0.capacity(), text.len());
    }

    #[test]
    fn breaking_a_text_printed_shows_nothing() {
        let text = SecretText::of_parts(&["a key"]);

        assert_eq!(format!("{text:?}"), "SecretText(..)");
    }

    /// Whatever room it starts with, and it never lets the library move it: that would leave a copy behind.
    #[test]
    fn neutral_the_room_at_the_start_changes_nothing() {
        for room_bytes in [0, 1, 7, 1_000] {
            let mut text = SecretText::with_room(room_bytes);
            for letter in ["a", " long part of the text", "", "z"] {
                text.push_str(letter);
            }
            assert_eq!(&*text, "a long part of the textz", "{room_bytes}");
        }
    }

    #[test]
    fn inverse_a_string_is_taken_and_given_back_without_a_copy() {
        let given = String::from("a key");
        let place = given.as_ptr();

        let text = SecretText::from(given).into_string();

        assert_eq!((text.as_str(), text.as_ptr()), ("a key", place));
    }

    #[test]
    fn derived_a_text_that_grows_doubles_its_room() {
        let mut text = SecretText::with_room(8);
        text.push_str("12345678");

        text.push_str("9");

        assert_eq!((&*text, text.0.capacity()), ("123456789", 16));
    }
}
