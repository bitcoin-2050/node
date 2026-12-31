//! The JSON the node writes: members in the order they were pushed, numbers kept as the text they
//! were made from, so that an amount reads `50.00000000` and a real number reads as C++ streams
//! print it with a precision of 16.

use bitcoin2050_primitives::constants::COIN_SATS;

use crate::wallet::keys::secret_text::SecretText;

/// Significant digits of a real number.
const REAL_SIGNIFICANT_DIGITS: i32 = 16;
/// Below this decimal exponent, `%g` switches to the scientific form (C standard, `fprintf`,
/// conversion `g`).
const SCIENTIFIC_BELOW_EXPONENT: i32 = -4;
/// Spaces per level of an indented document.
pub const PRETTY_INDENT_SPACES: usize = 4;
/// Hexadecimal digits that write one byte.
const HEX_DIGITS_PER_BYTE: usize = 2;
/// Bits one hexadecimal digit writes.
const HEX_DIGIT_BITS: u32 = 4;
/// The bits of a byte that its second digit writes.
const LOW_DIGIT: u8 = 0x0f;

/// The room that an answer with a secret starts with: that of the descriptors of an ordinary wallet. A larger one moves, and wipes what it leaves.
const ROOM_OF_A_SECRET_ANSWER_BYTES: usize = 8 * 1024;

/// Where a value is written.
trait Written {
    fn push(&mut self, character: char);
    fn push_str(&mut self, part: &str);
}

impl Written for String {
    fn push(&mut self, character: char) {
        String::push(self, character);
    }

    fn push_str(&mut self, part: &str) {
        String::push_str(self, part);
    }
}

impl Written for SecretText {
    fn push(&mut self, character: char) {
        SecretText::push(self, character);
    }

    fn push_str(&mut self, part: &str) {
        SecretText::push_str(self, part);
    }
}

/// A JSON value written by the node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Json {
    Null,
    /// `true` or `false`.
    Bool(bool),
    /// A number, kept as its text.
    Number(JsonNumber),
    String(String),
    /// A string that holds a private key, or that may repeat one: wiped once it is answered.
    Secret(SecretText),
    Array(Vec<Json>),
    /// An object, its members in order.
    Object(JsonObject),
    /// JSON text written by one of the node's own writers (the `block-template` crate's template
    /// writer), inserted as it is.
    Verbatim(String),
}

/// The text of a JSON number, made only by the constructors below, so that it is always a valid
/// JSON number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonNumber(String);

impl JsonNumber {
    /// The number's text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// An object: members in the order they were added.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JsonObject {
    members: Vec<(String, Json)>,
}

impl JsonObject {
    /// An empty object.
    #[must_use]
    pub fn new() -> JsonObject {
        JsonObject::default()
    }

    /// Adds a member at the end.
    pub fn push(&mut self, name: &str, value: Json) {
        self.members.push((name.to_owned(), value));
    }

    /// Adds every member of `other` at the end, in its order.
    pub fn push_all(&mut self, other: JsonObject) {
        self.members.extend(other.members);
    }

    /// The members, in order.
    #[must_use]
    pub fn members(&self) -> &[(String, Json)] {
        &self.members
    }

    /// The value of the first member named `name`.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&Json> {
        for (member_name, value) in &self.members {
            if member_name == name {
                return Some(value);
            }
        }
        None
    }

    /// The value of the first member named `name`, to change it.
    pub fn get_mut(&mut self, name: &str) -> Option<&mut Json> {
        for (member_name, value) in &mut self.members {
            if member_name == name {
                return Some(value);
            }
        }
        None
    }

    /// Whether the object has no member.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.members.is_empty()
    }
}

impl From<JsonObject> for Json {
    fn from(object: JsonObject) -> Json {
        Json::Object(object)
    }
}

impl Json {
    /// A string value.
    #[must_use]
    pub fn string(text: &str) -> Json {
        Json::String(text.to_owned())
    }

    /// An unsigned integer.
    #[must_use]
    pub fn unsigned(value: u64) -> Json {
        Json::Number(JsonNumber(value.to_string()))
    }

    /// A signed integer.
    #[must_use]
    pub fn signed(value: i64) -> Json {
        Json::Number(JsonNumber(value.to_string()))
    }

    /// An amount in satoshis, written in bitcoins with eight decimals.
    #[must_use]
    pub fn amount(amount_sats: i64) -> Json {
        Json::Number(JsonNumber(format_amount(amount_sats)))
    }

    /// A real number, written: 16 significant digits, the shorter of the fixed and scientific forms
    /// as C's `%g` chooses.
    #[must_use]
    pub fn real(value: f64) -> Json {
        Json::Number(JsonNumber(format_real(value)))
    }

    /// JSON text the node's own writers produced, kept as it is.
    #[must_use]
    pub fn verbatim(text: String) -> Json {
        Json::Verbatim(text)
    }

    /// Whether a part of it is a [`Json::Secret`].
    fn holds_a_secret(&self) -> bool {
        match self {
            Json::Secret(_) => true,
            Json::Array(items) => items.iter().any(Json::holds_a_secret),
            Json::Object(object) => {
                let mut values = object.members.iter().map(|(_name, value)| value);
                values.any(Json::holds_a_secret)
            }
            Json::Null | Json::Bool(_) | Json::Number(_) | Json::String(_) | Json::Verbatim(_) => {
                false
            }
        }
    }

    /// The compact text, then `end`, as an answer carries them. One that holds a secret leaves no copy of it while it is written: whoever sends it wipes
    /// it.
    #[must_use]
    pub(crate) fn to_answer(&self, end: &str) -> String {
        if self.holds_a_secret() {
            let mut answer = SecretText::with_room(ROOM_OF_A_SECRET_ANSWER_BYTES);
            self.write_compact(&mut answer);
            answer.push_str(end);
            return answer.into_string();
        }
        let mut answer = self.to_compact_string();
        answer.push_str(end);
        answer
    }

    /// The compact text of the value: no space.
    #[must_use]
    pub fn to_compact_string(&self) -> String {
        let mut text = String::new();
        self.write_compact(&mut text);
        text
    }

    /// The text of the value indented by [`PRETTY_INDENT_SPACES`].
    #[must_use]
    pub fn to_pretty_string(&self) -> String {
        let mut text = String::new();
        self.write_pretty(&mut text, 0);
        text
    }

    fn write_compact(&self, text: &mut impl Written) {
        match self {
            Json::Null => text.push_str("null"),
            Json::Bool(value) => text.push_str(if *value { "true" } else { "false" }),
            Json::Number(number) => text.push_str(number.as_str()),
            Json::Verbatim(written) => text.push_str(written),
            Json::String(value) => push_escaped(text, value),
            Json::Secret(value) => push_escaped(text, value),
            Json::Array(items) => {
                text.push('[');
                for (index, item) in items.iter().enumerate() {
                    if index > 0 {
                        text.push(',');
                    }
                    item.write_compact(text);
                }
                text.push(']');
            }
            Json::Object(object) => {
                text.push('{');
                for (index, (name, value)) in object.members.iter().enumerate() {
                    if index > 0 {
                        text.push(',');
                    }
                    push_escaped(text, name);
                    text.push(':');
                    value.write_compact(text);
                }
                text.push('}');
            }
        }
    }

    /// A container breaks the line after it opens and closes at its parent's indent, empty or not.
    fn write_pretty(&self, text: &mut impl Written, depth: usize) {
        match self {
            Json::Array(items) => {
                text.push_str("[\n");
                for (index, item) in items.iter().enumerate() {
                    push_indent(text, depth.saturating_add(1));
                    item.write_pretty(text, depth.saturating_add(1));
                    push_separator(text, index, items.len());
                }
                push_indent(text, depth);
                text.push(']');
            }
            Json::Object(object) => {
                text.push_str("{\n");
                let member_count = object.members.len();
                for (index, (name, value)) in object.members.iter().enumerate() {
                    push_indent(text, depth.saturating_add(1));
                    push_escaped(text, name);
                    text.push_str(": ");
                    value.write_pretty(text, depth.saturating_add(1));
                    push_separator(text, index, member_count);
                }
                push_indent(text, depth);
                text.push('}');
            }
            Json::Null
            | Json::Bool(_)
            | Json::Number(_)
            | Json::String(_)
            | Json::Secret(_)
            | Json::Verbatim(_) => {
                self.write_compact(text);
            }
        }
    }
}

fn push_indent(text: &mut impl Written, depth: usize) {
    let space_count = depth.saturating_mul(PRETTY_INDENT_SPACES);
    for _ in 0..space_count {
        text.push(' ');
    }
}

fn push_separator(text: &mut impl Written, index: usize, count: usize) {
    if index.saturating_add(1) < count {
        text.push(',');
    }
    text.push('\n');
}

/// A quoted string, escaped.
fn push_escaped(text: &mut impl Written, value: &str) {
    text.push('"');
    let mut rest = value;
    // What needs no escape is copied at once: it is nearly all of what the node writes.
    while let Some(position) = rest.bytes().position(is_escaped) {
        let (plain, escaped) = rest.split_at(position);
        text.push_str(plain);
        let mut characters = escaped.chars();
        if let Some(character) = characters.next() {
            push_escape_of(text, character);
        }
        rest = characters.as_str();
    }
    text.push_str(rest);
    text.push('"');
}

/// Whether a byte is a character that JSON text escapes: all of them are ASCII.
fn is_escaped(byte: u8) -> bool {
    byte.is_ascii_control() || byte == b'"' || byte == b'\\'
}

fn push_escape_of(text: &mut impl Written, character: char) {
    match character {
        '"' => text.push_str("\\\""),
        '\\' => text.push_str("\\\\"),
        '\u{08}' => text.push_str("\\b"),
        '\t' => text.push_str("\\t"),
        '\n' => text.push_str("\\n"),
        '\u{0c}' => text.push_str("\\f"),
        '\r' => text.push_str("\\r"),
        control => text.push_str(&format!("\\u{:04x}", u32::from(control))),
    }
}

/// `-1.50000000` for -150,000,000 satoshis.
fn format_amount(amount_sats: i64) -> String {
    let sign = if amount_sats < 0 { "-" } else { "" };
    let magnitude = amount_sats.unsigned_abs();
    let coin = COIN_SATS.unsigned_abs();
    let whole_bitcoins = magnitude / coin;
    let remainder_sats = magnitude % coin;
    format!("{sign}{whole_bitcoins}.{remainder_sats:08}")
}

/// `value` as C's `%.16g` writes it.
fn format_real(value: f64) -> String {
    if value == 0.0 || !value.is_finite() {
        return "0".to_owned();
    }
    let scientific = format!("{:.*e}", digits_after_point(), value);
    let Some((mantissa, exponent_text)) = scientific.split_once('e') else {
        return scientific;
    };
    let Ok(exponent) = exponent_text.parse::<i32>() else {
        return scientific;
    };
    if !(SCIENTIFIC_BELOW_EXPONENT..REAL_SIGNIFICANT_DIGITS).contains(&exponent) {
        let sign = if exponent < 0 { '-' } else { '+' };
        let trimmed = trim_fraction_zeros(mantissa);
        return format!("{trimmed}e{sign}{:02}", exponent.unsigned_abs());
    }
    let decimals = REAL_SIGNIFICANT_DIGITS
        .saturating_sub(1)
        .saturating_sub(exponent);
    let decimal_count = usize::try_from(decimals).unwrap_or(0);
    let fixed = format!("{value:.decimal_count$}");
    trim_fraction_zeros(&fixed).to_owned()
}

fn digits_after_point() -> usize {
    usize::try_from(REAL_SIGNIFICANT_DIGITS.saturating_sub(1)).unwrap_or(0)
}

/// `1.500` to `1.5`, `2.000` to `2`; a text without a point is kept.
fn trim_fraction_zeros(text: &str) -> &str {
    if !text.contains('.') {
        return text;
    }
    let without_zeros = text.trim_end_matches('0');
    without_zeros.trim_end_matches('.')
}

/// The Base64 form of `bytes`, with its padding.
#[must_use]
pub fn base64_string(bytes: &[u8]) -> String {
    let digits = crate::tools::cli::connection::encode_base64(bytes);
    digits.into_iter().map(char::from).collect()
}

/// The lowercase hexadecimal text of `bytes`.
#[must_use]
pub fn hex_string(bytes: &[u8]) -> String {
    hex_text_of(bytes.iter())
}

/// The two digits of each byte, written in place: a block in hexadecimal is a million of them, and a
/// formatter called for each one took longer than all the rest of the answer.
fn hex_text_of<'bytes>(bytes: impl ExactSizeIterator<Item = &'bytes u8>) -> String {
    let mut digits = vec![0; bytes.len().saturating_mul(HEX_DIGITS_PER_BYTE)];
    let (digit_pairs, _no_lone_digit) = digits.as_chunks_mut::<HEX_DIGITS_PER_BYTE>();
    for (pair, byte) in digit_pairs.iter_mut().zip(bytes) {
        *pair = [
            hex_digit(byte >> HEX_DIGIT_BITS),
            hex_digit(byte & LOW_DIGIT),
        ];
    }
    // Digits are ASCII: there is always a text.
    String::from_utf8(digits).unwrap_or_default()
}

/// The digit of a value under sixteen.
fn hex_digit(value: u8) -> u8 {
    if value < 10 {
        b'0' + value
    } else {
        b'a' + (value - 10)
    }
}

/// The lowercase hexadecimal text of `bytes` read backwards: how the node displays a hash.
#[must_use]
pub fn reversed_hex_string(bytes: &[u8]) -> String {
    hex_text_of(bytes.iter().rev())
}

/// The bytes of a hexadecimal text of even length, either case; `None` for anything else, an empty
/// text included.
#[must_use]
pub fn decode_hex(text: &str) -> Option<Vec<u8>> {
    if text.is_empty() || !text.len().is_multiple_of(HEX_DIGITS_PER_BYTE) {
        return None;
    }
    let (digit_pairs, _no_lone_digit) = text.as_bytes().as_chunks::<HEX_DIGITS_PER_BYTE>();
    let mut bytes = Vec::with_capacity(digit_pairs.len());
    for [high, low] in digit_pairs {
        let high_value = hex_digit_value(*high)?;
        let low_value = hex_digit_value(*low)?;
        bytes.push(high_value << HEX_DIGIT_BITS | low_value);
    }
    Some(bytes)
}

fn hex_digit_value(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        b'A'..=b'F' => Some(digit - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passing_amounts_are_written_with_eight_decimals() {
        assert_eq!(
            Json::amount(5_000_000_000).to_compact_string(),
            "50.00000000"
        );
        assert_eq!(Json::amount(1).to_compact_string(), "0.00000001");
        assert_eq!(Json::amount(0).to_compact_string(), "0.00000000");
    }

    #[test]
    fn passing_the_difficulty_of_regtest_is_written_whole() {
        let difficulty = f64::from(0xffff_u32) / f64::from(0x7f_ffff_u32) / 256.0 / 256.0 / 256.0;
        assert_eq!(
            Json::real(difficulty).to_compact_string(),
            "4.656542373906925e-10"
        );
    }

    #[test]
    fn inverse_every_byte_is_written_in_two_digits_and_read_back() {
        let every_byte: Vec<u8> = (0..=u8::MAX).collect();

        let text = hex_string(&every_byte);

        assert!(text.starts_with("000102030405060708090a0b0c0d0e0f10"));
        assert!(text.ends_with("f9fafbfcfdfeff"));
        assert_eq!(decode_hex(&text), Some(every_byte.clone()));
        let backwards = reversed_hex_string(&every_byte);
        assert!(backwards.starts_with("fffefdfc"));
        assert_eq!(backwards.len(), text.len());
    }

    #[test]
    fn derived_what_surrounds_an_escaped_character_is_kept() {
        let written = Json::string("é\"ü\\\u{1}\u{7f}\nend").to_compact_string();

        assert_eq!(written, r#""é\"ü\\\u0001\u007f\nend""#);
        assert_eq!(Json::string("").to_compact_string(), r#""""#);
    }

    #[test]
    fn breaking_odd_length_or_non_hex_text_is_not_decoded() {
        assert_eq!(decode_hex("abc"), None);
        assert_eq!(decode_hex("zz"), None);
        assert_eq!(decode_hex(""), None);
    }

    #[test]
    fn neutral_member_order_is_kept_as_pushed() {
        let mut object = JsonObject::new();
        object.push("zeta", Json::unsigned(1));
        object.push("alpha", Json::Null);
        assert_eq!(
            Json::from(object).to_compact_string(),
            "{\"zeta\":1,\"alpha\":null}"
        );
    }

    #[test]
    fn neutral_whole_reals_lose_their_point() {
        assert_eq!(Json::real(1.0).to_compact_string(), "1");
        assert_eq!(Json::real(0.5).to_compact_string(), "0.5");
        assert_eq!(Json::real(12_345.678).to_compact_string(), "12345.678");
        assert_eq!(Json::real(1.0e20).to_compact_string(), "1e+20");
    }

    #[test]
    fn inverse_hex_decodes_back_to_its_bytes() {
        let bytes = [0x00, 0xab, 0xff, 0x10];
        assert_eq!(decode_hex(&hex_string(&bytes)), Some(bytes.to_vec()));
        assert_eq!(reversed_hex_string(&[1, 2]), "0201");
    }

    #[test]
    fn derived_negative_amounts_and_escapes_follow_univalue() {
        assert_eq!(
            Json::amount(-150_000_000).to_compact_string(),
            "-1.50000000"
        );
        let text = Json::string("a\"b\\c\n\u{1}\u{7f}").to_compact_string();
        assert_eq!(text, "\"a\\\"b\\\\c\\n\\u0001\\u007f\"");
    }

    #[test]
    fn derived_pretty_form_indents_by_four_spaces() {
        let mut object = JsonObject::new();
        object.push("Position 1 (height)", Json::string("wrong"));
        let pretty = Json::from(object).to_pretty_string();
        assert_eq!(pretty, "{\n    \"Position 1 (height)\": \"wrong\"\n}");
    }

    /// An array or an object opens, breaks the line, then closes at the parent's indent, members or
    /// not.
    #[test]
    fn passing_empty_containers_are_written_pretty() {
        assert_eq!(Json::Array(Vec::new()).to_pretty_string(), "[\n]");
        assert_eq!(Json::from(JsonObject::new()).to_pretty_string(), "{\n}");
    }

    #[test]
    fn derived_a_nested_empty_container_closes_at_its_parents_indent() {
        let mut inner = JsonObject::new();
        inner.push("warnings", Json::Array(Vec::new()));
        let mut object = JsonObject::new();
        object.push("errors", Json::Array(Vec::new()));
        object.push("details", Json::from(inner));
        object.push("empty", Json::from(JsonObject::new()));
        let expected = "{\n    \"errors\": [\n    ],\n    \"details\": {\n        \"warnings\": [\n        ]\n    },\n    \"empty\": {\n    }\n}";
        assert_eq!(Json::from(object).to_pretty_string(), expected);
    }

    #[test]
    fn neutral_the_compact_form_of_empty_containers_is_unchanged() {
        assert_eq!(Json::Array(Vec::new()).to_compact_string(), "[]");
        assert_eq!(Json::from(JsonObject::new()).to_compact_string(), "{}");
    }

    /// The node's writer and that of the programs give the same text.
    #[test]
    fn inverse_the_pretty_form_is_the_programs_univalue_text() {
        let mut object = JsonObject::new();
        object.push(
            "list",
            Json::Array(vec![Json::Array(Vec::new()), Json::Null]),
        );
        object.push("none", Json::from(JsonObject::new()));
        object.push("text", Json::string("a\tb"));
        for value in [Json::from(object), Json::Array(Vec::new())] {
            let programs_text =
                crate::tools::univalue::JsonValue::from(&value).write_pretty(PRETTY_INDENT_SPACES);
            assert_eq!(value.to_pretty_string().into_bytes(), programs_text);
        }
    }

    #[test]
    fn breaking_a_wrong_type_lists_each_mismatch_in_the_pretty_form() {
        use crate::rpc::params::{ParamSpec, ParamType, check_types};
        let specs = [ParamSpec::required("height", ParamType::Number, "")];
        let error = check_types(&specs, &[serde_json::json!([])]).unwrap_err();
        assert_eq!(
            error.message,
            "Wrong type passed:\n{\n    \"Position 1 (height)\": \"JSON value of type array is not of expected type number\"\n}"
        );
    }

    /// What everybody may read is written as before, whether a secret stands beside it or not.
    #[test]
    fn neutral_an_answer_is_the_same_text_with_or_without_a_secret() {
        let answer_with = |value: Json| {
            let mut object = JsonObject::new();
            object.push("a \"name\"", Json::Array(vec![value, Json::Null]));
            object.push("line", Json::string("one\ntwo\u{1}"));
            Json::Object(object).to_answer("\n")
        };

        let secret = answer_with(Json::Secret(SecretText::of_parts(&["a \\ key"])));

        assert_eq!(secret, answer_with(Json::string("a \\ key")));
        assert_eq!(
            secret,
            "{\"a \\\"name\\\"\":[\"a \\\\ key\",null],\"line\":\"one\\ntwo\\u0001\"}\n"
        );
    }
}
