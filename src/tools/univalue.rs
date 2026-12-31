//! JSON values that keep the order of their members and the writing of their numbers, so that the
//! programs print the same bytes every time.

use std::fmt;

use crate::whole_number::read_whole_number;

mod reader;
#[cfg(test)]
mod tests;

pub use reader::parse;

/// One JSON value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonValue {
    Null,
    /// `true` or `false`.
    Bool(bool),
    /// A number, as the text it was read or written with.
    Number(String),
    /// A string, as bytes.
    Text(Vec<u8>),
    Array(Vec<JsonValue>),
    /// An object: its keys in order, duplicates kept.
    Object(Vec<(Vec<u8>, JsonValue)>),
}

impl From<&crate::rpc::json::Json> for JsonValue {
    /// The node's RPC value, to be written by the programs' writer: numbers keep their text.
    fn from(value: &crate::rpc::json::Json) -> JsonValue {
        use crate::rpc::json::Json;
        match value {
            Json::Null => JsonValue::Null,
            Json::Bool(flag) => JsonValue::Bool(*flag),
            Json::Number(number) => JsonValue::Number(number.as_str().to_owned()),
            Json::String(text) => JsonValue::Text(text.as_bytes().to_vec()),
            Json::Secret(text) => JsonValue::Text(text.as_bytes().to_vec()),
            Json::Array(elements) => {
                JsonValue::Array(elements.iter().map(JsonValue::from).collect())
            }
            Json::Object(object) => JsonValue::Object(
                object
                    .members()
                    .iter()
                    .map(|(name, member)| (name.as_bytes().to_vec(), JsonValue::from(member)))
                    .collect(),
            ),
            Json::Verbatim(text) => parse(text.as_bytes()).unwrap_or(JsonValue::Null),
        }
    }
}

/// The value the accessors give for a missing member.
pub static NULL_VALUE: JsonValue = JsonValue::Null;

/// The indentation a result is printed with.
pub const RESULT_INDENT_SPACES: usize = 2;

/// Why a typed accessor refused a value, in the words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonAccessError {
    /// The value is of another type.
    WrongType {
        /// The type found.
        found: &'static str,
        /// The type asked for.
        expected: &'static str,
    },
    /// A number that is no integer of the type asked for.
    IntegerOutOfRange,
    /// A number that is no double (`get_real`).
    DoubleOutOfRange,
    /// Asked for the elements of a value that is neither an object nor an array.
    NotObjectOrArray,
}

impl fmt::Display for JsonAccessError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            JsonAccessError::WrongType { found, expected } => write!(
                formatter,
                "JSON value of type {found} is not of expected type {expected}"
            ),
            JsonAccessError::IntegerOutOfRange => formatter.write_str("JSON integer out of range"),
            JsonAccessError::DoubleOutOfRange => formatter.write_str("JSON double out of range"),
            JsonAccessError::NotObjectOrArray => {
                formatter.write_str("JSON value is not an object or array as expected")
            }
        }
    }
}

impl std::error::Error for JsonAccessError {}

/// An integer type a number is read as.
pub trait JsonInteger: Sized + std::str::FromStr {}

impl JsonInteger for i32 {}
impl JsonInteger for i64 {}
impl JsonInteger for u8 {}
impl JsonInteger for u16 {}
impl JsonInteger for u32 {}
impl JsonInteger for u64 {}

impl JsonValue {
    /// A string value from text.
    #[must_use]
    pub fn text(text: &str) -> JsonValue {
        JsonValue::Text(text.as_bytes().to_vec())
    }

    /// An integer value, written.
    #[must_use]
    pub fn integer(number: i64) -> JsonValue {
        JsonValue::Number(number.to_string())
    }

    /// An empty object.
    #[must_use]
    pub fn new_object() -> JsonValue {
        JsonValue::Object(Vec::new())
    }

    #[must_use]
    pub fn type_name(&self) -> &'static str {
        match self {
            JsonValue::Null => "null",
            JsonValue::Bool(_) => "bool",
            JsonValue::Number(_) => "number",
            JsonValue::Text(_) => "string",
            JsonValue::Array(_) => "array",
            JsonValue::Object(_) => "object",
        }
    }

    /// Whether the value is `null`.
    #[must_use]
    pub fn is_null(&self) -> bool {
        matches!(self, JsonValue::Null)
    }

    /// Whether the value is a string.
    #[must_use]
    pub fn is_text(&self) -> bool {
        matches!(self, JsonValue::Text(_))
    }

    /// Whether the value is a number.
    #[must_use]
    pub fn is_number(&self) -> bool {
        matches!(self, JsonValue::Number(_))
    }

    /// Whether the value is an object.
    #[must_use]
    pub fn is_object(&self) -> bool {
        matches!(self, JsonValue::Object(_))
    }

    /// The member `key` of an object, the first one if repeated, or `null`.
    #[must_use]
    pub fn get(&self, key: &str) -> &JsonValue {
        let JsonValue::Object(members) = self else {
            return &NULL_VALUE;
        };
        for (member_key, member_value) in members {
            if member_key.as_slice() == key.as_bytes() {
                return member_value;
            }
        }
        &NULL_VALUE
    }

    /// The element at `index` of an array or object, or `null`.
    #[must_use]
    pub fn element_at(&self, index: usize) -> &JsonValue {
        match self {
            JsonValue::Array(elements) => elements.get(index).unwrap_or(&NULL_VALUE),
            JsonValue::Object(members) => members
                .get(index)
                .map_or(&NULL_VALUE, |(_, member_value)| member_value),
            JsonValue::Null | JsonValue::Bool(_) | JsonValue::Number(_) | JsonValue::Text(_) => {
                &NULL_VALUE
            }
        }
    }

    /// The number of elements or members; 0 for any other value (`size()`, which is what `empty()`
    /// tests).
    #[must_use]
    pub fn element_count(&self) -> usize {
        match self {
            JsonValue::Array(elements) => elements.len(),
            JsonValue::Object(members) => members.len(),
            JsonValue::Null | JsonValue::Bool(_) | JsonValue::Number(_) | JsonValue::Text(_) => 0,
        }
    }

    /// The value's text: a string's bytes, a number's text, `1` for true, nothing for false, null,
    /// arrays and objects.
    #[must_use]
    pub fn value_text(&self) -> Vec<u8> {
        match self {
            JsonValue::Text(bytes) => bytes.clone(),
            JsonValue::Number(text) => text.as_bytes().to_vec(),
            JsonValue::Bool(true) => b"1".to_vec(),
            JsonValue::Bool(false)
            | JsonValue::Null
            | JsonValue::Array(_)
            | JsonValue::Object(_) => Vec::new(),
        }
    }

    /// The string's bytes.
    ///
    /// # Errors
    ///
    /// [`JsonAccessError::WrongType`] for any other value.
    pub fn get_text(&self) -> Result<&[u8], JsonAccessError> {
        match self {
            JsonValue::Text(bytes) => Ok(bytes),
            other => Err(other.wrong_type("string")),
        }
    }

    /// The boolean (`get_bool`).
    ///
    /// # Errors
    ///
    /// [`JsonAccessError::WrongType`] for any other value.
    pub fn get_bool(&self) -> Result<bool, JsonAccessError> {
        match self {
            JsonValue::Bool(value) => Ok(*value),
            other => Err(other.wrong_type("bool")),
        }
    }

    /// The integer the number's whole text spells.
    ///
    /// # Errors
    ///
    /// [`JsonAccessError::WrongType`] for a value that is no number,
    /// [`JsonAccessError::IntegerOutOfRange`] for a number that is no integer of `T`.
    pub fn get_integer<T: JsonInteger>(&self) -> Result<T, JsonAccessError> {
        let JsonValue::Number(text) = self else {
            return Err(self.wrong_type("number"));
        };
        read_whole_number(text).ok_or(JsonAccessError::IntegerOutOfRange)
    }

    /// The number as a double (`get_real`).
    ///
    /// # Errors
    ///
    /// [`JsonAccessError::WrongType`] for a value that is no number,
    /// [`JsonAccessError::DoubleOutOfRange`] when the text is no finite double.
    pub fn get_real(&self) -> Result<f64, JsonAccessError> {
        let JsonValue::Number(text) = self else {
            return Err(self.wrong_type("number"));
        };
        let value = text
            .parse::<f64>()
            .map_err(|_| JsonAccessError::DoubleOutOfRange)?;
        if !value.is_finite() {
            return Err(JsonAccessError::DoubleOutOfRange);
        }
        Ok(value)
    }

    /// The members of an object.
    ///
    /// # Errors
    ///
    /// [`JsonAccessError::WrongType`] for any other value.
    pub fn get_members(&self) -> Result<&[(Vec<u8>, JsonValue)], JsonAccessError> {
        match self {
            JsonValue::Object(members) => Ok(members),
            other => Err(other.wrong_type("object")),
        }
    }

    /// The elements of an array.
    ///
    /// # Errors
    ///
    /// [`JsonAccessError::NotObjectOrArray`] for a value that is neither; an object's values are
    /// given by [`JsonValue::get_members`].
    pub fn get_elements(&self) -> Result<Vec<&JsonValue>, JsonAccessError> {
        match self {
            JsonValue::Array(elements) => Ok(elements.iter().collect()),
            JsonValue::Object(members) => Ok(members.iter().map(|(_, value)| value).collect()),
            JsonValue::Null | JsonValue::Bool(_) | JsonValue::Number(_) | JsonValue::Text(_) => {
                Err(JsonAccessError::NotObjectOrArray)
            }
        }
    }

    /// The object itself.
    ///
    /// # Errors
    ///
    /// [`JsonAccessError::WrongType`] for any other value.
    pub fn get_object(&self) -> Result<&JsonValue, JsonAccessError> {
        if self.is_object() {
            return Ok(self);
        }
        Err(self.wrong_type("object"))
    }

    fn wrong_type(&self, expected: &'static str) -> JsonAccessError {
        JsonAccessError::WrongType {
            found: self.type_name(),
            expected,
        }
    }

    /// Sets `key` to `value`, in place if the key is there, else at the end.
    pub fn push_key_value(&mut self, key: impl AsRef<[u8]>, value: JsonValue) {
        let JsonValue::Object(members) = self else {
            return;
        };
        let key = key.as_ref();
        for (member_key, member_value) in members.iter_mut() {
            if member_key.as_slice() == key {
                *member_value = value;
                return;
            }
        }
        members.push((key.to_vec(), value));
    }

    /// Appends `key` and `value` even if the key is there already.
    pub fn push_key_value_end(&mut self, key: Vec<u8>, value: JsonValue) {
        if let JsonValue::Object(members) = self {
            members.push((key, value));
        }
    }

    /// The value on one line, as `write()` writes it.
    #[must_use]
    pub fn write_compact(&self) -> Vec<u8> {
        let mut output = Vec::new();
        self.write_into(&mut output, 0, 1);
        output
    }

    /// The value indented by `indent_spaces`, as `write(indent_spaces)` writes it.
    #[must_use]
    pub fn write_pretty(&self, indent_spaces: usize) -> Vec<u8> {
        let mut output = Vec::new();
        self.write_into(&mut output, indent_spaces, 1);
        output
    }

    fn write_into(&self, output: &mut Vec<u8>, indent_spaces: usize, indent_level: usize) {
        match self {
            JsonValue::Null => output.extend_from_slice(b"null"),
            JsonValue::Bool(true) => output.extend_from_slice(b"true"),
            JsonValue::Bool(false) => output.extend_from_slice(b"false"),
            JsonValue::Number(text) => output.extend_from_slice(text.as_bytes()),
            JsonValue::Text(bytes) => write_quoted(output, bytes),
            JsonValue::Array(elements) => {
                write_array(output, elements, indent_spaces, indent_level);
            }
            JsonValue::Object(members) => {
                write_object(output, members, indent_spaces, indent_level);
            }
        }
    }
}

/// `"` + the escaped bytes + `"`.
fn write_quoted(output: &mut Vec<u8>, bytes: &[u8]) {
    output.push(b'"');
    for byte in bytes {
        write_escaped_byte(output, *byte);
    }
    output.push(b'"');
}

/// One byte: the two-character escapes of JSON for backspace, tab, newline, form feed and carriage
/// return, `\u00XX` for the other control bytes and DEL, a backslash before `"` and `\`, every
/// other byte as it is.
fn write_escaped_byte(output: &mut Vec<u8>, byte: u8) {
    const DELETE: u8 = 0x7f;
    const FIRST_PRINTABLE: u8 = 0x20;
    match byte {
        0x08 => output.extend_from_slice(b"\\b"),
        b'\t' => output.extend_from_slice(b"\\t"),
        b'\n' => output.extend_from_slice(b"\\n"),
        0x0c => output.extend_from_slice(b"\\f"),
        b'\r' => output.extend_from_slice(b"\\r"),
        b'"' => output.extend_from_slice(b"\\\""),
        b'\\' => output.extend_from_slice(b"\\\\"),
        control if control < FIRST_PRINTABLE || control == DELETE => {
            output.extend_from_slice(format!("\\u{control:04x}").as_bytes());
        }
        other => output.push(other),
    }
}

fn write_indent(output: &mut Vec<u8>, indent_spaces: usize, indent_level: usize) {
    let space_count = indent_spaces.saturating_mul(indent_level);
    output.resize(output.len().saturating_add(space_count), b' ');
}

fn write_array(
    output: &mut Vec<u8>,
    elements: &[JsonValue],
    indent_spaces: usize,
    indent_level: usize,
) {
    let is_pretty = indent_spaces > 0;
    output.push(b'[');
    if is_pretty {
        output.push(b'\n');
    }
    let last_position = elements.len().saturating_sub(1);
    for (position, element) in elements.iter().enumerate() {
        if is_pretty {
            write_indent(output, indent_spaces, indent_level);
        }
        element.write_into(output, indent_spaces, indent_level.saturating_add(1));
        if position != last_position {
            output.push(b',');
        }
        if is_pretty {
            output.push(b'\n');
        }
    }
    if is_pretty {
        write_indent(output, indent_spaces, indent_level.saturating_sub(1));
    }
    output.push(b']');
}

fn write_object(
    output: &mut Vec<u8>,
    members: &[(Vec<u8>, JsonValue)],
    indent_spaces: usize,
    indent_level: usize,
) {
    let is_pretty = indent_spaces > 0;
    output.push(b'{');
    if is_pretty {
        output.push(b'\n');
    }
    let last_position = members.len().saturating_sub(1);
    for (position, (key, value)) in members.iter().enumerate() {
        if is_pretty {
            write_indent(output, indent_spaces, indent_level);
        }
        write_quoted(output, key);
        output.push(b':');
        if is_pretty {
            output.push(b' ');
        }
        value.write_into(output, indent_spaces, indent_level.saturating_add(1));
        if position != last_position {
            output.push(b',');
        }
        if is_pretty {
            output.push(b'\n');
        }
    }
    if is_pretty {
        write_indent(output, indent_spaces, indent_level.saturating_sub(1));
    }
    output.push(b'}');
}
