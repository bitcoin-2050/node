//! The JSON reader, rewritten: a tokenizer, then the same state machine of expected tokens, so that
//! exactly the texts the node accepts are accepted.

use super::JsonValue;
use crate::secret_bytes;

/// The bound on nesting (`MAX_JSON_DEPTH`, PHP's).
const MAX_JSON_DEPTH: usize = 512;
/// Hexadecimal digits of a `\u` escape.
const UNICODE_ESCAPE_DIGITS: usize = 4;

/// One token of the text.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    ObjectOpen,
    ObjectClose,
    ArrayOpen,
    ArrayClose,
    Colon,
    Comma,
    Null,
    True,
    False,
    Number(String),
    Text(Vec<u8>),
}

impl Token {
    /// What the next token's checks need to know of this one.
    fn kind_for_next(&self) -> LastToken {
        match self {
            Token::Comma => LastToken::Comma,
            Token::ArrayOpen => LastToken::ArrayOpen,
            Token::ObjectOpen
            | Token::ObjectClose
            | Token::ArrayClose
            | Token::Colon
            | Token::Null
            | Token::True
            | Token::False
            | Token::Number(_)
            | Token::Text(_) => LastToken::Other,
        }
    }

    /// A token that is a whole value.
    fn is_value(&self) -> bool {
        matches!(
            self,
            Token::Null | Token::True | Token::False | Token::Number(_) | Token::Text(_)
        )
    }
}

/// What the previous token was, as far as the commas and closings check it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LastToken {
    Comma,
    ArrayOpen,
    Other,
}

/// What the tokenizer found at a position.
enum Scanned {
    /// A token, and the position after it.
    Token(Token, usize),
    /// Only whitespace was left.
    End,
    /// A refused token.
    Refused,
}

/// The tokens the state machine expects next.
#[expect(
    clippy::struct_excessive_bools,
    reason = "five independent expectations, one field each"
)]
#[derive(Debug, Clone, Copy, Default)]
struct Expectations {
    object_name: bool,
    colon: bool,
    array_value: bool,
    value: bool,
    not_value: bool,
}

/// An array or object being read, with the key read before its next value.
struct OpenContainer {
    value: JsonValue,
    pending_key: Option<Vec<u8>>,
}

/// JSON whitespace.
fn is_json_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | b'\r')
}

/// The value `text` holds, or `None` where `read` returns false.
#[must_use]
pub fn parse(text: &[u8]) -> Option<JsonValue> {
    let mut reader = Reader {
        text,
        position: 0,
        stack: Vec::new(),
        expectations: Expectations::default(),
        result: None,
    };
    reader.read_value()?;
    match next_token(text, reader.position) {
        Scanned::End => reader.result,
        Scanned::Token(..) | Scanned::Refused => None,
    }
}

struct Reader<'text> {
    text: &'text [u8],
    position: usize,
    stack: Vec<OpenContainer>,
    expectations: Expectations,
    result: Option<JsonValue>,
}

impl Reader<'_> {
    /// Reads tokens until the first value is complete (`do … while (!stack.empty())`).
    fn read_value(&mut self) -> Option<()> {
        let mut last_token = LastToken::Other;
        loop {
            let Scanned::Token(token, end) = next_token(self.text, self.position) else {
                return None;
            };
            self.position = end;
            self.check_expected(&token)?;
            let this_token = token.kind_for_next();
            self.apply(token, last_token)?;
            last_token = this_token;
            if self.stack.is_empty() {
                return Some(());
            }
        }
    }

    /// The checks of the expected tokens, before the token is applied.
    fn check_expected(&mut self, token: &Token) -> Option<()> {
        let is_value_open =
            token.is_value() || matches!(token, Token::ObjectOpen | Token::ArrayOpen);
        let expectations = &mut self.expectations;
        if expectations.value {
            if !is_value_open {
                return None;
            }
            expectations.value = false;
        } else if expectations.array_value {
            if !(is_value_open || *token == Token::ArrayClose) {
                return None;
            }
            expectations.array_value = false;
        } else if expectations.object_name {
            if !matches!(token, Token::ObjectClose | Token::Text(_)) {
                return None;
            }
        } else if expectations.colon {
            if *token != Token::Colon {
                return None;
            }
            expectations.colon = false;
        } else if *token == Token::Colon {
            return None;
        }
        if expectations.not_value {
            if is_value_open {
                return None;
            }
            expectations.not_value = false;
        }
        Some(())
    }

    /// The token's effect on the containers being read.
    fn apply(&mut self, token: Token, last_token: LastToken) -> Option<()> {
        let follows_comma = last_token == LastToken::Comma;
        match token {
            Token::ObjectOpen => self.open(JsonValue::Object(Vec::new())),
            Token::ArrayOpen => self.open(JsonValue::Array(Vec::new())),
            Token::ObjectClose => self.close(follows_comma, true),
            Token::ArrayClose => self.close(follows_comma, false),
            Token::Colon => self.colon(),
            Token::Comma => self.comma(last_token),
            Token::Null => self.push_scalar(JsonValue::Null),
            Token::True => self.push_scalar(JsonValue::Bool(true)),
            Token::False => self.push_scalar(JsonValue::Bool(false)),
            Token::Number(text) => self.push_scalar(JsonValue::Number(text)),
            Token::Text(bytes) => self.text_token(bytes),
        }
    }

    fn open(&mut self, container: JsonValue) -> Option<()> {
        let is_object = container.is_object();
        self.stack.push(OpenContainer {
            value: container,
            pending_key: None,
        });
        if self.stack.len() > MAX_JSON_DEPTH {
            return None;
        }
        if is_object {
            self.expectations.object_name = true;
        } else {
            self.expectations.array_value = true;
        }
        Some(())
    }

    fn close(&mut self, follows_comma: bool, is_object_close: bool) -> Option<()> {
        if follows_comma {
            return None;
        }
        let top = self.stack.pop()?;
        if top.value.is_object() != is_object_close {
            return None;
        }
        self.expectations.object_name = false;
        self.expectations.not_value = true;
        self.attach(top.value)
    }

    fn colon(&mut self) -> Option<()> {
        let top = self.stack.last()?;
        if !top.value.is_object() {
            return None;
        }
        self.expectations.value = true;
        Some(())
    }

    fn comma(&mut self, last_token: LastToken) -> Option<()> {
        let top = self.stack.last()?;
        if matches!(last_token, LastToken::Comma | LastToken::ArrayOpen) {
            return None;
        }
        if top.value.is_object() {
            self.expectations.object_name = true;
        } else {
            self.expectations.array_value = true;
        }
        Some(())
    }

    fn text_token(&mut self, bytes: Vec<u8>) -> Option<()> {
        if self.expectations.object_name {
            let top = self.stack.last_mut()?;
            top.pending_key = Some(bytes);
            self.expectations.object_name = false;
            self.expectations.colon = true;
            self.expectations.not_value = true;
            return Some(());
        }
        self.push_scalar(JsonValue::Text(bytes))
    }

    fn push_scalar(&mut self, value: JsonValue) -> Option<()> {
        if self.stack.is_empty() {
            self.result = Some(value);
            return Some(());
        }
        self.expectations.not_value = true;
        self.attach(value)
    }

    /// Adds a finished value to the container on top, or makes it the result.
    fn attach(&mut self, value: JsonValue) -> Option<()> {
        let Some(top) = self.stack.last_mut() else {
            self.result = Some(value);
            return Some(());
        };
        match &mut top.value {
            JsonValue::Array(elements) => elements.push(value),
            JsonValue::Object(members) => {
                let key = top.pending_key.take()?;
                members.push((key, value));
            }
            JsonValue::Null | JsonValue::Bool(_) | JsonValue::Number(_) | JsonValue::Text(_) => {
                return None;
            }
        }
        Some(())
    }
}

/// The token at `position` and where it ends.
fn next_token(text: &[u8], position: usize) -> Scanned {
    let mut start = position;
    while text.get(start).copied().is_some_and(is_json_space) {
        start = start.saturating_add(1);
    }
    let Some(&first_byte) = text.get(start) else {
        return Scanned::End;
    };
    let after_first = start.saturating_add(1);
    let scanned = match first_byte {
        b'{' => Some((Token::ObjectOpen, after_first)),
        b'}' => Some((Token::ObjectClose, after_first)),
        b'[' => Some((Token::ArrayOpen, after_first)),
        b']' => Some((Token::ArrayClose, after_first)),
        b':' => Some((Token::Colon, after_first)),
        b',' => Some((Token::Comma, after_first)),
        b'n' | b't' | b'f' => keyword_token(text, start),
        b'-' | b'0'..=b'9' => number_token(text, start),
        b'"' => string_token(text, start),
        _ => None,
    };
    match scanned {
        Some((token, end)) => Scanned::Token(token, end),
        None => Scanned::Refused,
    }
}

fn keyword_token(text: &[u8], start: usize) -> Option<(Token, usize)> {
    let rest = text.get(start..)?;
    for (word, token) in [
        (b"null".as_slice(), Token::Null),
        (b"true".as_slice(), Token::True),
        (b"false".as_slice(), Token::False),
    ] {
        if rest.starts_with(word) {
            return Some((token, start.saturating_add(word.len())));
        }
    }
    None
}

/// The byte at `position`, or 0 past the end
fn byte_or_nul(text: &[u8], position: usize) -> u8 {
    text.get(position).copied().unwrap_or(0)
}

/// A number token, checked: no leading zero before a digit, a digit after `-` unless the text ends
/// there, digits after `.` and after the exponent.
fn number_token(text: &[u8], start: usize) -> Option<(Token, usize)> {
    let is_negative = byte_or_nul(text, start) == b'-';
    let first_digit_position = if is_negative {
        start.saturating_add(1)
    } else {
        start
    };
    let first_digit = byte_or_nul(text, first_digit_position);
    let after_first_digit = byte_or_nul(text, first_digit_position.saturating_add(1));
    if first_digit == b'0' && after_first_digit.is_ascii_digit() {
        return None;
    }
    let mut position = start.saturating_add(1);
    let has_more = |checked: usize| checked < text.len();
    if is_negative && has_more(position) && !byte_or_nul(text, position).is_ascii_digit() {
        return None;
    }
    position = skip_digits(text, position);
    if has_more(position) && byte_or_nul(text, position) == b'.' {
        position = position.saturating_add(1);
        if !byte_or_nul(text, position).is_ascii_digit() || !has_more(position) {
            return None;
        }
        position = skip_digits(text, position);
    }
    if has_more(position) && matches!(byte_or_nul(text, position), b'e' | b'E') {
        position = position.saturating_add(1);
        if has_more(position) && matches!(byte_or_nul(text, position), b'-' | b'+') {
            position = position.saturating_add(1);
        }
        if !byte_or_nul(text, position).is_ascii_digit() || !has_more(position) {
            return None;
        }
        position = skip_digits(text, position);
    }
    let number_bytes = text.get(start..position)?;
    let number_text = String::from_utf8(number_bytes.to_vec()).ok()?;
    Some((Token::Number(number_text), position))
}

fn skip_digits(text: &[u8], mut position: usize) -> usize {
    while text.get(position).is_some_and(u8::is_ascii_digit) {
        position = position.saturating_add(1);
    }
    position
}

/// A string token: escapes resolved, bytes passed through the UTF-8 filter.
fn string_token(text: &[u8], start: usize) -> Option<(Token, usize)> {
    const FIRST_PRINTABLE: u8 = 0x20;
    let mut position = start.saturating_add(1);
    let mut filter = Utf8Filter::default();
    loop {
        position = position.saturating_add(push_plain_run(text.get(position..)?, &mut filter));
        let byte = *text.get(position)?;
        if byte < FIRST_PRINTABLE {
            return None;
        }
        if byte == b'"' {
            position = position.saturating_add(1);
            break;
        }
        if byte != b'\\' {
            filter.push_byte(byte);
            position = position.saturating_add(1);
            continue;
        }
        position = position.saturating_add(1);
        position = read_escape(text, position, &mut filter)?;
    }
    let bytes = filter.finish()?;
    Some((Token::Text(bytes), position))
}

/// Letters looked at together: a processor does it in a step or two.
const LETTERS_AT_ONCE: usize = 32;

/// 1 for a byte that a string does not hold as it is, a quote, an escape or what is no letter of ASCII, and 0 for the others. A sum, and not a question
/// after another: this is what lets a processor look at many bytes together.
fn special_count(byte: u8) -> u8 {
    u8::from(byte < b' ') + u8::from(byte > b'~') + u8::from(byte == b'"') + u8::from(byte == b'\\')
}

/// Hands over at once the letters of `rest` that stand for themselves, up to the first that does not; how many they are. A long text, a block in
/// hexadecimal, is nothing else.
fn push_plain_run(rest: &[u8], filter: &mut Utf8Filter) -> usize {
    let (groups, _) = rest.as_chunks::<LETTERS_AT_ONCE>();
    let is_all_plain = |group: &&[u8; LETTERS_AT_ONCE]| {
        let specials: u8 = group.iter().map(|byte| special_count(*byte)).sum();
        specials == 0
    };
    let whole_groups = groups.iter().take_while(is_all_plain).count();
    let checked = whole_groups.saturating_mul(LETTERS_AT_ONCE);
    let after_the_groups = rest.get(checked..).unwrap_or_default();
    let last_letters = after_the_groups
        .iter()
        .take_while(|byte| special_count(**byte) == 0);
    let length = checked.saturating_add(last_letters.count());
    filter.push_plain(rest.get(..length).unwrap_or_default());
    length
}

/// The escape whose letter is at `position`; where the string goes on after it.
fn read_escape(text: &[u8], position: usize, filter: &mut Utf8Filter) -> Option<usize> {
    let letter = *text.get(position)?;
    let resolved = match letter {
        b'"' => b'"',
        b'\\' => b'\\',
        b'/' => b'/',
        b'b' => 0x08,
        b'f' => 0x0c,
        b'n' => b'\n',
        b'r' => b'\r',
        b't' => b'\t',
        b'u' => {
            let digits_start = position.saturating_add(1);
            let digits_end = digits_start.saturating_add(UNICODE_ESCAPE_DIGITS);
            // The node asks for one byte more than the digits (`raw + 1 + 4 >= end`).
            if digits_end >= text.len() {
                return None;
            }
            let code_point = hexadecimal_value(text.get(digits_start..digits_end)?)?;
            filter.push_code_point(code_point);
            return Some(digits_end);
        }
        _ => return None,
    };
    filter.push_byte(resolved);
    Some(position.saturating_add(1))
}

fn hexadecimal_value(digits: &[u8]) -> Option<u32> {
    const HEX_RADIX: u32 = 16;
    let mut value = 0_u32;
    for digit in digits {
        let digit_value = char::from(*digit).to_digit(HEX_RADIX)?;
        value = value.checked_mul(HEX_RADIX)?.checked_add(digit_value)?;
    }
    Some(value)
}

/// `JSONUTF8StringFilter`: decodes UTF-8 sequences, joins UTF-16 surrogate pairs from `\u` escapes,
/// and refuses a cut sequence or a lone surrogate.
#[derive(Debug, Default)]
struct Utf8Filter {
    output: Vec<u8>,
    has_error: bool,
    code_point: u32,
    remaining_shift: u32,
    first_surrogate: Option<u32>,
}

impl Utf8Filter {
    /// Several bytes that are each a letter of ASCII.
    fn push_plain(&mut self, letters: &[u8]) {
        if self.remaining_shift == 0 {
            secret_bytes::append(&mut self.output, letters);
            return;
        }
        for letter in letters {
            self.push_byte(*letter);
        }
    }

    fn push_byte(&mut self, byte: u8) {
        const CONTINUATION_MASK: u8 = 0xc0;
        const CONTINUATION_TAG: u8 = 0x80;
        const BITS_PER_CONTINUATION: u32 = 6;
        if self.remaining_shift == 0 {
            self.start_sequence(byte);
            return;
        }
        if byte & CONTINUATION_MASK != CONTINUATION_TAG {
            self.has_error = true;
        }
        self.remaining_shift = self.remaining_shift.saturating_sub(BITS_PER_CONTINUATION);
        let payload = u32::from(byte & !CONTINUATION_MASK);
        self.code_point |= payload << self.remaining_shift;
        if self.remaining_shift == 0 {
            self.push_code_point(self.code_point);
        }
    }

    fn start_sequence(&mut self, byte: u8) {
        match byte {
            0x00..=0x7f => {
                secret_bytes::append(&mut self.output, &[byte]);
            }
            0x80..=0xbf | 0xf8..=0xff => self.has_error = true,
            0xc0..=0xdf => {
                self.code_point = u32::from(byte & 0x1f) << 6;
                self.remaining_shift = 6;
            }
            0xe0..=0xef => {
                self.code_point = u32::from(byte & 0x0f) << 12;
                self.remaining_shift = 12;
            }
            0xf0..=0xf7 => {
                self.code_point = u32::from(byte & 0x07) << 18;
                self.remaining_shift = 18;
            }
        }
    }

    fn push_code_point(&mut self, code_point: u32) {
        const FIRST_HIGH_SURROGATE: u32 = 0xd800;
        const FIRST_LOW_SURROGATE: u32 = 0xdc00;
        const AFTER_SURROGATES: u32 = 0xe000;
        if self.remaining_shift != 0 {
            self.has_error = true;
        }
        if (FIRST_HIGH_SURROGATE..FIRST_LOW_SURROGATE).contains(&code_point) {
            if self.first_surrogate.is_some() {
                self.has_error = true;
            } else {
                self.first_surrogate = Some(code_point);
            }
            return;
        }
        if (FIRST_LOW_SURROGATE..AFTER_SURROGATES).contains(&code_point) {
            let Some(high) = self.first_surrogate.take() else {
                self.has_error = true;
                return;
            };
            let high_bits = high.saturating_sub(FIRST_HIGH_SURROGATE) << 10;
            let low_bits = code_point.saturating_sub(FIRST_LOW_SURROGATE);
            self.append_code_point(0x1_0000 | high_bits | low_bits);
            return;
        }
        if self.first_surrogate.is_some() {
            self.has_error = true;
            return;
        }
        self.append_code_point(code_point);
    }

    /// The code point in UTF-8, whatever it is
    fn append_code_point(&mut self, code_point: u32) {
        let mut encoded = [0_u8; 4];
        let length = encode_utf8_unchecked(code_point, &mut encoded);
        if let Some(bytes) = encoded.get(..length) {
            secret_bytes::append(&mut self.output, bytes);
        }
    }

    fn finish(mut self) -> Option<Vec<u8>> {
        if self.remaining_shift != 0 || self.first_surrogate.is_some() {
            self.has_error = true;
        }
        if self.has_error {
            return None;
        }
        Some(self.output)
    }
}

/// The encoding of a code point up to 21 bits, without Rust's refusal of surrogates; the number of
/// bytes written.
fn encode_utf8_unchecked(code_point: u32, encoded: &mut [u8; 4]) -> usize {
    let low_six = |shift: u32| -> u8 { 0x80 | low_byte((code_point >> shift) & 0x3f) };
    match code_point {
        0..=0x7f => {
            encoded[0] = low_byte(code_point);
            1
        }
        0x80..=0x7ff => {
            encoded[0] = 0xc0 | low_byte(code_point >> 6);
            encoded[1] = low_six(0);
            2
        }
        0x800..=0xffff => {
            encoded[0] = 0xe0 | low_byte(code_point >> 12);
            encoded[1] = low_six(6);
            encoded[2] = low_six(0);
            3
        }
        0x1_0000..=0x1f_ffff => {
            encoded[0] = 0xf0 | low_byte(code_point >> 18);
            encoded[1] = low_six(12);
            encoded[2] = low_six(6);
            encoded[3] = low_six(0);
            4
        }
        _ => 0,
    }
}

/// The low eight bits, which the callers have already masked down to.
fn low_byte(value: u32) -> u8 {
    u8::try_from(value & 0xff).unwrap_or(0)
}
