//! The replies of Tor's control port, read as untrusted data: lines of a three-digit code, and
//! `KEY=value` arguments whose values may be quoted.

use std::collections::BTreeMap;
use std::fmt;

use zeroize::{Zeroize, Zeroizing};

use crate::secret_bytes;

/// The command succeeded.
pub const REPLY_OK: u16 = 250;
/// Tor does not know the command.
pub const REPLY_UNRECOGNIZED_COMMAND: u16 = 510;
/// Tor does not know an argument of the command.
pub const REPLY_UNRECOGNIZED_ARGUMENT: u16 = 512;
/// The first code of the events Tor sends by itself.
const FIRST_EVENT_CODE: u16 = 600;

/// The longest line read, in bytes: the control port's own bound on a command.
pub const MAX_LINE_BYTES: usize = 100_000;
/// The most lines of one reply.
pub const MAX_REPLY_LINES: usize = 1_000;
/// The digits of a code.
const CODE_DIGITS: usize = 3;

/// One reply, whole. The key of the service may be in it: it is never shown, and wiped once it is read.
#[derive(Clone, PartialEq, Eq)]
pub struct ControlReply {
    pub code: u16,
    /// What follows the code on each line.
    pub lines: Vec<Vec<u8>>,
}

impl fmt::Debug for ControlReply {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let line_count = self.lines.len();
        write!(formatter, "ControlReply({}, {line_count} lines)", self.code)
    }
}

impl Drop for ControlReply {
    fn drop(&mut self) {
        self.lines.zeroize();
    }
}

impl ControlReply {
    #[must_use]
    pub const fn is_ok(&self) -> bool {
        self.code == REPLY_OK
    }
}

/// Why the control port's bytes are not read further.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplyError {
    /// A line longer than [`MAX_LINE_BYTES`].
    LineTooLong,
    /// A reply of more than [`MAX_REPLY_LINES`].
    TooManyLines,
    /// A line that does not start with three digits and a separator.
    NotAReply,
}

impl fmt::Display for ReplyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReplyError::LineTooLong => {
                write!(formatter, "a line of more than {MAX_LINE_BYTES} bytes")
            }
            ReplyError::TooManyLines => {
                write!(formatter, "a reply of more than {MAX_REPLY_LINES} lines")
            }
            ReplyError::NotAReply => formatter.write_str("a line that starts with no code"),
        }
    }
}

impl std::error::Error for ReplyError {}

/// The bytes received, taken apart into replies as they come. None of those that were read stays.
#[derive(Default)]
pub struct ReplyReader {
    unread: Vec<u8>,
    /// The lines of the reply under way.
    lines: Vec<Vec<u8>>,
    /// Whether the lines received are data, up to one that is a dot alone.
    is_in_data: bool,
}

impl Drop for ReplyReader {
    fn drop(&mut self) {
        self.unread.zeroize();
        self.lines.zeroize();
    }
}

impl ReplyReader {
    /// Takes `received` after the bytes before it.
    pub fn take_in(&mut self, received: &[u8]) {
        secret_bytes::append(&mut self.unread, received);
    }

    /// The next whole reply; `None` until more bytes come. The events Tor sends by itself are
    /// passed over: the node asks for none.
    ///
    /// # Errors
    ///
    /// [`ReplyError`]: the connection is of no use any more.
    pub fn next_reply(&mut self) -> Result<Option<ControlReply>, ReplyError> {
        while let Some(line) = self.next_line()? {
            if self.lines.len() >= MAX_REPLY_LINES {
                return Err(ReplyError::TooManyLines);
            }
            if self.is_in_data {
                self.is_in_data = line != b".";
                self.lines.push(line);
                continue;
            }
            let line = Zeroizing::new(line);
            let (code, separator, text) = parts_of(&line)?;
            self.lines.push(text.to_vec());
            match separator {
                b' ' => {
                    let lines = std::mem::take(&mut self.lines);
                    if code < FIRST_EVENT_CODE {
                        return Ok(Some(ControlReply { code, lines }));
                    }
                }
                b'+' => self.is_in_data = true,
                b'-' => {}
                _ => return Err(ReplyError::NotAReply),
            }
        }
        Ok(None)
    }

    /// The next whole line, without its end.
    fn next_line(&mut self) -> Result<Option<Vec<u8>>, ReplyError> {
        let end = self.unread.iter().position(|byte| *byte == b'\n');
        let line_bytes = end.unwrap_or(self.unread.len());
        if line_bytes > MAX_LINE_BYTES {
            return Err(ReplyError::LineTooLong);
        }
        let Some(end) = end else {
            return Ok(None);
        };
        let line = self.unread.get(..end).unwrap_or_default();
        let line = line.strip_suffix(b"\r").unwrap_or(line).to_vec();
        secret_bytes::take_away_first(&mut self.unread, end.saturating_add(1));
        Ok(Some(line))
    }
}

/// The code of a line, what separates it from the text, and the text.
fn parts_of(line: &[u8]) -> Result<(u16, u8, &[u8]), ReplyError> {
    let (code_digits, rest) = line
        .split_at_checked(CODE_DIGITS)
        .ok_or(ReplyError::NotAReply)?;
    let (separator, text) = rest.split_first().ok_or(ReplyError::NotAReply)?;
    if !code_digits.iter().all(u8::is_ascii_digit) {
        return Err(ReplyError::NotAReply);
    }
    let code_text = std::str::from_utf8(code_digits).map_err(|_| ReplyError::NotAReply)?;
    let code = code_text.parse().map_err(|_| ReplyError::NotAReply)?;
    Ok((code, *separator, text))
}

/// The first word of a line, and what follows the space after it.
#[must_use]
pub fn split_first_word(line: &[u8]) -> (&[u8], &[u8]) {
    let Some(space) = line.iter().position(|byte| *byte == b' ') else {
        return (line, &[]);
    };
    let (word, rest) = line.split_at(space);
    (word, rest.get(1..).unwrap_or_default())
}

/// The arguments `KEY=value KEY="quoted value" …` of a line, up to the first word that is none;
/// `None` when a quoted value does not end, or when the last word is no argument.
#[must_use]
pub fn arguments_of(text: &[u8]) -> Option<BTreeMap<Vec<u8>, Vec<u8>>> {
    let mut arguments = BTreeMap::new();
    let mut rest = text;
    while !rest.is_empty() {
        let key_end = rest.iter().position(|byte| matches!(byte, b'=' | b' '))?;
        let (key, after_key) = rest.split_at(key_end);
        let (separator, after_separator) = after_key.split_first()?;
        if *separator == b' ' {
            // What follows is of a later version of Tor.
            break;
        }
        let (value, after_value) = match after_separator.split_first() {
            Some((b'"', quoted)) => take_quoted(quoted)?,
            Some(_) | None => take_unquoted(after_separator),
        };
        arguments.insert(key.to_vec(), value);
        rest = after_value.strip_prefix(b" ").unwrap_or(after_value);
    }
    Some(arguments)
}

/// A value up to the next space, and what follows it.
fn take_unquoted(text: &[u8]) -> (Vec<u8>, &[u8]) {
    let end = text
        .iter()
        .position(|byte| *byte == b' ')
        .unwrap_or(text.len());
    let (value, rest) = text.split_at(end);
    (value.to_vec(), rest)
}

/// The value inside the quotes, `text` starting after the first, and what follows the last.
fn take_quoted(text: &[u8]) -> Option<(Vec<u8>, &[u8])> {
    // All the room that it may take: a list that grows leaves a copy of a key where it was.
    let mut value = Vec::with_capacity(text.len());
    let mut rest = text;
    loop {
        let (byte, after) = rest.split_first()?;
        match byte {
            b'"' => return Some((value, after)),
            b'\\' => {
                let (escaped, after_escape) = take_escaped(after)?;
                value.push(escaped);
                rest = after_escape;
            }
            _ => {
                value.push(*byte);
                rest = after;
            }
        }
    }
}

/// The byte an escape writes, `text` starting after the backslash: a letter of C, one to three
/// octal digits, or any other byte for itself.
fn take_escaped(text: &[u8]) -> Option<(u8, &[u8])> {
    let (first, after_first) = text.split_first()?;
    let byte = match first {
        b'n' => b'\n',
        b't' => b'\t',
        b'r' => b'\r',
        b'0'..=b'7' => return Some(take_octal(text)),
        other => *other,
    };
    Some((byte, after_first))
}

/// The byte one to three octal digits write at the start of `text`: two at most when the first is
/// above 3, since three would not fit in a byte.
fn take_octal(text: &[u8]) -> (u8, &[u8]) {
    const LONGEST: usize = 3;
    let mut value = 0_u8;
    let mut digit_count = 0;
    for digit in text.iter().take(LONGEST) {
        let is_octal = matches!(digit, b'0'..=b'7');
        let Some(eightfold) = value.checked_mul(8).filter(|_| is_octal) else {
            break;
        };
        value = eightfold.saturating_add(digit.saturating_sub(b'0'));
        digit_count += 1;
    }
    (value, text.get(digit_count..).unwrap_or_default())
}

#[cfg(test)]
#[path = "control_reply_tests.rs"]
mod tests;
