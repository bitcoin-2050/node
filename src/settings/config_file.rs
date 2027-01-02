//! The configuration file: one `name=value` per line, `#` for a comment, `[section]` for a network,
//! `noname=1` to negate.

use super::SettingsError;
use super::argument_lines::without_its_secret;
use super::registry::find_option;

/// Bytes the node trims around names and values (`" \t\r\n"`).
const TRIMMED: &[char] = &[' ', '\t', '\r', '\n'];
/// Where a comment starts.
const COMMENT_START: char = '#';
/// The option the node refuses a `#` in, for it would be cut.
const PASSWORD_OPTION: &str = "rpcpassword";

/// What some editors of Windows write before a text in UTF-8.
const UTF_8_MARK: &[u8] = b"\xef\xbb\xbf";

/// One `name=value` of the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigEntry {
    /// The network section it stands in, if any.
    pub section: Option<String>,
    /// The name, as written.
    pub name: String,
    /// The value, trimmed.
    pub value: String,
    /// Its line, from 1.
    pub line: usize,
}

/// The lines of a file's `text`, in any encoding: what is not UTF-8 reads as U+FFFD.
pub(super) fn lines_of(text: &[u8]) -> Vec<String> {
    let whole = String::from_utf8_lossy(without_its_mark(text));
    whole.lines().map(str::to_owned).collect()
}

/// `text` without the mark of its encoding: read as a part of the first name, it would have the node pass over that setting, the proxy maybe.
fn without_its_mark(text: &[u8]) -> &[u8] {
    text.strip_prefix(UTF_8_MARK).unwrap_or(text)
}

/// The entries of a configuration file's `text`, in order. A comment, and what the node does not read, may be in any encoding.
///
/// # Errors
///
/// [`SettingsError::ConfigLine`]: a file with a zero byte, as in UTF-16, a line with a leading `-`, without `=`, a password cut by a
/// comment, or an option whose value is not UTF-8; with the reason.
pub fn parse_config(text: impl AsRef<[u8]>) -> Result<Vec<ConfigEntry>, SettingsError> {
    let text = text.as_ref();
    refuse_utf_16(text)?;
    let mut entries = Vec::new();
    let mut section: Option<String> = None;
    let bytes_of_lines = text.split(|byte| *byte == b'\n');
    for (index, (raw_line, line_bytes)) in lines_of(text).iter().zip(bytes_of_lines).enumerate() {
        let line = index.saturating_add(1);
        let (content, has_comment) = content_of(raw_line);
        if content.is_empty() {
            continue;
        }
        if let Some(name) = section_between_brackets(content) {
            section = Some(name.to_owned());
            continue;
        }
        let entry = parse_entry(content, line, has_comment, section.as_deref())?;
        if is_read_by_the_node(&entry.name) && !is_utf8_before_a_comment(line_bytes) {
            return Err(SettingsError::ConfigLine {
                line,
                reason: format!(
                    "parse error on line {line}: the value of {} is not written in UTF-8. Save the file in UTF-8, or write this value with plain letters",
                    entry.name
                ),
            });
        }
        entries.push(entry);
    }
    Ok(entries)
}

/// Refuses a file with a zero byte, as an editor of Windows saves one in UTF-16: no name of it would read, and the node would start without any of its settings,
/// its proxy included.
fn refuse_utf_16(text: &[u8]) -> Result<(), SettingsError> {
    let Some(place) = text.iter().position(|byte| *byte == 0) else {
        return Ok(());
    };
    let before = text.get(..place).unwrap_or_default();
    let line = before.split(|byte| *byte == b'\n').count();
    Err(SettingsError::ConfigLine {
        line,
        reason: format!(
            "parse error on line {line}: the file is not text in UTF-8, in UTF-16 maybe. Save it in UTF-8"
        ),
    })
}

/// Whether `name`, negated or not, is an option: a value that is not UTF-8 would be another one, a wrong password or the folder of somebody else.
fn is_read_by_the_node(name: &str) -> bool {
    let negated = name.strip_prefix("no").and_then(find_option);
    find_option(name).or(negated).is_some()
}

fn is_utf8_before_a_comment(line: &[u8]) -> bool {
    let mut parts = line.split(|byte| char::from(*byte) == COMMENT_START);
    parts
        .next()
        .is_none_or(|content| std::str::from_utf8(content).is_ok())
}

/// What a line says, and whether a comment comes after it.
pub(super) fn content_of(raw_line: &str) -> (&str, bool) {
    let (content, has_comment) = match raw_line.split_once(COMMENT_START) {
        Some((before_comment, _)) => (before_comment, true),
        None => (raw_line, false),
    };
    (content.trim_matches(TRIMMED), has_comment)
}

/// The section that begins with a line of this content, if one does.
pub(super) fn section_between_brackets(content: &str) -> Option<&str> {
    content.strip_prefix('[')?.strip_suffix(']')
}

/// One `name=value` line. Outside any section, `section.name` takes its section from the name; inside
/// one, a name with a point is the whole of it, and is no option.
fn parse_entry(
    content: &str,
    line: usize,
    has_comment: bool,
    section: Option<&str>,
) -> Result<ConfigEntry, SettingsError> {
    let refused = |reason: String| SettingsError::ConfigLine { line, reason };
    let shown = without_its_secret(content);
    if content.starts_with('-') {
        return Err(refused(format!(
            "parse error on line {line}: {shown}, options in configuration file must be specified without leading -"
        )));
    }
    let Some((written_name, value)) = content.split_once('=') else {
        let looks_negated = content.len() >= 2 && content.starts_with("no");
        let reason = if looks_negated {
            format!(
                "parse error on line {line}: {shown}, if you intended to specify a negated option, use {shown}=1 instead"
            )
        } else {
            format!("parse error on line {line}: {shown}")
        };
        return Err(refused(reason));
    };
    let written_name = written_name.trim_matches(TRIMMED);
    if has_comment && written_name.contains(PASSWORD_OPTION) {
        return Err(refused(format!(
            "parse error on line {line}, using # in rpcpassword can be ambiguous and should be avoided"
        )));
    }
    let (entry_section, name) = match (section, written_name.split_once('.')) {
        (Some(section), _) => (Some(section.to_owned()), written_name),
        (None, Some((named_section, name))) => (Some(named_section.to_owned()), name),
        (None, None) => (None, written_name),
    };
    Ok(ConfigEntry {
        section: entry_section,
        name: name.to_owned(),
        value: value.trim_matches(TRIMMED).to_owned(),
        line,
    })
}
