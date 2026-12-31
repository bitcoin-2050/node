//! The configuration file: one `name=value` per line, `#` for a comment, `[section]` for a network,
//! `noname=1` to negate.

use super::SettingsError;
use super::argument_lines::without_its_secret;

/// Bytes the node trims around names and values (`" \t\r\n"`).
const TRIMMED: &[char] = &[' ', '\t', '\r', '\n'];
/// Where a comment starts.
const COMMENT_START: char = '#';
/// The option the node refuses a `#` in, for it would be cut.
const PASSWORD_OPTION: &str = "rpcpassword";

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

/// The entries of a configuration file's `text`, in order.
///
/// # Errors
///
/// [`SettingsError::ConfigLine`]: a line with a leading `-`, without `=`, or a password cut by a
/// comment; with the reason.
pub fn parse_config(text: &str) -> Result<Vec<ConfigEntry>, SettingsError> {
    let mut entries = Vec::new();
    let mut section: Option<String> = None;
    for (index, raw_line) in text.lines().enumerate() {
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
        entries.push(entry);
    }
    Ok(entries)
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
