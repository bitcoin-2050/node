//! The command line, read by the rules.

use super::settings::SettingValue;
use super::{ArgFlags, ArgsManager};
use crate::tools::text::shown;

/// The negation prefix (`-nolisten`).
const NEGATION_PREFIX: &str = "no";
/// The word that ends the options.
const END_OF_OPTIONS: &[u8] = b"-";

/// A key taken apart (`KeyInfo`): its section, its name, and whether it was negated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyInfo {
    /// The section before the first `.`, empty for none.
    pub section: String,
    /// The option's name, without dash or negation.
    pub name: String,
    /// Whether the name started with `no`.
    pub is_negated: bool,
}

/// `section.noname` taken apart.
#[must_use]
pub fn interpret_key(key: &str) -> KeyInfo {
    let (section, rest) = match key.split_once('.') {
        Some((section, rest)) => (section.to_owned(), rest),
        None => (String::new(), key),
    };
    let (name, is_negated) = match rest.strip_prefix(NEGATION_PREFIX) {
        Some(name) => (name, true),
        None => (rest, false),
    };
    KeyInfo {
        section,
        name: name.to_owned(),
        is_negated,
    }
}

/// The value an option takes from what was written.
///
/// # Errors
///
/// The messages: a negation the option refuses, a value left out that it needs.
pub fn interpret_value(
    key: &KeyInfo,
    value: Option<&[u8]>,
    flags: ArgFlags,
) -> Result<SettingValue, String> {
    if key.is_negated {
        if flags.contains(ArgFlags::DISALLOW_NEGATION) {
            return Err(format!(
                "Negating of -{} is meaningless and therefore forbidden",
                key.name
            ));
        }
        // A double negation, `-nofoo=0`, sets the option.
        let is_double_negation = value.is_some_and(|text| !super::numbers::interpret_bool(text));
        if is_double_negation {
            return Ok(SettingValue::True);
        }
        return Ok(SettingValue::False);
    }
    let Some(text) = value else {
        if flags.contains(ArgFlags::DISALLOW_ELISION) {
            return Err(format!(
                "Can not set -{0} with no value. Please specify value with -{0}=value.",
                key.name
            ));
        }
        return Ok(SettingValue::Text(Vec::new()));
    };
    Ok(SettingValue::Text(text.to_vec()))
}

impl ArgsManager {
    /// Reads `words`, the program's name left out: each option until the first word without a dash,
    /// which starts the command and takes every word after it.
    ///
    /// # Errors
    ///
    /// The message: an undeclared option or command, an option with a section, a value the option
    /// refuses.
    pub fn parse_parameters(&mut self, words: &[Vec<u8>]) -> Result<(), String> {
        self.settings.command_line.clear();
        for (position, word) in words.iter().enumerate() {
            if is_finder_serial_number(word) {
                continue;
            }
            if word.as_slice() == END_OF_OPTIONS {
                break;
            }
            let (key, inline_value) = split_value(word);
            if key.first() != Some(&b'-') {
                self.take_command(key, word, words.get(position.saturating_add(1)..))?;
                break;
            }
            self.take_option(key, inline_value, word)?;
        }
        Ok(())
    }

    /// The first word without a dash, and the words after it.
    fn take_command(
        &mut self,
        key: &[u8],
        word: &[u8],
        rest: Option<&[Vec<u8>]>,
    ) -> Result<(), String> {
        if !self.accepts_any_command && self.command.is_empty() {
            let is_declared_command = self
                .flags_of(&shown(key))
                .is_some_and(|flags| flags.contains(ArgFlags::COMMAND));
            if !is_declared_command {
                return Err(format!("Invalid command '{}'", shown(word)));
            }
        }
        self.command.push(key.to_vec());
        self.command
            .extend(rest.unwrap_or_default().iter().cloned());
        Ok(())
    }

    fn take_option(
        &mut self,
        key: &[u8],
        inline_value: Option<&[u8]>,
        word: &[u8],
    ) -> Result<(), String> {
        let without_double_dash = match key.strip_prefix(b"--") {
            Some(rest) => rest,
            None => key.get(1..).unwrap_or_default(),
        };
        let key_info = interpret_key(&shown(without_double_dash));
        let flags = self.flags_of(&format!("-{}", key_info.name));
        let (Some(flags), true) = (flags, key_info.section.is_empty()) else {
            return Err(format!("Invalid parameter {}", shown(word)));
        };
        let value = interpret_value(&key_info, inline_value, flags)?;
        self.settings
            .command_line
            .entry(key_info.name)
            .or_default()
            .push(value);
        Ok(())
    }
}

/// `name=value` split at the first `=`.
fn split_value(word: &[u8]) -> (&[u8], Option<&[u8]>) {
    match word.iter().position(|byte| *byte == b'=') {
        Some(position) => {
            let (key, with_equals) = word.split_at(position);
            (key, with_equals.get(1..))
        }
        None => (word, None),
    }
}

/// macOS's process serial number, which Finder adds when a downloaded program is first opened
/// (`-psn_…`)
fn is_finder_serial_number(word: &[u8]) -> bool {
    cfg!(target_os = "macos") && word.starts_with(b"-psn_")
}
