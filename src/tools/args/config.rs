//! The configuration file, read by the rules.

use std::path::{Path, PathBuf};

use super::ArgsManager;
use super::parse::{interpret_key, interpret_value};
use bitcoin2050_utxo_store::held_files;

use crate::settings::data_directory::CONFIG_FILE_NAME;
use crate::tools::text::{append, shown};

/// Bytes the node trims around a line, a name and a value.
const TRIMMED: &[u8] = b" \t\r\n";
/// Where a comment starts.
const COMMENT_START: u8 = b'#';
/// The option the node refuses a `#` in, for it would be cut.
const PASSWORD_OPTION: &str = "rpcpassword";

/// Why the configuration could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    /// The error text.
    Refused(String),
    /// Two networks named once the file is read
    ChainArgument(String),
}

/// One `name=value` of the file, the section already in front of the name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigOption {
    /// `section.name` or `name`.
    pub name: String,
    /// The value, trimmed.
    pub value: Vec<u8>,
}

/// The options of a configuration file's bytes.
///
/// # Errors
///
/// The message for the first line that does not read.
pub fn config_options(text: &[u8]) -> Result<Vec<ConfigOption>, String> {
    let mut options = Vec::new();
    let mut prefix = String::new();
    for (index, raw_line) in getline_split(text).into_iter().enumerate() {
        let line_number = index.saturating_add(1);
        let (content, has_comment) = match raw_line.iter().position(|byte| *byte == COMMENT_START) {
            Some(position) => (raw_line.get(..position).unwrap_or_default(), true),
            None => (raw_line, false),
        };
        let content = trim(content);
        if content.is_empty() {
            continue;
        }
        if let Some(section) = section_name(content) {
            prefix = format!("{}.", shown(section));
            continue;
        }
        let option = read_option(content, line_number, has_comment, &prefix)?;
        options.push(option);
    }
    Ok(options)
}

/// The lines: split at each newline, a last line without one kept,
/// nothing after a final newline.
fn getline_split(text: &[u8]) -> Vec<&[u8]> {
    let mut lines: Vec<&[u8]> = text.split(|byte| *byte == b'\n').collect();
    if text.ends_with(b"\n") || text.is_empty() {
        lines.pop();
    }
    lines
}

fn trim(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|byte| !TRIMMED.contains(byte))
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|byte| !TRIMMED.contains(byte))
        .map_or(start, |last| last.saturating_add(1));
    bytes.get(start..end).unwrap_or_default()
}

/// The name of a `[section]` line.
fn section_name(content: &[u8]) -> Option<&[u8]> {
    let inner = content.strip_prefix(b"[")?;
    inner.strip_suffix(b"]")
}

fn read_option(
    content: &[u8],
    line_number: usize,
    has_comment: bool,
    prefix: &str,
) -> Result<ConfigOption, String> {
    let content_text = shown(content);
    if content.starts_with(b"-") {
        return Err(format!(
            "parse error on line {line_number}: {content_text}, options in configuration file must be specified without leading -"
        ));
    }
    let Some(equals) = content.iter().position(|byte| *byte == b'=') else {
        let mut message = format!("parse error on line {line_number}: {content_text}");
        if content.len() >= 2 && content.starts_with(b"no") {
            append(
                &mut message,
                format_args!(
                    ", if you intended to specify a negated option, use {content_text}=1 instead"
                ),
            );
        }
        return Err(message);
    };
    let (written_name, with_equals) = content.split_at(equals);
    let name = format!("{prefix}{}", shown(trim(written_name)));
    let value = trim(with_equals.get(1..).unwrap_or_default());
    if has_comment && name.contains(PASSWORD_OPTION) {
        return Err(format!(
            "parse error on line {line_number}, using # in rpcpassword can be ambiguous and should be avoided"
        ));
    }
    Ok(ConfigOption {
        name,
        value: value.to_vec(),
    })
}

impl ArgsManager {
    /// The file's options added to the settings; an unknown name is skipped when `ignores_unknown`.
    ///
    /// # Errors
    ///
    /// The message: a line that does not read, `conf` in the file, a negation the option refuses,
    /// an unknown name when not ignored.
    pub fn read_config_text(&mut self, text: &[u8], ignores_unknown: bool) -> Result<(), String> {
        for option in config_options(text)? {
            let key = interpret_key(&option.name);
            if key.name == "conf" {
                return Err("conf cannot be set in the configuration file; use includeconf= if you want to include additional config files".to_owned());
            }
            let Some(flags) = self.flags_of(&format!("-{}", key.name)) else {
                if ignores_unknown {
                    continue;
                }
                return Err(format!("Invalid configuration value {}", option.name));
            };
            let value = interpret_value(&key, Some(&option.value), flags)?;
            self.settings
                .config
                .entry(key.section)
                .or_default()
                .entry(key.name)
                .or_default()
                .push(value);
        }
        Ok(())
    }

    /// Reads the configuration file: `-conf`, relative to the data directory, which must open; or
    /// `bitcoin.conf` there, which may be missing; nothing with `-noconf`.
    ///
    /// # Errors
    ///
    /// [`ConfigError`]: a file that cannot be read, a line that says nothing, or an unknown network.
    pub fn read_config_files(&mut self, ignores_unknown: bool) -> Result<(), ConfigError> {
        self.settings.config.clear();
        let config_path = self.config_path_from_options();
        self.config_path = Some(config_path.clone());
        if let Some(text) = self.open_config_file(&config_path)? {
            self.read_config_text(&text, ignores_unknown)
                .map_err(ConfigError::Refused)?;
            // The node names the network here to look for its `includeconf` lines, and its error is
            // thrown, not returned.
            self.chain_type_name().map_err(ConfigError::ChainArgument)?;
        }
        if !self.is_data_directory_valid() {
            return Err(ConfigError::Refused(format!(
                "specified data directory \"{}\" does not exist.",
                shown(&self.get_arg_or("-datadir", ""))
            )));
        }
        Ok(())
    }

    /// The file `-conf` names, or the default one, under the data directory.
    fn config_path_from_options(&self) -> PathBuf {
        let given = self.get_path_arg("-conf", Path::new(CONFIG_FILE_NAME));
        if given.is_absolute() || given.as_os_str().is_empty() {
            return given;
        }
        self.data_directory_base().join(given)
    }

    /// The file's bytes, `None` when it may be and is missing.
    fn open_config_file(&self, config_path: &Path) -> Result<Option<Vec<u8>>, ConfigError> {
        if config_path.as_os_str().is_empty() {
            return Ok(None);
        }
        if config_path.is_dir() {
            return Err(ConfigError::Refused(format!(
                "Config file \"{}\" is a directory.",
                config_path.display()
            )));
        }
        match held_files::read(config_path) {
            Ok(text) => Ok(Some(text)),
            Err(_) if !self.is_arg_set("-conf") => Ok(None),
            Err(_) => Err(ConfigError::Refused(format!(
                "specified config file \"{}\" could not be opened.",
                config_path.display()
            ))),
        }
    }

    /// The configuration file's path once read; empty before.
    #[must_use]
    pub fn config_file_path(&self) -> PathBuf {
        self.config_path.clone().unwrap_or_default()
    }
}
