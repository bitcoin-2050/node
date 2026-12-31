//! `-includeconf`: the files that the configuration file has read after itself.

use std::fmt;
use std::path::{Path, PathBuf};

use bitcoin2050_utxo_store::held_files;

use super::command_line::GivenValue;
use super::command_line::SWITCH_ON;
use super::config_file::{ConfigEntry, parse_config};
use super::sections::{WrittenSection, sections_of};
use super::{COMMAND_LINE_ERROR, INCLUDE_OPTION, SWITCH_OFF, SettingsError, command_line_value};

/// Why a file is not included.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IncludeRefusal {
    /// The command line names it: only the configuration file does.
    OnCommandLine { file: String },
    /// It cannot be read.
    Unreadable { file: String },
    /// It is a directory.
    Directory { path: PathBuf },
}

impl fmt::Display for IncludeRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IncludeRefusal::OnCommandLine { file } => {
                // `-includeconf` alone, or what negates its negation, names no file.
                let given = if file == SWITCH_ON {
                    "true".to_owned()
                } else {
                    format!("\"{file}\"")
                };
                write!(
                    formatter,
                    "{COMMAND_LINE_ERROR}-includeconf cannot be used from commandline; -includeconf={given}"
                )
            }
            IncludeRefusal::Unreadable { file } => write!(
                formatter,
                "Error reading configuration file: Failed to include configuration file {file}"
            ),
            IncludeRefusal::Directory { path } => write!(
                formatter,
                "Error reading configuration file: Included config file \"{}\" is a directory.",
                path.display()
            ),
        }
    }
}

/// Whether the files that the configuration names are read: unless `-noincludeconf` says otherwise. The
/// command line names none itself.
pub(super) fn reads_included_files(given: &[GivenValue]) -> Result<bool, SettingsError> {
    let mut named = given
        .iter()
        .filter(|value| value.option.name == INCLUDE_OPTION);
    if command_line_value(given, INCLUDE_OPTION) == Some(SWITCH_OFF) {
        return Ok(false);
    }
    match named.find(|value| !value.is_negation) {
        None => Ok(true),
        Some(first) => Err(SettingsError::Include(IncludeRefusal::OnCommandLine {
            file: first.value.clone(),
        })),
    }
}

/// Adds to `entries`, those of the configuration file, those of the files it includes: for the network of
/// `section`, then for every network. What an included file includes itself is left out, and told in `left_out`.
pub(super) fn include_files(
    entries: &mut Vec<ConfigEntry>,
    section: &str,
    data_directory: &Path,
    left_out: &mut Vec<String>,
    sections: &mut Vec<WrittenSection>,
) -> Result<(), SettingsError> {
    for file in files_included_by(entries, section) {
        let path = data_directory.join(&file);
        if path.is_dir() {
            return Err(SettingsError::Include(IncludeRefusal::Directory { path }));
        }
        let text = held_files::read_to_string(&path).map_err(|_error| {
            SettingsError::Include(IncludeRefusal::Unreadable { file: file.clone() })
        })?;
        let included = parse_config(&text)?;
        sections.extend(sections_of(&text, &path));
        for ignored in files_included_by(&included, section) {
            left_out.push(format!(
                "-includeconf cannot be used from included files; ignoring -includeconf={ignored}"
            ));
        }
        entries.extend(included);
    }
    Ok(())
}

fn files_included_by(entries: &[ConfigEntry], section: &str) -> Vec<String> {
    let mut files = Vec::new();
    for wanted_section in [Some(section), None] {
        let named = entries.iter().filter(|entry| {
            entry.name == INCLUDE_OPTION && entry.section.as_deref() == wanted_section
        });
        files.extend(named.map(|entry| entry.value.clone()));
    }
    files
}
