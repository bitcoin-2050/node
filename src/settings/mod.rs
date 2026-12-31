//! The node's settings, from the command line and `bitcoin.conf`; of `settings.json`, only what the
//! node must refuse.

mod argument_lines;
pub mod command_line;
pub mod config_file;
pub mod data_directory;
mod ignored_config;
pub mod included_files;
mod interactions;
mod loose_values;
mod misread_protections;
mod missing_protections;
pub mod registry;
mod sections;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::{fmt, io};

use bitcoin2050_utxo_store::held_files;

use crate::arguments::{BIP94_TEST_OPTION, MINIMUM_PRUNE_TARGET_MEBIBYTES};
use crate::chain::ChainName;
use crate::logging::{
    CategoryLevels, CategorySet, DEFAULT_LOG_FILE_NAME, DEFAULT_LOG_RATE_LIMIT,
    DEFAULT_LOG_THREAD_NAMES, DEFAULT_LOG_TIME_MICROS, DEFAULT_LOG_TIMESTAMPS,
    DEFAULT_PRINT_TO_CONSOLE, LevelForm, LevelRefusal, LogCategory, LogSettings, PeerForm,
    PlaceForm, RateLimit, TimestampForm,
};
use crate::own_chain::{OwnChain, OwnChainError};
use crate::signet_options::{SignetOptions, SignetOptionsError};
use crate::storage::every_block::keeps_every_block;
use crate::sync::STORAGE_DIRECTORY_NAME;
use crate::system_files::Refusal;
use crate::tools::args::paths::{absolute, path_of_option};
use crate::tools::args::settings::{
    Lookup, SettingValue, Settings as MixedSettings, is_in_the_default_section_alone, setting,
    settings_list,
};
use crate::wallet::settings_file::{SETTINGS_FILE_NAME, SettingsFile};
use argument_lines::{argument_lines, double_negative_warning, settings_file_lines};
use command_line::{GivenValue, double_negatives, read_command_line};
use config_file::{ConfigEntry, parse_config};
use data_directory::{
    CONFIG_FILE_NAME, Platform, STATE_FILE_NAME, config_section, default_data_directory,
    default_rpc_port, network_directory,
};
use ignored_config::IgnoredConfigFile;
use included_files::{IncludeRefusal, include_files, reads_included_files};
use loose_values::{Notice, is_on, take_value};
use misread_protections::{MisreadProtection, refuse_misread_protections};
use missing_protections::{refuse_missing_protections_of_settings, unknown_settings};
use registry::{Negation, OPTIONS, Occurrence, OptionSpec, Passing, Scope, find_option};
use sections::{WrittenSection, sections_of};

const NO_HOME_DIRECTORY: &str =
    "no home directory to place the default data directory under: give -datadir";
/// What is added to the way out of a configuration file left aside, when it stops the start.
const OR_ALLOW_IT: &str = "\n- Give allowignoredconf=1 to start all the same.";
/// The option of the block whose history is known to be valid.
const ASSUME_VALID_OPTION: &str = "assumevalid";
/// The option that changes the node for a test.
const TEST_OPTION: &str = "test";
/// Its values that other nodes know, for what this one does in another way.
const TEST_OPTIONS_WITHOUT_EFFECT: [&str; 2] =
    ["addrman", "reindex_after_failure_noninteractive_yes"];
/// The value that disables pruning.
const PRUNE_DISABLED: &str = "0";
/// A switch turned off.
const SWITCH_OFF: &str = "0";
/// A switch turned on.
const SWITCH_ON: &str = "1";
/// The option of the configuration file that names another one.
const INCLUDE_OPTION: &str = "includeconf";
/// Written in the file, `reindex` is asked for at each start.
const REINDEX_AT_EACH_START: &str = "reindex=1 is set in the configuration file, which will significantly slow down startup. Consider removing or commenting out this option for better performance, unless there is currently a condition which makes rebuilding the indexes necessary";
/// The options that a test network reads in its own section alone, and that no node leaves aside without a word: it would open the ports, or the wallets, of
/// another network than the one that its operator had in mind.
const READ_IN_THEIR_SECTION: [&str; 8] = [
    "addnode",
    "bind",
    "connect",
    "port",
    "rpcbind",
    "rpcport",
    "wallet",
    "walletdir",
];
/// The options that name the network, besides `-chain`.
const NETWORK_SWITCHES: [(&str, ChainName); 4] = [
    ("testnet", ChainName::Testnet3),
    ("testnet4", ChainName::Testnet4),
    ("signet", ChainName::Signet),
    ("regtest", ChainName::Regtest),
];

/// How the refusal of an option of the command line begins, as every node tells it.
const COMMAND_LINE_ERROR: &str = "Error parsing command line arguments: ";

/// Why the settings are refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SettingsError {
    /// A word of the command line that does not start with `-`.
    UnexpectedWord { word: String },
    /// No option has this name.
    UnknownOption {
        /// The word as given.
        given: String,
    },
    /// An option that needs a value was given without one.
    MissingValue {
        option: &'static str,
        /// The word as given.
        given: String,
    },
    /// A value the option cannot take.
    InvalidValue {
        option: &'static str,
        value: String,
        /// Why.
        reason: String,
    },
    /// An option whose negation means nothing was negated.
    NegationForbidden { option: &'static str },
    /// The options of a signet that name none.
    Signet(SignetOptionsError),
    /// Two networks named at once.
    ConflictingNetworks {
        /// The networks named.
        named: Vec<String>,
    },
    /// The file of a chain of one's own.
    ChainFile(ChainFileError),
    /// The data directory given does not exist.
    DataDirectoryMissing {
        /// The directory.
        path: PathBuf,
    },
    /// The one that the configuration file names does not exist.
    DataDirectoryOfTheFileMissing {
        /// As the file has it.
        path: PathBuf,
    },
    /// The configuration file could not be read: a file given by `-conf` that is missing, or any
    /// file the system refuses.
    ConfigUnreadable {
        /// The file.
        path: PathBuf,
        /// The kind of failure.
        kind: io::ErrorKind,
    },
    /// A line of the configuration file that does not read.
    ConfigLine {
        /// The line, from 1.
        line: usize,
        /// The message.
        reason: String,
    },
    /// No `-datadir`, and no home directory to place the default one under.
    NoHomeDirectory,
    /// `-includeconf`, refused.
    Include(IncludeRefusal),
    /// `-blocksdir`, refused.
    BlocksDirectory(NoBlocksDirectory),
    /// Options that the configuration file gives above its sections, and that this test network reads in its own.
    OutOfTheirSection {
        options: Vec<&'static str>,
        section: &'static str,
    },
    /// An option the configuration file may not set (`conf`).
    NotInConfigFile { option: &'static str, line: usize },
    /// An option that protects has a value that leaves its door open, against what its writer means.
    ProtectionMisread(MisreadProtection),
    /// `-loglevel`, refused.
    LogLevel(LevelRefusal),
    /// The data directory has a configuration file that would not be read.
    ConfigIgnored(IgnoredConfigFile),
    /// A protection the node does not take from `settings.json`.
    ProtectionNotOfferedInSettings { option: &'static str },
}

/// What is said of the configuration file at `path`, which the system did not give.
fn why_no_configuration_is_read(path: &Path, kind: io::ErrorKind) -> String {
    let path = path.display();
    let reason = match kind {
        io::ErrorKind::IsADirectory => format!("Config file \"{path}\" is a directory."),
        io::ErrorKind::NotFound => {
            format!("specified config file \"{path}\" could not be opened.")
        }
        other => format!(
            "specified config file \"{path}\" could not be opened: {}.",
            Refusal(other)
        ),
    };
    format!("Error reading configuration file: {reason}")
}

fn why_not_in_the_file(option: &str) -> String {
    format!(
        "Error reading configuration file: {option} cannot be set in the configuration file; use {INCLUDE_OPTION}= if you want to include additional config files"
    )
}

/// One line for each option.
fn why_out_of_their_section(options: &[&str], section: &str) -> String {
    let lines: Vec<String> = options
        .iter()
        .map(|option| {
            format!("Config setting for -{option} only applied on {section} network when in [{section}] section.")
        })
        .collect();
    lines.join("\n")
}

impl fmt::Display for SettingsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SettingsError::UnexpectedWord { word } => {
                write!(formatter, "`{word}` is not an option: options start with -")
            }
            SettingsError::UnknownOption { given } => {
                write!(formatter, "Invalid parameter {given}")
            }
            SettingsError::MissingValue { option, given } => write!(
                formatter,
                "-{option} needs a value: `{given}`, as -{option}=<value>"
            ),
            SettingsError::InvalidValue {
                option,
                value,
                reason,
            } => write!(formatter, "-{option}=`{value}`: {reason}"),
            SettingsError::NegationForbidden { option } => write!(
                formatter,
                "Negating of -{option} is meaningless and therefore forbidden"
            ),
            SettingsError::Signet(refusal) => write!(formatter, "{refusal}"),
            SettingsError::ConflictingNetworks { named } => write!(
                formatter,
                "Invalid combination of -regtest, -signet, -testnet, -testnet4 and -chain. Can use at most one: {}",
                named.join(", ")
            ),
            SettingsError::ChainFile(refusal) => write!(formatter, "{refusal}"),
            SettingsError::DataDirectoryMissing { path } => write!(
                formatter,
                "Specified data directory \"{}\" does not exist.",
                path.display()
            ),
            SettingsError::DataDirectoryOfTheFileMissing { path } => write!(
                formatter,
                "Error reading configuration file: specified data directory \"{}\" does not exist.",
                path.display()
            ),
            SettingsError::ConfigUnreadable { path, kind } => {
                formatter.write_str(&why_no_configuration_is_read(path, *kind))
            }
            SettingsError::ConfigLine { reason, .. } => {
                write!(formatter, "Error reading configuration file: {reason}")
            }
            SettingsError::NoHomeDirectory => formatter.write_str(NO_HOME_DIRECTORY),
            SettingsError::Include(refusal) => write!(formatter, "{refusal}"),
            SettingsError::BlocksDirectory(missing) => write!(formatter, "{missing}"),
            SettingsError::NotInConfigFile { option, .. } => {
                formatter.write_str(&why_not_in_the_file(option))
            }
            SettingsError::OutOfTheirSection { options, section } => {
                formatter.write_str(&why_out_of_their_section(options, section))
            }
            SettingsError::ProtectionMisread(misread) => write!(formatter, "{misread}"),
            SettingsError::LogLevel(refusal) => write!(formatter, "{refusal}"),
            SettingsError::ConfigIgnored(ignored) => write!(formatter, "{ignored}{OR_ALLOW_IT}"),
            SettingsError::ProtectionNotOfferedInSettings { option } => write!(
                formatter,
                "Error reading {SETTINGS_FILE_NAME}: this node does not take -{option} from this file, and starting without it would leave you exposed. Remove \"{option}\" from the file to start all the same"
            ),
        }
    }
}

impl std::error::Error for SettingsError {}

impl SettingsError {
    /// What a program that does not start says: the error, and that the command line is at fault when only it can be.
    #[must_use]
    pub fn told_at_the_start(&self) -> String {
        match self {
            SettingsError::UnknownOption { .. } | SettingsError::NegationForbidden { .. } => {
                format!("{COMMAND_LINE_ERROR}{self}")
            }
            _ => self.to_string(),
        }
    }
}

/// The directory of `-blocksdir` is not there: the node does not make one where a disk is perhaps not
/// mounted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoBlocksDirectory {
    pub given: String,
}

impl fmt::Display for NoBlocksDirectory {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "Specified blocks directory \"{}\" does not exist.",
            self.given
        )
    }
}

/// Why `-chainfile` is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainFileError {
    /// It names a chain, and another option names a network.
    AndNetwork {
        /// The networks named.
        named: Vec<String>,
    },
    /// The file describes no chain that could be followed.
    NoChain {
        /// The file.
        path: PathBuf,
        /// Why.
        reason: OwnChainError,
    },
}

impl fmt::Display for ChainFileError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ChainFileError::AndNetwork { named } => write!(
                formatter,
                "-chainfile names a chain by itself: it does not go with {}",
                named.join(", ")
            ),
            ChainFileError::NoChain { path, reason } => {
                write!(formatter, "-chainfile, {}: {reason}", path.display())
            }
        }
    }
}

/// Where the settings come from besides the files: the command line and the user.
#[derive(Debug, Clone, Copy)]
pub struct SettingsSources<'sources> {
    /// The command line, program name left out.
    pub command_line: &'sources [String],
    /// The user's home directory, under which the default data directory is; `None` when the system
    /// names none, and `-datadir` is then required.
    pub home_directory: Option<&'sources Path>,
    /// The system, which places the default data directory.
    pub platform: Platform,
}

/// What became of the configuration file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigFileUse {
    Read(PathBuf),
    /// Not there, which is fine for the default file.
    Absent(PathBuf),
    /// `-noconf`, for this data directory.
    Unwanted(PathBuf),
}

/// The settings the node starts with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeSettings {
    /// The network.
    pub chain: ChainName,
    /// The data directory, the configuration file's.
    pub data_directory: PathBuf,
    /// The network's directory in it, where its data lives by default.
    pub network_directory: PathBuf,
    /// The configuration file.
    pub config_file: ConfigFileUse,
    /// Whether `-help` was given.
    pub is_help_asked: bool,
    /// Whether `-version` was given: it wins over `-help`.
    pub is_version_asked: bool,
    /// What was read but not applied, in the words where the node warns.
    pub warnings: Vec<String>,
    /// What becomes of the old blocks.
    pub pruning: Pruning,
    /// The files that an included file includes, which are left out: a line for each, among the warnings too.
    pub includes_left_out: Vec<String>,
    /// The values that mean something else here than what they seem to, each with its meaning.
    pub misleading_values: Vec<String>,
    /// One line for each option given, with where it was.
    pub argument_lines: Vec<String>,
    /// Where the node keeps what its RPCs change.
    pub settings_file: SettingsFile,
    /// The options, as the node's option readers take them.
    pub words: Vec<String>,
    /// How the log is written.
    pub log: LogSettings,
}

/// An option of the configuration file, read.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ConfigValue {
    option: &'static OptionSpec,
    section: Option<String>,
    value: String,
    /// Whether the option was turned off by its negation, which takes back the values before it.
    is_negation: bool,
}

/// The node's settings from `sources` and the configuration file.
///
/// # Errors
///
/// [`SettingsError`]: the command line or the configuration file does not read, the data directory
/// given does not exist, or two networks are named.
pub fn read_settings(sources: &SettingsSources<'_>) -> Result<NodeSettings, SettingsError> {
    let given = read_command_line(sources.command_line)?;
    let is_given = |name: &str| given.iter().any(|value| value.option.name == name);
    let data_directory = data_directory_of(&given, sources)?;
    let mut warnings = double_negatives(sources.command_line);
    let mut read = read_config_file(&given, &data_directory)?;
    let includes_left_out = add_included_entries(&given, &mut read, &data_directory)?;
    let ConfigRead {
        entries,
        sections,
        file: config_file,
    } = read;
    let data_directory = data_directory_of_the_file(&given, &entries, data_directory)?;
    warnings.extend(includes_left_out.iter().cloned());
    let config_values = interpret_config(&entries, &mut warnings)?;
    let chain_file = chain_file_of(&given, &config_values, &data_directory);
    let named_chain = chain_of(&given, &config_values, chain_file.as_deref())?;
    refuse_misread_protections(&entries, config_section(named_chain))?;
    refuse_options_out_of_their_section(&given, &config_values, named_chain)?;
    let mut merged = merge(&given, &config_values, named_chain, &mut warnings);
    let conf = command_line_value(&given, "conf").unwrap_or_default();
    warnings.extend(file_left_aside(
        &config_file,
        conf,
        &data_directory,
        &merged,
    )?);
    let mut misleading_values = values_taken_otherwise(&mut merged, &mut warnings);
    let own_section = config_section(named_chain);
    misleading_values.extend(sections::why_not_read(&sections, own_section));
    warnings.extend(notice_of_the_known_block(&merged));
    let settled_together = interactions::complete(&mut merged);
    let chain = chain_of_its_options(named_chain, &merged)?;
    let network_directory = network_directory(&data_directory, chain);
    let settings_file = settings_file_of(&merged);
    let kept = look_at_the_settings_file(&settings_file, &network_directory)?;
    warnings.extend(kept.unknown);
    let NodeWords { mut words, pruning } = node_words_of(&merged, chain, &network_directory)?;
    if let Some(path) = chain_file {
        words.push("--chainfile".to_owned());
        words.push(path.display().to_string());
    }
    let log = log_settings_of(&merged, &network_directory, &mut warnings)?;
    let mut argument_lines = argument_lines(&given, &config_values, &kept.lines);
    argument_lines.extend(settled_together);
    Ok(NodeSettings {
        chain,
        data_directory,
        network_directory,
        config_file,
        is_help_asked: is_given("help"),
        is_version_asked: is_given("version"),
        warnings,
        pruning,
        includes_left_out,
        misleading_values,
        argument_lines,
        settings_file,
        words,
        log,
    })
}

/// Has the values of `merged` read as other nodes read them; those that mean something else than what they seem to.
fn values_taken_otherwise(
    merged: &mut BTreeMap<&'static str, Vec<String>>,
    warnings: &mut Vec<String>,
) -> Vec<String> {
    let mut misleading_values = take_values(merged, warnings);
    misleading_values.extend(unknown_test_options(merged, warnings));
    misleading_values
}

/// Adds to the entries of `read`, those of the main file, those of the files that it includes; what is left out of them, to tell.
fn add_included_entries(
    given: &[GivenValue],
    read: &mut ConfigRead,
    data_directory: &Path,
) -> Result<Vec<String>, SettingsError> {
    let mut left_out = Vec::new();
    if !reads_included_files(given)? {
        return Ok(left_out);
    }
    // What the main file alone says of the chain names the section that includes the others; its
    // warnings are said once all are read.
    let ConfigRead {
        entries, sections, ..
    } = read;
    let main_values = interpret_config(entries, &mut Vec::new())?;
    let main_chain_file = chain_file_of(given, &main_values, data_directory);
    let main_chain = chain_of(given, &main_values, main_chain_file.as_deref())?;
    let section = config_section(main_chain);
    include_files(entries, section, data_directory, &mut left_out, sections)?;
    Ok(left_out)
}

/// The warning for the configuration file left aside, when `-allowignoredconf` lets the node start with one.
fn file_left_aside(
    config_file: &ConfigFileUse,
    conf: &str,
    data_directory: &Path,
    merged: &BTreeMap<&'static str, Vec<String>>,
) -> Result<Option<String>, SettingsError> {
    let Some(ignored) = IgnoredConfigFile::beside(config_file, conf, data_directory) else {
        return Ok(None);
    };
    let asked = merged.get("allowignoredconf");
    let is_allowed = asked.is_some_and(|values| values.first().is_some_and(|value| is_on(value)));
    if is_allowed {
        Ok(Some(ignored.to_string()))
    } else {
        Err(SettingsError::ConfigIgnored(ignored))
    }
}

/// `-settings`: where the node keeps what its RPCs change.
fn settings_file_of(merged: &BTreeMap<&'static str, Vec<String>>) -> SettingsFile {
    let given = merged.get("settings").and_then(|values| values.first());
    match given.map(String::as_str) {
        None | Some("") => SettingsFile::Usual,
        Some(SWITCH_OFF) => SettingsFile::Unused,
        Some(path) => SettingsFile::Named(path_of_option(path)),
    }
}

/// What the log says of `settings.json`.
#[derive(Debug, Default)]
struct KeptSettings {
    lines: Vec<String>,
    /// A warning for each name that the node does not know.
    unknown: Vec<String>,
}

/// What `settings.json` holds, but the protections that the node does not have: they refuse the start.
fn look_at_the_settings_file(
    settings_file: &SettingsFile,
    network_directory: &Path,
) -> Result<KeptSettings, SettingsError> {
    // A file that does not read is refused a little later, once the log is there.
    let Ok(settings) = settings_file.read_in(network_directory) else {
        return Ok(KeptSettings::default());
    };
    refuse_missing_protections_of_settings(&settings)?;
    Ok(KeptSettings {
        lines: settings_file_lines(&settings),
        unknown: unknown_settings(&settings),
    })
}

/// The value of the option `name` that counts on the command line: the last one.
fn command_line_value<'given>(given: &'given [GivenValue], name: &str) -> Option<&'given str> {
    given
        .iter()
        .rfind(|value| value.option.name == name)
        .map(|value| value.value.as_str())
}

/// `-datadir`, normalized and made absolute as the tools do it, which must exist; without it, or when it is empty, the
/// default place.
fn data_directory_of(
    given: &[GivenValue],
    sources: &SettingsSources<'_>,
) -> Result<PathBuf, SettingsError> {
    let given_directory =
        command_line_value(given, "datadir").filter(|directory| !directory.is_empty());
    let Some(given_directory) = given_directory else {
        let home_directory = sources
            .home_directory
            .ok_or(SettingsError::NoHomeDirectory)?;
        return Ok(default_data_directory(home_directory, sources.platform));
    };
    let directory = absolute(&path_of_option(given_directory));
    if !directory.is_dir() {
        let path = PathBuf::from(given_directory);
        return Err(SettingsError::DataDirectoryMissing { path });
    }
    Ok(directory)
}

/// Where the data is once the configuration file is read. Without `-datadir`, the file may name another directory than `found`, where it was looked for: above
/// its sections, since the network is not known yet.
fn data_directory_of_the_file(
    given: &[GivenValue],
    entries: &[ConfigEntry],
    found: PathBuf,
) -> Result<PathBuf, SettingsError> {
    let is_given = command_line_value(given, "datadir").is_some_and(|text| !text.is_empty());
    let mut named = entries
        .iter()
        .filter(|entry| entry.section.is_none() && entry.name == "datadir");
    let Some(named) = named.find(|entry| !is_given && !entry.value.is_empty()) else {
        return Ok(found);
    };
    let directory = absolute(&path_of_option(&named.value));
    if !directory.is_dir() {
        let path = PathBuf::from(&named.value);
        return Err(SettingsError::DataDirectoryOfTheFileMissing { path });
    }
    Ok(directory)
}

/// What the configuration file says, with the files that it includes.
#[derive(Debug)]
struct ConfigRead {
    entries: Vec<ConfigEntry>,
    sections: Vec<WrittenSection>,
    file: ConfigFileUse,
}

impl ConfigRead {
    fn nothing_from(file: ConfigFileUse) -> ConfigRead {
        ConfigRead {
            entries: Vec::new(),
            sections: Vec::new(),
            file,
        }
    }
}

/// The configuration file's entries: `-conf`, which must exist, or `bitcoin.conf`, which may not; none with `-noconf`.
fn read_config_file(
    given: &[GivenValue],
    data_directory: &Path,
) -> Result<ConfigRead, SettingsError> {
    let last_given = given.iter().rfind(|value| value.option.name == "conf");
    if last_given.is_some_and(|value| value.is_negation) {
        let data_directory = data_directory.to_path_buf();
        return Ok(ConfigRead::nothing_from(ConfigFileUse::Unwanted(
            data_directory,
        )));
    }
    let given_file = command_line_value(given, "conf").filter(|file| !file.is_empty());
    let path = data_directory.join(given_file.unwrap_or(CONFIG_FILE_NAME));
    let text = match held_files::read_to_string(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound && given_file.is_none() => {
            return Ok(ConfigRead::nothing_from(ConfigFileUse::Absent(path)));
        }
        Err(error) => {
            // Not every system says it of a folder that is opened as a file.
            let kind = if path.is_dir() {
                io::ErrorKind::IsADirectory
            } else {
                error.kind()
            };
            return Err(SettingsError::ConfigUnreadable { path, kind });
        }
    };
    Ok(ConfigRead {
        entries: parse_config(&text)?,
        sections: sections_of(&text, &path),
        file: ConfigFileUse::Read(path),
    })
}

/// The file's entries as options: an unknown name is a warning, `noname=1` negates, `conf` is
/// refused.
fn interpret_config(
    entries: &[ConfigEntry],
    warnings: &mut Vec<String>,
) -> Result<Vec<ConfigValue>, SettingsError> {
    let mut values = Vec::with_capacity(entries.len());
    for entry in entries {
        let Some(read) = config_option(entry)? else {
            let section = entry.section.as_deref();
            let section = section.map_or_else(String::new, |section| format!("{section}."));
            warnings.push(format!(
                "Ignoring unknown configuration value {section}{}",
                entry.name
            ));
            continue;
        };
        let is_negated = find_option(&entry.name).is_none();
        if is_negated && !is_on(&entry.value) {
            warnings.push(double_negative_warning(read.option.name, &entry.value));
        }
        match read.option.name {
            "conf" => {
                return Err(SettingsError::NotInConfigFile {
                    option: read.option.name,
                    line: entry.line,
                });
            }
            "datadir" if entry.section.is_some() => {
                warnings.push(format!(
                    "datadir in a section of the configuration file (line {}) is not read: write it above the sections",
                    entry.line
                ));
            }
            // Read before.
            "datadir" | INCLUDE_OPTION => {}
            "reindex" => {
                warnings.push(REINDEX_AT_EACH_START.to_owned());
                values.push(read);
            }
            _ => values.push(read),
        }
    }
    Ok(values)
}

/// The option of a file entry and its value, negation applied; `None` when unknown.
fn config_option(entry: &ConfigEntry) -> Result<Option<ConfigValue>, SettingsError> {
    if let Some(option) = find_option(&entry.name) {
        return Ok(Some(ConfigValue {
            option,
            section: entry.section.clone(),
            value: entry.value.clone(),
            is_negation: false,
        }));
    }
    let negated = entry.name.strip_prefix("no").and_then(find_option);
    let Some(option) = negated else {
        return Ok(None);
    };
    if option.negation == Negation::Forbidden {
        return Err(SettingsError::ConfigLine {
            line: entry.line,
            reason: SettingsError::NegationForbidden {
                option: option.name,
            }
            .to_string(),
        });
    }
    let is_negation = is_on(&entry.value);
    let value = if is_negation { SWITCH_OFF } else { SWITCH_ON };
    Ok(Some(ConfigValue {
        option,
        section: entry.section.clone(),
        value: value.to_owned(),
        is_negation,
    }))
}

/// The file of a chain of one's own, relative to the data directory.
fn chain_file_of(
    given: &[GivenValue],
    config: &[ConfigValue],
    data_directory: &Path,
) -> Option<PathBuf> {
    let given_file = network_setting(given, config, "chainfile")?;
    Some(data_directory.join(given_file))
}

/// The network: the command line over the file's top part, at most one named; or the chain of
/// `chain_file`, which names it alone.
fn chain_of(
    given: &[GivenValue],
    config: &[ConfigValue],
    chain_file: Option<&Path>,
) -> Result<ChainName, SettingsError> {
    let mut named: Vec<(String, ChainName)> = Vec::new();
    if let Some(chain_text) = network_setting(given, config, "chain") {
        let chain =
            chain_text
                .parse::<ChainName>()
                .map_err(|unknown| SettingsError::InvalidValue {
                    option: "chain",
                    value: chain_text.clone(),
                    reason: unknown.to_string(),
                })?;
        named.push((format!("-chain={chain_text}"), chain));
    }
    for (switch_name, chain) in NETWORK_SWITCHES {
        if network_setting(given, config, switch_name).is_some_and(|value| is_on(&value)) {
            named.push((format!("-{switch_name}"), chain));
        }
    }
    if let Some(path) = chain_file {
        if !named.is_empty() {
            let named = named.into_iter().map(|(text, _)| text).collect();
            return Err(SettingsError::ChainFile(ChainFileError::AndNetwork {
                named,
            }));
        }
        let own_chain = OwnChain::read(path).map_err(|reason| {
            SettingsError::ChainFile(ChainFileError::NoChain {
                path: path.to_path_buf(),
                reason,
            })
        })?;
        return Ok(own_chain.chain());
    }
    match named.as_slice() {
        [] => Ok(ChainName::Mainnet),
        [(_, chain)] => Ok(*chain),
        [..] => Err(SettingsError::ConflictingNetworks {
            named: named.into_iter().map(|(text, _)| text).collect(),
        }),
    }
}

/// `named_chain`, or the signet that its options name when it is one. Every other chain leaves them
/// unread.
fn chain_of_its_options(
    named_chain: ChainName,
    merged: &BTreeMap<&'static str, Vec<String>>,
) -> Result<ChainName, SettingsError> {
    if named_chain != ChainName::Signet {
        return Ok(named_chain);
    }
    let values = |name: &str| merged.get(name).map_or(&[][..], Vec::as_slice);
    let options = SignetOptions::read(values("signetchallenge"), values("signetseednode"))
        .map_err(SettingsError::Signet)?;
    Ok(options.chain())
}

/// A network option, from the command line or else the file's top part. A switch of
/// [`NETWORK_SWITCHES`] is read by its own rules: the file's last value, and no negation on the command
/// line.
fn network_setting(given: &[GivenValue], config: &[ConfigValue], name: &str) -> Option<String> {
    let is_switch = NETWORK_SWITCHES.iter().any(|(switch, _)| *switch == name);
    let lookup = Lookup {
        section: "",
        name,
        ignores_default_section: false,
    };
    let value = setting(&sources_of(given, config), &lookup, is_switch)?;
    Some(text_of(value))
}

/// The values of every source, as the rules that mix them take them.
fn sources_of(given: &[GivenValue], config: &[ConfigValue]) -> MixedSettings {
    let mut sources = MixedSettings::default();
    for value in given {
        let of_option = sources.command_line.entry(value.option.name.to_owned());
        of_option
            .or_default()
            .push(setting_value(&value.value, value.is_negation));
    }
    for value in config {
        let section = value.section.clone().unwrap_or_default();
        let of_section = sources.config.entry(section).or_default();
        of_section
            .entry(value.option.name.to_owned())
            .or_default()
            .push(setting_value(&value.value, value.is_negation));
    }
    sources
}

fn setting_value(value: &str, is_negation: bool) -> SettingValue {
    if is_negation {
        return SettingValue::False;
    }
    SettingValue::Text(value.as_bytes().to_vec())
}

/// A value as the node's readers take it: a negation is `0`.
fn text_of(value: SettingValue) -> String {
    match value {
        SettingValue::Text(text) => String::from_utf8_lossy(&text).into_owned(),
        SettingValue::False => SWITCH_OFF.to_owned(),
        SettingValue::True => SWITCH_ON.to_owned(),
    }
}

fn refuse_options_out_of_their_section(
    given: &[GivenValue],
    config: &[ConfigValue],
    chain: ChainName,
) -> Result<(), SettingsError> {
    if chain == ChainName::Mainnet {
        return Ok(());
    }
    let sources = sources_of(given, config);
    let section = config_section(chain);
    let mut options = READ_IN_THEIR_SECTION.to_vec();
    options.retain(|name| {
        let lookup = Lookup {
            section,
            name,
            ignores_default_section: true,
        };
        is_in_the_default_section_alone(&sources, &lookup)
    });
    if options.is_empty() {
        return Ok(());
    }
    Err(SettingsError::OutOfTheirSection { options, section })
}

/// Each option's values, from the command line and from the file's section of `chain` and top part.
fn merge(
    given: &[GivenValue],
    config: &[ConfigValue],
    chain: ChainName,
    warnings: &mut Vec<String>,
) -> BTreeMap<&'static str, Vec<String>> {
    let sources = sources_of(given, config);
    let section = config_section(chain);
    let mut merged = BTreeMap::new();
    for option in &OPTIONS {
        let lookup = Lookup {
            section,
            name: option.name,
            ignores_default_section: option.scope == Scope::NetworkSection
                && chain != ChainName::Mainnet,
        };
        if lookup.ignores_default_section && is_in_the_default_section_alone(&sources, &lookup) {
            warnings.push(format!(
                "Config setting for -{} only applied on {section} network when in [{section}] section.",
                option.name
            ));
        }
        let values = values_of(option, &sources, &lookup);
        let is_none_wanted =
            option.negation == Negation::WantsNone && setting(&sources, &lookup, false).is_some();
        if values.is_empty() && !is_none_wanted {
            continue;
        }
        if let Passing::Nowhere(reason) = option.passing {
            warnings.push(format!("-{}: {reason}", option.name));
        }
        merged.insert(option.name, values);
    }
    merged
}

/// Has each value be one that its option takes; what the operator is told of those that mean something else than what they
/// seem to. Those past what their option takes are only in `warnings`.
fn take_values(
    merged: &mut BTreeMap<&'static str, Vec<String>>,
    warnings: &mut Vec<String>,
) -> Vec<String> {
    let mut misleading = Vec::new();
    for option in &OPTIONS {
        for value in merged.get_mut(option.name).into_iter().flatten() {
            let taken = take_value(option, value);
            *value = taken.text;
            match taken.notice {
                Some(Notice::Misleading(told)) => misleading.push(told),
                Some(Notice::OutOfRange(told)) => warnings.push(told),
                None => {}
            }
        }
    }
    misleading
}

/// What the log says of `-assumevalid=1`, or alone: a file made for another node has more scripts run there.
fn notice_of_the_known_block(merged: &BTreeMap<&'static str, Vec<String>>) -> Option<String> {
    let given = merged.get(ASSUME_VALID_OPTION)?.first()?;
    (given == SWITCH_ON).then(|| {
        format!(
            "-{ASSUME_VALID_OPTION}={SWITCH_ON} skips the scripts of the blocks under the one that this version knows, where other nodes run them all: write -{ASSUME_VALID_OPTION}={SWITCH_OFF} to run them all here"
        )
    })
}

/// What the operator is told of each value of `-test` that nobody knows: the node keeps its ordinary rules. Those that
/// change nothing here are only in `warnings`.
fn unknown_test_options(
    merged: &BTreeMap<&'static str, Vec<String>>,
    warnings: &mut Vec<String>,
) -> Vec<String> {
    let mut unknown = Vec::new();
    for given in merged.get(TEST_OPTION).into_iter().flatten() {
        if TEST_OPTIONS_WITHOUT_EFFECT.contains(&given.as_str()) {
            warnings.push(format!(
                "-{TEST_OPTION}={given} changes nothing in this node"
            ));
        } else if given != BIP94_TEST_OPTION {
            unknown.push(format!(
                "Unrecognised option \"{given}\" provided in -{TEST_OPTION}=<option>."
            ));
        }
    }
    unknown
}

/// The values of `option`: one, or all of them when it is repeatable. Turned off, it is `0`, or nothing
/// when its negation only takes back what was given.
fn values_of(option: &OptionSpec, sources: &MixedSettings, lookup: &Lookup<'_>) -> Vec<String> {
    if option.occurrence == Occurrence::Repeatable {
        let values = settings_list(sources, lookup);
        let is_no_value = matches!(option.negation, Negation::TakesBack | Negation::WantsNone);
        if !values.is_empty() || is_no_value {
            return values.into_iter().map(text_of).collect();
        }
    }
    setting(sources, lookup, false)
        .map(text_of)
        .into_iter()
        .collect()
}

/// The directory of the network in that of `-blocksdir`, which must exist.
fn blocks_root_of(
    merged: &BTreeMap<&'static str, Vec<String>>,
    chain: ChainName,
) -> Result<Option<PathBuf>, SettingsError> {
    let Some(given) = merged.get("blocksdir").and_then(|values| values.first()) else {
        return Ok(None);
    };
    if given == SWITCH_OFF {
        return Ok(None);
    }
    let missing = || {
        SettingsError::BlocksDirectory(NoBlocksDirectory {
            given: given.clone(),
        })
    };
    let directory = std::path::absolute(given).map_err(|_error| missing())?;
    if !directory.is_dir() {
        return Err(missing());
    }
    Ok(Some(network_directory(&directory, chain)))
}

fn state_file_of(
    merged: &BTreeMap<&'static str, Vec<String>>,
    network_directory: &Path,
) -> PathBuf {
    match merged.get("state-file").and_then(|values| values.first()) {
        Some(given) => PathBuf::from(given),
        None => network_directory.join(STATE_FILE_NAME),
    }
}

/// Where the blocks are: beside the state file, unless `-blocksdir` says otherwise.
fn blocks_directory_of(
    merged: &BTreeMap<&'static str, Vec<String>>,
    blocks_root: Option<&Path>,
    network_directory: &Path,
) -> PathBuf {
    let state_file = state_file_of(merged, network_directory);
    let root = blocks_root.or(state_file.parent());
    root.unwrap_or(network_directory)
        .join(STORAGE_DIRECTORY_NAME)
}

/// The options as the node's readers take them.
struct NodeWords {
    words: Vec<String>,
    pruning: Pruning,
}

fn node_words_of(
    merged: &BTreeMap<&'static str, Vec<String>>,
    chain: ChainName,
    network_directory: &Path,
) -> Result<NodeWords, SettingsError> {
    let blocks_root = blocks_root_of(merged, chain)?;
    let blocks_directory = blocks_directory_of(merged, blocks_root.as_deref(), network_directory);
    let pruning = Pruning::settled(merged, chain, &blocks_directory);
    let mut words = words_of(merged, chain, network_directory);
    words.extend(pruning.words());
    if let Some(root) = blocks_root {
        words.push("--blocksdir".to_owned());
        words.push(root.display().to_string());
    }
    Ok(NodeWords { words, pruning })
}

/// The options as the node's readers take them, defaults applied, but for the pruning.
fn words_of(
    merged: &BTreeMap<&'static str, Vec<String>>,
    chain: ChainName,
    network_directory: &Path,
) -> Vec<String> {
    let first = |name: &str| merged.get(name).and_then(|values| values.first());
    let mut words = vec!["--chain".to_owned(), chain.text().to_owned()];
    let state_file = state_file_of(merged, network_directory);
    words.push("--state-file".to_owned());
    words.push(state_file.display().to_string());
    let is_server_off = first("server").map(String::as_str) == Some(SWITCH_OFF);
    if !is_server_off {
        let port = match first("rpcport") {
            Some(given) => given.clone(),
            None => default_rpc_port(chain).to_string(),
        };
        words.push("--rpcport".to_owned());
        words.push(port);
    }
    for option in &OPTIONS {
        let Some(values) = merged.get(option.name) else {
            continue;
        };
        let is_of_a_signet = matches!(option.name, "signetchallenge" | "signetseednode");
        if is_of_a_signet && !chain.is_signet() {
            continue;
        }
        words.extend(passed_words(option, values));
    }
    words
}

/// The log's settings: the file in the network's data directory, or beside a state file given apart
/// from it (the older command lines), or none with `-nodebuglogfile`.
fn log_settings_of(
    merged: &BTreeMap<&'static str, Vec<String>>,
    network_directory: &Path,
    warnings: &mut Vec<String>,
) -> Result<LogSettings, SettingsError> {
    let values = |name: &str| merged.get(name).map_or(&[][..], Vec::as_slice);
    let is_on = |name: &str| values(name).first().map(|value| value == SWITCH_ON);
    let categories = log_categories_of(values("debug"), values("debugexclude"), warnings);
    let log_directory = match values("state-file").first() {
        Some(state_file) => Path::new(state_file)
            .parent()
            .map_or_else(|| network_directory.to_path_buf(), Path::to_path_buf),
        None => network_directory.to_path_buf(),
    };
    let file = match values("debuglogfile").first().map(String::as_str) {
        Some(SWITCH_OFF) => None,
        Some(given) => Some(log_directory.join(given)),
        None => Some(log_directory.join(DEFAULT_LOG_FILE_NAME)),
    };
    let has_timestamps = is_on("logtimestamps").unwrap_or(DEFAULT_LOG_TIMESTAMPS);
    let has_micros = is_on("logtimemicros").unwrap_or(DEFAULT_LOG_TIME_MICROS);
    let timestamps = match (has_timestamps, has_micros) {
        (false, _) => TimestampForm::Absent,
        (true, false) => TimestampForm::Seconds,
        (true, true) => TimestampForm::Microseconds,
    };
    let category_levels =
        CategoryLevels::read(values("loglevel")).map_err(SettingsError::LogLevel)?;
    Ok(LogSettings {
        file,
        print_to_console: is_on("printtoconsole").unwrap_or(DEFAULT_PRINT_TO_CONSOLE),
        timestamps,
        thread_names: is_on("logthreadnames").unwrap_or(DEFAULT_LOG_THREAD_NAMES),
        places: match is_on("logsourcelocations") {
            Some(true) => PlaceForm::FileAndLine,
            Some(false) | None => PlaceForm::Absent,
        },
        level_form: match is_on("loglevelalways") {
            Some(true) => LevelForm::Always,
            Some(false) | None => LevelForm::Unusual,
        },
        peers: match is_on("logips") {
            Some(true) => PeerForm::NumberAndAddress,
            Some(false) | None => PeerForm::Number,
        },
        categories,
        category_levels,
        // The node shrinks by default when no category is on.
        shrink_at_start: is_on("shrinkdebugfile").unwrap_or(categories.is_empty()),
        rate_limit: match is_on("logratelimit") {
            Some(true) => RateLimit::Applies,
            Some(false) => RateLimit::Exempt,
            None => DEFAULT_LOG_RATE_LIMIT,
        },
    })
}

/// `-debug` and `-debugexclude`: `1`, `all` or alone for every category, `0` or `none` anywhere for
/// none.
fn log_categories_of(
    debug: &[String],
    excluded: &[String],
    warnings: &mut Vec<String>,
) -> CategorySet {
    let is_none = |value: &String| value == SWITCH_OFF || value == "none";
    let is_all = |value: &String| value == SWITCH_ON || value == "all";
    if debug.iter().any(is_none) {
        return CategorySet::NONE;
    }
    let mut categories = CategorySet::NONE;
    for value in debug {
        if is_all(value) {
            categories = CategorySet::all();
            continue;
        }
        match LogCategory::from_name(value) {
            Some(category) => categories.insert(category),
            None => warnings.push(format!("Unsupported logging category -debug={value}.")),
        }
    }
    for value in excluded {
        if is_all(value) {
            return CategorySet::NONE;
        }
        match LogCategory::from_name(value) {
            Some(category) => categories.remove(category),
            None => warnings.push(format!(
                "Unsupported logging category -debugexclude={value}."
            )),
        }
    }
    categories
}

/// What becomes of the old blocks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pruning {
    /// `-prune`, as given: `0` keeps every block, `1` is the manual pruning (`pruneblockchain`), any other value goes to the node's reader as a target.
    Asked(String),
    /// Nobody said it, on a network where a node keeps every block.
    KeptByDefault,
    /// Nobody said it on the main network, and the data directory keeps every block: it goes on so.
    KeptAsFound,
    /// Nobody said it on the main network: 550 MiB are kept.
    PrunedByDefault,
}

impl Pruning {
    fn settled(
        merged: &BTreeMap<&'static str, Vec<String>>,
        chain: ChainName,
        blocks_directory: &Path,
    ) -> Pruning {
        match merged.get("prune").and_then(|values| values.first()) {
            Some(given) => Pruning::Asked(given.clone()),
            None if chain != ChainName::Mainnet => Pruning::KeptByDefault,
            None if keeps_every_block(blocks_directory) => Pruning::KeptAsFound,
            None => Pruning::PrunedByDefault,
        }
    }

    /// Whether the operator asked for the old blocks to be deleted.
    #[must_use]
    pub fn is_asked(&self) -> bool {
        matches!(self, Pruning::Asked(given) if given != PRUNE_DISABLED)
    }

    fn words(&self) -> Vec<String> {
        let target = match self {
            Pruning::KeptByDefault | Pruning::KeptAsFound => return Vec::new(),
            Pruning::Asked(given) if given == PRUNE_DISABLED => return Vec::new(),
            Pruning::Asked(given) => given.clone(),
            Pruning::PrunedByDefault => MINIMUM_PRUNE_TARGET_MEBIBYTES.to_string(),
        };
        vec!["--prune".to_owned(), target]
    }

    /// What the log says of a choice that nobody made.
    #[must_use]
    pub const fn notice(&self) -> Option<&'static str> {
        match self {
            Pruning::Asked(_) | Pruning::KeptByDefault => None,
            Pruning::KeptAsFound => Some(
                "This data directory keeps every block, and the node goes on so. To have it delete the old ones, start it with -prune=550, or more MiB to keep",
            ),
            Pruning::PrunedByDefault => Some(
                "The node deletes its old blocks beyond 550 MiB. To keep them all, start it with -prune=0",
            ),
        }
    }
}

/// The words of one option's values, as its [`Passing`] says.
fn passed_words(option: &OptionSpec, values: &[String]) -> Vec<String> {
    let mut words = Vec::new();
    if values.is_empty() {
        words.push(format!("--no{}", option.name));
    }
    for value in values {
        match option.passing {
            Passing::Word(word) | Passing::SwitchWord(word) => {
                words.push(word.to_owned());
                words.push(value.clone());
            }
            Passing::PresenceWord(word) => {
                if value == SWITCH_ON {
                    words.push(word.to_owned());
                }
            }
            Passing::Settings | Passing::Nowhere(_) => {}
        }
    }
    words
}

/// The product's name.
pub const CLIENT_NAME: &str = "Bitcoin 2050";
/// The daemon's program name.
pub const DAEMON_NAME: &str = "bitcoin2050d";

/// The name of the node started by another process.
pub const MULTIPROCESS_DAEMON_NAME: &str = "bitcoin2050-node";

/// The first line of `-version` and `-help`.
#[must_use]
pub fn version_line() -> String {
    version_line_of(DAEMON_NAME)
}

/// The first line of `-version` and `-help`.
#[must_use]
pub fn version_line_of(program_name: &str) -> String {
    format!(
        "{CLIENT_NAME} daemon version v{} {program_name}",
        env!("CARGO_PKG_VERSION")
    )
}

/// `-version`: the version line, then the copyright and the licence, the project's own: AGPL-3.0 or
/// any later version, written once for every program ([`crate::tools::version`]).
#[must_use]
pub fn version_text() -> String {
    version_text_of(DAEMON_NAME)
}

/// `-version` of the program `program_name`.
#[must_use]
pub fn version_text_of(program_name: &str) -> String {
    format!(
        "{}\n{}",
        version_line_of(program_name),
        crate::tools::version::licence_paragraph()
    )
}

/// The help: the version line, then every option, its value, and its line.
#[must_use]
pub fn help_text() -> String {
    help_text_of(DAEMON_NAME)
}

/// The help of the program `program_name`: only its version line names it; the usage names the
/// daemon.
#[must_use]
pub fn help_text_of(program_name: &str) -> String {
    let mut lines = vec![
        version_line_of(program_name),
        String::new(),
        format!("Usage: {DAEMON_NAME} [options]"),
        String::new(),
        "Options, also read from bitcoin.conf in the data directory:".to_owned(),
    ];
    for option in &OPTIONS {
        let value_hint = match option.kind {
            registry::ValueKind::Text => "=<value>",
            registry::ValueKind::Number(_) => "=<n>",
            registry::ValueKind::Switch => "",
            registry::ValueKind::TextOrAlone => "[=<value>]",
        };
        lines.push(format!("  -{}{value_hint}", option.name));
        lines.push(format!("      {}", option.help));
    }
    let mut text = lines.join("\n");
    text.push('\n');
    text
}

#[cfg(test)]
mod mixing_tests;
#[cfg(test)]
mod tests;
