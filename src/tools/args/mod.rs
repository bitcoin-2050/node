//! The options of the command line and of `bitcoin.conf`, read into the same settings.

pub mod chain;
pub mod chain_options;
pub mod config;
pub mod numbers;
pub mod parse;
pub mod paths;
pub mod settings;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use crate::chain::ChainName;
use crate::own_chain::OwnChain;
use numbers::{atoi_i64, interpret_bool};
use settings::{Lookup, SettingValue, Settings, setting, settings_list};

use super::text::{help_group, help_option, help_sub_option};

/// An option's flags (`ArgsManager::Flags`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArgFlags(u32);

impl ArgFlags {
    /// Any value is accepted (`ALLOW_ANY`).
    pub const ALLOW_ANY: ArgFlags = ArgFlags(0x01);
    /// `-noname` is refused (`DISALLOW_NEGATION`).
    pub const DISALLOW_NEGATION: ArgFlags = ArgFlags(0x20);
    /// `-name` without a value is refused (`DISALLOW_ELISION`).
    pub const DISALLOW_ELISION: ArgFlags = ArgFlags(0x40);
    /// Left out of the help (`DEBUG_ONLY`).
    pub const DEBUG_ONLY: ArgFlags = ArgFlags(0x100);
    /// Read from the file's top part on main only (`NETWORK_ONLY`).
    pub const NETWORK_ONLY: ArgFlags = ArgFlags(0x200);
    /// A command (`COMMAND`).
    pub const COMMAND: ArgFlags = ArgFlags(0x800);

    /// Both sets of flags.
    #[must_use]
    pub const fn with(self, other: ArgFlags) -> ArgFlags {
        ArgFlags(self.0 | other.0)
    }

    /// Whether every flag of `other` is set.
    #[must_use]
    pub const fn contains(self, other: ArgFlags) -> bool {
        self.0 & other.0 == other.0
    }
}

/// The help's sections, in the order (`OptionsCategory`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum OptionsCategory {
    Options,
    /// "Debugging/Testing options:".
    DebugTest,
    /// "Chain selection options:".
    ChainParams,
    Commands,
    RegisterCommands,
    CliCommands,
    /// "IPC interprocess connection options:".
    Ipc,
    /// The options of a command, shown under it.
    CommandOptions,
    /// Accepted, never shown.
    Hidden,
}

impl OptionsCategory {
    /// The section's title, `None` for those without one.
    fn title(self) -> Option<&'static str> {
        match self {
            OptionsCategory::Options => Some("Options:"),
            OptionsCategory::DebugTest => Some("Debugging/Testing options:"),
            OptionsCategory::ChainParams => Some("Chain selection options:"),
            OptionsCategory::Commands => Some("Commands:"),
            OptionsCategory::RegisterCommands => Some("Register Commands:"),
            OptionsCategory::CliCommands => Some("CLI Commands:"),
            OptionsCategory::Ipc => Some("IPC interprocess connection options:"),
            OptionsCategory::CommandOptions | OptionsCategory::Hidden => None,
        }
    }
}

/// A declared option.
#[derive(Debug, Clone, PartialEq, Eq)]
struct DeclaredArg {
    value_hint: String,
    help_text: String,
    flags: ArgFlags,
}

/// A command and the words after it (`ArgsManager::Command`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Command {
    /// The declared command, empty where any command is accepted.
    pub command: Vec<u8>,
    /// The words after it.
    pub args: Vec<Vec<u8>>,
}

/// A program's options, their values, and the network they select.
#[derive(Debug, Clone)]
pub struct ArgsManager {
    declared: BTreeMap<OptionsCategory, BTreeMap<String, DeclaredArg>>,
    command_options: BTreeMap<String, BTreeSet<String>>,
    network_only: BTreeSet<String>,
    accepts_any_command: bool,
    settings: Settings,
    command: Vec<Vec<u8>>,
    network: Option<ChainName>,
    config_path: Option<PathBuf>,
    home_directory: Option<PathBuf>,
}

impl ArgsManager {
    /// No option declared yet; `home_directory` places the default data directory.
    #[must_use]
    pub fn new(home_directory: Option<PathBuf>) -> ArgsManager {
        ArgsManager {
            declared: BTreeMap::new(),
            command_options: BTreeMap::new(),
            network_only: BTreeSet::new(),
            accepts_any_command: true,
            settings: Settings::default(),
            command: Vec::new(),
            network: None,
            config_path: None,
            home_directory,
        }
    }

    /// Declares an option: `name` is `-name` or `-name=<hint>`.
    pub fn add_arg(
        &mut self,
        name: &str,
        help_text: &str,
        flags: ArgFlags,
        category: OptionsCategory,
    ) {
        let (option_name, value_hint) = match name.find('=') {
            Some(position) => name.split_at(position),
            None => (name, ""),
        };
        if flags.contains(ArgFlags::NETWORK_ONLY) {
            self.network_only.insert(option_name.to_owned());
        }
        self.declared.entry(category).or_default().insert(
            option_name.to_owned(),
            DeclaredArg {
                value_hint: value_hint.to_owned(),
                help_text: help_text.to_owned(),
                flags,
            },
        );
    }

    /// Declares options accepted but never shown.
    pub fn add_hidden_args(&mut self, names: &[&str]) {
        for name in names {
            self.add_arg(name, "", ArgFlags::ALLOW_ANY, OptionsCategory::Hidden);
        }
    }

    /// Declares a command and the command options it takes; from then on only declared commands are
    /// accepted.
    pub fn add_command(&mut self, command: &str, help_text: &str, options: &[&str]) {
        self.accepts_any_command = false;
        self.declared
            .entry(OptionsCategory::Commands)
            .or_default()
            .insert(
                command.to_owned(),
                DeclaredArg {
                    value_hint: String::new(),
                    help_text: help_text.to_owned(),
                    flags: ArgFlags::COMMAND,
                },
            );
        if !options.is_empty() {
            let option_set = options.iter().map(|option| (*option).to_owned()).collect();
            self.command_options.insert(command.to_owned(), option_set);
        }
    }

    /// The flags of `-name`, `None` if undeclared.
    fn flags_of(&self, dashed_name: &str) -> Option<ArgFlags> {
        for options in self.declared.values() {
            if let Some(declared) = options.get(dashed_name) {
                return Some(declared.flags);
            }
        }
        None
    }

    /// The network whose section of the file is read, and whose subdirectory the network's data
    /// directory is.
    pub fn select_network(&mut self, chain: ChainName) {
        self.network = Some(chain);
    }

    /// Once a signet is selected, and with it the section of the file where its options may be: the
    /// signet that they name.
    ///
    /// # Errors
    ///
    /// The message: a challenge that is not hexadecimal, or several.
    pub fn select_signet_of_options(&mut self) -> Result<(), String> {
        if self.network == Some(ChainName::Signet) {
            let options = chain_options::read_signet_options(self)?;
            self.network = Some(options.chain());
        }
        Ok(())
    }

    /// The network selected, if any.
    #[must_use]
    pub fn selected_network(&self) -> Option<ChainName> {
        self.network
    }

    fn uses_default_section(&self, dashed_name: &str) -> bool {
        self.network == Some(ChainName::Mainnet) || !self.network_only.contains(dashed_name)
    }

    fn lookup<'name>(&self, dashed_name: &'name str) -> Lookup<'name> {
        let section = self.network.map_or("", ChainName::text);
        Lookup {
            section,
            name: dashed_name.strip_prefix('-').unwrap_or(dashed_name),
            ignores_default_section: !self.uses_default_section(dashed_name),
        }
    }

    /// The value of `-name`.
    fn setting_of(&self, dashed_name: &str) -> Option<SettingValue> {
        setting(&self.settings, &self.lookup(dashed_name), false)
    }

    /// Whether any source gives `-name` a value, a negation included.
    #[must_use]
    pub fn is_arg_set(&self, dashed_name: &str) -> bool {
        self.setting_of(dashed_name).is_some()
    }

    /// Whether `-name` is negated.
    #[must_use]
    pub fn is_arg_negated(&self, dashed_name: &str) -> bool {
        self.setting_of(dashed_name) == Some(SettingValue::False)
    }

    /// The text of `-name`, or `default`.
    #[must_use]
    pub fn get_arg(&self, dashed_name: &str) -> Option<Vec<u8>> {
        let value = self.setting_of(dashed_name)?;
        Some(setting_text(&value))
    }

    /// The text of `-name`, or `default`.
    #[must_use]
    pub fn get_arg_or(&self, dashed_name: &str, default: &str) -> Vec<u8> {
        self.get_arg(dashed_name)
            .unwrap_or_else(|| default.as_bytes().to_vec())
    }

    /// `-name` read as a switch.
    #[must_use]
    pub fn get_bool_arg(&self, dashed_name: &str, default: bool) -> bool {
        match self.setting_of(dashed_name) {
            None => default,
            Some(SettingValue::True) => true,
            Some(SettingValue::False) => false,
            Some(SettingValue::Text(text)) => interpret_bool(&text),
        }
    }

    /// `-name` read as an integer: `atoi`'s leniency.
    #[must_use]
    pub fn get_int_arg(&self, dashed_name: &str, default: i64) -> i64 {
        match self.setting_of(dashed_name) {
            None => default,
            Some(SettingValue::True) => 1,
            Some(SettingValue::False) => 0,
            Some(SettingValue::Text(text)) => atoi_i64(&text),
        }
    }

    /// Every value of a repeatable `-name`.
    #[must_use]
    pub fn get_args(&self, dashed_name: &str) -> Vec<Vec<u8>> {
        let values = settings_list(&self.settings, &self.lookup(dashed_name));
        values.iter().map(setting_text).collect()
    }

    /// Sets `-name` over every other source.
    pub fn force_set_arg(&mut self, dashed_name: &str, value: Vec<u8>) {
        let name = dashed_name.strip_prefix('-').unwrap_or(dashed_name);
        self.settings
            .forced
            .insert(name.to_owned(), SettingValue::Text(value));
    }

    /// The command and its words, `None` when none was given.
    #[must_use]
    pub fn get_command(&self) -> Option<Command> {
        let (first, rest) = self.command.split_first()?;
        if self.accepts_any_command {
            return Some(Command {
                command: Vec::new(),
                args: self.command.clone(),
            });
        }
        Some(Command {
            command: first.clone(),
            args: rest.to_vec(),
        })
    }

    /// The messages for each command option set but not taken by `command`.
    #[must_use]
    pub fn command_option_errors(&self, command: &str) -> Vec<String> {
        let Some(all_command_options) = self.declared.get(&OptionsCategory::CommandOptions) else {
            return Vec::new();
        };
        let taken = self.command_options.get(command);
        let mut errors = Vec::new();
        for option_name in all_command_options.keys() {
            let is_taken = taken.is_some_and(|options| options.contains(option_name));
            if self.is_arg_set(option_name) && !is_taken {
                errors.push(format!(
                    "The {option_name} option cannot be used with the '{command}' command."
                ));
            }
        }
        errors
    }

    /// Refuses two CLI commands at once.
    ///
    /// # Errors
    ///
    /// The message, naming every CLI command set, a negation included.
    pub fn check_multiple_cli_args(&self) -> Result<(), String> {
        let Some(cli_commands) = self.declared.get(&OptionsCategory::CliCommands) else {
            return Ok(());
        };
        let found: Vec<&str> = cli_commands
            .keys()
            .filter(|name| self.is_arg_set(name))
            .map(String::as_str)
            .collect();
        if found.len() > 1 {
            return Err(format!(
                "Only one of {} may be specified.",
                found.join(", ")
            ));
        }
        Ok(())
    }

    /// Whether `-help`, `-h`, `-?` or `-help-debug` was given.
    #[must_use]
    pub fn is_help_requested(&self) -> bool {
        ["-?", "-h", "-help", "-help-debug"]
            .iter()
            .any(|name| self.is_arg_set(name))
    }

    /// The options' help, section by section.
    #[must_use]
    pub fn help_message(&self) -> String {
        let shows_debug = self.get_bool_arg("-help-debug", false);
        let mut usage = String::new();
        for (category, options) in &self.declared {
            if *category == OptionsCategory::Hidden {
                break;
            }
            let Some(title) = category.title() else {
                continue;
            };
            usage.push_str(&help_group(title));
            for (name, declared) in options {
                if declared.flags.contains(ArgFlags::DEBUG_ONLY) && !shows_debug {
                    continue;
                }
                usage.push_str(&help_option(
                    name,
                    &declared.value_hint,
                    &declared.help_text,
                ));
                if *category == OptionsCategory::Commands {
                    usage.push_str(&self.command_options_help(name, shows_debug));
                }
            }
        }
        usage
    }

    fn command_options_help(&self, command: &str, shows_debug: bool) -> String {
        let mut usage = String::new();
        let Some(taken) = self.command_options.get(command) else {
            return usage;
        };
        let Some(all_command_options) = self.declared.get(&OptionsCategory::CommandOptions) else {
            return usage;
        };
        for (name, declared) in all_command_options {
            let is_hidden_debug = declared.flags.contains(ArgFlags::DEBUG_ONLY) && !shows_debug;
            if is_hidden_debug || !taken.contains(name) {
                continue;
            }
            usage.push_str(&help_sub_option(
                name,
                &declared.value_hint,
                &declared.help_text,
            ));
        }
        usage
    }

    /// The network the options name.
    ///
    /// # Errors
    ///
    /// The message: two networks named, or an unknown `-chain`.
    pub fn chain_type(&self) -> Result<ChainName, String> {
        match self.chain_arg()? {
            ChainArg::Known(chain) => Ok(chain),
            ChainArg::Unknown(name) => Err(format!("Unknown chain {}.", super::text::shown(&name))),
        }
    }

    /// The network's name as given, known or not.
    ///
    /// # Errors
    ///
    /// The message when two networks are named.
    pub fn chain_type_name(&self) -> Result<Vec<u8>, String> {
        match self.chain_arg()? {
            ChainArg::Known(chain) => Ok(chain.text().as_bytes().to_vec()),
            ChainArg::Unknown(name) => Ok(name),
        }
    }

    /// `-chain` and the network switches.
    fn chain_arg(&self) -> Result<ChainArg, String> {
        let regtest = self.network_switch("regtest");
        let signet = self.network_switch("signet");
        let testnet = self.network_switch("testnet");
        let testnet4 = self.network_switch("testnet4");
        let chain_text = self.get_arg("-chain");
        let chain_file = self.chain_file();
        let named_count = [chain_text.is_some(), regtest, signet, testnet, testnet4]
            .iter()
            .filter(|is_named| **is_named)
            .count();
        if let Some(path) = chain_file {
            if named_count > 0 {
                return Err("-chainfile names a chain by itself: it does not go with -regtest, -signet, -testnet, -testnet4 or -chain.".to_owned());
            }
            let own_chain = OwnChain::read(&path)
                .map_err(|refusal| format!("-chainfile, {}: {refusal}", path.display()))?;
            return Ok(ChainArg::Known(own_chain.chain()));
        }
        if named_count > 1 {
            return Err("Invalid combination of -regtest, -signet, -testnet, -testnet4 and -chain. Can use at most one.".to_owned());
        }
        if let Some(name) = chain_text {
            return Ok(match chain::chain_named(&name) {
                Some(chain) => ChainArg::Known(chain),
                None => ChainArg::Unknown(name),
            });
        }
        let switched = [
            (regtest, ChainName::Regtest),
            (signet, ChainName::Signet),
            (testnet, ChainName::Testnet3),
            (testnet4, ChainName::Testnet4),
        ];
        for (is_named, chain) in switched {
            if is_named {
                return Ok(ChainArg::Known(chain));
            }
        }
        Ok(ChainArg::Known(ChainName::Mainnet))
    }

    /// A network switch as the network's choice reads it: no section, the file's last value, a
    /// negation on the command line skipped.
    fn network_switch(&self, name: &str) -> bool {
        let lookup = Lookup {
            section: "",
            name,
            ignores_default_section: false,
        };
        match setting(&self.settings, &lookup, true) {
            None | Some(SettingValue::False) => false,
            Some(SettingValue::True) => true,
            Some(SettingValue::Text(text)) => interpret_bool(&text),
        }
    }
}

/// What `-chain` names.
enum ChainArg {
    Known(ChainName),
    Unknown(Vec<u8>),
}

/// A value.
fn setting_text(value: &SettingValue) -> Vec<u8> {
    match value {
        SettingValue::Text(text) => text.clone(),
        SettingValue::False => b"0".to_vec(),
        SettingValue::True => b"1".to_vec(),
    }
}
