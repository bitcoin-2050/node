//! `bitcoin2050`, the wrapper the node ships as `bitcoin`.

use std::path::{Path, PathBuf};

use super::cli::{EXIT_FAILURE, EXIT_SUCCESS};
use super::version::{full_version, licence_paragraph};
use crate::settings::{CLIENT_NAME, DAEMON_NAME, MULTIPROCESS_DAEMON_NAME};

/// The options that make `node` multiprocess when neither `-m` nor `-M` is given.
const MULTIPROCESS_OPTIONS: [&str; 3] = ["ipcbind", "ipcconnect", "ipcfd"];

/// What the wrapper needs from the system: the `PATH`, the file system, and `exec`.
pub trait System {
    /// The `PATH` variable, if set.
    fn path_variable(&self) -> Option<String>;
    /// Whether `path` is a regular file.
    fn is_regular_file(&self, path: &Path) -> bool;
    /// The path with its symbolic links resolved, when it can be.
    fn canonical(&self, path: &Path) -> Option<PathBuf>;
    /// Replaces the process with `program` and `arguments` (`execvp`); returns only on failure,
    /// with the error.
    fn exec(&self, program: &Path, arguments: &[Vec<u8>]) -> std::io::Error;
}

/// What the command line asked (`CommandLine`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct CommandLine {
    use_multiprocess: Option<bool>,
    shows_version: bool,
    shows_help: bool,
    command: Vec<u8>,
    arguments: Vec<Vec<u8>>,
}

/// The words before the command.
fn parse_command_line(words: &[Vec<u8>]) -> Result<CommandLine, String> {
    let mut command_line = CommandLine::default();
    for word in words {
        if !command_line.command.is_empty() {
            command_line.arguments.push(word.clone());
            continue;
        }
        match word.as_slice() {
            b"-m" | b"--multiprocess" => command_line.use_multiprocess = Some(true),
            b"-M" | b"--monolithic" => command_line.use_multiprocess = Some(false),
            b"-v" | b"--version" => command_line.shows_version = true,
            b"-h" | b"--help" | b"help" => command_line.shows_help = true,
            option if option.starts_with(b"-") => {
                return Err(format!("Unknown option: {}", super::text::shown(option)));
            }
            b"" => {}
            command => command_line.command = command.to_vec(),
        }
    }
    Ok(command_line)
}

/// The usage.
fn usage_text(program_name: &str) -> String {
    format!(
        "Usage: {program_name} [OPTIONS] COMMAND...\n\nOptions:\n  -m, --multiprocess     Use {MULTIPROCESS_DAEMON_NAME}.\n  -M, --monolithic       Use {DAEMON_NAME}, as without this option\n  -v, --version          Tell the version\n  -h, --help             Show this text\n\nCommands:\n  node [ARGS]    Start a node: '{DAEMON_NAME} [ARGS]' or '{MULTIPROCESS_DAEMON_NAME} [ARGS]'.\n  rpc [ARGS]     Give an order to the node: 'bitcoin2050-cli -named [ARGS]'.\n  wallet [ARGS]  Work on a wallet without a node: 'bitcoin2050-wallet [ARGS]'.\n  tx [ARGS]      Make or change a transaction: 'bitcoin2050-tx [ARGS]'.\n  util [ARGS]    Do what needs no node: 'bitcoin2050-util [ARGS]'.\n  help           Show this text.\n"
    )
}

/// The program a command runs, and the words put before its arguments.
fn program_of(command_line: &CommandLine) -> Result<(&'static str, Vec<Vec<u8>>), String> {
    let is_multiprocess = uses_multiprocess(command_line);
    let program = match command_line.command.as_slice() {
        b"node" if is_multiprocess => MULTIPROCESS_DAEMON_NAME,
        b"node" => DAEMON_NAME,
        b"rpc" => {
            // `bitcoin rpc` takes named and positional parameters together; `-nonamed` turns it
            // off.
            return Ok((super::CLI_NAME, vec![b"-named".to_vec()]));
        }
        b"wallet" => super::wallet_tool::WALLET_TOOL_NAME,
        b"tx" => super::tx_tool::TX_TOOL_NAME,
        b"util" => "bitcoin2050-util",
        other => {
            return Err(format!(
                "Unrecognized command: '{}'",
                super::text::shown(other)
            ));
        }
    };
    Ok((program, Vec::new()))
}

/// `-m`, `-M`, or the multiprocess options among the arguments or in the configuration file.
fn uses_multiprocess(command_line: &CommandLine) -> bool {
    if let Some(is_multiprocess) = command_line.use_multiprocess {
        return is_multiprocess;
    }
    if arguments_name_multiprocess(command_line) {
        return true;
    }
    let home_directory = crate::settings::data_directory::home_directory();
    configuration_names_multiprocess(&command_line.arguments, home_directory)
}

/// The options the configuration's place and network come from, kept from the arguments to read it;
/// every other argument is left to the program run.
const CONFIGURATION_PLACE_OPTIONS: [&str; 9] = [
    "-datadir",
    "-conf",
    "-chain",
    "-chainfile",
    "-regtest",
    "-testnet",
    "-testnet4",
    "-signet",
    "-includeconf",
];

/// Whether the configuration files (`bitcoin.conf` and what it includes), for the network the
/// arguments select, set `-ipcbind`, `-ipcconnect` or `-ipcfd`.
fn configuration_names_multiprocess(
    arguments: &[Vec<u8>],
    home_directory: Option<PathBuf>,
) -> bool {
    let mut args = super::args::ArgsManager::new(home_directory);
    args.add_hidden_args(&CONFIGURATION_PLACE_OPTIONS);
    let multiprocess_names: Vec<String> = MULTIPROCESS_OPTIONS
        .iter()
        .map(|option| format!("-{option}"))
        .collect();
    let multiprocess_refs: Vec<&str> = multiprocess_names.iter().map(String::as_str).collect();
    args.add_hidden_args(&multiprocess_refs);
    let place_arguments: Vec<Vec<u8>> = arguments
        .iter()
        .filter(|argument| is_configuration_place_argument(argument))
        .cloned()
        .collect();
    if args.parse_parameters(&place_arguments).is_err() {
        return false;
    }
    if args.read_config_files(true).is_err() {
        return false;
    }
    let Ok(chain) = args.chain_type() else {
        return false;
    };
    args.select_network(chain);
    multiprocess_refs
        .iter()
        .any(|option| args.is_arg_set(option))
}

/// Whether `argument` names one of [`CONFIGURATION_PLACE_OPTIONS`].
fn is_configuration_place_argument(argument: &[u8]) -> bool {
    let without_dashes = argument
        .strip_prefix(b"--")
        .or_else(|| argument.strip_prefix(b"-"));
    let Some(rest) = without_dashes else {
        return false;
    };
    let name = rest.split(|byte| *byte == b'=').next().unwrap_or_default();
    CONFIGURATION_PLACE_OPTIONS
        .iter()
        .any(|option| option.trim_start_matches('-').as_bytes() == name)
}

/// Whether the arguments themselves name a multiprocess option.
fn arguments_name_multiprocess(command_line: &CommandLine) -> bool {
    command_line.arguments.iter().any(|argument| {
        let without_dashes = argument
            .strip_prefix(b"--")
            .or_else(|| argument.strip_prefix(b"-"));
        let name =
            without_dashes.map(|rest| rest.split(|byte| *byte == b'=').next().unwrap_or_default());
        name.is_some_and(|name| {
            MULTIPROCESS_OPTIONS
                .iter()
                .any(|option| option.as_bytes() == name)
        })
    })
}

/// The wrapper's own path: `argv[0]`, or where the `PATH` finds it when `argv[0]` has no directory.
fn executable_path(system: &dyn System, program_path: &Path) -> PathBuf {
    let has_directory = program_path
        .parent()
        .is_some_and(|parent| !parent.as_os_str().is_empty());
    if has_directory {
        return program_path.to_path_buf();
    }
    let Some(path_variable) = system.path_variable() else {
        return program_path.to_path_buf();
    };
    for directory in path_variable.split(':') {
        let candidate = Path::new(directory).join(program_path);
        if system.is_regular_file(&candidate) {
            return candidate;
        }
    }
    program_path.to_path_buf()
}

/// What an `exec` attempt gave.
enum Attempt {
    NotFound,
    Failed(String),
}

fn try_exec(
    system: &dyn System,
    program: &Path,
    arguments: &[Vec<u8>],
    allows_not_found: bool,
) -> Attempt {
    let error = system.exec(program, arguments);
    if allows_not_found && error.kind() == std::io::ErrorKind::NotFound {
        return Attempt::NotFound;
    }
    let reason = super::text::os_error_description(&error);
    Attempt::Failed(format!(
        "execvp failed to execute '{}': {reason}",
        program.display()
    ))
}

/// Starts `program`: `../libexec/` of a wrapper in `bin/`, then beside the wrapper, then on the
/// `PATH` when the wrapper was found there; returns only with the error.
fn exec_command(
    system: &dyn System,
    program: &str,
    arguments: &[Vec<u8>],
    wrapper_argument: &Path,
) -> String {
    let wrapper_path = executable_path(system, wrapper_argument);
    let resolved = system
        .canonical(&wrapper_path)
        .unwrap_or_else(|| wrapper_path.clone());
    let wrapper_directory = resolved
        .parent()
        .map_or_else(PathBuf::new, Path::to_path_buf);
    let is_found_on_path = wrapper_argument
        .parent()
        .is_none_or(|parent| parent.as_os_str().is_empty());
    let mut candidates: Vec<(PathBuf, bool)> = Vec::new();
    if wrapper_directory
        .file_name()
        .is_some_and(|name| name == "bin")
    {
        let libexec = wrapper_directory
            .parent()
            .map(|prefix| prefix.join("libexec").join(program));
        if let Some(libexec_program) = libexec {
            candidates.push((libexec_program, true));
        }
    }
    if !wrapper_directory.as_os_str().is_empty() {
        candidates.push((wrapper_directory.join(program), is_found_on_path));
    }
    if is_found_on_path {
        candidates.push((PathBuf::from(program), false));
    }
    for (candidate, allows_not_found) in candidates {
        match try_exec(system, &candidate, arguments, allows_not_found) {
            Attempt::NotFound => {}
            Attempt::Failed(message) => return message,
        }
    }
    // The node returns without starting anything here and exits with 0.
    String::new()
}

/// Runs `bitcoin2050`: `program_path` is `argv[0]`, `words` the rest; the exit code and the texts
/// for standard output and standard error.
pub fn run(system: &dyn System, program_path: &Path, words: &[Vec<u8>]) -> (i32, String, String) {
    let shown_program = program_path.display().to_string();
    let failure = |message: &str| {
        let text =
            format!("Error: {message}\nTry '{shown_program} --help' for more information.\n");
        (EXIT_FAILURE, String::new(), text)
    };
    let command_line = match parse_command_line(words) {
        Ok(command_line) => command_line,
        Err(message) => return failure(&message),
    };
    if command_line.shows_version {
        let text = format!(
            "{CLIENT_NAME} version {}\n{}",
            full_version(),
            licence_paragraph()
        );
        return (EXIT_SUCCESS, text, String::new());
    }
    let file_name = program_path
        .file_name()
        .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
    if command_line.shows_help || command_line.command.is_empty() {
        let exit_code = if command_line.shows_help {
            EXIT_SUCCESS
        } else {
            EXIT_FAILURE
        };
        return (exit_code, usage_text(&file_name), String::new());
    }
    let (program, mut arguments) = match program_of(&command_line) {
        Ok(found) => found,
        Err(message) => return failure(&message),
    };
    arguments.extend(command_line.arguments.iter().cloned());
    let message = exec_command(system, program, &arguments, program_path);
    if message.is_empty() {
        return (EXIT_SUCCESS, String::new(), String::new());
    }
    failure(&message)
}

#[cfg(test)]
mod tests;
