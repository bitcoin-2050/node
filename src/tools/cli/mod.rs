//! The command-line client: it calls the node's methods and prints the answers.

#[cfg(test)]
mod answers_tests;
pub mod connection;
pub mod convert;
pub mod getinfo;
pub mod handlers;
pub mod http;
#[cfg_attr(windows, path = "ipc_client_on_windows.rs")]
mod ipc_client;
pub mod netinfo;
pub mod options;
#[cfg(test)]
mod tests;

use std::io::{BufRead, Write};
use std::path::PathBuf;

use connection::{RpcCall, connect_and_call, rpc_wallet_name};
use handlers::RequestHandler;
use netinfo::{NetinfoSelection, netinfo_help};
use options::{DEFAULT_GENERATED_BLOCKS, declare_cli_options};

use super::CLI_NAME;
use super::args::ArgsManager;
use super::args::config::ConfigError;
use super::terminal::{HiddenInput, Terminal};
use super::text::shown;
use super::univalue::{JsonAccessError, JsonValue, RESULT_INDENT_SPACES};
use super::version::{licence_paragraph, program_version_line};
use crate::settings::CLIENT_NAME;

/// The code for a call that needs `-rpcwallet` (`RPC_WALLET_NOT_SPECIFIED`).
const RPC_WALLET_NOT_SPECIFIED: i32 = -19;
/// The exit code of a failure (`EXIT_FAILURE`).
pub const EXIT_FAILURE: i32 = 1;
/// The exit code of a success.
pub const EXIT_SUCCESS: i32 = 0;

/// Why a call failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliError {
    /// The server could not be reached: `-rpcwait` retries it.
    ConnectionFailed(String),
    /// Any other failure, shown as `error: <message>`.
    Runtime(String),
}

impl CliError {
    fn message(&self) -> &str {
        match self {
            CliError::ConnectionFailed(message) | CliError::Runtime(message) => message,
        }
    }
}

impl From<JsonAccessError> for CliError {
    fn from(error: JsonAccessError) -> CliError {
        CliError::Runtime(error.to_string())
    }
}

/// What the program reads and writes besides the network.
pub struct CliEnvironment<'environment> {
    /// The user's home directory (`HOME`), under which the default data directory is.
    pub home_directory: Option<PathBuf>,
    /// The terminal, for passwords and colours.
    pub terminal: &'environment dyn Terminal,
    /// Standard input.
    pub stdin: &'environment mut dyn BufRead,
    /// Standard output.
    pub stdout: &'environment mut dyn Write,
    /// Standard error.
    pub stderr: &'environment mut dyn Write,
    /// The time in seconds since the epoch, for `-netinfo`'s ages.
    pub clock: fn() -> i64,
}

/// Writes to a standard stream. A stream that refuses (a closed pipe) is not reported: the streams
/// fail silently too, and the exit code still says how the call went.
pub(crate) fn write_out(stream: &mut dyn Write, bytes: &[u8]) {
    let is_written = stream.write_all(bytes).and_then(|()| stream.flush());
    if is_written.is_err() {
        // Nothing left to report to: the stream itself is what failed.
    }
}

/// Runs `bitcoin2050-cli` with `words`, the program's name left out; the exit code.
pub fn run(words: &[Vec<u8>], environment: &mut CliEnvironment<'_>) -> i32 {
    let mut args = ArgsManager::new(environment.home_directory.clone());
    declare_cli_options(&mut args);
    if let Some(exit_code) = initialise(&mut args, words, environment) {
        return exit_code;
    }
    command_line_rpc(&mut args, words, environment)
}

/// The usage `-help` prints after the version line.
fn usage_text() -> String {
    format!(
        "{CLI_NAME} gives orders to a {CLIENT_NAME} node, and shows what it answers.\n\n\"help\" lists the commands, and \"help <command>\" tells all about one.\nWith -named, each argument goes by its name, and those that are not needed are left out.\n\nUsage: {CLI_NAME} [options] <command> [params]\nor:    {CLI_NAME} [options] -named <command> [name=value]...\nor:    {CLI_NAME} [options] help\nor:    {CLI_NAME} [options] help <command>\n\n"
    )
}

/// The options, the help, the data directory, the configuration and the network (`AppInitRPC`);
/// `Some(exit code)` when the program stops there.
fn initialise(
    args: &mut ArgsManager,
    words: &[Vec<u8>],
    environment: &mut CliEnvironment<'_>,
) -> Option<i32> {
    if let Err(message) = args.parse_parameters(words) {
        let text = format!("Error parsing command line arguments: {message}\n");
        write_out(environment.stderr, text.as_bytes());
        return Some(EXIT_FAILURE);
    }
    let is_version_asked = args.get_bool_arg("-version", false);
    if words.is_empty() || args.is_help_requested() || is_version_asked {
        let mut text = format!("{}\n", program_version_line("RPC client"));
        if is_version_asked {
            text.push_str(&licence_paragraph());
        } else {
            text.push('\n');
            text.push_str(&usage_text());
            text.push('\n');
            text.push_str(&args.help_message());
        }
        write_out(environment.stdout, text.as_bytes());
        if words.is_empty() {
            write_out(environment.stderr, b"Error: too few parameters\n");
            return Some(EXIT_FAILURE);
        }
        return Some(EXIT_SUCCESS);
    }
    if !args.is_data_directory_valid() {
        let text = format!(
            "Error: Specified data directory \"{}\" does not exist.\n",
            shown(&args.get_arg_or("-datadir", ""))
        );
        write_out(environment.stderr, text.as_bytes());
        return Some(EXIT_FAILURE);
    }
    read_configuration(args, environment)
}

fn read_configuration(args: &mut ArgsManager, environment: &mut CliEnvironment<'_>) -> Option<i32> {
    match args.read_config_files(true) {
        Ok(()) => {}
        Err(ConfigError::Refused(message)) => {
            let text = format!("Error reading configuration file: {message}\n");
            write_out(environment.stderr, text.as_bytes());
            return Some(EXIT_FAILURE);
        }
        Err(ConfigError::ChainArgument(message)) => {
            write_out(
                environment.stderr,
                exception_text(&message, "AppInitRPC()").as_bytes(),
            );
            return Some(EXIT_FAILURE);
        }
    }
    let selected = args.chain_type().and_then(|chain| {
        args.select_network(chain);
        args.select_signet_of_options()
    });
    match selected {
        Ok(()) => None,
        Err(message) => {
            write_out(environment.stderr, format!("Error: {message}\n").as_bytes());
            Some(EXIT_FAILURE)
        }
    }
}

/// An error escaping a phase, as it is printed.
#[must_use]
pub fn exception_text(message: &str, phase: &str) -> String {
    format!(
        "\n\n************************\nEXCEPTION: St13runtime_error       \n{message}       \nbitcoin in {phase}       \n\n"
    )
}

/// The call and its output.
fn command_line_rpc(
    args: &mut ArgsManager,
    words: &[Vec<u8>],
    environment: &mut CliEnvironment<'_>,
) -> i32 {
    let mut output = Output::default();
    if let Err(error) = perform_call(args, words, environment, &mut output) {
        output.text = format!("error: {}", error.message()).into_bytes();
        output.exit_code = EXIT_FAILURE;
    }
    if !output.text.is_empty() {
        output.text.push(b'\n');
        let stream: &mut dyn Write = if output.exit_code == EXIT_SUCCESS {
            environment.stdout
        } else {
            environment.stderr
        };
        write_out(stream, &output.text);
    }
    output.exit_code
}

/// What the call prints, and its exit code.
#[derive(Debug, Default)]
struct Output {
    text: Vec<u8>,
    exit_code: i32,
}

/// The words after the options.
fn command_words(words: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let first_command = words
        .iter()
        .position(|word| word.first() != Some(&b'-'))
        .unwrap_or(words.len());
    words.get(first_command..).unwrap_or_default().to_vec()
}

/// One line of standard input, `None` at its end.
fn read_line(stdin: &mut dyn BufRead) -> Option<Vec<u8>> {
    let mut line = Vec::new();
    match stdin.read_until(b'\n', &mut line) {
        Ok(0) | Err(_) => None,
        Ok(_) => {
            if line.last() == Some(&b'\n') {
                line.pop();
            }
            Some(line)
        }
    }
}

/// A line read with echo off, after a prompt when nothing waits on the terminal.
fn read_secret(environment: &mut CliEnvironment<'_>, prompt: &str) -> Option<Vec<u8>> {
    let terminal = environment.terminal;
    let _hidden = HiddenInput::new(terminal);
    if !terminal.is_stdin_ready() {
        write_out(environment.stderr, prompt.as_bytes());
    }
    let line = read_line(environment.stdin)?;
    if terminal.is_stdin_terminal() {
        write_out(environment.stdout, b"\n");
    }
    Some(line)
}

/// The words of standard input under `-stdinrpcpass`, `-stdinwalletpassphrase` and `-stdin`, joined
/// to those of the command line.
fn gather_arguments(
    args: &mut ArgsManager,
    words: &[Vec<u8>],
    environment: &mut CliEnvironment<'_>,
) -> Result<Vec<Vec<u8>>, CliError> {
    if args.get_bool_arg("-stdinrpcpass", false) {
        let Some(password) = read_secret(environment, "RPC password> ") else {
            return Err(CliError::Runtime(
                "-stdinrpcpass specified but failed to read from standard input".to_owned(),
            ));
        };
        args.force_set_arg("-rpcpassword", password);
    }
    let mut arguments = command_words(words);
    if args.get_bool_arg("-stdinwalletpassphrase", false) {
        insert_wallet_passphrase(&mut arguments, environment)?;
    }
    if args.get_bool_arg("-stdin", false) {
        while let Some(line) = read_line(environment.stdin) {
            arguments.push(line);
        }
        if environment.terminal.is_stdin_terminal() {
            write_out(environment.stdout, b"\n");
        }
    }
    Ok(arguments)
}

fn insert_wallet_passphrase(
    arguments: &mut Vec<Vec<u8>>,
    environment: &mut CliEnvironment<'_>,
) -> Result<(), CliError> {
    let is_passphrase_call = arguments
        .first()
        .is_some_and(|method| method.starts_with(b"walletpassphrase"));
    if !is_passphrase_call {
        return Err(CliError::Runtime(
            "-stdinwalletpassphrase is only applicable for walletpassphrase(change)".to_owned(),
        ));
    }
    let Some(passphrase) = read_secret(environment, "Wallet passphrase> ") else {
        return Err(CliError::Runtime(
            "-stdinwalletpassphrase specified but failed to read from standard input".to_owned(),
        ));
    };
    arguments.insert(1, passphrase);
    Ok(())
}

/// Chooses the handler, makes the call, and fills `output`.
fn perform_call(
    args: &mut ArgsManager,
    words: &[Vec<u8>],
    environment: &mut CliEnvironment<'_>,
    output: &mut Output,
) -> Result<(), CliError> {
    let mut arguments = gather_arguments(args, words, environment)?;
    args.check_multiple_cli_args().map_err(CliError::Runtime)?;
    let mut method = Vec::new();
    let mut handler = if args.get_bool_arg("-getinfo", false) {
        RequestHandler::Getinfo
    } else if args.get_bool_arg("-netinfo", false) {
        let asks_help = arguments
            .first()
            .is_some_and(|first| first.as_slice() == b"h" || first.as_slice() == b"help");
        if asks_help {
            write_out(
                environment.stdout,
                format!("{}\n", netinfo_help()).as_bytes(),
            );
            return Ok(());
        }
        RequestHandler::Netinfo(NetinfoSelection::default())
    } else if args.get_bool_arg("-generate", false) {
        let Some(handler) = generate_handler(args, environment, &mut arguments, output)? else {
            return Ok(());
        };
        handler
    } else if args.get_bool_arg("-addrinfo", false) {
        RequestHandler::Addrinfo
    } else {
        if arguments.is_empty() {
            return Err(CliError::Runtime(
                "too few parameters (need at least command)".to_owned(),
            ));
        }
        method = arguments.remove(0);
        RequestHandler::Default
    };
    let wallet_name = rpc_wallet_name(args);
    let call = RpcCall {
        method: &method,
        arguments: &arguments,
        wallet_name: wallet_name.as_deref(),
    };
    let reply = connect_and_call(args, environment, &mut handler, &call)?;
    show_reply(args, environment, &reply, wallet_name.is_none(), output)
}

/// `-generate`: a new address first, then `generatetoaddress` to it; `None` when `getnewaddress`
/// failed, its error already in `output`.
fn generate_handler(
    args: &ArgsManager,
    environment: &mut CliEnvironment<'_>,
    arguments: &mut Vec<Vec<u8>>,
    output: &mut Output,
) -> Result<Option<RequestHandler>, CliError> {
    let wallet_name = rpc_wallet_name(args);
    let call = RpcCall {
        method: b"getnewaddress",
        arguments: &[],
        wallet_name: wallet_name.as_deref(),
    };
    let reply = connect_and_call(args, environment, &mut RequestHandler::Default, &call)?;
    let error = reply.get("error");
    if !error.is_null() {
        record_error(error, output)?;
        return Ok(None);
    }
    let address = reply.get("result").get_text()?.to_vec();
    if arguments.len() > 2 {
        return Err(CliError::Runtime(
            "too many arguments (maximum 2 for nblocks and maxtries)".to_owned(),
        ));
    }
    if arguments.is_empty() {
        arguments.push(DEFAULT_GENERATED_BLOCKS.as_bytes().to_vec());
    } else if arguments
        .first()
        .is_some_and(|blocks| blocks.as_slice() == b"0")
    {
        return Err(CliError::Runtime(format!(
            "the first argument (number of blocks to generate, default: {DEFAULT_GENERATED_BLOCKS}) must be an integer value greater than zero"
        )));
    }
    arguments.insert(1, address);
    Ok(Some(RequestHandler::GenerateToAddress {
        address: Vec::new(),
    }))
}

/// The reply's result or error into `output`; `-getinfo`'s object laid out first.
fn show_reply(
    args: &ArgsManager,
    environment: &mut CliEnvironment<'_>,
    reply: &JsonValue,
    has_no_wallet_chosen: bool,
    output: &mut Output,
) -> Result<(), CliError> {
    let mut result = reply.get("result").clone();
    let error = reply.get("error");
    if !error.is_null() {
        return record_error(error, output);
    }
    if args.get_bool_arg("-getinfo", false) {
        if has_no_wallet_chosen {
            add_wallet_balances(args, environment, &mut result)?;
        }
        if result.get("error").is_null() {
            let is_coloured =
                getinfo::uses_colours(args, environment.terminal.is_stdout_terminal())?;
            result = JsonValue::Text(getinfo::getinfo_text(&result, is_coloured)?.into_bytes());
        }
    }
    output.text = match &result {
        JsonValue::Null => Vec::new(),
        JsonValue::Text(text) => text.clone(),
        other => other.write_pretty(RESULT_INDENT_SPACES),
    };
    Ok(())
}

/// The balance of each wallet when more than one is loaded.
fn add_wallet_balances(
    args: &ArgsManager,
    environment: &mut CliEnvironment<'_>,
    result: &mut JsonValue,
) -> Result<(), CliError> {
    let list_call = RpcCall {
        method: b"listwallets",
        arguments: &[],
        wallet_name: None,
    };
    let listed = connect_and_call(args, environment, &mut RequestHandler::Default, &list_call)?;
    if !listed.get("error").is_null() {
        return Ok(());
    }
    let wallets = listed.get("result");
    if wallets.element_count() <= 1 {
        return Ok(());
    }
    let mut balances = JsonValue::new_object();
    for wallet in wallets.get_elements()? {
        let wallet_name = wallet.get_text()?.to_vec();
        let balance_call = RpcCall {
            method: b"getbalances",
            arguments: &[],
            wallet_name: Some(&wallet_name),
        };
        let reply = connect_and_call(
            args,
            environment,
            &mut RequestHandler::Default,
            &balance_call,
        )?;
        let trusted = reply.get("result").get("mine").get("trusted").clone();
        balances.push_key_value(&wallet_name, trusted);
    }
    result.push_key_value("balances", balances);
    Ok(())
}

/// The server's error into `output` (`ParseError`): its code and message, the exit code its
/// absolute value.
fn record_error(error: &JsonValue, output: &mut Output) -> Result<(), CliError> {
    let mut text = Vec::new();
    if error.is_object() {
        let code = error.get("code");
        let message = error.get("message");
        if !code.is_null() {
            text = [b"error code: ".as_slice(), &code.value_text(), b"\n"].concat();
        }
        if let JsonValue::Text(message_text) = message {
            text.extend_from_slice(b"error message:\n");
            text.extend_from_slice(message_text);
        }
        if code.is_number() && code.get_integer::<i32>()? == RPC_WALLET_NOT_SPECIFIED {
            text.extend_from_slice(format!(" Or for the CLI, specify the \"-rpcwallet=<walletname>\" option before the command (run \"{CLI_NAME} -h\" for help or \"{CLI_NAME} listwallets\" to see which wallets are currently loaded).").as_bytes());
        }
    } else {
        text = [b"error: ".as_slice(), &error.write_compact()].concat();
    }
    output.text = text;
    output.exit_code = error.get("code").get_integer::<i32>()?.wrapping_abs();
    Ok(())
}
