//! Small tools that need no running node.

pub mod chain_params;
pub mod grind;
pub mod new_chain;
#[cfg(test)]
mod tests;

use std::io::Write;
use std::path::PathBuf;

use super::args::chain_options::read_chain_options;
use super::args::{ArgFlags, ArgsManager, Command, OptionsCategory};
use super::cli::options::{declare_chain_options, declare_help_options};
use super::cli::{EXIT_FAILURE, EXIT_SUCCESS, write_out};
use super::version::{licence_paragraph, program_version_line};
use chain_params::{SelectedChain, chain_parameters_text};
use grind::grind_header_text;
use new_chain::{declare_new_chain, new_chain_text};

/// The program.
pub const UTIL_TOOL_NAME: &str = "bitcoin2050-util";

/// What the tool writes to.
pub struct UtilToolEnvironment<'environment> {
    /// Standard output.
    pub stdout: &'environment mut dyn Write,
    /// Standard error.
    pub stderr: &'environment mut dyn Write,
}

/// Declares the tool's options and commands.
pub fn declare_util_tool_options(args: &mut ArgsManager) {
    declare_help_options(args);
    args.add_arg(
        "-version",
        "Print version and exit",
        ArgFlags::ALLOW_ANY,
        OptionsCategory::Options,
    );
    args.add_command("grind", "Find the number that makes a header a block", &[]);
    args.add_command(
        "getchainparams",
        "Tell what this program knows of a chain",
        &[],
    );
    declare_new_chain(args);
    declare_chain_options(args);
}

fn usage_text() -> String {
    format!(
        "{UTIL_TOOL_NAME} does what needs no node. Its commands are at the end.\n\nUsage:  {UTIL_TOOL_NAME} [options] [command]\nor:     {UTIL_TOOL_NAME} [options] grind <hex-block-header>\nor:     {UTIL_TOOL_NAME} [options] newchain <name>\n"
    )
}

/// Runs `bitcoin2050-util` with `words`, the program's name left out; the exit code.
pub fn run(words: &[Vec<u8>], environment: &mut UtilToolEnvironment<'_>) -> i32 {
    let mut args = ArgsManager::new(None::<PathBuf>);
    declare_util_tool_options(&mut args);
    let selected_chain = match initialise(&mut args, words, environment) {
        Ok(selected_chain) => selected_chain,
        Err(exit_code) => return exit_code,
    };
    let Some(command) = args.get_command() else {
        write_out(environment.stderr, b"Error: must specify a command\n");
        return EXIT_FAILURE;
    };
    let (exit_code, text) = execute(&command, &args, &selected_chain);
    let destination = if exit_code == EXIT_SUCCESS {
        &mut *environment.stdout
    } else {
        &mut *environment.stderr
    };
    write_out(destination, format!("{text}\n").as_bytes());
    exit_code
}

/// The options, the help, then the chain; `Err(exit code)` when the tool stops there.
fn initialise(
    args: &mut ArgsManager,
    words: &[Vec<u8>],
    environment: &mut UtilToolEnvironment<'_>,
) -> Result<SelectedChain, i32> {
    if let Err(message) = args.parse_parameters(words) {
        let text = format!("Error parsing command line arguments: {message}\n");
        write_out(environment.stderr, text.as_bytes());
        return Err(EXIT_FAILURE);
    }
    let is_version_asked = args.get_bool_arg("-version", false);
    if args.is_help_requested() || is_version_asked {
        let mut text = format!(
            "{}\n",
            program_version_line(&format!("{UTIL_TOOL_NAME} utility"))
        );
        if is_version_asked {
            text.push_str(&licence_paragraph());
        } else {
            text.push('\n');
            text.push_str(&usage_text());
            text.push('\n');
            text.push_str(&args.help_message());
        }
        write_out(environment.stdout, text.as_bytes());
        return Err(EXIT_SUCCESS);
    }
    let selected = args.chain_type().and_then(|chain| {
        let signet = read_chain_options(args, chain)?;
        Ok(SelectedChain { chain, signet })
    });
    selected.map_err(|message| {
        write_out(environment.stderr, format!("Error: {message}\n").as_bytes());
        EXIT_FAILURE
    })
}

/// The command's exit code and text
fn execute(command: &Command, args: &ArgsManager, selected_chain: &SelectedChain) -> (i32, String) {
    let refused_options = args.command_option_errors(&super::text::shown(&command.command));
    if !refused_options.is_empty() {
        return (EXIT_FAILURE, refused_options.join("\n"));
    }
    let outcome = match command.command.as_slice() {
        b"grind" => grind_header_text(&command.args),
        b"newchain" => new_chain_text(command, args),
        b"getchainparams" => chain_parameters_text(&command.args, selected_chain),
        // The arguments manager accepts declared commands only: no other reaches here.
        other => Err(format!("unknown command {}", super::text::shown(other))),
    };
    match outcome {
        Ok(text) => (EXIT_SUCCESS, text),
        Err(text) => (EXIT_FAILURE, text),
    }
}
