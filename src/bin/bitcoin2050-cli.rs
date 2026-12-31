//! The command-line client of the node ([`bitcoin2050::tools::cli`]).

use std::io::BufReader;

use bitcoin2050::tools::cli::{CliEnvironment, run};
use bitcoin2050::tools::terminal::SystemTerminal;

/// The command line's words as bytes, the program's name left out
fn command_line_words() -> Vec<Vec<u8>> {
    std::env::args_os()
        .skip(1)
        .map(|word| word.as_encoded_bytes().to_vec())
        .collect()
}

/// The time in seconds since the epoch, 0 if the clock is before it.
fn now_seconds() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
        })
}

fn main() {
    bitcoin2050::process_setup::setup_environment();
    let words = command_line_words();
    let terminal = SystemTerminal;
    let stdin = std::io::stdin();
    let mut stdin_reader = BufReader::new(stdin.lock());
    let mut stdout = std::io::stdout();
    let mut stderr = std::io::stderr();
    let mut environment = CliEnvironment {
        home_directory: bitcoin2050::settings::data_directory::home_directory(),
        terminal: &terminal,
        stdin: &mut stdin_reader,
        stdout: &mut stdout,
        stderr: &mut stderr,
        clock: now_seconds,
    };
    let exit_code = run(&words, &mut environment);
    // `main` returns the code to the system, which keeps its low eight bits.
    std::process::exit(exit_code);
}
