//! Works on wallet files while the node is stopped ([`bitcoin2050::tools::wallet_tool`]).

use bitcoin2050::tools::wallet_tool::{WalletToolEnvironment, run};

/// The command line's words as bytes, the program's name left out.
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
    let mut stdout = std::io::stdout();
    let mut stderr = std::io::stderr();
    let mut environment = WalletToolEnvironment {
        home_directory: bitcoin2050::settings::data_directory::home_directory(),
        stdout: &mut stdout,
        stderr: &mut stderr,
        clock: now_seconds,
    };
    let exit_code = run(&words, &mut environment);
    std::process::exit(exit_code);
}
