//! Makes and changes transactions from the command line ([`bitcoin2050::tools::tx_tool`]).

use bitcoin2050::tools::tx_tool::{TxToolEnvironment, run};

/// The command line's words as bytes, the program's name left out.
fn command_line_words() -> Vec<Vec<u8>> {
    std::env::args_os()
        .skip(1)
        .map(|word| word.as_encoded_bytes().to_vec())
        .collect()
}

fn main() {
    bitcoin2050::process_setup::setup_environment();
    let words = command_line_words();
    let mut stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    let mut stderr = std::io::stderr();
    let mut environment = TxToolEnvironment {
        stdin: &mut stdin,
        stdout: &mut stdout,
        stderr: &mut stderr,
    };
    let exit_code = run(&words, &mut environment);
    std::process::exit(exit_code);
}
