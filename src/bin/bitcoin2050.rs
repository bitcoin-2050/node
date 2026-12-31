//! `bitcoin2050`, the node's counterpart of `bitcoin` wrapper ([`bitcoin2050::tools::wrapper`]).

use std::io::Write;
use std::path::{Path, PathBuf};

use bitcoin2050::tools::wrapper::{System, run};

/// What this program ends with when the one it started ended without a code.
#[cfg(not(unix))]
const EXIT_CODE_WITHOUT_A_CODE: i32 = 1;

/// The process's own system.
struct OwnSystem;

impl System for OwnSystem {
    fn path_variable(&self) -> Option<String> {
        std::env::var("PATH").ok()
    }

    fn is_regular_file(&self, path: &Path) -> bool {
        path.is_file()
    }

    fn canonical(&self, path: &Path) -> Option<PathBuf> {
        std::fs::canonicalize(path).ok()
    }

    fn exec(&self, program: &Path, arguments: &[Vec<u8>]) -> std::io::Error {
        exec_program(program, arguments)
    }
}

#[cfg(unix)]
fn exec_program(program: &Path, arguments: &[Vec<u8>]) -> std::io::Error {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::process::CommandExt;
    let mut command = std::process::Command::new(program);
    for argument in arguments {
        command.arg(std::ffi::OsStr::from_bytes(argument));
    }
    command.exec()
}

/// Windows has no `exec`: the program runs beside this one, which waits for it and ends as it did.
#[cfg(not(unix))]
fn exec_program(program: &Path, arguments: &[Vec<u8>]) -> std::io::Error {
    let mut command = std::process::Command::new(program);
    for argument in arguments {
        command.arg(String::from_utf8_lossy(argument).as_ref());
    }
    match command.status() {
        Ok(ended) => std::process::exit(ended.code().unwrap_or(EXIT_CODE_WITHOUT_A_CODE)),
        Err(error) => error,
    }
}

fn main() {
    bitcoin2050::process_setup::setup_environment();
    let mut words = std::env::args_os();
    let program_path = words.next().map_or_else(PathBuf::new, PathBuf::from);
    let rest: Vec<Vec<u8>> = words.map(|word| word.as_encoded_bytes().to_vec()).collect();
    let (exit_code, stdout_text, stderr_text) = run(&OwnSystem, &program_path, &rest);
    // A closed standard stream leaves nothing to report the failure to.
    let is_written = std::io::stdout()
        .write_all(stdout_text.as_bytes())
        .and_then(|()| std::io::stderr().write_all(stderr_text.as_bytes()));
    if is_written.is_err() {
        // The exit code still says how the command went.
    }
    std::process::exit(exit_code);
}
