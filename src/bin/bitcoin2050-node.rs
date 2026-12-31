//! The node as a process that another one starts and talks to over a socket.

#[path = "bitcoin2050d.rs"]
#[expect(
    dead_code,
    reason = "the daemon's own `main` is bitcoin2050d's entry; this program enters through `run_daemon`"
)]
mod daemon;

#[cfg(unix)]
use std::ffi::OsString;
use std::process::ExitCode;

#[cfg(unix)]
use bitcoin2050::ipc::spawned::{serve_parent, socket_of, spawned_descriptor};
use bitcoin2050::settings::MULTIPROCESS_DAEMON_NAME;

/// Windows hands a program no socket of its parent: this one is the daemon, and nothing else.
#[cfg(windows)]
fn main() -> ExitCode {
    bitcoin2050::process_setup::setup_environment();
    daemon::run_daemon(MULTIPROCESS_DAEMON_NAME)
}

#[cfg(unix)]
fn main() -> ExitCode {
    bitcoin2050::process_setup::setup_environment();
    let command_line: Vec<OsString> = std::env::args_os().collect();
    let Some(spawned) = spawned_descriptor(&command_line) else {
        return daemon::run_daemon(MULTIPROCESS_DAEMON_NAME);
    };
    let served = spawned.and_then(socket_of).and_then(serve_parent);
    match served {
        Ok(_how_it_ended) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Error: {error}");
            ExitCode::FAILURE
        }
    }
}
