//! The program under a limit on the files it may open (`ulimit -n`): what is left for its peers, and what the operator is told.

#![cfg(unix)]
#![allow(
    clippy::unwrap_used,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

mod support;

use std::fs;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use support::TestDirectory;

/// The hard limit of the systems that allow the fewest files.
const FEW_FILES: u32 = 256;
/// How long the program is given to speak.
const PATIENCE: Duration = Duration::from_secs(120);
/// What the program says when the system leaves it fewer connections than asked.
const REDUCED: &str = "Reducing -maxconnections from ";
/// What it says besides when none of them is for the nodes that call.
const NOBODY_ENTERS: &str = "No other node can connect to this one";
/// The line that follows both: how the connections are shared.
const SHARED: &str = " inbound (";

/// The program while a test runs it. A test that fails leaves none behind.
struct Program(Child);

impl Drop for Program {
    fn drop(&mut self) {
        self.0.kill().ok();
        self.0.wait().ok();
    }
}

/// What the program writes in its log at its start on regtest, alone, with [`FEW_FILES`] and `option`, up to [`SHARED`].
fn said_with_few_files(name: &str, option: &str) -> String {
    let directory = TestDirectory::new(name);
    let log = directory.path.join("regtest/debug.log");
    let script = format!(
        "ulimit -n {FEW_FILES} && exec \"$0\" -regtest -datadir=\"$1\" -server=0 -listen=0 -connect=0 -listenonion=0 {option}"
    );
    let process = Command::new("sh")
        .arg("-c")
        .arg(script)
        .arg(env!("CARGO_BIN_EXE_bitcoin2050d"))
        .arg(&directory.path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let _program = Program(process);
    let deadline = Instant::now() + PATIENCE;
    loop {
        // It is not there until the program has begun.
        let said = fs::read_to_string(&log).unwrap_or_default();
        if said.contains(SHARED) || Instant::now() > deadline {
            return said;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn breaking_a_node_that_nobody_can_call_says_so_and_what_it_needs() {
    let said = said_with_few_files("few-files", "-maxconnections=200");

    assert!(said.contains(REDUCED), "{said}");
    assert!(said.contains(NOBODY_ENTERS), "{said}");
    assert!(said.contains("LimitNOFILE"), "{said}");
}

/// Who asked for no more than the calls it makes itself lost nothing.
#[test]
fn neutral_a_node_that_wanted_no_caller_is_told_nothing_of_them() {
    let said = said_with_few_files("few-files-alone", "-maxconnections=11");

    assert!(!said.contains(NOBODY_ENTERS), "{said}");
}
