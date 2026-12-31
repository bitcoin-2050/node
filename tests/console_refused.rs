//! The program whose standard outputs take no more: a pipe that nobody reads any more, as behind `| head`, or a full disk. Its lines
//! are lost there, and nothing else is.

#![allow(
    clippy::unwrap_used,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

mod support;

use std::path::Path;
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::time::{Duration, Instant};

use support::TestDirectory;
use support::local_ports::unused_local_port;

/// How long the program is given to answer, and to leave.
const PATIENCE: Duration = Duration::from_secs(120);
/// The last line that the program logs before it ends.
const LAST_LINE: &str = "final state: ";

/// The program on regtest, alone, its data in a directory of the test and its outputs in the hands of the test.
struct Node {
    process: Child,
    directory: TestDirectory,
    rpc_port: u16,
}

impl Node {
    /// Started, and answering.
    fn start(name: &str) -> Node {
        let directory = TestDirectory::new(name);
        let rpc_port = unused_local_port();
        let process = Command::new(env!("CARGO_BIN_EXE_bitcoin2050d"))
            .arg("-regtest")
            .arg(format!("-datadir={}", directory.path.display()))
            .arg(format!("-rpcport={rpc_port}"))
            .args(["-listen=0", "-connect=0", "-listenonion=0"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let node = Node {
            process,
            directory,
            rpc_port,
        };
        node.ask("getblockcount");
        node
    }

    fn ask(&self, command: &str) -> Output {
        let asked = Command::new(env!("CARGO_BIN_EXE_bitcoin2050-cli"))
            .arg("-regtest")
            .arg(format!("-datadir={}", self.directory.path.display()))
            .arg(format!("-rpcport={}", self.rpc_port))
            .arg("-rpcwait")
            .arg(format!("-rpcwaittimeout={}", PATIENCE.as_secs()))
            .arg(command)
            .output()
            .unwrap();
        assert!(asked.status.success(), "{command}: {asked:?}");
        asked
    }

    /// Nobody reads the outputs any more: each write to them fails.
    fn close_its_outputs(&mut self) {
        drop(self.process.stdout.take());
        drop(self.process.stderr.take());
    }

    /// Asks the program to stop: how it ended, and its log.
    fn end(mut self) -> (ExitStatus, String) {
        self.ask("stop");
        let deadline = Instant::now() + PATIENCE;
        loop {
            if let Some(status) = self.process.try_wait().unwrap() {
                return (status, log_in(&self.directory.path));
            }
            assert!(Instant::now() < deadline, "the program did not leave");
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        // Once it has ended by itself there is nothing left to end.
        if matches!(self.process.try_wait(), Ok(None)) {
            self.process.kill().ok();
            self.process.wait().ok();
        }
    }
}

fn log_in(directory: &Path) -> String {
    std::fs::read_to_string(directory.join("regtest/debug.log")).unwrap()
}

/// The log goes on in its file to the last line, and the program leaves well.
#[test]
fn breaking_outputs_that_nobody_reads_cost_neither_the_log_nor_the_node() {
    let mut node = Node::start("console-closed");
    node.close_its_outputs();

    let blocks = node.ask("getblockcount");
    let (status, log) = node.end();

    assert_eq!(blocks.stdout, b"0\n");
    assert_eq!(status.code(), Some(0));
    assert!(log.contains(LAST_LINE), "{log}");
}

/// Outputs that are read get the same lines as the file.
#[test]
fn neutral_outputs_that_are_read_change_nothing() {
    let mut node = Node::start("console-read");
    let mut output = node.process.stdout.take().unwrap();
    let reading = std::thread::spawn(move || std::io::read_to_string(&mut output).unwrap());

    let (status, log) = node.end();

    assert_eq!(status.code(), Some(0));
    assert!(log.contains(LAST_LINE), "{log}");
    assert!(reading.join().unwrap().contains(LAST_LINE));
}
