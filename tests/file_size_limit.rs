//! The program under the limits of the system: what a write past the largest file does (`ulimit -f`), and what is left of
//! the memory of a program that falls (`ulimit -c`).

#![cfg(unix)]
#![allow(
    clippy::unwrap_used,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

mod support;

use std::io::Read;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use support::TestDirectory;
use support::local_ports::unused_local_port;

/// A limit under the first file that the node makes room for: in blocks of 512 bytes, 1 MiB.
const FILE_SIZE_LIMIT_BLOCKS: u32 = 2_048;
/// A limit that no file of a node without a block comes near: in blocks of 512 bytes, 1 GiB.
const ROOMY_FILE_SIZE_LIMIT_BLOCKS: u32 = 2_097_152;
/// How long the program is given to leave.
const END_PATIENCE: Duration = Duration::from_secs(120);

/// What the system lets a file of the program grow to.
#[derive(Clone, Copy)]
enum FileSizeLimit {
    /// The limit of whoever plays the tests.
    Inherited,
    /// `ulimit -f`, in blocks of 512 bytes.
    Blocks(u32),
}

impl FileSizeLimit {
    /// The words of the shell that set it, before the program takes the place of the shell.
    fn shell_words(self) -> String {
        match self {
            FileSizeLimit::Inherited => String::new(),
            FileSizeLimit::Blocks(blocks) => format!("ulimit -f {blocks} && "),
        }
    }
}

/// The program started under `limit` with `options`: on regtest, alone, its data in `directory`.
fn start_under(limit: FileSizeLimit, directory: &Path, options: &[String]) -> Child {
    let script = format!(
        "{}exec \"$0\" -regtest -datadir=\"$1\" -listen=0 -connect=0 -listenonion=0 \"$2\"",
        limit.shell_words()
    );
    Command::new("sh")
        .arg("-c")
        .arg(script)
        .arg(env!("CARGO_BIN_EXE_bitcoin2050d"))
        .arg(directory)
        .args(options)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

/// How the program ended under a limit of `limit_blocks` on its files, and what it said on the standard error: on
/// regtest, alone, its data in `directory`.
fn end_under_a_file_size_limit(directory: &Path, limit_blocks: u32) -> (ExitStatus, String) {
    let without_commands = ["-server=0".to_owned()];
    let process = start_under(
        FileSizeLimit::Blocks(limit_blocks),
        directory,
        &without_commands,
    );
    end_of(process)
}

/// Asks the program that serves `rpc_port` on the data of `directory` to stop, as soon as it answers.
fn ask_to_stop(directory: &Path, rpc_port: u16) {
    let asked = Command::new(env!("CARGO_BIN_EXE_bitcoin2050-cli"))
        .arg("-regtest")
        .arg(format!("-datadir={}", directory.display()))
        .arg(format!("-rpcport={rpc_port}"))
        .arg("-rpcwait")
        .arg(format!("-rpcwaittimeout={}", END_PATIENCE.as_secs()))
        .arg("stop")
        .output()
        .unwrap();
    let answer = String::from_utf8_lossy(&asked.stderr);
    assert!(
        asked.status.success(),
        "the program was not asked to stop: {answer}"
    );
}

/// How the program ended once asked to stop, started under `limit` on the data in `directory`, and what it said on the
/// standard error.
fn end_once_asked_to_stop(limit: FileSizeLimit, directory: &Path) -> (ExitStatus, String) {
    let rpc_port = unused_local_port();
    let with_commands = [format!("-rpcport={rpc_port}")];
    let process = start_under(limit, directory, &with_commands);
    ask_to_stop(directory, rpc_port);
    end_of(process)
}

/// How `process` ended, and what it said on the standard error.
fn end_of(mut process: Child) -> (ExitStatus, String) {
    let deadline = Instant::now() + END_PATIENCE;
    let status = loop {
        if let Some(status) = process.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= deadline {
            process.kill().unwrap();
            panic!("the program went on, past the time that it is given to leave");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let mut said = String::new();
    process
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut said)
        .unwrap();
    (status, said)
}

/// The first file too large for the limit does not end the program by a signal, without a word: the program leaves by
/// itself, and says which write failed and why.
#[test]
fn breaking_a_file_past_the_size_limit_is_said_and_ends_no_program_by_a_signal() {
    let directory = TestDirectory::new("file-size-limit");

    let (status, said) = end_under_a_file_size_limit(&directory.path, FILE_SIZE_LIMIT_BLOCKS);

    assert_eq!(status.signal(), None, "ended by a signal");
    assert_eq!(status.code(), Some(1));
    let file = directory.path.join("regtest/blocks/blocks-00000.dat");
    let expected = format!(
        "Error: initial sync: storage: cannot grow {}: file too large",
        file.display()
    );
    assert_eq!(said.trim_end(), expected);
}

/// Under a limit that its files stay far from, no write is refused: the program runs, and leaves well when asked to.
#[test]
fn passing_under_a_limit_that_its_files_stay_under_the_program_runs_and_leaves_well() {
    let directory = TestDirectory::new("file-size-roomy");
    let roomy = FileSizeLimit::Blocks(ROOMY_FILE_SIZE_LIMIT_BLOCKS);

    let (status, said) = end_once_asked_to_stop(roomy, &directory.path);

    assert_eq!(status.code(), Some(0), "{said}");
}

/// The limit away, nothing changes: the program runs, and leaves when it is asked to, by no signal.
#[test]
fn neutral_without_a_limit_the_program_runs_and_leaves_as_before() {
    let directory = TestDirectory::new("file-size-none");

    let (status, said) = end_once_asked_to_stop(FileSizeLimit::Inherited, &directory.path);

    assert_eq!(status.signal(), None, "{said}");
    assert_eq!(status.code(), Some(0), "{said}");
}

/// The other way: the data that a start refused under the limit left open again once the limit is away.
#[test]
fn inverse_after_a_start_refused_under_the_limit_the_same_data_open_without_it() {
    let directory = TestDirectory::new("file-size-then-none");
    let (refused, _refusal) = end_under_a_file_size_limit(&directory.path, FILE_SIZE_LIMIT_BLOCKS);

    let (status, said) = end_once_asked_to_stop(FileSizeLimit::Inherited, &directory.path);

    assert_eq!(refused.code(), Some(1));
    assert_eq!(status.code(), Some(0), "{said}");
}

/// The refusal is said the same way each time: what the first start left does not change what the second one says.
#[test]
fn derived_a_second_start_under_the_limit_is_refused_with_the_same_words() {
    let directory = TestDirectory::new("file-size-twice");

    let (first_status, first_said) =
        end_under_a_file_size_limit(&directory.path, FILE_SIZE_LIMIT_BLOCKS);
    let (second_status, second_said) =
        end_under_a_file_size_limit(&directory.path, FILE_SIZE_LIMIT_BLOCKS);

    assert_eq!(first_status.code(), Some(1), "{first_said}");
    assert_eq!(second_status, first_status);
    assert_eq!(second_said, first_said);
}

/// The line of `/proc/<number>/limits` on the image of the memory that a fall leaves.
#[cfg(target_os = "linux")]
const IMAGE_LIMIT_NAME: &str = "Max core file size";

/// The limit in force on the image of the memory of the process `number`, as Linux writes it.
#[cfg(target_os = "linux")]
fn image_limit_of(number: u32) -> String {
    let limits = std::fs::read_to_string(format!("/proc/{number}/limits")).unwrap();
    let line = limits
        .lines()
        .find_map(|line| line.strip_prefix(IMAGE_LIMIT_NAME));
    line.unwrap().split_whitespace().next().unwrap().to_owned()
}

/// A system that writes the memory of a program that falls, as several do for every program: ours, which may hold the key
/// of an open wallet, is left out.
#[cfg(target_os = "linux")]
#[test]
fn breaking_where_images_of_the_memory_are_wanted_the_program_leaves_none() {
    let directory = TestDirectory::new("no-image");
    let rpc_port = unused_local_port();
    let script = "ulimit -S -c \"$(ulimit -H -c)\" && exec \"$0\" -regtest -datadir=\"$1\" -listen=0 -connect=0 -listenonion=0 \"$2\"";
    let process = Command::new("sh")
        .arg("-c")
        .arg(script)
        .arg(env!("CARGO_BIN_EXE_bitcoin2050d"))
        .arg(&directory.path)
        .arg(format!("-rpcport={rpc_port}"))
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // It answers: its start is over.
    let asked = Command::new(env!("CARGO_BIN_EXE_bitcoin2050-cli"))
        .arg("-regtest")
        .arg(format!("-datadir={}", directory.path.display()))
        .arg(format!("-rpcport={rpc_port}"))
        .arg("-rpcwait")
        .arg("uptime")
        .output()
        .unwrap();

    let limit = image_limit_of(process.id());

    ask_to_stop(&directory.path, rpc_port);
    let (status, said) = end_of(process);
    assert!(asked.status.success());
    assert_eq!(limit, "0");
    assert_eq!(status.code(), Some(0), "{said}");
}
