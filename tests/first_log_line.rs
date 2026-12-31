//! The first line the node writes, on its standard output and in its log: who wrote it, and where
//! to find it.

#[path = "../src/test_folders.rs"]
mod test_folders;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bitcoin2050::tools::version::AUTHOR_LINE;

/// A data directory of its own for one test, removed at the end.
struct DataDirectory(PathBuf);

impl DataDirectory {
    fn new(name: &str) -> DataDirectory {
        let path =
            test_folders::own_folder().join(format!("first-line-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&path).unwrap();
        DataDirectory(path)
    }
}

impl Drop for DataDirectory {
    fn drop(&mut self) {
        let _removed = std::fs::remove_dir_all(&self.0).is_ok();
    }
}

/// The daemon started in `directory` on a command line it refuses once its log is open: it stops by
/// itself, without any peer.
fn start_and_stop(directory: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_bitcoin2050d"))
        .arg("-natpmp=0")
        .arg("-regtest")
        .arg(format!("-datadir={}", directory.display()))
        .args(["--tip-height", "5", "-listenonion=0"])
        .output()
        .unwrap()
}

#[test]
fn passing_the_first_line_says_who_wrote_the_node() {
    let directory = DataDirectory::new("standard-output");

    let output = start_and_stop(&directory.0);

    let text = String::from_utf8(output.stdout).unwrap();
    let first_line = text.lines().next().unwrap_or_default();
    assert!(first_line.ends_with(AUTHOR_LINE), "{text}");
}

/// The log file opens on it too, once, and its own first line follows.
#[test]
fn derived_the_log_file_opens_on_the_same_line() {
    let directory = DataDirectory::new("log-file");

    start_and_stop(&directory.0);

    let log = std::fs::read_to_string(directory.0.join("regtest/debug.log")).unwrap();
    let mut lines = log.lines();
    assert!(
        lines.next().unwrap_or_default().ends_with(AUTHOR_LINE),
        "{log}"
    );
    assert!(
        lines.next().unwrap_or_default().contains("version"),
        "{log}"
    );
    assert_eq!(log.matches(AUTHOR_LINE).count(), 1);
}

/// What scripts read stays as it was: `-version` opens on the version.
#[test]
fn neutral_the_version_a_script_reads_does_not_change() {
    let output = Command::new(env!("CARGO_BIN_EXE_bitcoin2050d"))
        .arg("-natpmp=0")
        .arg("-version")
        .output()
        .unwrap();

    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.starts_with("Bitcoin 2050 daemon version v"), "{text}");
}
