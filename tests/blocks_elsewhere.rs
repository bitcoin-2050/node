//! The blocks on another disk than the rest: `-blocksdir`.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use daemon::{Daemon, fresh_directory, local_ports::unused_local_port};
use serde_json::json;

const FOREIGN_ADDRESS: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";

/// A directory for the blocks, and the option that names it.
fn other_disk(name: &str) -> (PathBuf, String) {
    let directory = fresh_directory(name);
    fs::create_dir_all(&directory).unwrap();
    let option = format!("-blocksdir={}", directory.display());
    (directory, option)
}

fn block_files_in(directory: &Path) -> usize {
    let Ok(entries) = fs::read_dir(directory.join("regtest/blocks")) else {
        return 0;
    };
    let names = entries.map(|entry| entry.unwrap().file_name());
    names
        .filter(|name| name.to_string_lossy().starts_with("blocks-"))
        .count()
}

/// The node started with `options` on `directory` says why it does not start.
fn refusal(directory: &Path, options: &[&str]) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_bitcoin2050d"))
        .args(["-regtest", "-connect=0", "-listen=0"])
        .arg(format!("-rpcport={}", unused_local_port()))
        .arg(format!("-datadir={}", directory.display()))
        .args(options)
        .output()
        .unwrap();
    assert!(!output.status.success());
    String::from_utf8(output.stderr).unwrap()
}

#[test]
fn passing_the_blocks_go_where_the_option_says() {
    let (disk, option) = other_disk("elsewhere-disk");
    let options = ["-connect=0", option.as_str()];
    let mut daemon = Daemon::start_with("elsewhere", &options);
    let blocks = daemon.expect("generatetoaddress", &json!([3, FOREIGN_ADDRESS]));

    assert_eq!(block_files_in(&disk), 1);
    assert_eq!(block_files_in(&daemon.directory), 0);

    daemon.restart(&options);
    assert_eq!(daemon.expect("getblockcount", &json!([])), json!(3));
    let read_back = daemon.expect("getblock", &json!([blocks[0]]));
    assert_eq!(read_back["height"], json!(1));
    fs::remove_dir_all(&disk).unwrap();
}

/// A disk that is not there is perhaps not mounted: the node does not begin again in its place.
#[test]
fn breaking_a_directory_that_is_not_there_is_refused() {
    let directory = fresh_directory("elsewhere-absent");
    fs::create_dir_all(&directory).unwrap();
    let absent = directory.join("no/such/disk");

    let said = refusal(&directory, &[&format!("-blocksdir={}", absent.display())]);

    let expected = format!(
        "Specified blocks directory \"{}\" does not exist.",
        absent.display()
    );
    assert!(said.contains(&expected), "{said}");
    assert!(!absent.exists());
    fs::remove_dir_all(&directory).unwrap();
}

#[test]
fn neutral_without_the_option_the_blocks_are_beside_the_rest() {
    let mut daemon = Daemon::start("elsewhere-usual");
    daemon.expect("generatetoaddress", &json!([1, FOREIGN_ADDRESS]));

    assert_eq!(block_files_in(&daemon.directory), 1);
}

/// Two nodes, each with its data, cannot write their blocks in the same place.
#[test]
fn inverse_the_blocks_of_a_node_that_runs_are_nobody_elses() {
    let (disk, option) = other_disk("elsewhere-shared");
    let _first = Daemon::start_with("elsewhere-first", &["-connect=0", &option]);
    let second = fresh_directory("elsewhere-second");
    fs::create_dir_all(&second).unwrap();

    let said = refusal(&second, &[&option]);

    assert!(said.contains("Cannot obtain a lock on directory"), "{said}");
    fs::remove_dir_all(&second).unwrap();
    fs::remove_dir_all(&disk).ok();
}

/// Each network has its folder there, as in the data directory.
#[test]
fn derived_the_main_file_of_the_settings_names_it_too() {
    let (disk, _) = other_disk("elsewhere-settings");
    let directory = fresh_directory("elsewhere-by-file");
    fs::create_dir_all(&directory).unwrap();
    let line = format!("blocksdir={}\n", disk.display());
    fs::write(directory.join("bitcoin.conf"), line).unwrap();
    let mut daemon = Daemon::start_in(&directory, &["-connect=0"]);
    daemon.expect("generatetoaddress", &json!([1, FOREIGN_ADDRESS]));

    assert_eq!(block_files_in(&disk), 1);
    fs::remove_dir_all(&disk).unwrap();
}
