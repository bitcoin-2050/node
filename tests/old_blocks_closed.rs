//! The folder of the old blocks brought back cannot be read. Nothing that the node needs is there: it goes on, and says it.

#![cfg(unix)]
#![allow(
    clippy::unwrap_used,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;

use daemon::Daemon;
use serde_json::json;

const ALONE: [&str; 1] = ["-connect=0"];

#[test]
fn breaking_a_folder_of_old_blocks_that_is_closed_does_not_keep_the_node_from_starting() {
    let mut node = Daemon::start_with("closed-folder", &ALONE);
    let folder = node.directory.join("regtest/old-blocks");

    node.restart_after(&ALONE, || {
        fs::create_dir_all(&folder).unwrap();
        fs::set_permissions(&folder, Permissions::from_mode(0o000)).unwrap();
    });

    fs::set_permissions(&folder, Permissions::from_mode(0o700)).unwrap();
    assert_eq!(node.expect("getblockcount", &json!([])), json!(0));
    let log = node.log();
    let said: Vec<&str> = log
        .lines()
        .filter(|line| line.contains("old-blocks"))
        .collect();
    assert_eq!(said.len(), 1, "{log}");
    assert!(said[0].contains("[warning]"), "{}", said[0]);
}
