//! The file of the addresses that answered the node, on a real daemon: it goes from one run to the next, and nothing in it
//! keeps a node from starting.

#![allow(
    clippy::unwrap_used,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use std::path::PathBuf;

use daemon::Daemon;
use serde_json::json;

const ALONE: [&str; 1] = ["-connect=0"];

fn reached_file(daemon: &Daemon) -> PathBuf {
    daemon.directory.join("regtest").join("reached.tsv")
}

/// A node that calls nobody has nothing to add: what the runs before learnt stays as it is.
#[test]
fn neutral_what_an_earlier_run_learnt_is_kept_as_it_is() {
    let learnt = "# written by hand\n8.8.4.4:8333\t1800000000\t1800003600\t3\n";
    let mut daemon = Daemon::start_with("reached-kept", &ALONE);
    let file = reached_file(&daemon);
    assert!(!file.exists());

    daemon.restart_after(&ALONE, || std::fs::write(&file, learnt).unwrap());
    daemon.restart(&ALONE);

    assert_eq!(std::fs::read_to_string(&file).unwrap(), learnt);
}

#[test]
fn breaking_a_file_that_does_not_read_does_not_stop_the_node() {
    let mut daemon = Daemon::start_with("reached-damaged", &ALONE);
    let file = reached_file(&daemon);

    daemon.restart_after(&ALONE, || {
        std::fs::write(&file, [0xff_u8, 0, b'\n', 7]).unwrap();
    });

    assert_eq!(daemon.expect("getblockcount", &json!([])), 0);
    assert!(daemon.log().contains("lines of"));
}
