//! The coins or the blocks of a node are behind a link to another disk, which is not there at one start.

#![cfg(unix)]
#![allow(
    clippy::unwrap_used,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use daemon::{Daemon, Network, refusal_to_start};
use serde_json::json;

const ANYBODY: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
const ALONE: [&str; 3] = ["-connect=0", "-utxo-state=disk", "-txindex=1"];

/// Taken for lost, they would be made again on the disk of the link, or the chain would start again from its first block.
#[test]
fn breaking_a_disk_behind_a_link_that_is_not_there_is_waited_for() {
    let mut node = Daemon::start_with("link-to-nowhere", &ALONE);
    node.expect("generatetoaddress", &json!([10, ANYBODY]));
    let directory = node.directory.clone();
    node.leave();
    let (disk, unplugged) = (directory.join("disk"), directory.join("unplugged"));

    for name in ["chainstate", "blocks", "indexes", "."] {
        let folder = match name {
            "." => directory.join("regtest"),
            _ => directory.join("regtest").join(name),
        };
        std::fs::rename(&folder, &unplugged).unwrap();
        std::os::unix::fs::symlink(&disk, &folder).unwrap();

        let refusal = refusal_to_start(Network::Regtest, &directory, &ALONE);
        assert!(refusal.contains("is a link, and what it leads to is not there"));
        assert!(refusal.contains(folder.to_str().unwrap()), "{refusal}");
        assert!(refusal.contains("remove the link"), "{refusal}");

        std::fs::rename(&unplugged, &disk).unwrap();
        let mut plugged = Daemon::start_in(&directory, &ALONE);
        assert_eq!(plugged.expect("getblockcount", &json!([])), json!(10));
        plugged.leave();
        std::fs::remove_file(&folder).unwrap();
        std::fs::rename(&disk, &folder).unwrap();
    }
}

/// With its coins in memory for once, the node would go back to its first block all the same, and the link says where the good ones are.
#[test]
fn derived_the_other_form_of_the_coins_waits_for_the_disk_too() {
    let mut node = Daemon::start_with("link-to-nowhere-in-memory", &ALONE);
    node.expect("generatetoaddress", &json!([3, ANYBODY]));
    let directory = node.directory.clone();
    node.leave();
    let (folder, unplugged) = (
        directory.join("regtest/chainstate"),
        directory.join("unplugged"),
    );
    std::fs::rename(&folder, &unplugged).unwrap();
    std::os::unix::fs::symlink(directory.join("disk"), &folder).unwrap();

    let refusal = refusal_to_start(
        Network::Regtest,
        &directory,
        &["-connect=0", "-utxo-state=memory"],
    );

    assert!(refusal.contains("chainstate is a link"), "{refusal}");
}
