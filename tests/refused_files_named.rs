//! What a node says when it cannot start on its files: which one, and first what costs nothing to try.

#![allow(
    clippy::unwrap_used,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use daemon::{Daemon, Network, refusal_to_go_on};
use serde_json::json;

const ANYBODY: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";

/// A start under another account leaves files that the node may not read: its owner has to know which.
#[cfg(unix)]
#[test]
fn breaking_a_file_that_may_not_be_read_is_named() {
    use std::fs::{Permissions, set_permissions};
    use std::os::unix::fs::PermissionsExt;

    const EVERY_INDEX: [&str; 4] = [
        "-connect=0",
        "-utxo-state=disk",
        "-blockfilterindex=1",
        "-coinstatsindex=1",
    ];
    let mut node = Daemon::start_with("file-not-read", &EVERY_INDEX);
    node.expect("generatetoaddress", &json!([10, ANYBODY]));
    node.expect(
        "createwallet",
        &json!(["savings", false, false, "", false, true, true]),
    );
    let directory = node.directory.clone();
    node.leave();

    for name in [
        "chainstate",
        "chainstate.chain",
        "indexes/blockfilter/basic/filters.dat",
        "indexes/coinstats/best.dat",
        "indexes/coinstats/heights.dat",
        "wallets/savings/wallet.dat",
    ] {
        let file = directory.join("regtest").join(name);
        let permissions = std::fs::metadata(&file).unwrap().permissions();
        set_permissions(&file, Permissions::from_mode(0o000)).unwrap();

        let refusal = refusal_to_go_on(Network::Regtest, &directory, &EVERY_INDEX);

        set_permissions(&file, permissions).unwrap();
        assert!(refusal.contains(name), "{name}: {refusal}");
    }
}

/// The list of the places of the blocks does not read: its owner is told what it is, and what to remove, wallets apart.
#[test]
fn breaking_a_damaged_list_of_the_blocks_says_what_to_do() {
    const COINS_ON_THE_DISK: [&str; 2] = ["-connect=0", "-utxo-state=disk"];
    let mut node = Daemon::start_with("list-of-the-blocks", &COINS_ON_THE_DISK);
    node.expect("generatetoaddress", &json!([10, ANYBODY]));
    let directory = node.directory.clone();
    node.leave();
    let list = directory.join("regtest/blocks/block-index.log");
    let mut bytes = std::fs::read(&list).unwrap();
    *bytes.first_mut().unwrap() ^= 1;
    std::fs::write(&list, bytes).unwrap();

    let refusal = refusal_to_go_on(Network::Regtest, &directory, &COINS_ON_THE_DISK);

    let told = "block-index.log tells where each block is. If it is a copy made while its node ran, stop that node and copy its directory again. Otherwise start once with -reindex: the node finds its blocks again in their files, validates them all, and asks its peers only for those that no longer read.";
    assert!(refusal.contains("damaged at offset 0"), "{refusal}");
    assert!(refusal.contains(told), "{refusal}");
    for folder in ["blocks", "chainstate"] {
        std::fs::remove_dir_all(directory.join("regtest").join(folder)).unwrap();
    }
    let mut from_nothing = Daemon::start_in(&directory, &COINS_ON_THE_DISK);
    assert_eq!(from_nothing.expect("getblockcount", &json!([])), 0);
}

/// The list of the places of the blocks is gone, and the blocks are there: nothing has to be downloaded again.
#[test]
fn breaking_a_lost_list_of_the_blocks_says_how_it_comes_back() {
    const EVERY_BLOCK: [&str; 3] = ["-connect=0", "-prune=0", "-utxo-state=disk"];
    let mut node = Daemon::start_with("list-of-the-blocks-lost", &EVERY_BLOCK);
    node.expect("generatetoaddress", &json!([10, ANYBODY]));
    let directory = node.directory.clone();
    node.leave();
    std::fs::remove_file(directory.join("regtest/blocks/block-index.log")).unwrap();

    let refusal = refusal_to_go_on(Network::Regtest, &directory, &EVERY_BLOCK);

    let told = "block-index.log tells where each block is, and this one is not in it";
    assert!(refusal.contains(told), "{refusal}");
    assert!(
        refusal.contains("start once with -reindex") && !refusal.contains("remove"),
        "{refusal}"
    );
    let with_a_new_list = [&EVERY_BLOCK[..], &["-reindex"]].concat();
    let mut again = Daemon::start_in(&directory, &with_a_new_list);
    let reached = again.expect("waitforblockheight", &json!([10, 60_000]));
    assert_eq!(reached["height"], 10);
}

/// The blocks are on another disk, which is not there: nothing is damaged, and to remove the coins would cost hours.
#[test]
fn breaking_the_disk_of_the_blocks_not_plugged_in_is_told_before_any_damage() {
    let disk = daemon::fresh_directory("disk-of-the-blocks");
    std::fs::create_dir_all(&disk).unwrap();
    let blocks_directory = format!("-blocksdir={}", disk.display());
    let options = ["-connect=0", "-utxo-state=disk", blocks_directory.as_str()];
    let mut node = Daemon::start_with("blocks-elsewhere", &options);
    node.expect("generatetoaddress", &json!([10, ANYBODY]));
    let directory = node.directory.clone();
    node.leave();
    let unplugged = disk.with_extension("unplugged");
    std::fs::rename(disk.join("regtest"), &unplugged).unwrap();

    let refusal = refusal_to_go_on(Network::Regtest, &directory, &options);

    assert!(
        refusal.contains("holds no block") && !refusal.contains("remove the"),
        "{refusal}"
    );
    std::fs::remove_dir_all(disk.join("regtest")).unwrap();
    std::fs::rename(&unplugged, disk.join("regtest")).unwrap();
    let mut plugged = Daemon::start_in(&directory, &options);
    assert_eq!(plugged.expect("getblockcount", &json!([])), 10);
}
