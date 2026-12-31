//! The file of a wallet renamed or removed while the node has it open: what the wallet writes next goes where nobody will find it.

#![cfg(unix)]
#![allow(
    clippy::unwrap_used,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use std::path::Path;

use daemon::Daemon;
use serde_json::json;

const ALONE: [&str; 1] = ["-connect=0"];
/// What the node writes in its log.
const TOLD: &str = "renamed or removed while the wallet is open";

/// The log of a node whose wallet gave an address after `act` was done to the folder of its wallets.
fn log_after(name: &str, act: impl FnOnce(&Path)) -> String {
    let mut node = Daemon::start_with(name, &ALONE);
    node.expect("createwallet", &json!(["savings"]));
    node.expect("getnewaddress", &json!([]));
    act(&node.directory.join("regtest/wallets"));
    node.expect("getnewaddress", &json!([]));
    node.log()
}

#[test]
fn breaking_a_wallet_whose_file_went_away_says_it() {
    let renamed = log_after("wallet-folder-renamed", |wallets| {
        std::fs::rename(wallets.join("savings"), wallets.join("elsewhere")).unwrap();
    });
    let removed = log_after("wallet-file-removed", |wallets| {
        std::fs::remove_file(wallets.join("savings/wallet.dat")).unwrap();
    });
    let replaced = log_after("wallet-file-replaced", |wallets| {
        let file = wallets.join("savings/wallet.dat");
        let copy = wallets.join("copy.dat");
        std::fs::copy(&file, &copy).unwrap();
        std::fs::rename(copy, file).unwrap();
    });

    for log in [renamed, removed, replaced] {
        assert_eq!(log.matches(TOLD).count(), 1, "{log}");
    }
}

#[test]
fn neutral_a_wallet_whose_file_stays_says_nothing_of_it() {
    let log = log_after("wallet-file-stays", |_wallets| {});

    assert!(!log.contains(TOLD), "{log}");
}

/// Its file removed, the wallet gives an address that no file has once the node stops: the copy that the log asks for has it.
#[test]
fn derived_the_copy_that_the_log_asks_for_has_every_address() {
    let mut node = Daemon::start_with("wallet-saved-in-time", &ALONE);
    node.expect("createwallet", &json!(["savings"]));
    let file = node.directory.join("regtest/wallets/savings/wallet.dat");
    std::fs::remove_file(file).unwrap();
    let address = node.expect("getnewaddress", &json!(["after the loss"]));
    assert!(node.log().contains("Save it with backupwallet"));

    let copy = node.directory.join("saved.dat");
    node.expect("backupwallet", &json!([copy]));
    node.expect("unloadwallet", &json!(["savings"]));
    node.expect("restorewallet", &json!(["back", copy]));

    let known = node.expect("getaddressinfo", &json!([address]));
    assert_eq!(known["ismine"], json!(true));
    assert_eq!(known["labels"], json!(["after the loss"]));
}
