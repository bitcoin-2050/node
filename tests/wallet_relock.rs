//! The daemon closes a wallet when the time given with its passphrase is up, though nobody calls it.

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use std::path::Path;
use std::time::{Duration, Instant};

use daemon::Daemon;
use serde_json::json;

/// The line of the log that says it.
const LOCKED_AGAIN: &str = "Locked again: the time given with the passphrase is up";
const LOG_PATIENCE: Duration = Duration::from_secs(30);

fn daemon_with_an_encrypted_wallet(name: &str) -> Daemon {
    let mut daemon = Daemon::start(name);
    daemon.expect("createwallet", &json!(["w", false, false, "secret"]));
    daemon
}

fn is_locked_again(directory: &Path) -> bool {
    let log = std::fs::read_to_string(directory.join("regtest/debug.log")).unwrap();
    log.contains(LOCKED_AGAIN)
}

#[test]
fn passing_the_daemon_closes_a_wallet_by_itself() {
    let mut daemon = daemon_with_an_encrypted_wallet("relock");
    daemon.expect("walletpassphrase", &json!(["secret", 1]));

    let started = Instant::now();
    while !is_locked_again(&daemon.directory) {
        assert!(started.elapsed() < LOG_PATIENCE, "the wallet stays open");
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn neutral_the_daemon_leaves_a_wallet_open_for_its_time() {
    let mut daemon = daemon_with_an_encrypted_wallet("stay");
    daemon.expect("walletpassphrase", &json!(["secret", 600]));

    std::thread::sleep(Duration::from_secs(3));

    assert!(!is_locked_again(&daemon.directory));
    daemon.expect("listdescriptors", &json!([true]));
}
