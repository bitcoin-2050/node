//! A wallet made again from its backup: the same keys, coins and labels, and never in the place of another.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use std::path::PathBuf;

use daemon::Daemon;
use serde_json::{Value, json};

const FOREIGN_ADDRESS: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
const ARGUMENTS: [&str; 2] = ["-connect=0", "-fallbackfee=0.0001"];
const ALREADY_EXISTS: i64 = -36;
const INVALID_PARAMETER: i64 = -8;
const NOT_FOUND: i64 = -18;

/// A daemon with the wallet `savings`, and its backup beside it.
fn owner(name: &str) -> (Daemon, PathBuf) {
    let mut daemon = Daemon::start_with(name, &ARGUMENTS);
    daemon.expect("createwallet", &json!(["savings"]));
    let address = daemon.expect("getnewaddress", &json!(["salary"]));
    daemon.expect("generatetoaddress", &json!([101, address]));
    let backup = daemon.directory.join("savings.bak");
    daemon.expect("backupwallet", &json!([backup]));
    (daemon, backup)
}

fn wallets_of(daemon: &Daemon) -> PathBuf {
    daemon.directory.join("regtest").join("wallets")
}

/// The computer is lost, the backup is not: what the wallet received since is found in the blocks.
#[test]
fn passing_a_backup_gives_the_wallet_back_with_what_it_received_since() {
    let (mut daemon, backup) = owner("restore");
    let later = daemon.expect("getnewaddress", &json!([]));
    daemon.expect("generatetoaddress", &json!([1, later]));
    let balances = daemon.expect("getbalances", &json!([]));
    daemon.expect("unloadwallet", &json!(["savings"]));

    let restored = daemon.expect("restorewallet", &json!(["again", backup]));

    assert_eq!(restored, json!({"name": "again"}));
    assert_eq!(daemon.expect("getbalances", &json!([])), balances);
    // The address given after the backup is one of its next ones: it is known once paid.
    assert_eq!(
        daemon.expect("listlabels", &json!([])),
        json!(["", "salary"])
    );
    daemon.expect("sendtoaddress", &json!([FOREIGN_ADDRESS, 1]));
}

/// A payment to an address given since the copy waits in the mempool: the wallet does not give that address again as a new one.
#[test]
fn breaking_the_first_address_of_a_restored_wallet_is_not_one_already_paid() {
    let (mut daemon, backup) = owner("restore-mempool");
    let later = daemon.expect("getnewaddress", &json!([]));
    daemon.expect("sendtoaddress", &json!([later, 1]));
    daemon.expect("unloadwallet", &json!(["savings"]));

    daemon.expect("restorewallet", &json!(["again", backup]));

    assert_ne!(daemon.expect("getnewaddress", &json!([])), later);
}

#[test]
fn breaking_a_restoration_never_takes_the_place_of_a_wallet() {
    let (mut daemon, backup) = owner("restore-refused");
    let wallets = wallets_of(&daemon);
    let savings = wallets.join("savings").join("wallet.dat");
    daemon.expect("unloadwallet", &json!(["savings"]));
    let before = std::fs::read(&savings).unwrap();
    std::fs::write(wallets.join("a-file"), b"notes").unwrap();
    let junk = daemon.directory.join("junk");
    std::fs::write(&junk, b"not a wallet").unwrap();
    let shown = |name: &str| wallets.join(name).display().to_string();

    for (name, file, code, message) in [
        (
            "savings",
            &backup,
            ALREADY_EXISTS,
            format!(
                "Failed to restore wallet. Database file exists in '{}'.",
                savings.display()
            ),
        ),
        (
            "a-file",
            &backup,
            ALREADY_EXISTS,
            format!(
                "Failed to restore wallet. Database file exists '{}'.",
                shown("a-file")
            ),
        ),
        (
            "",
            &backup,
            INVALID_PARAMETER,
            "Wallet name cannot be empty".to_owned(),
        ),
        (
            "new",
            &daemon.directory.join("nowhere"),
            INVALID_PARAMETER,
            "Backup file does not exist".to_owned(),
        ),
        (
            "new",
            &junk,
            NOT_FOUND,
            format!(
                "Wallet file verification failed. Failed to load database path '{}'. Data is not in recognized format.",
                shown("new")
            ),
        ),
    ] {
        daemon.assert_refused("restorewallet", &json!([name, file]), code, &message);
    }

    assert!(
        std::fs::read(&savings).unwrap() == before,
        "the wallet changed"
    );
    assert!(
        !wallets.join("new").exists(),
        "nothing is left of a failure"
    );
}

/// What stopped halfway left a copy without the name of a wallet: it is not one, and it is in nobody's way.
#[test]
fn inverse_a_restoration_cut_short_can_be_made_again() {
    let (mut daemon, backup) = owner("restore-cut");
    let directory = wallets_of(&daemon).join("again");
    std::fs::create_dir(&directory).unwrap();
    let whole = std::fs::read(&backup).unwrap();
    std::fs::write(
        directory.join("wallet.dat.restoring"),
        &whole[..whole.len() / 2],
    )
    .unwrap();
    let listed = daemon.expect("listwalletdir", &json!([]));
    assert_eq!(listed["wallets"].as_array().unwrap().len(), 1, "{listed}");

    daemon.expect("restorewallet", &json!(["again", backup]));

    let files: Vec<_> = std::fs::read_dir(&directory)
        .unwrap()
        .map(|file| file.unwrap().file_name())
        .collect();
    assert_eq!(files, ["wallet.dat"]);
}

/// The backup itself is only read, and the wallet it came from goes on beside the other.
#[test]
fn neutral_the_backup_and_the_first_wallet_are_left_alone() {
    let (mut daemon, backup) = owner("restore-neutral");
    let before = std::fs::read(&backup).unwrap();

    daemon.expect("restorewallet", &json!(["again", backup, true]));

    assert_eq!(std::fs::read(&backup).unwrap(), before);
    assert_eq!(
        daemon.expect("listwallets", &json!([])),
        json!(["savings", "again"])
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let file = wallets_of(&daemon).join("again/wallet.dat");
        let mode = std::fs::metadata(file).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0, "its owner's alone");
    }
}

/// Restored with `load_on_startup`, it is there after a restart.
#[test]
fn derived_a_restored_wallet_is_loaded_at_the_next_start() {
    let (mut daemon, backup) = owner("restore-startup");
    daemon.expect("restorewallet", &json!(["again", backup, true]));

    daemon.restart(&ARGUMENTS);

    let loaded: Value = daemon.expect("listwallets", &json!([]));
    assert_eq!(loaded, json!(["again"]));
}
