//! `backupwallet`, and the copy that `migratewallet` makes, when the disk of the wallet takes no more: the moment when its owner copies it to another one. A limit on the size of the files of the
//! program stands for the full disk: the file of the wallet has reached it, and a copy, which holds each record once, has not.

#![cfg(target_os = "linux")]
#![allow(
    clippy::unwrap_used,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/legacy_wallet_file.rs"]
mod legacy_wallet_file;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use std::collections::BTreeMap;
use std::path::Path;

use bitcoin2050::wallet::keys::PrivateKey;
use bitcoin2050::wallet::storage::records::{
    encode_bytes, encode_descriptor_key_value, record_key,
};
use daemon::Daemon;
use legacy_wallet_file::legacy_wallet_file;
use rustix::process::{Pid, Resource, Rlimit, prlimit};
use serde_json::{Value, json};

const ADDRESSES_GIVEN: usize = 100;
const WALLET_ERROR: i64 = -4;

/// Has every write of the program of `node` past `most_bytes` refused, in any file; `None` for no limit.
fn limit_its_files(node: &Daemon, most_bytes: Option<u64>) {
    let written = std::fs::read_to_string(node.directory.join("regtest/bitcoin2050d.pid")).unwrap();
    let process = Pid::from_raw(written.trim().parse().unwrap());
    let limit = Rlimit {
        current: most_bytes,
        maximum: None,
    };
    prlimit(process, Resource::Fsize, limit).unwrap();
}

fn descriptors_of(node: &mut Daemon) -> Value {
    node.expect("listdescriptors", &json!([true]))["descriptors"].clone()
}

fn bytes_of(file: &Path) -> u64 {
    std::fs::metadata(file).unwrap().len()
}

#[test]
fn breaking_a_wallet_is_copied_to_another_disk_when_its_own_is_full() {
    let mut node = Daemon::start("backup-full-disk");
    node.expect("createwallet", &json!(["savings"]));
    let address = node.expect("getnewaddress", &json!([]));
    let to_give = vec![("getnewaddress", json!([])); ADDRESSES_GIVEN];
    assert!(node.call_all(&to_give).unwrap().iter().all(Result::is_ok));
    node.expect("generatetoaddress", &json!([1, address]));
    let wallet_file = node.directory.join("regtest/wallets/savings/wallet.dat");
    let copy = node.directory.join("copy.dat");
    let keys = descriptors_of(&mut node);

    limit_its_files(&node, Some(bytes_of(&wallet_file)));
    let refused = node.call("getnewaddress", &json!([]));
    let copied = node.call("backupwallet", &json!([copy]));

    assert!(refused.is_err(), "the disk of the wallet still has room");
    assert_eq!(copied.unwrap(), Value::Null);
    let mut other = Daemon::start("backup-full-disk-other");
    other.expect("restorewallet", &json!(["again", copy]));
    assert_eq!(descriptors_of(&mut other), keys);
}

/// The file of a wallet of before the descriptors, that has one key.
fn old_wallet_file() -> Vec<u8> {
    let own = PrivateKey::from_bytes(&[1; 32], true).unwrap();
    let public_key = own.public_key();
    let records = BTreeMap::from([(
        record_key("key", &encode_bytes(&public_key.to_bytes())),
        encode_descriptor_key_value(&public_key, &own).to_vec(),
    )]);
    legacy_wallet_file(&records)
}

/// Without room for the copy of the old wallet, nothing is migrated, and no half of a copy stays to be taken for one. Room made, it goes on.
#[test]
fn breaking_a_migration_without_room_for_its_copy_leaves_the_old_wallet_alone() {
    let mut node = Daemon::start("migrate-full-disk");
    let wallets = node.directory.join("regtest/wallets");
    let old_file = old_wallet_file();
    std::fs::create_dir_all(wallets.join("old")).unwrap();
    std::fs::write(wallets.join("old/wallet.dat"), &old_file).unwrap();
    let half_of_it = u64::try_from(old_file.len() / 2).unwrap();

    limit_its_files(&node, Some(half_of_it));
    node.assert_refused(
        "migratewallet",
        &json!(["old"]),
        WALLET_ERROR,
        "Error: Unable to make a backup of your wallet",
    );

    assert_eq!(
        std::fs::read(wallets.join("old/wallet.dat")).unwrap(),
        old_file
    );
    let left: Vec<_> = std::fs::read_dir(&wallets)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(left, ["old"]);
    limit_its_files(&node, None);
    let migrated = node.expect("migratewallet", &json!(["old"]));
    let copy = migrated["backup_path"].as_str().unwrap();
    assert_eq!(std::fs::read(copy).unwrap(), old_file);
}
