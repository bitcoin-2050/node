//! `migratewallet`, on a node that runs: the coins of a wallet of before the descriptors are found and spent by the new one.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/legacy_wallet_file.rs"]
mod legacy_wallet_file;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::PathBuf;
use std::time::Duration;

use bitcoin2050::rpc::json::decode_hex;
use bitcoin2050::wallet::crypter::{
    encrypt_master_key, encrypt_private_key, new_master_key, new_master_key_template,
};
use bitcoin2050::wallet::hashes::double_sha256;
use bitcoin2050::wallet::keys::PrivateKey;
use bitcoin2050::wallet::script::{pay_to_public_key_hash, pay_to_taproot};
use bitcoin2050::wallet::storage::records::{
    encode_bytes, encode_descriptor_key_value, encode_locator, record_key,
};
use daemon::Daemon;
use legacy_wallet_file::legacy_wallet_file;
use rpc_client::RpcError;
use serde_json::{Value, json};

const FOREIGN_ADDRESS: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
const ARGUMENTS: [&str; 2] = ["-connect=0", "-fallbackfee=0.0001"];
const PATIENCE: Duration = Duration::from_secs(60);
const PASSPHRASE: &str = "correct horse";
/// A coinbase is spent once a hundred blocks are above it.
const BLOCKS_TO_MATURITY: u32 = 100;
const WALLET_ERROR: i64 = -4;
const INVALID_PARAMETER: i64 = -8;
const WALLET_NOT_FOUND: i64 = -18;

fn key_of(byte: u8) -> PrivateKey {
    PrivateKey::from_bytes(&[byte; 32], true).unwrap()
}

fn output_of(key: &PrivateKey) -> Vec<u8> {
    pay_to_public_key_hash(&key.public_key().key_id().0)
}

fn records_of_a_key(own: &PrivateKey) -> BTreeMap<Vec<u8>, Vec<u8>> {
    let public_key = own.public_key();
    BTreeMap::from([(
        record_key("key", &encode_bytes(&public_key.to_bytes())),
        encode_descriptor_key_value(&public_key, own).to_vec(),
    )])
}

/// The records of a legacy wallet that has `own`, and watches the address of `watched`.
fn old_records(own: &PrivateKey, watched: &PrivateKey) -> BTreeMap<Vec<u8>, Vec<u8>> {
    let mut records = records_of_a_key(own);
    let watched_output = record_key("watchs", &encode_bytes(&output_of(watched)));
    records.insert(watched_output, vec![b'1']);
    records
}

/// The same with the key encrypted under [`PASSPHRASE`].
fn encrypted_records(own: &PrivateKey) -> BTreeMap<Vec<u8>, Vec<u8>> {
    let master_key = new_master_key().unwrap();
    let mut template = new_master_key_template().unwrap();
    template.derive_iterations = 1_000;
    let stored = encrypt_master_key(PASSPHRASE.as_bytes(), &master_key, &template).unwrap();
    let ciphertext = encrypt_private_key(&master_key, own);
    let mut value = encode_bytes(&ciphertext);
    value.extend_from_slice(&double_sha256(&ciphertext));
    let public_key = encode_bytes(&own.public_key().to_bytes());
    BTreeMap::from([
        (record_key("ckey", &public_key), value),
        (record_key("mkey", &1_u32.to_le_bytes()), stored.encode()),
    ])
}

fn wallets_of(daemon: &Daemon) -> PathBuf {
    daemon.directory.join("regtest").join("wallets")
}

fn put_old_wallet(daemon: &Daemon, name: &str, records: &BTreeMap<Vec<u8>, Vec<u8>>) {
    let directory = wallets_of(daemon).join(name);
    std::fs::create_dir_all(&directory).unwrap();
    std::fs::write(directory.join("wallet.dat"), legacy_wallet_file(records)).unwrap();
}

/// The address of `key`, as the node writes it.
fn address_of(daemon: &mut Daemon, key: &PrivateKey) -> String {
    address_of_script(daemon, &output_of(key))
}

fn address_of_script(daemon: &mut Daemon, output: &[u8]) -> String {
    let mut script = String::new();
    for byte in output {
        write!(script, "{byte:02x}").unwrap();
    }
    let decoded = daemon.expect("decodescript", &json!([script]));
    decoded["address"].as_str().unwrap().to_owned()
}

/// What `method` answers of the wallet `name`, among several.
fn call_in(
    daemon: &mut Daemon,
    name: &str,
    method: &str,
    params: &Value,
) -> Result<Value, RpcError> {
    let mut caller = daemon.another_caller();
    caller.call_at(&format!("/wallet/{name}"), method, params, PATIENCE)
}

fn expect_in(daemon: &mut Daemon, name: &str, method: &str, params: &Value) -> Value {
    call_in(daemon, name, method, params).unwrap()
}

/// A block to `own`, one to `watched`, and what it takes to spend them.
fn pay_both(daemon: &mut Daemon, own: &PrivateKey, watched: &PrivateKey) {
    for key in [own, watched] {
        let address = address_of(daemon, key);
        daemon.expect("generatetoaddress", &json!([1, address]));
    }
    daemon.expect(
        "generatetoaddress",
        &json!([BLOCKS_TO_MATURITY, FOREIGN_ADDRESS]),
    );
}

/// The coins were paid before the wallet was brought here: the new one finds them, and spends its own.
#[test]
fn passing_the_coins_of_the_old_wallet_are_found_and_spent() {
    let (own, watched) = (key_of(1), key_of(2));
    let mut daemon = Daemon::start_with("migrate", &ARGUMENTS);
    pay_both(&mut daemon, &own, &watched);
    put_old_wallet(&daemon, "old", &old_records(&own, &watched));

    let migrated = daemon.expect("migratewallet", &json!(["old"]));

    assert_eq!(migrated["wallet_name"], "old");
    assert_eq!(migrated["watchonly_name"], "old_watchonly");
    assert!(migrated.get("solvables_name").is_none(), "{migrated}");
    for name in ["old", "old_watchonly"] {
        let balances = expect_in(&mut daemon, name, "getbalances", &json!([]));
        assert_eq!(
            balances["mine"]["trusted"],
            json!(50.0),
            "{name}: {balances}"
        );
    }
    expect_in(
        &mut daemon,
        "old",
        "sendtoaddress",
        &json!([FOREIGN_ADDRESS, 1]),
    );
    let refused = call_in(
        &mut daemon,
        "old_watchonly",
        "sendtoaddress",
        &json!([FOREIGN_ADDRESS, 1]),
    );
    assert!(refused.is_err());
}

/// The coins of two Taproot outputs, each of a key whose Y coordinate is even or odd: such an output does not say which, and the wallet that has both keys spends them all.
#[test]
fn passing_the_taproot_coins_of_a_key_of_either_parity_are_spent() {
    let mut keys = (1..=u8::MAX).map(key_of);
    let mut key_that_begins_with = |first_byte: u8| {
        let begins_so = |key: &PrivateKey| key.public_key().to_bytes().first() == Some(&first_byte);
        keys.find(begins_so).unwrap()
    };
    let owned = [2, 3].map(&mut key_that_begins_with);
    let mut records = BTreeMap::new();
    let mut daemon = Daemon::start_with("migrate-taproot", &ARGUMENTS);
    for key in &owned {
        let output = pay_to_taproot(&key.public_key().x_only());
        let address = address_of_script(&mut daemon, &output);
        daemon.expect("generatetoaddress", &json!([1, address]));
        records.extend(records_of_a_key(key));
        records.insert(record_key("watchs", &encode_bytes(&output)), vec![b'1']);
    }
    daemon.expect(
        "generatetoaddress",
        &json!([BLOCKS_TO_MATURITY, FOREIGN_ADDRESS]),
    );
    put_old_wallet(&daemon, "old", &records);

    let migrated = daemon.expect("migratewallet", &json!(["old"]));

    assert!(migrated.get("watchonly_name").is_none(), "{migrated}");
    let balances = daemon.expect("getbalances", &json!([]));
    assert_eq!(balances["mine"]["trusted"], json!(100.0));
    let sent = daemon.expect("sendall", &json!([[FOREIGN_ADDRESS]]));
    assert_eq!(sent["complete"], true, "{sent}");
}

#[test]
fn passing_an_encrypted_wallet_is_migrated_with_its_passphrase() {
    let own = key_of(3);
    let mut daemon = Daemon::start_with("migrate-encrypted", &ARGUMENTS);
    put_old_wallet(&daemon, "old", &encrypted_records(&own));

    daemon.expect("migratewallet", &json!(["old", PASSPHRASE]));

    let address = address_of(&mut daemon, &own);
    let info = daemon.expect("getaddressinfo", &json!([address]));
    assert_eq!(info["ismine"], true);
    daemon.expect("walletpassphrase", &json!([PASSPHRASE, 60]));
    daemon.expect("signmessage", &json!([address, "it is mine"]));
}

#[test]
fn breaking_what_cannot_be_migrated_is_refused_in_the_same_words() {
    let mut daemon = Daemon::start_with("migrate-refused", &ARGUMENTS);
    put_old_wallet(&daemon, "old", &encrypted_records(&key_of(4)));
    daemon.expect("createwallet", &json!(["new"]));

    let no_passphrase =
        "Error: Wallet decryption failed, the wallet passphrase was not provided or was incorrect.";
    for (params, code, message) in [
        (json!(["old"]), WALLET_ERROR, no_passphrase),
        (json!(["old", "wrong"]), WALLET_ERROR, no_passphrase),
        (
            json!(["nowhere"]),
            WALLET_ERROR,
            "Error: Wallet does not exist",
        ),
        (
            json!(["new"]),
            WALLET_ERROR,
            "Error: This wallet is already a descriptor wallet",
        ),
        (
            json!([]),
            INVALID_PARAMETER,
            "Either the RPC endpoint wallet or the wallet name parameter must be provided",
        ),
    ] {
        daemon.assert_refused("migratewallet", &params, code, message);
    }
}

/// The list of the wallets tells what to do with an old one, and so does the refusal to open it, each in its words: programs read both. Once migrated, nothing is said of it.
#[test]
fn derived_an_old_wallet_is_listed_with_what_to_do_of_it() {
    let mut daemon = Daemon::start_with("migrate-listed", &ARGUMENTS);
    put_old_wallet(&daemon, "old", &old_records(&key_of(11), &key_of(12)));

    let listed = daemon.expect("listwalletdir", &json!([]));

    let warning = "This wallet is a legacy wallet and will need to be migrated with migratewallet before it can be loaded";
    assert_eq!(
        listed["wallets"],
        json!([{"name": "old", "warnings": [warning]}])
    );
    let file = wallets_of(&daemon).join("old");
    daemon.assert_refused(
        "loadwallet",
        &json!(["old"]),
        WALLET_NOT_FOUND,
        &format!(
            "Wallet file verification failed. Failed to open database path '{}'. The wallet appears to be a Legacy wallet, please use the wallet migration tool (migratewallet RPC).",
            file.display()
        ),
    );
    daemon.expect("migratewallet", &json!(["old"]));
    let listed_after = daemon.expect("listwalletdir", &json!([]));
    let of_the_new_one = json!({"name": "old", "warnings": []});
    let wallets_after = listed_after["wallets"].as_array().unwrap();
    assert!(wallets_after.contains(&of_the_new_one), "{listed_after}");
}

/// An owner brings a data directory whose settings name the old wallet: the node starts without it, and can migrate it.
#[test]
fn neutral_a_node_that_is_told_to_load_an_old_wallet_starts_without_it() {
    let own = key_of(5);
    let mut daemon = Daemon::start_with("migrate-start", &ARGUMENTS);
    put_old_wallet(&daemon, "old", &old_records(&own, &key_of(6)));
    let settings = daemon.directory.join("regtest").join("settings.json");

    daemon.restart_after(&ARGUMENTS, || {
        std::fs::write(&settings, r#"{"wallet": ["old"]}"#).unwrap();
    });

    assert_eq!(daemon.expect("listwallets", &json!([])), json!([]));
    daemon.expect("migratewallet", &json!(["old"]));
    daemon.restart(&ARGUMENTS);
    let loaded = daemon.expect("listwallets", &json!([]));
    assert_eq!(loaded, json!(["old", "old_watchonly"]));
}

/// The backup is the old wallet: put back under another name, it is migrated again, with the same addresses.
#[test]
fn inverse_the_backup_is_migrated_again() {
    let (own, watched) = (key_of(7), key_of(8));
    let mut daemon = Daemon::start_with("migrate-backup", &ARGUMENTS);
    put_old_wallet(&daemon, "old", &old_records(&own, &watched));
    let migrated = daemon.expect("migratewallet", &json!(["old"]));
    let again = wallets_of(&daemon).join("again");
    std::fs::create_dir_all(&again).unwrap();
    let backup = migrated["backup_path"].as_str().unwrap();
    std::fs::copy(backup, again.join("wallet.dat")).unwrap();

    daemon.expect("migratewallet", &json!(["again"]));

    for (wallet, key) in [("again", &own), ("again_watchonly", &watched)] {
        let address = address_of(&mut daemon, key);
        let info = expect_in(&mut daemon, wallet, "getaddressinfo", &json!([address]));
        assert_eq!(info["ismine"], true, "{wallet}");
    }
}

/// A wallet says which block it read last: the new one goes on from there. The oldest wallets, and those whose record is lost, say nothing: the whole chain is read for them, and
/// the log tells it to who waits.
#[test]
fn derived_only_a_wallet_that_does_not_say_what_it_read_is_read_the_whole_chain() {
    let mut daemon = Daemon::start_with("migrate-last-block", &ARGUMENTS);
    daemon.expect("generatetoaddress", &json!([5, FOREIGN_ADDRESS]));
    let hashes = [5, 0].map(|height| {
        let shown = daemon.expect("getblockhash", &json!([height]));
        let mut bytes = decode_hex(shown.as_str().unwrap()).unwrap();
        bytes.reverse();
        <[u8; 32]>::try_from(bytes).unwrap()
    });
    let mut up_to_date = old_records(&key_of(17), &key_of(18));
    up_to_date.insert(
        record_key("bestblock_nomerkle", &[]),
        encode_locator(&hashes),
    );
    put_old_wallet(&daemon, "current", &up_to_date);
    put_old_wallet(&daemon, "silent", &old_records(&key_of(19), &key_of(20)));

    daemon.expect("migratewallet", &json!(["current"]));
    assert!(!daemon.log().contains("Rescanning"));

    daemon.expect("migratewallet", &json!(["silent"]));
    let log = daemon.log();
    for name in ["silent", "silent_watchonly"] {
        let told = format!("[{name}] Rescanning last 5 blocks (from block 1)...");
        assert!(log.contains(&told), "{told}: {log}");
    }
}

/// Without `load_wallet`, nothing is loaded, now or at the next start.
#[test]
fn derived_a_wallet_that_is_not_to_be_loaded_stays_closed() {
    let mut daemon = Daemon::start_with("migrate-closed", &ARGUMENTS);
    put_old_wallet(&daemon, "old", &old_records(&key_of(9), &key_of(10)));

    let migrated: Value = daemon.expect("migratewallet", &json!(["old", null, false]));

    assert_eq!(migrated["wallet_name"], "old");
    assert_eq!(daemon.expect("listwallets", &json!([])), json!([]));
    daemon.expect("loadwallet", &json!(["old"]));
}

/// The wallet without a name opens by itself at a start that is told of none. Whoever has it migrated and left closed does not want it: it stays closed at the next start too.
#[test]
fn derived_a_wallet_without_a_name_left_closed_does_not_open_by_itself() {
    let mut daemon = Daemon::start_with("migrate-unnamed-closed", &ARGUMENTS);
    put_old_wallet(&daemon, "", &old_records(&key_of(13), &key_of(14)));

    let migrated: Value = daemon.expect("migratewallet", &json!(["", null, false]));

    assert_eq!(migrated["wallet_name"], "");
    daemon.restart(&ARGUMENTS);
    assert_eq!(daemon.expect("listwallets", &json!([])), json!([]));
}

/// Migrated and left open, it opens by itself as before, until it is closed for good; another one that is then loaded at the start does not bring it back.
#[test]
fn inverse_a_wallet_without_a_name_opens_by_itself_until_it_is_closed_for_good() {
    let mut daemon = Daemon::start_with("migrate-unnamed-open", &ARGUMENTS);
    put_old_wallet(&daemon, "", &encrypted_records(&key_of(15)));
    daemon.expect("migratewallet", &json!(["", PASSPHRASE]));
    daemon.restart(&ARGUMENTS);
    assert_eq!(daemon.expect("listwallets", &json!([])), json!([""]));

    daemon.expect("unloadwallet", &json!(["", false]));
    daemon.restart(&ARGUMENTS);

    assert_eq!(daemon.expect("listwallets", &json!([])), json!([]));
    let of_the_next_start = json!({"wallet_name": "new", "load_on_startup": true});
    daemon.expect("createwallet", &of_the_next_start);
    daemon.restart(&ARGUMENTS);
    assert_eq!(daemon.expect("listwallets", &json!([])), json!(["new"]));
}
