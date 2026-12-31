//! The copy of a wallet that watches what it receives and can spend nothing of it.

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
const PASSPHRASE: &str = "nine words of a phrase that nobody else knows here";
const WALLET_ERROR: i64 = -4;
const ADDRESS_TYPES: [&str; 4] = ["legacy", "p2sh-segwit", "bech32", "bech32m"];

/// The wallet `owner`, with coins, a payment made and a label.
fn owner(name: &str) -> Daemon {
    let mut daemon = Daemon::start_with(name, &["-connect=0", "-fallbackfee=0.0002"]);
    daemon.expect("createwallet", &json!(["owner"]));
    let address = daemon.expect("getnewaddress", &json!(["rent"]));
    daemon.expect("generatetoaddress", &json!([102, address]));
    daemon.expect("sendtoaddress", &json!([FOREIGN_ADDRESS, 1.5]));
    daemon
}

fn copy_file(daemon: &Daemon) -> PathBuf {
    daemon.directory.join("copy-of-owner")
}

/// The only open wallet becomes the copy of the one open now.
fn become_the_copy(daemon: &mut Daemon) {
    let file = copy_file(daemon);
    let exported = daemon.expect("exportwatchonlywallet", &json!([file]));
    assert_eq!(exported, json!({"exported_file": file}));
    become_the_wallet_in(daemon, &file);
}

fn become_the_wallet_in(daemon: &mut Daemon, file: &std::path::Path) {
    daemon.expect("unloadwallet", &json!(["owner"]));
    daemon.expect("restorewallet", &json!(["copy", file]));
}

/// The next address of each type, to receive and for change.
fn next_addresses(daemon: &mut Daemon) -> Vec<Value> {
    let mut addresses = Vec::new();
    for address_type in ADDRESS_TYPES {
        addresses.push(daemon.expect("getnewaddress", &json!(["", address_type])));
        addresses.push(daemon.expect("getrawchangeaddress", &json!([address_type])));
    }
    addresses
}

/// What the open wallet shows of its coins, its payments and its labels.
fn shown(daemon: &mut Daemon) -> Vec<Value> {
    let mut answers = Vec::new();
    for (method, params) in [
        ("getbalances", json!([])),
        ("listtransactions", json!(["*", 200])),
        ("listunspent", json!([0])),
        ("getaddressesbylabel", json!(["rent"])),
    ] {
        answers.push(daemon.expect(method, &params));
    }
    answers
}

#[test]
fn passing_the_copy_shows_the_same_coins_payments_and_labels() {
    let mut daemon = owner("copy-same");
    let of_the_owner = shown(&mut daemon);

    become_the_copy(&mut daemon);

    assert_eq!(shown(&mut daemon), of_the_owner);
}

/// The copy goes on with the addresses of the wallet, for as long as it keeps its descriptors.
#[test]
fn derived_the_copy_gives_the_addresses_that_the_wallet_would_give() {
    let mut daemon = owner("copy-addresses");
    let file = copy_file(&daemon);
    daemon.expect("exportwatchonlywallet", &json!([file]));
    let of_the_owner = next_addresses(&mut daemon);

    become_the_wallet_in(&mut daemon, &file);

    assert_eq!(next_addresses(&mut daemon), of_the_owner);
}

/// Neither the copy nor its file has anything that signs, the wallet being locked, open or without a
/// passphrase.
#[test]
fn breaking_the_copy_spends_nothing_and_holds_no_private_key() {
    let mut daemon = owner("copy-spends-nothing");
    let described = daemon.expect("gethdkeys", &json!([{"private": true}]));
    let private_key = described[0]["xprv"].as_str().unwrap().to_owned();
    let secret = secret_of(&private_key);
    let own_file = daemon.directory.join("regtest/wallets/owner/wallet.dat");

    become_the_copy(&mut daemon);

    // Read once it is closed: Windows lets nobody read a file that the node holds.
    assert!(holds(&own_file, &secret));
    assert!(!holds(&copy_file(&daemon), &secret));
    daemon.assert_refused(
        "sendtoaddress",
        &json!([FOREIGN_ADDRESS, 1]),
        WALLET_ERROR,
        "Error: Private keys are disabled for this wallet",
    );
    daemon.assert_refused(
        "listdescriptors",
        &json!([true]),
        WALLET_ERROR,
        "Can't get private descriptor string for watch-only wallets",
    );
    let shown = daemon.expect("getwalletinfo", &json!([]));
    assert_eq!(shown["private_keys_enabled"], json!(false));
}

/// Whether `secret` is anywhere in `file`.
fn holds(file: &std::path::Path, secret: &[u8]) -> bool {
    let written = std::fs::read(file).unwrap();
    written.windows(secret.len()).any(|bytes| bytes == secret)
}

/// The 32 bytes of the secret in an extended private key: they stand before its four bytes of sum.
fn secret_of(extended_key: &str) -> Vec<u8> {
    let bytes = decode_base58(extended_key);
    let end = bytes.len() - 4;
    bytes[end - 32..end].to_vec()
}

fn decode_base58(text: &str) -> Vec<u8> {
    const LETTERS: &str = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut bytes: Vec<u8> = vec![0];
    for letter in text.chars() {
        let mut carry = LETTERS.find(letter).unwrap();
        for byte in bytes.iter_mut().rev() {
            carry += usize::from(*byte) * 58;
            *byte = u8::try_from(carry % 256).unwrap();
            carry /= 256;
        }
        while carry > 0 {
            bytes.insert(0, u8::try_from(carry % 256).unwrap());
            carry /= 256;
        }
    }
    bytes
}

/// What the copy prepares, the wallet signs, and the network takes it.
#[test]
fn inverse_what_the_copy_prepares_the_wallet_signs() {
    let mut daemon = owner("copy-prepares");
    let backup = daemon.directory.join("backup");
    daemon.expect("backupwallet", &json!([backup]));
    become_the_copy(&mut daemon);
    let funded = daemon.expect(
        "walletcreatefundedpsbt",
        &json!([[], [{FOREIGN_ADDRESS: 2}], 0, {"fee_rate": 3}]),
    );

    daemon.expect("unloadwallet", &json!(["copy"]));
    daemon.expect("loadwallet", &json!(["owner"]));
    let signed = daemon.expect("walletprocesspsbt", &json!([funded["psbt"]]));

    assert_eq!(signed["complete"], json!(true));
    daemon.expect("sendrawtransaction", &json!([signed["hex"]]));
}

/// A locked wallet is copied as well: its addresses need no private key.
#[test]
fn neutral_a_locked_wallet_is_copied_too() {
    let mut daemon = owner("copy-locked");
    daemon.expect("encryptwallet", &json!([PASSPHRASE]));
    let balances = daemon.expect("getbalances", &json!([]));
    let file = copy_file(&daemon);
    daemon.expect("exportwatchonlywallet", &json!([file]));
    let address = daemon.expect("getnewaddress", &json!([]));

    become_the_wallet_in(&mut daemon, &file);

    // Not even the encrypted keys, nor the one that opens them: a passphrase can be guessed.
    let own_file = daemon.directory.join("regtest/wallets/owner/wallet.dat");
    for encrypted_key in ["walletdescriptorckey", "mkey"] {
        assert!(holds(&own_file, encrypted_key.as_bytes()));
        assert!(!holds(&file, encrypted_key.as_bytes()), "{encrypted_key}");
    }
    assert_eq!(daemon.expect("getbalances", &json!([])), balances);
    assert_eq!(daemon.expect("getnewaddress", &json!([])), address);
}

/// Nothing is written over: neither a file of the operator nor a wallet.
#[test]
fn breaking_a_copy_that_has_no_place_to_go_is_refused() {
    let mut daemon = owner("copy-refused");
    let taken = daemon.directory.join("taken");
    std::fs::write(&taken, "mine").unwrap();
    let nowhere = daemon.directory.join("no-folder/copy");

    let cases = [
        (
            json!([""]),
            "Error: Export destination cannot be empty".to_owned(),
        ),
        (
            json!([taken]),
            format!(
                "Error: Export destination '{}' already exists",
                taken.display()
            ),
        ),
        (
            json!([nowhere]),
            format!("Error: Could not create file '{}'", nowhere.display()),
        ),
    ];
    for (params, message) in &cases {
        daemon.assert_refused("exportwatchonlywallet", params, WALLET_ERROR, message);
    }
    assert_eq!(std::fs::read_to_string(&taken).unwrap(), "mine");
    daemon.expect("unloadwallet", &json!(["owner"]));
    daemon.expect("createwallet", &json!(["empty", false, true]));
    daemon.assert_refused(
        "exportwatchonlywallet",
        &json!([copy_file(&daemon)]),
        WALLET_ERROR,
        "Error: Wallet has no descriptors to export",
    );
    assert!(!copy_file(&daemon).exists());
}
