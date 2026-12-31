//! The extended keys of a wallet: listed, added, derived from, given a new kind of address; and the
//! flag that a wallet can change.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use daemon::Daemon;
use serde_json::{Value, json};

/// The first test vector of BIP32, as the test networks write it.
const PRIVATE_KEY: &str = "tprv8ZgxMBicQKsPeDgjzdC36fs6bMjGApWDNLR9erAXMs5skhMv36j9MV5ecvfavji5khqjWaWSFhN3YcCUUdiKH6isR4Pwy3U5y5egddBr16m";
const PUBLIC_KEY: &str = "tpubD6NzVbkrYhZ4XgiXtGrdW5XDAPFCL9h7we1vwNCpn8tGbBcgfVYjXyhWo4E1xkh56hjod1RhGjxbaTLV3X4FyWuejifB9jusQ46QzG87VKp";
const PASSPHRASE: &str = "nine words of a phrase that nobody else knows here";
const WALLET_ERROR: i64 = -4;
const INVALID_KEY: i64 = -5;
const INVALID_PARAMETER: i64 = -8;
const UNLOCK_NEEDED: i64 = -13;
const UNLOCK_NEEDED_TEXT: &str =
    "Error: Please enter the wallet passphrase with walletpassphrase first.";

/// A node whose only wallet is `owner`, made by `createwallet` with `params`.
fn owner(name: &str, params: &Value) -> Daemon {
    let mut daemon = Daemon::start_with(name, &["-connect=0"]);
    daemon.expect("createwallet", params);
    daemon
}

fn listed_keys(daemon: &mut Daemon) -> Vec<Value> {
    let listed = daemon.expect("gethdkeys", &json!([]));
    listed.as_array().unwrap().clone()
}

#[test]
fn passing_a_key_added_gives_a_kind_of_address_to_a_wallet_without_any() {
    let mut daemon = owner("keys-new-kind", &json!(["owner", false, true]));
    let added = daemon.expect("addhdkey", &json!([PRIVATE_KEY]));
    assert_eq!(added, json!({"xpub": PUBLIC_KEY}));

    let made = daemon.expect(
        "createwalletdescriptor",
        &json!(["bech32", {"hdkey": PUBLIC_KEY}]),
    );

    assert_eq!(made["descs"].as_array().unwrap().len(), 2);
    let address = daemon.expect("getnewaddress", &json!(["", "bech32"]));
    let info = daemon.expect("getaddressinfo", &json!([address]));
    // The fingerprint of the key of the vector, then the path of BIP84.
    assert_eq!(info["hdmasterfingerprint"], json!("3442193e"));
    assert_eq!(info["hdkeypath"], json!("m/84h/1h/0h/0/0"));
    let keys = listed_keys(&mut daemon);
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0]["descriptors"].as_array().unwrap().len(), 3);
    // Without a passphrase, the file holds the key as it is.
    assert!(closed_file_holds_the_secret(&mut daemon));
}

/// BIP32 gives the key at `m/0h` of its first vector: ours is that one, and says where it is from.
#[test]
fn derived_a_key_derived_is_the_one_of_the_standard() {
    let mut daemon = owner("keys-vector", &json!(["owner", false, true]));
    daemon.expect("addhdkey", &json!([PRIVATE_KEY]));

    let derived = daemon.expect("derivehdkey", &json!(["m/0h", {"private": true}]));

    let expected = json!({
        "origin": "[3442193e/0h]",
        "xpub": "tpubD8eQVK4Kdxg3gHrF62jGP7dKVCoYiEB8dFSpuTawkL5YxTus5j5pf83vaKnii4bc6v2NVEy81P2gYrJczYne3QNNwMTS53p5uzDyHvnw2jm",
        "xprv": "tprv8bxNLu25VazNnppTCP4fyhyCvBHcYtzE3wr3cwYeL4HA7yf6TLGEUdS4QC1vLT63TkjRssqJe4CvGNEC8DzW5AoPUw56D1Ayg6HY4oy8QZ9",
    });
    assert_eq!(derived, expected);
    let without_it = daemon.expect("derivehdkey", &json!(["m/0h"]));
    assert!(without_it.get("xprv").is_none());
}

/// A key added is on the disk before the answer: a power cut takes neither it nor the addresses made
/// from it.
#[test]
fn inverse_a_key_and_its_addresses_are_there_after_a_power_cut() {
    let mut daemon = owner("keys-power-cut", &json!(["owner", false, true]));
    daemon.expect("addhdkey", &json!([PRIVATE_KEY]));
    daemon.expect(
        "createwalletdescriptor",
        &json!(["bech32m", {"hdkey": PUBLIC_KEY, "internal": false}]),
    );
    daemon.expect("setwalletflag", &json!(["avoid_reuse"]));
    let private_keys = json!([{"private": true}]);
    let before = daemon.expect("gethdkeys", &private_keys);
    let descriptors = daemon.expect("listdescriptors", &json!([true]));

    daemon.restart_after_a_kill(&["-connect=0", "-wallet=owner"]);

    assert_eq!(daemon.expect("gethdkeys", &private_keys), before);
    assert_eq!(
        daemon.expect("listdescriptors", &json!([true])),
        descriptors
    );
    let flags = daemon.expect("getwalletinfo", &json!([]))["flags"].clone();
    assert!(flags.as_array().unwrap().contains(&json!("avoid_reuse")));
}

#[test]
fn breaking_a_key_or_a_path_that_cannot_serve_is_refused() {
    let mut daemon = owner("keys-refusals", &json!(["owner"]));
    let cases = [
        (
            "addhdkey",
            json!([PUBLIC_KEY]),
            INVALID_KEY,
            "Extended public key (xpub) provided, but extended private key (xprv) is required",
        ),
        (
            "addhdkey",
            json!(["key"]),
            INVALID_KEY,
            "Could not parse HD key",
        ),
        (
            "derivehdkey",
            json!(["m/0/1"]),
            INVALID_PARAMETER,
            "Derivation path requires at least one hardened step",
        ),
        (
            "derivehdkey",
            json!(["m/x"]),
            INVALID_PARAMETER,
            "Invalid BIP32 keypath",
        ),
        (
            "derivehdkey",
            json!(["m/0h", {"hdkey": PUBLIC_KEY}]),
            INVALID_KEY,
            "HD key is not used by an active or unused(KEY) descriptor",
        ),
        (
            "createwalletdescriptor",
            json!(["bech32"]),
            WALLET_ERROR,
            "Descriptor already exists",
        ),
        (
            "createwalletdescriptor",
            json!(["paper"]),
            INVALID_KEY,
            "Unknown address type 'paper'",
        ),
    ];
    for (method, params, code, message) in cases {
        daemon.assert_refused(method, &params, code, message);
    }
    assert_eq!(listed_keys(&mut daemon).len(), 1);
}

#[test]
fn breaking_a_key_known_already_or_one_of_several_is_not_guessed() {
    let mut daemon = owner("keys-several", &json!(["owner"]));
    let own_key = listed_keys(&mut daemon)[0]["xpub"].clone();
    daemon.expect("addhdkey", &json!([PRIVATE_KEY]));

    daemon.assert_refused(
        "addhdkey",
        &json!([PRIVATE_KEY]),
        WALLET_ERROR,
        "HD key already exists",
    );
    daemon.expect("addhdkey", &json!([]));
    // Two keys kept for later: the call must say which.
    daemon.assert_refused(
        "derivehdkey",
        &json!(["m/0h"]),
        INVALID_KEY,
        "Unable to determine which HD key to use. Please specify with 'hdkey'",
    );
    daemon.expect("derivehdkey", &json!(["m/0h", {"hdkey": own_key}]));
}

/// A locked wallet gives no private key and takes none; what it shows without one, it still shows.
#[test]
fn breaking_a_locked_wallet_neither_gives_nor_takes_a_key() {
    let locked = json!(["owner", false, false, PASSPHRASE]);
    let mut daemon = owner("keys-locked", &locked);
    for (method, params) in [
        ("addhdkey", json!([PRIVATE_KEY])),
        ("derivehdkey", json!(["m/0h"])),
        ("createwalletdescriptor", json!(["bech32"])),
        ("gethdkeys", json!([{"private": true}])),
    ] {
        daemon.assert_refused(method, &params, UNLOCK_NEEDED, UNLOCK_NEEDED_TEXT);
    }
    let listed = listed_keys(&mut daemon);
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0]["has_private"], json!(true));

    daemon.expect("walletpassphrase", &json!([PASSPHRASE, 60]));
    daemon.expect("addhdkey", &json!([PRIVATE_KEY]));
    daemon.expect("walletlock", &json!([]));

    // Added while it was open, the key was written encrypted.
    assert!(!closed_file_holds_the_secret(&mut daemon));
}

/// Whether the secret of the key of the vector is anywhere in the file of the wallet, which is closed first: Windows
/// lets nobody read a file that the node holds.
fn closed_file_holds_the_secret(daemon: &mut Daemon) -> bool {
    const SECRET: [u8; 32] = [
        0xe8, 0xf3, 0x2e, 0x72, 0x3d, 0xec, 0xf4, 0x05, 0x1a, 0xef, 0xac, 0x8e, 0x2c, 0x93, 0xc9,
        0xc5, 0xb2, 0x14, 0x31, 0x38, 0x17, 0xcd, 0xb0, 0x1a, 0x14, 0x94, 0xb9, 0x17, 0xc8, 0x43,
        0x6b, 0x35,
    ];
    daemon.expect("unloadwallet", &json!(["owner"]));
    let file = daemon.directory.join("regtest/wallets/owner/wallet.dat");
    let written = std::fs::read(file).unwrap();
    written.windows(SECRET.len()).any(|bytes| bytes == SECRET)
}

/// A wallet that watches has no private key to list, add or derive from.
#[test]
fn neutral_a_wallet_that_only_watches_stays_without_keys() {
    let mut daemon = owner("keys-watching", &json!(["owner", true, true]));

    daemon.assert_refused(
        "addhdkey",
        &json!([PRIVATE_KEY]),
        WALLET_ERROR,
        "addhdkey is not available for wallets without private keys",
    );
    daemon.assert_refused(
        "derivehdkey",
        &json!(["m/0h"]),
        WALLET_ERROR,
        "derivehdkey is not available for watch-only wallets",
    );
    assert_eq!(listed_keys(&mut daemon), Vec::<Value>::new());
}

#[test]
fn neutral_only_the_flag_about_reuse_can_change_and_only_to_something_new() {
    let mut daemon = owner("keys-flags", &json!(["owner"]));

    let set = daemon.expect("setwalletflag", &json!(["avoid_reuse"]));
    assert_eq!(set["flag_state"], json!(true));
    assert!(
        set["warnings"]
            .as_str()
            .unwrap()
            .starts_with("You need to rescan")
    );
    for (params, message) in [
        (
            json!(["avoid_reuse"]),
            "Wallet flag is already set to true: avoid_reuse",
        ),
        (json!(["blank"]), "Wallet flag is immutable: blank"),
        (json!(["colour"]), "Unknown wallet flag: colour"),
    ] {
        daemon.assert_refused("setwalletflag", &params, INVALID_PARAMETER, message);
    }
    let cleared = daemon.expect("setwalletflag", &json!(["avoid_reuse", false]));
    assert_eq!(
        cleared,
        json!({"flag_name": "avoid_reuse", "flag_state": false})
    );
}

/// `encryptwallet` says that a new seed was made: the keys of before may have been read in the file, and are not given out any more.
#[test]
fn breaking_a_wallet_given_its_key_by_hand_is_no_blank_one_and_leaves_that_key_once_encrypted() {
    let mut daemon = owner("keys-no-longer-blank", &json!(["owner", false, true]));
    daemon.expect("addhdkey", &json!([PRIVATE_KEY]));
    let blank_before = daemon.expect("getwalletinfo", &json!([]))["blank"].clone();
    daemon.expect(
        "createwalletdescriptor",
        &json!(["bech32", {"hdkey": PUBLIC_KEY}]),
    );
    let blank_after = daemon.expect("getwalletinfo", &json!([]))["blank"].clone();

    let said = daemon.expect("encryptwallet", &json!([PASSPHRASE]));

    assert_eq!((blank_before, blank_after), (json!(true), json!(false)));
    assert!(
        said.as_str()
            .unwrap()
            .contains("a new HD seed was generated")
    );
    let in_use = daemon.expect("gethdkeys", &json!([{"active_only": true}]));
    let keys_in_use: Vec<&Value> = in_use
        .as_array()
        .unwrap()
        .iter()
        .map(|key| &key["xpub"])
        .collect();
    assert_eq!(keys_in_use.len(), 1);
    assert_ne!(keys_in_use[0], &json!(PUBLIC_KEY));
}
