//! A PSBT from its first line to the network: made with a wallet or without one, described by
//! descriptors, looked at on its way, signed, and sent.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use bitcoin2050::rpc::auth::decode_base64;
use bitcoin2050::tools::cli::connection::encode_base64;
use daemon::Daemon;
use serde_json::{Value, json};

const FOREIGN_ADDRESS: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
const WALLET_ERROR: i64 = -4;
const INVALID_PARAMETER: i64 = -8;
const DESERIALIZATION: i64 = -22;

/// A wallet with two coins of 50 to spend.
fn owner(name: &str) -> Daemon {
    let mut daemon = Daemon::start_with(name, &["-connect=0"]);
    daemon.expect("createwallet", &json!(["owner"]));
    let address = daemon.expect("getnewaddress", &json!([]));
    daemon.expect("generatetoaddress", &json!([102, address]));
    daemon
}

fn first_coin(daemon: &mut Daemon) -> Value {
    let coin = daemon.expect("listunspent", &json!([]))[0].clone();
    json!({"txid": coin["txid"], "vout": coin["vout"]})
}

/// The descriptors of the wallet, with their private keys or without.
fn descriptors(daemon: &mut Daemon, with_private_keys: bool) -> Vec<Value> {
    let listed = daemon.expect("listdescriptors", &json!([with_private_keys]));
    let listed = listed["descriptors"].as_array().unwrap();
    listed
        .iter()
        .map(|one| json!({"desc": one["desc"], "range": [0, 5]}))
        .collect()
}

/// `method` asked of the wallet `name`, alone open.
fn ask_wallet(daemon: &mut Daemon, name: &str, method: &str, params: &Value) -> Value {
    for open in daemon.expect("listwallets", &json!([])).as_array().unwrap() {
        daemon.expect("unloadwallet", &json!([open]));
    }
    daemon.expect("loadwallet", &json!([name]));
    daemon.expect(method, params)
}

/// Who has to work next, as `analyzepsbt` says it.
fn next_role(daemon: &mut Daemon, psbt: &Value) -> Value {
    daemon.expect("analyzepsbt", &json!([psbt]))["next"].clone()
}

/// A wallet that only watches makes the PSBT; the one with the keys signs it; the first sends it.
#[test]
fn passing_a_wallet_without_keys_pays_with_the_signature_of_another() {
    let mut daemon = owner("fund-watcher");
    let listed = daemon.expect("listdescriptors", &json!([]));
    let imported: Vec<Value> = listed["descriptors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|one| json!({"desc": one["desc"], "range": [0, 5], "timestamp": 0, "active": true, "internal": one["internal"]}))
        .collect();
    daemon.expect("createwallet", &json!(["watcher", true, true]));
    let done = ask_wallet(
        &mut daemon,
        "watcher",
        "importdescriptors",
        &json!([imported]),
    );
    assert!(
        done.as_array()
            .unwrap()
            .iter()
            .all(|one| one["success"] == true)
    );

    let made = ask_wallet(
        &mut daemon,
        "watcher",
        "walletcreatefundedpsbt",
        &json!([[], [{FOREIGN_ADDRESS: 60}], 0, {"fee_rate": 4, "change_type": "bech32"}]),
    );
    assert_eq!(next_role(&mut daemon, &made["psbt"]), "signer");
    let signed = ask_wallet(
        &mut daemon,
        "owner",
        "walletprocesspsbt",
        &json!([made["psbt"]]),
    );
    assert_eq!(signed["complete"], true);
    let sent = daemon.expect("sendrawtransaction", &json!([signed["hex"]]));

    let entry = daemon.expect("getmempoolentry", &json!([sent]));
    assert_eq!(entry["fees"]["base"], made["fee"]);
}

/// A null where a value was meant is a mistake of the caller, told rather than passed over; a fee left open is a choice.
#[test]
fn breaking_an_option_written_without_its_value_is_refused() {
    let mut daemon = owner("fund-nulls");
    let ask = |options: Value| json!([[], [{FOREIGN_ADDRESS: 1}], 0, options]);
    let missing = [
        ("change_type", "string"),
        ("change_address", "string"),
        ("change_position", "number"),
        ("lock_unspents", "bool"),
    ];
    for (name, expected) in missing {
        let reason = format!("JSON value of type null is not of expected type {expected}");
        let request = ask(json!({name: null, "fee_rate": 4}));
        daemon.assert_refused("walletcreatefundedpsbt", &request, -3, &reason);
    }
    let left_open = ask(json!({"conf_target": null, "estimate_mode": null, "fee_rate": 4}));
    let made = daemon.expect("walletcreatefundedpsbt", &left_open);
    assert!(made["psbt"].is_string());
}

/// Without any wallet: the bare PSBT, its coins found by the node, its keys in the descriptors.
#[test]
fn inverse_descriptors_alone_describe_and_sign_what_a_wallet_would() {
    let mut daemon = owner("fund-descriptors");
    let coin = first_coin(&mut daemon);
    let outputs = json!([{FOREIGN_ADDRESS: "49.999"}]);
    let bare = daemon.expect("createpsbt", &json!([[coin], outputs]));
    let raw = daemon.expect("createrawtransaction", &json!([[coin], outputs]));
    let public = descriptors(&mut daemon, false);
    let private = descriptors(&mut daemon, true);
    daemon.expect("unloadwallet", &json!(["owner"]));

    assert_eq!(daemon.expect("converttopsbt", &json!([raw])), bare);
    assert_eq!(next_role(&mut daemon, &bare), "updater");
    let described = daemon.expect("utxoupdatepsbt", &json!([bare, public]));
    let analyzed = daemon.expect("analyzepsbt", &json!([described]));
    assert_eq!(analyzed["next"], "signer");
    assert_eq!(analyzed["fee"], 0.001);
    let unsigned = daemon.expect("descriptorprocesspsbt", &json!([bare, public]));
    let signed = daemon.expect("descriptorprocesspsbt", &json!([bare, private]));

    assert_eq!(
        (&unsigned["complete"], &signed["complete"]),
        (&json!(false), &json!(true))
    );
    let sent = daemon.expect("sendrawtransaction", &json!([signed["hex"], 0]));
    let entry = daemon.expect("getmempoolentry", &json!([sent]));
    // A signature may be a byte shorter than the usual length it was counted for.
    let estimated = analyzed["estimated_vsize"].as_i64().unwrap();
    assert!((estimated - entry["vsize"].as_i64().unwrap()).abs() <= 1);
}

/// `utxoupdatepsbt` only describes: given private keys, it signs nothing and shows none.
#[test]
fn neutral_describing_with_private_keys_signs_nothing() {
    let mut daemon = owner("fund-describe-only");
    let coin = first_coin(&mut daemon);
    let bare = daemon.expect("createpsbt", &json!([[coin], [{FOREIGN_ADDRESS: 49}]]));
    let public = descriptors(&mut daemon, false);
    let private = descriptors(&mut daemon, true);

    let with_private = daemon.expect("utxoupdatepsbt", &json!([bare, private]));

    let with_public = daemon.expect("utxoupdatepsbt", &json!([bare, public]));
    assert_eq!(with_private, with_public);
    assert_eq!(next_role(&mut daemon, &with_private), "signer");
}

/// The PSBT `finished`, of one input, whose signature no longer signs, with `hash_type` still written beside it.
fn with_a_hash_type_beside_its_end(finished: &Value, hash_type: u8) -> String {
    const HASH_TYPE_KEY: [u8; 2] = [1, 0x03];
    const FINAL_WITNESS_KEY: [u8; 2] = [1, 0x08];
    const PLACE_IN_THE_SIGNATURE: usize = 12;
    let mut bytes = decode_base64(finished.as_str().unwrap()).unwrap();
    let mut keys = bytes.windows(FINAL_WITNESS_KEY.len());
    let place = keys.rposition(|key| key == FINAL_WITNESS_KEY).unwrap();
    bytes[place + PLACE_IN_THE_SIGNATURE] ^= 1;
    let mut record = HASH_TYPE_KEY.to_vec();
    record.extend_from_slice(&[4, hash_type, 0, 0, 0]);
    bytes.splice(place..place, record);
    String::from_utf8(encode_base64(&bytes)).unwrap()
}

/// The final witness of the first input of `psbt`.
fn witness_of(daemon: &mut Daemon, psbt: &Value) -> Value {
    let decoded = daemon.expect("decodepsbt", &json!([psbt]));
    decoded["inputs"][0]["final_scriptwitness"].clone()
}

/// An input whose scripts are final asks nothing more of anybody: the hash type written beside them is not looked at.
#[test]
fn neutral_an_input_that_is_final_is_described_as_it_is() {
    const SIGHASH_SINGLE: u8 = 3;
    let mut daemon = owner("fund-final-input");
    let coin = first_coin(&mut daemon);
    let bare = daemon.expect("createpsbt", &json!([[coin], [{FOREIGN_ADDRESS: 49}]]));
    let private = descriptors(&mut daemon, true);
    let signed = daemon.expect("descriptorprocesspsbt", &json!([bare, private]));
    let finished = with_a_hash_type_beside_its_end(&signed["psbt"], SIGHASH_SINGLE);
    let witness = witness_of(&mut daemon, &json!(finished));

    let described = daemon.expect("utxoupdatepsbt", &json!([finished]));

    assert!(witness.is_array());
    assert_eq!(witness_of(&mut daemon, &described), witness);
}

/// Signatures are only dropped from a transaction when the caller says so.
#[test]
fn breaking_a_signed_transaction_becomes_no_psbt_unasked() {
    let mut daemon = owner("fund-signed");
    let coin = first_coin(&mut daemon);
    let outputs = json!([{FOREIGN_ADDRESS: 49}]);
    let raw = daemon.expect("createrawtransaction", &json!([[coin], outputs]));
    let bare = daemon.expect("converttopsbt", &json!([raw]));
    let signed = daemon.expect("signrawtransactionwithwallet", &json!([raw]));

    daemon.assert_refused(
        "converttopsbt",
        &json!([signed["hex"]]),
        DESERIALIZATION,
        "Inputs must not have scriptSigs and scriptWitnesses",
    );
    let dropped = daemon.expect("converttopsbt", &json!([signed["hex"], true]));
    assert_eq!(dropped, bare);
}

/// `send` refuses what would lose money or cannot be done, and nothing leaves the wallet.
#[test]
fn breaking_a_payment_that_cannot_be_made_is_not_sent() {
    let mut daemon = owner("fund-refused");
    let coin = first_coin(&mut daemon);
    let one = json!([{FOREIGN_ADDRESS: 1}]);
    let spent = daemon.expect("send", &json!([one, null, null, 5, {"inputs": [coin]}]));
    assert_eq!(spent["complete"], true);
    let waiting = daemon.expect("getrawmempool", &json!([]));
    assert_eq!(waiting, json!([spent["txid"]]));
    daemon.expect("generatetoaddress", &json!([1, FOREIGN_ADDRESS]));

    for (params, code, message) in [
        (
            json!([[{FOREIGN_ADDRESS: 1000}], null, null, 5]),
            WALLET_ERROR,
            "Insufficient funds",
        ),
        (
            json!([one, null, null, 100_000]),
            WALLET_ERROR,
            "Fee exceeds maximum configured by user (e.g. -maxtxfee, maxfeerate)",
        ),
        (
            json!([one, null, null, 5, {"inputs": [{"txid": "ab".repeat(32), "vout": 0}]}]),
            WALLET_ERROR,
            "Unable to find UTXO for external input",
        ),
        (
            json!([one, null, null, 5, {"fee_rate": 6}]),
            INVALID_PARAMETER,
            "Pass the fee_rate either as an argument, or in the options object, but not both",
        ),
        (
            json!([one, null, null, 5, {"change_position": 5}]),
            INVALID_PARAMETER,
            "changePosition out of bounds",
        ),
        (
            json!([one, null, null, 5, {"subtract_fee_from_outputs": [1]}]),
            INVALID_PARAMETER,
            "Invalid parameter 'subtract fee from output', position too large: 1",
        ),
        (
            json!([[], null, null, 5]),
            INVALID_PARAMETER,
            "TX must have at least one output",
        ),
    ] {
        daemon.assert_refused("send", &params, code, message);
    }
    // The coin that a block took is still the wallet's in its past: it is not spent again.
    let again = json!([one, null, null, 5, {"inputs": [coin]}]);
    let refusal = daemon.call("send", &again);
    let sent_twice = refusal.is_ok_and(|answer| {
        let now_waiting = daemon.expect("getrawmempool", &json!([]));
        now_waiting.as_array().unwrap().contains(&answer["txid"])
    });
    assert!(!sent_twice);
    assert_eq!(daemon.expect("getrawmempool", &json!([])), json!([]));
}

/// Only looking at a payment, or keeping it for oneself, sends nothing and locks nothing.
#[test]
fn neutral_a_payment_kept_back_leaves_the_wallet_as_it_was() {
    let mut daemon = owner("fund-kept-back");
    let before = daemon.expect("getbalances", &json!([]));
    let one = json!([{FOREIGN_ADDRESS: 1}]);

    let kept = daemon.expect(
        "send",
        &json!([one, null, null, 5, {"add_to_wallet": false}]),
    );
    let shown = daemon.expect("send", &json!([one, null, null, 5, {"psbt": true}]));

    for answer in [&kept, &shown] {
        assert_eq!(answer["complete"], true);
        assert!(answer["hex"].is_string() && answer["psbt"].is_string());
    }
    assert_eq!(daemon.expect("getrawmempool", &json!([])), json!([]));
    assert_eq!(daemon.expect("getbalances", &json!([])), before);
    assert_eq!(daemon.expect("listlockunspent", &json!([])), json!([]));
    let locking = json!([[], one, 0, {"fee_rate": 5, "lockUnspents": true}]);
    daemon.expect("walletcreatefundedpsbt", &locking);
    let locked = daemon.expect("listlockunspent", &json!([]));
    assert_eq!(locked.as_array().unwrap().len(), 1);
}

/// What the analysis says follows from what the PSBT holds.
#[test]
fn derived_the_analysis_says_what_is_wrong_or_missing() {
    let mut daemon = owner("fund-analysis");
    let coin = first_coin(&mut daemon);
    let too_much = daemon.expect("createpsbt", &json!([[coin], [{FOREIGN_ADDRESS: 51}]]));
    let public = descriptors(&mut daemon, false);
    let too_much = daemon.expect("utxoupdatepsbt", &json!([too_much, public]));
    let nothing = daemon.expect("createpsbt", &json!([[], [{FOREIGN_ADDRESS: 1}]]));

    let negative = daemon.expect("analyzepsbt", &json!([too_much]));
    let empty = daemon.expect("analyzepsbt", &json!([nothing]));

    assert_eq!(negative["fee"], -1.0);
    assert_eq!(
        negative["inputs"][0]["missing"]["signatures"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(empty["next"], "extractor");
    daemon.assert_refused(
        "analyzepsbt",
        &json!(["nothing"]),
        DESERIALIZATION,
        "TX decode failed invalid base64",
    );
    daemon.assert_refused(
        "createpsbt",
        &json!([[coin], [{FOREIGN_ADDRESS: 1}], 0, true, 2, 1]),
        INVALID_PARAMETER,
        "The PSBT version can only be 2 or 0",
    );
}
