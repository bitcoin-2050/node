//! A wallet emptied to the satoshi, or by the coins named, and what it refuses to throw away.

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

const FOREIGN_ADDRESS: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
const OTHER_ADDRESS: &str = "bcrt1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqvg32hk";
const ARGUMENTS: [&str; 2] = ["-connect=0", "-fallbackfee=0.0001"];
/// Three coins can be spent.
const BLOCK_COUNT: u32 = 103;
const WALLET_ERROR: i64 = -4;
const NOT_ENOUGH: i64 = -6;
const INVALID_PARAMETER: i64 = -8;

fn owner(name: &str) -> Daemon {
    let mut daemon = Daemon::start_with(name, &ARGUMENTS);
    daemon.expect("createwallet", &json!(["owner"]));
    let address = daemon.expect("getnewaddress", &json!([]));
    daemon.expect("generatetoaddress", &json!([BLOCK_COUNT, address]));
    daemon
}

/// `sendall` at one satoshi per virtual byte, with `options`.
fn to_all(recipients: &Value, options: &Value) -> Value {
    json!([recipients, null, "unset", 1, options])
}

fn sats(value: &Value) -> i64 {
    let coins = value.as_f64().unwrap();
    #[allow(clippy::cast_possible_truncation, reason = "amounts of the tests fit")]
    let sats = (coins * 1e8).round() as i64;
    sats
}

/// Every coin goes, without change: what arrives and the fee are all there was.
#[test]
fn passing_a_wallet_is_emptied_to_the_satoshi() {
    let mut daemon = owner("sendall");

    let sent = daemon.expect("sendall", &to_all(&json!([FOREIGN_ADDRESS]), &json!({})));

    assert_eq!(sent["complete"], true);
    assert!(sent.get("hex").is_none(), "sent, not given back");
    let known = daemon.expect("gettransaction", &json!([sent["txid"], null, true]));
    let decoded = &known["decoded"];
    assert_eq!(decoded["vin"].as_array().unwrap().len(), 3);
    assert_eq!(decoded["vout"].as_array().unwrap().len(), 1);
    let received = sats(&decoded["vout"][0]["value"]);
    assert_eq!(received - sats(&known["fee"]), 150 * 100_000_000);
    let vsize = decoded["vsize"].as_i64().unwrap();
    assert!((vsize..=vsize + 3).contains(&-sats(&known["fee"])));
    assert_eq!(daemon.expect("getbalance", &json!([])), 0.0);
    assert_eq!(
        daemon.expect("getrawmempool", &json!([])),
        json!([sent["txid"]])
    );
}

/// An amount asked is paid as it is; the others share the rest, the first one with what does not divide.
#[test]
fn derived_what_is_left_is_shared_between_the_others() {
    let mut daemon = owner("sendall-shared");
    let third = daemon.expect("getnewaddress", &json!([]));
    let recipients = json!([{FOREIGN_ADDRESS: 7.25}, OTHER_ADDRESS, third]);

    let made = daemon.expect(
        "sendall",
        &to_all(&recipients, &json!({"add_to_wallet": false})),
    );

    let decoded = daemon.expect("decoderawtransaction", &json!([made["hex"]]));
    let paid: Vec<i64> = (0..3)
        .map(|index| sats(&decoded["vout"][index]["value"]))
        .collect();
    assert_eq!(paid[0], 725_000_000);
    assert!((0..=1).contains(&(paid[1] - paid[2])), "{paid:?}");
    let verdict = daemon.expect("testmempoolaccept", &json!([[made["hex"]]]));
    assert_eq!(verdict[0]["allowed"], true);
}

/// A transaction asked back is neither sent nor kept: the coins are all still there.
#[test]
fn neutral_a_transaction_given_back_changes_nothing() {
    let mut daemon = owner("sendall-given-back");
    for options in [json!({"add_to_wallet": false}), json!({"psbt": true})] {
        let made = daemon.expect("sendall", &to_all(&json!([FOREIGN_ADDRESS]), &options));
        assert_eq!(made["complete"], true);
        let from_psbt = daemon.expect("finalizepsbt", &json!([made["psbt"]]));
        assert_eq!(from_psbt["hex"], made["hex"]);
        assert_eq!(daemon.expect("getbalance", &json!([])), 150.0);
        assert_eq!(daemon.expect("getrawmempool", &json!([])), json!([]));
    }
    let locked = json!({"add_to_wallet": false, "lock_unspents": true});
    daemon.expect("sendall", &to_all(&json!([FOREIGN_ADDRESS]), &locked));
    let left = daemon.expect("listunspent", &json!([]));
    assert_eq!(left, json!([]), "set aside until they are unlocked");
}

/// The coins named, and no other.
#[test]
fn inverse_only_the_coins_named_leave() {
    let mut daemon = owner("sendall-named");
    let coins = daemon.expect("listunspent", &json!([]));
    let named = json!([{"txid": coins[0]["txid"], "vout": coins[0]["vout"]}]);

    daemon.expect(
        "sendall",
        &to_all(&json!([FOREIGN_ADDRESS]), &json!({"inputs": named})),
    );

    assert_eq!(daemon.expect("getbalance", &json!([])), 100.0);
    let spent = format!(
        "Input not available. UTXO ({}:{}) was already spent.",
        coins[0]["txid"].as_str().unwrap(),
        coins[0]["vout"]
    );
    let again = to_all(&json!([FOREIGN_ADDRESS]), &json!({"inputs": named}));
    daemon.assert_refused("sendall", &again, INVALID_PARAMETER, &spent);
}

/// `send_max` leaves behind a coin that costs more to spend than it is worth; without it, the coin goes.
#[test]
fn neutral_a_coin_worth_less_than_its_fee_stays_when_asked() {
    let mut daemon = owner("sendall-dust");
    let own_address = daemon.expect("getnewaddress", &json!([]));
    let crumb = json!([own_address, 0.000_004]);
    daemon.expect("sendtoaddress", &crumb);
    daemon.expect("generatetoaddress", &json!([1, FOREIGN_ADDRESS]));
    let at_ten = |options: Value| json!([[FOREIGN_ADDRESS], null, "unset", 10, options]);
    let given_back = json!({"add_to_wallet": false});
    let coins_before = daemon.expect("listunspent", &json!([]));

    let everything = daemon.expect("sendall", &at_ten(given_back));
    daemon.expect("sendall", &at_ten(json!({"send_max": true})));

    let decoded = daemon.expect("decoderawtransaction", &json!([everything["hex"]]));
    let coin_count = coins_before.as_array().unwrap().len();
    assert_eq!(decoded["vin"].as_array().unwrap().len(), coin_count);
    let coins_left = daemon.expect("listunspent", &json!([0]));
    assert_eq!(coins_left.as_array().unwrap().len(), 1);
    assert_eq!(sats(&coins_left[0]["amount"]), 400);
}

/// A miner takes a parent and its child together: the child pays what the parent lacks.
#[test]
fn derived_the_fee_makes_up_for_a_parent_that_pays_too_little() {
    let mut daemon = owner("sendall-parent");
    let own_address = daemon.expect("getnewaddress", &json!([]));
    let slow = json!({"address": own_address, "amount": 1, "fee_rate": 1});
    let parent = daemon.expect("sendtoaddress", &slow);

    let sent = daemon.expect("sendall", &json!([[FOREIGN_ADDRESS], null, "unset", 20]));

    let mut package = (0, 0);
    for txid in [&parent, &sent["txid"]] {
        let entry = daemon.expect("getmempoolentry", &json!([txid]));
        package.0 += sats(&entry["fees"]["base"]);
        package.1 += entry["vsize"].as_i64().unwrap();
    }
    let (fee_sats, vsize) = package;
    assert!(
        (20 * vsize..21 * vsize).contains(&fee_sats),
        "{fee_sats} sats for {vsize} vB"
    );
}

/// Nothing leaves when the call is not what its author can have meant.
#[test]
fn breaking_an_impossible_or_absurd_call_sends_nothing() {
    let mut daemon = owner("sendall-refused");
    let one = json!([FOREIGN_ADDRESS]);
    for (params, code, message) in [
        (
            to_all(&json!([{FOREIGN_ADDRESS: 1}]), &json!({})),
            INVALID_PARAMETER,
            "Must provide at least one address without a specified amount",
        ),
        (
            to_all(&json!([FOREIGN_ADDRESS, FOREIGN_ADDRESS]), &json!({})),
            INVALID_PARAMETER,
            "Invalid parameter, duplicated address: bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080",
        ),
        (
            to_all(&json!([{OTHER_ADDRESS: 150}, FOREIGN_ADDRESS]), &json!({})),
            NOT_ENOUGH,
            "Insufficient funds for fees after creating specified outputs.",
        ),
        (
            to_all(&json!([{OTHER_ADDRESS: 151}, FOREIGN_ADDRESS]), &json!({})),
            NOT_ENOUGH,
            "Assigned more value to outputs than available funds.",
        ),
        (
            json!([one, null, "unset", 60_000]),
            WALLET_ERROR,
            "Fee exceeds maximum configured by user (e.g. -maxtxfee, maxfeerate)",
        ),
    ] {
        daemon.assert_refused("sendall", &params, code, message);
    }
    assert_eq!(daemon.expect("getrawmempool", &json!([])), json!([]));
    assert_eq!(daemon.expect("getbalance", &json!([])), 150.0);
}

/// Options that contradict each other are refused, and nothing leaves either.
#[test]
fn breaking_options_that_contradict_each_other_send_nothing() {
    let mut daemon = owner("sendall-options");
    let one = json!([FOREIGN_ADDRESS]);
    let unknown = json!([{"txid": "ab".repeat(32), "vout": 0}]);
    let not_ours = format!(
        "Input not found. UTXO ({}:0) is not part of wallet.",
        "ab".repeat(32)
    );
    for (params, code, message) in [
        (json!([one, 6]), INVALID_PARAMETER, "Specify estimate_mode"),
        (
            json!([one, null, null, 1, {"fee_rate": 2}]),
            INVALID_PARAMETER,
            "Pass the fee_rate either as an argument, or in the options object, but not both",
        ),
        (
            to_all(&one, &json!({"inputs": unknown})),
            INVALID_PARAMETER,
            &not_ours,
        ),
        (
            to_all(&one, &json!({"inputs": [], "send_max": true})),
            INVALID_PARAMETER,
            "Cannot combine send_max with specific inputs.",
        ),
        (
            to_all(&one, &json!({"minconf": 1000})),
            NOT_ENOUGH,
            "Total value of UTXO pool too low to pay for transaction. Try using lower feerate or excluding uneconomic UTXOs with 'send_max' option.",
        ),
        (
            to_all(&one, &json!({"changeAddress": FOREIGN_ADDRESS})),
            INVALID_PARAMETER,
            "Use change_address instead of changeAddress",
        ),
    ] {
        daemon.assert_refused("sendall", &params, code, message);
    }
    assert_eq!(daemon.expect("getrawmempool", &json!([])), json!([]));
    assert_eq!(daemon.expect("getbalance", &json!([])), 150.0);
}
