//! A transaction made by hand: put together, funded, signed by a wallet or by keys alone, joined
//! from halves, and looked at before it is sent.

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
/// The secret numbers 1, 2 and 3 as private keys, and their public keys: nobody keeps a coin on them.
const PRIVATE_KEYS: [&str; 3] = [
    "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87JcbXMTcA",
    "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87K7XCyj5v",
    "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87KcLPVfXz",
];
const PUBLIC_KEYS: [&str; 3] = [
    "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
    "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
    "02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9",
];
const MISC: i64 = -1;
const WALLET_ERROR: i64 = -4;
const INVALID_ADDRESS: i64 = -5;
const INVALID_PARAMETER: i64 = -8;
const UNLOCK_NEEDED: i64 = -13;
const DESERIALIZATION: i64 = -22;
const VERIFY: i64 = -25;

/// A wallet with two coins of 50 to spend.
fn owner(name: &str) -> Daemon {
    let mut daemon = Daemon::start_with(name, &["-connect=0"]);
    daemon.expect("createwallet", &json!(["owner"]));
    let address = daemon.expect("getnewaddress", &json!([]));
    daemon.expect("generatetoaddress", &json!([102, address]));
    daemon
}

/// Every coin of the wallet, as inputs.
fn coins(daemon: &mut Daemon) -> Vec<Value> {
    let listed = daemon.expect("listunspent", &json!([]));
    let listed = listed.as_array().unwrap();
    let named = |coin: &Value| json!({"txid": coin["txid"], "vout": coin["vout"]});
    listed.iter().map(named).collect()
}

fn is_allowed(daemon: &mut Daemon, hex: &Value) -> bool {
    let verdict = daemon.expect("testmempoolaccept", &json!([[hex], 0]));
    verdict[0]["allowed"] == true
}

/// From nothing to the mempool: the outputs, coins of the wallet to pay them, its signatures.
#[test]
fn passing_a_transaction_is_made_funded_signed_and_sent() {
    let mut daemon = owner("raw-whole-way");
    let outputs = json!([{FOREIGN_ADDRESS: "1.5"}, {"data": "00ff"}]);

    let bare = daemon.expect("createrawtransaction", &json!([[], outputs]));
    let funded = daemon.expect("fundrawtransaction", &json!([bare, {"fee_rate": 3}]));
    let change = daemon.expect("simulaterawtransaction", &json!([[funded["hex"]]]));
    let signed = daemon.expect("signrawtransactionwithwallet", &json!([funded["hex"]]));

    assert_eq!(signed["complete"], true);
    let sent = daemon.expect("sendrawtransaction", &json!([signed["hex"]]));
    let entry = daemon.expect("getmempoolentry", &json!([sent]));
    assert_eq!(entry["fees"]["base"], funded["fee"]);
    let lost = 1.5 + funded["fee"].as_f64().unwrap();
    assert!((change["balance_change"].as_f64().unwrap() + lost).abs() < 1e-9);
    assert_eq!(
        daemon.expect("getbalance", &json!([])).as_f64(),
        Some(100.0 - lost)
    );
}

/// Without an input yet, a transaction is one to complete, not one to send: the commands that send, judge or mine it say so in the words that
/// tell what is missing, and those that complete it take it.
#[test]
fn breaking_a_transaction_without_an_input_is_not_read_by_the_commands_that_send_it() {
    let mut daemon = owner("raw-no-input");
    let outputs = json!([{FOREIGN_ADDRESS: "1.5"}]);
    let bare = daemon.expect("createrawtransaction", &json!([[], outputs]));
    let text = bare.as_str().unwrap();
    let advice = "Make sure the tx has at least one input.";
    let in_a_list = format!("TX decode failed: {text} {advice}");

    for (method, params, message) in [
        (
            "sendrawtransaction",
            json!([bare]),
            format!("TX decode failed. {advice}"),
        ),
        ("testmempoolaccept", json!([[bare]]), in_a_list.clone()),
        ("submitpackage", json!([[bare, bare]]), in_a_list),
        (
            "generateblock",
            json!([FOREIGN_ADDRESS, [bare]]),
            format!("Transaction decode failed for {text}. {advice}"),
        ),
    ] {
        daemon.assert_refused(method, &params, DESERIALIZATION, &message);
    }

    let read = daemon.expect("decoderawtransaction", &json!([bare]));
    assert_eq!(read["vin"], json!([]));
    daemon.expect("simulaterawtransaction", &json!([[bare]]));
}

/// Two of three keys sign the same transaction apart: joined, in either order, it is whole.
#[test]
fn inverse_halves_signed_apart_join_into_one_transaction() {
    let mut daemon = owner("raw-halves");
    for kind in ["legacy", "p2sh-segwit", "bech32"] {
        let shared = daemon.expect("createmultisig", &json!([2, PUBLIC_KEYS, kind]));
        let paid = json!({"address": shared["address"], "amount": 1, "fee_rate": 2});
        let txid = daemon.expect("sendtoaddress", &paid);
        let wallet_view = daemon.expect("gettransaction", &json!([txid, false, true]));
        let found = wallet_view["decoded"]["vout"].as_array().unwrap();
        let output = found
            .iter()
            .find(|output| output["scriptPubKey"]["address"] == shared["address"])
            .unwrap();
        let coin = json!({"txid": txid, "vout": output["n"], "scriptPubKey": output["scriptPubKey"]["hex"], "amount": 1, "redeemScript": shared["redeemScript"]});
        let spend = daemon.expect(
            "createrawtransaction",
            &json!([[{"txid": txid, "vout": output["n"]}], [{FOREIGN_ADDRESS: "0.999"}]]),
        );
        let mut halves = Vec::new();
        for key in [PRIVATE_KEYS[0], PRIVATE_KEYS[2]] {
            let half = daemon.expect("signrawtransactionwithkey", &json!([spend, [key], [coin]]));
            assert_eq!(half["complete"], false, "{kind}");
            halves.push(half["hex"].clone());
        }

        let joined = daemon.expect("combinerawtransaction", &json!([halves]));
        halves.reverse();
        let reversed = daemon.expect("combinerawtransaction", &json!([halves]));

        assert!(!is_allowed(&mut daemon, &halves[0]), "{kind}");
        assert!(is_allowed(&mut daemon, &joined), "{kind}");
        assert_eq!(joined, reversed, "{kind}");
    }
}

/// What the caller tells of a coin has to be true of it, and no key signs what it does not own.
#[test]
fn breaking_a_coin_told_wrong_or_a_key_that_is_not_its_own_signs_nothing() {
    let mut daemon = owner("raw-refused");
    let own_coin = coins(&mut daemon)[0].clone();
    let outputs = json!([{FOREIGN_ADDRESS: 1}]);
    let spend = daemon.expect("createrawtransaction", &json!([[own_coin], outputs]));
    let unknown = json!({"txid": "ab".repeat(32), "vout": 0});
    let of_unknown = daemon.expect("createrawtransaction", &json!([[unknown], outputs]));
    let told = |more: &Value| {
        let mut coin = unknown.clone();
        coin["scriptPubKey"] = json!("a914000000000000000000000000000000000000000087");
        coin["amount"] = json!(1);
        for (name, value) in more.as_object().unwrap() {
            coin[name] = value.clone();
        }
        json!([of_unknown, [PRIVATE_KEYS[0]], [coin]])
    };
    let mut other_script = own_coin.clone();
    other_script["scriptPubKey"] = json!("51");
    for (params, code, message) in [
        (
            told(&json!({})),
            INVALID_PARAMETER,
            "Missing redeemScript/witnessScript",
        ),
        (
            told(&json!({"redeemScript": "51"})),
            INVALID_PARAMETER,
            "redeemScript/witnessScript does not match scriptPubKey",
        ),
        (
            told(&json!({"vout": -1})),
            DESERIALIZATION,
            "vout cannot be negative",
        ),
        (
            json!([of_unknown, ["nothing"]]),
            INVALID_ADDRESS,
            "Invalid private key",
        ),
    ] {
        daemon.assert_refused("signrawtransactionwithkey", &params, code, message);
    }
    let mismatch = daemon
        .call(
            "signrawtransactionwithwallet",
            &json!([spend, [other_script]]),
        )
        .unwrap_err();
    assert!(
        mismatch
            .to_string()
            .contains("Previous output scriptPubKey mismatch")
    );
    daemon.assert_refused(
        "combinerawtransaction",
        &json!([[of_unknown, of_unknown]]),
        VERIFY,
        "Input not found or already spent",
    );
}

/// A key that is not the coin's leaves the transaction as it was, and says so.
#[test]
fn breaking_a_stranger_signs_nothing_and_an_unknown_coin_is_named() {
    let mut daemon = owner("raw-stranger");
    let own_coin = coins(&mut daemon)[0].clone();
    let unknown = json!({"txid": "ab".repeat(32), "vout": 0});
    let outputs = json!([{FOREIGN_ADDRESS: 1}]);
    let spend = daemon.expect("createrawtransaction", &json!([[own_coin], outputs]));
    let of_unknown = daemon.expect("createrawtransaction", &json!([[unknown], outputs]));

    let by_a_stranger = daemon.expect(
        "signrawtransactionwithkey",
        &json!([spend, [PRIVATE_KEYS[0]]]),
    );
    let nobody_knows = daemon.expect("signrawtransactionwithwallet", &json!([of_unknown]));

    assert_eq!(by_a_stranger["complete"], false);
    assert_eq!(by_a_stranger["hex"], spend);
    let error = &nobody_knows["errors"][0];
    assert_eq!(error["txid"], unknown["txid"]);
    assert_eq!(error["error"], "Input not found or already spent");
}

/// A segwit signature covers the amount: without it nobody could tell the fee that is paid. And two
/// transactions are not made into one.
#[test]
fn breaking_an_amount_nobody_gave_or_another_transaction_stops_everything() {
    let mut daemon = owner("raw-no-amount");
    let address = daemon.expect("getnewaddress", &json!([]));
    let script = daemon.expect("getaddressinfo", &json!([address]))["scriptPubKey"].clone();
    let unknown = json!({"txid": "ab".repeat(32), "vout": 0});
    let mut told = unknown.clone();
    told["scriptPubKey"] = script.clone();
    let spend = |payer: &mut Daemon, amount: &str| {
        let outputs = json!([{FOREIGN_ADDRESS: amount}]);
        payer.expect("createrawtransaction", &json!([[unknown], outputs]))
    };
    let one = spend(&mut daemon, "1");
    let other = spend(&mut daemon, "2");

    let mut shown_script = script.as_str().unwrap().to_owned();
    shown_script.truncate(30);
    let no_amount =
        format!("Missing amount for CTxOut(nValue=21000000.00000000, scriptPubKey={shown_script})");
    daemon.assert_refused(
        "signrawtransactionwithwallet",
        &json!([one, [told]]),
        -3,
        &no_amount,
    );
    told["amount"] = json!(3);
    let signed = daemon.expect("signrawtransactionwithwallet", &json!([one, [told]]));
    assert_eq!(signed["complete"], true);
    daemon.assert_refused(
        "combinerawtransaction",
        &json!([[one, other]]),
        INVALID_PARAMETER,
        "Transaction number 2 not compatible with first transaction",
    );
}

/// Nothing is funded beyond what the wallet has, at an absurd fee, or with a coin it cannot spend.
#[test]
fn breaking_a_transaction_that_cannot_be_paid_is_not_funded() {
    let mut daemon = owner("raw-unfunded");
    let funding = |payer: &mut Daemon, inputs: &Value, amount: &str| {
        let outputs = json!([{FOREIGN_ADDRESS: amount}]);
        payer.expect("createrawtransaction", &json!([inputs, outputs]))
    };
    let modest = funding(&mut daemon, &json!([]), "1");
    let too_much = funding(&mut daemon, &json!([]), "101");
    let stranger = funding(
        &mut daemon,
        &json!([{"txid": "ab".repeat(32), "vout": 0}]),
        "1",
    );
    let own_coin = coins(&mut daemon)[0].clone();
    let one_coin_short = funding(&mut daemon, &json!([own_coin]), "50");
    for (hex, options, message) in [
        (&too_much, json!({"fee_rate": 2}), "Insufficient funds"),
        (
            &stranger,
            json!({"fee_rate": 2}),
            "Unable to find UTXO for external input",
        ),
        (
            &one_coin_short,
            json!({"fee_rate": 2, "add_inputs": false}),
            "The preselected coins total amount does not cover the transaction target. Please allow other inputs to be automatically selected or include more coins manually",
        ),
        (
            &modest,
            json!({"fee_rate": 100_000}),
            "Fee exceeds maximum configured by user (e.g. -maxtxfee, maxfeerate)",
        ),
        (
            &modest,
            json!({"fee_rate": 2, "max_tx_weight": 300}),
            "The inputs size exceeds the maximum weight. Please try sending a smaller amount or manually consolidating your wallet's UTXOs",
        ),
    ] {
        daemon.assert_refused(
            "fundrawtransaction",
            &json!([hex, options]),
            WALLET_ERROR,
            message,
        );
    }
    let overflow = json!([[], [{FOREIGN_ADDRESS: "21000000.00000001"}]]);
    daemon.assert_refused("createrawtransaction", &overflow, -3, "Amount out of range");
}

/// A locked wallet signs nothing by hand, and what it already did not lose stays its own.
#[test]
fn neutral_a_locked_wallet_changes_nothing_and_looking_costs_nothing() {
    let mut daemon = owner("raw-locked");
    let own_coin = coins(&mut daemon)[0].clone();
    let address = daemon.expect("getnewaddress", &json!([]));
    let to_itself = json!([[own_coin], [{address.as_str().unwrap(): "49.9"}]]);
    let spend = daemon.expect("createrawtransaction", &to_itself);
    daemon.expect("encryptwallet", &json!(["nine words"]));

    daemon.assert_refused(
        "signrawtransactionwithwallet",
        &json!([spend]),
        UNLOCK_NEEDED,
        "Error: Please enter the wallet passphrase with walletpassphrase first.",
    );
    let seen = daemon.expect("simulaterawtransaction", &json!([[spend]]));

    assert!((seen["balance_change"].as_f64().unwrap() + 0.1).abs() < 1e-9);
    assert_eq!(daemon.expect("getbalance", &json!([])), 100.0);
    daemon.assert_refused(
        "simulaterawtransaction",
        &json!([[spend, spend]]),
        INVALID_PARAMETER,
        "Transaction(s) are spending the same output more than once",
    );
}

/// The addresses of several keys are those the standard gives them, whatever makes them.
#[test]
fn derived_a_shared_address_says_what_it_is() {
    let mut daemon = Daemon::start("raw-multisig");
    let made = daemon.expect("createmultisig", &json!([2, PUBLIC_KEYS, "bech32"]));
    let descriptor = made["descriptor"].as_str().unwrap();

    let derived = daemon.expect("deriveaddresses", &json!([descriptor]));
    let decoded = daemon.expect("decodescript", &json!([made["redeemScript"]]));

    assert_eq!(derived[0], made["address"]);
    assert_eq!(decoded["segwit"]["address"], made["address"]);
    assert!(descriptor.starts_with("wsh(multi(2,"));
    let too_many =
        "Number of keys involved in the multisignature address creation > 20\nReduce the number";
    let too_long = "redeemScript exceeds size limit: 547 > 520";
    for (key_count, message) in [(21, too_many), (16, too_long)] {
        let keys = vec![PUBLIC_KEYS[0]; key_count];
        daemon.assert_refused(
            "createmultisig",
            &json!([1, keys]),
            INVALID_PARAMETER,
            message,
        );
    }
    let too_few = "not enough keys supplied (got 3 keys, but need at least 4 to redeem)";
    daemon.assert_refused(
        "createmultisig",
        &json!([4, PUBLIC_KEYS]),
        INVALID_PARAMETER,
        too_few,
    );
    daemon.assert_refused(
        "createmultisig",
        &json!([3_000_000_000_u64, PUBLIC_KEYS]),
        MISC,
        "JSON integer out of range",
    );
}
