//! The options that say how a wallet chooses its coins, on the node itself.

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
/// Paid to a script that its own hash does not tell.
const SCRIPT_ADDRESS: &str = "bcrt1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qzf4jry";
const MATURE: u32 = 101;
/// How many payments may wait one behind the other.
const LONGEST_CHAIN: usize = 3;

/// A node whose wallet `payer` was paid `amounts` at one address, each in a payment of its own.
fn paid_wallet(name: &str, amounts: &[u32], options: &[&str]) -> Daemon {
    let mut arguments = vec!["-connect=0", "-fallbackfee=0.0002"];
    arguments.extend(options);
    let mut node = Daemon::start_with(name, &arguments);
    // One wallet open at a time: a call then needs not say which.
    node.expect("createwallet", &json!(["payer"]));
    let paid = node.expect("getnewaddress", &json!([]));
    node.expect("unloadwallet", &json!(["payer"]));
    node.expect("createwallet", &json!(["miner"]));
    let own = node.expect("getnewaddress", &json!([]));
    node.expect("generatetoaddress", &json!([MATURE, own]));
    for amount in amounts {
        node.expect("sendtoaddress", &json!([paid, amount]));
    }
    node.expect("generatetoaddress", &json!([1, FOREIGN_ADDRESS]));
    node.expect("unloadwallet", &json!(["miner"]));
    node.expect("loadwallet", &json!(["payer"]));
    node
}

fn input_count(node: &mut Daemon, txid: &Value) -> usize {
    let payment = node.expect("gettransaction", &json!([txid, false, true]));
    payment["decoded"]["vin"].as_array().unwrap().len()
}

/// What narrows a list of coins is given in an object, or by its name like any other parameter.
#[test]
fn inverse_the_coins_listed_are_narrowed_by_name() {
    let mut node = paid_wallet("coins-by-name", &[1, 2], &[]);
    let in_an_object = json!([1, 9_999_999, [], true, {"minimumAmount": 1.5}]);

    let by_name = node.expect("listunspent", &json!({"minimumAmount": 1.5}));

    assert_eq!(by_name.as_array().unwrap().len(), 1);
    assert_eq!(by_name[0]["amount"], json!(2.0));
    assert_eq!(by_name, node.expect("listunspent", &in_an_object));
}

#[test]
fn passing_the_coins_of_one_address_are_spent_together_on_demand() {
    let mut node = paid_wallet("spent-together", &[1, 2], &["-avoidpartialspends"]);

    let sent = node.expect("sendtoaddress", &json!([FOREIGN_ADDRESS, 0.5]));

    assert_eq!(input_count(&mut node, &sent), 2);
}

#[test]
fn neutral_without_the_option_one_coin_is_enough() {
    let mut node = paid_wallet("spent-alone", &[1, 2], &[]);

    let sent = node.expect("sendtoaddress", &json!([FOREIGN_ADDRESS, 0.5]));

    assert_eq!(input_count(&mut node, &sent), 1);
}

/// One coin, so that each payment spends the change of the one before.
#[test]
fn breaking_a_chain_too_long_for_the_mempool_is_not_begun() {
    let longest = LONGEST_CHAIN.to_string();
    let ancestors = format!("-limitancestorcount={longest}");
    let descendants = format!("-limitdescendantcount={longest}");
    let limits = ["-walletrejectlongchains", &ancestors, &descendants];
    let mut node = paid_wallet("chain-too-long", &[1], &limits);
    let pay = json!([FOREIGN_ADDRESS, 0.01]);
    for _ in 0..LONGEST_CHAIN {
        node.expect("sendtoaddress", &pay);
    }

    node.assert_refused(
        "sendtoaddress",
        &pay,
        -6,
        "Unconfirmed UTXOs are available, but spending them creates a chain of transactions that will be rejected by the mempool",
    );

    let waiting = node.expect("getrawmempool", &json!([]));
    assert_eq!(waiting.as_array().unwrap().len(), LONGEST_CHAIN);
}

/// Without the option, the payment is made all the same, for whoever keeps longer chains.
#[test]
fn inverse_without_the_option_the_chain_goes_on() {
    let longest = LONGEST_CHAIN.to_string();
    let ancestors = format!("-limitancestorcount={longest}");
    let limits = ["-walletrejectlongchains=0", &ancestors];
    let mut node = paid_wallet("chain-goes-on", &[1], &limits);

    for _ in 0..=LONGEST_CHAIN {
        node.expect("sendtoaddress", &json!([FOREIGN_ADDRESS, 0.01]));
    }
}

/// A wallet that only watches an address has its coins, and not the script that spends them: that is what it says, rather
/// than that it is short of money.
#[test]
fn breaking_a_coin_whose_script_is_not_known_is_told() {
    let mut node = paid_wallet("watched-coin", &[2], &[]);
    node.expect("sendtoaddress", &json!([SCRIPT_ADDRESS, 1]));
    node.expect("generatetoaddress", &json!([1, FOREIGN_ADDRESS]));
    node.expect("unloadwallet", &json!(["payer"]));
    node.expect("createwallet", &json!(["watcher", true]));
    let described = node.expect(
        "getdescriptorinfo",
        &json!([format!("addr({SCRIPT_ADDRESS})")]),
    );
    let watched = json!([[{"desc": described["descriptor"], "timestamp": 0}]]);
    node.expect("importdescriptors", &watched);

    node.assert_refused(
        "walletcreatefundedpsbt",
        &json!([[], [{FOREIGN_ADDRESS: 0.5}], 0, {"changeAddress": FOREIGN_ADDRESS}]),
        -4,
        "Missing solving data for estimating transaction size",
    );
}

/// Whoever tells the weight of a coin wants it spent, though the payment to fund does not have it yet.
#[test]
fn passing_a_coin_whose_weight_is_told_is_spent() {
    let mut node = paid_wallet("weighed-coin", &[1, 2], &[]);
    let coins = node.expect("listunspent", &json!([]));
    let raw = node.expect(
        "createrawtransaction",
        &json!([[], [{FOREIGN_ADDRESS: 0.5}]]),
    );

    for coin in coins.as_array().unwrap() {
        let weighed = json!([{"txid": coin["txid"], "vout": coin["vout"], "weight": 272}]);
        let options = json!([raw, {"input_weights": weighed}]);
        let funded = node.expect("fundrawtransaction", &options);
        let decoded = node.expect("decoderawtransaction", &json!([funded["hex"]]));
        assert_eq!(decoded["vin"].as_array().unwrap().len(), 1);
        assert_eq!(decoded["vin"][0]["txid"], coin["txid"]);
    }
}

/// How the node of a paid wallet starts again: the wallet sends its payments itself, or keeps them.
const SENDING: [&str; 3] = ["-connect=0", "-fallbackfee=0.0002", "-wallet=payer"];
const KEEPING: [&str; 4] = [SENDING[0], SENDING[1], SENDING[2], "-walletbroadcast=0"];

fn waiting_payments(node: &mut Daemon) -> Value {
    node.expect("getrawmempool", &json!([]))
}

/// The wallet makes the payment and keeps it: nobody hears of it, even after a start, until its owner sends it.
#[test]
fn passing_a_wallet_that_sends_nothing_keeps_its_payment_for_its_owner() {
    let mut node = paid_wallet("kept-for-its-owner", &[2], &[]);
    node.restart(&KEEPING);

    let txid = node.expect("sendtoaddress", &json!([FOREIGN_ADDRESS, 0.5]));

    assert_eq!(waiting_payments(&mut node), json!([]));
    node.restart(&KEEPING);
    // The first answer of a wallet comes once it has sent what it had to.
    node.expect("getbalance", &json!([]));
    assert_eq!(waiting_payments(&mut node), json!([]));
    let kept = node.expect("gettransaction", &json!([txid]));
    assert_eq!(kept["confirmations"], 0);
    node.expect("sendrawtransaction", &json!([kept["hex"]]));
    assert_eq!(waiting_payments(&mut node), json!([txid]));
}

/// Let to send again, the wallet sends what it had kept.
#[test]
fn inverse_a_wallet_let_to_send_again_sends_what_it_kept() {
    let mut node = paid_wallet("sends-again", &[2], &[]);
    node.restart(&KEEPING);
    let txid = node.expect("sendtoaddress", &json!([FOREIGN_ADDRESS, 0.5]));
    assert_eq!(waiting_payments(&mut node), json!([]));

    node.restart(&SENDING);

    node.expect("getbalance", &json!([]));
    assert_eq!(waiting_payments(&mut node), json!([txid]));
}

/// The first block that a node makes after its start holds what its wallet had kept, and a wallet loaded later has sent
/// its own by the time the call answers.
#[test]
fn derived_a_kept_payment_is_sent_before_anything_is_asked_of_the_wallet() {
    let mut node = paid_wallet("sent-at-once", &[2], &[]);
    node.restart(&KEEPING);
    let first = node.expect("sendtoaddress", &json!([FOREIGN_ADDRESS, 0.5]));

    node.restart(&SENDING);
    let mined = node.expect("generatetoaddress", &json!([1, FOREIGN_ADDRESS]));
    let block = node.expect("getblock", &json!([mined[0]]));
    assert_eq!(block["tx"][1], first);

    node.restart(&KEEPING);
    let second = node.expect("sendtoaddress", &json!([FOREIGN_ADDRESS, 0.5]));
    node.restart(&["-connect=0"]);
    node.expect("loadwallet", &json!(["payer"]));
    assert_eq!(waiting_payments(&mut node), json!([second]));
}

/// The coins come by the type of their address, the oldest first, whatever the order in which they were paid.
#[test]
fn derived_the_coins_are_listed_by_the_type_of_their_address() {
    let mut node = Daemon::start_with("coins-by-type", &["-connect=0"]);
    node.expect("createwallet", &json!(["kinds"]));
    let kinds = ["bech32m", "bech32", "p2sh-segwit", "legacy"];
    let mut paid = Vec::new();
    for kind in kinds {
        let address = node.expect("getnewaddress", &json!(["", kind]));
        node.expect("generatetoaddress", &json!([1, address]));
        paid.push(address);
    }
    node.expect("generatetoaddress", &json!([MATURE, FOREIGN_ADDRESS]));

    let coins = node.expect("listunspent", &json!([]));

    let listed: Vec<Value> = coins
        .as_array()
        .unwrap()
        .iter()
        .map(|coin| coin["address"].clone())
        .collect();
    paid.reverse();
    assert_eq!(listed, paid);
}
