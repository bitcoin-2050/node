//! What a node is told to keep and to relay, on the node itself: the same payment is refused by one node
//! and kept by another, and the block that holds it is good for both.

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
const KEYS: [&str; 2] = [
    "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
    "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
];
const REWARD: f64 = 50.0;

/// A node whose wallet has one reward to spend, and every block it mined.
fn miner(name: &str) -> (Daemon, Vec<Value>) {
    let mut daemon = Daemon::start(name);
    daemon.expect("createwallet", &json!(["miner"]));
    let address = daemon.expect("getnewaddress", &json!([]));
    let mined = daemon.expect("generatetoaddress", &json!([101, address]));
    let mut blocks = Vec::new();
    for block_hash in mined.as_array().unwrap() {
        blocks.push(daemon.expect("getblock", &json!([block_hash, 0])));
    }
    (daemon, blocks)
}

/// A payment signed by the wallet, that spends its only coin on `outputs`.
fn payment(miner: &mut Daemon, outputs: &Value) -> Value {
    let coin = miner.expect("listunspent", &json!([]))[0].clone();
    let spent = json!([{"txid": coin["txid"], "vout": coin["vout"]}]);
    let made = miner.expect("createrawtransaction", &json!([spent, outputs]));
    miner.expect("signrawtransactionwithwallet", &json!([made]))["hex"].clone()
}

/// Why the node does not keep `transaction`, `None` when it would.
fn refusal(daemon: &mut Daemon, transaction: &Value) -> Option<String> {
    let judged = daemon.expect("testmempoolaccept", &json!([[transaction], 0]));
    judged[0]["reject-reason"].as_str().map(str::to_owned)
}

/// Checks that a node with `options` refuses for `reason` what a node without them keeps, and that it
/// takes the block that holds it.
fn assert_only_relay_changes(name: &str, options: &[&str], outputs: &Value, reason: &str) {
    let (mut miner, blocks) = miner(name);
    let mut all_options = vec!["-connect=0"];
    all_options.extend_from_slice(options);
    let mut strict = Daemon::start_with(&format!("{name}-strict"), &all_options);
    for block in &blocks {
        assert_eq!(strict.expect("submitblock", &json!([block])), Value::Null);
    }
    let payment = payment(&mut miner, outputs);
    assert_eq!(refusal(&mut miner, &payment), None);
    assert_eq!(refusal(&mut strict, &payment).as_deref(), Some(reason));

    let made = miner.expect("generateblock", &json!([FOREIGN_ADDRESS, [payment]]));
    let block = miner.expect("getblock", &json!([made["hash"], 0]));

    assert_eq!(strict.expect("submitblock", &json!([block])), Value::Null);
    assert_eq!(strict.expect("getbestblockhash", &json!([])), made["hash"]);
}

/// The outputs of a payment that carries `bytes` of data.
fn with_data(bytes: usize) -> Value {
    json!([{FOREIGN_ADDRESS: 49.999}, {"data": "ab".repeat(bytes)}])
}

#[test]
fn neutral_a_payment_with_data_is_good_in_a_block() {
    let options = ["-datacarrier=0"];
    assert_only_relay_changes("policy-data", &options, &with_data(20), "datacarrier");
}

#[test]
fn neutral_a_payment_with_more_data_than_relayed_is_good_in_a_block() {
    let options = ["-datacarriersize=83"];
    assert_only_relay_changes("policy-data-size", &options, &with_data(200), "datacarrier");
}

#[test]
fn neutral_a_payment_too_cheap_to_be_relayed_is_good_in_a_block() {
    let options = ["-minrelaytxfee=0.01"];
    let outputs = json!([{FOREIGN_ADDRESS: 49.9999}]);
    let reason = "min relay fee not met";
    assert_only_relay_changes("policy-fee", &options, &outputs, reason);
}

/// A mempool that keeps nothing refuses each payment, never a block.
#[test]
fn neutral_a_payment_without_room_to_wait_is_good_in_a_block() {
    let options = ["-maxmempool=0"];
    let outputs = json!([{FOREIGN_ADDRESS: 49.9999}]);
    let (mut miner, blocks) = miner("policy-room");
    let mut strict = Daemon::start_with("policy-room-strict", &["-connect=0", options[0]]);
    for block in &blocks {
        strict.expect("submitblock", &json!([block]));
    }
    let payment = payment(&mut miner, &outputs);
    assert!(
        strict
            .call("sendrawtransaction", &json!([payment, 0]))
            .is_err()
    );
    assert_eq!(strict.expect("getrawmempool", &json!([])), json!([]));

    let made = miner.expect("generateblock", &json!([FOREIGN_ADDRESS, [payment]]));
    let block = miner.expect("getblock", &json!([made["hash"], 0]));

    assert_eq!(strict.expect("submitblock", &json!([block])), Value::Null);
}

/// What the options say is what `getmempoolinfo` and `getmininginfo` answer.
#[test]
fn derived_the_node_tells_its_limits() {
    let options = [
        "-connect=0",
        "-maxmempool=7",
        "-minrelaytxfee=0.00005",
        "-datacarriersize=83",
        "-permitbaremultisig=0",
        "-blockmintxfee=0.00003",
    ];
    let mut daemon = Daemon::start_with("policy-told", &options);

    let mempool = daemon.expect("getmempoolinfo", &json!([]));
    assert_eq!(mempool["maxmempool"], 7_000_000);
    assert_eq!(mempool["minrelaytxfee"].as_f64(), Some(0.000_05));
    assert_eq!(mempool["maxdatacarriersize"], 83);
    assert_eq!(mempool["permitbaremultisig"], false);
    let mining = daemon.expect("getmininginfo", &json!([]));
    assert_eq!(mining["blockmintxfee"].as_f64(), Some(0.000_03));
}

/// A payment that pays less than the miner wants waits, and leaves the block to those that pay.
#[test]
fn passing_a_block_is_made_of_the_payments_that_pay_enough() {
    let options = ["-connect=0", "-blockmintxfee=0.0002"];
    let mut daemon = Daemon::start_with("policy-block", &options);
    daemon.expect("createwallet", &json!(["miner"]));
    let address = daemon.expect("getnewaddress", &json!([]));
    daemon.expect("generatetoaddress", &json!([102, address]));
    let unspent = daemon.expect("listunspent", &json!([]));
    let mut sent = Vec::new();
    for (coin, fee_paid) in unspent.as_array().unwrap().iter().zip([0.000_01, 0.001]) {
        let inputs = json!([{"txid": coin["txid"], "vout": coin["vout"]}]);
        let outputs = json!([{FOREIGN_ADDRESS: REWARD - fee_paid}]);
        let unsigned = daemon.expect("createrawtransaction", &json!([inputs, outputs]));
        let signed = daemon.expect("signrawtransactionwithwallet", &json!([unsigned]));
        let signed = signed["hex"].clone();
        sent.push(daemon.expect("sendrawtransaction", &json!([signed, 0])));
    }

    let mined = daemon.expect("generatetoaddress", &json!([1, FOREIGN_ADDRESS]));

    let block = daemon.expect("getblock", &json!([mined[0]]));
    assert_eq!(block["tx"].as_array().unwrap().len(), 2);
    assert_eq!(block["tx"][1], sent[1]);
    assert_eq!(daemon.expect("getrawmempool", &json!([])), json!([sent[0]]));
}

/// The payments of the next block, as `daemon` gives it to a miner.
fn payments_to_mine(daemon: &mut Daemon) -> Vec<Value> {
    let template = daemon.expect("getblocktemplate", &json!([{"rules": ["segwit"]}]));
    let transactions = template["transactions"].as_array().unwrap().iter();
    transactions.map(|taken| taken["txid"].clone()).collect()
}

/// A payment that came a moment ago is left to a later block when the miner says so, and is in the next one otherwise.
#[test]
fn inverse_a_payment_that_has_just_come_is_mined_unless_its_age_is_asked() {
    let (mut daemon, _) = miner("policy-young");
    let payment = payment(&mut daemon, &json!([{FOREIGN_ADDRESS: 49.999}]));
    let sent = [daemon.expect("sendrawtransaction", &json!([payment]))];
    assert_eq!(payments_to_mine(&mut daemon), sent);

    // Read again from the file, the payment has come at the start.
    let a_minute_old = "-blockminpaymentage=60000";
    daemon.restart(&["-connect=0", "-disablewallet", a_minute_old]);

    assert_eq!(daemon.expect("getrawmempool", &json!([])), json!(sent));
    assert_eq!(payments_to_mine(&mut daemon), [] as [Value; 0]);
}

/// With `-persistmempool=0`, the payments are neither written at the stop nor read at the start.
#[test]
fn inverse_the_payments_that_wait_are_forgotten_when_told_so() {
    let (mut daemon, _) = miner("policy-forget");
    let payment = payment(&mut daemon, &json!([{FOREIGN_ADDRESS: 49.999}]));
    let txid = daemon.expect("sendrawtransaction", &json!([payment]));

    daemon.restart(&["-connect=0", "-persistmempool=0", "-disablewallet"]);
    assert_eq!(daemon.expect("getrawmempool", &json!([])), json!([]));
    daemon.restart(&["-connect=0", "-disablewallet"]);

    // The first stop wrote the file, and the second left it alone.
    assert_eq!(daemon.expect("getrawmempool", &json!([])), json!([txid]));
}

/// A node that keeps no payment is done with them as soon as it answers: its estimator lacks blocks, and says so rather
/// than ask to wait.
#[test]
fn derived_a_node_that_keeps_no_payment_does_not_wait_for_them() {
    let options = ["-connect=0", "-persistmempool=0"];
    let mut daemon = Daemon::start_with("policy-nothing-to-load", &options);

    assert_eq!(daemon.expect("getmempoolinfo", &json!([]))["loaded"], true);
    let asked = json!([1, "economical", {"fee_rate_estimator": "mempool_policy"}]);
    let estimate = daemon.expect("estimatesmartfee", &asked);

    let reason = "mempool_policy: Not enough recent block data for fee rate estimation";
    assert_eq!(estimate["errors"], json!([reason]));
}

/// Nobody answers, and no payment was ever written, or a file without any: there is nothing to wait for.
#[test]
fn neutral_a_node_that_reaches_nobody_has_no_payment_to_bring_back() {
    let nobody_answers = ["-connect=127.0.0.1:1"];
    let mut daemon = Daemon::start_with("policy-nobody", &nobody_answers);
    assert_eq!(daemon.expect("getmempoolinfo", &json!([]))["loaded"], true);

    daemon.restart(&["-connect=0"]);
    daemon.restart(&nobody_answers);

    assert_eq!(daemon.expect("getmempoolinfo", &json!([]))["loaded"], true);
}

/// The payment left by the last run comes back once a peer gives the chain: until then the node says that it waits.
#[test]
fn breaking_a_node_that_reaches_nobody_says_that_a_payment_is_not_back() {
    let (mut daemon, _) = miner("policy-not-back");
    let payment = payment(&mut daemon, &json!([{FOREIGN_ADDRESS: 49.999}]));
    daemon.expect("sendrawtransaction", &json!([payment]));

    daemon.restart(&["-connect=127.0.0.1:1", "-disablewallet"]);

    assert_eq!(daemon.expect("getmempoolinfo", &json!([]))["loaded"], false);
}

/// A multisig written in the output itself, refused to be relayed, is good in a block.
#[test]
fn neutral_a_payment_to_bare_keys_is_good_in_a_block() {
    let (mut miner, blocks) = miner("policy-keys");
    let options = ["-connect=0", "-permitbaremultisig=0"];
    let mut strict = Daemon::start_with("policy-keys-strict", &options);
    for block in &blocks {
        strict.expect("submitblock", &json!([block]));
    }
    let descriptor = format!("multi(1,{},{})", KEYS[0], KEYS[1]);

    let made = miner.expect("generateblock", &json!([descriptor, []]));
    let block = miner.expect("getblock", &json!([made["hash"], 0]));

    assert_eq!(strict.expect("submitblock", &json!([block])), Value::Null);
}
