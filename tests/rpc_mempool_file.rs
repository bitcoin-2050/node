//! The mempool written to its file and read from one, and the payments that the operator puts before the
//! others.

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
const MISC_ERROR: i64 = -1;
const INVALID_PARAMETER: i64 = -8;

/// A node whose wallet has five coins, each of a transaction of its own.
fn owner(name: &str) -> Daemon {
    let mut daemon = Daemon::start_with(name, &["-connect=0", "-fallbackfee=0.0002"]);
    daemon.expect("createwallet", &json!(["owner"]));
    let address = daemon.expect("getnewaddress", &json!([]));
    daemon.expect("generatetoaddress", &json!([5, address]));
    daemon.expect("generatetoaddress", &json!([100, FOREIGN_ADDRESS]));
    daemon
}

/// Pays 1 at `rate`, in satoshis for a virtual byte, from a coin that no other payment uses.
fn pay(daemon: &mut Daemon, rate: u32) -> Value {
    let coin = daemon.expect("listunspent", &json!([1]))[0].clone();
    let inputs = json!([{"txid": coin["txid"], "vout": coin["vout"]}]);
    let options = json!({"fee_rate": rate, "inputs": inputs, "add_inputs": false});
    let sent = daemon.expect(
        "send",
        &json!([{FOREIGN_ADDRESS: 1}, null, "unset", null, options]),
    );
    sent["txid"].clone()
}

/// The block that would come next. The node makes it again when the mempool changed and a few seconds
/// went by: they do in one call.
fn next_template(daemon: &mut Daemon) -> Value {
    let params = json!([{"rules": ["segwit"]}]);
    let earlier = daemon.expect("getblocktemplate", &params);
    let later = earlier["curtime"].as_u64().unwrap() + 10;
    daemon.expect("setmocktime", &json!([later]));
    daemon.expect("getblocktemplate", &params)
}

/// The payments that the next block would take, in order.
fn next_block(daemon: &mut Daemon) -> Vec<Value> {
    let template = next_template(daemon);
    let transactions = template["transactions"].as_array().unwrap();
    transactions.iter().map(|one| one["txid"].clone()).collect()
}

fn fees_of(daemon: &mut Daemon, txid: &Value) -> Value {
    daemon.expect("getmempoolentry", &json!([txid]))["fees"].clone()
}

#[test]
fn passing_a_payment_put_first_is_mined_first_and_pays_what_it_paid() {
    let mut daemon = owner("priority-first");
    let (cheap, dear) = (pay(&mut daemon, 2), pay(&mut daemon, 20));
    assert_eq!(next_block(&mut daemon), [dear.clone(), cheap.clone()]);
    let before = fees_of(&mut daemon, &cheap);

    let answer = daemon.expect("prioritisetransaction", &json!([cheap, 0, 100_000]));

    assert_eq!(answer, json!(true));
    assert_eq!(next_block(&mut daemon), [cheap.clone(), dear]);
    let after = fees_of(&mut daemon, &cheap);
    assert_eq!(after["base"], before["base"]);
    let added = after["modified"].as_f64().unwrap() - before["modified"].as_f64().unwrap();
    assert!((added - 0.001).abs() < 1e-9);
    // The miner is paid what the payment pays, not what it counts for.
    let template = next_template(&mut daemon);
    let shown_sats = template["transactions"][0]["fee"].as_f64().unwrap();
    let base_sats = before["base"].as_f64().unwrap() * 100_000_000.0;
    assert!((shown_sats - base_sats).abs() < 0.5);
}

/// What is added is added again, what is taken away brings it back, and a block forgets it.
#[test]
fn inverse_a_priority_taken_back_leaves_no_trace() {
    let mut daemon = owner("priority-back");
    let (cheap, dear) = (pay(&mut daemon, 2), pay(&mut daemon, 20));
    let order = next_block(&mut daemon);
    for delta in [60_000, 40_000] {
        daemon.expect("prioritisetransaction", &json!([cheap, 0, delta]));
    }
    let shown = daemon.expect("getprioritisedtransactions", &json!([]));
    let txid = cheap.as_str().unwrap();
    assert_eq!(shown[txid]["fee_delta"], json!(100_000));
    assert_eq!(shown[txid]["in_mempool"], json!(true));

    daemon.expect("prioritisetransaction", &json!([cheap, 0, -100_000]));

    assert_eq!(
        daemon.expect("getprioritisedtransactions", &json!([])),
        json!({})
    );
    assert_eq!(next_block(&mut daemon), order);
    daemon.expect("prioritisetransaction", &json!([dear, 0, 5]));
    daemon.expect("generatetoaddress", &json!([1, FOREIGN_ADDRESS]));
    assert_eq!(
        daemon.expect("getprioritisedtransactions", &json!([])),
        json!({})
    );
}

/// A block that spends the same coin in another way ends the payment, and what the operator added to it: given back later, it would count for what
/// nobody remembers.
#[test]
fn derived_a_block_forgets_the_priority_of_the_payment_that_it_makes_impossible() {
    let mut daemon = owner("priority-conflict");
    let payment = pay(&mut daemon, 5);
    daemon.expect("prioritisetransaction", &json!([payment, 0, 60_000]));
    let spent = daemon.expect("getrawtransaction", &json!([payment, 1]))["vin"][0].clone();
    let inputs = json!([{"txid": spent["txid"], "vout": spent["vout"]}]);
    let rival = daemon.expect(
        "createrawtransaction",
        &json!([inputs, [{FOREIGN_ADDRESS: 49.99}]]),
    );
    let rival = daemon.expect("signrawtransactionwithwallet", &json!([rival]));

    daemon.expect("generateblock", &json!([FOREIGN_ADDRESS, [rival["hex"]]]));

    assert_eq!(daemon.expect("getrawmempool", &json!([])), json!([]));
    assert_eq!(
        daemon.expect("getprioritisedtransactions", &json!([])),
        json!({})
    );
}

/// A payment that waits for another is moved with it: a child put first takes its parent along, and a
/// parent held back keeps its child back.
#[test]
fn derived_a_priority_moves_the_payments_that_depend_on_each_other() {
    let mut daemon = owner("priority-family");
    let parent = pay(&mut daemon, 2);
    let coins = daemon.expect("listunspent", &json!([0, 0]));
    let coin = coins
        .as_array()
        .unwrap()
        .iter()
        .find(|coin| coin["txid"] == parent)
        .unwrap();
    let inputs = json!([{"txid": coin["txid"], "vout": coin["vout"]}]);
    let options = json!({"fee_rate": 2, "inputs": inputs, "add_inputs": false});
    let params = json!([{FOREIGN_ADDRESS: 1}, null, "unset", null, options]);
    let child = daemon.expect("send", &params)["txid"].clone();
    let other = pay(&mut daemon, 20);
    assert_eq!(next_block(&mut daemon)[0], other);

    daemon.expect("prioritisetransaction", &json!([child, 0, 1_000_000]));
    assert_eq!(
        next_block(&mut daemon),
        [parent.clone(), child.clone(), other.clone()]
    );

    daemon.expect("prioritisetransaction", &json!([child, 0, -1_000_000]));
    daemon.expect("prioritisetransaction", &json!([parent, 0, -1_000_000]));
    assert_eq!(next_block(&mut daemon), [other]);
}

/// Given before the payment comes, a priority lets in one that would be too cheap.
#[test]
fn neutral_a_priority_given_early_waits_for_its_payment() {
    let mut daemon = owner("priority-early");
    let coin = daemon.expect("listunspent", &json!([1]))[0].clone();
    let spent = json!([{"txid": coin["txid"], "vout": coin["vout"]}]);
    let made = daemon.expect(
        "createrawtransaction",
        &json!([spent, [{FOREIGN_ADDRESS: 50}]]),
    );
    let signed = daemon.expect("signrawtransactionwithwallet", &json!([made]))["hex"].clone();
    let judged =
        |node: &mut Daemon| node.expect("testmempoolaccept", &json!([[signed]]))[0].clone();
    let before = judged(&mut daemon);
    assert_eq!(before["allowed"], json!(false));

    daemon.expect("prioritisetransaction", &json!([before["txid"], 0, 10_000]));

    assert_eq!(judged(&mut daemon)["allowed"], json!(true));
    let shown = daemon.expect("getprioritisedtransactions", &json!([]));
    let expected =
        json!({before["txid"].as_str().unwrap(): {"fee_delta": 10_000, "in_mempool": false}});
    assert_eq!(shown, expected);
    daemon.assert_refused(
        "prioritisetransaction",
        &json!([before["txid"], 1, 10_000]),
        INVALID_PARAMETER,
        "Priority is no longer supported, dummy argument to prioritisetransaction must be 0.",
    );
}

/// The node reads its file again at the next start, the priorities with it.
#[test]
fn derived_the_priorities_are_kept_with_the_mempool() {
    let mut daemon = owner("mempool-saved");
    let (cheap, dear) = (pay(&mut daemon, 2), pay(&mut daemon, 20));
    daemon.expect("prioritisetransaction", &json!([cheap, 0, 100_000]));

    let saved = daemon.expect("savemempool", &json!([]));

    let file = PathBuf::from(saved["filename"].as_str().unwrap());
    assert!(file.ends_with("regtest/mempool.dat"), "{}", file.display());
    daemon.restart(&["-connect=0"]);
    assert_eq!(next_block(&mut daemon), [cheap.clone(), dear.clone()]);
}

/// The file of another node brings its payments, and what it says of them only when it is believed.
#[test]
fn inverse_the_mempool_of_a_node_is_taken_in_by_another() {
    let mut first = owner("mempool-first");
    let mut second = Daemon::start_with("mempool-second", &["-connect=0"]);
    for height in 1..=105 {
        let block_hash = first.expect("getblockhash", &json!([height]));
        let block = first.expect("getblock", &json!([block_hash, 0]));
        assert_eq!(second.expect("submitblock", &json!([block])), Value::Null);
    }
    let (cheap, dear) = (pay(&mut first, 2), pay(&mut first, 20));
    first.expect("prioritisetransaction", &json!([cheap, 0, 100_000]));
    let file = first.expect("savemempool", &json!([]))["filename"].clone();

    assert_eq!(second.expect("importmempool", &json!([file])), json!({}));

    assert_eq!(next_block(&mut second), [dear.clone(), cheap.clone()]);
    assert_eq!(
        second.expect("getprioritisedtransactions", &json!([])),
        json!({})
    );
    let believed = json!([file, {"apply_fee_delta_priority": true}]);
    second.expect("importmempool", &believed);
    assert_eq!(next_block(&mut second), [cheap, dear]);
}

#[test]
fn breaking_a_file_that_is_no_mempool_changes_nothing() {
    let mut daemon = owner("mempool-refused");
    let payment = pay(&mut daemon, 2);
    let nonsense = daemon.directory.join("nonsense");
    std::fs::write(&nonsense, "nonsense").unwrap();
    let missing = daemon.directory.join("missing");

    for file in [nonsense, missing] {
        daemon.assert_refused(
            "importmempool",
            &json!([file]),
            MISC_ERROR,
            "Unable to import mempool file, see debug log for details.",
        );
    }

    assert_eq!(daemon.expect("getrawmempool", &json!([])), json!([payment]));
}
