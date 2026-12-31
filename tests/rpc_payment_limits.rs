//! The payments a wallet will not make, on a real daemon: a fee that would eat the amount, a fee past the limit its
//! owner set, a chain of payments the network would not carry; and what it says of a reward it lost.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use std::time::{Duration, Instant};

use daemon::Daemon;
use rpc_client::RpcError;
use serde_json::{Value, json};

const ANY_ADDRESS: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
/// The number of every refusal of the wallet to make a payment.
const NOT_PAID: i64 = -6;
/// Unconfirmed payments the network lets follow one another.
const LONGEST_CHAIN: usize = 25;
/// How long the node is given to follow another chain: far more than a loaded machine needs.
const WITHIN: Duration = Duration::from_secs(60);

/// A daemon whose wallet holds one reward, mature.
fn owner_of_one_coin(name: &str, more: &[&str]) -> Daemon {
    let arguments = [&["-connect=0", "-fallbackfee=0.0001"], more].concat();
    let mut daemon = Daemon::start_with(name, &arguments);
    daemon.expect("createwallet", &json!(["savings"]));
    let address = daemon.expect("getnewaddress", &json!([]));
    daemon.expect("generatetoaddress", &json!([1, address]));
    daemon.expect("generatetoaddress", &json!([100, ANY_ADDRESS]));
    daemon
}

/// `sendtoaddress` of `amount`, at `fee_rate` satoshis a virtual byte, paid by the recipient when
/// `is_fee_subtracted`.
fn payment(amount: f64, fee_rate: u32, is_fee_subtracted: bool) -> Value {
    json!([
        ANY_ADDRESS,
        amount,
        "",
        "",
        is_fee_subtracted,
        true,
        null,
        "unset",
        null,
        fee_rate
    ])
}

/// The recipient pays the fee: what is left has to be worth sending.
#[test]
fn breaking_an_amount_the_fee_would_eat_is_not_sent() {
    let mut daemon = owner_of_one_coin("payment-eaten", &[]);

    daemon.assert_refused(
        "sendtoaddress",
        &payment(0.000_01, 50, true),
        NOT_PAID,
        "The transaction amount is too small to pay the fee",
    );
    daemon.assert_refused(
        "sendtoaddress",
        &payment(0.000_072, 50, true),
        NOT_PAID,
        "The transaction amount is too small to send after the fee has been deducted",
    );
    assert_eq!(daemon.expect("getrawmempool", &json!([])), json!([]));
}

/// The owner said the most they would ever pay.
#[test]
fn breaking_a_fee_past_the_owners_limit_is_not_paid() {
    let mut daemon = owner_of_one_coin("payment-limit", &["-maxtxfee=0.0001"]);

    daemon.assert_refused(
        "sendtoaddress",
        &payment(1.0, 100, false),
        NOT_PAID,
        "Fee exceeds maximum configured by user (e.g. -maxtxfee, maxfeerate)",
    );
    let paid = daemon.expect("sendtoaddress", &payment(1.0, 50, false));

    assert_eq!(daemon.expect("getrawmempool", &json!([])), json!([paid]));
}

/// Payment after payment on the change of the one before, until the network would refuse the next: the wallet says it
/// instead of sending, and a block sets it free.
#[test]
fn passing_a_chain_of_payments_stops_where_the_network_would() {
    let mut daemon = owner_of_one_coin("payment-chain", &[]);

    let mut sent = 0;
    let refusal = loop {
        match daemon.call("sendtoaddress", &payment(0.1, 5, false)) {
            Ok(_txid) => sent += 1,
            Err(refusal) => break refusal,
        }
    };
    let waiting = daemon.expect("getrawmempool", &json!([]));
    daemon.expect("generatetoaddress", &json!([1, ANY_ADDRESS]));
    let after_a_block = daemon.call("sendtoaddress", &payment(0.1, 5, false));

    assert_eq!(sent, LONGEST_CHAIN);
    assert_eq!(waiting.as_array().unwrap().len(), LONGEST_CHAIN);
    let expected = RpcError::Remote {
        code: NOT_PAID,
        message: "Unconfirmed UTXOs are available, but spending them creates a chain of transactions that will be rejected by the mempool".to_owned(),
    };
    assert_eq!(refusal, expected);
    assert!(after_a_block.is_ok());
}

/// The same amount, the fee on one side or on the other: the wallet loses one or the other sum, to the satoshi.
#[test]
fn inverse_the_fee_is_paid_by_one_side_or_the_other() {
    for (is_fee_subtracted, name) in [(false, "payment-sender"), (true, "payment-recipient")] {
        let mut daemon = owner_of_one_coin(name, &[]);

        let txid = daemon.expect("sendtoaddress", &payment(1.0, 10, is_fee_subtracted));

        let made = daemon.expect("gettransaction", &json!([txid, true, true]));
        let sats = |value: &Value| (value.as_f64().unwrap() * 1e8).round();
        let outputs = made["decoded"]["vout"].as_array().unwrap();
        let received = outputs
            .iter()
            .find(|output| output["scriptPubKey"]["address"] == ANY_ADDRESS)
            .unwrap();
        let fee = -sats(&made["fee"]);
        let expected = if is_fee_subtracted { 1e8 - fee } else { 1e8 };
        assert!(fee > 0.0);
        assert!((sats(&received["value"]) - expected).abs() < 0.5, "{made}");
    }
}

/// All that the wallet has, and one satoshi more.
#[test]
fn neutral_the_whole_wallet_can_be_sent_and_no_more() {
    let mut daemon = owner_of_one_coin("payment-whole", &[]);

    daemon.assert_refused(
        "sendtoaddress",
        &payment(50.000_000_01, 1, true),
        NOT_PAID,
        "Insufficient funds",
    );
    daemon.expect("sendtoaddress", &payment(50.0, 1, true));

    let balances = daemon.expect("getbalances", &json!([]));
    assert_eq!(balances["mine"]["trusted"], 0.0);
}

/// A reward whose block lost to another chain is worth nothing, and the wallet says what became of it.
#[test]
fn derived_a_reward_whose_block_lost_is_an_orphan() {
    let mut daemon = owner_of_one_coin("reward-lost", &[]);
    let mut other = Daemon::start("reward-lost-other");
    for height in 1..=101 {
        let hash = daemon.expect("getblockhash", &json!([height]));
        let block = daemon.expect("getblock", &json!([hash, 0]));
        other.expect("submitblock", &json!([block]));
    }
    let address = daemon.expect("getnewaddress", &json!([]));
    daemon.expect("generatetoaddress", &json!([1, address]));
    let before = daemon.expect("listtransactions", &json!(["*", 1]));

    for hash in other
        .expect("generatetoaddress", &json!([2, ANY_ADDRESS]))
        .as_array()
        .unwrap()
        .clone()
    {
        let block = other.expect("getblock", &json!([hash, 0]));
        daemon.expect("submitblock", &json!([block]));
    }
    let started = Instant::now();
    while daemon.expect("listtransactions", &json!(["*", 1])) == before {
        assert!(started.elapsed() < WITHIN, "the wallet never heard of it");
        std::thread::sleep(Duration::from_millis(20));
    }

    let after = daemon.expect("listtransactions", &json!(["*", 1]));
    let balances = daemon.expect("getbalances", &json!([]));
    assert_eq!(before[0]["category"], "immature");
    assert_eq!(after[0]["category"], "orphan");
    assert_eq!(balances["mine"]["immature"], 0.0);
    assert_eq!(balances["mine"]["trusted"], 50.0);
}
