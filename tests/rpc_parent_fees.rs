//! A payment made of the change of a slow one pays for both: a miner takes a transaction and its
//! parent together, or neither. The amounts are those that the network's software pays in the same
//! place.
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
/// A payment with one input, the payment itself and its change.
const PAYMENT_VBYTES: i64 = 141;
/// Once in a hundred payments, the signature is a byte shorter, and so is the payment. The wallet counts the usual size
/// before it signs.
const SHORTEST_PAYMENT_VBYTES: i64 = 140;

/// A wallet whose only coin is confirmed.
fn payer(name: &str) -> Daemon {
    let mut daemon = Daemon::start_with(name, &["-connect=0"]);
    daemon.expect("createwallet", &json!(["payer"]));
    let address = daemon.expect("getnewaddress", &json!([]));
    daemon.expect("generatetoaddress", &json!([1, address]));
    daemon.expect("generatetoaddress", &json!([100, FOREIGN_ADDRESS]));
    daemon
}

/// `sendtoaddress` of a tenth of a coin at `rate` satoshis per virtual byte.
fn pay_at(daemon: &mut Daemon, rate: &Value) -> Value {
    let payment = json!({"address": FOREIGN_ADDRESS, "amount": "0.1", "fee_rate": rate});
    daemon.expect("sendtoaddress", &payment)
}

/// The size of `txid` once signed.
fn vbytes_of(daemon: &mut Daemon, txid: &Value) -> i64 {
    let entry = daemon.expect("getmempoolentry", &json!([txid]));
    let vbytes = entry["vsize"].as_i64().unwrap();
    assert!((SHORTEST_PAYMENT_VBYTES..=PAYMENT_VBYTES).contains(&vbytes));
    vbytes
}

/// What `txid` pays, in satoshis.
fn fee_of(daemon: &mut Daemon, txid: &Value) -> i64 {
    let entry = daemon.expect("getmempoolentry", &json!([txid]));
    let coins = entry["fees"]["base"].as_f64().unwrap();
    #[allow(clippy::cast_possible_truncation, reason = "a fee of the tests fits")]
    let sats = (coins * 1e8).round() as i64;
    sats
}

#[test]
fn passing_a_payment_makes_up_for_its_slow_parent() {
    let mut daemon = payer("parent-slow");
    let parent = pay_at(&mut daemon, &json!(1));

    let parent_vbytes = vbytes_of(&mut daemon, &parent);
    let child = pay_at(&mut daemon, &json!(20));

    assert_eq!(fee_of(&mut daemon, &parent), 141);
    let lacking_sats = 20 * parent_vbytes - 141;
    assert_eq!(fee_of(&mut daemon, &child), 2_820 + lacking_sats);
}

#[test]
fn inverse_a_payment_to_many_makes_up_for_it_too() {
    let mut daemon = payer("parent-many");
    let parent = pay_at(&mut daemon, &json!(2));
    let parent_vbytes = vbytes_of(&mut daemon, &parent);

    let many = json!({"amounts": {FOREIGN_ADDRESS: "0.2"}, "fee_rate": 20});
    let child = daemon.expect("sendmany", &many);

    let lacking_sats = 20 * parent_vbytes - 282;
    assert_eq!(fee_of(&mut daemon, &child), 2_820 + lacking_sats);
}

#[test]
fn neutral_a_parent_that_pays_enough_costs_nothing_more() {
    let mut daemon = payer("parent-fast");
    pay_at(&mut daemon, &json!(30));

    let child = pay_at(&mut daemon, &json!(10));

    assert_eq!(fee_of(&mut daemon, &child), 1_410);
}

/// Once the parent is in a block, there is nothing left to make up for.
#[test]
fn derived_a_confirmed_parent_costs_nothing_more() {
    let mut daemon = payer("parent-mined");
    pay_at(&mut daemon, &json!(1));
    daemon.expect("generatetoaddress", &json!([1, FOREIGN_ADDRESS]));

    let child = pay_at(&mut daemon, &json!(20));

    assert_eq!(fee_of(&mut daemon, &child), 2_820);
}

/// What the parent lacks counts in the most a payment may cost: beyond it, nothing is sent.
#[test]
fn breaking_a_parent_that_would_cost_too_much_stops_the_payment() {
    let mut daemon = payer("parent-limit");
    pay_at(&mut daemon, &json!(1));
    let waiting = daemon.expect("getrawmempool", &json!([]));

    // Alone it would cost 0.0846 coin, below the most allowed (0.1); with its parent, 0.169.
    let refusal = daemon
        .call(
            "sendtoaddress",
            &json!({"address": FOREIGN_ADDRESS, "amount": "0.1", "fee_rate": 60_000}),
        )
        .unwrap_err();

    assert!(
        refusal
            .to_string()
            .contains("Fee exceeds maximum configured by user"),
        "{refusal}"
    );
    assert_eq!(daemon.expect("getrawmempool", &json!([])), waiting);
}
