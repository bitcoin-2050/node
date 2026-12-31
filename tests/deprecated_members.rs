//! The members of answers that are on their way out: `-deprecatedrpc` keeps them, and nobody sees them otherwise.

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

const MEMBER: &str = "bip125-replaceable";
const FOREIGN_ADDRESS: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
/// The blocks after which the first reward may be spent, one included that spends it.
const BLOCKS_BEFORE_A_REWARD_IS_SPENT: u32 = 101;

/// A node whose wallet has a reward to spend, and makes payments that do not say that they may be replaced.
fn payer(name: &str, options: &[&str]) -> Daemon {
    let mut all = vec!["-connect=0", "-fallbackfee=0.0002", "-walletrbf=0"];
    all.extend(options);
    let mut node = Daemon::start_with(name, &all);
    node.expect("createwallet", &json!(["payer"]));
    let own_address = node.expect("getnewaddress", &json!([]));
    let blocks = json!([BLOCKS_BEFORE_A_REWARD_IS_SPENT, own_address]);
    node.expect("generatetoaddress", &blocks);
    node
}

/// A payment of the wallet, `may_be_replaced` as its payer says.
fn pay(node: &mut Daemon, may_be_replaced: bool) -> Value {
    let request = json!([FOREIGN_ADDRESS, 1, null, null, false, may_be_replaced]);
    node.expect("sendtoaddress", &request)
}

fn wallet_says(node: &mut Daemon, txid: &Value) -> Value {
    node.expect("gettransaction", &json!([txid]))[MEMBER].clone()
}

fn mempool_says(node: &mut Daemon, txid: &Value) -> Value {
    node.expect("getmempoolentry", &json!([txid]))[MEMBER].clone()
}

#[test]
fn passing_a_payment_is_said_replaceable_as_it_says_itself() {
    let mut node = payer("deprecated-said", &["-deprecatedrpc=bip125"]);
    let silent = pay(&mut node, false);
    assert_eq!(wallet_says(&mut node, &silent), "no");
    assert_eq!(mempool_says(&mut node, &silent), false);
    // It spends the change of the first, or not: it says so itself.
    let willing = pay(&mut node, true);
    assert_eq!(wallet_says(&mut node, &willing), "yes");
    assert_eq!(mempool_says(&mut node, &willing), true);
}

/// Nobody asked for them: the answers are the usual ones.
#[test]
fn neutral_the_members_are_not_there_unless_asked_for() {
    let mut node = payer("deprecated-left-out", &["-deprecatedrpc=warnings"]);
    let txid = pay(&mut node, true);
    assert_eq!(wallet_says(&mut node, &txid), Value::Null);
    assert_eq!(mempool_says(&mut node, &txid), Value::Null);
    let mempool = node.expect("getmempoolinfo", &json!([]));
    assert_eq!(mempool.get("fullrbf"), None);
}

/// What a payment spends may be replaced, and takes it along.
#[test]
fn derived_a_payment_is_replaceable_as_what_it_spends() {
    let mut node = payer("deprecated-family", &["-deprecatedrpc=bip125"]);
    let willing = pay(&mut node, true);
    let child = pay(&mut node, false);
    let entry = node.expect("getmempoolentry", &json!([child]));
    assert_eq!(entry["depends"], json!([willing]));
    assert_eq!(wallet_says(&mut node, &child), "yes");
    assert_eq!(entry[MEMBER], true);
}

/// Once in a block, a payment is replaced by nobody, whatever it said.
#[test]
fn inverse_a_confirmed_payment_is_not_said_replaceable() {
    let mut node = payer("deprecated-confirmed", &["-deprecatedrpc=bip125"]);
    let txid = pay(&mut node, true);
    node.expect("generatetoaddress", &json!([1, FOREIGN_ADDRESS]));
    assert_eq!(wallet_says(&mut node, &txid), "no");
}

#[test]
fn breaking_two_members_asked_for_do_not_hide_each_other() {
    let options = ["-deprecatedrpc=bip125", "-deprecatedrpc=fullrbf"];
    let mut node = payer("deprecated-both", &options);
    let txid = pay(&mut node, true);
    assert_eq!(mempool_says(&mut node, &txid), true);
    let mempool = node.expect("getmempoolinfo", &json!([]));
    assert_eq!(mempool["fullrbf"], true);
}
