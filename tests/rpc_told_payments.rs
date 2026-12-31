//! A payment that a wallet is told of with the proof of its block, which it does not read: the node may
//! have deleted it.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use std::time::{SystemTime, UNIX_EPOCH};

use daemon::Daemon;
use serde_json::{Value, json};

const FOREIGN_ADDRESS: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
/// A key that watches, and nothing else: the public side of the first test vector of BIP32.
const WATCHED: &str = "wpkh(tpubD6NzVbkrYhZ4XgiXtGrdW5XDAPFCL9h7we1vwNCpn8tGbBcgfVYjXyhWo4E1xkh56hjod1RhGjxbaTLV3X4FyWuejifB9jusQ46QzG87VKp/0/*)";
const KEEPS_THE_COMMAND: &str = "-deprecatedrpc=removeprunedfunds";
const SECONDS_PER_DAY: u64 = 86_400;
/// Enough for the date of the chain, the middle of its last eleven blocks, to follow.
const LATER_BLOCKS: u64 = 11;
const WALLET_ERROR: i64 = -4;
const INVALID_KEY: i64 = -5;
const DESERIALIZATION: i64 = -22;
const DEPRECATED: i64 = -32;

/// A payment in a block: what a wallet needs to be told of it.
struct Told {
    txid: Value,
    transaction: Value,
    proof: Value,
}

/// A node whose wallet watches the addresses that were paid, and knows nothing of the payments: one to
/// it, then one to somebody else.
struct Watcher {
    daemon: Daemon,
    received: Told,
    of_a_stranger: Told,
}

impl Watcher {
    fn new(name: &str, arguments: &[&str]) -> Watcher {
        let mut arguments = arguments.to_vec();
        arguments.extend(["-connect=0", "-fallbackfee=0.0002"]);
        let mut daemon = Daemon::start_with(name, &arguments);
        daemon.expect("createwallet", &json!(["payer"]));
        let mined_to = daemon.expect("getnewaddress", &json!([]));
        daemon.expect("generatetoaddress", &json!([102, mined_to]));
        let descriptor =
            daemon.expect("getdescriptorinfo", &json!([WATCHED]))["descriptor"].clone();
        let addresses = daemon.expect("deriveaddresses", &json!([descriptor, [0, 0]]));
        let received = pay(&mut daemon, &addresses[0], 2);
        let of_a_stranger = pay(&mut daemon, &json!(FOREIGN_ADDRESS), 3);
        daemon.expect("unloadwallet", &json!(["payer"]));
        // Blocks of a week later: those of the payments are then too old to be read when the descriptor
        // comes.
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let next_week = now.as_secs() + 7 * SECONDS_PER_DAY;
        daemon.expect("setmocktime", &json!([next_week]));
        let later = json!([LATER_BLOCKS, FOREIGN_ADDRESS]);
        daemon.expect("generatetoaddress", &later);
        daemon.expect("createwallet", &json!(["watcher", true, true]));
        let request =
            json!([{"desc": descriptor, "timestamp": "now", "range": [0, 5], "active": true}]);
        let imported = daemon.expect("importdescriptors", &json!([request]));
        assert_eq!(imported[0]["success"], json!(true));
        let mut watcher = Watcher {
            daemon,
            received,
            of_a_stranger,
        };
        assert_eq!(watcher.balance(), json!(0.0));
        watcher
    }

    fn balance(&mut self) -> Value {
        self.daemon.expect("getbalance", &json!([]))
    }

    fn tell_of_the_payment(&mut self) {
        let params = json!([self.received.transaction, self.received.proof]);
        let answer = self.daemon.expect("importprunedfunds", &params);
        assert_eq!(answer, Value::Null);
    }
}

/// Pays `address` from the open wallet, in a block of its own.
fn pay(daemon: &mut Daemon, address: &Value, amount: u32) -> Told {
    let txid = daemon.expect("sendtoaddress", &json!([address, amount]));
    let mined = daemon.expect("generatetoaddress", &json!([1, FOREIGN_ADDRESS]));
    Told {
        transaction: daemon.expect("gettransaction", &json!([txid]))["hex"].clone(),
        proof: daemon.expect("gettxoutproof", &json!([[txid], mined[0]])),
        txid,
    }
}

#[test]
fn passing_a_payment_told_with_its_proof_counts_at_once_and_outlives_a_power_cut() {
    let mut watcher = Watcher::new("told-counts", &[]);

    watcher.tell_of_the_payment();

    assert_eq!(watcher.balance(), json!(2.0));
    let params = json!([watcher.received.txid]);
    let shown = watcher.daemon.expect("gettransaction", &params);
    // Its own block, that of the other payment, and those of a week later.
    assert_eq!(shown["confirmations"], json!(2 + LATER_BLOCKS));
    assert_eq!(shown["details"][0]["category"], json!("receive"));

    watcher
        .daemon
        .restart_after_a_kill(&["-connect=0", "-wallet=watcher"]);

    // The node had not written its few blocks yet; the wallet had written the payment.
    let kept = watcher.daemon.expect("gettransaction", &params);
    assert_eq!(kept["amount"], json!(2.0));
}

/// Told twice, a payment is one payment; and its address may still be given out, as before.
#[test]
fn neutral_the_same_payment_told_twice_changes_nothing() {
    let mut watcher = Watcher::new("told-twice", &[]);
    watcher.tell_of_the_payment();
    let list = json!(["*", 10]);
    let before = watcher.daemon.expect("listtransactions", &list);

    watcher.tell_of_the_payment();

    assert_eq!(watcher.daemon.expect("listtransactions", &list), before);
    let details = &before.as_array().unwrap()[0];
    assert!(details.get("label").is_none());
    let next = watcher.daemon.expect("getnewaddress", &json!([]));
    assert_eq!(next, details["address"]);
}

/// A proof of something else, of a block that this chain does not have, or a payment to somebody else:
/// each is refused for what it is, and nothing is kept.
/// The proof holds, and its block left the chain: nothing was paid.
#[test]
fn breaking_a_payment_of_a_block_off_the_chain_is_refused() {
    let mut watcher = Watcher::new("told-off-chain", &[]);
    let proof = watcher.received.proof.as_str().unwrap().to_owned();
    let block_before = &proof[8..72];
    let payment_block = {
        let displayed = bitcoin2050::rpc::json::decode_hex(block_before).unwrap();
        let displayed: Vec<u8> = displayed.into_iter().rev().collect();
        let parent = bitcoin2050::rpc::json::hex_string(&displayed);
        watcher.daemon.expect("getblockheader", &json!([parent]))["nextblockhash"].clone()
    };
    watcher
        .daemon
        .expect("invalidateblock", &json!([payment_block]));

    let params = json!([watcher.received.transaction, proof]);

    watcher.daemon.assert_refused(
        "importprunedfunds",
        &params,
        INVALID_KEY,
        "Block not found in chain",
    );
    assert_eq!(watcher.balance(), json!(0.0));
}

#[test]
fn breaking_a_payment_that_is_not_proved_or_not_ours_is_refused() {
    let mut watcher = Watcher::new("told-refusals", &[]);
    let (transaction, proof) = (
        watcher.received.transaction.clone(),
        watcher.received.proof.as_str().unwrap().to_owned(),
    );
    let stranger = &watcher.of_a_stranger;
    // The time in the header, after the version and the two hashes, is of another block.
    let of_another_block = format!("{}00000000{}", &proof[..136], &proof[144..]);
    let of_another_root = format!("{}{}{}", &proof[..72], "00".repeat(32), &proof[136..]);
    let cases = [
        (
            json!([transaction, stranger.proof]),
            "Transaction given doesn't exist in proof",
        ),
        (
            json!([stranger.transaction, stranger.proof]),
            "No addresses in wallet correspond to included transaction",
        ),
        (
            json!([transaction, of_another_block]),
            "Block not found in chain",
        ),
        (
            json!([transaction, of_another_root]),
            "Something wrong with merkleblock",
        ),
    ];

    for (params, message) in &cases {
        let daemon = &mut watcher.daemon;
        daemon.assert_refused("importprunedfunds", params, INVALID_KEY, message);
    }
    watcher.daemon.assert_refused(
        "importprunedfunds",
        &json!(["00", proof]),
        DESERIALIZATION,
        "TX decode failed. Make sure the tx has at least one input.",
    );
    assert_eq!(watcher.balance(), json!(0.0));
}

/// The command that takes a payment out is on its way out itself: it asks for an option.
#[test]
fn inverse_a_payment_told_of_can_be_taken_out_when_the_option_keeps_the_command() {
    let mut watcher = Watcher::new("told-taken-out", &[KEEPS_THE_COMMAND]);
    watcher.tell_of_the_payment();
    let params = json!([watcher.received.txid]);

    let answer = watcher.daemon.expect("removeprunedfunds", &params);

    assert_eq!(answer, Value::Null);
    assert_eq!(watcher.balance(), json!(0.0));
    let txid = watcher.received.txid.as_str().unwrap();
    watcher.daemon.assert_refused(
        "removeprunedfunds",
        &params,
        WALLET_ERROR,
        &format!("Transaction {txid} does not belong to this wallet"),
    );
    watcher.tell_of_the_payment();
    assert_eq!(watcher.balance(), json!(2.0));
}

#[test]
fn derived_without_the_option_nothing_is_taken_out() {
    let mut watcher = Watcher::new("told-kept", &["-deprecatedrpc=anothercommand"]);
    watcher.tell_of_the_payment();

    watcher.daemon.assert_refused(
        "removeprunedfunds",
        &json!([watcher.received.txid]),
        DEPRECATED,
        "DEPRECATION WARNING: This feature will be removed in the next major release. Start the node with the `-deprecatedrpc=removeprunedfunds` option in order to use this.",
    );

    assert_eq!(watcher.balance(), json!(2.0));
}
