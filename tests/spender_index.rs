//! `-txospenderindex`: which transaction spends an output, once it is in a block, as `gettxspendingprevout` says.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/free_coins.rs"]
mod free_coins;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use std::time::{Duration, Instant};

use bitcoin::consensus::encode::serialize_hex;
use bitcoin::{OutPoint, Transaction};
use daemon::Daemon;
use free_coins::{COIN_SATS, FreeCoins, free_output, output_of, payment, simple};
use serde_json::{Value, json};

const WITH_THE_INDEX: &str = "-txospenderindex";
const ANYBODY: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
const FEE_SATS: u64 = 1_000;
const MISC_ERROR: i64 = -1;
const WITHIN: Duration = Duration::from_secs(60);

fn named(output: OutPoint) -> Value {
    json!({"txid": output.txid.to_string(), "vout": output.vout})
}

fn send(node: &mut Daemon, transaction: &Transaction) {
    node.expect(
        "sendrawtransaction",
        &json!([serialize_hex(transaction), 0]),
    );
}

/// Mines a block, whose hash is given.
fn mine(node: &mut Daemon) -> Value {
    node.expect("generatetoaddress", &json!([1, ANYBODY]))[0].clone()
}

fn spenders(node: &mut Daemon, outputs: &[OutPoint]) -> Value {
    let named: Vec<Value> = outputs.iter().copied().map(named).collect();
    node.expect("gettxspendingprevout", &json!([named]))
}

/// What is said of an output spent by `spender` in the block `block_hash`.
fn spent_in(output: OutPoint, spender: &Transaction, block_hash: &Value) -> Value {
    json!({
        "txid": output.txid.to_string(),
        "vout": output.vout,
        "spendingtxid": spender.compute_txid().to_string(),
        "blockhash": block_hash,
    })
}

fn node_with_the_index(name: &str) -> FreeCoins {
    let mut free = FreeCoins::start(name);
    free.daemon.restart(&[WITH_THE_INDEX]);
    let started = Instant::now();
    while free.daemon.expect("getindexinfo", &json!([]))["txospenderindex"]["synced"] != true {
        assert!(started.elapsed() < WITHIN);
        std::thread::sleep(Duration::from_millis(50));
    }
    free
}

/// Two outputs of one payment, one spent and one not; the payment itself, and the one that waits.
#[test]
fn passing_who_spends_an_output_is_told_with_its_block() {
    let FreeCoins {
        daemon: mut node,
        coins,
    } = node_with_the_index("spenders");
    let half_sats = COIN_SATS / 2 - FEE_SATS;
    let outputs = vec![free_output(half_sats), free_output(half_sats)];
    let parent = payment(2, &[(coins[0], false)], 1, outputs);
    let child = simple(2, output_of(&parent, 1), half_sats, FEE_SATS);
    send(&mut node, &parent);
    send(&mut node, &child);
    let block_hash = mine(&mut node);
    let waiting = simple(2, coins[1], COIN_SATS, FEE_SATS);
    send(&mut node, &waiting);

    let asked = [
        coins[0],
        output_of(&parent, 0),
        output_of(&parent, 1),
        coins[1],
    ];
    let told = spenders(&mut node, &asked);

    let mut still_waiting = spent_in(coins[1], &waiting, &Value::Null);
    still_waiting.as_object_mut().unwrap().remove("blockhash");
    let expected = json!([
        spent_in(coins[0], &parent, &block_hash),
        named(output_of(&parent, 0)),
        spent_in(output_of(&parent, 1), &child, &block_hash),
        still_waiting,
    ]);
    assert_eq!(told, expected);
    let whole = json!([[named(coins[0])], {"return_spending_tx": true}]);
    let with_the_spender = node.expect("gettxspendingprevout", &whole);
    assert_eq!(with_the_spender[0]["spendingtx"], serialize_hex(&parent));
}

/// Without the index the mempool alone answers, and whoever asks for more is told why not. With it, the mempool can still be asked alone.
#[test]
fn neutral_the_mempool_alone_answers_without_the_index() {
    let mut free = FreeCoins::start("spenders-none");
    let spender = simple(2, free.coins[0], COIN_SATS, FEE_SATS);
    send(&mut free.daemon, &spender);
    mine(&mut free.daemon);
    assert_eq!(free.waiting_count(), 0);
    let node = &mut free.daemon;

    assert_eq!(
        spenders(node, &free.coins[..1]),
        json!([named(free.coins[0])])
    );
    assert_eq!(node.expect("getindexinfo", &json!([])), json!({}));
    node.assert_refused(
        "gettxspendingprevout",
        &json!([[named(free.coins[0])], {"mempool_only": false}]),
        MISC_ERROR,
        "Mempool lacks a relevant spend, and txospenderindex is unavailable.",
    );
    node.restart(&[WITH_THE_INDEX]);
    let mempool_alone = json!([[named(free.coins[0])], {"mempool_only": true}]);
    assert_eq!(
        node.expect("gettxspendingprevout", &mempool_alone),
        json!([named(free.coins[0])])
    );
}

/// The block of a spender is taken back: the index says so until another block takes its place, with another spender.
#[test]
fn breaking_the_spender_of_a_block_left_behind_is_forgotten_with_the_next_block() {
    let FreeCoins {
        daemon: mut node,
        coins,
    } = node_with_the_index("spenders-turned");
    let first = simple(2, coins[0], COIN_SATS, FEE_SATS);
    let child = simple(2, output_of(&first, 0), COIN_SATS - FEE_SATS, FEE_SATS);
    send(&mut node, &first);
    send(&mut node, &child);
    let left_behind = mine(&mut node);
    let output_of_first = output_of(&first, 0);
    let told_before = spenders(&mut node, &[output_of_first]);
    assert_eq!(
        told_before,
        json!([spent_in(output_of_first, &child, &left_behind)])
    );

    node.expect("invalidateblock", &json!([left_behind]));
    let second = simple(2, coins[0], COIN_SATS, 3 * FEE_SATS);
    send(&mut node, &second);
    assert_eq!(spenders(&mut node, &[output_of_first]), told_before);
    let block_hash = mine(&mut node);

    let told = spenders(&mut node, &[coins[0], output_of_first]);
    let expected = json!([
        spent_in(coins[0], &second, &block_hash),
        named(output_of_first)
    ]);
    assert_eq!(told, expected);
}

/// Built block after block, read back at the next start, or made in one go over a chain that is there: the same answers.
#[test]
fn inverse_an_index_made_later_says_the_same() {
    let FreeCoins {
        daemon: mut node,
        coins,
    } = node_with_the_index("spenders-later");
    for coin in &coins {
        let spender = simple(2, *coin, COIN_SATS, FEE_SATS);
        send(&mut node, &spender);
        mine(&mut node);
    }
    let told = spenders(&mut node, &coins);
    assert!(
        told.as_array()
            .unwrap()
            .iter()
            .all(|one| one["blockhash"].is_string())
    );

    node.restart(&[WITH_THE_INDEX]);
    assert_eq!(spenders(&mut node, &coins), told);
    let index = node.directory.join("regtest/indexes/txospenderindex");
    node.restart_after(&[WITH_THE_INDEX], || {
        std::fs::remove_dir_all(&index).unwrap();
    });

    let started = Instant::now();
    while node.expect("getindexinfo", &json!([]))["txospenderindex"]["synced"] != true {
        assert!(started.elapsed() < WITHIN);
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(spenders(&mut node, &coins), told);
}

/// The index is listed after that of the transactions, with the height it has reached.
#[test]
fn derived_getindexinfo_lists_the_index_with_its_height() {
    let mut free = node_with_the_index("spenders-listed");

    let listed = free
        .daemon
        .expect("getindexinfo", &json!(["txospenderindex"]));

    let expected = json!({"txospenderindex": {"synced": true, "best_block_height": 105}});
    assert_eq!(listed, expected);
    let another = free.daemon.expect("getindexinfo", &json!(["txindex"]));
    assert_eq!(another, json!({}));
}
