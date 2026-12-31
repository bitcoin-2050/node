//! The payments that wait, on a real daemon: kept from one start to the next, and put right when another chain wins.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/free_coins.rs"]
mod free_coins;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bitcoin::consensus::encode::{serialize, serialize_hex};
use bitcoin::{Sequence, Transaction};
use daemon::Daemon;
use free_coins::{COIN_SATS, FreeCoins, output_of, simple};
use serde_json::{Value, json};

const ALONE: [&str; 1] = ["-connect=0"];
/// The version from which a payment may wait for its coins to age (BIP68).
const VERSION: i32 = 2;
const FEE_SATS: u64 = 1_000;
const ANY_ADDRESS: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
/// How long the node is given to follow another chain: far more than a loaded machine needs.
const WITHIN: Duration = Duration::from_secs(60);

fn send(daemon: &mut Daemon, payment: &Transaction) {
    daemon.expect("sendrawtransaction", &json!([serialize_hex(payment)]));
}

fn waiting(daemon: &mut Daemon) -> Value {
    daemon.expect("getrawmempool", &json!([true]))
}

fn mine(daemon: &mut Daemon, count: u32) {
    daemon.expect("generatetoaddress", &json!([count, ANY_ADDRESS]));
}

/// The chain of `from`, block after block, given to `receiver` from `start` on.
fn give_blocks(from: &mut Daemon, receiver: &mut Daemon, start: u32) {
    let tip = from.expect("getblockcount", &json!([])).as_u64().unwrap();
    for height in u64::from(start)..=tip {
        let hash = from.expect("getblockhash", &json!([height]));
        let block = from.expect("getblock", &json!([hash, 0]));
        receiver.expect("submitblock", &json!([block]));
    }
}

/// Another node that holds the chain of `free` up to now, and goes its own way from here.
fn another_node(name: &str, free: &mut FreeCoins) -> Daemon {
    let mut other = Daemon::start(name);
    give_blocks(&mut free.daemon, &mut other, 1);
    other
}

/// The chain of `other` given to `free`, which leaves its own for it.
fn follow_the_other(free: &mut FreeCoins, other: &mut Daemon, start: u32) {
    give_blocks(other, &mut free.daemon, start);
    let best = other.expect("getbestblockhash", &json!([]));
    let started = Instant::now();
    while free.daemon.expect("getbestblockhash", &json!([])) != best {
        assert!(started.elapsed() < WITHIN, "the other chain never won");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn passing_the_payments_that_wait_are_there_after_a_restart() {
    let mut free = FreeCoins::start("mempool-restart");
    let parent = simple(VERSION, free.coins[0], COIN_SATS, FEE_SATS);
    let child = simple(
        VERSION,
        output_of(&parent, 0),
        COIN_SATS - FEE_SATS,
        FEE_SATS,
    );
    send(&mut free.daemon, &parent);
    send(&mut free.daemon, &child);
    let before = waiting(&mut free.daemon);

    free.daemon.restart(&ALONE);

    assert_eq!(before.as_object().unwrap().len(), 2);
    assert_eq!(waiting(&mut free.daemon), before);
    let counts = "2 succeeded, 0 failed, 0 expired, 0 already there";
    assert!(free.daemon.log().contains(counts));
}

/// The node starts without them, and says what is wrong with the file.
#[test]
fn breaking_a_damaged_file_of_payments_does_not_stop_the_node() {
    let mut free = FreeCoins::start("mempool-damaged");
    let payment = simple(VERSION, free.coins[0], COIN_SATS, FEE_SATS);
    let file = free.daemon.directory.join("regtest/mempool.dat");

    for (bytes, reason) in [
        (vec![9, 0, 0, 0, 0, 0, 0, 0], "version 9 is unknown"),
        (vec![2, 0, 0], "input ends early"),
    ] {
        free.daemon.restart_after(&ALONE, || {
            assert!(file.exists());
            std::fs::write(&file, &bytes).unwrap();
        });

        assert_eq!(free.waiting_count(), 0);
        let log = free.daemon.log();
        let told = log
            .lines()
            .rfind(|line| line.contains("not loaded"))
            .unwrap();
        assert!(told.contains(reason), "{told}");
    }
    send(&mut free.daemon, &payment);
    assert_eq!(free.waiting_count(), 1);
}

/// The file of payments in its first version, without a key: each payment with the time it entered.
fn file_of_payments(payments: &[(&Transaction, i64)]) -> Vec<u8> {
    let mut bytes = 1_u64.to_le_bytes().to_vec();
    bytes.extend(u64::try_from(payments.len()).unwrap().to_le_bytes());
    for (payment, entered_at) in payments {
        bytes.extend(serialize(*payment));
        bytes.extend(entered_at.to_le_bytes());
        // Its fee raised by nothing.
        bytes.extend(0_i64.to_le_bytes());
    }
    // No other fee raised, no payment still to be told to a peer.
    bytes.extend([0, 0]);
    bytes
}

/// A payment that waited more than two weeks is not taken again, one the chain refuses neither; the others are, and
/// keep the time they entered at.
#[test]
fn neutral_an_expired_payment_is_left_out_at_the_start() {
    let mut free = FreeCoins::start("mempool-expired");
    let kept = simple(VERSION, free.coins[0], COIN_SATS, FEE_SATS);
    let expired = simple(VERSION, free.coins[1], COIN_SATS, FEE_SATS);
    let refused = simple(VERSION, output_of(&expired, 0), COIN_SATS, FEE_SATS);
    let since_epoch = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let an_hour_ago = i64::try_from(since_epoch.as_secs()).unwrap() - 3_600;
    let two_weeks_ago = an_hour_ago - 14 * 24 * 3_600;
    let payments = [
        (&kept, an_hour_ago),
        (&expired, two_weeks_ago),
        (&refused, an_hour_ago),
        (&kept, an_hour_ago),
    ];
    let file = free.daemon.directory.join("regtest/mempool.dat");

    free.daemon.restart_after(&ALONE, || {
        std::fs::write(&file, file_of_payments(&payments)).unwrap();
    });

    let there = waiting(&mut free.daemon);
    assert_eq!(there.as_object().unwrap().len(), 1);
    assert_eq!(there[kept.compute_txid().to_string()]["time"], an_hour_ago);
    let counts = "1 succeeded, 1 failed, 1 expired, 1 already there";
    assert!(free.daemon.log().contains(counts));
}

/// The chain with the payment loses: the payment waits again with its child, and only the child whose coin had to age
/// goes, for its parent is no longer in a block.
#[test]
fn inverse_the_payments_of_a_block_that_loses_wait_again() {
    let mut free = FreeCoins::start("mempool-return");
    let mut other = another_node("mempool-return-other", &mut free);
    let parent = simple(VERSION, free.coins[0], COIN_SATS, FEE_SATS);
    let aging_parent = simple(VERSION, free.coins[1], COIN_SATS, FEE_SATS);
    send(&mut free.daemon, &parent);
    send(&mut free.daemon, &aging_parent);
    mine(&mut free.daemon, 1);
    assert_eq!(free.waiting_count(), 0);
    let paid = COIN_SATS - FEE_SATS;
    let child = simple(VERSION, output_of(&parent, 0), paid, FEE_SATS);
    let mut aging_child = simple(VERSION, output_of(&aging_parent, 0), paid, FEE_SATS);
    aging_child.input[0].sequence = Sequence::from_height(1);
    send(&mut free.daemon, &child);
    send(&mut free.daemon, &aging_child);

    mine(&mut other, 2);
    follow_the_other(&mut free, &mut other, 106);

    let mut expected = [&parent, &aging_parent, &child].map(|kept| kept.compute_txid().to_string());
    expected.sort_unstable();
    let kept = waiting(&mut free.daemon);
    let mut kept: Vec<&String> = kept.as_object().unwrap().keys().collect();
    kept.sort_unstable();
    assert_eq!(kept, expected.iter().collect::<Vec<_>>());
}

/// The chain that wins spent the same coin otherwise: the payment is lost, with everything that relied on it.
#[test]
fn derived_a_payment_the_winning_chain_contradicts_is_gone_with_its_children() {
    let mut free = FreeCoins::start("mempool-contradicted");
    let mut other = another_node("mempool-contradicted-other", &mut free);
    let payment = simple(VERSION, free.coins[0], COIN_SATS, FEE_SATS);
    let otherwise = simple(VERSION, free.coins[0], COIN_SATS, 2 * FEE_SATS);
    let unrelated = simple(VERSION, free.coins[1], COIN_SATS, FEE_SATS);
    send(&mut free.daemon, &payment);
    mine(&mut free.daemon, 1);
    let paid = COIN_SATS - FEE_SATS;
    let child = simple(VERSION, output_of(&payment, 0), paid, FEE_SATS);
    send(&mut free.daemon, &child);
    send(&mut free.daemon, &unrelated);

    send(&mut other, &otherwise);
    mine(&mut other, 2);
    follow_the_other(&mut free, &mut other, 106);

    let kept = waiting(&mut free.daemon);
    let kept: Vec<&String> = kept.as_object().unwrap().keys().collect();
    assert_eq!(kept, [&unrelated.compute_txid().to_string()]);
    let told = format!(
        "{} of a disconnected block does not come back: ",
        payment.compute_txid()
    );
    assert!(free.daemon.log().contains(&told));
}
