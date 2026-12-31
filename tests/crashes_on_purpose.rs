//! `-dbcrashratio`: a node that stops itself in the middle of the writes of its coins, once in so many, and what it has when it starts again.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use std::path::Path;

use daemon::{Daemon, Network, refusal_to_go_on};
use serde_json::{Value, json};

const ANYBODY: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
/// A coin that anybody may spend.
const FREE_FOR_ALL: &str = "raw(51)#8lvh9jxk";
const ALONE: &str = "-connect=0";
/// No coin fits in such a batch: each change of the coins is written in several.
const SMALL_BATCHES: &str = "-dbbatchsize=1";
const AT_EVERY_WRITE: &str = "-dbcrashratio=1";
const NOW_AND_THEN: &str = "-dbcrashratio=8";
const GOODBYE: &str = "Simulating a crash. Goodbye.";
const BLOCK_COUNT: u32 = 300;
const WAIT_MS: u64 = 60_000;

fn mine(node: &mut Daemon, block_count: u32) {
    node.expect("generatetoaddress", &json!([block_count, ANYBODY]));
}

fn wait_for_height(node: &mut Daemon, height: u32) {
    let reached = node.expect("waitforblockheight", &json!([height, WAIT_MS]));
    assert_eq!(reached["height"], height);
}

/// The coins of `node`: how many, their amount, and the hash of them all.
fn coins_of(node: &mut Daemon) -> Value {
    let mut said = node.expect("gettxoutsetinfo", &json!(["muhash"]));
    said.as_object_mut().unwrap().remove("disk_size");
    said
}

fn log_of(directory: &Path) -> String {
    std::fs::read_to_string(directory.join("regtest/debug.log")).unwrap()
}

fn best_block(node: &mut Daemon) -> Value {
    node.expect("getbestblockhash", &json!([]))
}

/// Asked to stop, the node writes its coins: that is where it stops itself, and says so. It has them all when it starts again.
#[test]
fn passing_a_node_that_stops_itself_in_a_write_has_its_coins_when_it_starts_again() {
    let mut node = Daemon::start_with("crash-once", &[ALONE, "-utxo-state=disk"]);
    mine(&mut node, BLOCK_COUNT);
    let coins = coins_of(&mut node);
    node.restart(&[ALONE, AT_EVERY_WRITE, SMALL_BATCHES]);
    mine(&mut node, 1);
    node.expect("stop", &json!([]));
    node.wait_until_it_leaves();
    assert_eq!(log_of(&node.directory).matches(GOODBYE).count(), 1);

    node.restart(&[ALONE]);

    wait_for_height(&mut node, BLOCK_COUNT + 1);
    let last = best_block(&mut node);
    node.expect("invalidateblock", &json!([last]));
    assert_eq!(coins_of(&mut node), coins);
}

/// A block of more coins than the cache holds has them written at once. Whoever gave it has no answer from a node that stops itself there: it was taken all
/// the same, and is found again.
#[test]
fn breaking_a_block_whose_coins_stop_the_node_has_no_answer_and_is_there_at_the_next_start() {
    const COIN_COUNT: u16 = 30_000;
    let mut giver = Daemon::start_with("crash-asked", &[ALONE]);
    giver.expect("generatetodescriptor", &json!([101, FREE_FOR_ALL]));
    let divided = into_many_coins(&mut giver, COIN_COUNT);
    let last = giver.expect("generateblock", &json!([ANYBODY, [divided]]));
    let small_cache = ["-dbcache=4", "-maxmempool=0", AT_EVERY_WRITE, SMALL_BATCHES];
    let mut node = Daemon::start_with("crash-unanswered", &[&[ALONE], &small_cache[..]].concat());
    for height in 1..=101 {
        let block = block_at(&mut giver, height);
        assert_eq!(node.expect("submitblock", &json!([block])), Value::Null);
    }

    let block = block_at(&mut giver, 102);
    let answer = node.call("submitblock", &json!([block]));

    assert!(answer.is_err(), "{answer:?}");
    node.wait_until_it_leaves();
    assert_eq!(log_of(&node.directory).matches(GOODBYE).count(), 1);
    node.restart(&[ALONE, "-utxo-state=disk"]);
    wait_for_height(&mut node, 102);
    assert_eq!(best_block(&mut node), last["hash"]);
    assert_eq!(coins_of(&mut node), coins_of(&mut giver));
}

fn block_at(giver: &mut Daemon, height: u32) -> Value {
    let hash = giver.expect("getblockhash", &json!([height]));
    giver.expect("getblock", &json!([hash, 0]))
}

/// A payment that divides the reward of the first block, which anybody may spend, into `coin_count` coins of the same kind.
fn into_many_coins(giver: &mut Daemon, coin_count: u16) -> String {
    const EACH_SATS: u64 = 100_000;
    let first = giver.expect("getblockhash", &json!([1]));
    let block = giver.expect("getblock", &json!([first]));
    let reward = block["tx"][0].as_str().unwrap();
    let bytes_of_the_reward: Vec<&str> = (0..reward.len() / 2)
        .rev()
        .map(|index| &reward[2 * index..2 * index + 2])
        .collect();
    let coin = format!("{}0151", hex_of(&EACH_SATS.to_le_bytes()));
    format!(
        "0200000001{}0000000000fffffffffd{}{}00000000",
        bytes_of_the_reward.concat(),
        hex_of(&coin_count.to_le_bytes()),
        coin.repeat(usize::from(coin_count))
    )
}

fn hex_of(bytes: &[u8]) -> String {
    let digits: Vec<String> = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    digits.concat()
}

/// Coins kept in memory are never written there: the two options together ask for what cannot be.
#[test]
fn breaking_coins_in_memory_and_a_crash_in_their_writes_are_refused_together() {
    let directory = daemon::fresh_directory("crash-refused");
    let options = [ALONE, "-utxo-state=memory", AT_EVERY_WRITE];

    let refusal = refusal_to_go_on(Network::Regtest, &directory, &options);

    let expected = "-dbcrashratio stops the node while it writes its coins to the disk: it cannot be used with -utxo-state=memory";
    assert!(refusal.contains(expected), "{refusal}");
    assert!(!directory.join("regtest/blocks").exists());
}

/// A ratio of zero asks for nothing: the node never stops itself, and its coins stay in memory, where those of this chain are.
#[test]
fn neutral_a_ratio_of_zero_changes_nothing() {
    let options = [ALONE, "-dbcrashratio=0", SMALL_BATCHES];
    let mut node = Daemon::start_with("crash-never", &options);
    mine(&mut node, BLOCK_COUNT);
    let coins = coins_of(&mut node);

    node.restart(&options);

    assert_eq!(coins_of(&mut node), coins);
    let regtest = node.directory.join("regtest");
    assert!(!regtest.join("chainstate").exists());
    assert!(!log_of(&node.directory).contains(GOODBYE));
}

/// A node whose coins are in memory puts them on the disk to be stopped there, from its own blocks, and takes back the others once nobody asks for it.
#[test]
fn inverse_coins_in_memory_go_to_the_disk_for_it_and_are_taken_back_without_it() {
    let mut node = Daemon::start_with("crash-in-memory", &[ALONE]);
    mine(&mut node, BLOCK_COUNT);
    let coins = coins_of(&mut node);

    node.restart(&[ALONE, "-dbcrashratio=1000000"]);

    wait_for_height(&mut node, BLOCK_COUNT);
    assert_eq!(coins_of(&mut node), coins);
    assert!(node.directory.join("regtest/chainstate").exists());
    node.restart(&[ALONE]);
    assert_eq!(coins_of(&mut node), coins);
}

/// Stopped in one write after another, the node ends with the coins of one that never was.
#[test]
fn derived_a_node_that_often_stops_itself_ends_as_one_that_never_does() {
    const ROUNDS: u32 = 20;
    const BLOCKS_PER_ROUND: u32 = 15;
    const FEWEST_CRASHES: usize = 5;
    let mut giver = Daemon::start_with("crash-giver", &[ALONE]);
    mine(&mut giver, ROUNDS * BLOCKS_PER_ROUND);
    let mut node = Daemon::start_with("crash-often", &[ALONE, NOW_AND_THEN, SMALL_BATCHES]);
    for round in 0..ROUNDS {
        let mut last = Value::Null;
        for position in 1..=BLOCKS_PER_ROUND {
            last = giver.expect(
                "getblockhash",
                &json!([round * BLOCKS_PER_ROUND + position]),
            );
            let block = giver.expect("getblock", &json!([last, 0]));
            assert_eq!(node.expect("submitblock", &json!([block])), Value::Null);
        }

        node.restart(&[ALONE, "-utxo-state=disk"]);

        wait_for_height(&mut node, (round + 1) * BLOCKS_PER_ROUND);
        assert_eq!(best_block(&mut node), last, "round {round}");
        node.restart(&[ALONE, NOW_AND_THEN, SMALL_BATCHES]);
    }
    node.restart(&[ALONE, "-utxo-state=disk"]);
    assert_eq!(coins_of(&mut node), coins_of(&mut giver));
    let crashes = log_of(&node.directory).matches(GOODBYE).count();
    assert!(crashes >= FEWEST_CRASHES, "{crashes}");
}
