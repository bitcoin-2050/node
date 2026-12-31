//! The four indexes of a node whose chain changes branch again and again while they follow it: each one tells the chain as it is, whatever they had read of the
//! branches that lost.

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

use bitcoin2050_primitives::Hash256;
use daemon::Daemon;
use serde_json::{Value, json};

const PATIENCE: Duration = Duration::from_secs(60);
/// The branches that lose pay the first one, those that win the second one.
const LOSER: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
const WINNER: &str = "bcrt1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qzf4jry";
const WITHOUT_INDEXES: [&str; 1] = ["-connect=0"];
const WITH_EVERY_INDEX: [&str; 6] = [
    "-connect=0",
    "-prune=0",
    "-blockfilterindex=1",
    "-txindex=1",
    "-coinstatsindex=1",
    "-addressindex=1",
];
const INDEX_COUNT: usize = 4;
/// Blocks of a branch that loses, and of the one that takes its place.
const LOST: u32 = 3;
const KEPT: u32 = 4;
const TURNS: u32 = 100;
const SATOSHIS_PER_BITCOIN: f64 = 100_000_000.0;

fn mine(node: &mut Daemon, block_count: u32, address: &str) -> Vec<Value> {
    let made = node.expect("generatetoaddress", &json!([block_count, address]));
    let hashes = made.as_array().unwrap().iter();
    hashes
        .map(|block_hash| node.expect("getblock", &json!([block_hash, 0])))
        .collect()
}

/// The blocks of a chain that changes branch [`TURNS`] times, in the order they were made.
fn blocks_of_a_restless_chain() -> Vec<Value> {
    let mut source = Daemon::start_with("branches-source", &WITHOUT_INDEXES);
    let mut blocks = mine(&mut source, 5, WINNER);
    for _ in 0..TURNS {
        let height = source.expect("getblockcount", &json!([])).as_u64().unwrap();
        blocks.extend(mine(&mut source, LOST, LOSER));
        let first_lost = source.expect("getblockhash", &json!([height + 1]));
        source.expect("invalidateblock", &json!([first_lost]));
        blocks.extend(mine(&mut source, KEPT, WINNER));
    }
    blocks
}

fn give(node: &mut Daemon, blocks: &[Value]) {
    for block in blocks {
        // A block of the branch that loses is answered with a word, the others with nothing.
        node.expect("submitblock", &json!([block]));
    }
}

fn wait_for_the_indexes(node: &mut Daemon, height: u64) {
    let started = Instant::now();
    loop {
        let told = node.expect("getindexinfo", &json!([]));
        let indexes = told.as_object().unwrap();
        assert_eq!(indexes.len(), INDEX_COUNT, "{told}");
        let are_there = indexes.values().all(|index| {
            index["synced"] == json!(true) && index["best_block_height"] == json!(height)
        });
        if are_there {
            return;
        }
        assert!(started.elapsed() < PATIENCE, "{told}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn bytes_of(hex: &Value) -> Vec<u8> {
    let text = hex.as_str().unwrap();
    (0..text.len())
        .step_by(2)
        .map(|place| u8::from_str_radix(&text[place..place + 2], 16).unwrap())
        .collect()
}

/// Every block of the chain is in each index, and nothing of another branch: the filter headers come one from the other, each payment is found in its block,
/// the statistics are those of the coins, and the balances those of the blocks.
fn assert_the_indexes_tell_the_chain(node: &mut Daemon) {
    let height = node.expect("getblockcount", &json!([])).as_u64().unwrap();
    wait_for_the_indexes(node, height);
    let mut previous_header = [0_u8; 32];
    let mut paid_to_the_winner = 0.0;
    for each in 0..=height {
        let block_hash = node.expect("getblockhash", &json!([each]));
        let told = node.expect("getblockfilter", &json!([block_hash]));
        let filter_hash = Hash256::double_sha256(&bytes_of(&told["filter"]));
        let preimage = [filter_hash.as_bytes().as_slice(), &previous_header].concat();
        let header = Hash256::double_sha256(&preimage);
        assert_eq!(told["header"], json!(header.to_string()), "height {each}");
        previous_header = *header.as_bytes();
        let statistics = node.expect("gettxoutsetinfo", &json!(["none", each]));
        assert_eq!(statistics["bestblock"], block_hash, "height {each}");
        if each == 0 {
            continue;
        }
        let block = node.expect("getblock", &json!([block_hash, 2]));
        for payment in block["tx"].as_array().unwrap() {
            let found = node.expect("getrawtransaction", &json!([payment["txid"], true]));
            assert_eq!(found["blockhash"], block_hash, "height {each}");
            for output in payment["vout"].as_array().unwrap() {
                if output["scriptPubKey"]["address"] == json!(WINNER) {
                    paid_to_the_winner += output["value"].as_f64().unwrap();
                }
            }
        }
    }
    let of_the_index = node.expect("gettxoutsetinfo", &json!(["muhash"]));
    let of_the_coins = node.expect("gettxoutsetinfo", &json!(["muhash", null, false]));
    assert_eq!(of_the_index["muhash"], of_the_coins["muhash"]);
    let balance = node.expect("getaddressbalance", &json!([WINNER]));
    let told = balance["balance"].as_f64().unwrap() * SATOSHIS_PER_BITCOIN;
    let expected = paid_to_the_winner * SATOSHIS_PER_BITCOIN;
    assert!((told - expected).abs() < 1.0, "{balance}, {expected}");
}

/// The blocks come as fast as the node takes them: the indexes are a few blocks behind, and the chain turns under them.
#[test]
fn breaking_a_chain_that_turns_under_its_indexes_leaves_nothing_false_in_them() {
    let blocks = blocks_of_a_restless_chain();
    let mut node = Daemon::start_with("branches-followed", &WITH_EVERY_INDEX);

    give(&mut node, &blocks);

    assert_the_indexes_tell_the_chain(&mut node);
    node.restart(&WITH_EVERY_INDEX);
    assert_the_indexes_tell_the_chain(&mut node);
}

/// The node is killed while it goes back to another branch, at one moment and another, then goes on.
#[test]
fn inverse_a_node_killed_while_it_goes_back_has_indexes_that_tell_the_chain() {
    let mut node = Daemon::start_with("branches-killed", &WITH_EVERY_INDEX);
    mine(&mut node, 120, WINNER);
    for (kill_after_ms, first_left) in [(1, 60), (4, 80), (15, 40), (40, 100)] {
        // A kill takes back what the disk does not have yet: the blocks are to be there.
        node.restart(&WITH_EVERY_INDEX);
        let left = node.expect("getblockhash", &json!([first_left]));
        let mut operator = node.another_caller();
        let refusing = std::thread::spawn({
            let left = left.clone();
            // The node is killed under this call: it has no answer to give.
            move || {
                operator
                    .call("invalidateblock", &json!([left]), PATIENCE)
                    .ok()
            }
        });
        std::thread::sleep(Duration::from_millis(kill_after_ms));
        node.restart_after_a_kill(&WITH_EVERY_INDEX);
        refusing.join().unwrap();

        assert_the_indexes_tell_the_chain(&mut node);
        // Paid to somebody else: the same block again would be the one just refused.
        mine(&mut node, 2, LOSER);
        node.expect("reconsiderblock", &json!([left]));
        assert_the_indexes_tell_the_chain(&mut node);
    }
}

/// The operator puts a branch aside and takes it back: each index is the one of a chain that never moved.
#[test]
fn neutral_a_branch_put_aside_and_taken_back_changes_no_index() {
    let mut node = Daemon::start_with("branches-put-aside", &WITH_EVERY_INDEX);
    mine(&mut node, 40, WINNER);
    let tip = node.expect("getbestblockhash", &json!([]));
    wait_for_the_indexes(&mut node, 40);
    let filter = node.expect("getblockfilter", &json!([tip]));
    let left = node.expect("getblockhash", &json!([30]));

    for _ in 0..10 {
        node.expect("invalidateblock", &json!([left]));
        node.expect("reconsiderblock", &json!([left]));
    }

    node.expect("waitforblockheight", &json!([40, 60_000]));
    assert_the_indexes_tell_the_chain(&mut node);
    assert_eq!(node.expect("getblockfilter", &json!([tip])), filter);
}
