//! The statistics of the set of coins, kept after each block (`-coinstatsindex`): those that a walk of the set gives,
//! for any block, in any order the blocks came and went.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use daemon::Daemon;
use serde_json::{Value, json};

const ALONE: &str = "-connect=0";
const WITH_STATISTICS: [&str; 3] = [ALONE, "-coinstatsindex", "-fallbackfee=0.0002"];
const WITHOUT_STATISTICS: [&str; 2] = [ALONE, "-fallbackfee=0.0002"];
const FOREIGN_ADDRESS: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
/// The first coinbase can be spent in the next block.
const MATURE_HEIGHT: u32 = 101;
/// Enough blocks for a node that prunes to delete the first files of them, up to a height that its last blocks do not hold.
const PRUNED_BLOCKS: u32 = 1_000;
const PRUNED_UP_TO: u32 = 700;
/// One of the blocks deleted.
const DELETED_HEIGHT: u32 = 50;
/// Far more than a loaded machine needs.
const WITHIN: Duration = Duration::from_secs(60);
/// What a walk of the set tells and the index does not keep.
const OF_A_WALK_ONLY: [&str; 2] = ["transactions", "disk_size"];
/// What the index tells and a walk cannot know.
const OF_THE_INDEX_ONLY: [&str; 2] = ["total_unspendable_amount", "block_info"];

/// A node with a wallet that can pay.
fn paying_node(name: &str, options: &[&str]) -> Daemon {
    let mut node = Daemon::start_with(name, options);
    node.expect("createwallet", &json!(["payer"]));
    let own = node.expect("getnewaddress", &json!([]));
    node.expect("generatetoaddress", &json!([MATURE_HEIGHT, own]));
    node
}

/// A block with a payment and an output that nobody can spend.
fn block_with_payments(node: &mut Daemon) -> Value {
    let outputs = json!({FOREIGN_ADDRESS: 1.5, "data": "00ff"});
    node.expect("send", &json!([outputs]));
    node.expect("generatetoaddress", &json!([1, FOREIGN_ADDRESS]))[0].clone()
}

fn without(mut answer: Value, names: &[&str]) -> Value {
    for name in names {
        answer.as_object_mut().unwrap().remove(*name).unwrap();
    }
    answer
}

/// The statistics of the last block, by a walk of the set.
fn walked(node: &mut Daemon) -> Value {
    let answer = node.expect("gettxoutsetinfo", &json!(["muhash", null, false]));
    without(answer, &OF_A_WALK_ONLY)
}

/// Those of `block`, from the index.
fn kept(node: &mut Daemon, block: &Value) -> Value {
    let answer = node.expect("gettxoutsetinfo", &json!(["muhash", block]));
    without(answer, &OF_THE_INDEX_ONLY)
}

/// The last block has in the index what a walk gives.
fn assert_the_index_is_right(node: &mut Daemon) {
    wait_for_the_index(node);
    let tip = node.expect("getbestblockhash", &json!([]));
    assert_eq!(kept(node, &tip), walked(node));
}

/// Waits for the index of a node that has just started to be at the last block.
fn wait_for_the_index(node: &mut Daemon) {
    let deadline = Instant::now() + WITHIN;
    let count = node.expect("getblockcount", &json!([]));
    let expected = json!({"synced": true, "best_block_height": count});
    while node.expect("getindexinfo", &json!(["coinstatsindex"]))["coinstatsindex"] != expected {
        assert!(Instant::now() < deadline, "the index is not at the tip");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn passing_each_block_keeps_the_statistics_that_a_walk_gave_then() {
    let mut node = paying_node("coin-statistics", &WITH_STATISTICS);
    let mut by_block = Vec::new();
    for _ in 0..3 {
        let hash = block_with_payments(&mut node);
        by_block.push((hash, walked(&mut node)));
    }

    for (hash, expected) in by_block {
        assert_eq!(kept(&mut node, &hash), expected);
        assert_eq!(kept(&mut node, &expected["height"]), expected);
        let without_hash = node.expect("gettxoutsetinfo", &json!(["none", hash]));
        assert_eq!(
            without(without_hash, &OF_THE_INDEX_ONLY),
            without(expected, &["muhash"])
        );
    }
}

/// What came in with a block is what it paid out, to those who can spend it and to nobody.
#[test]
fn derived_the_amounts_of_each_block_balance() {
    let mut node = paying_node("coin-amounts", &WITH_STATISTICS);
    block_with_payments(&mut node);
    let mut unspendable_sats = 0;
    for height in 0..=MATURE_HEIGHT + 1 {
        let answer = node.expect("gettxoutsetinfo", &json!(["none", height]));
        let block = &answer["block_info"];
        let subsidy_sats = 5_000_000_000;

        let came_in = sats(&block["prevout_spent"]) + subsidy_sats;
        let paid_out = sats(&block["new_outputs_ex_coinbase"]) + sats(&block["coinbase"]);

        assert_eq!(came_in, paid_out + sats(&block["unspendable"]), "{height}");
        unspendable_sats += sats(&block["unspendable"]);
        assert_eq!(sats(&answer["total_unspendable_amount"]), unspendable_sats);
    }
    let first = node.expect("gettxoutsetinfo", &json!(["none", 0]));
    assert_eq!(first["block_info"]["unspendables"]["genesis_block"], 50.0);
    assert_eq!(first["txouts"], 0);
}

fn sats(amount: &Value) -> i64 {
    let text = format!("{:.8}", amount.as_f64().unwrap());
    text.replace('.', "").parse().unwrap()
}

/// A block that leaves the chain keeps its own statistics, under its hash; its height gets those of the block that
/// took its place.
#[test]
fn inverse_blocks_that_leave_the_chain_are_taken_back() {
    let mut node = paying_node("coin-branches", &WITH_STATISTICS);
    let before = walked(&mut node);
    let first_gone = block_with_payments(&mut node);
    let last_gone = block_with_payments(&mut node);
    let of_last_gone = walked(&mut node);

    node.expect("invalidateblock", &json!([first_gone]));
    wait_for_the_index(&mut node);
    assert_eq!(kept(&mut node, &json!(MATURE_HEIGHT)), before);
    let own = node.expect("getnewaddress", &json!([]));
    node.expect("generatetoaddress", &json!([3, own]));

    assert_the_index_is_right(&mut node);
    assert_eq!(kept(&mut node, &last_gone), of_last_gone);
    let at_its_height = kept(&mut node, &json!(MATURE_HEIGHT + 2));
    assert_ne!(at_its_height["muhash"], of_last_gone["muhash"]);
}

/// Killed, or started without the option while its last block left the chain, the node finds the statistics again.
#[test]
fn derived_the_index_goes_on_from_where_the_node_was() {
    let mut node = paying_node("coin-restarts", &WITH_STATISTICS);
    block_with_payments(&mut node);
    node.restart_after_a_kill(&WITH_STATISTICS);
    assert_the_index_is_right(&mut node);

    node.restart(&WITHOUT_STATISTICS);
    let gone = node.expect("getbestblockhash", &json!([]));
    node.expect("invalidateblock", &json!([gone]));
    node.expect("generatetoaddress", &json!([2, FOREIGN_ADDRESS]));
    node.restart(&WITH_STATISTICS);
    assert_the_index_is_right(&mut node);
}

/// Killed just after a block, a node that prunes starts again under it, from its last state: the statistics of the
/// blocks it deleted cannot be made again, and are still there.
#[test]
fn breaking_a_node_killed_after_it_pruned_keeps_its_statistics() {
    let options = [ALONE, "-coinstatsindex", "-prune=1", "-fastprune"];
    let mut node = Daemon::start_with("coin-pruned-kill", &options);
    node.expect(
        "generatetoaddress",
        &json!([PRUNED_BLOCKS, FOREIGN_ADDRESS]),
    );
    wait_for_the_index(&mut node);
    node.restart(&options);
    wait_for_the_index(&mut node);
    let last_deleted = node.expect("pruneblockchain", &json!([PRUNED_UP_TO]));
    let of_a_deleted_block = kept(&mut node, &json!(DELETED_HEIGHT));
    node.expect("generatetoaddress", &json!([2, FOREIGN_ADDRESS]));
    wait_for_the_index(&mut node);

    node.restart_after_a_kill(&options);

    assert!(last_deleted.as_u64().unwrap() > u64::from(DELETED_HEIGHT));
    assert_eq!(node.expect("getblockcount", &json!([])), PRUNED_BLOCKS);
    wait_for_the_index(&mut node);
    assert_eq!(kept(&mut node, &json!(DELETED_HEIGHT)), of_a_deleted_block);
    node.expect("generatetoaddress", &json!([3, FOREIGN_ADDRESS]));
    assert_the_index_is_right(&mut node);
}

/// The disk of an index that refuses what the node writes: a folder has the place of its file, which is kept beside.
struct RefusingDisk {
    file: PathBuf,
    kept: PathBuf,
}

impl RefusingDisk {
    fn under(node: &Daemon) -> RefusingDisk {
        let index = node.directory.join("regtest/indexes/coinstats");
        let disk = RefusingDisk {
            file: index.join("best.dat"),
            kept: index.join("best.kept"),
        };
        fs::rename(&disk.file, &disk.kept).unwrap();
        fs::create_dir(&disk.file).unwrap();
        disk
    }

    fn accept_again(&self) {
        fs::remove_dir(&self.file).unwrap();
        fs::rename(&self.kept, &self.file).unwrap();
    }
}

/// The node would delete the blocks that its index has still to read. It leaves as after `stop`, and says why, and what to do: started again once that is done, its
/// coins and its wallet are there, and the index goes on from where it was.
#[test]
fn breaking_a_node_that_prunes_stops_when_the_disk_refuses_its_index() {
    let options = [ALONE, "-coinstatsindex", "-prune=1", "-fallbackfee=0.0002"];
    let mut node = paying_node("coin-refused", &options);
    wait_for_the_index(&mut node);
    let disk = RefusingDisk::under(&node);

    block_with_payments(&mut node);

    let left = node.departure(WITHIN).unwrap();
    assert_eq!(left.exit_code, Some(1), "{}", left.errors);
    let what_to_do = "It stops again at each start until you do one of two things: make room on the disk, or give the node the right to its folders, and the index goes on from where it was; or leave -coinstatsindex out, and the node goes on without this index";
    assert!(left.errors.contains("coinstatsindex: "), "{}", left.errors);
    assert!(left.errors.contains(what_to_do), "{}", left.errors);
    node.restart_after(&options, || disk.accept_again());
    let height = node.expect("getblockcount", &json!([]));
    assert_eq!(height, MATURE_HEIGHT + 1);
    let wallet = node.expect("loadwallet", &json!(["payer"]));
    assert_eq!(wallet["name"], "payer");
    let payments = node.expect("listtransactions", &json!(["*", 1]));
    assert_eq!(payments[0]["confirmations"], 1);
    assert_the_index_is_right(&mut node);
}

/// No block is lost there: the node goes on, and the index does at the next start.
#[test]
fn neutral_a_node_that_keeps_every_block_goes_on_when_the_disk_refuses_its_index() {
    let mut node = paying_node("coin-refused-whole", &WITH_STATISTICS);
    wait_for_the_index(&mut node);
    let disk = RefusingDisk::under(&node);

    block_with_payments(&mut node);
    let deadline = Instant::now() + WITHIN;
    while !node.log().contains("The index goes no further") {
        assert!(Instant::now() < deadline, "the disk refuses nothing");
    }
    node.expect("generatetoaddress", &json!([1, FOREIGN_ADDRESS]));

    let height = node.expect("getblockcount", &json!([]));
    assert_eq!(height, MATURE_HEIGHT + 2);
    node.restart_after(&WITH_STATISTICS, || disk.accept_again());
    assert_the_index_is_right(&mut node);
}

/// Killed with no other state than the one that it started from, the index being made since: it goes on from there, and reads no other
/// block again.
#[test]
fn neutral_a_killed_node_does_not_index_its_first_blocks_again() {
    let mut node = Daemon::start_with("coin-kill", &WITHOUT_STATISTICS);
    node.expect(
        "generatetoaddress",
        &json!([MATURE_HEIGHT, FOREIGN_ADDRESS]),
    );
    node.restart(&WITH_STATISTICS);
    wait_for_the_index(&mut node);
    node.expect("generatetoaddress", &json!([2, FOREIGN_ADDRESS]));
    wait_for_the_index(&mut node);

    node.restart_after_a_kill(&WITH_STATISTICS);

    assert_the_index_is_right(&mut node);
    let log = node.log();
    let goes_on = format!("the index goes on from block {MATURE_HEIGHT}");
    assert!(log.contains(&goes_on), "{log}");
    assert!(!log.contains("starts again from the first block"));
}

#[test]
fn breaking_what_the_index_cannot_tell_is_refused_by_its_reason() {
    let mut node = Daemon::start_with("coin-refusals", &WITH_STATISTICS);
    node.expect("generatetoaddress", &json!([2, FOREIGN_ADDRESS]));
    let nowhere = "ff".repeat(32);
    let refusals = [
        (
            json!(["hash_serialized_3", 1]),
            -8,
            "hash_serialized_3 hash type cannot be queried for a specific block",
        ),
        (
            json!(["muhash", 1, false]),
            -8,
            "Cannot set use_index to false when querying for a specific block",
        ),
        (
            json!(["muhash", 3]),
            -8,
            "Target block height 3 after current tip 2",
        ),
        (json!(["muhash", nowhere]), -5, "Block not found"),
    ];
    for (params, code, message) in refusals {
        node.assert_refused("gettxoutsetinfo", &params, code, message);
    }
}

/// Without the option there is no index, and the walk of the set answers as before; with it, the hash of the
/// serialized set still comes from a walk.
#[test]
fn neutral_the_walk_of_the_set_is_the_same_with_and_without_the_index() {
    let mut node = paying_node("coin-walks", &WITH_STATISTICS);
    let with = node.expect("gettxoutsetinfo", &json!([]));
    assert!(with["hash_serialized_3"].is_string());

    node.restart(&WITHOUT_STATISTICS);

    let info = node.expect("getindexinfo", &json!([]));
    assert_eq!(info, json!({}));
    let without_it = node.expect("gettxoutsetinfo", &json!([]));
    assert_eq!(
        without(without_it, &["disk_size"]),
        without(with, &["disk_size"])
    );
}
