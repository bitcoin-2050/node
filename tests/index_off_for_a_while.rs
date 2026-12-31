//! A node goes on for a while without its indexes, and its chain changes branch meanwhile. Asked for again, each index goes back from the last block it had,
//! which left the chain, and on from there: it is not made again from the first block, which a node that prunes does not have any more.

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
use serde_json::{Value, json};

const PATIENCE: Duration = Duration::from_secs(60);
const BETWEEN_TWO_LOOKS: Duration = Duration::from_millis(50);
/// The branch that is left pays the first one, the other the second one.
const LEFT: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
const KEPT: &str = "bcrt1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qzf4jry";
/// The last block that the two branches share, then their blocks: enough for `-fastprune` to delete a file under the last 288 blocks.
const SHARED: u32 = 590;
const LEFT_BLOCKS: u32 = 10;
const KEPT_BLOCKS: u32 = 70;
const LAST_PRUNED: u32 = 340;

/// The chain of a node, before and after it changed branch.
struct TwoBranches {
    before: Vec<Value>,
    after: Vec<Value>,
}

impl TwoBranches {
    fn new(name: &str) -> TwoBranches {
        let mut source = Daemon::start_with(name, &["-connect=0"]);
        let mut before = mine(&mut source, SHARED, KEPT);
        before.extend(mine(&mut source, LEFT_BLOCKS, LEFT));
        let first_left = source.expect("getblockhash", &json!([SHARED + 1]));
        source.expect("invalidateblock", &json!([first_left]));
        let after = mine(&mut source, KEPT_BLOCKS, KEPT);
        TwoBranches { before, after }
    }
}

fn mine(node: &mut Daemon, block_count: u32, address: &str) -> Vec<Value> {
    let made = node.expect("generatetoaddress", &json!([block_count, address]));
    let hashes = made.as_array().unwrap().iter();
    hashes
        .map(|block_hash| node.expect("getblock", &json!([block_hash, 0])))
        .collect()
}

fn give(node: &mut Daemon, blocks: &[Value]) {
    for block in blocks {
        // A block of the branch that comes second is answered with a word, the others with nothing.
        node.expect("submitblock", &json!([block]));
    }
}

/// Waits until each index is at `height`, or says what they and the log tell.
fn wait_for_the_indexes(node: &mut Daemon, height: u32) {
    let started = Instant::now();
    loop {
        let told = node.expect("getindexinfo", &json!([]));
        let mut indexes = told.as_object().unwrap().values();
        let are_there = indexes.all(|index| {
            index["synced"] == json!(true) && index["best_block_height"] == json!(height)
        });
        if are_there {
            return;
        }
        assert!(started.elapsed() < PATIENCE, "{told}\n{}", node.log());
        std::thread::sleep(BETWEEN_TWO_LOOKS);
    }
}

/// The node has the indexes that `asked` names up to the end of the first branch, changes branch without them, and starts again with them.
fn index_off_while_the_chain_changes_branch(
    node: &mut Daemon,
    options: &[&str],
    asked: &[&str],
    branches: &TwoBranches,
) {
    give(node, &branches.before);
    wait_for_the_indexes(node, SHARED + LEFT_BLOCKS);
    node.restart(options);
    give(node, &branches.after);
    if options.contains(&"-prune=1") {
        node.expect("pruneblockchain", &json!([LAST_PRUNED]));
    }
    node.restart(&[options, asked].concat());
    wait_for_the_indexes(node, SHARED + KEPT_BLOCKS);
}

#[test]
fn breaking_indexes_asked_for_again_after_a_change_of_branch_go_on_though_the_first_blocks_are_gone()
 {
    const OPTIONS: [&str; 3] = ["-connect=0", "-prune=1", "-fastprune"];
    const INDEXES: [&str; 2] = ["-blockfilterindex=1", "-coinstatsindex=1"];
    let branches = TwoBranches::new("index-off-source");
    let mut node = Daemon::start_with("index-off", &[&OPTIONS[..], &INDEXES[..]].concat());

    index_off_while_the_chain_changes_branch(&mut node, &OPTIONS, &INDEXES, &branches);

    let first_kept = &node.expect("getblockchaininfo", &json!([]))["pruneheight"];
    assert!(first_kept.as_u64() > Some(0), "{first_kept}");
    let of_the_index = node.expect("gettxoutsetinfo", &json!(["muhash"]));
    let of_the_coins = node.expect("gettxoutsetinfo", &json!(["muhash", null, false]));
    assert_eq!(of_the_index["muhash"], of_the_coins["muhash"]);
}

#[test]
fn derived_a_transaction_index_asked_for_again_after_a_change_of_branch_keeps_what_it_had() {
    const OPTIONS: [&str; 1] = ["-connect=0"];
    const INDEXES: [&str; 1] = ["-txindex=1"];
    let branches = TwoBranches::new("transactions-off-source");
    let mut node = Daemon::start_with("transactions-off", &[&OPTIONS[..], &INDEXES[..]].concat());

    index_off_while_the_chain_changes_branch(&mut node, &OPTIONS, &INDEXES, &branches);

    let log = node.log();
    assert!(!log.contains("runs are forgotten"), "{log}");
}
