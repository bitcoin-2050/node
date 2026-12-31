//! A node that pruned is asked to keep every block: it no longer has them all, and says so rather than tell its peers and its owner that it does.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use daemon::{Daemon, Network, refusal_to_go_on};
use serde_json::{Value, json};

const ANYBODY: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
const BLOCK_COUNT: u32 = 1_000;
/// Under the last 288 blocks, which nothing deletes.
const HEIGHT_TO_PRUNE: u32 = 700;
const PRUNING_BY_HAND: [&str; 3] = ["-connect=0", "-fastprune", "-prune=1"];
const EVERY_BLOCK: [&str; 3] = ["-connect=0", "-fastprune", "-prune=0"];
/// On regtest a node keeps every block unless it is told otherwise.
const NOTHING_SAID: [&str; 2] = ["-connect=0", "-fastprune"];

/// A chain of 1,000 blocks on small files, the first ones deleted when `is_pruned`.
fn node_of_a_thousand_blocks(name: &str) -> Daemon {
    let mut node = Daemon::start_with(name, &PRUNING_BY_HAND);
    node.expect("generatetoaddress", &json!([BLOCK_COUNT, ANYBODY]));
    node
}

fn prune(node: &mut Daemon) -> Value {
    node.expect("pruneblockchain", &json!([HEIGHT_TO_PRUNE]))
}

#[test]
fn breaking_a_node_that_pruned_does_not_start_to_keep_every_block() {
    let mut node = node_of_a_thousand_blocks("pruned-then-whole");
    let last_pruned = prune(&mut node);
    let data_directory = node.directory.clone();
    node.leave();

    let refusals = [
        refusal_to_go_on(Network::Regtest, &data_directory, &EVERY_BLOCK),
        refusal_to_go_on(Network::Regtest, &data_directory, &NOTHING_SAID),
    ];

    let told = format!(
        "this node pruned, and no longer has every block up to height {last_pruned}: it cannot keep them all from now on, as -prune=0 asks.\nTo go on as before, start it with the value it had, or with -prune=1, which deletes nothing by itself. To have every block, stop the node, remove the folder blocks and the file utxo-set.bin of {}, leave the wallets, and start again: the node downloads and validates the chain anew.",
        data_directory.join("regtest").display()
    );
    for refusal in refusals {
        assert!(refusal.contains(&told), "{refusal}");
    }
}

/// The refusal changes nothing: the node goes on as soon as it may prune.
#[test]
fn inverse_the_node_refused_goes_on_once_it_may_prune_again() {
    let mut node = node_of_a_thousand_blocks("pruned-then-pruning");
    prune(&mut node);
    let tip = node.expect("getbestblockhash", &json!([]));
    let data_directory = node.directory.clone();
    node.leave();
    refusal_to_go_on(Network::Regtest, &data_directory, &EVERY_BLOCK);

    let mut restarted = Daemon::start_in(&data_directory, &PRUNING_BY_HAND);

    assert_eq!(restarted.expect("getbestblockhash", &json!([])), tip);
    assert_eq!(
        restarted.expect("getblockchaininfo", &json!([]))["pruned"],
        true
    );
}

/// A node that was allowed to prune and never did has every block: it may keep them.
#[test]
fn neutral_a_node_that_deleted_nothing_may_keep_every_block_from_now_on() {
    let mut node = node_of_a_thousand_blocks("never-pruned");
    let first = node.expect("getblockhash", &json!([1]));

    node.restart(&EVERY_BLOCK);

    let chain = node.expect("getblockchaininfo", &json!([]));
    assert_eq!(chain["pruned"], false);
    assert_eq!(chain["blocks"], BLOCK_COUNT);
    assert!(node.expect("getblock", &json!([first, 0])).is_string());
}
