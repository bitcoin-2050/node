//! On the main network a node deletes its old blocks unless it is told otherwise. One that was told to keep them all goes on so, started one day
//! without the option: a chain that took days to download is not deleted for a word forgotten.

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

const NOTHING_SAID: [&str; 1] = ["-connect=0"];
const EVERY_BLOCK: [&str; 2] = ["-connect=0", "-prune=0"];
const SOME_BLOCKS: [&str; 2] = ["-connect=0", "-prune=600"];
const NOTICE_OF_BLOCKS_KEPT: &str = "This data directory keeps every block, and the node goes on so. To have it delete the old ones, start it with -prune=550";
const NOTICE_OF_BLOCKS_DELETED: &str =
    "The node deletes its old blocks beyond 550 MiB. To keep them all, start it with -prune=0";
const BYTES_PER_MEBIBYTE: u64 = 1024 * 1024;

fn main_node(name: &str, arguments: &[&str]) -> Daemon {
    Daemon::start_on_with(Network::Mainnet, name, arguments)
}

/// The most that `node` keeps of its blocks, in bytes; null when it keeps them all.
fn target_of(node: &mut Daemon) -> Value {
    node.expect("getblockchaininfo", &json!([]))["prune_target_size"].clone()
}

#[test]
fn passing_a_node_that_keeps_every_block_goes_on_so_when_nobody_says_it_again() {
    let mut node = main_node("every-block-kept", &EVERY_BLOCK);
    assert_eq!(target_of(&mut node), Value::Null);

    node.restart(&NOTHING_SAID);

    assert_eq!(target_of(&mut node), Value::Null);
    assert!(node.log().contains(NOTICE_OF_BLOCKS_KEPT));
}

/// Only a number deletes blocks, and the node remembers that one as well.
#[test]
fn inverse_a_target_given_ends_it_for_the_starts_to_come() {
    let mut node = main_node("every-block-no-more", &EVERY_BLOCK);

    node.restart(&SOME_BLOCKS);
    let asked = target_of(&mut node);
    node.restart(&NOTHING_SAID);

    assert_eq!(asked, 600 * BYTES_PER_MEBIBYTE);
    assert_eq!(target_of(&mut node), 550 * BYTES_PER_MEBIBYTE);
}

/// Fewer blocks are kept than the last time: whoever forgot the option reads it before they are gone.
#[test]
fn derived_the_log_says_that_a_larger_target_is_left() {
    let mut node = main_node("every-block-larger-target", &SOME_BLOCKS);
    let told = "This node was last started with -prune=600, and nobody says it now";
    assert!(!node.log().contains(told));

    node.restart(&NOTHING_SAID);

    let log = node.log();
    assert!(log.contains(told), "{log}");
}

#[test]
fn neutral_a_new_node_deletes_its_old_blocks_and_says_so() {
    let mut node = main_node("every-block-never-asked", &NOTHING_SAID);

    assert_eq!(target_of(&mut node), 550 * BYTES_PER_MEBIBYTE);
    let log = node.log();
    assert!(log.contains(NOTICE_OF_BLOCKS_DELETED), "{log}");
    assert!(!log.contains(NOTICE_OF_BLOCKS_KEPT), "{log}");
}

const PRUNING_BY_HAND: [&str; 3] = ["-connect=0", "-fastprune", "-prune=1"];

/// A node of 1,000 blocks without the first ones, and the last height that it deleted.
fn pruned_node(name: &str) -> (Daemon, Value) {
    let anybody = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
    let mut node = Daemon::start_with(name, &PRUNING_BY_HAND);
    node.expect("generatetoaddress", &json!([1_000, anybody]));
    let last_pruned = node.expect("pruneblockchain", &json!([700]));
    (node, last_pruned)
}

/// What is deleted is in the log.
#[test]
fn derived_the_log_says_which_blocks_were_deleted() {
    let (node, last_pruned) = pruned_node("every-block-deleted");

    let log = node.log();

    let told = format!(" block files, up to height {last_pruned}: ");
    assert!(log.contains(&told), "{told}\n{log}");
}

/// A node refused because it lacks blocks does not remember that it keeps them all: the next start without the option would be refused too.
#[test]
fn breaking_a_node_that_lacks_blocks_is_not_remembered_as_keeping_them_all() {
    let (node, _last_pruned) = pruned_node("every-block-refused");
    let data_directory = node.directory.clone();
    let what_is_remembered = data_directory.join("regtest/blocks/every-block");
    node.leave();

    refusal_to_go_on(Network::Regtest, &data_directory, &EVERY_BLOCK);

    assert!(!what_is_remembered.exists());
}
