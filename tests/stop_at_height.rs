//! A node that stops by itself once its chain is as high as its operator wants (`-stopatheight`).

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
use serde_json::json;

const MINER_ADDRESS: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
/// Far more than a loaded machine needs.
const WITHIN: Duration = Duration::from_secs(60);
const ALONE: &str = "-connect=0";
const STOPPING: &str = "-stopatheight=3";

/// Makes a block, whose answer may be lost: the node may leave first.
fn make_a_block(node: &mut Daemon) {
    node.call("generatetoaddress", &json!([1, MINER_ADDRESS]))
        .ok();
}

fn block_count(node: &mut Daemon) -> Option<u64> {
    node.call("getblockcount", &json!([])).ok()?.as_u64()
}

/// The block of that height is kept: the node finds it when it starts again.
#[test]
fn passing_the_node_stops_at_the_height_asked_for() {
    let mut node = Daemon::start_with("stop-at-height", &[ALONE, STOPPING]);
    make_a_block(&mut node);
    make_a_block(&mut node);
    assert_eq!(block_count(&mut node), Some(2));

    make_a_block(&mut node);

    node.wait_until_it_leaves();
    node.restart(&[ALONE]);
    assert_eq!(block_count(&mut node), Some(3));
}

/// A node that starts at this height or above has a chain to show: it waits for the next block.
#[test]
fn neutral_a_node_already_that_high_stops_at_its_next_block() {
    let mut node = Daemon::start_with("stop-at-height-again", &[ALONE]);
    for _ in 0..4 {
        make_a_block(&mut node);
    }
    node.restart(&[ALONE, STOPPING]);
    assert_eq!(block_count(&mut node), Some(4));

    make_a_block(&mut node);

    node.wait_until_it_leaves();
}

#[test]
fn inverse_a_height_of_0_never_stops_the_node() {
    let mut node = Daemon::start_with("never-stop", &[ALONE, "-stopatheight=0"]);
    make_a_block(&mut node);
    assert_eq!(block_count(&mut node), Some(1));
}

/// Asked to stop before that height, the node does not wait for it.
#[test]
fn derived_a_node_that_waits_for_a_height_stops_when_asked() {
    let node = Daemon::start_with("stop-before", &[ALONE, STOPPING]);
    let started = Instant::now();
    node.leave();
    assert!(started.elapsed() < WITHIN);
}
