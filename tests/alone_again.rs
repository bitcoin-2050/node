//! A node that nobody can help, started again: with a header whose block it never had, or behind the blocks of its own files. It goes on
//! from what it has, and takes the next block.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use std::path::PathBuf;
use std::time::{Duration, Instant};

use daemon::Daemon;
use serde_json::{Value, json};

const ANYBODY: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
const ALONE: [&str; 1] = ["-connect=0"];
/// What the names of the files of the coins start with.
const NAME_OF_THE_COINS: &str = "utxo-set";
const WAIT_MS: u64 = 20_000;
/// Under the time after which a node that does not stop is killed.
const AN_ORDINARY_RESTART: Duration = Duration::from_secs(20);
const HEADER_HEXADECIMAL_DIGITS: usize = 160;

fn mine(node: &mut Daemon, block_count: u32) {
    node.expect("generatetoaddress", &json!([block_count, ANYBODY]));
}

/// A block on the tip of `node`, which does not have it: its bytes, in hexadecimal digits.
fn next_block(node: &mut Daemon) -> String {
    let made = node.expect("generateblock", &json!([ANYBODY, [], false]));
    made["hex"].as_str().unwrap().to_owned()
}

fn height_of(node: &mut Daemon) -> Value {
    node.expect("getblockcount", &json!([]))
}

/// The header of a block came, and the block never did: whoever held it back would stop the node for good.
#[test]
fn breaking_a_header_whose_block_never_came_does_not_hold_a_node_started_alone() {
    let mut node = Daemon::start_with("alone-header", &ALONE);
    mine(&mut node, 5);
    let withheld = next_block(&mut node);
    node.expect(
        "submitheader",
        &json!([withheld[..HEADER_HEXADECIMAL_DIGITS]]),
    );

    node.restart(&ALONE);

    assert_eq!(height_of(&mut node), 5);
    mine(&mut node, 2);
    assert_eq!(height_of(&mut node), 7);
}

/// The same node, given the block at last.
#[test]
fn passing_the_block_of_a_header_known_before_is_taken_when_it_comes() {
    let mut node = Daemon::start_with("alone-block", &ALONE);
    mine(&mut node, 5);
    let withheld = next_block(&mut node);
    node.expect(
        "submitheader",
        &json!([withheld[..HEADER_HEXADECIMAL_DIGITS]]),
    );

    node.restart(&ALONE);

    assert_eq!(node.expect("submitblock", &json!([withheld])), Value::Null);
    assert_eq!(height_of(&mut node), 6);
}

/// The same node, asked for more work than its chain has: it says once that nobody can help it, rests, and stops when it is told to.
#[test]
fn derived_a_node_below_the_work_asked_for_looks_for_a_peer_once_and_stops_at_once() {
    const FAR_MORE_WORK: &str = "-minimumchainwork=0xffff";
    let mut node = Daemon::start_with("alone-below-the-work", &ALONE);
    mine(&mut node, 5);
    let withheld = next_block(&mut node);
    node.expect(
        "submitheader",
        &json!([withheld[..HEADER_HEXADECIMAL_DIGITS]]),
    );

    node.restart(&["-connect=0", FAR_MORE_WORK]);

    assert_eq!(height_of(&mut node), 5);
    let started = Instant::now();
    node.restart(&ALONE);
    assert!(started.elapsed() < AN_ORDINARY_RESTART);
    let looked_for_a_peer = node.log().matches("nobody to ask for the chain").count();
    // Each of the three starts said it.
    assert_eq!(looked_for_a_peer, 3);
}

/// The files of the coins as they are in `node`, to give them back to it.
fn files_of_the_coins(node: &Daemon) -> Vec<(PathBuf, Vec<u8>)> {
    let directory = node.directory.join("regtest");
    let mut files = Vec::new();
    for entry in std::fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap();
        if name.starts_with(NAME_OF_THE_COINS) {
            let bytes = std::fs::read(&path).unwrap();
            files.push((path, bytes));
        }
    }
    files
}

/// Cut once its blocks were written and before its coins were: the blocks after them are in its files, and nowhere else.
#[test]
fn inverse_a_node_cut_ahead_of_its_coins_takes_its_own_blocks_again() {
    let mut node = Daemon::start_with("alone-cut", &ALONE);
    mine(&mut node, 5);
    node.restart(&ALONE);
    let coins = files_of_the_coins(&node);
    assert_ne!(coins.len(), 0);
    mine(&mut node, 20);
    let tip = node.expect("getbestblockhash", &json!([]));

    node.restart_after(&ALONE, || {
        for (path, bytes) in &coins {
            std::fs::write(path, bytes).unwrap();
        }
    });

    let reached = node.expect("waitforblockheight", &json!([25, WAIT_MS]));
    assert_eq!(reached["hash"], tip);
    mine(&mut node, 1);
    assert_eq!(height_of(&mut node), 26);
}

/// Killed before anything was written: what was not is lost, and the node goes on from what was.
#[test]
fn neutral_a_node_killed_alone_goes_on_from_what_it_had_written() {
    let mut node = Daemon::start_with("alone-killed", &ALONE);
    mine(&mut node, 5);
    node.restart(&ALONE);
    mine(&mut node, 20);

    node.restart_after_a_kill(&ALONE);

    let height = height_of(&mut node).as_u64().unwrap();
    assert!((5..=25).contains(&height), "{height}");
    mine(&mut node, 1);
    assert_eq!(height_of(&mut node), height + 1);
}
