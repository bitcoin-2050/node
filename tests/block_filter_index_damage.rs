//! The block filter index on a disk that changes its file: a node with every block makes the lost filters again, and one that deleted its blocks says what to do.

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
use std::time::{Duration, Instant};

use daemon::{Daemon, Network, refusal_to_go_on};
use serde_json::{Value, json};

const PATIENCE: Duration = Duration::from_secs(60);
const ANYBODY: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
const WHOLE: [&str; 3] = ["-connect=0", "-prune=0", "-blockfilterindex=1"];
const PRUNED: [&str; 3] = ["-connect=0", "-prune=1", "-blockfilterindex=1"];
const BLOCKS: u32 = 30;
const FILTERS: &str = "regtest/indexes/blockfilter/basic/filters.dat";
const MADE_AGAIN: &str = "the others are made again from the blocks";

fn node_with_blocks(name: &str, options: &[&str]) -> Daemon {
    let mut node = Daemon::start_with(name, options);
    node.expect("generatetoaddress", &json!([BLOCKS, ANYBODY]));
    wait_for_the_index(&mut node);
    node
}

fn wait_for_the_index(node: &mut Daemon) {
    let started = Instant::now();
    loop {
        let indexes = node.expect("getindexinfo", &json!([]));
        let index = &indexes["basic block filter index"];
        if index["synced"] == json!(true) && index["best_block_height"] == json!(BLOCKS) {
            return;
        }
        assert!(started.elapsed() < PATIENCE, "{indexes}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn every_filter(node: &mut Daemon) -> Vec<Value> {
    let mut filters = Vec::new();
    for height in 0..=BLOCKS {
        let block_hash = node.expect("getblockhash", &json!([height]));
        filters.push(node.expect("getblockfilter", &json!([block_hash])));
    }
    filters
}

/// Changes the magic of a record in the middle of the file.
fn damage_a_record(directory: &Path) {
    let path = directory.join(FILTERS);
    let mut bytes = std::fs::read(&path).unwrap();
    let middle = bytes.len() / 2;
    let magics = bytes.windows(4).skip(middle);
    let place = middle
        + magics
            .enumerate()
            .find(|(_, four)| *four == b"bfi2")
            .unwrap()
            .0;
    bytes[place] ^= 1;
    std::fs::write(path, bytes).unwrap();
}

#[test]
fn passing_a_node_with_every_block_makes_the_damaged_filters_again() {
    let mut node = node_with_blocks("filters-made-again", &WHOLE);
    let filters = every_filter(&mut node);
    let file = node.directory.join(FILTERS);
    let whole = std::fs::read(&file).unwrap();
    let directory = node.directory.clone();

    node.restart_after(&WHOLE, || damage_a_record(&directory));

    wait_for_the_index(&mut node);
    assert_eq!(every_filter(&mut node), filters);
    let log = node.log();
    assert_eq!(log.matches(MADE_AGAIN).count(), 1, "{log}");
    assert!(log.contains("filters.dat"), "{log}");
    node.leave();
    assert_eq!(std::fs::read(file).unwrap(), whole);
}

#[test]
fn breaking_a_node_that_prunes_refuses_damaged_filters_and_says_what_to_do() {
    let node = node_with_blocks("filters-refused", &PRUNED);
    let directory = node.directory.clone();
    node.leave();
    damage_a_record(&directory);
    let damaged = std::fs::read(directory.join(FILTERS)).unwrap();

    let refusal = refusal_to_go_on(Network::Regtest, &directory, &PRUNED);

    assert!(refusal.contains("does not start as one"), "{refusal}");
    assert!(
        refusal.contains("Delete indexes/blockfilter/basic"),
        "{refusal}"
    );
    assert_eq!(std::fs::read(directory.join(FILTERS)).unwrap(), damaged);
}

#[test]
fn neutral_a_whole_index_is_opened_without_a_word() {
    let mut node = node_with_blocks("filters-whole", &WHOLE);
    let filters = every_filter(&mut node);

    node.restart(&WHOLE);

    wait_for_the_index(&mut node);
    assert_eq!(every_filter(&mut node), filters);
    assert!(!node.log().contains(MADE_AGAIN));
}
