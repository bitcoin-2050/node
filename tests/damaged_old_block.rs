//! An old block of a node that keeps them all is damaged on the disk, under all those that a start reads again. Whoever needs it stops there: the owner has to
//! know why.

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
use serde_json::json;

const PATIENCE: Duration = Duration::from_secs(20);
const ANYBODY: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
const WHOLE: [&str; 2] = ["-connect=0", "-prune=0"];
const BLOCKS: usize = 150;
/// Within the record of a block near this height.
const DAMAGED: usize = 60;

fn damage_an_old_block(directory: &Path) {
    let path = directory.join("regtest/blocks/blocks-00000.dat");
    let mut bytes = std::fs::read(&path).unwrap();
    let end_of_the_blocks = bytes.iter().rposition(|byte| *byte != 0).unwrap();
    bytes[end_of_the_blocks * DAMAGED / BLOCKS] ^= 4;
    std::fs::write(path, bytes).unwrap();
}

/// Each index is built for the first time over the damaged block.
#[test]
fn breaking_an_index_that_stops_at_a_damaged_block_says_it() {
    let mut node = Daemon::start_with("damaged-old-block", &WHOLE);
    node.expect("generatetoaddress", &json!([BLOCKS, ANYBODY]));
    let directory = node.directory.clone();
    node.restart_after(&WHOLE, || damage_an_old_block(&directory));

    for index in ["-txindex=1", "-blockfilterindex=1", "-coinstatsindex=1"] {
        let options = [WHOLE[0], WHOLE[1], index];
        node.restart(&options);

        let started = Instant::now();
        while !node.log().contains("blocks-00000.dat") {
            assert!(started.elapsed() < PATIENCE, "{index} says nothing");
            std::thread::sleep(Duration::from_millis(100));
        }
        assert_eq!(node.expect("getblockcount", &json!([])), json!(BLOCKS));
        let told = node.expect("getindexinfo", &json!([]));
        let (_name, index_told) = told.as_object().unwrap().iter().next().unwrap();
        assert_eq!(index_told["synced"], json!(false), "{told}");
        let reason = index_told["stopped_by"].as_str().unwrap();
        assert!(reason.contains("blocks-00000.dat"), "{told}");
    }
}

/// The index of the addresses is made before the node answers: it does not start, and its owner is told how it does.
#[test]
fn inverse_a_node_refused_for_its_address_index_starts_without_it() {
    const WITH_ADDRESSES: [&str; 3] = ["-connect=0", "-prune=0", "-addressindex=1"];
    let mut node = Daemon::start_with("damaged-old-block-addresses", &WHOLE);
    node.expect("generatetoaddress", &json!([BLOCKS, ANYBODY]));
    let directory = node.directory.clone();
    node.leave();
    damage_an_old_block(&directory);

    let refusal = refusal_to_go_on(Network::Regtest, &directory, &WITH_ADDRESSES);

    assert!(refusal.contains("blocks-00000.dat"), "{refusal}");
    let advice = "Otherwise the node goes on as it is without this index";
    assert!(refusal.contains(advice), "{refusal}");
    let mut without_it = Daemon::start_in(&directory, &WHOLE);
    assert_eq!(
        without_it.expect("getblockcount", &json!([])),
        json!(BLOCKS)
    );
}

/// Asked for later, the index of the addresses reads the old blocks behind the node. It does not come to its end, and says why.
#[test]
fn breaking_an_address_index_without_an_old_block_says_which_one() {
    const LONG_AGO: usize = 1_200;
    let mut node = Daemon::start_with("damaged-old-block-behind", &WHOLE);
    node.expect("generatetoaddress", &json!([LONG_AGO, ANYBODY]));
    let directory = node.directory.clone();
    let options = [WHOLE[0], WHOLE[1], "-addressindex=1"];
    node.restart_after(&options, || damage_an_old_block(&directory));

    let started = Instant::now();
    let reason = loop {
        let told = node.expect("getindexinfo", &json!([]));
        if let Some(reason) = told["addressindex"]["stopped_by"].as_str() {
            assert_eq!(told["addressindex"]["synced"], json!(false), "{told}");
            break reason.to_owned();
        }
        assert!(started.elapsed() < PATIENCE, "{told}");
        std::thread::sleep(Duration::from_millis(100));
    };
    assert!(reason.contains("does not read"), "{reason}");
    let advice = "Otherwise the node goes on as it is without this index";
    assert!(node.log().contains(advice), "{}", node.log());
}

/// Nothing is wrong: whoever reads `getindexinfo` finds the two members that every node gives, and no other.
#[test]
fn neutral_indexes_that_nothing_stops_say_no_more_than_before() {
    let mut options = WHOLE.to_vec();
    options.extend([
        "-txindex=1",
        "-blockfilterindex=1",
        "-coinstatsindex=1",
        "-addressindex=1",
    ]);
    let mut node = Daemon::start_with("whole-old-blocks", &options);
    node.expect("generatetoaddress", &json!([BLOCKS, ANYBODY]));

    let started = Instant::now();
    let at_the_tip = json!({"synced": true, "best_block_height": BLOCKS});
    loop {
        let told = node.expect("getindexinfo", &json!([]));
        let indexes = told.as_object().unwrap();
        assert_eq!(indexes.len(), 4, "{told}");
        if indexes.values().all(|index_told| *index_told == at_the_tip) {
            break;
        }
        assert!(started.elapsed() < PATIENCE, "{told}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// The log says it once, however long the index waits under the block.
#[test]
fn derived_a_damaged_block_is_told_once() {
    let options = [WHOLE[0], WHOLE[1], "-txindex=1"];
    let mut node = Daemon::start_with("damaged-old-block-once", &WHOLE);
    node.expect("generatetoaddress", &json!([BLOCKS, ANYBODY]));
    let directory = node.directory.clone();
    node.restart_after(&options, || damage_an_old_block(&directory));

    // The index looks at the block again twice a second.
    std::thread::sleep(Duration::from_secs(3));

    let told = "The index stays under it";
    let log = node.log();
    assert_eq!(log.matches(told).count(), 1, "{log}");
}
