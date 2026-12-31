//! An earlier version of the node computed the headers of the last block filters over another branch: the bytes of the index are as it wrote them, and nothing
//! in them tells. The node that starts on such an index gives the right headers all the same.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use std::ops::Range;
use std::path::Path;
use std::time::{Duration, Instant};

use bitcoin2050_primitives::Hash256;
use daemon::Daemon;
use serde_json::json;

const PATIENCE: Duration = Duration::from_secs(30);
const ANYBODY: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
const WITH_FILTERS: [&str; 3] = ["-connect=0", "-prune=0", "-blockfilterindex=1"];
const INDEX: &str = "regtest/indexes/blockfilter/basic";
const MARK: &str = "headers-checked";
/// Where a record has the header of its filter, then the hash of this filter, and how long its size and the checksum after it are: these filters are short.
const HEADER: Range<usize> = 40..72;
const FILTER_HASH: Range<usize> = 72..104;
const SIZE_PLACE: usize = 104;
const CHECKSUM: Range<usize> = 105..109;

/// Writes the header of each filter from the one at `first_record` on as if the block before it had been another one.
fn leave_false_headers(directory: &Path, first_record: usize) {
    let path = directory.join(INDEX).join("filters.dat");
    let mut bytes = std::fs::read(&path).unwrap();
    let mut last_header = [7_u8; 32];
    let (mut start, mut number) = (0, 0);
    while start < bytes.len() {
        let record = &mut bytes[start..];
        let record_length = CHECKSUM.end + usize::from(record[SIZE_PLACE]);
        if number >= first_record {
            let preimage = [&record[FILTER_HASH], &last_header].concat();
            last_header = *Hash256::double_sha256(&preimage).as_bytes();
            record[HEADER].copy_from_slice(&last_header);
            let checksum = Hash256::double_sha256(&record[..CHECKSUM.start]);
            record[CHECKSUM].copy_from_slice(&checksum.as_bytes()[..CHECKSUM.len()]);
        }
        start += record_length;
        number += 1;
    }
    assert!(number > first_record);
    std::fs::write(path, bytes).unwrap();
}

fn wait_for_the_filters(node: &mut Daemon) -> u64 {
    let height = node.expect("getblockcount", &json!([])).as_u64().unwrap();
    let at_the_tip = json!({"synced": true, "best_block_height": height});
    let started = Instant::now();
    loop {
        let told = node.expect("getindexinfo", &json!([]));
        if told["basic block filter index"] == at_the_tip {
            return height;
        }
        assert!(started.elapsed() < PATIENCE, "{told}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn bytes_of(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|place| u8::from_str_radix(&hex[place..place + 2], 16).unwrap())
        .collect()
}

/// Each filter header comes from the one of the block before it.
fn assert_the_headers_are_right(node: &mut Daemon) {
    let height = wait_for_the_filters(node);
    let mut last_header = [0_u8; 32];
    for each in 0..=height {
        let block_hash = node.expect("getblockhash", &json!([each]));
        let told = node.expect("getblockfilter", &json!([block_hash]));
        let filter_hash = Hash256::double_sha256(&bytes_of(told["filter"].as_str().unwrap()));
        let preimage = [filter_hash.as_bytes().as_slice(), &last_header].concat();
        let header = Hash256::double_sha256(&preimage);
        assert_eq!(told["header"], json!(header.to_string()), "height {each}");
        last_header = *header.as_bytes();
    }
}

/// The index of a node that never had the check: no mark is beside it.
#[test]
fn breaking_an_index_left_false_by_an_earlier_version_gives_right_headers() {
    let mut node = Daemon::start_with("filters-left-false", &WITH_FILTERS);
    node.expect("generatetoaddress", &json!([30, ANYBODY]));
    wait_for_the_filters(&mut node);
    let directory = node.directory.clone();
    node.leave();
    std::fs::remove_file(directory.join(INDEX).join(MARK)).ok();
    leave_false_headers(&directory, 20);

    let mut again = Daemon::start_in(&directory, &WITH_FILTERS);

    assert_the_headers_are_right(&mut again);
    assert!(
        again
            .log()
            .contains("over another branch, from block 20 on")
    );
}

/// The owner of a node goes back to an earlier version for a while, then takes this one again: the mark was there all along.
#[test]
fn inverse_an_earlier_version_put_back_for_a_while_is_seen_past_the_mark() {
    let mut node = Daemon::start_with("filters-put-back", &WITH_FILTERS);
    node.expect("generatetoaddress", &json!([20, ANYBODY]));
    wait_for_the_filters(&mut node);
    node.restart(&WITH_FILTERS);
    wait_for_the_filters(&mut node);
    let mark = node.directory.join(INDEX).join(MARK);
    let started = Instant::now();
    while !mark.exists() {
        assert!(started.elapsed() < PATIENCE, "the index is not marked");
        std::thread::sleep(Duration::from_millis(50));
    }
    node.expect("generatetoaddress", &json!([10, ANYBODY]));
    wait_for_the_filters(&mut node);
    let directory = node.directory.clone();
    node.leave();
    leave_false_headers(&directory, 25);

    let mut again = Daemon::start_in(&directory, &WITH_FILTERS);

    assert_the_headers_are_right(&mut again);
    assert!(
        again
            .log()
            .contains("over another branch, from block 25 on")
    );
}
