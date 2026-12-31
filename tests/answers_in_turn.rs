//! A peer that sends something, then a ping, knows by the answer that what it sent was judged; and it may ask for what
//! concerns a block that left the chain a moment ago.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/pair.rs"]
mod pair;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bitcoin::hex::FromHex;
use bitcoin2050::clock::Instant;
use daemon::Daemon;
use pair::Pair;
use serde_json::{Value, json};

const WITHIN: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(50);
const OUR_ADDRESS: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
/// Long enough for the node to take its time to tell of it.
const LONG_BRANCH_BLOCKS: usize = 400;
/// Far more than one peer has a reason to send.
const HEADERS_OF_TOMORROW: u32 = 5_000;
const THEIR_ADDRESS: &str = "bcrt1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qzf4jry";
/// The type of the filters of BIP158.
const BASIC_FILTERS: u8 = 0;

fn mine(node: &mut Daemon, block_count: usize, address: &str) -> Vec<Value> {
    let hashes = node.expect("generatetoaddress", &json!([block_count, address]));
    hashes.as_array().unwrap().clone()
}

/// The bytes of a chain of `block_count` blocks after the genesis block, one after the other.
fn chain_of_a_stranger(name: &str, block_count: usize) -> Vec<Vec<u8>> {
    let mut stranger = Daemon::start(name);
    let hashes = mine(&mut stranger, block_count, THEIR_ADDRESS);
    let mut blocks = Vec::new();
    for hash in hashes {
        let block = stranger.expect("getblock", &json!([hash, 0]));
        blocks.push(Vec::from_hex(block.as_str().unwrap()).unwrap());
    }
    blocks
}

#[test]
fn passing_a_ping_is_answered_once_the_block_before_it_is_judged() {
    let blocks = chain_of_a_stranger("in-turn-stranger", 20);
    let mut pair = Pair::new("in-turn", &[]);
    for (position, block) in blocks.into_iter().enumerate() {
        pair.send("block", block);

        pair.heard_before_the_answer("");

        assert_eq!(pair.height(), json!(position + 1));
    }
}

/// The payload of a `headers` that holds those of `blocks`.
fn headers_of(blocks: &[Vec<u8>]) -> Vec<u8> {
    let count = bitcoin::VarInt::from(blocks.len());
    let mut message = bitcoin::consensus::serialize(&count);
    for block in blocks {
        message.extend(&block[..bitcoin::block::Header::SIZE]);
        // No transaction follows a header.
        message.push(0);
    }
    message
}

/// The node tells of a branch at times only, the rarer the longer it is: whoever asks for the last header of a long one, once
/// the ping after it was answered, finds it all the same.
#[test]
fn passing_the_header_before_a_ping_is_known_once_it_is_answered() {
    let blocks = chain_of_a_stranger("branch-in-turn-stranger", LONG_BRANCH_BLOCKS);
    let mut pair = Pair::new("branch-in-turn", &[]);
    mine(&mut pair.node, LONG_BRANCH_BLOCKS + 1, OUR_ADDRESS);
    let (last, before) = blocks.split_last().unwrap();

    for headers in [before, std::slice::from_ref(last)] {
        pair.send("headers", headers_of(headers));
        pair.heard_before_the_answer("");

        let newest: bitcoin::block::Header = bitcoin::consensus::deserialize(
            &headers.last().unwrap()[..bitcoin::block::Header::SIZE],
        )
        .unwrap();
        let asked = json!([newest.block_hash().to_string()]);
        let known = pair.node.expect("getblockheader", &asked);
        assert_eq!(known["confirmations"], -1);
    }
}

/// `getcfheaders` from the block at height 1 to `stop_hash`, as BIP157 writes it.
fn filter_headers_request(stop_hash: &Value) -> Vec<u8> {
    let mut request = vec![BASIC_FILTERS];
    request.extend(1_u32.to_le_bytes());
    let mut hash = Vec::<u8>::from_hex(stop_hash.as_str().unwrap()).unwrap();
    hash.reverse();
    request.extend(hash);
    request
}

fn wait_for_filters_up_to(node: &mut Daemon, height: u32) {
    let deadline = Instant::now() + WITHIN;
    let is_there = |indexes: &Value| {
        let filters = &indexes["basic block filter index"];
        filters["synced"] == true && filters["best_block_height"] == json!(height)
    };
    while !is_there(&node.expect("getindexinfo", &json!([]))) {
        assert!(Instant::now() < deadline, "the filters never came");
        thread::sleep(POLL);
    }
}

/// A light client that followed the branch left can still tell where it is.
#[test]
fn inverse_the_filters_of_a_block_just_left_are_still_given() {
    let options = ["-blockfilterindex=1", "-peerblockfilters=1"];
    let mut pair = Pair::new("stale-filters", &options);
    let left = mine(&mut pair.node, 3, OUR_ADDRESS);
    // The filter of a block that leaves before it was made is never made.
    wait_for_filters_up_to(&mut pair.node, 3);
    pair.node.expect("invalidateblock", &json!([left[1]]));
    let kept = mine(&mut pair.node, 4, THEIR_ADDRESS);
    wait_for_filters_up_to(&mut pair.node, 5);

    // Of the branch left, then of the active one.
    for stop_hash in [&left[2], &kept[3]] {
        pair.send("getcfheaders", filter_headers_request(stop_hash));
        assert_eq!(pair.heard_before_the_answer("cfheaders").len(), 1);
    }
}

/// Whoever sees the peer leave finds its block told invalid.
#[test]
fn derived_a_block_is_told_invalid_before_its_sender_is_left() {
    let mut blocks = chain_of_a_stranger("told-invalid-stranger", 1);
    let block = blocks.remove(0);
    let mut pair = Pair::new("told-invalid", &[]);
    let mut spoilt: bitcoin::Block = bitcoin::consensus::deserialize(&block).unwrap();
    // The miner pays itself more than a block gives.
    spoilt.txdata[0].output[0].value += bitcoin::Amount::from_sat(1);
    spoilt.header.merkle_root = spoilt.compute_merkle_root().unwrap();
    let target = spoilt.header.target();
    while spoilt.header.validate_pow(target).is_err() {
        spoilt.header.nonce += 1;
    }
    pair.send("block", bitcoin::consensus::serialize(&spoilt));

    let deadline = Instant::now() + WITHIN;
    while pair.link.receive_before(deadline).is_ok() {
        assert!(Instant::now() < deadline, "the peer is not left");
    }

    let tips = pair.node.expect("getchaintips", &json!([]));
    let mut tips = tips.as_array().unwrap().iter();
    let told = tips.find(|tip| tip["hash"] == spoilt.block_hash().to_string());
    assert_eq!(told.unwrap()["status"], "invalid");
}

/// The bytes of a block of tomorrow, the first after the one that every node has.
fn block_of_tomorrow(name: &str) -> Vec<u8> {
    let mut miner = Daemon::start_with(name, &["-connect=0"]);
    let time = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let tomorrow = time + Duration::from_hours(24);
    miner.expect("setmocktime", &json!([tomorrow.as_secs()]));
    let their_block = mine(&mut miner, 1, THEIR_ADDRESS);
    let block = miner.expect("getblock", &json!([their_block[0], 0]));
    Vec::from_hex(block.as_str().unwrap()).unwrap()
}

/// The next nonce that gives `header` its work.
fn work_again(header: &mut bitcoin::block::Header) {
    header.nonce += 1;
    while header.validate_pow(header.target()).is_err() {
        header.nonce += 1;
    }
}

/// Header after header ahead of the clock, each with its work: none is kept, no answer is asked for, and the node does its
/// work for the others.
#[test]
fn breaking_headers_of_tomorrow_without_end_leave_no_trace() {
    let block = block_of_tomorrow("headers-of-tomorrow-miner");
    let mut block: bitcoin::Block = bitcoin::consensus::deserialize(&block).unwrap();
    let mut pair = Pair::new("headers-of-tomorrow", &[]);
    for _ in 0..HEADERS_OF_TOMORROW {
        work_again(&mut block.header);
        let mut message = vec![1];
        message.extend(bitcoin::consensus::serialize(&block.header));
        message.push(0);
        pair.send("headers", message);
    }

    let asked_again = pair.heard_before_the_answer("getheaders");

    assert_eq!(asked_again, Vec::<Vec<u8>>::new());
    let tips = pair.node.expect("getchaintips", &json!([]));
    assert_eq!(tips.as_array().unwrap().len(), 1);
    let peers = pair.node.expect("getpeerinfo", &json!([]));
    assert_eq!(peers.as_array().unwrap().len(), 1);
    mine(&mut pair.node, 1, OUR_ADDRESS);
    assert_eq!(pair.height(), json!(1));
}

/// A block ahead of the clock is refused, and its sender stays: the late clock may be that of this node, and it would lose
/// its peers one after the other.
#[test]
fn neutral_who_sends_a_block_ahead_of_the_clock_stays() {
    let block = block_of_tomorrow("ahead-of-the-clock-miner");
    let mut pair = Pair::new("ahead-of-the-clock", &[]);

    pair.send("block", block);
    pair.heard_before_the_answer("");

    let peers = pair.node.expect("getpeerinfo", &json!([]));
    assert_eq!(peers.as_array().unwrap().len(), 1);
    assert_eq!(pair.height(), json!(0));
    assert!(pair.node.log().contains("time-too-new"));
}
