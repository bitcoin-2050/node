//! What a node answers to a peer that asks for its chain while it starts.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
mod support;

use std::net::TcpListener;
use std::thread;
use std::time::{Duration, Instant};

use bitcoin2050_p2p::constants::PROTOCOL_VERSION;
use bitcoin2050_p2p::message::{
    BlockLocator, GetHeadersMessage, InventoryEntry, InventoryKind, InventoryList, NetworkMessage,
};
use bitcoin2050_primitives::{BlockHash, Hash256};
use daemon::Daemon;
use serde_json::{Value, json};
use support::running_node::listener;
use support::scripted_peer::{AskedForHeaders, ScriptedPeer};
use support::{RegtestChain, TestDirectory, rpc_client, write_regtest_snapshot};

/// How long a step waits for what it expects: far more than a loaded machine needs.
const WITHIN: Duration = Duration::from_secs(60);
const BLOCK_COUNT: usize = 5;
const NOBODYS_ADDRESS: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";

fn getheaders_from(block_hash: BlockHash) -> NetworkMessage {
    NetworkMessage::GetHeaders(GetHeadersMessage {
        locator_version: PROTOCOL_VERSION,
        locator: BlockLocator::new(vec![block_hash]).unwrap(),
        stop_hash: BlockHash::from_hash(Hash256::ZERO),
    })
}

fn getdata_of(block_hash: BlockHash) -> NetworkMessage {
    let entries = vec![InventoryEntry {
        kind: InventoryKind::BLOCK,
        hash: *block_hash.as_hash(),
    }];
    NetworkMessage::GetData(InventoryList::new(entries).unwrap())
}

/// A node with [`BLOCK_COUNT`] blocks after the genesis block, and their hashes.
fn node_with_blocks(name: &str) -> (Daemon, Vec<BlockHash>) {
    let mut node = Daemon::start(name);
    let made = node.expect("generatetoaddress", &json!([BLOCK_COUNT, NOBODYS_ADDRESS]));
    let hashes = made.as_array().unwrap().iter().map(Value::as_str);
    let hashes = hashes.map(|hash| hash.unwrap().parse().unwrap()).collect();
    (node, hashes)
}

/// The peer that the node calls as it starts: it asks for `question` as soon as they know each other, and
/// says nothing of its own chain. What it was told by then, once it has `answer`.
fn asks_first(
    listener: &TcpListener,
    question: &NetworkMessage,
    answer: &'static str,
) -> ScriptedPeer {
    let mut peer = ScriptedPeer::accept(listener, &RegtestChain::new());
    peer.asked_for_headers = AskedForHeaders::SaysNothing;
    let has_heard = |command: &'static str| {
        move |hears: &ScriptedPeer| hears.heard.iter().any(|heard| heard == command)
    };
    assert!(peer.serve_until(WITHIN, has_heard("verack")));
    peer.send(question);
    assert!(peer.serve_until(WITHIN, has_heard(answer)), "no answer");
    peer
}

/// It has read its chain from the disk, and waits for the headers of its only peer: that peer, a new node, waits for
/// its own. Told that there is nothing, it would not ask again.
#[test]
fn passing_a_peer_that_asks_while_the_node_starts_is_given_its_chain() {
    let (mut node, hashes) = node_with_blocks("asked-at-start-headers");
    let genesis = RegtestChain::new().tip().block_hash;
    let (listener, address) = listener();
    let asks = thread::spawn(move || asks_first(&listener, &getheaders_from(genesis), "headers"));

    node.restart(&[&format!("-connect={address}"), "-v2transport=0"]);

    assert_eq!(asks.join().unwrap().told_blocks, hashes);
}

/// The other question of the same moment: a block that it knows by its hash.
#[test]
fn inverse_a_block_asked_for_while_the_node_starts_is_given() {
    let (mut node, hashes) = node_with_blocks("asked-at-start-block");
    let last = *hashes.last().unwrap();
    let (listener, address) = listener();
    let asks = thread::spawn(move || asks_first(&listener, &getdata_of(last), "block"));

    node.restart(&[&format!("-connect={address}"), "-v2transport=0"]);

    assert_eq!(asks.join().unwrap().received_blocks.len(), 1);
}

/// It has nothing to wait for on its disk: it says so at once, and its peer looks elsewhere.
#[test]
fn neutral_a_node_without_a_chain_says_so_at_once() {
    let genesis = RegtestChain::new().tip().block_hash;
    let (listener, address) = listener();
    let asks = thread::spawn(move || asks_first(&listener, &getheaders_from(genesis), "headers"));

    let options = [&format!("-connect={address}"), "-v2transport=0"];
    let _node = Daemon::start_with("asked-at-start-nothing", &options);

    assert_eq!(asks.join().unwrap().told_blocks, Vec::new());
}

/// It has the coins of a snapshot, and not the headers that lead to them: these come from a peer. Two such nodes
/// would wait for each other: it says that it has nothing yet.
#[test]
fn breaking_coins_without_their_headers_make_no_peer_wait() {
    const BASE_HEIGHT: u32 = 110;
    let directory = TestDirectory::new("asked-at-start-snapshot");
    let mut chain = RegtestChain::with_spends();
    chain.mine_empty_blocks(20);
    let (snapshot, anchor) = write_regtest_snapshot(&chain, &directory, BASE_HEIGHT);
    let (listener, address) = listener();
    let connect = format!("-connect={address}");
    let snapshot = format!("-snapshot={}", snapshot.display());
    let anchor = format!(
        "-regtest-snapshot-anchor={}:{}:{}",
        anchor.base_height(),
        anchor.base_block_hash(),
        anchor.hash_serialized()
    );
    let options = [
        connect.as_str(),
        "-v2transport=0",
        "-utxo-state=disk",
        snapshot.as_str(),
        anchor.as_str(),
    ];
    let genesis = RegtestChain::new().tip().block_hash;
    let silent = thread::spawn(move || {
        let mut peer = ScriptedPeer::accept(&listener, &RegtestChain::new());
        peer.asked_for_headers = AskedForHeaders::SaysNothing;
        peer.serve_until(WITHIN, |peer| peer.is_closed);
        listener
    });
    let mut node = Daemon::start_with("asked-at-start-snapshot", &options);
    let started = Instant::now();
    while !node.log().contains("successfully activated snapshot") {
        assert!(started.elapsed() < WITHIN, "{}", node.log());
        thread::sleep(Duration::from_millis(20));
    }

    let asks = thread::spawn(move || {
        let same_listener = silent.join().unwrap();
        asks_first(&same_listener, &getheaders_from(genesis), "headers")
    });
    node.restart(&options);

    assert_eq!(asks.join().unwrap().told_blocks, Vec::new());
}
