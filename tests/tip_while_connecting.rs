//! A new tip comes while a peer is still introducing itself: the node keeps it for the peer, and tells it once they are
//! connected. Without that, the peer would hear of the next block only.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
mod support;

use std::net::SocketAddr;
use std::time::Duration;

use bitcoin2050_primitives::BlockHash;
use daemon::Daemon;
use daemon::local_ports::unused_local_port;
use serde_json::{Value, json};
use support::RegtestChain;
use support::recent_chain::recent_base_chain;
use support::rpc_client;
use support::scripted_peer::ScriptedPeer;

const ANY_ADDRESS: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
/// Far more than a loaded machine needs.
const WITHIN: Duration = Duration::from_secs(60);
/// How long the node is watched for a word it must not say.
const LISTENED_FOR: Duration = Duration::from_millis(500);

/// A node at a recent tip, that peers call at the address given with it.
fn node_at_a_recent_tip(name: &str) -> (Daemon, SocketAddr) {
    let address = SocketAddr::from(([127, 0, 0, 1], unused_local_port()));
    let bind = format!("-bind={address}");
    let mut node = Daemon::start_with(name, &["-connect=0", "-listen=1", &bind]);
    mine(&mut node, 1);
    (node, address)
}

/// `count` blocks made by the node; the last one, as a peer reads its name.
fn mine(node: &mut Daemon, count: u32) -> String {
    let hashes = node.expect("generatetoaddress", &json!([count, ANY_ADDRESS]));
    let last = hashes.as_array().and_then(|hashes| hashes.last());
    last.and_then(Value::as_str).unwrap().to_owned()
}

/// A chain of the first block alone: the peer gives the node nothing.
fn first_block_alone() -> RegtestChain {
    recent_base_chain().first_blocks(1)
}

/// The blocks the node announced to `peer`, however it did.
fn announced_to(peer: &ScriptedPeer) -> Vec<String> {
    peer.told_blocks.iter().map(BlockHash::to_string).collect()
}

#[test]
fn passing_a_peer_that_was_connecting_when_the_tip_came_is_told_it() {
    let (mut node, address) = node_at_a_recent_tip("tip-while-connecting");
    let mut peer = ScriptedPeer::call(address, &first_block_alone());
    peer.hear_without_answering(WITHIN);
    let tip = mine(&mut node, 1);

    let is_told = peer.serve_until(WITHIN, |peer| !announced_to(peer).is_empty());

    assert!(is_told);
    assert_eq!(announced_to(&peer), [tip]);
}

/// Two came: the peer asks for what leads to the last, and needs no word of the other.
#[test]
fn derived_of_two_tips_the_last_alone_is_told() {
    let (mut node, address) = node_at_a_recent_tip("two-tips-while-connecting");
    let mut peer = ScriptedPeer::call(address, &first_block_alone());
    peer.hear_without_answering(WITHIN);
    mine(&mut node, 1);
    let last = mine(&mut node, 1);

    peer.serve_until(WITHIN, |peer| !announced_to(peer).is_empty());
    peer.serve_until(LISTENED_FOR, |_| false);

    assert_eq!(announced_to(&peer), [last]);
}

/// A peer that calls once the tip is there learns it by its own questions, as anybody: it is told of what comes next alone.
#[test]
fn neutral_a_peer_that_connects_after_the_tip_is_told_the_next_one_alone() {
    let (mut node, address) = node_at_a_recent_tip("connected-after-the-tip");
    let mut peer = ScriptedPeer::call(address, &first_block_alone());
    peer.serve_until(LISTENED_FOR, |_| false);
    let before = announced_to(&peer);

    let next = mine(&mut node, 1);
    peer.serve_until(WITHIN, |peer| !announced_to(peer).is_empty());
    peer.serve_until(LISTENED_FOR, |_| false);

    assert_eq!(before, Vec::<String>::new());
    assert_eq!(announced_to(&peer), [next]);
}
