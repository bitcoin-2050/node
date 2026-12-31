//! A whole block pushed by a peer that never spoke of it. The good one is taken; a mutated copy leaves nothing behind, not
//! even its header.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
mod support;

use std::time::Duration;

use bitcoin2050_p2p::message::MessageFrame;
use daemon::Daemon;
use serde_json::{Value, json};
use support::RegtestChain;
use support::rpc_client;
use support::running_node::{empty_chain, last_block_of, listener};
use support::scripted_peer::{ScriptedPeer, header_of};

/// Far more than a loaded machine needs.
const WITHIN: Duration = Duration::from_secs(60);
const SHARED_BLOCKS: u32 = 5;
/// The peers of the tests do not encrypt what they say.
const IN_CLEAR: &str = "-v2transport=0";

/// A node at the tip of `chain`, taken from the one peer it is told of.
fn node_at_the_tip_of(name: &str, chain: &RegtestChain) -> (Daemon, ScriptedPeer) {
    let (listener, address) = listener();
    let only_peer = format!("-connect={address}");
    let node = Daemon::start_with(name, &[&only_peer, IN_CLEAR]);
    let mut peer = ScriptedPeer::accept(&listener, chain);
    peer.serve_until_followed();
    (node, peer)
}

/// `chain` and one block more, which nobody spoke of.
fn with_one_more(chain: &RegtestChain) -> RegtestChain {
    let mut longer = chain.clone();
    longer.mine_empty_blocks(1);
    longer
}

/// The block at the end of `chain` with its last byte changed, in the lock time of its coinbase: the header is the same, and the
/// Merkle root that of other transactions.
fn mutated_copy_of_the_last_block(chain: &RegtestChain) -> MessageFrame {
    let mut mutated = last_block_of(chain);
    *mutated.payload.last_mut().unwrap() ^= 1;
    mutated
}

fn tips_of(node: &mut Daemon) -> Vec<Value> {
    let tips = node.expect("getchaintips", &json!([]));
    tips.as_array().unwrap().clone()
}

/// Waits until `node` stands on the last block of `chain`.
fn assert_reaches(node: &mut Daemon, chain: &RegtestChain) {
    const WAIT_MS: u64 = 60_000;
    let tip = chain.tip().block_hash.to_string();
    let reached = node.expect("waitforblock", &json!([tip, WAIT_MS]));
    assert_eq!(reached["hash"], json!(tip));
}

#[test]
fn passing_a_block_never_spoken_of_is_taken() {
    let chain = empty_chain(SHARED_BLOCKS);
    let longer = with_one_more(&chain);
    let (mut node, mut peer) = node_at_the_tip_of("pushed-good", &chain);

    peer.send_frame(&last_block_of(&longer));

    assert_reaches(&mut node, &longer);
    assert!(!peer.is_closed);
}

#[test]
fn breaking_a_mutated_copy_of_a_block_never_spoken_of_leaves_no_header() {
    let chain = empty_chain(SHARED_BLOCKS);
    let longer = with_one_more(&chain);
    let (mut node, mut peer) = node_at_the_tip_of("pushed-mutated", &chain);

    peer.send_frame(&mutated_copy_of_the_last_block(&longer));

    assert!(peer.serve_until(WITHIN, |peer| peer.is_closed));
    let unknown = longer.tip().block_hash.to_string();
    node.assert_refused("getblockheader", &json!([unknown]), -5, "Block not found");
    let tips = tips_of(&mut node);
    assert_eq!(tips.len(), 1, "{tips:?}");
}

/// Its header came before, by somebody who may have the block: a mutated copy takes nothing away.
#[test]
fn neutral_a_header_known_before_a_mutated_copy_of_its_block_stays() {
    let chain = empty_chain(SHARED_BLOCKS);
    let longer = with_one_more(&chain);
    let (mut node, mut peer) = node_at_the_tip_of("pushed-known-header", &chain);
    let mutated = mutated_copy_of_the_last_block(&longer);
    let header = header_of(&mutated.payload);
    let header_hexadecimal = bitcoin::hex::DisplayHex::to_lower_hex_string(&header.encode()[..]);
    node.expect("submitheader", &json!([header_hexadecimal]));

    peer.send_frame(&mutated);

    assert!(peer.serve_until(WITHIN, |peer| peer.is_closed));
    let statuses: Vec<Value> = tips_of(&mut node)
        .iter()
        .map(|tip| tip["status"].clone())
        .collect();
    assert!(statuses.contains(&json!("headers-only")), "{statuses:?}");
}

/// The good copy, from another peer, is taken after the mutated one as if nothing had come.
#[test]
fn inverse_the_block_is_taken_from_another_peer_after_a_mutated_copy() {
    let chain = empty_chain(SHARED_BLOCKS);
    let longer = with_one_more(&chain);
    let (mut node, mut liar) = node_at_the_tip_of("pushed-then-good", &chain);
    liar.send_frame(&mutated_copy_of_the_last_block(&longer));
    assert!(liar.serve_until(WITHIN, |peer| peer.is_closed));
    let (listener, address) = listener();
    let target = json!([address.to_string(), "onetry"]);
    node.expect("addnode", &target);
    let mut honest = ScriptedPeer::accept(&listener, &chain);
    honest.serve_until(WITHIN, |peer| !peer.asked_headers_from.is_empty());

    honest.send_frame(&last_block_of(&longer));

    assert_reaches(&mut node, &longer);
}

/// The operator chose this peer: a block that comes before its parent is not taken, and says nothing of who gave it.
#[test]
fn neutral_a_named_peer_that_pushes_a_block_before_its_parent_stays() {
    let chain = empty_chain(SHARED_BLOCKS);
    let parent = with_one_more(&chain);
    let child = with_one_more(&parent);
    let (mut node, mut peer) = node_at_the_tip_of("pushed-before-parent", &chain);

    peer.send_frame(&last_block_of(&child));
    peer.send_frame(&last_block_of(&parent));
    peer.send_frame(&last_block_of(&child));

    assert_reaches(&mut node, &child);
    assert!(!peer.is_closed);
}

/// A longer branch waits for its first block, asked of a peer that never gives it. Another peer pushes it, once it has less work
/// than the tip.
#[test]
fn breaking_a_block_asked_of_a_silent_peer_is_taken_from_another() {
    const BLOCKS_OF_THE_SHORTER_BRANCH: u32 = 2;
    const BLOCKS_AFTER_THE_FIRST: u32 = 3;
    let chain = empty_chain(SHARED_BLOCKS);
    let mut shorter = chain.clone();
    shorter.mine_empty_blocks(BLOCKS_OF_THE_SHORTER_BRANCH);
    let mut up_to_the_first = chain.clone();
    let shared_time = header_of(chain.block_bytes().last().unwrap()).time;
    up_to_the_first.mine_at_time(shared_time + 100);
    let first_block = up_to_the_first.tip().block_hash;
    let mut longer = up_to_the_first.clone();
    longer.mine_empty_blocks(BLOCKS_AFTER_THE_FIRST);
    let (mut node, mut silent) = node_at_the_tip_of("pushed-asked-of-another", &chain);
    silent.blocks = longer.block_bytes();
    silent.withheld = Some(first_block);
    let new_blocks = &longer.block_bytes()[chain.block_bytes().len()..];
    silent.send_headers(new_blocks.iter().map(|bytes| header_of(bytes)).collect());
    let last_block = longer.tip().block_hash;
    assert!(silent.serve_until(WITHIN, |peer| {
        peer.asked_blocks.contains(&first_block) && peer.asked_blocks.contains(&last_block)
    }));
    for bytes in &shorter.block_bytes()[chain.block_bytes().len()..] {
        let hexadecimal = bitcoin::hex::DisplayHex::to_lower_hex_string(&bytes[..]);
        node.expect("submitblock", &json!([hexadecimal]));
    }
    assert_reaches(&mut node, &shorter);
    let (listener, address) = listener();
    node.expect("addnode", &json!([address.to_string(), "onetry"]));
    let mut another = ScriptedPeer::accept(&listener, &chain);
    another.serve_until(WITHIN, |peer| !peer.asked_headers_from.is_empty());

    another.send_frame(&last_block_of(&up_to_the_first));

    assert_reaches(&mut node, &longer);
}

/// A block that breaks a rule is no mutated copy: it is remembered, so that nobody has it judged twice.
#[test]
fn derived_an_invalid_block_never_spoken_of_is_remembered_as_invalid() {
    const HEIGHT_TOLD: u32 = 77;
    let chain = empty_chain(SHARED_BLOCKS);
    let mut wrong = chain.clone();
    wrong.mine_claiming_height(HEIGHT_TOLD);
    let (mut node, mut peer) = node_at_the_tip_of("pushed-invalid", &chain);

    peer.send_frame(&last_block_of(&wrong));

    assert!(peer.serve_until(WITHIN, |peer| peer.is_closed));
    let refused = wrong.tip().block_hash.to_string();
    let is_said_invalid = tips_of(&mut node)
        .iter()
        .any(|tip| tip["hash"] == json!(refused) && tip["status"] == json!("invalid"));
    assert!(is_said_invalid);
}
