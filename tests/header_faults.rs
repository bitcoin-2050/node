//! The headers a node that follows the tip refuses, and the blocks a peer says it does not have.

mod support;

use std::time::Duration;

use bitcoin2050::follow::FollowReport;
use bitcoin2050::header_sync::HeaderSyncError;
use bitcoin2050::misbehaviour::DropCause;
use bitcoin2050_p2p::header_chain::HeaderChainError;
use bitcoin2050_p2p::message::{InventoryEntry, InventoryList, NetworkMessage};
use bitcoin2050_primitives::{BlockHash, BlockHeader};
use support::RegtestChain;
use support::recent_chain::recent_base_chain;
use support::running_node::{
    empty_chain, node_following, node_following_and_a_caller, node_following_two_peers,
};
use support::scripted_peer::{ScriptedPeer, header_of};

/// How long a step waits for what it expects: far more than a loaded machine needs.
const WITHIN: Duration = Duration::from_secs(60);
/// How long a peer listens for a request that must not come.
const SILENCE: Duration = Duration::from_millis(700);
/// How far ahead of the clock a header of the tests is: past the two hours allowed.
const THREE_HOURS_SECONDS: u32 = 3 * 3_600;

fn next_header(chain: &RegtestChain) -> BlockHeader {
    let mut longer = chain.clone();
    longer.mine_empty_blocks(1);
    header_of(longer.block_bytes().last().unwrap())
}

/// `header` with a nonce that makes its work what `is_enough` says.
fn with_work(mut header: BlockHeader, is_enough: bool) -> BlockHeader {
    // On regtest half of the hashes are enough: those whose last byte is below 0x80.
    let has_enough = |candidate: &BlockHeader| {
        let hash = candidate.block_hash();
        hash.as_hash().as_bytes()[31] < 0x7f
    };
    while has_enough(&header) != is_enough {
        header.nonce += 1;
    }
    header
}

/// What the node did of `header`, sent at the tip of `chain` by a peer that its operator did not name.
fn report_after(name: &str, chain: &RegtestChain, header: BlockHeader) -> (bool, FollowReport) {
    let (node, _named, mut peer) = node_following_and_a_caller(name, chain);
    peer.send_headers(vec![header]);
    let was_left = peer.serve_until(SILENCE, |peer| peer.is_closed);
    (was_left, node.stopped())
}

#[test]
fn passing_a_header_that_follows_the_tip_has_its_block_asked_for() {
    let chain = recent_base_chain();
    let mut longer = chain.clone();
    longer.mine_empty_blocks(1);
    let (node, mut peer) = node_following("header-next", &chain);

    peer.blocks = longer.block_bytes();
    peer.send_headers(vec![next_header(&chain)]);
    let next = longer.tip().block_hash;

    assert!(peer.serve_until(WITHIN, |peer| peer.asked_blocks.contains(&next)));
    node.stopped();
}

#[test]
fn breaking_a_header_without_its_work_leaves_the_peer() {
    let chain = empty_chain(5);
    let header = with_work(next_header(&chain), false);

    let (was_left, report) = report_after("header-no-work", &chain, header);

    assert!(was_left);
    let left = report.dropped_peers.last().unwrap();
    assert!(
        matches!(
            left.cause,
            DropCause::Headers(HeaderSyncError::HeaderChain(
                HeaderChainError::InvalidProofOfWork { height: 6, .. }
            ))
        ),
        "{:?}",
        left.cause
    );
}

/// The same header from a peer that the operator named: it is refused, and the peer stays. Left, it would be called again at once.
#[test]
fn inverse_a_header_without_its_work_keeps_a_peer_that_the_operator_named() {
    let chain = empty_chain(5);
    let header = with_work(next_header(&chain), false);
    let (node, mut named) = node_following("header-no-work-named", &chain);

    named.send_headers(vec![header]);
    let was_left = named.serve_until(SILENCE, |peer| peer.is_closed);
    let report = node.stopped();

    assert!(!was_left);
    assert_eq!(report.dropped_peers, []);
    assert_eq!(report.tip, chain.tip());
}

/// A header not later than the median of the eleven before it.
#[test]
fn breaking_a_header_of_the_past_leaves_the_peer() {
    let chain = empty_chain(20);
    let mut header = next_header(&chain);
    header.time = header_of(&chain.block_bytes()[10]).time;
    let header = with_work(header, true);

    let (was_left, report) = report_after("header-past", &chain, header);

    assert!(was_left);
    let left = report.dropped_peers.last().unwrap();
    let DropCause::Headers(refusal) = &left.cause else {
        panic!("left for {:?}", left.cause);
    };
    assert_eq!(
        refusal.to_string(),
        format!(
            "header {} at height 21 refused: time-too-old (CONSENSUS-HEADER-007)",
            header.block_hash()
        )
    );
}

/// The clock may be ours that is wrong: the header is refused today, and its sender stays.
#[test]
fn neutral_a_header_of_the_future_is_not_a_proof_against_its_sender() {
    let chain = recent_base_chain();
    let mut header = next_header(&chain);
    header.time = header.time.max(chain_now()) + THREE_HOURS_SECONDS;
    let header = with_work(header, true);

    let (_, report) = report_after("header-future", &chain, header);

    assert_eq!(report.tip, chain.tip());
    assert_eq!(report.dropped_peers, []);
}

fn chain_now() -> u32 {
    let since_epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    u32::try_from(since_epoch.as_secs()).unwrap()
}

/// A peer that announced a block and says it does not have it: another one is asked at once.
#[test]
fn inverse_a_block_not_found_is_asked_of_another_peer() {
    let chain = recent_base_chain();
    let mut longer = chain.clone();
    longer.mine_empty_blocks(1);
    let next = longer.tip().block_hash;
    let (node, mut liar, mut other) = node_following_two_peers("not-found", &chain);

    liar.send_headers(vec![next_header(&chain)]);
    assert!(liar.serve_until(WITHIN, |peer| peer.asked_blocks.contains(&next)));
    other.blocks = longer.block_bytes();
    other.send_headers(vec![next_header(&chain)]);
    let is_asked_at_once = is_asked(&mut other, next, SILENCE);
    liar.send(&not_found(next));
    let is_asked_after = is_asked(&mut other, next, WITHIN);
    let report = node.stopped();

    assert!(!is_asked_at_once);
    assert!(is_asked_after);
    assert_eq!(report.dropped_peers, []);
}

fn is_asked(peer: &mut ScriptedPeer, block_hash: BlockHash, within: Duration) -> bool {
    peer.serve_until(within, |peer| peer.asked_blocks.contains(&block_hash))
}

fn not_found(block_hash: BlockHash) -> NetworkMessage {
    let entry = InventoryEntry::witness_block(block_hash);
    NetworkMessage::NotFound(InventoryList::new(vec![entry]).unwrap())
}

/// An empty `headers` and one the node already has say nothing new.
#[test]
fn derived_known_headers_and_none_change_nothing() {
    let chain = empty_chain(5);
    let (node, mut peer) = node_following("header-known", &chain);
    let asked_before = peer.asked_blocks.len();

    peer.send_headers(Vec::new());
    peer.send_headers(vec![header_of(chain.block_bytes().last().unwrap())]);
    let has_changed = peer.serve_until(SILENCE, |peer| {
        peer.is_closed || peer.asked_blocks.len() > asked_before
    });
    let report = node.stopped();

    assert!(!has_changed);
    assert_eq!(report.tip, chain.tip());
}
