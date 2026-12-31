//! A peer that gives thousands of headers and keeps their blocks, beside one that gives its own: the node gets to the end of the
//! branch with the second.

mod support;

use std::net::TcpListener;
use std::sync::mpsc::{self, Receiver};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use bitcoin2050::header_tree::MAX_TREE_HEADERS;
use bitcoin2050_p2p::constants::{MAX_HEADERS_PER_MESSAGE, PROTOCOL_VERSION};
use bitcoin2050_p2p::message::{BlockLocator, GetHeadersMessage, NetworkMessage, PingNonce};
use bitcoin2050_primitives::{BlockHash, BlockHeader, Hash256};
use support::RegtestChain;
use support::running_node::{RunningNode, empty_chain, listener};
use support::scripted_peer::{AskedForBlocks, Meeting, ScriptedPeer, header_of};

/// How long a step waits for what it expects: far more than a loaded machine needs.
const WITHIN: Duration = Duration::from_secs(120);
/// How long a peer waits before it asks the node again how far its chain goes.
const TIME_BETWEEN_QUESTIONS: Duration = Duration::from_millis(200);
const COMMON_BLOCKS: u32 = 5;
/// What the node asks one peer for at once, at most.
const BLOCKS_IN_FLIGHT: usize = 16;
/// How often a peer that shows that it is there does.
const TIME_BETWEEN_SIGNS_OF_LIFE: Duration = Duration::from_millis(500);
/// The headers it sends again each time.
const HEADERS_SENT_AGAIN: usize = 100;

/// The headers of `chain` after the blocks common to both peers.
fn new_headers_of(chain: &RegtestChain) -> Vec<BlockHeader> {
    let common_count = usize::try_from(COMMON_BLOCKS).unwrap() + 1;
    let new_blocks = &chain.block_bytes()[common_count..];
    new_blocks.iter().map(|bytes| header_of(bytes)).collect()
}

/// What a peer does while it keeps its blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Manner {
    SaysNothing,
    /// It sends headers that the node knows, again and again, and never looks dead.
    ShowsThatItIsThere,
}

/// A peer that announces every new header it has, and gives no block of theirs.
struct Holder {
    /// The blocks asked of it, once the node has taken its headers: as many as a peer may owe.
    owes: Receiver<Vec<BlockHash>>,
    /// Every block asked of it until the node left.
    end: JoinHandle<Vec<BlockHash>>,
}

/// A peer that calls at `holder_listener`, and that gives the headers of `longer` once all those of `meeting` are there.
fn holder_at(
    holder_listener: TcpListener,
    longer: &RegtestChain,
    manner: Manner,
    meeting: Meeting,
) -> Holder {
    let (tell_owed, owes) = mpsc::channel();
    let headers = new_headers_of(longer);
    let end = thread::spawn(move || {
        let common = empty_chain(COMMON_BLOCKS);
        let mut holder = ScriptedPeer::accept_beside(&holder_listener, &common, &meeting);
        holder.serve_until_followed();
        holder.asked_for_blocks = AskedForBlocks::SaysNothing;
        holder.asked_blocks.clear();
        for message in headers.chunks(MAX_HEADERS_PER_MESSAGE) {
            holder.send_headers(message.to_vec());
        }
        // The answer comes once every header before it is taken.
        holder.send(&NetworkMessage::Ping(PingNonce(1)));
        assert!(holder.serve_until(WITHIN, |peer| {
            peer.asked_blocks.len() == BLOCKS_IN_FLIGHT
                && peer.heard.iter().any(|heard| heard == "pong")
        }));
        tell_owed.send(holder.asked_blocks.clone()).unwrap();
        let sent_again = &headers[..HEADERS_SENT_AGAIN];
        while !holder.is_closed {
            if manner == Manner::ShowsThatItIsThere {
                holder.send_headers(sent_again.to_vec());
            }
            holder.serve_until(TIME_BETWEEN_SIGNS_OF_LIFE, |peer| peer.is_closed);
        }
        holder.asked_blocks
    });
    Holder { owes, end }
}

/// The peers of a node that follows a chain of a few blocks: `holder_count` give the headers of `longer` and keep the blocks, the
/// last one has said nothing of them yet.
fn node_between(
    name: &str,
    longer: &RegtestChain,
    manner: Manner,
    holder_count: usize,
) -> (RunningNode, Vec<Holder>, ScriptedPeer) {
    let meeting = Meeting::among(holder_count + 1);
    let mut addresses = Vec::new();
    let mut holders = Vec::new();
    for _ in 0..holder_count {
        let (holder_listener, holder_address) = listener();
        addresses.push(holder_address);
        holders.push(holder_at(holder_listener, longer, manner, meeting.clone()));
    }
    let (giver_listener, giver_address) = listener();
    addresses.push(giver_address);
    let node = RunningNode::start(name, addresses);
    let common = empty_chain(COMMON_BLOCKS);
    let mut giver = ScriptedPeer::accept_beside(&giver_listener, &common, &meeting);
    giver.serve_until_followed();
    (node, holders, giver)
}

/// Serves the node until its chain ends at the last block of `longer`: a peer is given the headers of the blocks that joined it, and no
/// others. The last blocks asked for are there before those ahead of them have joined the chain, seconds before on a slow machine.
fn serve_to_the_end_of(giver: &mut ScriptedPeer, longer: &RegtestChain) -> bool {
    let tip_hash = longer.tip().block_hash;
    let last_common = giver.hashes()[usize::try_from(COMMON_BLOCKS).unwrap()];
    let deadline = Instant::now() + WITHIN;
    while Instant::now() < deadline {
        giver.send(&NetworkMessage::GetHeaders(GetHeadersMessage {
            locator_version: PROTOCOL_VERSION,
            locator: BlockLocator::new(vec![last_common]).unwrap(),
            stop_hash: BlockHash::from_hash(Hash256::ZERO),
        }));
        let is_there = |peer: &ScriptedPeer| peer.told_blocks.contains(&tip_hash);
        if giver.serve_until(TIME_BETWEEN_QUESTIONS, is_there) {
            return true;
        }
    }
    false
}

/// The giver owes as many blocks as it may all along: those that the other peer keeps would find no place before the end of the
/// branch, minutes later on a slow line. They are asked of it as soon as they are late, whatever the other says meanwhile, and
/// the other is asked for nothing more.
#[test]
fn breaking_blocks_held_back_are_asked_elsewhere_before_all_the_others_came() {
    /// The time that the giver takes for what it is asked at once: the whole branch takes it ten seconds or so.
    const PACE: Duration = Duration::from_millis(200);
    let mut longer = empty_chain(COMMON_BLOCKS);
    longer.mine_empty_blocks(800);
    let (node, mut holders, mut giver) =
        node_between("held-back", &longer, Manner::ShowsThatItIsThere, 1);
    let holder = holders.remove(0);
    let held_back = holder.owes.recv_timeout(WITHIN).unwrap();

    giver.blocks = longer.block_bytes();
    giver.asked_blocks.clear();
    giver.send_headers(new_headers_of(&longer));
    let tip_hash = longer.tip().block_hash;
    let is_asked_for_the_tip = giver.serve_until(WITHIN, |peer| {
        thread::sleep(PACE);
        peer.asked_blocks.contains(&tip_hash)
    });
    let were_asked_before_the_tip = held_back
        .iter()
        .all(|block_hash| giver.asked_blocks.contains(block_hash));
    let is_at_the_tip = serve_to_the_end_of(&mut giver, &longer);
    let report = node.stopped();

    assert!(is_asked_for_the_tip);
    assert!(is_at_the_tip);
    assert!(were_asked_before_the_tip);
    assert_eq!(report.tip, longer.tip());
    assert_eq!(holder.end.join().unwrap(), held_back);
}

/// One header more than the tree holds, and some: the giver, whose last header the node does not keep, is asked for the blocks
/// before it all the same; and once enough of them have joined the chain, for the headers left aside.
#[test]
fn derived_a_branch_longer_than_the_tree_is_followed_a_part_after_the_other() {
    let mut longer = empty_chain(COMMON_BLOCKS);
    longer.mine_empty_blocks(u32::try_from(MAX_TREE_HEADERS + 100).unwrap());
    let headers = new_headers_of(&longer);
    let last_kept = headers[MAX_TREE_HEADERS - 1].block_hash();
    let (node, mut holders, mut giver) =
        node_between("longer-than-the-tree", &longer, Manner::SaysNothing, 1);
    let holder = holders.remove(0);
    let held_back = holder.owes.recv_timeout(WITHIN).unwrap();

    giver.blocks = longer.block_bytes();
    giver.asked_blocks.clear();
    giver.asked_headers_from.clear();
    giver.send_headers(headers[headers.len() - MAX_HEADERS_PER_MESSAGE..].to_vec());
    let next_block = headers[BLOCKS_IN_FLIGHT].block_hash();
    let is_asked_for_blocks =
        giver.serve_until(WITHIN, |peer| peer.asked_blocks.contains(&next_block));
    let is_asked_for_the_rest = is_asked_for_blocks
        && giver.serve_until(WITHIN, |peer| peer.asked_headers_from.contains(&last_kept));
    let report = node.stopped();

    assert!(is_asked_for_blocks);
    assert!(is_asked_for_the_rest);
    // Room for one full message of headers.
    let connected_count = report.tip.height - COMMON_BLOCKS;
    assert!(usize::try_from(connected_count).unwrap() >= MAX_HEADERS_PER_MESSAGE);
    assert_eq!(holder.end.join().unwrap(), held_back);
}

/// Five peers keep what they were asked for, and say again and again that they are there. A block is not given up after a few of
/// them kept it, and they are all found late together: the giver has every block to give in a few seconds.
#[test]
fn inverse_blocks_kept_by_many_peers_all_come_from_the_one_that_gives() {
    const HOLDER_COUNT: usize = 5;
    let mut longer = empty_chain(COMMON_BLOCKS);
    longer.mine_empty_blocks(400);
    let (node, holders, mut giver) = node_between(
        "many-holders",
        &longer,
        Manner::ShowsThatItIsThere,
        HOLDER_COUNT,
    );
    let mut held_back = Vec::new();
    for holder in &holders {
        held_back.extend(holder.owes.recv_timeout(WITHIN).unwrap());
    }
    assert_eq!(held_back.len(), HOLDER_COUNT * BLOCKS_IN_FLIGHT);

    giver.blocks = longer.block_bytes();
    giver.asked_blocks.clear();
    giver.send_headers(new_headers_of(&longer));
    let is_asked_for_them_all = giver.serve_until(WITHIN, |peer| {
        held_back
            .iter()
            .all(|block_hash| peer.asked_blocks.contains(block_hash))
    });
    let is_at_the_tip = serve_to_the_end_of(&mut giver, &longer);
    let report = node.stopped();

    assert!(is_asked_for_them_all);
    assert!(is_at_the_tip);
    assert_eq!(report.tip, longer.tip());
    let kept_count: usize = holders
        .into_iter()
        .map(|holder| holder.end.join().unwrap().len())
        .sum();
    assert_eq!(kept_count, held_back.len());
}
