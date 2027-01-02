//! Whom the node asks for a block, and what it answers a peer that asks for its blocks, once it
//! follows the tip: a block is asked of a peer known to have it.

mod support;

use std::sync::mpsc;
use std::thread::{self};
use std::time::Duration;

use bitcoin2050::follow::FollowReport;
use bitcoin2050::handshake::PRUNED_NODE_SERVICES;
use bitcoin2050::header_sync::HeaderSyncError;
use bitcoin2050::misbehaviour::{BlockVerdict, DropCause};
use bitcoin2050_p2p::constants::{MAX_HEADERS_PER_MESSAGE, MAX_LOCATOR_HASHES, PROTOCOL_VERSION};
use bitcoin2050_p2p::message::{
    BlockLocator, GetHeadersMessage, InventoryKind, InventoryList, MessageFrame, NetworkMessage,
    PingNonce,
};
use bitcoin2050_primitives::constants::BLOCK_HEADER_SIZE_BYTES;
use bitcoin2050_primitives::{BlockHash, BlockHeader, Hash256};
use support::running_node::{
    RunningNode, empty_chain, last_block_of, listener, node_following, node_following_and_a_caller,
    node_following_two_peers,
};
use support::scripted_peer::{Meeting, ScriptedPeer, header_of};
use support::{CoinbaseClaim, RegtestChain};

/// How long a step waits for what it expects: far more than a loaded machine needs.
const WITHIN: Duration = Duration::from_secs(60);
/// How long an honest block may wait to be asked for: far less than the minute after which a peer
/// that gives no block is left.
const ASKED_WITHIN: Duration = Duration::from_secs(20);
/// How long a peer listens for a request that must not come.
const SILENCE: Duration = Duration::from_millis(700);
/// The most blocks one answer to `getblocks` names.
const MAX_BLOCKS_PER_INVENTORY: usize = 500;

fn getblocks_from(block_hash: BlockHash) -> NetworkMessage {
    NetworkMessage::GetBlocks(GetHeadersMessage {
        locator_version: PROTOCOL_VERSION,
        locator: BlockLocator::new(vec![block_hash]).unwrap(),
        stop_hash: BlockHash::from_hash(Hash256::ZERO),
    })
}

/// A peer that gives anything but the block the chain waits for keeps its place, not the chain: the block is asked
/// of another peer.
#[test]
fn breaking_a_peer_that_only_drips_does_not_hold_the_chain_back() {
    let common = empty_chain(5);
    let mut longer = common.clone();
    longer.mine_empty_blocks(3);
    let (dripping_listener, dripping_address) = listener();
    let (honest_listener, honest_address) = listener();
    let node = RunningNode::start("dripping", vec![dripping_address, honest_address]);
    let new_headers: Vec<BlockHeader> = longer.block_bytes()[common.block_bytes().len()..]
        .iter()
        .map(|bytes| header_of(bytes))
        .collect();
    let first_new_block = new_headers.first().unwrap().block_hash();
    let (asked, was_asked) = mpsc::channel();
    let meeting = Meeting::default();
    let dripping = thread::spawn({
        let (common, longer, new_headers) = (common.clone(), longer.clone(), new_headers.clone());
        let meeting = meeting.clone();
        move || {
            let mut peer = ScriptedPeer::accept_beside(&dripping_listener, &common, &meeting);
            peer.serve_until_followed();
            peer.blocks = longer.block_bytes();
            peer.withheld = Some(first_new_block);
            peer.send_headers(new_headers);
            assert!(peer.serve_until(WITHIN, |peer| {
                peer.asked_blocks.contains(&first_new_block)
            }));
            asked.send(()).unwrap();
            let mut nonce = 0;
            while !peer.is_closed {
                nonce += 1;
                peer.send(&NetworkMessage::Ping(PingNonce(nonce)));
                peer.serve_once();
            }
        }
    });
    let mut honest = ScriptedPeer::accept_beside(&honest_listener, &common, &meeting);
    honest.serve_until_followed();
    was_asked.recv().unwrap();

    honest.blocks = longer.block_bytes();
    honest.send_headers(new_headers);
    let is_asked = honest.serve_until(ASKED_WITHIN, |peer| {
        peer.asked_blocks.contains(&first_new_block)
    });
    honest.serve_until(SILENCE, |_| false);
    let report = node.stopped();
    dripping.join().unwrap();

    assert!(is_asked);
    assert_eq!(report.tip, longer.tip());
}

/// A full message of headers is followed by a request from its last one: from the tip, the peer would send the
/// same two thousand again for as long as their blocks have not come.
#[test]
fn breaking_the_headers_after_a_full_message_are_asked_from_its_last_one() {
    let common = empty_chain(3);
    let mut longer = common.clone();
    longer.mine_empty_blocks(u32::try_from(MAX_HEADERS_PER_MESSAGE).unwrap());
    let (node, mut peer) = node_following("full-headers", &common);
    peer.blocks = longer.block_bytes();
    // The tip does not move: only the headers lead further.
    peer.withheld = peer.hashes().get(4).copied();
    let headers: Vec<BlockHeader> = peer.blocks.iter().map(|bytes| header_of(bytes)).collect();
    let full_message = headers[4..4 + MAX_HEADERS_PER_MESSAGE].to_vec();
    let last_of_them = full_message.last().unwrap().block_hash();

    peer.send_headers(full_message);
    let is_asked = peer.serve_until(ASKED_WITHIN, |peer| {
        peer.asked_headers_from.contains(&last_of_them)
    });
    node.stopped();

    assert!(is_asked);
}

/// A peer announces a block by its header, is asked for it, and leaves without giving it.
#[test]
fn breaking_a_block_is_never_asked_of_a_peer_that_does_not_have_it() {
    let common = empty_chain(5);
    let mut longer = common.clone();
    longer.mine_empty_blocks(1);
    let (leaver_listener, leaver_address) = listener();
    let (honest_listener, honest_address) = listener();
    let node = RunningNode::start("asked-of-its-holder", vec![leaver_address, honest_address]);
    let meeting = Meeting::default();
    let leaver = thread::spawn({
        let (common, meeting) = (common.clone(), meeting.clone());
        move || {
            let mut leaver = ScriptedPeer::accept_beside(&leaver_listener, &common, &meeting);
            leaver.serve_until_followed();
            leaver
        }
    });
    let mut honest = ScriptedPeer::accept_beside(&honest_listener, &common, &meeting);
    honest.serve_until_followed();
    let mut leaver = leaver.join().unwrap();
    let new_block = longer.tip().block_hash;
    let new_header = header_of(longer.block_bytes().last().unwrap());

    leaver.send_headers(vec![new_header]);
    assert!(leaver.serve_until(WITHIN, |peer| peer.asked_blocks.contains(&new_block)));
    drop(leaver);
    let was_asked_too_early =
        honest.serve_until(SILENCE, |peer| peer.asked_blocks.contains(&new_block));
    honest.blocks = longer.block_bytes();
    honest.send_headers(vec![new_header]);
    let was_asked_once_it_had_it =
        honest.serve_until(WITHIN, |peer| peer.asked_blocks.contains(&new_block));
    // The node announces nothing back to the peer it got the block from: its next request for
    // headers would tell the tip, but none comes; the report does.
    honest.serve_until(SILENCE, |_| false);
    let report = node.stopped();

    assert!(!was_asked_too_early);
    assert!(was_asked_once_it_had_it);
    assert_eq!(report.tip, longer.tip());
}

/// A peer that announces `withheld_count` blocks on the tip and gives none, then an honest one that
/// announces another block on the same tip.
fn honest_block_beside_withheld_ones(name: &str, withheld_count: u32) -> (bool, bool) {
    let common = empty_chain(5);
    let mut honest_chain = common.clone();
    honest_chain.mine_empty_blocks(1);
    let mut withheld_chain = common.clone();
    let honest_tip_time = header_of(honest_chain.block_bytes().last().unwrap()).time;
    withheld_chain.mine_at_time(honest_tip_time + 1);
    withheld_chain.mine_empty_blocks(withheld_count - 1);
    let (withholder_listener, withholder_address) = listener();
    let (honest_listener, honest_address) = listener();
    let node = RunningNode::start(name, vec![withholder_address, honest_address]);
    let meeting = Meeting::default();
    let withholder = thread::spawn({
        let (common, meeting) = (common.clone(), meeting.clone());
        move || {
            let mut withholder =
                ScriptedPeer::accept_beside(&withholder_listener, &common, &meeting);
            withholder.serve_until_followed();
            withholder
        }
    });
    let mut honest = ScriptedPeer::accept_beside(&honest_listener, &common, &meeting);
    honest.serve_until_followed();
    let mut withholder = withholder.join().unwrap();
    let common_length = common.block_bytes().len();
    let withheld_headers: Vec<BlockHeader> = withheld_chain
        .block_bytes()
        .iter()
        .skip(common_length)
        .map(|bytes| header_of(bytes))
        .collect();
    let first_withheld = withheld_headers.first().unwrap().block_hash();
    withholder.send_headers(withheld_headers);
    assert!(withholder.serve_until(WITHIN, |peer| peer.asked_blocks.contains(&first_withheld)));

    let honest_block = honest_chain.tip().block_hash;
    honest.blocks = honest_chain.block_bytes();
    honest.send_headers(vec![header_of(honest.blocks.last().unwrap())]);
    let is_asked = honest.serve_until(ASKED_WITHIN, |peer| {
        peer.asked_blocks.contains(&honest_block)
    });
    honest.serve_until(SILENCE, |_| false);
    let report = node.stopped();
    (is_asked, report.tip == honest_chain.tip())
}

/// One header whose block never comes, as good as the honest block, does not keep the node from it.
#[test]
fn breaking_a_withheld_block_does_not_hold_back_the_honest_one() {
    assert_eq!(
        honest_block_beside_withheld_ones("one-withheld", 1),
        (true, true)
    );
}

/// Nor does a branch of more work whose blocks never come: the node follows the best chain it can
/// have.
#[test]
fn breaking_a_better_branch_withheld_does_not_hold_back_the_honest_block() {
    assert_eq!(
        honest_block_beside_withheld_ones("three-withheld", 3),
        (true, true)
    );
}

/// A pruned peer, which serves its recent blocks only (BIP159), has a block that nobody else has:
/// it is asked for it. The node asked no pruned peer for anything.
#[test]
fn passing_a_pruned_peer_is_asked_for_its_recent_blocks() {
    let common = empty_chain(5);
    let longer = branch_on(&common, 5, 2);
    let (full_listener, full_address) = listener();
    let (pruned_listener, pruned_address) = listener();
    let node = RunningNode::start("pruned-peer", vec![full_address, pruned_address]);
    let mut full = ScriptedPeer::accept(&full_listener, &common);
    full.serve_until_followed();
    let full = thread::spawn(move || {
        full.serve_until(WITHIN * 4, |_| false);
    });

    let mut pruned = ScriptedPeer::accept(&pruned_listener, &longer);
    pruned.services = PRUNED_NODE_SERVICES;
    let longer_tip = longer.tip().block_hash;
    let is_asked = pruned.serve_until(ASKED_WITHIN, |peer| peer.asked_blocks.contains(&longer_tip));
    pruned.serve_until(SILENCE, |_| false);
    let report = node.stopped();
    full.join().unwrap();

    assert!(is_asked);
    assert_eq!(report.tip, longer.tip());
}

/// What came of an initial sync whose first peer gave `first_chain`, its last block withheld or
/// not, before a second peer with `second_chain` was there.
struct SyncFromTwoPeers {
    /// The last block of the first chain was asked of the second peer.
    was_asked_of_the_second: bool,
    /// The node came to the second chain's tip in time: it asked for that block, or for the headers
    /// after it. When it is there before it has read what the second peer said, it asks once more
    /// from the block before.
    is_second_followed: bool,
    report: FollowReport,
}

/// The second peer answers once the first was asked for the last block of its chain: the headers
/// come from the first alone.
fn sync_from_two_peers(
    name: &str,
    first_chain: &RegtestChain,
    withheld: Option<BlockHash>,
    second_chain: &RegtestChain,
) -> SyncFromTwoPeers {
    let (first_listener, first_address) = listener();
    let (second_listener, second_address) = listener();
    let node = RunningNode::start(name, vec![first_address, second_address]);
    let last_of_first = first_chain.tip().block_hash;
    let meeting = Meeting::default();
    let mut first = ScriptedPeer::accept_beside(&first_listener, first_chain, &meeting);
    first.withheld = withheld;
    assert!(first.serve_until(WITHIN, |peer| peer.asked_blocks.contains(&last_of_first)));
    let first = thread::spawn(move || {
        first.serve_until(WITHIN * 4, |_| false);
    });

    let mut second = ScriptedPeer::accept_beside(&second_listener, second_chain, &meeting);
    let second_tip = second_chain.tip().block_hash;
    let before_the_tip = second_chain
        .tip_at(second_chain.tip().height - 1)
        .block_hash;
    let is_second_followed = second.serve_until(ASKED_WITHIN, |peer| {
        let asked_from = |wanted| {
            let requests = peer.asked_headers_from.iter();
            requests.filter(|asked| **asked == wanted).count()
        };
        peer.asked_blocks.contains(&second_tip)
            || asked_from(second_tip) > 0
            || asked_from(before_the_tip) > 1
    });
    second.serve_until(SILENCE, |_| false);
    let report = node.stopped();
    first.join().unwrap();
    SyncFromTwoPeers {
        was_asked_of_the_second: second.asked_blocks.contains(&last_of_first),
        is_second_followed,
        report,
    }
}

/// `common`, then `count` blocks of its own.
fn branch_on(common: &RegtestChain, seconds_later: u32, count: u32) -> RegtestChain {
    let mut branch = common.clone();
    let tip_time = header_of(common.block_bytes().last().unwrap()).time;
    branch.mine_at_time(tip_time + seconds_later);
    branch.mine_empty_blocks(count - 1);
    branch
}

/// One header more than the honest chain, whose block never comes, kept the node at that block for
/// ever, and cost it an honest peer a minute. The node reaches the tip.
#[test]
fn breaking_a_last_block_that_never_comes_does_not_hold_back_the_initial_sync() {
    let honest = empty_chain(20);
    let with_one_more = branch_on(&honest, 5, 1);
    let withheld = with_one_more.tip().block_hash;

    let sync = sync_from_two_peers("sync-withheld-tip", &with_one_more, Some(withheld), &honest);

    assert!(sync.is_second_followed);
    assert!(!sync.was_asked_of_the_second);
    assert_eq!(sync.report.dropped_peers, Vec::new());
    assert_eq!(sync.report.tip, honest.tip());
}

/// The same with a stale block of the past: the first peer's chain leaves the honest one below its
/// tip, and has less work.
#[test]
fn breaking_a_stale_header_of_the_past_does_not_hold_back_the_initial_sync() {
    let common = empty_chain(20);
    let honest = branch_on(&common, 5, 6);
    let stale = branch_on(&common, 7, 1);
    let withheld = stale.tip().block_hash;

    let sync = sync_from_two_peers("sync-withheld-stale", &stale, Some(withheld), &honest);

    assert!(sync.is_second_followed);
    assert!(!sync.was_asked_of_the_second);
    assert_eq!(sync.report.dropped_peers, Vec::new());
    assert_eq!(sync.report.tip, honest.tip());
}

/// The last block given, however late the other peer is behind: the sync goes to it.
#[test]
fn neutral_a_last_block_that_comes_is_the_tip_of_the_initial_sync() {
    let common = empty_chain(20);
    let with_one_more = branch_on(&common, 5, 1);

    let sync = sync_from_two_peers("sync-given-tip", &with_one_more, None, &with_one_more);

    assert!(sync.is_second_followed);
    assert_eq!(sync.report.dropped_peers, Vec::new());
    assert_eq!(sync.report.tip, with_one_more.tip());
}

/// Headers of the node's own chain with one missing in the middle
#[test]
fn breaking_known_headers_with_a_hole_end_the_connection() {
    let chain = empty_chain(6);
    let (node, _named, mut peer) = node_following_and_a_caller("headers-with-a-hole", &chain);
    let headers: Vec<BlockHeader> = peer.blocks.iter().map(|bytes| header_of(bytes)).collect();
    let with_a_hole = [1, 2, 4, 5].map(|height: usize| *headers.get(height).unwrap());

    peer.send_headers(with_a_hole.to_vec());
    let was_left = peer.serve_until(WITHIN, |peer| peer.is_closed);
    let report = node.stopped();

    assert!(was_left);
    let causes: Vec<&DropCause> = report
        .dropped_peers
        .iter()
        .map(|dropped| &dropped.cause)
        .collect();
    assert!(
        matches!(
            causes.as_slice(),
            [DropCause::Headers(HeaderSyncError::HeaderChain(_))]
        ),
        "{causes:?}"
    );
}

/// The same headers without the hole keep the peer.
#[test]
fn neutral_known_headers_that_follow_one_another_keep_the_peer() {
    let chain = empty_chain(6);
    let (node, mut peer) = node_following("headers-known", &chain);
    let headers: Vec<BlockHeader> = peer.blocks.iter().map(|bytes| header_of(bytes)).collect();

    peer.send_headers(headers.into_iter().skip(1).take(5).collect());
    let was_left = peer.serve_until(SILENCE, |peer| peer.is_closed);
    let report = node.stopped();

    assert!(!was_left);
    assert_eq!(report.dropped_peers, Vec::new());
    assert_eq!(report.tip, chain.tip());
}

/// `getblocks` gets the 500 blocks after the locator; once the last of them was sent, the node
/// names its tip, and the peer asks for the rest.
#[test]
fn passing_getblocks_leads_a_peer_to_the_tip_in_two_requests() {
    let chain = empty_chain(520);
    let (node, mut peer) = node_following("getblocks", &chain);
    let hashes = peer.hashes();
    let genesis_hash = *hashes.first().unwrap();
    let last_of_first_answer = *hashes.get(MAX_BLOCKS_PER_INVENTORY).unwrap();

    peer.send(&getblocks_from(genesis_hash));
    assert!(peer.serve_until(WITHIN, |peer| !peer.inventories.is_empty()));
    let asked = bitcoin2050_p2p::message::InventoryEntry {
        kind: InventoryKind::BLOCK,
        hash: *last_of_first_answer.as_hash(),
    };
    peer.send(&NetworkMessage::GetData(
        InventoryList::new(vec![asked]).unwrap(),
    ));
    assert!(peer.serve_until(WITHIN, |peer| peer.inventories.len() == 2));
    peer.send(&getblocks_from(last_of_first_answer));
    assert!(peer.serve_until(WITHIN, |peer| peer.inventories.len() == 3));
    node.stopped();

    let tip_hash = *hashes.last().unwrap();
    let expected = [
        hashes.iter().skip(1).take(500).copied().collect(),
        vec![tip_hash],
        hashes.iter().skip(501).copied().collect::<Vec<_>>(),
    ];
    assert_eq!(peer.inventories, expected);
    assert_eq!(peer.received_blocks.len(), 1);
    assert_eq!(
        header_of(peer.received_blocks.first().unwrap()).block_hash(),
        last_of_first_answer
    );
}

/// A `getblocks` whose locator is longer than the 101 hashes ends the connection, as one of
/// `getheaders` does.
#[test]
fn inverse_a_getblocks_with_too_long_a_locator_ends_the_connection() {
    let chain = empty_chain(3);
    let (node, mut peer) = node_following("getblocks-too-long", &chain);
    let accepted = NetworkMessage::GetBlocks(GetHeadersMessage {
        locator_version: PROTOCOL_VERSION,
        locator: BlockLocator::new(vec![*peer.hashes().first().unwrap(); MAX_LOCATOR_HASHES])
            .unwrap(),
        stop_hash: BlockHash::from_hash(Hash256::ZERO),
    });

    peer.send(&accepted);
    assert!(peer.serve_until(WITHIN, |peer| !peer.inventories.is_empty()));
    let mut too_long = accepted.to_frame();
    // The locator's count, one byte below 253, after the four bytes of the version.
    let count = too_long.payload.get_mut(4).unwrap();
    *count += 1;
    too_long.payload.extend([0; 32]);
    peer.send_frame(&too_long);
    let was_left = peer.serve_until(WITHIN, |peer| peer.is_closed);
    node.stopped();

    assert!(was_left);
}

/// A peer pushes the next block without announcing it nor being asked, as a miner's or a pool's
/// node may. The node takes it; the node left the peer.
#[test]
fn passing_a_block_pushed_without_being_asked_becomes_the_tip() {
    let chain = empty_chain(5);
    let mut longer = chain.clone();
    longer.mine_empty_blocks(1);
    let (node, mut peer) = node_following("pushed-block", &chain);

    peer.send_frame(&last_block_of(&longer));
    let was_left = peer.serve_until(SILENCE, |peer| peer.is_closed);
    let report = node.stopped();

    assert!(!was_left);
    assert_eq!(report.tip, longer.tip());
}

/// A mutated copy of a block the node already has costs its sender its place, which looks at the
/// mutation before anything else; the good copy costs nothing, and the chain does not move.
#[test]
fn inverse_a_mutated_copy_of_a_known_block_leaves_its_sender() {
    let chain = empty_chain(5);
    let (node, mut peer) = node_following("mutated-known", &chain);
    let good = last_block_of(&chain);
    let mut mutated = last_block_of(&chain);
    // The coinbase's lock time, the block's last bytes: the Merkle root is another's.
    *mutated.payload.last_mut().unwrap() ^= 1;

    peer.send_frame(&good);
    let was_left_for_the_good = peer.serve_until(SILENCE, |peer| peer.is_closed);
    peer.send_frame(&mutated);
    let was_left_for_the_mutated = peer.serve_until(WITHIN, |peer| peer.is_closed);
    let report = node.stopped();

    assert!(!was_left_for_the_good);
    assert!(was_left_for_the_mutated);
    assert_eq!(report.tip, chain.tip());
    assert!(
        matches!(&report.dropped_peers[..], [dropped] if matches!(dropped.cause, DropCause::MutatedBlock(_))),
        "{:?}",
        report.dropped_peers
    );
}

/// A block nobody asked for whose bytes stop before its end is dropped, its sender kept; the whole
/// block is then taken.
#[test]
fn breaking_a_pushed_block_cut_short_is_dropped_and_the_peer_kept() {
    let chain = empty_chain(5);
    let mut longer = chain.clone();
    longer.mine_empty_blocks(1);
    let (node, mut peer) = node_following("pushed-cut-short", &chain);
    let whole = last_block_of(&longer);
    let without_its_transactions = whole.payload.get(..BLOCK_HEADER_SIZE_BYTES).unwrap();
    let without_its_last_byte = whole.payload.split_last().unwrap().1;

    for cut_payload in [without_its_transactions, without_its_last_byte] {
        peer.send_frame(&MessageFrame {
            command: whole.command,
            payload: cut_payload.to_vec(),
        });
    }
    let was_left_for_the_cut = peer.serve_until(SILENCE, |peer| peer.is_closed);
    peer.send_frame(&whole);
    let was_left_for_the_whole = peer.serve_until(SILENCE, |peer| peer.is_closed);
    let report = node.stopped();

    assert!(!was_left_for_the_cut);
    assert!(!was_left_for_the_whole);
    assert_eq!(report.tip, longer.tip());
    assert_eq!(report.dropped_peers, Vec::new());
}

/// Bytes that do not read as the block asked for are as good as none: the peer stays, and still owes the block.
#[test]
fn breaking_a_block_asked_for_and_cut_short_is_dropped_and_the_peer_kept() {
    let chain = empty_chain(5);
    let mut longer = chain.clone();
    longer.mine_empty_blocks(1);
    let new_block = longer.tip().block_hash;
    let (node, mut peer) = node_following("asked-cut-short", &chain);
    peer.blocks = longer.block_bytes();
    peer.withheld = Some(new_block);
    let whole = last_block_of(&longer);

    peer.send_headers(vec![header_of(&whole.payload)]);
    assert!(peer.serve_until(WITHIN, |peer| peer.asked_blocks.contains(&new_block)));
    peer.send_frame(&MessageFrame {
        command: whole.command,
        payload: whole.payload.split_last().unwrap().1.to_vec(),
    });
    let was_left = peer.serve_until(SILENCE, |peer| peer.is_closed);
    peer.send_frame(&whole);
    peer.serve_until(SILENCE, |peer| peer.is_closed);
    let report = node.stopped();

    assert!(!was_left);
    assert_eq!(report.tip, longer.tip());
    assert_eq!(report.dropped_peers, Vec::new());
}

/// Once a block has come, the node knows how fast the line is: a peer that then holds several is replaced for all of
/// them at once, not for one after the other.
#[test]
fn derived_all_that_a_late_peer_owes_is_asked_elsewhere_in_one_message() {
    let common = empty_chain(5);
    let mut one_more = common.clone();
    one_more.mine_empty_blocks(1);
    let mut longer = one_more.clone();
    longer.mine_empty_blocks(3);
    let (late_listener, late_address) = listener();
    let (honest_listener, honest_address) = listener();
    let node = RunningNode::start("late-with-all", vec![late_address, honest_address]);
    let headers_after = |chain: &RegtestChain, known: &RegtestChain| -> Vec<BlockHeader> {
        let new_blocks = &chain.block_bytes()[known.block_bytes().len()..];
        new_blocks.iter().map(|bytes| header_of(bytes)).collect()
    };
    let (given, was_given) = mpsc::channel();
    let meeting = Meeting::default();
    let late = thread::spawn({
        let (common, one_more, longer) = (common.clone(), one_more.clone(), longer.clone());
        let meeting = meeting.clone();
        move || {
            let mut peer = ScriptedPeer::accept_beside(&late_listener, &common, &meeting);
            peer.serve_until_followed();
            peer.blocks = one_more.block_bytes();
            peer.send_headers(headers_after(&one_more, &common));
            let first_block = one_more.tip().block_hash;
            assert!(peer.serve_until(WITHIN, |peer| peer.asked_blocks.contains(&first_block)));
            // It has no more to give: what is asked of it from here on never comes.
            peer.send_headers(headers_after(&longer, &one_more));
            let last_block = longer.tip().block_hash;
            assert!(peer.serve_until(WITHIN, |peer| peer.asked_blocks.contains(&last_block)));
            given.send(()).unwrap();
            peer.serve_until(WITHIN, |peer| peer.is_closed);
        }
    });
    let mut honest = ScriptedPeer::accept_beside(&honest_listener, &common, &meeting);
    honest.serve_until_followed();
    was_given.recv().unwrap();

    honest.blocks = longer.block_bytes();
    honest.getdata_sizes.clear();
    honest.send_headers(headers_after(&longer, &common));
    let last_block = longer.tip().block_hash;
    let is_asked = honest.serve_until(ASKED_WITHIN, |peer| peer.asked_blocks.contains(&last_block));
    honest.serve_until(SILENCE, |_| false);
    let report = node.stopped();
    late.join().unwrap();

    assert!(is_asked);
    assert_eq!(honest.getdata_sizes, [3]);
    assert_eq!(report.tip, longer.tip());
}

/// The blocks of a branch are asked of a peer in one `getdata`; the node sent one for each block.
#[test]
fn derived_the_blocks_of_a_branch_are_asked_for_in_one_message() {
    let chain = empty_chain(5);
    let mut longer = chain.clone();
    longer.mine_empty_blocks(4);
    let (node, mut peer) = node_following("one-getdata", &chain);
    peer.blocks = longer.block_bytes();
    peer.getdata_sizes.clear();
    let new_headers: Vec<BlockHeader> = peer
        .blocks
        .iter()
        .skip(6)
        .map(|bytes| header_of(bytes))
        .collect();

    peer.send_headers(new_headers);
    let tip_hash = longer.tip().block_hash;
    assert!(peer.serve_until(WITHIN, |peer| peer.asked_blocks.contains(&tip_hash)));
    peer.serve_until(SILENCE, |peer| peer.is_closed);
    let report = node.stopped();

    assert_eq!(peer.getdata_sizes, [4]);
    assert_eq!(report.tip, longer.tip());
}

/// A peer that announced the child of a new block is not told of that block. The node saw only that
/// the child was not on its chain.
#[test]
fn breaking_a_block_whose_child_a_peer_announced_is_not_announced_to_it() {
    let chain = empty_chain(5);
    let mut longer = chain.clone();
    longer.mine_empty_blocks(2);
    let (node, mut peer) = node_following("child-announced", &chain);
    peer.blocks = longer.block_bytes();
    let hashes = peer.hashes();
    let (parent_hash, child_hash) = (hashes[6], hashes[7]);
    peer.withheld = Some(child_hash);
    let both_headers = vec![header_of(&peer.blocks[6]), header_of(&peer.blocks[7])];

    peer.send_headers(both_headers);
    assert!(peer.serve_until(WITHIN, |peer| peer.asked_blocks.contains(&child_hash)));
    peer.serve_until(SILENCE, |peer| peer.is_closed);
    let report = node.stopped();

    assert_eq!(report.tip.block_hash, parent_hash);
    assert_eq!(peer.inventories, Vec::<Vec<BlockHash>>::new());
}

/// A valid block beside the tip is written to the block files, and stays there when its branch
/// leads nowhere.
#[test]
fn breaking_a_block_beside_the_tip_does_not_wait_in_memory() {
    let common = empty_chain(4);
    let chain = branch_on(&common, 5, 1);
    let beside = branch_on(&common, 7, 1);
    let (node, mut peer) = node_following("beside-the-tip", &chain);

    peer.send_frame(&last_block_of(&beside));
    let was_left = peer.serve_until(SILENCE, |peer| peer.is_closed);
    let (report, stored) = node.stopped_reading(&beside.tip().block_hash);

    assert!(!was_left);
    assert_eq!(report.tip, chain.tip());
    assert_eq!(&stored, beside.block_bytes().last().unwrap());
}

/// The other way round: it is connected once a block after it makes its branch the best.
#[test]
fn inverse_a_block_beside_the_tip_is_connected_when_its_branch_wins() {
    let common = empty_chain(4);
    let chain = branch_on(&common, 5, 1);
    let beside = branch_on(&common, 7, 1);
    let mut longer = beside.clone();
    longer.mine_empty_blocks(1);
    let (node, mut peer) = node_following("beside-then-best", &chain);

    peer.send_frame(&last_block_of(&beside));
    peer.serve_until(SILENCE, |peer| peer.is_closed);
    peer.send_frame(&last_block_of(&longer));
    let was_left = peer.serve_until(SILENCE, |peer| peer.is_closed);
    let report = node.stopped();

    assert!(!was_left);
    assert_eq!(report.tip, longer.tip());
    assert_eq!(report.reorganisations.len(), 1);
}

/// A block pushed that the node has, or that has less work than its tip, is ignored, and the peer
/// kept; one whose parent is unknown leaves the peer.
#[test]
fn neutral_a_pushed_block_of_no_use_is_ignored_unless_its_parent_is_unknown() {
    let chain = empty_chain(5);
    let mut shorter_branch = chain.first_blocks(3);
    shorter_branch.mine(Vec::new(), CoinbaseClaim::OneSatoshiTooMany);
    let mut unknown_branch = empty_chain(5);
    unknown_branch.mine_claiming_height(6);
    unknown_branch.mine_empty_blocks(1);
    let (node, _named, mut peer) = node_following_and_a_caller("pushed-useless", &chain);

    peer.send_frame(&last_block_of(&chain));
    peer.send_frame(&last_block_of(&shorter_branch));
    let was_left_for_useless = peer.serve_until(SILENCE, |peer| peer.is_closed);
    peer.send_frame(&last_block_of(&unknown_branch));
    let was_left_for_unknown = peer.serve_until(WITHIN, |peer| peer.is_closed);
    let report = node.stopped();

    assert!(!was_left_for_useless);
    assert!(was_left_for_unknown);
    assert_eq!(report.tip, chain.tip());
}

/// A block of the tip's work on another branch, with a second coinbase.
#[test]
fn breaking_a_block_off_the_best_chain_that_breaks_a_rule_is_refused_at_once() {
    let chain = empty_chain(5);
    let mut other_branch = chain.first_blocks(5);
    let second_coinbase = support::spend(
        &[bitcoin::OutPoint::null()],
        vec![support::anyone_can_spend(1)],
    );
    other_branch.mine(vec![second_coinbase], CoinbaseClaim::Subsidy);
    let (node, mut peer) = node_following("invalid-off-the-chain", &chain);

    peer.send_frame(&last_block_of(&other_branch));
    let was_left = peer.serve_until(WITHIN, |peer| peer.is_closed);
    let report = node.stopped();

    assert!(was_left);
    assert_eq!(report.tip, chain.tip());
    let refused: Vec<_> = report
        .refused_blocks
        .iter()
        .map(|refused| &refused.block)
        .collect();
    assert_eq!(refused.len(), 1);
    assert_eq!(
        refused.first().unwrap().block_hash,
        other_branch.tip().block_hash
    );
    assert_eq!(
        refused.first().unwrap().error.reject_reason(),
        Some("bad-cb-multiple")
    );
    assert!(matches!(
        report.dropped_peers.first().unwrap().cause,
        DropCause::InvalidBlock(_)
    ));
}

/// A chain whose last block has a second coinbase, stamped with a lock time: it fails its own
/// checks, and the contextual rules would refuse the time.
fn chain_ending_with_two_coinbases(common: &RegtestChain) -> RegtestChain {
    let mut second_coinbase = support::spend(
        &[bitcoin::OutPoint::null()],
        vec![support::anyone_can_spend(1)],
    );
    second_coinbase.lock_time = bitcoin::absolute::LockTime::from_consensus(400_000);
    second_coinbase.input.first_mut().unwrap().sequence = bitcoin::Sequence::ZERO;
    let mut refused_chain = common.clone();
    refused_chain.mine(vec![second_coinbase], CoinbaseClaim::Subsidy);
    refused_chain
}

/// A block that fails its own checks is never marked, in case a valid block had the same hash.
#[test]
fn breaking_a_block_check_block_refuses_is_not_marked() {
    let chain = empty_chain(5);
    let refused_chain = chain_ending_with_two_coinbases(&chain);
    let refused_hash = refused_chain.tip().block_hash;
    let mut child_chain = refused_chain.clone();
    child_chain.mine_empty_blocks(1);
    let (node, mut sender, mut other) = node_following_two_peers("refused-unmarked", &chain);

    sender.send_frame(&last_block_of(&refused_chain));
    let was_sender_left = sender.serve_until(WITHIN, |peer| peer.is_closed);
    other.blocks = child_chain.block_bytes();
    other.withheld = Some(refused_hash);
    let child_headers = other.blocks.iter().skip(6).map(|bytes| header_of(bytes));
    let child_headers: Vec<BlockHeader> = child_headers.collect();
    other.send_headers(child_headers);
    let is_asked_again =
        other.serve_until(WITHIN, |peer| peer.asked_blocks.contains(&refused_hash));
    let report = node.stopped();

    assert!(was_sender_left);
    assert!(is_asked_again);
    let refused = report.refused_blocks.first().unwrap();
    assert_eq!(refused.verdict, BlockVerdict::RefusedUnmarked);
    assert_eq!(refused.block.error.reject_reason(), Some("bad-cb-multiple"));
    assert_eq!(report.tip, chain.tip());
}

/// A block that a contextual rule refuses, here BIP34, is marked: its child's header leaves the
/// peer that sends it.
#[test]
fn inverse_a_block_a_contextual_rule_refuses_is_marked() {
    let chain = empty_chain(5);
    let mut refused_chain = chain.clone();
    refused_chain.mine_claiming_height(9);
    let mut child_chain = refused_chain.clone();
    child_chain.mine_empty_blocks(1);
    let (node, mut sender, mut other) = node_following_and_a_caller("refused-marked", &chain);

    sender.send_frame(&last_block_of(&refused_chain));
    let was_sender_left = sender.serve_until(WITHIN, |peer| peer.is_closed);
    other.send_headers(vec![header_of(child_chain.block_bytes().last().unwrap())]);
    let was_other_left = other.serve_until(WITHIN, |peer| peer.is_closed);
    let report = node.stopped();

    assert!(was_sender_left);
    assert!(was_other_left);
    let refused = report.refused_on_receipt.first().unwrap();
    assert_eq!(refused.refusal.reason(), Some("bad-cb-height"));
    assert_eq!(report.tip, chain.tip());
}

/// The requests that reach the node through the wire are read back as they were written.
#[test]
fn derived_getblocks_has_the_fields_of_getheaders_under_its_own_name() {
    let request = getblocks_from(BlockHash::from_hash(Hash256::from_bytes([7; 32])));

    let frame = request.to_frame();

    assert_eq!(frame.command.as_text(), "getblocks");
    assert_eq!(NetworkMessage::decode(&frame).unwrap(), request);
}
