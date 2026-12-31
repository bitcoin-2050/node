//! Compact blocks that cannot be rebuilt, on a node that follows the tip: whose fault it is, and the block taken all
//! the same.

mod support;

use std::time::{Duration, Instant};

use bitcoin2050::block_reconstruction::InvalidCompactBlock;
use bitcoin2050::compact_block::{
    BlockTransactions, BlockTransactionsRequest, HeaderAndShortIds, ReceivedTransaction,
};
use bitcoin2050::compact_relay::{BandwidthMode, bip152_message, compact_block_from};
use bitcoin2050::follow::FollowReport;
use bitcoin2050::misbehaviour::DropCause;
use bitcoin2050_p2p::message::{InventoryEntry, InventoryList, NetworkMessage};
use bitcoin2050_primitives::{Block, BlockHash, ByteReader};
use support::RegtestChain;
use support::recent_chain::{decoded_blocks, extended, recent_base_chain};
use support::running_node::{RunningNode, listener, node_following, node_following_two_peers};
use support::scripted_peer::ScriptedPeer;

/// How long a step waits for what it expects: far more than a loaded machine needs.
const WITHIN: Duration = Duration::from_secs(60);
/// How long a peer listens for a request that must not come.
const SILENCE: Duration = Duration::from_millis(700);
/// How long a peer waits before it asks again for a block the node did not have yet.
const BETWEEN_REQUESTS: Duration = Duration::from_millis(100);
/// The nonce of the compact blocks made here.
const NONCE: u64 = 0x5eed;

/// A node at the tip of a chain of today, whose one peer pushes its new blocks as compact blocks: the next one spends
/// a coin in a transaction the node has never seen.
struct Relay {
    node: RunningNode,
    peer: ScriptedPeer,
    whole_chain: RegtestChain,
    next: Block,
}

impl Relay {
    fn start(name: &str) -> Relay {
        let base = recent_base_chain();
        let whole_chain = extended(&base);
        let blocks = decoded_blocks(&whole_chain);
        let (listener, address) = listener();
        let node = RunningNode::start(name, vec![address]);
        let mut peer = ScriptedPeer::accept(&listener, &base);
        peer.offers_compact_blocks = true;
        peer.serve_until_followed();
        let mut relay = Relay {
            node,
            peer,
            whole_chain,
            next: blocks.last().unwrap().clone(),
        };
        relay.give_first(&blocks[blocks.len() - 2]);
        relay
    }

    /// The first new block, given whole: the node then asks the peer to push the next ones.
    fn give_first(&mut self, first: &Block) {
        let first_hash = first.header.block_hash();
        self.know_blocks(1);
        self.peer.send_headers(vec![first.header]);
        let is_announcer = |peer: &ScriptedPeer| peer.is_announcer;
        assert!(self.peer.serve_until(WITHIN, is_announcer));
        assert!(self.peer.asked_blocks.contains(&first_hash));
    }

    /// The peer gives the chain but its last `unknown_count` blocks.
    fn know_blocks(&mut self, unknown_count: usize) {
        let mut blocks = self.whole_chain.block_bytes();
        blocks.truncate(blocks.len() - unknown_count);
        self.peer.blocks = blocks;
    }

    fn next_hash(&self) -> BlockHash {
        self.next.header.block_hash()
    }

    fn compact(&self) -> HeaderAndShortIds {
        compact_block_from(&self.next, NONCE).unwrap()
    }

    fn push(&mut self, compact: &HeaderAndShortIds) {
        self.send("cmpctblock", compact.encode());
    }

    fn send(&mut self, command: &'static str, payload: Vec<u8>) {
        self.peer.send(&bip152_message(command, payload).unwrap());
    }

    /// The compact block pushed, then the transactions the node asks for.
    fn push_until_asked(&mut self) -> BlockTransactionsRequest {
        self.push(&self.compact());
        assert!(
            self.peer
                .serve_until(WITHIN, |peer| !peer.asked_transactions.is_empty())
        );
        let payload = self.peer.asked_transactions.first().unwrap();
        BlockTransactionsRequest::decode(&mut ByteReader::new(payload)).unwrap()
    }

    /// `blocktxn` with the transactions of the next block at `positions`.
    fn give_transactions(&mut self, positions: &[usize]) {
        let transactions = positions
            .iter()
            .map(|position| self.next.transactions[*position].clone())
            .map(ReceivedTransaction::from_transaction)
            .collect();
        let answer = BlockTransactions {
            block_hash: self.next_hash(),
            transactions,
        };
        self.send("blocktxn", answer.encode());
    }

    /// Whether the node asks for the whole of the next block.
    fn is_asked_whole(&mut self) -> bool {
        let next_hash = self.next_hash();
        self.peer
            .serve_until(WITHIN, |peer| peer.asked_blocks.contains(&next_hash))
    }

    /// The node stopped once it gives the next block back, byte for byte.
    fn stopped_with_the_block(mut self) -> FollowReport {
        let asked = InventoryEntry::witness_block(self.next_hash());
        let request = NetworkMessage::GetData(InventoryList::new(vec![asked]).unwrap());
        let deadline = Instant::now() + WITHIN;
        while self.peer.received_blocks.is_empty() && Instant::now() < deadline {
            self.peer.send(&request);
            self.peer
                .serve_until(BETWEEN_REQUESTS, |peer| !peer.received_blocks.is_empty());
        }
        let expected = self.whole_chain.block_bytes().pop();
        assert_eq!(self.peer.received_blocks.first(), expected.as_ref());
        self.node.stopped()
    }

    /// Why the node left the peer, which it does.
    fn reason_left(mut self) -> InvalidCompactBlock {
        assert!(self.peer.serve_until(WITHIN, |peer| peer.is_closed));
        let report = self.node.stopped();
        let left = report.dropped_peers.last().unwrap();
        let DropCause::InvalidCompactBlock(fault) = &left.cause else {
            panic!("left for {:?}", left.cause);
        };
        *fault
    }
}

#[test]
fn passing_the_transactions_asked_for_complete_the_block() {
    let mut relay = Relay::start("compact-completed");
    let asked = relay.push_until_asked();
    relay.give_transactions(&[1]);

    let next = relay.whole_chain.tip();
    let next_hash = relay.next_hash();
    let report = relay.stopped_with_the_block();

    assert_eq!((asked.block_hash, asked.indexes), (next_hash, vec![1]));
    assert_eq!(report.tip, next);
    assert_eq!(report.compact.rebuilt_after_request, 1);
    assert_eq!(report.compact.fell_back_to_whole_block, 0);
}

/// Two transactions under one short id: nobody's fault, the whole block is asked for.
#[test]
fn breaking_two_equal_short_ids_ask_for_the_whole_block() {
    let mut relay = Relay::start("compact-collision");
    let mut compact = relay.compact();
    compact.short_ids.push(compact.short_ids[0]);
    relay.know_blocks(0);

    relay.push(&compact);
    let is_asked_whole = relay.is_asked_whole();
    let next = relay.whole_chain.tip();
    let report = relay.stopped_with_the_block();

    assert!(is_asked_whole);
    assert_eq!(report.tip, next);
    assert_eq!(report.compact.fell_back_to_whole_block, 1);
    assert_eq!(report.dropped_peers, []);
}

/// The right count of transactions, not the right ones: the copy does not match its header, as a collision of short ids
/// makes it, so the whole block is asked for and the peer kept.
#[test]
fn breaking_a_copy_that_does_not_match_its_header_asks_for_the_whole_block() {
    let mut relay = Relay::start("compact-mismatch");
    relay.push_until_asked();
    relay.know_blocks(0);

    relay.give_transactions(&[0]);
    let is_asked_whole = relay.is_asked_whole();
    let next = relay.whole_chain.tip();
    let report = relay.stopped_with_the_block();

    assert!(is_asked_whole);
    assert_eq!(report.tip, next);
    assert_eq!(report.compact.fell_back_to_whole_block, 1);
    assert_eq!(report.compact.rebuilt_after_request, 0);
    assert_eq!(report.dropped_peers, []);
}

#[test]
fn breaking_the_wrong_count_of_transactions_leaves_the_peer() {
    let mut too_few = Relay::start("compact-too-few");
    too_few.push_until_asked();
    too_few.give_transactions(&[]);
    let mut too_many = Relay::start("compact-too-many");
    too_many.push_until_asked();
    too_many.give_transactions(&[1, 1]);

    assert_eq!(
        too_few.reason_left(),
        InvalidCompactBlock::TooFewMissingTransactions { received: 0 }
    );
    assert_eq!(
        too_many.reason_left(),
        InvalidCompactBlock::TooManyMissingTransactions {
            received: 2,
            missing: 1
        }
    );
}

/// The whole block is awaited: transactions for the copy that failed have no use, and only a faulty peer sends them.
#[test]
fn breaking_transactions_after_a_failed_copy_leave_the_peer() {
    let mut relay = Relay::start("compact-spent");
    relay.push_until_asked();
    relay.peer.withheld = Some(relay.next_hash());
    relay.give_transactions(&[0]);
    assert!(relay.is_asked_whole());

    relay.give_transactions(&[1]);

    assert_eq!(
        relay.reason_left(),
        InvalidCompactBlock::ReconstructionAlreadyFailed
    );
}

/// A prefilled transaction placed past the end of the block.
#[test]
fn breaking_a_malformed_compact_block_leaves_the_peer() {
    let mut relay = Relay::start("compact-malformed");
    let mut compact = relay.compact();
    compact.prefilled[0].differential_index = 9;

    relay.push(&compact);

    assert_eq!(
        relay.reason_left(),
        InvalidCompactBlock::PrefilledIndexOutOfRange { position: 0 }
    );
}

/// What cannot be read, what comes twice and what was not asked for change nothing.
#[test]
fn neutral_messages_of_no_use_are_ignored_and_the_peer_kept() {
    let mut relay = Relay::start("compact-ignored");
    relay.give_transactions(&[1]);
    relay.send("cmpctblock", vec![1, 2, 3]);
    relay.send("blocktxn", vec![1, 2, 3]);
    relay.push_until_asked();
    relay.push(&relay.compact());
    let is_asked_twice = relay
        .peer
        .serve_until(SILENCE, |peer| peer.asked_transactions.len() > 1);

    relay.give_transactions(&[1]);
    let next = relay.whole_chain.tip();
    let report = relay.stopped_with_the_block();

    assert!(!is_asked_twice);
    assert_eq!(report.tip, next);
    assert_eq!(report.compact.received, 1);
    assert_eq!(report.compact.ignored, 3);
    assert_eq!(report.dropped_peers, []);
}

/// A peer that never said it gives compact blocks is not listened to when it sends one.
#[test]
fn inverse_a_compact_block_of_a_peer_that_offers_none_is_ignored() {
    let base = recent_base_chain();
    let blocks = decoded_blocks(&extended(&base));
    let first = &blocks[blocks.len() - 2];
    let (node, mut peer) = node_following("compact-unoffered", &base);

    let compact = compact_block_from(first, NONCE).unwrap();
    peer.send(&bip152_message("cmpctblock", compact.encode()).unwrap());
    let asked_before = peer.asked_blocks.len();
    let is_answered = peer.serve_until(SILENCE, |peer| {
        !peer.asked_transactions.is_empty() || peer.asked_blocks.len() > asked_before
    });
    let report = node.stopped();

    assert!(!is_answered);
    assert_eq!(report.tip, base.tip());
    assert_eq!(report.compact.ignored, 1);
    assert_eq!(report.dropped_peers, []);
}

/// The block whose parent is unknown: the headers that lead to it are asked for, then the blocks.
#[test]
fn derived_a_compact_block_without_its_parent_asks_for_the_headers() {
    let base = recent_base_chain();
    let whole_chain = extended(&base);
    let blocks = decoded_blocks(&whole_chain);
    let (listener, address) = listener();
    let node = RunningNode::start("compact-orphan", vec![address]);
    let mut peer = ScriptedPeer::accept(&listener, &base);
    peer.offers_compact_blocks = true;
    peer.serve_until_followed();
    peer.blocks = whole_chain.block_bytes();

    let compact = compact_block_from(blocks.last().unwrap(), NONCE).unwrap();
    peer.send(&bip152_message("cmpctblock", compact.encode()).unwrap());
    let next_hash = whole_chain.tip().block_hash;
    let is_asked = peer.serve_until(WITHIN, |peer| peer.asked_blocks.contains(&next_hash));
    let relay = Relay {
        node,
        peer,
        whole_chain,
        next: blocks.last().unwrap().clone(),
    };
    let next = relay.whole_chain.tip();
    let report = relay.stopped_with_the_block();

    assert!(is_asked);
    assert_eq!(report.tip, next);
    assert_eq!(report.compact.received, 0);
}

/// A second peer that gives the block at the same time and fails is not waited for: the first one's answer is.
#[test]
fn neutral_the_failure_of_a_second_peer_leaves_the_first_its_turn() {
    let base = recent_base_chain();
    let mut second_base = base.clone();
    second_base.mine_empty_blocks(1);
    let whole_chain = extended(&second_base);
    let blocks = decoded_blocks(&whole_chain);
    let (from_first, from_second) = (&blocks[blocks.len() - 3], &blocks[blocks.len() - 2]);
    let (node, mut first, mut second) = node_following_two_peers("compact-race", &base);
    for peer in [&mut first, &mut second] {
        peer.send(&BandwidthMode::Low.send_compact_message());
        peer.blocks = whole_chain.block_bytes();
        peer.blocks.pop();
    }
    for (peer, block) in [(&mut first, from_first), (&mut second, from_second)] {
        peer.send_headers(vec![block.header]);
        assert!(peer.serve_until(WITHIN, |peer| peer.is_announcer));
    }
    let next = blocks.last().unwrap().clone();
    let mut relay = Relay {
        node,
        peer: first,
        whole_chain,
        next,
    };
    relay.push_until_asked();

    std::mem::swap(&mut relay.peer, &mut second);
    relay.push_until_asked();
    relay.give_transactions(&[0]);
    let next_hash = relay.next_hash();
    let is_second_asked_whole = relay
        .peer
        .serve_until(SILENCE, |peer| peer.asked_blocks.contains(&next_hash));
    std::mem::swap(&mut relay.peer, &mut second);
    relay.give_transactions(&[1]);
    let tip = relay.whole_chain.tip();
    let report = relay.stopped_with_the_block();

    assert!(!is_second_asked_whole);
    assert_eq!(report.tip, tip);
    assert_eq!(report.compact.given_up, 1);
    assert_eq!(report.compact.rebuilt_after_request, 1);
    assert_eq!(report.dropped_peers, []);
}

/// A block rebuilt whole that breaks a rule: its sender may have passed it on before checking it, as compact blocks
/// allow, and stays; the block is marked, and the chain does not move.
#[test]
fn inverse_a_rebuilt_block_that_breaks_a_rule_is_refused_and_its_sender_kept() {
    let mut relay = Relay::start("compact-rule");
    let mut refused_chain = relay.whole_chain.first_blocks(relay.peer.blocks.len());
    let tip = refused_chain.tip();
    refused_chain.mine_claiming_height(9);
    relay.next = decoded_blocks(&refused_chain).pop().unwrap();

    relay.push(&relay.compact());
    let was_left = relay.peer.serve_until(SILENCE, |peer| peer.is_closed);
    let report = relay.node.stopped();

    assert!(!was_left);
    let refused = report.refused_on_receipt.first().unwrap();
    assert_eq!(refused.refusal.reason(), Some("bad-cb-height"));
    assert_eq!(report.compact.rebuilt_at_once, 1);
    assert_eq!(report.tip, tip);
    assert_eq!(report.dropped_peers, []);
}
