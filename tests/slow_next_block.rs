//! The next block, told of by a peer that does not give it, on a node to which nobody pushes blocks: it is asked of another peer that
//! told of it, in its compact form, long before the first one counts as late.

mod support;

use std::thread;
use std::time::Duration;

use bitcoin2050::compact_block::{
    BlockTransactions, BlockTransactionsRequest, HeaderAndShortIds, ReceivedTransaction,
};
use bitcoin2050::compact_relay::{bip152_message, compact_block_from};
use bitcoin2050_p2p::message::InventoryKind;
use bitcoin2050_primitives::{Block, BlockHash, ByteReader};
use support::recent_chain::{decoded_blocks, recent_base_chain};
use support::running_node::{RunningNode, listener};
use support::scripted_peer::{AskedForBlocks, Meeting, ScriptedPeer};
use support::{CoinbaseClaim, FEE_SATS, RegtestChain, SUBSIDY_SATS, anyone_can_spend, spend};

/// How long a step waits for what it expects: far more than a loaded machine needs.
const WITHIN: Duration = Duration::from_secs(60);
/// How long the second peer may wait to be asked: far less than the ten seconds after which a block counts as late.
const ASKED_WITHIN: Duration = Duration::from_secs(6);
/// How long a peer listens for a request that must not come: longer than the node waits before it asks one more.
const SILENCE: Duration = Duration::from_secs(4);
/// `MSG_CMPCT_BLOCK` (BIP152).
const COMPACT_BLOCK: InventoryKind = InventoryKind::from_bits(4);
/// The nonce of the compact blocks made here.
const NONCE: u64 = 0x5eed;

/// A node at the tip of a chain of today, and two peers that give compact blocks but push none. The next block spends a coin in a
/// transaction that the node has never seen.
struct Scene {
    node: RunningNode,
    first: ScriptedPeer,
    second: ScriptedPeer,
    whole_chain: RegtestChain,
    next: Block,
}

/// The blocks that a peer tells the node that it gives. The second one always gives compact blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BlocksGiven {
    Compact,
    Whole,
}

impl Scene {
    fn start(name: &str) -> Scene {
        Scene::start_with(name, BlocksGiven::Compact)
    }

    fn start_with(name: &str, first_gives: BlocksGiven) -> Scene {
        let base = recent_base_chain();
        let mut whole_chain = base.clone();
        let paid = anyone_can_spend(SUBSIDY_SATS - FEE_SATS);
        whole_chain.mine(
            vec![spend(&[base.coinbase_outpoint(1)], vec![paid])],
            CoinbaseClaim::Subsidy,
        );
        let (first_listener, first_address) = listener();
        let (second_listener, second_address) = listener();
        let node = RunningNode::start(name, vec![first_address, second_address]);
        let meeting = Meeting::default();
        let followed = |listener, met_at: Meeting, chain: RegtestChain, gives| {
            thread::spawn(move || {
                let mut peer = ScriptedPeer::accept_beside(&listener, &chain, &met_at);
                peer.offers_compact_blocks = gives == BlocksGiven::Compact;
                peer.serve_until_followed();
                // What it gives from here on, the test gives.
                peer.asked_for_blocks = AskedForBlocks::SaysNothing;
                peer
            })
        };
        let first = followed(first_listener, meeting.clone(), base.clone(), first_gives);
        let second = followed(second_listener, meeting, base, BlocksGiven::Compact);
        Scene {
            node,
            first: first.join().unwrap(),
            second: second.join().unwrap(),
            next: decoded_blocks(&whole_chain).pop().unwrap(),
            whole_chain,
        }
    }

    fn next_hash(&self) -> BlockHash {
        self.next.header.block_hash()
    }

    /// The first peer tells of the next block, and is asked for it.
    fn first_is_asked(&mut self) {
        let next_hash = self.next_hash();
        self.first.send_headers(vec![self.next.header]);
        let is_asked = |peer: &ScriptedPeer| peer.asked_blocks.contains(&next_hash);
        assert!(self.first.serve_until(WITHIN, is_asked));
        assert_eq!(self.first.asked_forms.last(), Some(&COMPACT_BLOCK));
    }

    /// Whether the second peer is asked for the next block `within` that time.
    fn is_second_asked(&mut self, within: Duration) -> bool {
        let next_hash = self.next_hash();
        self.second
            .serve_until(within, |peer| peer.asked_blocks.contains(&next_hash))
    }

    fn compact(&self) -> HeaderAndShortIds {
        compact_block_from(&self.next, NONCE).unwrap()
    }

    fn stops_at_the_next_block(self) -> bool {
        self.node.stopped().tip == self.whole_chain.tip()
    }
}

fn send(peer: &mut ScriptedPeer, command: &'static str, payload: Vec<u8>) {
    peer.send(&bip152_message(command, payload).unwrap());
}

/// `peer` gives `compact`, the form of `block`, then the transactions that the node misses.
fn give_all(peer: &mut ScriptedPeer, compact: &HeaderAndShortIds, block: &Block) {
    send(peer, "cmpctblock", compact.encode());
    assert!(peer.serve_until(WITHIN, |peer| !peer.asked_transactions.is_empty()));
    let payload = peer.asked_transactions.first().unwrap();
    let request = BlockTransactionsRequest::decode(&mut ByteReader::new(payload)).unwrap();
    let mut transactions = Vec::new();
    for position in &request.indexes {
        let transaction = block.transactions[usize::from(*position)].clone();
        transactions.push(ReceivedTransaction::from_transaction(transaction));
    }
    let answer = BlockTransactions {
        block_hash: block.header.block_hash(),
        transactions,
    };
    send(peer, "blocktxn", answer.encode());
    // The node has it all once it answers what came after.
    peer.serve_until(Duration::from_millis(500), |_| false);
}

/// The first peer never answers. The second, which pushes nothing either, gives the block and all that the node misses of it.
#[test]
fn breaking_the_next_block_does_not_wait_for_the_one_peer_that_keeps_it() {
    let mut scene = Scene::start("slow-next-block");
    scene.first_is_asked();
    scene.second.send_headers(vec![scene.next.header]);

    assert!(scene.is_second_asked(ASKED_WITHIN));
    assert_eq!(scene.second.asked_forms.last(), Some(&COMPACT_BLOCK));
    let (compact, next) = (scene.compact(), scene.next.clone());
    give_all(&mut scene.second, &compact, &next);

    assert!(scene.stops_at_the_next_block());
}

/// The first peer gives the compact block, then nothing of what the node misses.
#[test]
fn breaking_the_transactions_that_never_come_are_asked_of_another_peer() {
    let mut scene = Scene::start("slow-transactions");
    scene.first_is_asked();
    let (compact, next) = (scene.compact(), scene.next.clone());
    send(&mut scene.first, "cmpctblock", compact.encode());
    let is_asked = |peer: &ScriptedPeer| !peer.asked_transactions.is_empty();
    assert!(scene.first.serve_until(WITHIN, is_asked));
    scene.second.send_headers(vec![scene.next.header]);

    assert!(scene.is_second_asked(ASKED_WITHIN));
    give_all(&mut scene.second, &compact, &next);

    assert!(scene.stops_at_the_next_block());
}

/// A whole block may take a minute on a slow line: a second copy of it would only slow the first.
#[test]
fn neutral_a_block_asked_for_whole_is_not_asked_of_one_more_peer_so_soon() {
    let mut scene = Scene::start_with("whole-next-block", BlocksGiven::Whole);
    let next_hash = scene.next_hash();
    scene.first.send_headers(vec![scene.next.header]);
    let is_asked = |peer: &ScriptedPeer| peer.asked_blocks.contains(&next_hash);
    assert!(scene.first.serve_until(WITHIN, is_asked));
    assert_ne!(scene.first.asked_forms.last(), Some(&COMPACT_BLOCK));
    scene.second.send_headers(vec![scene.next.header]);

    assert!(!scene.is_second_asked(SILENCE));
    scene.node.stopped();
}

/// A peer that said nothing of the block is not asked for it, however long the first one takes; once it has it, it is.
#[test]
fn inverse_a_peer_is_asked_only_once_it_has_told_of_the_block() {
    let mut scene = Scene::start("untold-next-block");
    scene.first_is_asked();

    assert!(!scene.is_second_asked(SILENCE));
    scene.second.send_headers(vec![scene.next.header]);

    assert!(scene.is_second_asked(ASKED_WITHIN));
    scene.node.stopped();
}

/// Another block came on top meanwhile, and the second peer told of both at once: the next block is still asked of it.
#[test]
fn derived_the_next_block_is_asked_too_while_the_one_after_it_is_on_its_way() {
    let mut scene = Scene::start("two-next-blocks");
    scene.first_is_asked();
    scene.whole_chain.mine_empty_blocks(1);
    let after_it = decoded_blocks(&scene.whole_chain).pop().unwrap().header;
    scene.first.send_headers(vec![after_it]);
    let is_asked = |peer: &ScriptedPeer| peer.asked_blocks.contains(&after_it.block_hash());
    assert!(scene.first.serve_until(WITHIN, is_asked));
    scene.second.send_headers(vec![scene.next.header, after_it]);

    assert!(scene.is_second_asked(ASKED_WITHIN));
    scene.node.stopped();
}

/// The first peer answers at last, while the second gives what is missing: the block is taken, and neither is left for it.
#[test]
fn derived_the_late_answer_of_the_first_peer_costs_it_nothing() {
    let mut scene = Scene::start("late-answer");
    scene.first_is_asked();
    scene.second.send_headers(vec![scene.next.header]);
    assert!(scene.is_second_asked(ASKED_WITHIN));
    let (compact, next) = (scene.compact(), scene.next.clone());
    give_all(&mut scene.second, &compact, &next);
    send(&mut scene.first, "cmpctblock", compact.encode());
    scene.first.serve_until(SILENCE, |_| false);

    assert_eq!(scene.first.asked_transactions, Vec::<Vec<u8>>::new());
    let (tip, report) = (scene.whole_chain.tip(), scene.node.stopped());
    assert_eq!(report.tip, tip);
    assert_eq!(report.dropped_peers.len(), 0, "{:?}", report.dropped_peers);
}
