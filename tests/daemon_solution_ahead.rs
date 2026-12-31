//! A block found on a work of the node's own is announced by the thread that receives it, before the follower checks it. When
//! the block under it is still unchecked, nobody hears of it before that one has passed, however good the solution looks.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
mod support;

use std::time::Duration;

use bitcoin::hex::FromHex;
use bitcoin::{Amount, Block, ScriptBuf, TxOut, Witness};
use bitcoin2050::compact_relay::BandwidthMode;
use bitcoin2050_p2p::message::{InventoryEntry, InventoryList, NetworkMessage};
use bitcoin2050_primitives::BlockHash;
use daemon::Daemon;
use serde_json::{Value, json};
use support::recent_chain::recent_base_chain;
use support::rpc_client;
use support::running_node::listener;
use support::scripted_peer::{ScriptedPeer, header_of};
use support::{CoinbaseClaim, RegtestChain, our_block_hash};

/// Far more than a loaded machine needs.
const WITHIN: Duration = Duration::from_secs(60);
/// How long the node is watched for a word it must not say: a hundred times what an announcement takes.
const LISTENED_FOR: Duration = Duration::from_millis(500);
/// The witness of a coinbase that commits to those of its block (BIP141).
const RESERVED_VALUE: [u8; 32] = [0; 32];

/// How the peer wants its blocks.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PeerWish {
    /// As soon as there is one, without a word before (BIP152, high bandwidth).
    AtOnce,
    /// By their headers (BIP130): it asks for those it wants.
    ByHeader,
    /// It said nothing: by their hashes.
    ByHash,
}

/// The parent that a solution is found on.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Parent {
    /// The tip, checked.
    Checked,
    /// A block at the same height as the tip, of which the node has the header alone.
    Unchecked,
}

/// A node whose tip is one of two blocks at the same height, and its peer, which wants each block as soon as there is one. The
/// peer told the node of the other block by its header and keeps the rest to itself. An empty block found on either is worth
/// the same: the one work of the node fits both.
struct TwoParents {
    daemon: Daemon,
    peer: ScriptedPeer,
    /// Ends with the tip of the node.
    checked: RegtestChain,
    /// Ends with the block that only its header tells of.
    unchecked: RegtestChain,
}

impl TwoParents {
    fn start(name: &str, claim_of_the_unchecked: CoinbaseClaim) -> TwoParents {
        TwoParents::start_with(name, claim_of_the_unchecked, PeerWish::AtOnce)
    }

    fn start_with(name: &str, claim_of_the_unchecked: CoinbaseClaim, wish: PeerWish) -> TwoParents {
        let base = recent_base_chain();
        let mut unchecked = base.clone();
        unchecked.mine(Vec::new(), claim_of_the_unchecked);
        let mut checked = base.clone();
        checked.mine_at_time(base.blocks.last().unwrap().header.time + 1);
        let (listener, address) = listener();
        let serving = std::thread::spawn(move || {
            let mut peer = ScriptedPeer::accept(&listener, &base);
            peer.serve_until_followed();
            peer
        });
        let connect = format!("-connect={address}");
        let daemon = Daemon::start_with(name, &[&connect, "-v2transport=0"]);
        let mut node = TwoParents {
            daemon,
            peer: serving.join().unwrap(),
            checked,
            unchecked,
        };
        node.tell_the_wish(wish);
        node.tell_of_the_unchecked();
        node.reach_the_checked();
        node
    }

    fn tell_the_wish(&mut self, wish: PeerWish) {
        match wish {
            PeerWish::AtOnce => {
                let wanted = BandwidthMode::High.send_compact_message();
                self.peer.send(&wanted);
            }
            PeerWish::ByHeader => self.peer.send(&NetworkMessage::SendHeaders),
            PeerWish::ByHash => {}
        }
    }

    /// The node reads a peer in order: once it asks for this block, it has read how the peer wants the next ones.
    fn tell_of_the_unchecked(&mut self) {
        let unchecked = self.unchecked.tip().block_hash;
        self.peer.withheld = Some(unchecked);
        self.peer.blocks = self.unchecked.block_bytes();
        let header = header_of(self.peer.blocks.last().unwrap());
        self.peer.send_headers(vec![header]);
        let is_asked = |peer: &ScriptedPeer| peer.asked_blocks.contains(&unchecked);
        assert!(self.peer.serve_until(WITHIN, is_asked));
    }

    /// The node takes the other block for its tip and tells the peer, which is then waiting for the next one.
    fn reach_the_checked(&mut self) {
        let checked = self.checked.tip().block_hash;
        assert_eq!(self.submit(&last_of(&self.checked)), Value::Null);
        let is_told = |peer: &ScriptedPeer| peer.told_blocks.contains(&checked);
        assert!(self.peer.serve_until(WITHIN, is_told));
        self.peer.short_blocks.clear();
    }

    fn submit(&mut self, block: &Block) -> Value {
        let block_hex = bitcoin::consensus::encode::serialize_hex(block);
        self.daemon.expect("submitblock", &json!([block_hex]))
    }

    /// A block of the node's own work, found on `parent`: an empty one is its header, one transaction and the coinbase, which is
    /// all that a solution holds.
    fn find_on(&mut self, parent: Parent) -> Solved {
        let request = json!([{"rules": ["segwit"], "capabilities": ["merklebranch"]}]);
        let work = self.daemon.expect("getblocktemplate", &request);
        assert_eq!(
            work["previousblockhash"],
            self.checked.tip().block_hash.to_string()
        );
        assert_eq!(work["transactioncount"], 0);
        let mut chain = match parent {
            Parent::Checked => self.checked.clone(),
            Parent::Unchecked => self.unchecked.clone(),
        };
        chain.mine_empty_blocks(1);
        let mut block = last_of(&chain);
        let commitment = work["default_witness_commitment"].as_str().unwrap();
        commit_to_the_witnesses(&mut block, commitment);
        Solved { block, work }
    }

    fn give(&mut self, solved: &Solved) -> Value {
        let solution_hex = bitcoin::consensus::encode::serialize_hex(&solved.block);
        let parameters = json!([solution_hex, {"workid": solved.work["workid"]}]);
        self.daemon.expect("submitblock", &parameters)
    }

    /// Asks for the block of `solved` with its witnesses, as a peer does once it has the header.
    fn ask_for(&mut self, solved: &Solved) -> Option<Vec<u8>> {
        let entry = InventoryEntry::witness_block(solved.hash());
        let request = InventoryList::new(vec![entry]).unwrap();
        self.peer.send(&NetworkMessage::GetData(request));
        self.peer
            .serve_until(WITHIN, |peer| !peer.received_blocks.is_empty());
        self.peer.received_blocks.pop()
    }

    /// Whether the journal has `line` for `solved` before the line of its connection.
    fn is_before_the_connection(&self, line: &str, solved: &Solved) -> bool {
        let journal = self.daemon.log();
        let place_of = |words: &str| journal.find(&format!("{words}{}", solved.hash())).unwrap();
        place_of(line) < place_of("UpdateTip: new best=")
    }

    fn is_told_of(&mut self, solved: &Solved, within: Duration) -> bool {
        let found = solved.hash();
        self.peer
            .serve_until(within, |peer| peer.told_blocks.contains(&found))
    }

    fn best_block(&mut self) -> Value {
        self.daemon.expect("getbestblockhash", &json!([]))
    }

    /// Whether the thread that received `solved` left its announcement for after the whole check, because of its parent.
    fn is_held_for_its_parent(&self, solved: &Solved) -> bool {
        let reason = "is checked before its relay: it does not extend the tip";
        let found = solved.hash().to_string();
        let journal = self.daemon.log();
        journal
            .lines()
            .any(|line| line.contains(&found) && line.contains(reason))
    }
}

/// A block found, and the work it was found on.
struct Solved {
    block: Block,
    work: Value,
}

impl Solved {
    fn hash(&self) -> BlockHash {
        our_block_hash(self.block.block_hash())
    }
}

fn last_of(chain: &RegtestChain) -> Block {
    chain.blocks.last().unwrap().clone()
}

/// Adds the commitment of the work to the coinbase of `block`, whose proof of work is made again.
fn commit_to_the_witnesses(block: &mut Block, commitment_hex: &str) {
    let coinbase = &mut block.txdata[0];
    coinbase.input[0].witness = Witness::from_slice(&[RESERVED_VALUE]);
    coinbase.output.push(TxOut {
        value: Amount::ZERO,
        script_pubkey: ScriptBuf::from_bytes(Vec::from_hex(commitment_hex).unwrap()),
    });
    block.header.merkle_root = block.compute_merkle_root().unwrap();
    while !block.header.target().is_met_by(block.block_hash()) {
        block.header.nonce += 1;
    }
}

#[test]
fn passing_a_solution_on_a_block_not_checked_goes_out_once_that_one_is() {
    let mut node = TwoParents::start("solution-waits", CoinbaseClaim::Subsidy);
    let solved = node.find_on(Parent::Unchecked);

    let verdict = node.give(&solved);
    let is_told_too_soon = node.is_told_of(&solved, LISTENED_FOR);
    let best_before = node.best_block();
    node.submit(&last_of(&node.unchecked.clone()));

    assert_eq!(verdict, "inconclusive");
    assert!(!is_told_too_soon);
    assert_eq!(best_before, node.checked.tip().block_hash.to_string());
    assert!(node.is_told_of(&solved, WITHIN));
    assert_eq!(node.best_block(), solved.hash().to_string());
}

#[test]
fn breaking_a_solution_on_a_block_that_is_refused_never_goes_out() {
    let mut node = TwoParents::start("solution-refused", CoinbaseClaim::OneSatoshiTooMany);
    let solved = node.find_on(Parent::Unchecked);

    let verdict = node.give(&solved);
    let verdict_of_the_parent = node.submit(&last_of(&node.unchecked.clone()));

    assert_eq!(verdict, "inconclusive");
    assert_eq!(verdict_of_the_parent, "bad-cb-amount");
    assert!(!node.is_told_of(&solved, LISTENED_FOR));
    assert_eq!(node.best_block(), node.checked.tip().block_hash.to_string());
}

/// The solution that waits takes nothing from the one that need not.
#[test]
fn neutral_a_solution_on_the_tip_still_goes_out_at_once_after_one_that_waits() {
    let mut node = TwoParents::start("solution-both", CoinbaseClaim::Subsidy);
    let waiting = node.find_on(Parent::Unchecked);
    let good = node.find_on(Parent::Checked);
    node.give(&waiting);

    let verdict = node.give(&good);

    assert_eq!(verdict, Value::Null);
    assert!(node.is_told_of(&good, WITHIN));
    assert!(!node.peer.told_blocks.contains(&waiting.hash()));
    assert_eq!(node.best_block(), good.hash().to_string());
}

/// The same block on the same work, but on the block that was checked: the peer has it before the follower's verdict.
#[test]
fn inverse_a_solution_on_the_tip_goes_out_before_its_own_check() {
    let mut node = TwoParents::start("solution-on-the-tip", CoinbaseClaim::Subsidy);
    let solved = node.find_on(Parent::Checked);

    let verdict = node.give(&solved);

    assert_eq!(verdict, Value::Null);
    assert!(node.is_told_of(&solved, WITHIN));
    assert_eq!(node.peer.short_blocks.len(), 1);
    assert!(node.is_before_the_connection("sending header-and-ids ", &solved));
    // The follower knows that the peer was told: it does not name the block again once it is connected.
    node.peer.serve_until(LISTENED_FOR, |_peer| false);
    let told = node.peer.told_blocks.iter();
    assert_eq!(told.filter(|block| **block == solved.hash()).count(), 1);
}

/// A peer that did not ask for blocks at once hears of this one as soon as the others do, once, and is given it.
#[test]
fn passing_a_peer_that_takes_headers_has_that_of_a_solution_before_its_check() {
    let claim = CoinbaseClaim::Subsidy;
    let mut node = TwoParents::start_with("solution-header", claim, PeerWish::ByHeader);
    let solved = node.find_on(Parent::Checked);

    let verdict = node.give(&solved);

    assert_eq!(verdict, Value::Null);
    assert!(node.is_told_of(&solved, WITHIN));
    assert!(node.is_before_the_connection("sending header ", &solved));
    assert_eq!(node.peer.short_blocks.len(), 0);
    let given = node.ask_for(&solved).unwrap();
    assert_eq!(given, bitcoin::consensus::encode::serialize(&solved.block));
    node.peer.serve_until(LISTENED_FOR, |_peer| false);
    let told = node.peer.told_blocks.iter();
    assert_eq!(told.filter(|block| **block == solved.hash()).count(), 1);
}

/// A peer that knows neither short forms nor headers is told as it always was.
#[test]
fn neutral_a_peer_that_takes_no_header_is_told_once_the_block_is_connected() {
    let claim = CoinbaseClaim::Subsidy;
    let mut node = TwoParents::start_with("solution-hash", claim, PeerWish::ByHash);
    let solved = node.find_on(Parent::Checked);

    let verdict = node.give(&solved);

    assert_eq!(verdict, Value::Null);
    assert!(node.is_told_of(&solved, WITHIN));
    assert!(!node.is_before_the_connection(" hash=", &solved));
    let named = node.peer.inventories.iter().flatten();
    assert_eq!(named.filter(|block| **block == solved.hash()).count(), 1);
}

/// The header alone would make the peer ask for a block that the node is not sure of.
#[test]
fn breaking_the_header_of_a_solution_on_a_block_not_checked_is_sent_to_nobody() {
    let claim = CoinbaseClaim::OneSatoshiTooMany;
    let mut node = TwoParents::start_with("solution-no-header", claim, PeerWish::ByHeader);
    let solved = node.find_on(Parent::Unchecked);

    let verdict = node.give(&solved);
    let is_told_too_soon = node.is_told_of(&solved, LISTENED_FOR);
    let verdict_of_the_parent = node.submit(&last_of(&node.unchecked.clone()));

    assert_eq!(verdict, "inconclusive");
    assert!(!is_told_too_soon);
    assert_eq!(verdict_of_the_parent, "bad-cb-amount");
    assert!(!node.is_told_of(&solved, LISTENED_FOR));
}

/// It is the parent that holds the announcement back, and neither the coinbase nor the header.
#[test]
fn derived_the_journal_says_that_the_parent_holds_the_solution_back() {
    let mut node = TwoParents::start("solution-journal", CoinbaseClaim::Subsidy);
    let waiting = node.find_on(Parent::Unchecked);
    let good = node.find_on(Parent::Checked);

    node.give(&waiting);
    node.give(&good);

    assert!(node.is_held_for_its_parent(&waiting));
    assert!(!node.is_held_for_its_parent(&good));
}
