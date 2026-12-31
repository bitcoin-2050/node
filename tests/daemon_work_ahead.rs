//! A mining pool is told of a block as soon as the node has its header, and works on it while the node checks it
//! (`waitforminingtip`). A block found meanwhile stays with the node until the one under it is checked, and is forgotten with
//! it when the check fails.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
mod support;

use std::time::{Duration, Instant};

use bitcoin2050::compact_relay::{bip152_message, compact_block_from};
use bitcoin2050::work_ahead::{LONGEST_CHECK, MOST_HEADERS_AHEAD};
use bitcoin2050_p2p::message::NetworkMessage;
use bitcoin2050_p2p::network::Network;
use bitcoin2050_p2p::proof_of_work::check_proof_of_work;
use bitcoin2050_p2p::transport::Transport;
use bitcoin2050_primitives::{Block, BlockHash, BlockHeader, ByteReader};
use daemon::Daemon;
use serde_json::{Value, json};
use support::recent_chain::recent_base_chain;
use support::running_node::listener;
use support::scripted_peer::{Meeting, ScriptedPeer, header_of};
use support::{CoinbaseClaim, RegtestChain, SUBSIDY_SATS, rpc_client};

/// Far more than a loaded machine needs.
const WITHIN: Duration = Duration::from_secs(60);
/// How long the node is watched for a word it must not say: a hundred times what an announcement takes.
const LISTENED_FOR: Duration = Duration::from_millis(500);

/// A node at the tip of a chain, and its one peer, that told it of the next block by its header alone. The blocks of
/// `chain` end with that one, then the one a miner found on it.
struct OnAHeader {
    daemon: Daemon,
    peer: ScriptedPeer,
    chain: RegtestChain,
}

/// A node at the tip of `base`, and the peer it follows, which gives short announcements when `is_announcer` says so.
fn node_and_peer(name: &str, base: &RegtestChain, is_announcer: bool) -> (Daemon, ScriptedPeer) {
    let (listener, address) = listener();
    let served = base.clone();
    let serving = std::thread::spawn(move || {
        let mut peer = ScriptedPeer::accept(&listener, &served);
        peer.offers_compact_blocks = is_announcer;
        peer.serve_until_followed();
        peer
    });
    let connect = format!("-connect={address}");
    let daemon = Daemon::start_with(name, &[&connect, "-v2transport=0"]);
    (daemon, serving.join().unwrap())
}

impl OnAHeader {
    fn start(name: &str, claim_of_the_block_under: CoinbaseClaim) -> OnAHeader {
        OnAHeader::start_after(name, &recent_base_chain(), claim_of_the_block_under)
    }

    fn start_after(
        name: &str,
        base: &RegtestChain,
        claim_of_the_block_under: CoinbaseClaim,
    ) -> OnAHeader {
        let mut chain = base.clone();
        chain.mine(Vec::new(), claim_of_the_block_under);
        chain.mine_empty_blocks(1);
        let (daemon, mut peer) = node_and_peer(name, base, false);
        let under = chain.tip_at(chain.tip_height() - 1).block_hash;
        peer.withheld = Some(under);
        peer.blocks = chain.block_bytes();
        // The peer has the block under, and never heard of the one found.
        peer.blocks.pop();
        peer.send_headers(vec![header_of(peer.blocks.last().unwrap())]);
        assert!(peer.serve_until(WITHIN, |peer| peer.asked_blocks.contains(&under)));
        OnAHeader {
            daemon,
            peer,
            chain,
        }
    }

    /// The block `back` places before the last.
    fn give(&mut self, back: usize) -> Value {
        let block = &self.chain.blocks[self.chain.blocks.len() - 1 - back];
        let block_hex = bitcoin::consensus::encode::serialize_hex(block);
        self.daemon.expect("submitblock", &json!([block_hex]))
    }

    fn best_block(&mut self) -> Value {
        self.daemon.expect("getbestblockhash", &json!([]))
    }

    fn found(&self) -> BlockHash {
        self.chain.tip().block_hash
    }

    /// The block announced by its header.
    fn under(&self) -> BlockHash {
        self.chain.tip_at(self.chain.tip_height() - 1).block_hash
    }

    /// The last block the node had checked before.
    fn base(&self) -> BlockHash {
        self.chain.tip_at(self.chain.tip_height() - 2).block_hash
    }

    /// The block to mine on, once it is another than `known`, or checked when `is_checked` says it was not.
    fn mining_tip_after(&mut self, known: BlockHash, is_checked: bool, wait: Duration) -> Value {
        let wait_ms = u64::try_from(wait.as_millis()).unwrap();
        let parameters = json!([wait_ms, known.to_string(), is_checked]);
        self.daemon.expect("waitforminingtip", &parameters)
    }

    fn is_told_of_the_block_found(&mut self, within: Duration) -> bool {
        let found = self.found();
        self.peer
            .serve_until(within, |peer| peer.told_blocks.contains(&found))
    }
}

#[test]
fn passing_a_block_on_one_being_checked_goes_out_once_that_one_is() {
    let mut node = OnAHeader::start("on-a-header", CoinbaseClaim::Subsidy);
    node.peer.send(&NetworkMessage::SendHeaders);

    let verdict = node.give(0);
    let is_told_too_soon = node.is_told_of_the_block_found(LISTENED_FOR);
    let best_before = node.best_block();
    let verdict_of_the_block_under = node.give(1);

    assert_eq!(verdict, "inconclusive");
    assert!(!is_told_too_soon);
    assert_eq!(best_before, node.base().to_string());
    assert_eq!(verdict_of_the_block_under, Value::Null);
    assert_eq!(node.best_block(), node.found().to_string());
    assert!(node.is_told_of_the_block_found(WITHIN));
    // Told before it was connected, right after the one under it was accepted.
    let journal = node.daemon.log();
    let place_of = |words: &str| journal.find(&format!("{words}{}", node.found()));
    let told = place_of("SendMessages: sending header ");
    let connected = place_of("UpdateTip: new best=");
    assert!(told.is_some(), "{journal}");
    assert!(told < connected);
    assert!(journal.contains("as soon as the block under it was checked"));
}

#[test]
fn breaking_a_block_on_one_that_is_refused_never_goes_out() {
    let mut node = OnAHeader::start("on-a-refused", CoinbaseClaim::OneSatoshiTooMany);
    let best_before = node.best_block();

    let verdict = node.give(0);
    let verdict_of_the_block_under = node.give(1);

    assert_eq!(verdict, "inconclusive");
    assert_eq!(verdict_of_the_block_under, "bad-cb-amount");
    assert!(!node.is_told_of_the_block_found(LISTENED_FOR));
    assert_eq!(node.best_block(), best_before);
}

#[test]
fn passing_a_pool_is_told_of_a_block_by_its_header_then_once_it_is_checked() {
    let mut node = OnAHeader::start("told-early", CoinbaseClaim::Subsidy);
    let (base, under) = (node.base(), node.under());
    let next_height = node.chain.tip_height();

    let at_the_header = node.mining_tip_after(base, true, WITHIN);
    node.give(1);
    let once_checked = node.mining_tip_after(under, false, WITHIN);

    assert_eq!(at_the_header["previousblockhash"], under.to_string());
    assert_eq!(at_the_header["checked"], false);
    assert_eq!(at_the_header["height"], next_height);
    assert_eq!(at_the_header["bits"], "207fffff");
    assert_eq!(at_the_header["coinbasevalue"], SUBSIDY_SATS);
    // All an empty block needs is the same, whether the block under it is checked or not.
    for field in [
        "previousblockhash",
        "height",
        "bits",
        "mintime",
        "coinbasevalue",
    ] {
        assert_eq!(once_checked[field], at_the_header[field], "{field}");
    }
    assert_eq!(once_checked["checked"], true);
    let found_at = node.chain.blocks.last().unwrap().header.time;
    assert!(at_the_header["mintime"].as_u64().unwrap() <= u64::from(found_at));
}

/// Two blocks come faster than the node checks one: the pool works on the last.
#[test]
fn passing_a_header_on_one_that_is_still_being_checked_is_worked_on_too() {
    let mut node = OnAHeader::start("two-headers", CoinbaseClaim::Subsidy);
    let (under, found) = (node.under(), node.found());
    let headers = node.chain.block_bytes();
    let last = header_of(headers.last().unwrap());

    node.peer.send_headers(vec![last]);
    let told = node.mining_tip_after(under, false, WITHIN);

    assert_eq!(told["previousblockhash"], found.to_string());
    assert_eq!(told["checked"], false);
}

#[test]
fn breaking_the_block_refused_the_pool_is_sent_back_at_once() {
    let mut node = OnAHeader::start("sent-back", CoinbaseClaim::OneSatoshiTooMany);
    let (base, under) = (node.base(), node.under());
    node.mining_tip_after(base, true, WITHIN);

    let verdict = node.give(1);
    let started = Instant::now();
    let sent_back = node.mining_tip_after(under, false, WITHIN);
    let stayed = started.elapsed();

    assert_eq!(verdict, "bad-cb-amount");
    // By the refusal, not by the end of its time.
    assert!(stayed < LONGEST_CHECK / 2, "{stayed:?}");
    assert_eq!(sent_back["previousblockhash"], base.to_string());
    assert_eq!(sent_back["checked"], true);
}

/// The peer keeps the block to itself.
#[test]
fn breaking_a_block_that_never_comes_is_left_after_its_time() {
    let mut node = OnAHeader::start("never-comes", CoinbaseClaim::Subsidy);
    let (base, under) = (node.base(), node.under());
    node.mining_tip_after(base, true, WITHIN);

    let started = Instant::now();
    let sent_back = node.mining_tip_after(under, false, WITHIN);
    let stayed = started.elapsed();

    assert_eq!(sent_back["previousblockhash"], base.to_string());
    assert_eq!(sent_back["checked"], true);
    assert!(stayed <= LONGEST_CHECK * 3, "{stayed:?}");
    assert!(stayed >= LONGEST_CHECK / 2, "{stayed:?}");
}

/// Its transactions took longer than the miners wait: they are back on the block before, then on this one as soon as it is checked.
#[test]
fn inverse_a_block_that_comes_after_its_time_is_worked_on_once_it_is_checked() {
    let mut node = OnAHeader::start("comes-late", CoinbaseClaim::Subsidy);
    let (base, under) = (node.base(), node.under());
    node.mining_tip_after(base, true, WITHIN);
    let sent_back = node.mining_tip_after(under, false, WITHIN);

    let mut pool = node.daemon.another_caller();
    let wait_ms = u64::try_from(WITHIN.as_millis()).unwrap();
    let question = json!([wait_ms, base.to_string(), true]);
    let waiting = std::thread::spawn(move || {
        let told = pool
            .call("waitforminingtip", &question, 2 * WITHIN)
            .unwrap();
        (told, Instant::now())
    });
    // The pool waits already when the block comes.
    std::thread::sleep(LISTENED_FOR);
    let given_at = Instant::now();
    node.peer.give_block(under);
    let (once_checked, told_at) = waiting.join().unwrap();

    assert_eq!(sent_back["previousblockhash"], base.to_string());
    assert_eq!(once_checked["previousblockhash"], under.to_string());
    assert_eq!(once_checked["checked"], true);
    // Woken by the block, and not by the end of its wait.
    let waited = told_at.duration_since(given_at);
    assert!(waited < WITHIN / 2, "{waited:?}");
}

/// Whoever did not ask for blocks being checked hears of none.
#[test]
fn neutral_every_other_method_waits_for_the_check() {
    let mut node = OnAHeader::start("others-wait", CoinbaseClaim::Subsidy);
    let base = node.base();
    let told_early = node.mining_tip_after(base, true, WITHIN);

    let brief_wait = json!([LISTENED_FOR.as_millis(), base.to_string()]);
    let new_block = node.daemon.expect("waitfornewblock", &brief_wait);
    let rules = json!([{"rules": ["segwit"]}]);
    let template = node.daemon.expect("getblocktemplate", &rules);

    assert_eq!(told_early["checked"], false);
    assert_eq!(new_block["hash"], base.to_string());
    assert_eq!(node.best_block(), base.to_string());
    assert_eq!(template["previousblockhash"], base.to_string());
}

/// A node that is still catching up has checked too little to send miners ahead of it.
#[test]
fn neutral_a_node_that_catches_up_tells_of_no_block_before_its_check() {
    let mut old_chain = RegtestChain::new();
    old_chain.mine_empty_blocks(3);
    let mut node = OnAHeader::start_after("catches-up", &old_chain, CoinbaseClaim::Subsidy);
    let base = node.base();

    let after_a_while = node.mining_tip_after(base, true, LISTENED_FOR);

    assert_eq!(after_a_while["previousblockhash"], base.to_string());
    assert_eq!(after_a_while["checked"], true);
}

/// Without a word of what the caller knows, the answer comes at once.
#[test]
fn inverse_asked_without_a_block_the_node_answers_at_once() {
    let mut node = OnAHeader::start("at-once", CoinbaseClaim::Subsidy);
    let (base, under) = (node.base(), node.under());
    node.mining_tip_after(base, true, WITHIN);

    let told = node.daemon.expect("waitforminingtip", &json!([]));

    assert_eq!(told["previousblockhash"], under.to_string());
}

/// What the pool works on is a block the node takes.
#[test]
fn derived_an_empty_block_made_of_the_answer_is_taken_once_the_one_under_it_is() {
    let mut node = OnAHeader::start("made-of-it", CoinbaseClaim::Subsidy);
    let base = node.base();
    let told = node.mining_tip_after(base, true, WITHIN);
    let found = node.chain.blocks.last().unwrap();

    assert_eq!(
        told["previousblockhash"],
        found.header.prev_blockhash.to_string()
    );
    assert!(u64::from(found.header.time) >= told["mintime"].as_u64().unwrap());
    assert_eq!(
        format!("{:08x}", found.header.bits.to_consensus()),
        told["bits"]
    );
    node.give(0);
    node.give(1);
    assert_eq!(node.best_block(), node.found().to_string());
}

/// A node at the tip of a chain, and two peers it follows. Two blocks of the same height were found on that tip: `first` told of
/// the one that lost, by its header, and the node checked the other one before it had that block.
struct AfterALostRace {
    daemon: Daemon,
    first: ScriptedPeer,
    second: ScriptedPeer,
    /// Ends with the block that won.
    winning: RegtestChain,
    /// Ends with the block that lost.
    losing: RegtestChain,
}

impl AfterALostRace {
    fn start(name: &str) -> AfterALostRace {
        let base = recent_base_chain();
        let (mut winning, mut losing) = (base.clone(), base.clone());
        winning.mine_empty_blocks(1);
        mine_another(&mut losing);
        let (daemon, first, second) = node_and_two_peers(name, &base);
        let mut race = AfterALostRace {
            daemon,
            first,
            second,
            winning,
            losing,
        };
        let (base_hash, lost) = (base.tip().block_hash, race.losing.tip().block_hash);
        race.first.send_headers(vec![last_header_of(&race.losing)]);
        let on_the_lost_one = race.mining_tip_after(base_hash, true, WITHIN);
        assert_eq!(on_the_lost_one["previousblockhash"], lost.to_string());
        let winner = race.winning.blocks.last().unwrap();
        let winner_hex = bitcoin::consensus::encode::serialize_hex(winner);
        let verdict = race.daemon.expect("submitblock", &json!([winner_hex]));
        assert_eq!(verdict, Value::Null);
        race
    }

    fn mining_tip_after(&mut self, known: BlockHash, is_checked: bool, wait: Duration) -> Value {
        let wait_ms = u64::try_from(wait.as_millis()).unwrap();
        let parameters = json!([wait_ms, known.to_string(), is_checked]);
        self.daemon.expect("waitforminingtip", &parameters)
    }

    /// Until the node would have given the lost block up, were it still waiting for it.
    fn wait_past_the_longest_check(&mut self) {
        let given_up = LONGEST_CHECK + LISTENED_FOR;
        self.first.serve_until(given_up, |_peer| false);
        self.second.serve_until(LISTENED_FOR, |_peer| false);
    }
}

/// Mines on `chain` a block that is not the one [`RegtestChain::mine_empty_blocks`] would: a second later than its parent.
fn mine_another(chain: &mut RegtestChain) {
    let parent_time = chain.blocks.last().unwrap().header.time;
    chain.mine_at_time(parent_time + 1);
}

fn last_header_of(chain: &RegtestChain) -> BlockHeader {
    header_of(chain.block_bytes().last().unwrap())
}

/// A node at the tip of `base`, and the two peers it follows.
fn node_and_two_peers(name: &str, base: &RegtestChain) -> (Daemon, ScriptedPeer, ScriptedPeer) {
    let meeting = Meeting::default();
    let mut addresses = Vec::new();
    let mut serving = Vec::new();
    for _ in 0..2 {
        let (listener, address) = listener();
        let (served, meeting) = (base.clone(), meeting.clone());
        addresses.push(format!("-connect={address}"));
        serving.push(std::thread::spawn(move || {
            let mut peer = ScriptedPeer::accept_beside(&listener, &served, &meeting);
            peer.serve_until_followed();
            peer
        }));
    }
    let mut arguments: Vec<&str> = addresses.iter().map(String::as_str).collect();
    arguments.push("-v2transport=0");
    let daemon = Daemon::start_with(name, &arguments);
    let mut peers = serving.into_iter().map(|peer| peer.join().unwrap());
    let (first, second) = (peers.next().unwrap(), peers.next().unwrap());
    (daemon, first, second)
}

/// Its block was good, and only came second: what it announces next counts as before.
#[test]
fn passing_a_peer_whose_block_lost_a_race_is_worked_ahead_of_as_before() {
    let mut race = AfterALostRace::start("lost-a-race");
    race.wait_past_the_longest_check();
    let won = race.winning.tip().block_hash;
    race.winning.mine_empty_blocks(1);
    let next = race.winning.tip().block_hash;

    race.first.send_headers(vec![last_header_of(&race.winning)]);
    let told = race.mining_tip_after(won, true, LISTENED_FOR);

    assert_eq!(told["previousblockhash"], next.to_string());
    assert_eq!(told["checked"], false);
}

/// The next block is found on the one that lost, minutes later: the miners go to that branch by its header.
#[test]
fn inverse_a_block_on_the_one_that_lost_the_race_is_worked_on_by_its_header() {
    let mut race = AfterALostRace::start("on-the-loser");
    race.wait_past_the_longest_check();
    let won = race.winning.tip().block_hash;
    race.losing.mine_empty_blocks(1);
    let next = race.losing.tip().block_hash;

    race.second.send_headers(vec![last_header_of(&race.losing)]);
    let told = race.mining_tip_after(won, true, LISTENED_FOR);

    assert_eq!(told["previousblockhash"], next.to_string());
    assert_eq!(told["checked"], false);
}

/// Two blocks behind, the branch that lost has the most work in the end: its third block is worked on by its header, although the node let
/// go of the first when the other branch took the lead.
#[test]
fn inverse_a_branch_two_blocks_behind_is_worked_on_once_it_has_the_most_work() {
    let mut race = AfterALostRace::start("two-behind");
    race.winning.mine_empty_blocks(1);
    let lead = race.winning.tip().block_hash;
    let lead_hex = bitcoin::consensus::encode::serialize_hex(race.winning.blocks.last().unwrap());
    let verdict = race.daemon.expect("submitblock", &json!([lead_hex]));
    race.losing.mine_empty_blocks(1);
    race.second.send_headers(vec![last_header_of(&race.losing)]);
    race.losing.mine_empty_blocks(1);
    let next = race.losing.tip().block_hash;

    race.second.send_headers(vec![last_header_of(&race.losing)]);
    let told = race.mining_tip_after(lead, true, LISTENED_FOR);

    assert_eq!(verdict, Value::Null);
    assert_eq!(told["previousblockhash"], next.to_string());
    assert_eq!(told["checked"], false);
}

/// So far behind that the headers under its last one are more than a node follows, a branch is worked on once it is checked.
#[test]
fn breaking_a_branch_longer_than_can_be_followed_is_not_worked_on_ahead() {
    let mut race = AfterALostRace::start("too-long");
    let behind = u32::try_from(MOST_HEADERS_AHEAD).unwrap() + 2;
    for _ in 0..behind {
        race.winning.mine_empty_blocks(1);
        let next = race.winning.blocks.last().unwrap();
        let next_hex = bitcoin::consensus::encode::serialize_hex(next);
        let verdict = race.daemon.expect("submitblock", &json!([next_hex]));
        assert_eq!(verdict, Value::Null);
    }
    let lead = race.winning.tip().block_hash;
    let first_unknown = race.losing.blocks.len();
    race.losing.mine_empty_blocks(behind + 1);
    let branch = race.losing.block_bytes().split_off(first_unknown);

    let headers = branch.iter().map(|block| header_of(block)).collect();
    race.second.send_headers(headers);
    let told = race.mining_tip_after(lead, true, LISTENED_FOR);

    assert_eq!(told["previousblockhash"], lead.to_string());
    assert_eq!(told["checked"], true);
}

/// A node and two peers it follows, the first of which told of a block that it never gave: it is not believed any more.
struct OneNotBelieved {
    daemon: Daemon,
    not_believed: ScriptedPeer,
    believed: ScriptedPeer,
    base: RegtestChain,
}

impl OneNotBelieved {
    fn start(name: &str) -> OneNotBelieved {
        let base = recent_base_chain();
        let (daemon, not_believed, believed) = node_and_two_peers(name, &base);
        let mut node = OneNotBelieved {
            daemon,
            not_believed,
            believed,
            base,
        };
        let base_hash = node.base.tip().block_hash;
        let mut kept_to_itself = node.base.clone();
        mine_another(&mut kept_to_itself);
        let never_given = kept_to_itself.tip().block_hash;
        node.not_believed.withheld = Some(never_given);
        node.not_believed
            .send_headers(vec![last_header_of(&kept_to_itself)]);
        let given = node.mining_tip_after(base_hash, true, WITHIN);
        let left = node.mining_tip_after(never_given, false, WITHIN);
        assert_eq!(given["previousblockhash"], never_given.to_string());
        assert_eq!(left["previousblockhash"], base_hash.to_string());
        node
    }

    fn mining_tip_after(&mut self, known: BlockHash, is_checked: bool, wait: Duration) -> Value {
        let wait_ms = u64::try_from(wait.as_millis()).unwrap();
        let parameters = json!([wait_ms, known.to_string(), is_checked]);
        self.daemon.expect("waitforminingtip", &parameters)
    }

    /// The block to mine on a while after a word that may have changed it.
    fn mining_tip_after_a_while(&mut self) -> Value {
        let base_hash = self.base.tip().block_hash;
        self.mining_tip_after(base_hash, true, LISTENED_FOR)
    }
}

/// Its word on the next block comes first, and does not make the word of the other peer late.
#[test]
fn breaking_a_peer_that_is_not_believed_does_not_hold_back_the_word_of_another() {
    let mut node = OneNotBelieved::start("holds-nobody-back");
    let mut longer = node.base.clone();
    longer.mine_empty_blocks(1);
    let next = longer.tip().block_hash;

    node.not_believed.withheld = Some(next);
    node.not_believed
        .send_headers(vec![last_header_of(&longer)]);
    let on_the_first_word = node.mining_tip_after_a_while();
    node.believed.withheld = Some(next);
    node.believed.send_headers(vec![last_header_of(&longer)]);
    let on_the_second_word = node.mining_tip_after_a_while();

    let base_hash = node.base.tip().block_hash;
    assert_eq!(
        on_the_first_word["previousblockhash"],
        base_hash.to_string()
    );
    assert_eq!(on_the_second_word["previousblockhash"], next.to_string());
    assert_eq!(on_the_second_word["checked"], false);
}

/// The block was refused before anybody who is believed told of it: the miners never go to it.
#[test]
fn breaking_a_block_refused_is_not_worked_on_at_the_word_of_a_second_peer() {
    let mut node = OneNotBelieved::start("refused-meanwhile");
    let mut wrong = node.base.clone();
    wrong.mine(Vec::new(), CoinbaseClaim::OneSatoshiTooMany);
    let wrong_hash = wrong.tip().block_hash;
    node.not_believed.withheld = Some(wrong_hash);
    node.not_believed.send_headers(vec![last_header_of(&wrong)]);
    assert!(
        node.not_believed
            .serve_until(WITHIN, |peer| { peer.asked_blocks.contains(&wrong_hash) })
    );
    let wrong_hex = bitcoin::consensus::encode::serialize_hex(wrong.blocks.last().unwrap());
    let verdict = node.daemon.expect("submitblock", &json!([wrong_hex]));

    node.believed.send_headers(vec![last_header_of(&wrong)]);
    let told = node.mining_tip_after_a_while();

    let base_hash = node.base.tip().block_hash;
    assert_eq!(verdict, "bad-cb-amount");
    assert_eq!(told["previousblockhash"], base_hash.to_string());
    assert_eq!(told["checked"], true);
}

/// The size of the announcement of a full block, and what its first packet brings.
const ANNOUNCEMENT_BYTES: u32 = 40_000;
const FIRST_PACKET_BYTES: usize = 1_420;
/// What stands before the payload of a message in clear, then the header a block announcement begins with.
const V1_FRAME_HEADER_BYTES: usize = 24;
const BLOCK_HEADER_BYTES: usize = 80;
/// The size of an announcement that holds nothing after its header that can be read.
const WORTHLESS_BYTES: u32 = 100;

/// A node, and its peer in the middle of an announcement: only the first packet of the one block of `chain` that the node
/// does not have has left.
struct InAnAnnouncement {
    daemon: Daemon,
    peer: ScriptedPeer,
    chain: RegtestChain,
}

impl InAnAnnouncement {
    fn start(name: &str, is_announcer: bool) -> InAnAnnouncement {
        let base = recent_base_chain();
        let mut chain = base.clone();
        chain.mine_empty_blocks(1);
        let (daemon, mut peer) = node_and_peer(name, &base, is_announcer);
        let header = header_of(chain.block_bytes().last().unwrap());
        peer.send_start_of_announcement(&header, ANNOUNCEMENT_BYTES, FIRST_PACKET_BYTES);
        InAnAnnouncement {
            daemon,
            peer,
            chain,
        }
    }

    fn mining_tip_after(&mut self, known: BlockHash, is_checked: bool, wait: Duration) -> Value {
        let wait_ms = u64::try_from(wait.as_millis()).unwrap();
        let parameters = json!([wait_ms, known.to_string(), is_checked]);
        self.daemon.expect("waitforminingtip", &parameters)
    }

    fn base(&self) -> BlockHash {
        self.chain.tip_at(self.chain.tip_height() - 1).block_hash
    }
}

#[test]
fn passing_the_first_packet_of_an_announcement_is_enough_to_work_on_its_block() {
    let mut node = InAnAnnouncement::start("first-packet", true);
    let (base, announced) = (node.base(), node.chain.tip().block_hash);

    let at_the_first_packet = node.mining_tip_after(base, true, WITHIN);
    // The rest never comes: the block is late, as any other that is not received.
    let started = Instant::now();
    let left = node.mining_tip_after(announced, false, WITHIN);

    assert_eq!(
        at_the_first_packet["previousblockhash"],
        announced.to_string()
    );
    assert_eq!(at_the_first_packet["checked"], false);
    assert_eq!(left["previousblockhash"], base.to_string());
    assert!(started.elapsed() >= LONGEST_CHECK / 2);
}

/// Somebody on the way may have changed the header: it is refused, and the peer keeps its connection.
#[test]
fn breaking_a_false_header_in_a_first_packet_is_not_held_against_the_peer() {
    let base = recent_base_chain();
    let (mut daemon, mut peer) = node_and_peer("false-start", &base, true);
    let tip = base.tip().block_hash;
    let mut too_old = base.clone();
    too_old.mine_empty_blocks(1);
    let mut header = header_of(too_old.block_bytes().last().unwrap());
    header.time = 1;
    find_its_work(&mut header);

    peer.send_start_of_announcement(&header, ANNOUNCEMENT_BYTES, FIRST_PACKET_BYTES);
    let parameters = json!([LISTENED_FOR.as_millis(), tip.to_string(), true]);
    let told = daemon.expect("waitforminingtip", &parameters);

    assert_eq!(told["previousblockhash"], tip.to_string());
    assert!(!peer.serve_until(LISTENED_FOR, |peer| peer.is_closed));
    assert_eq!(daemon.expect("getconnectioncount", &json!([])), 1);
}

/// A thousand announcements started, each of another block and of no worth once whole. The node keeps no more of them than of
/// a thousand headers told outright, its miners lose the time of one block and no more, and that peer is not believed again.
#[test]
fn breaking_a_thousand_announcements_started_cost_the_miners_the_time_of_one() {
    let base = recent_base_chain();
    let (mut daemon, mut peer) = node_and_peer("thousand-starts", &base, true);
    let tip = base.tip().block_hash;
    let mut longer = base.clone();
    longer.mine_empty_blocks(1);
    let mut header = header_of(longer.block_bytes().last().unwrap());
    let mut start_another = |announcer: &mut ScriptedPeer| {
        header.nonce += 1;
        find_its_work(&mut header);
        announcer.send_start_of_announcement(
            &header,
            WORTHLESS_BYTES,
            V1_FRAME_HEADER_BYTES + BLOCK_HEADER_BYTES,
        );
        header.block_hash()
    };
    let send_the_rest = |announcer: &mut ScriptedPeer| {
        announcer.send_raw(&[0x5a; WORTHLESS_BYTES as usize - BLOCK_HEADER_BYTES]);
    };
    let first = start_another(&mut peer);
    let wait_ms = WITHIN.as_millis();
    let told = daemon.expect("waitforminingtip", &json!([wait_ms, tip.to_string(), true]));
    // The start was read alone: the rest was not there yet.
    send_the_rest(&mut peer);

    for _ in 1..1_000 {
        start_another(&mut peer);
        std::thread::sleep(Duration::from_millis(1));
        send_the_rest(&mut peer);
    }
    let left = daemon.expect(
        "waitforminingtip",
        &json!([wait_ms, first.to_string(), false]),
    );
    start_another(&mut peer);
    send_the_rest(&mut peer);
    let brief_wait = json!([LISTENED_FOR.as_millis(), tip.to_string(), true]);
    let not_believed = daemon.expect("waitforminingtip", &brief_wait);
    let tips = daemon.expect("getchaintips", &json!([]));

    assert_eq!(told["previousblockhash"], first.to_string());
    assert_eq!(left["previousblockhash"], tip.to_string());
    assert_eq!(not_believed["previousblockhash"], tip.to_string());
    assert!(tips.as_array().unwrap().len() <= 1_002);
    assert!(!peer.serve_until(LISTENED_FOR, |peer| peer.is_closed));
}

/// A peer that never said it gives short announcements is not read ahead: its message would be thrown away.
#[test]
fn neutral_a_peer_that_offered_no_short_announcement_is_not_read_ahead() {
    let mut node = InAnAnnouncement::start("not-an-announcer", false);
    let base = node.base();

    let after_a_while = node.mining_tip_after(base, true, LISTENED_FOR);

    assert_eq!(after_a_while["previousblockhash"], base.to_string());
    assert!(!node.peer.serve_until(LISTENED_FOR, |peer| peer.is_closed));
}

/// The header is all the node takes before the end: it asks for no block that is already on its way, then takes the block
/// from the announcement as it does from any other.
#[test]
fn neutral_the_rest_of_the_announcement_is_waited_for() {
    let mut chain = recent_base_chain();
    let (mut daemon, mut peer) = node_and_peer("rest-of-it", &chain, true);
    become_an_announcer(&mut peer, &mut chain);
    let under = chain.tip().block_hash;
    chain.mine_empty_blocks(1);
    let announced = chain.tip().block_hash;
    let bytes = announcement_of(chain.block_bytes().last().unwrap());
    let (first, rest) = bytes.split_at(V1_FRAME_HEADER_BYTES + BLOCK_HEADER_BYTES);
    let is_asked = |asked: &ScriptedPeer| asked.asked_blocks.contains(&announced);

    peer.send_raw(first);
    let early = json!([WITHIN.as_millis(), under.to_string(), true]);
    let told_early = daemon.expect("waitforminingtip", &early);
    let asked_meanwhile = peer.serve_until(LISTENED_FOR, is_asked);
    peer.send_raw(rest);
    let checked = json!([WITHIN.as_millis(), announced.to_string(), false]);
    let told_checked = daemon.expect("waitforminingtip", &checked);

    assert_eq!(told_early["previousblockhash"], announced.to_string());
    assert_eq!(told_early["checked"], false);
    assert!(!asked_meanwhile);
    assert_eq!(told_checked["previousblockhash"], announced.to_string());
    assert_eq!(told_checked["checked"], true);
    assert!(!peer.serve_until(LISTENED_FOR, is_asked));
}

/// Counts the nonce of `header` up to the first that holds its work, itself included.
fn find_its_work(header: &mut BlockHeader) {
    while check_proof_of_work(header, Network::Regtest).is_err() {
        header.nonce += 1;
    }
}

/// Gives the node one more block of `chain`: it asks `peer` to send the next ones without a question.
fn become_an_announcer(peer: &mut ScriptedPeer, chain: &mut RegtestChain) {
    chain.mine_empty_blocks(1);
    peer.blocks = chain.block_bytes();
    peer.send_headers(vec![header_of(peer.blocks.last().unwrap())]);
    assert!(peer.serve_until(WITHIN, |peer| peer.is_announcer));
}

/// The whole announcement of a block, as it goes on the wire in clear.
fn announcement_of(block_bytes: &[u8]) -> Vec<u8> {
    let block = Block::decode(&mut ByteReader::new(block_bytes)).unwrap();
    let compact = compact_block_from(&block, 7).unwrap();
    let message = bip152_message("cmpctblock", compact.encode()).unwrap();
    let mut transport = Transport::new_v1(Network::Regtest);
    transport.queue_message(&message.to_frame()).unwrap();
    transport.take_bytes_to_send()
}
