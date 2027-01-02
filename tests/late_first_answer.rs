//! A peer whose first answer about its headers comes once the node is at the tip that another peer gave. The node asks it once
//! more, and follows it like any other.

mod support;

use std::time::{Duration, Instant};

use bitcoin2050_p2p::message::{NetworkMessage, PingNonce};
use bitcoin2050_primitives::{BlockHash, BlockHeader};
use support::RegtestChain;
use support::running_node::{RunningNode, empty_chain, listener};
use support::scripted_peer::{AskedForHeaders, Meeting, ScriptedPeer, header_of};

/// How long a step waits for what it expects: far more than a loaded machine needs.
const WITHIN: Duration = Duration::from_secs(60);
const COMMON_BLOCKS: u32 = 5;
/// Once during the download, and once more at the tip.
const QUESTIONS_WITHOUT_AN_ANSWER: usize = 2;
const SENDHEADERS: &str = "sendheaders";

/// A node at the tip of the chain that `giver` gave, where `late` owes the answers to both questions of the node.
struct Scene {
    node: RunningNode,
    giver: ScriptedPeer,
    late: ScriptedPeer,
    common: RegtestChain,
}

impl Scene {
    /// The giver keeps its last block until the node has asked `late` for headers: the node is at the tip only after it.
    fn start(name: &str) -> Scene {
        let common = empty_chain(COMMON_BLOCKS);
        let (giver_listener, giver_address) = listener();
        let (late_listener, late_address) = listener();
        let node = RunningNode::start(name, vec![giver_address, late_address]);
        let meeting = Meeting::default();
        let mut giver = ScriptedPeer::accept_beside(&giver_listener, &common, &meeting);
        // The headers come from the giver: nobody waits for those of the other.
        assert!(giver.serve_until(WITHIN, |peer| !peer.asked_headers_from.is_empty()));
        let mut late = ScriptedPeer::accept_beside(&late_listener, &common, &meeting);
        late.asked_for_headers = AskedForHeaders::SaysNothing;
        let mut scene = Scene {
            node,
            giver,
            late,
            common,
        };
        let before_the_last = scene.before_the_last();
        assert!(scene.serve_both_until(|scene| {
            times_asked_from(&scene.late, before_the_last) == QUESTIONS_WITHOUT_AN_ANSWER
        }));
        scene
    }

    fn before_the_last(&self) -> BlockHash {
        self.common.tip_at(COMMON_BLOCKS - 1).block_hash
    }

    /// Serves both peers by turns until `is_done` holds; `false` past [`WITHIN`].
    fn serve_both_until(&mut self, is_done: impl Fn(&Scene) -> bool) -> bool {
        let deadline = Instant::now() + WITHIN;
        while !is_done(self) {
            if Instant::now() >= deadline {
                return false;
            }
            self.giver.serve_once();
            self.late.serve_once();
        }
        true
    }

    /// The late peer answers both questions from `chain`, and the next ones at once.
    fn answer_late_from(&mut self, chain: &RegtestChain) {
        self.late.blocks = chain.block_bytes();
        self.late.asked_for_headers = AskedForHeaders::GivesThem;
        let first_asked = usize::try_from(COMMON_BLOCKS).unwrap();
        for _ in 0..QUESTIONS_WITHOUT_AN_ANSWER {
            self.late.send_headers(headers_from(chain, first_asked));
        }
    }
}

/// The headers of `chain` from the block at `first_height` on.
fn headers_from(chain: &RegtestChain, first_height: usize) -> Vec<BlockHeader> {
    let blocks = chain.block_bytes();
    let asked = blocks.iter().skip(first_height);
    asked.map(|bytes| header_of(bytes)).collect()
}

fn times_asked_from(peer: &ScriptedPeer, block_hash: BlockHash) -> usize {
    let asked = peer.asked_headers_from.iter();
    asked.filter(|asked| **asked == block_hash).count()
}

/// Waits until the node is done with all that `peer` sent: its `pong` leaves after that.
fn is_heard_out(peer: &mut ScriptedPeer) -> bool {
    peer.heard.clear();
    peer.send(&NetworkMessage::Ping(PingNonce(1)));
    peer.serve_until(WITHIN, |peer| {
        peer.heard.iter().any(|command| command == "pong")
    })
}

/// The peer may have blocks that the giver does not: its late answer shows them, and the node takes them from it.
#[test]
fn passing_the_longer_chain_of_a_late_answer_is_followed() {
    let mut scene = Scene::start("late-and-longer");
    let mut longer = scene.common.clone();
    longer.mine_empty_blocks(3);
    let tip_hash = longer.tip().block_hash;

    scene.answer_late_from(&longer);
    let is_asked_for_the_tip = scene
        .late
        .serve_until(WITHIN, |peer| peer.asked_blocks.contains(&tip_hash));
    let is_done = is_heard_out(&mut scene.late);
    let report = scene.node.stopped();

    assert!(is_asked_for_the_tip);
    assert!(is_done);
    assert_eq!(report.tip, longer.tip());
}

/// The answer never comes: the next block of the other peer joins the chain all the same.
#[test]
fn breaking_an_answer_that_never_comes_holds_nothing_back() {
    let mut scene = Scene::start("never-answers");
    let mut longer = scene.common.clone();
    longer.mine_empty_blocks(1);
    let tip_hash = longer.tip().block_hash;

    scene.giver.blocks = longer.block_bytes();
    let new_header = header_of(longer.block_bytes().last().unwrap());
    scene.giver.send_headers(vec![new_header]);
    let is_asked_for_the_tip = scene
        .giver
        .serve_until(WITHIN, |peer| peer.asked_blocks.contains(&tip_hash));
    let is_done = is_heard_out(&mut scene.giver);
    let report = scene.node.stopped();

    assert!(is_asked_for_the_tip);
    assert!(is_done);
    assert_eq!(report.tip, longer.tip());
    assert_eq!(report.dropped_peers, []);
}

/// Both answers tell of the last block alone: the node knows all that the peer has, and has nothing more to ask.
#[test]
fn neutral_a_late_answer_without_news_changes_nothing() {
    let mut scene = Scene::start("late-without-news");
    let common = scene.common.clone();
    scene.late.asked_headers_from.clear();

    scene.answer_late_from(&common);
    let is_done = is_heard_out(&mut scene.late);
    let asked_again = scene.late.asked_headers_from.clone();
    let report = scene.node.stopped();

    assert!(is_done);
    assert_eq!(asked_again, []);
    assert_eq!(report.tip, common.tip());
    assert_eq!(report.dropped_peers, []);
}

/// It was behind when it was asked, and says so: it stays, and the block that it announces afterwards is taken from it.
#[test]
fn inverse_a_peer_behind_says_so_late_and_gives_the_next_block() {
    let mut scene = Scene::start("late-and-behind");
    let mut longer = scene.common.clone();
    longer.mine_empty_blocks(1);
    let tip_hash = longer.tip().block_hash;
    for _ in 0..QUESTIONS_WITHOUT_AN_ANSWER {
        scene.late.send_headers(Vec::new());
    }
    assert!(is_heard_out(&mut scene.late));

    scene.late.asked_for_headers = AskedForHeaders::GivesThem;
    scene.late.blocks = longer.block_bytes();
    let new_header = header_of(longer.block_bytes().last().unwrap());
    scene.late.send_headers(vec![new_header]);
    let is_asked_for_the_tip = scene
        .late
        .serve_until(WITHIN, |peer| peer.asked_blocks.contains(&tip_hash));
    let is_done = is_heard_out(&mut scene.late);
    let report = scene.node.stopped();

    assert!(is_asked_for_the_tip);
    assert!(is_done);
    assert_eq!(report.tip, longer.tip());
    assert_eq!(report.dropped_peers, []);
}

/// What the node knows of the peer comes from its answer alone: it is asked to announce its blocks by their headers after it, not before.
#[test]
fn derived_the_late_answer_shows_what_the_peer_has() {
    let mut scene = Scene::start("late-shows-its-chain");
    let common = scene.common.clone();
    let is_done_before = is_heard_out(&mut scene.late);
    let is_asked_before = scene.late.heard.iter().any(|heard| heard == SENDHEADERS);

    scene.answer_late_from(&common);
    let is_asked_after = scene.late.serve_until(WITHIN, |peer| {
        peer.heard.iter().any(|heard| heard == SENDHEADERS)
    });
    let times_asked_from_the_last = times_asked_from(&scene.late, common.tip().block_hash);
    scene.node.stopped();

    assert!(is_done_before);
    assert!(!is_asked_before);
    assert!(is_asked_after);
    assert_eq!(times_asked_from_the_last, 0);
}
