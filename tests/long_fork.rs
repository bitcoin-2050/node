//! A branch that leaves the chain of a running node far back: its first headers carry too little work to be kept, and it may have
//! more work than that chain all the same.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/pair.rs"]
mod pair;
mod support;

use std::io::Read;
use std::net::SocketAddr;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bitcoin::block::Header;
use bitcoin::hashes::Hash;
use bitcoin2050::peer::{PeerLink, PeerMessage};
use bitcoin2050_p2p::command::CommandName;
use bitcoin2050_p2p::message::{MessageFrame, NetworkMessage, PingNonce};
use bitcoin2050_p2p::transport::TransportEvent;
use daemon::Daemon;
use pair::Pair;
use serde_json::{Value, json};
use support::rpc_client;
use support::running_node::listener;
use support::scripted_peer::ScriptedPeer;
use support::{Moment, PeerBehaviour, RegtestChain, TestDirectory, serve, write_regtest_snapshot};

const WITHIN: Duration = Duration::from_secs(120);
/// What takes a few seconds, on a machine with much else to do.
const SOON: Duration = Duration::from_secs(40);
const POLL: Duration = Duration::from_millis(20);
/// The blocks of a chain that branches so far back are below the work asked for more than one full message of headers.
const OWN_BLOCKS: u32 = 2_200;
const HEAVIER_BLOCKS: u32 = 2_205;
/// More than one full message, and less work than the node's own chain but 144 blocks.
const LIGHTER_BLOCKS: u32 = 2_050;
const FULL_MESSAGE: usize = 2_000;
/// The blocks of these chains are of 2011: the node counts itself as having left its first download all the same.
const ANY_AGE: &str = "-maxtipage=999999999";
/// Each peer of these tests takes one connection.
const FIRST_CALL_IN_V1: &str = "-v2transport=0";
/// More work than any chain of these tests will have.
const OUT_OF_REACH: &str = "-minimumchainwork=ffffffffffffffff";
const ENDLESS_MESSAGES: usize = 25;
/// The node waits two minutes for the answer to a request of headers.
const PAST_AN_UNANSWERED_REQUEST_SECONDS: u64 = 3 * 60;

/// A chain of `block_count` blocks after the genesis block, unlike that of another `variant`.
fn chain_of(block_count: u32, variant: u32) -> RegtestChain {
    let mut chain = RegtestChain::new();
    let genesis_time = chain.blocks[0].header.time;
    chain.mine_at_time(genesis_time + 600 + variant);
    chain.mine_empty_blocks(block_count - 1);
    chain
}

fn own_chain() -> RegtestChain {
    chain_of(OWN_BLOCKS, 0)
}

fn heavier_chain() -> RegtestChain {
    chain_of(HEAVIER_BLOCKS, 1)
}

fn tip_of(chain: &RegtestChain) -> Value {
    json!(chain.blocks.last().unwrap().block_hash().to_string())
}

/// A node that follows `chain`, which a peer gave it.
fn node_on(name: &str, chain: &RegtestChain) -> Daemon {
    node_on_with(name, chain, &[])
}

/// The same, started with these `options` too.
fn node_on_with(name: &str, chain: &RegtestChain, options: &[&str]) -> Daemon {
    let (place, _served) = serve(chain, PeerBehaviour::AnswersPings);
    let connect = format!("-connect={place}");
    let mut arguments = vec![connect.as_str(), ANY_AGE, FIRST_CALL_IN_V1, "-debug=net"];
    arguments.extend(options);
    let mut node = Daemon::start_with(name, &arguments);
    wait_for_tip(&mut node, &tip_of(chain));
    node
}

fn wait_for_tip(node: &mut Daemon, tip: &Value) {
    let deadline = Instant::now() + WITHIN;
    while node.expect("getbestblockhash", &json!([])) != *tip {
        let height = node.expect("getblockcount", &json!([]));
        assert!(Instant::now() < deadline, "the node stays at {height}");
        thread::sleep(POLL);
    }
}

fn wait_for_line(node: &Daemon, line: &str) {
    let deadline = Instant::now() + WITHIN;
    while !node.log().contains(line) {
        assert!(Instant::now() < deadline, "never told: {line}");
        thread::sleep(POLL);
    }
}

fn wait_for_warnings(node: &mut Daemon, warnings: &Value) {
    let deadline = Instant::now() + WITHIN;
    loop {
        let told = &node.expect("getblockchaininfo", &json!([]))["warnings"];
        if told == warnings {
            return;
        }
        assert!(Instant::now() < deadline, "the node warns of {told}");
        thread::sleep(POLL);
    }
}

fn tip_count(node: &mut Daemon) -> usize {
    let tips = node.expect("getchaintips", &json!([]));
    tips.as_array().unwrap().len()
}

#[test]
fn passing_a_heavier_branch_that_leaves_far_back_is_followed() {
    let own = own_chain();
    let heavier = heavier_chain();
    let mut node = node_on("fork-heavier", &own);

    let (place, _served) = serve(&heavier, PeerBehaviour::AnswersPings);
    node.expect("addnode", &json!([place.to_string(), "onetry"]));

    wait_for_tip(&mut node, &tip_of(&heavier));
    let tips = node.expect("getchaintips", &json!([]));
    assert_eq!(tips[1]["branchlen"], OWN_BLOCKS);
    assert_eq!(tips[1]["status"], "valid-fork");
}

/// The blocks of such a branch are asked for sixteen at a time of one peer. Going back along the branch takes long enough
/// for the node to rest afterwards, and the block that comes meanwhile makes room for the next request all the same: as
/// many requests as blocks, or nearly, and not one for sixteen blocks.
#[test]
fn derived_each_block_of_the_branch_that_comes_makes_room_for_the_next_request() {
    let own = own_chain();
    let heavier = heavier_chain();
    let mut node = node_on("fork-requests", &own);

    let (place, _served) = serve(&heavier, PeerBehaviour::AnswersPings);
    node.expect("addnode", &json!([place.to_string(), "onetry"]));
    wait_for_tip(&mut node, &tip_of(&heavier));

    let log = node.log();
    let is_a_request_of_blocks =
        |line: &&str| line.contains("sending getdata") && line.ends_with("peer=1");
    let request_count = log.lines().filter(is_a_request_of_blocks).count();
    let block_count = usize::try_from(HEAVIER_BLOCKS).unwrap();
    assert!(
        request_count > block_count / 2,
        "{request_count} requests for {block_count} blocks"
    );
}

#[test]
fn breaking_a_lighter_branch_from_far_back_leaves_no_header() {
    let own = own_chain();
    let mut node = node_on("fork-lighter", &own);

    let (place, _served) = serve(&chain_of(LIGHTER_BLOCKS, 2), PeerBehaviour::AnswersPings);
    node.expect("addnode", &json!([place.to_string(), "onetry"]));

    wait_for_line(
        &node,
        &format!("Ignoring low-work chain (height={LIGHTER_BLOCKS})"),
    );
    assert_eq!(tip_count(&mut node), 1);
    assert_eq!(node.expect("getbestblockhash", &json!([])), tip_of(&own));
    let peers = node.expect("getpeerinfo", &json!([]));
    assert_eq!(peers.as_array().unwrap().len(), 2);
}

/// One that leaves after its first message takes nothing with it: the next one is heard from the start.
#[test]
fn neutral_a_peer_that_leaves_in_the_middle_changes_nothing() {
    let own = own_chain();
    let heavier = heavier_chain();
    let mut node = node_on("fork-cut", &own);
    let first_message = u32::try_from(FULL_MESSAGE).unwrap();
    let departure = Moment::to_come();
    let leaves = PeerBehaviour::LeavesWhenAskedAfter(first_message, departure);

    let (hasty, _served_in_part) = serve(&heavier, leaves);
    node.expect("addnode", &json!([hasty.to_string(), "onetry"]));
    let deadline = Instant::now() + WITHIN;
    while node.expect("getconnectioncount", &json!([])) != 1 || !node.log().contains("peer=1") {
        assert!(Instant::now() < deadline, "the peer never left");
        thread::sleep(POLL);
    }
    assert_eq!(tip_count(&mut node), 1);

    let (place, _served) = serve(&heavier, PeerBehaviour::AnswersPings);
    node.expect("addnode", &json!([place.to_string(), "onetry"]));
    wait_for_tip(&mut node, &tip_of(&heavier));
}

/// The blocks between the fork and the tip were pruned: the node says that it cannot go there before it takes back a single block,
/// and stands where it stood once it starts again alone.
#[test]
fn breaking_a_branch_from_under_the_blocks_pruned_is_said_before_anything_is_undone() {
    const PRUNED_UP_TO: u32 = 1_000;
    let own = own_chain();
    let mut node = node_on_with("fork-pruned", &own, &["-prune=1", "-fastprune=1"]);
    let last_pruned = node.expect("pruneblockchain", &json!([PRUNED_UP_TO]));
    let (place, _served) = serve(&heavier_chain(), PeerBehaviour::AnswersPings);
    node.expect("addnode", &json!([place.to_string(), "onetry"]));

    let log = node.log_once_it_ends(WITHIN);

    let said = format!(
        "another branch has become the best chain, from the block at height 0: the block at height {last_pruned} of this node's own chain is not kept, and cannot be taken back."
    );
    assert!(log.contains(&said), "{log}");
    assert!(!log.contains("Reorganisation: from"), "{log}");
    node.restart(&["-connect=0", "-prune=1", "-fastprune=1"]);
    assert_eq!(node.expect("getbestblockhash", &json!([])), tip_of(&own));
}

/// A node on a snapshot, whose peer keeps the first block of the history for itself, and a chain of more work that leaves its own
/// under the snapshot.
struct OnASnapshot {
    node: Daemon,
    own: RegtestChain,
    heavier: RegtestChain,
    peer: ScriptedPeer,
    _directory: TestDirectory,
}

impl OnASnapshot {
    fn start(name: &str) -> OnASnapshot {
        const BASE_HEIGHT: u32 = 102;
        const FORK_HEIGHT: usize = 50;
        let directory = TestDirectory::new(name);
        let mut own = RegtestChain::with_spends();
        own.mine_empty_blocks(20);
        let mut heavier = own.first_blocks(FORK_HEIGHT);
        heavier.mine_at_time(own.blocks[FORK_HEIGHT].header.time + 1);
        heavier.mine_empty_blocks(own.tip_height());
        let (snapshot, anchor) = write_regtest_snapshot(&own, &directory, BASE_HEIGHT);
        let (listener, address) = listener();
        let options = [
            format!("-snapshot={}", snapshot.display()),
            format!(
                "-regtest-snapshot-anchor={}:{}:{}",
                anchor.base_height(),
                anchor.base_block_hash(),
                anchor.hash_serialized()
            ),
            format!("-connect={address}"),
            "-utxo-state=disk".to_owned(),
            "-prune=1".to_owned(),
            ANY_AGE.to_owned(),
            FIRST_CALL_IN_V1.to_owned(),
        ];
        let options: Vec<&str> = options.iter().map(String::as_str).collect();
        let mut node = Daemon::start_with(name, &options);
        let mut peer = ScriptedPeer::accept(&listener, &own);
        peer.withheld = Some(own.tip_at(1).block_hash);
        peer.serve_until_followed();
        wait_for_tip(&mut node, &tip_of(&own));
        OnASnapshot {
            node,
            own,
            heavier,
            peer,
            _directory: directory,
        }
    }

    /// A peer gives the heavier chain, and the node leaves it aside.
    fn see_the_heavier_chain_left_aside(&mut self) {
        let (place, _served) = serve(&self.heavier, PeerBehaviour::AnswersPings);
        self.node
            .expect("addnode", &json!([place.to_string(), "onetry"]));
        wait_for_line(
            &self.node,
            "a branch of more work leaves the chain at height 49, under the snapshot, whose history is not validated yet: it is left aside",
        );
    }
}

/// The node stands on a snapshot whose history nobody has given yet. A branch of more work leaves the chain under it: nothing says
/// that it is valid up to there, and the node stays where it is.
#[test]
fn neutral_a_branch_from_under_an_unvalidated_snapshot_is_left_aside() {
    let mut on_a_snapshot = OnASnapshot::start("fork-under-a-snapshot");

    on_a_snapshot.see_the_heavier_chain_left_aside();

    let OnASnapshot { node, own, .. } = &mut on_a_snapshot;
    assert_eq!(node.expect("getbestblockhash", &json!([])), tip_of(own));
}

/// Its chain is not the best one that it knows: whoever asks reads it there, and not in the log alone.
#[test]
fn derived_a_branch_left_aside_under_a_snapshot_is_warned_of() {
    let mut on_a_snapshot = OnASnapshot::start("fork-under-a-snapshot-warned");
    wait_for_warnings(&mut on_a_snapshot.node, &json!([]));

    on_a_snapshot.see_the_heavier_chain_left_aside();

    let warning = "Warning: A chain of more work leaves ours under the snapshot that this node started from. It is left aside until the history under the snapshot is validated.";
    wait_for_warnings(&mut on_a_snapshot.node, &json!([warning]));
}

/// The history is validated after that: the branch is the best chain, and the node says that it cannot go there rather than stay on
/// another chain than everyone's.
#[test]
fn breaking_the_branch_left_aside_is_out_of_reach_once_the_history_is_validated() {
    let mut on_a_snapshot = OnASnapshot::start("fork-under-a-snapshot-validated");
    on_a_snapshot.see_the_heavier_chain_left_aside();
    let OnASnapshot {
        mut node, mut peer, ..
    } = on_a_snapshot;

    let first_of_the_history = peer.withheld.take().unwrap();
    peer.give_block(first_of_the_history);
    peer.serve_until(SOON, |_| false);

    let log = node.log_once_it_ends(SOON);
    assert!(log.contains("has been fully validated"), "{log}");
    assert!(log.contains("another branch has become the best chain, from the block at height 49: the block at height 102 of this node's own chain is not kept, and cannot be taken back."), "{log}");
}

/// Started again with nobody but a peer of the other branch, the node goes over to it as well.
#[test]
fn inverse_a_node_started_again_in_front_of_the_branch_follows_it() {
    let own = own_chain();
    let heavier = heavier_chain();
    let mut node = node_on("fork-restart", &own);

    let (place, _served) = serve(&heavier, PeerBehaviour::AnswersPings);
    let connect = format!("-connect={place}");
    node.restart(&[connect.as_str(), ANY_AGE, FIRST_CALL_IN_V1]);

    wait_for_tip(&mut node, &tip_of(&heavier));
}

/// The operator refused a block, and every peer has the chain that goes on from it: started again in front of them, the node keeps them,
/// answers what reads the coins, and takes the order back when it is told to.
#[test]
fn breaking_a_node_started_again_before_a_chain_refused_by_order_answers_its_operator() {
    const REFUSED_HEIGHT: u32 = 100;
    let own = chain_of(120, 0);
    let refused = json!(own.tip_at(REFUSED_HEIGHT).block_hash.to_string());
    let mut node = node_on("fork-refused-by-order", &own);
    node.expect("invalidateblock", &json!([refused]));

    let (place, _served) = serve(&own, PeerBehaviour::AnswersPings);
    let connect = format!("-connect={place}");
    node.restart(&[connect.as_str(), ANY_AGE, FIRST_CALL_IN_V1]);

    wait_for_line(&node, "is on a chain that `invalidateblock` refuses");
    assert_eq!(height_of_the_coins(&mut node), REFUSED_HEIGHT - 1);
    assert_eq!(node.expect("getconnectioncount", &json!([])), 1);
    node.expect("reconsiderblock", &json!([refused]));
    wait_for_tip(&mut node, &tip_of(&own));
}

/// The height that `gettxoutsetinfo` tells, once the first download is over.
fn height_of_the_coins(node: &mut Daemon) -> Value {
    let deadline = Instant::now() + SOON;
    loop {
        match node.call("gettxoutsetinfo", &json!(["none"])) {
            Ok(coins) => return coins["height"].clone(),
            Err(refusal) => assert!(Instant::now() < deadline, "{refusal:?}"),
        }
        thread::sleep(POLL);
    }
}

/// `count` headers after `parent`, each with the little work asked on this chain.
fn cheap_headers(parent: &mut Header, count: usize) -> Vec<Header> {
    let mut headers = Vec::with_capacity(count);
    for _ in 0..count {
        let mut header = Header {
            prev_blockhash: parent.block_hash(),
            merkle_root: bitcoin::TxMerkleNode::all_zeros(),
            time: parent.time + 1,
            nonce: 0,
            ..*parent
        };
        while header.validate_pow(header.target()).is_err() {
            header.nonce += 1;
        }
        *parent = header;
        headers.push(header);
    }
    headers
}

fn message_of(headers: &[Header]) -> Vec<u8> {
    let count = bitcoin::VarInt::from(headers.len());
    let mut message = bitcoin::consensus::serialize(&count);
    for header in headers {
        message.extend(bitcoin::consensus::serialize(header));
        // No transaction follows a header.
        message.push(0);
    }
    message
}

/// How long the node takes to answer a ping of `link`.
fn time_of_an_answer(link: &mut PeerLink, nonce: u64) -> Duration {
    let asked_at = Instant::now();
    let deadline = bitcoin2050::clock::Instant::now() + WITHIN;
    link.send(&NetworkMessage::Ping(PingNonce(nonce))).unwrap();
    loop {
        match link.receive_before(deadline).unwrap() {
            Some(PeerMessage::Decoded(NetworkMessage::Pong(PingNonce(answered))))
                if answered == nonce =>
            {
                return asked_at.elapsed();
            }
            Some(_) => {}
            None => panic!("the node answers no more"),
        }
    }
}

/// A peer that has greeted the node listening at `place`, and told it that it has no header yet.
fn known_peer_at(place: SocketAddr) -> ScriptedPeer {
    let mut peer = ScriptedPeer::call(place, &RegtestChain::new());
    let is_asked = |greeted: &ScriptedPeer| greeted.heard.iter().any(|heard| heard == "getheaders");
    assert!(peer.serve_until(WITHIN, is_asked));
    peer
}

/// Hears the node until it asks for headers, and answers nothing.
fn wait_until_asked_for_headers(peer: &mut ScriptedPeer) {
    let deadline = Instant::now() + WITHIN;
    let mut chunk = [0; 4_096];
    loop {
        assert!(Instant::now() < deadline, "the node asks for no header");
        let Ok(read_bytes) = peer.stream.read(&mut chunk) else {
            continue;
        };
        assert_ne!(read_bytes, 0, "the node left");
        let heard = peer.transport.receive_bytes(&chunk[..read_bytes]);
        let is_asked = |event: &TransportEvent| matches!(event, TransportEvent::Message(frame) if frame.command.as_text() == "getheaders");
        if heard.events.iter().any(is_asked) {
            return;
        }
    }
}

/// Full messages without end, of a chain that never has the work asked: the node asks for each, keeps none, and serves the other
/// peers and the operator meanwhile.
#[test]
fn breaking_headers_of_little_work_without_end_are_kept_nowhere() {
    let mut pair = Pair::new("fork-endless", &["-connect=0", OUT_OF_REACH]);
    let place = pair.link.peer_address().socket_address().unwrap();
    let genesis = RegtestChain::new();
    let mut endless = known_peer_at(place);
    let mut last = genesis.blocks[0].header;
    let mut slowest_answer = Duration::ZERO;

    for number in 1..=ENDLESS_MESSAGES {
        let headers = cheap_headers(&mut last, FULL_MESSAGE);
        endless.send_frame(&MessageFrame {
            command: CommandName::from_text("headers").unwrap(),
            payload: message_of(&headers),
        });
        let nonce = u64::try_from(number).unwrap();
        slowest_answer = slowest_answer.max(time_of_an_answer(&mut pair.link, nonce));
        wait_until_asked_for_headers(&mut endless);

        let peers = pair.node.expect("getpeerinfo", &json!([]));
        assert_eq!(peers[1]["presynced_headers"], FULL_MESSAGE * number);
        assert_eq!(tip_count(&mut pair.node), 1);
    }

    println!("the slowest answer to another peer took {slowest_answer:?}");
    assert!(slowest_answer < Duration::from_secs(5));
}

/// The peer gives the same first message again and again: each time the node begins again, and holds no more than once.
#[test]
fn derived_the_first_message_given_again_begins_again() {
    let mut pair = Pair::new("fork-again", &["-connect=0", OUT_OF_REACH]);
    let place = pair.link.peer_address().socket_address().unwrap();
    let genesis = RegtestChain::new();
    let mut insistent = known_peer_at(place);
    let headers = cheap_headers(&mut genesis.blocks[0].header.clone(), FULL_MESSAGE);

    for _ in 0..3 {
        insistent.send_frame(&MessageFrame {
            command: CommandName::from_text("headers").unwrap(),
            payload: message_of(&headers),
        });
        wait_until_asked_for_headers(&mut insistent);
        let peers = pair.node.expect("getpeerinfo", &json!([]));
        assert_eq!(peers[1]["presynced_headers"], FULL_MESSAGE);
    }

    assert_eq!(tip_count(&mut pair.node), 1);
}

fn seconds_now() -> u64 {
    let since_1970 = SystemTime::now().duration_since(UNIX_EPOCH);
    since_1970.unwrap().as_secs()
}

fn give_headers(peer: &mut ScriptedPeer, headers: &[Header]) {
    peer.send_frame(&MessageFrame {
        command: CommandName::from_text("headers").unwrap(),
        payload: message_of(headers),
    });
}

fn counted_headers_of(pair: &mut Pair, peer_place: usize) -> Value {
    let peers = pair.node.expect("getpeerinfo", &json!([]));
    peers[peer_place]["presynced_headers"].clone()
}

/// A block found while its peer gives a long branch is told in a message of its own, which follows nothing that the node was
/// given: it is not the answer awaited, and the branch goes on with that answer.
#[test]
fn breaking_a_block_told_in_the_middle_of_a_branch_does_not_end_it() {
    let mut pair = Pair::new("fork-told", &["-connect=0", OUT_OF_REACH]);
    let place = pair.link.peer_address().socket_address().unwrap();
    let mut teller = known_peer_at(place);
    let mut last = RegtestChain::new().blocks[0].header;
    let first_message = cheap_headers(&mut last, FULL_MESSAGE);
    let second_message = cheap_headers(&mut last, FULL_MESSAGE);
    let new_block = cheap_headers(&mut last, 2).pop().unwrap();

    give_headers(&mut teller, &first_message);
    wait_until_asked_for_headers(&mut teller);
    give_headers(&mut teller, &[new_block]);
    give_headers(&mut teller, &second_message);
    wait_until_asked_for_headers(&mut teller);

    assert_eq!(counted_headers_of(&mut pair, 1), 2 * FULL_MESSAGE);
}

/// The answer never comes: two minutes later, the next block that the peer tells has the node ask again from the start.
#[test]
fn inverse_a_peer_that_never_gave_the_rest_is_asked_again_at_its_next_block() {
    let mut pair = Pair::new("fork-silent", &["-connect=0", OUT_OF_REACH]);
    let place = pair.link.peer_address().socket_address().unwrap();
    let mut silent = known_peer_at(place);
    let mut last = RegtestChain::new().blocks[0].header;
    let first_message = cheap_headers(&mut last, FULL_MESSAGE);
    let new_block = cheap_headers(&mut last, 2).pop().unwrap();
    give_headers(&mut silent, &first_message);
    wait_until_asked_for_headers(&mut silent);

    let much_later = seconds_now() + PAST_AN_UNANSWERED_REQUEST_SECONDS;
    pair.node.expect("setmocktime", &json!([much_later]));
    give_headers(&mut silent, &[new_block]);
    wait_until_asked_for_headers(&mut silent);

    assert_eq!(counted_headers_of(&mut pair, 1), -1);
}
