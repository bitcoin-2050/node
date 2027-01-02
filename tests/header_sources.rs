//! Of whom a node asks its headers: far from the present, of one peer at a time.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
mod support;

use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bitcoin::hex::DisplayHex;
use bitcoin2050_p2p::message::{
    InventoryEntry, InventoryKind, InventoryList, NetworkMessage, PingNonce,
};
use bitcoin2050_primitives::{BlockHeader, ByteReader, Hash256};
use daemon::{Daemon, local_ports::unused_local_port};
use serde_json::{Value, json};
use support::RegtestChain;
use support::rpc_client;
use support::running_node::listener;
use support::scripted_peer::{ScriptedPeer, ToldHeight};

const WITHIN: Duration = Duration::from_secs(60);
const FOREIGN_ADDRESS: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
/// The clock goes on by more than a peer may stay silent for.
const NEVER_SILENT: &str = "-peertimeout=999999999";
/// How long a peer behind has to catch up, then to answer.
const CATCH_UP_SECONDS: u64 = 20 * 60;
const ANSWER_SECONDS: u64 = 2 * 60;
/// How long the peer asked alone may take, from a chain that stopped in 2011: fifteen minutes, and a millisecond for each block
/// since.
const FIRST_SOURCE_SECONDS: u64 = 30 * 60;

fn seconds_now() -> u64 {
    let since_1970 = SystemTime::now().duration_since(UNIX_EPOCH);
    since_1970.unwrap().as_secs()
}

/// A node that peers call, its clock in the hand of the test.
struct Scene {
    daemon: Daemon,
    address: SocketAddr,
    clock_seconds: u64,
}

impl Scene {
    fn start(name: &str, more_options: &[&str]) -> Scene {
        let port = unused_local_port();
        let bind = format!("-bind=127.0.0.1:{port}");
        let mut options = vec!["-connect=0", "-listen=1", &bind, NEVER_SILENT, "-debug=net"];
        options.extend(more_options);
        let daemon = Daemon::start_with(name, &options);
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let clock_seconds = seconds_now();
        let mut scene = Scene {
            daemon,
            address,
            clock_seconds,
        };
        scene.wait_for_seconds(0);
        scene
    }

    /// The clock of the node goes on by `seconds`, at once.
    fn wait_for_seconds(&mut self, seconds: u64) {
        self.clock_seconds += seconds;
        self.daemon
            .expect("setmocktime", &json!([self.clock_seconds]));
    }

    /// A peer that calls the node.
    fn caller(&self, told_height: ToldHeight) -> ScriptedPeer {
        let mut peer = ScriptedPeer::call_telling(self.address, &RegtestChain::new(), told_height);
        settle(&mut peer);
        peer
    }

    /// Three of them, which do not say how long their chain is.
    fn three_callers(&self) -> [ScriptedPeer; 3] {
        [(); 3].map(|()| self.caller(ToldHeight::Unknown))
    }

    /// A peer that the node calls, and that does not say how long its chain is.
    fn called(&mut self, connection_type: &str) -> ScriptedPeer {
        let (listener, address) = listener();
        let target = json!([address.to_string(), connection_type, false]);
        self.daemon.expect("addconnection", &target);
        let mut peer = ScriptedPeer::accept(&listener, &RegtestChain::new());
        peer.told_height = ToldHeight::Unknown;
        settle(&mut peer);
        peer
    }

    fn mine(&mut self) -> BlockHeader {
        let mined = self
            .daemon
            .expect("generatetoaddress", &json!([1, FOREIGN_ADDRESS]));
        let text = self
            .daemon
            .expect("getblockheader", &json!([mined[0], false]));
        let bytes: Vec<u8> = bitcoin::hex::FromHex::from_hex(text.as_str().unwrap()).unwrap();
        BlockHeader::decode(&mut ByteReader::new(&bytes)).unwrap()
    }
}

fn answers_heard(peer: &ScriptedPeer) -> usize {
    peer.heard.iter().filter(|heard| *heard == "pong").count()
}

/// The node and `peer` have read all that each sent the other before, and the node is done with it.
///
/// The `ping` of the node is answered first: the loop takes this answer after the introduction of the peer, and the pongs below come
/// after both. One before it would say nothing of the headers that the node asks for once it knows the peer.
fn settle(peer: &mut ScriptedPeer) {
    assert!(peer.serve_until(WITHIN, |peer| {
        let has_heard = |command| peer.heard.iter().any(|heard| heard == command);
        has_heard("verack") && has_heard("ping")
    }));
    for _ in 0..2 {
        let answers_before = answers_heard(peer);
        peer.send(&NetworkMessage::Ping(PingNonce(2_050)));
        assert!(peer.serve_until(WITHIN, |peer| answers_heard(peer) > answers_before));
    }
}

fn announce(peers: &mut [ScriptedPeer], byte: u8) {
    let entry = InventoryEntry {
        kind: InventoryKind::BLOCK,
        hash: Hash256::from_bytes([byte; 32]),
    };
    for peer in &mut *peers {
        let named = InventoryList::new(vec![entry]).unwrap();
        peer.send(&NetworkMessage::Inventory(named));
        settle(peer);
    }
}

fn requests_of(peers: &[ScriptedPeer]) -> Vec<usize> {
    let counts = peers.iter().map(|peer| peer.asked_headers_from.len());
    counts.collect()
}

/// The first one is asked alone; then one more for each block that they announce, however many announce it.
#[test]
fn passing_far_from_the_present_one_peer_is_asked_and_one_more_at_each_new_block() {
    let scene = Scene::start("headers-of-one", &[]);
    let mut peers = scene.three_callers();
    assert_eq!(requests_of(&peers), [1, 0, 0]);

    announce(&mut peers, 1);
    assert_eq!(requests_of(&peers), [2, 1, 0]);

    announce(&mut peers, 2);
    assert_eq!(requests_of(&peers), [3, 1, 1]);
}

/// The peer asked alone takes too long, and the node has called another: it leaves the first for it.
#[test]
fn breaking_a_peer_asked_alone_that_gives_nothing_is_left_for_another() {
    let mut scene = Scene::start("headers-late", &[]);
    let mut slow = scene.caller(ToldHeight::Unknown);
    let mut other = scene.called("outbound-full-relay");
    assert_eq!(
        (
            slow.asked_headers_from.len(),
            other.asked_headers_from.len()
        ),
        (1, 0)
    );

    scene.wait_for_seconds(FIRST_SOURCE_SECONDS);

    assert!(slow.serve_until(WITHIN, |peer| peer.is_closed));
    assert!(other.serve_until(WITHIN, |peer| !peer.asked_headers_from.is_empty()));
    let line = "Timeout downloading headers, disconnecting peer=0";
    assert!(scene.daemon.log().contains(line));
    assert_eq!(scene.daemon.expect("listbanned", &json!([])), json!([]));
}

/// One that the operator never bans stays, and gives its turn.
#[test]
fn neutral_a_late_peer_that_is_never_banned_stays_and_another_is_asked() {
    let mut scene = Scene::start("headers-late-trusted", &["-whitelist=noban@127.0.0.1"]);
    let mut slow = scene.caller(ToldHeight::Unknown);
    let mut other = scene.called("outbound-full-relay");

    scene.wait_for_seconds(FIRST_SOURCE_SECONDS);

    assert!(other.serve_until(WITHIN, |peer| !peer.asked_headers_from.is_empty()));
    settle(&mut slow);
    assert!(!slow.is_closed);
    assert_eq!(slow.asked_headers_from.len(), 1);
}

/// A chain that reaches today: each peer is asked as soon as it is there.
#[test]
fn inverse_near_the_present_every_peer_is_asked() {
    let mut scene = Scene::start("headers-of-all", &[]);
    scene.mine();

    let peers = scene.three_callers();

    assert_eq!(requests_of(&peers), [1, 1, 1]);
}

/// The first one has answered, and has nothing: the next is asked in its turn, since it says how long its chain is. It would tell
/// of a better chain that the first one hides.
#[test]
fn derived_once_the_first_has_answered_the_next_is_asked() {
    let scene = Scene::start("headers-in-turn", &[]);

    let mut peers = [(); 3].map(|()| scene.caller(ToldHeight::OfItsChain));
    peers.iter_mut().for_each(settle);

    assert_eq!(requests_of(&peers), [1, 1, 1]);
}

/// The node knows a header whose block has not come: the headers are asked from the one before it, on its chain or beyond it, as
/// they are from the one before the tip when it knows none.
#[test]
fn passing_the_first_request_starts_before_the_header_of_most_work() {
    const BLOCKS_GIVEN: u32 = 2;
    let mut chain = RegtestChain::new();
    chain.mine_empty_blocks(BLOCKS_GIVEN + 2);
    let blocks = chain.block_bytes().into_iter();
    let texts: Vec<String> = blocks.map(|block| block.to_lower_hex_string()).collect();
    let mut scene = Scene::start("headers-from-the-best", &[]);
    for block in &texts[1..=BLOCKS_GIVEN as usize] {
        scene.daemon.expect("submitblock", &json!([block]));
    }
    let hash_at = |height| chain.tip_at(height).block_hash;

    let without_a_header_ahead = scene.caller(ToldHeight::OfItsChain);
    scene.daemon.expect("submitheader", &json!([texts[3]]));
    let one_ahead = scene.caller(ToldHeight::OfItsChain);
    scene.daemon.expect("submitheader", &json!([texts[4]]));
    let two_ahead = scene.caller(ToldHeight::OfItsChain);

    assert_eq!(without_a_header_ahead.asked_headers_from, [hash_at(1)]);
    assert_eq!(one_ahead.asked_headers_from, [hash_at(2)]);
    assert_eq!(two_ahead.asked_headers_from, [hash_at(3)]);
}

/// The header of most work is on a branch whose blocks nobody gave: the one before it is off the chain of the node, as high as its
/// tip, then above it. A branch with as much work as the chain changes nothing.
#[test]
fn inverse_the_header_of_most_work_may_be_on_a_branch() {
    const SHARED_HEIGHT: u32 = 2;
    /// The first block of the network is one of them.
    const SHARED_BLOCKS: usize = 3;
    const TIP_HEIGHT: u32 = SHARED_HEIGHT + 1;
    const TIME_OF_THE_BRANCH_SECONDS: u32 = 1_700_000_000;
    let mut chain = RegtestChain::new();
    chain.mine_empty_blocks(TIP_HEIGHT);
    let mut branch = chain.first_blocks(SHARED_BLOCKS);
    for step in 0..3 {
        branch.mine_at_time(TIME_OF_THE_BRANCH_SECONDS + step);
    }
    let texts_of = |given: &RegtestChain| -> Vec<String> {
        let blocks = given.block_bytes().into_iter();
        blocks.map(|block| block.to_lower_hex_string()).collect()
    };
    let headers_of_the_branch = texts_of(&branch);
    let mut scene = Scene::start("headers-from-a-branch", &[]);
    for block in &texts_of(&chain)[1..] {
        scene.daemon.expect("submitblock", &json!([block]));
    }
    let on_the_branch = |height| branch.tip_at(height).block_hash;

    scene
        .daemon
        .expect("submitheader", &json!([headers_of_the_branch[3]]));
    let as_much_work = scene.caller(ToldHeight::OfItsChain);
    scene
        .daemon
        .expect("submitheader", &json!([headers_of_the_branch[4]]));
    let one_above = scene.caller(ToldHeight::OfItsChain);
    scene
        .daemon
        .expect("submitheader", &json!([headers_of_the_branch[5]]));
    let two_above = scene.caller(ToldHeight::OfItsChain);

    let below_the_tip = chain.tip_at(SHARED_HEIGHT).block_hash;
    assert_eq!(as_much_work.asked_headers_from, [below_the_tip]);
    assert_eq!(one_above.asked_headers_from, [on_the_branch(3)]);
    assert_eq!(two_above.asked_headers_from, [on_the_branch(4)]);
}

/// A peer always one block behind reaches each time the block that the node had when it began to count: its time begins again
/// from the block that the node has then, and it stays. The one that stops there is left.
#[test]
fn derived_a_peer_that_catches_up_with_the_block_it_was_measured_by_stays() {
    let mut scene = Scene::start("headers-behind", &[]);
    let mut measured_by = scene.mine();
    let mut behind = scene.called("outbound-full-relay");
    let mut given = scene.mine();

    for _ in 0..3 {
        let latest = scene.mine();
        settle(&mut behind);
        let requests_before = behind.asked_headers_from.len();
        scene.wait_for_seconds(CATCH_UP_SECONDS + 1);
        assert!(
            behind.serve_until(WITHIN, |peer| peer.asked_headers_from.len()
                > requests_before)
        );
        assert_eq!(
            behind.asked_headers_from.last(),
            Some(&measured_by.previous_block_hash)
        );
        behind.send_headers(vec![given]);
        settle(&mut behind);
        (measured_by, given) = (latest, latest);
    }

    scene.wait_for_seconds(CATCH_UP_SECONDS + 1);
    settle(&mut behind);
    scene.wait_for_seconds(ANSWER_SECONDS + 1);
    assert!(behind.serve_until(WITHIN, |peer| peer.is_closed));
    let peers = scene.daemon.expect("getpeerinfo", &json!([]));
    assert_eq!(peers, Value::Array(Vec::new()));
}

/// The twenty minutes end with the second that follows them, wherever in its second the peer connected.
#[test]
fn derived_the_time_to_catch_up_ends_at_the_second_after_it() {
    let mut scene = Scene::start("headers-second", &[]);
    scene.mine();
    std::thread::sleep(Duration::from_millis(1_300));
    let mut behind = scene.called("outbound-full-relay");
    let requests_before = behind.asked_headers_from.len();

    scene.wait_for_seconds(CATCH_UP_SECONDS);
    settle(&mut behind);
    assert_eq!(behind.asked_headers_from.len(), requests_before);

    scene.wait_for_seconds(1);
    assert!(
        behind.serve_until(WITHIN, |peer| peer.asked_headers_from.len()
            > requests_before)
    );
}
