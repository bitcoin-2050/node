//! A node of the main network connected to nobody, or whose peers are all absent, which is given blocks: it judges each at once, as it would at the
//! tip, and still takes the chain of a peer that comes later.

#![allow(
    clippy::unwrap_used,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use std::thread;
use std::time::{Duration, Instant};

use daemon::{Daemon, Network, local_ports::unused_local_port};
use serde_json::{Value, json};

/// The first two blocks after the genesis block of the main network.
const BLOCK_1: &str = "010000006fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000982051fd1e4ba744bbbe680e1fee14677ba1a3c3540bf7b1cdb606e857233e0e61bc6649ffff001d01e362990101000000010000000000000000000000000000000000000000000000000000000000000000ffffffff0704ffff001d0104ffffffff0100f2052a0100000043410496b538e853519c726a2c91e61ec11600ae1390813a627c66fb8be7947be63c52da7589379515d4e0a604f8141781e62294721166bf621e73a82cbf2342c858eeac00000000";
const BLOCK_1_HASH: &str = "00000000839a8e6886ab5951d76f411475428afc90947ee320161bbf18eb6048";
const BLOCK_2: &str = "010000004860eb18bf1b1620e37e9490fc8a427514416fd75159ab86688e9a8300000000d5fdcc541e25de1c7a5addedf24858b8bb665c9f36ef744ee42c316022c90f9bb0bc6649ffff001d08d2bd610101000000010000000000000000000000000000000000000000000000000000000000000000ffffffff0704ffff001d010bffffffff0100f2052a010000004341047211a824f55b505228e4c3d5194c1fcfaa15a456abdf37f9b9d97a4040afc073dee6c89064984f03385237d92167c13e236446b417ab79a0fcae412ae3316b77ac00000000";

/// Far less than the node waits for a peer in any other case.
const AT_ONCE: Duration = Duration::from_secs(10);
const WITHIN: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(50);
/// Far more than two nodes of this computer need to give each other a block.
const LONG_ENOUGH_FOR_A_BLOCK: Duration = Duration::from_secs(5);
/// The operator takes a chain of any work from the peers.
const ANY_WORK: &str = "-minimumchainwork=0";
/// What the log says of a node that goes on without a peer.
const ON_ITS_OWN: &str = "on its own";

fn lone_node(name: &str) -> Daemon {
    Daemon::start_on(Network::Mainnet, name)
}

fn submit(node: &mut Daemon, block: &str) -> Value {
    node.expect("submitblock", &json!([block]))
}

fn height_of(node: &mut Daemon) -> Value {
    node.expect("getblockcount", &json!([]))
}

fn wait_for_height(node: &mut Daemon, height: u32) {
    let started = Instant::now();
    while height_of(node) != json!(height) {
        assert!(started.elapsed() < WITHIN, "height {height} never came");
        thread::sleep(POLL);
    }
}

#[test]
fn passing_a_block_given_to_a_node_without_a_peer_is_judged_at_once() {
    let mut node = lone_node("lone-given");
    let started = Instant::now();

    assert_eq!(submit(&mut node, BLOCK_1), Value::Null);
    assert_eq!(submit(&mut node, BLOCK_2), Value::Null);

    assert!(started.elapsed() < AT_ONCE);
    assert_eq!(height_of(&mut node), json!(2));
}

#[test]
fn breaking_a_block_that_does_not_connect_is_refused_at_once() {
    let mut node = lone_node("lone-refused");
    let started = Instant::now();

    assert_eq!(submit(&mut node, BLOCK_2), json!("prev-blk-not-found"));

    assert!(started.elapsed() < AT_ONCE);
    assert_eq!(height_of(&mut node), json!(0));
}

/// It waits for a peer: starting without one would have it take the whole chain the slow way.
/// It has told nobody of a block: who waits for what it told waits for nothing.
#[test]
fn derived_a_node_that_waits_for_a_peer_owes_nothing_to_those_it_tells() {
    let mut node = lone_node("lone-quiet");
    let answer = node.expect("syncwithvalidationinterfacequeue", &json!([]));
    assert_eq!(answer, Value::Null);
}

#[test]
fn neutral_a_node_given_nothing_waits_for_a_peer() {
    let mut node = lone_node("lone-waiting");

    assert_eq!(height_of(&mut node), json!(0));

    assert!(!node.log().contains(ON_ITS_OWN));
}

/// A node of the main network with two blocks, that others may call, and its address.
fn node_two_blocks_ahead(name: &str) -> (Daemon, String) {
    let address = format!("127.0.0.1:{}", unused_local_port());
    let bind = format!("-bind={address}");
    let arguments = ["-connect=0", ANY_WORK, "-listen=1", bind.as_str()];
    let mut ahead = Daemon::start_on_with(Network::Mainnet, name, &arguments);
    submit(&mut ahead, BLOCK_1);
    submit(&mut ahead, BLOCK_2);
    (ahead, address)
}

/// Work on an old block is worth nothing: on the main network it is refused as long as the node has nobody to tell it of the last one, then as long as it
/// takes the chain of its peers.
#[test]
fn breaking_the_main_network_gives_no_work_without_a_peer_nor_during_the_first_sync() {
    let rules = json!([{"rules": ["segwit"]}]);
    let (_ahead, address) = node_two_blocks_ahead("lone-no-work-ahead");
    let mut node =
        Daemon::start_on_with(Network::Mainnet, "lone-no-work", &["-connect=0", ANY_WORK]);
    let nobody = "Bitcoin 2050 is not connected!";
    node.assert_refused("getblocktemplate", &rules, -9, nobody);
    submit(&mut node, BLOCK_1);
    node.assert_refused("getblocktemplate", &rules, -9, nobody);

    node.expect("addnode", &json!([address, "onetry"]));
    wait_for_height(&mut node, 2);

    let first_sync = "Bitcoin 2050 is in initial sync and waiting for blocks...";
    node.assert_refused("getblocktemplate", &rules, -10, first_sync);
}

/// Both operators say that a short chain is enough.
#[test]
fn inverse_a_peer_added_later_gives_its_blocks() {
    let (_ahead, address) = node_two_blocks_ahead("lone-ahead");
    let arguments = ["-connect=0", ANY_WORK];
    let mut behind = Daemon::start_on_with(Network::Mainnet, "lone-behind", &arguments);
    submit(&mut behind, BLOCK_1);

    behind.expect("addnode", &json!([address, "onetry"]));

    wait_for_height(&mut behind, 2);
}

/// What its operator gives a node says nothing of what others may give it.
#[test]
fn neutral_a_chain_of_too_little_work_is_still_not_taken_from_a_peer() {
    let (_ahead, address) = node_two_blocks_ahead("lone-short-ahead");
    let mut behind = lone_node("lone-short-behind");
    submit(&mut behind, BLOCK_1);

    behind.expect("addnode", &json!([address, "onetry"]));

    thread::sleep(LONG_ENOUGH_FOR_A_BLOCK);
    assert_eq!(height_of(&mut behind), json!(1));
}

#[test]
fn derived_a_node_that_starts_again_keeps_the_blocks_it_was_given() {
    let mut node = lone_node("lone-restarted");
    submit(&mut node, BLOCK_1);

    node.restart(&["-connect=0"]);

    assert_eq!(
        node.expect("getbestblockhash", &json!([])),
        json!(BLOCK_1_HASH)
    );
    assert_eq!(submit(&mut node, BLOCK_2), Value::Null);
}

/// Somebody calls it, who has no more than it has and stays: that is no peer to wait for.
#[test]
fn derived_a_block_is_judged_at_once_though_somebody_calls_the_node() {
    let address = format!("127.0.0.1:{}", unused_local_port());
    let bind = format!("-bind={address}");
    let arguments = ["-connect=0", "-listen=1", bind.as_str()];
    let mut node = Daemon::start_on_with(Network::Mainnet, "lone-called", &arguments);
    let connect = format!("-connect={address}");
    let calls = [connect.as_str(), ANY_WORK];
    let _caller = Daemon::start_on_with(Network::Mainnet, "lone-caller", &calls);
    let started = Instant::now();
    while node.greeted_peers().is_empty() {
        assert!(started.elapsed() < WITHIN, "nobody called");
        thread::sleep(POLL);
    }
    let called_at = Instant::now();

    assert_eq!(submit(&mut node, BLOCK_1), Value::Null);

    assert!(called_at.elapsed() < AT_ONCE);
    assert_eq!(height_of(&mut node), json!(1));
}

/// Where a peer is awaited, and does not answer.
fn absent_peer() -> String {
    format!("-connect=127.0.0.1:{}", unused_local_port())
}

/// Its line is down as it starts again, and a miner finds a block: nobody who is absent has a word to say on it.
#[test]
fn passing_a_block_is_judged_at_once_while_the_peers_are_absent() {
    let peer = absent_peer();
    let arguments = [peer.as_str()];
    let mut node = Daemon::start_on_with(Network::Mainnet, "absent-given", &arguments);
    let started = Instant::now();

    assert_eq!(submit(&mut node, BLOCK_1), Value::Null);
    assert_eq!(submit(&mut node, BLOCK_2), Value::Null);

    assert!(started.elapsed() < AT_ONCE);
    assert_eq!(height_of(&mut node), json!(2));
}

/// Its peers may be about to give the block under it: they are awaited a little, and no longer.
#[test]
fn breaking_a_block_on_an_unknown_one_is_refused_soon_while_the_peers_are_absent() {
    let peer = absent_peer();
    let arguments = [peer.as_str()];
    let mut node = Daemon::start_on_with(Network::Mainnet, "absent-refused", &arguments);
    let started = Instant::now();

    assert_eq!(submit(&mut node, BLOCK_2), json!("prev-blk-not-found"));

    assert!(started.elapsed() < WITHIN);
    assert_eq!(height_of(&mut node), json!(0));
}

#[test]
fn neutral_a_node_given_nothing_goes_on_waiting_for_its_absent_peers() {
    let peer = absent_peer();
    let arguments = [peer.as_str()];
    let mut node = Daemon::start_on_with(Network::Mainnet, "absent-waiting", &arguments);

    thread::sleep(LONG_ENOUGH_FOR_A_BLOCK);

    assert_eq!(height_of(&mut node), json!(0));
    assert!(!node.log().contains(ON_ITS_OWN));
}

/// It went on without its peer, which comes back with a longer chain.
#[test]
fn inverse_an_absent_peer_that_comes_back_gives_its_blocks() {
    let address = format!("127.0.0.1:{}", unused_local_port());
    let peer = format!("-connect={address}");
    let mut behind = Daemon::start_on_with(
        Network::Mainnet,
        "absent-behind",
        &[peer.as_str(), ANY_WORK],
    );
    submit(&mut behind, BLOCK_1);

    // It has both blocks before it can be reached: a node in its first sync announces none.
    let (mut ahead, _elsewhere) = node_two_blocks_ahead("absent-ahead");
    let bind = format!("-bind={address}");
    ahead.restart(&["-connect=0", ANY_WORK, "-listen=1", bind.as_str()]);

    wait_for_height(&mut behind, 2);
}

/// A chain made for tests has nobody else to follow: a peer that was named and does not answer is not awaited for ever.
#[test]
fn derived_a_chain_for_tests_gives_work_though_the_named_peer_is_absent() {
    let peer = absent_peer();
    let arguments = [peer.as_str()];
    let mut node = Daemon::start_on_with(Network::Regtest, "absent-regtest", &arguments);
    let asked = json!([{"rules": ["segwit"]}]);

    let started = Instant::now();
    let mut template = node.call("getblocktemplate", &asked);
    while template.is_err() && started.elapsed() < WITHIN {
        thread::sleep(POLL);
        template = node.call("getblocktemplate", &asked);
    }

    assert_eq!(template.unwrap()["height"], json!(1));
}
