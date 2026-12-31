//! The peers that the operator names. With `-connect`, the node calls each of them, however many, and none other. With
//! `-addnode`, it calls eight of them at a time, beside those it has.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;
#[path = "support/telling_node.rs"]
mod telling_node;

use std::collections::BTreeSet;
use std::thread;
use std::time::{Duration, Instant};

use bitcoin2050::chain::ChainName;
use daemon::Daemon;
use daemon::local_ports::unused_local_port;
use serde_json::json;
use telling_node::TellingNode;

/// Far more than a loaded machine needs.
const WITHIN: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(50);
/// More than the eight peers that a node picks by itself.
const NAMED_COUNT: usize = 12;
/// The nodes added that are peers at a time.
const ADDED_AT_A_TIME: usize = 8;
/// How long a node is watched for a call it must not make: it looks at the nodes added every two seconds.
const WATCHED_FOR: Duration = Duration::from_secs(5);

/// A node, and those that its operator named.
struct Scene {
    daemon: Daemon,
    named: Vec<TellingNode>,
}

impl Scene {
    fn start(name: &str, more_options: &[&str]) -> Scene {
        let named: Vec<TellingNode> = (0..NAMED_COUNT)
            .map(|_| TellingNode::serving(ChainName::Regtest))
            .collect();
        let connects: Vec<String> = named
            .iter()
            .map(|node| format!("-connect={}", node.address))
            .collect();
        let mut options: Vec<&str> = connects.iter().map(String::as_str).collect();
        options.extend(more_options);
        Scene {
            daemon: Daemon::start_with(name, &options),
            named,
        }
    }

    fn named_addresses(&self) -> BTreeSet<String> {
        let addresses = self.named.iter().map(|node| node.address.to_string());
        addresses.collect()
    }

    fn peers(&mut self) -> BTreeSet<String> {
        let peers = self.daemon.expect("getpeerinfo", &json!([]));
        let peers = peers.as_array().unwrap().iter();
        peers
            .map(|peer| peer["addr"].as_str().unwrap().to_owned())
            .collect()
    }

    fn wait_for(&mut self, expected: &BTreeSet<String>) {
        let started = Instant::now();
        loop {
            let held = self.peers();
            if held == *expected {
                return;
            }
            let count = held.len();
            assert!(started.elapsed() < WITHIN, "{count} peers: {held:?}");
            thread::sleep(POLL);
        }
    }
}

#[test]
fn passing_each_peer_named_is_called_however_many() {
    let mut scene = Scene::start("named-each", &[]);

    let named = scene.named_addresses();
    scene.wait_for(&named);
}

/// One that leaves is called again, and its place goes to nobody else.
#[test]
fn inverse_a_peer_named_that_leaves_is_called_again() {
    let mut scene = Scene::start("named-again", &[]);
    let named = scene.named_addresses();
    scene.wait_for(&named);
    let leaving = scene.named[NAMED_COUNT - 1].address.to_string();
    let _first_version = scene.named[NAMED_COUNT - 1].next_version();

    scene.daemon.expect("disconnectnode", &json!([leaving]));

    let _second_version = scene.named[NAMED_COUNT - 1].next_version();
    scene.wait_for(&named);
}

/// Some do not answer: the others are called all the same.
#[test]
fn breaking_a_peer_named_that_does_not_answer_holds_no_other_back() {
    let away: Vec<String> = (0..NAMED_COUNT)
        .map(|_| format!("-connect=127.0.0.1:{}", unused_local_port()))
        .collect();
    let away: Vec<&str> = away.iter().map(String::as_str).collect();
    let mut scene = Scene::start("named-away", &away);

    let named = scene.named_addresses();
    scene.wait_for(&named);
}

/// The connections allowed count those of others, and the peers that the node picks: not those that its operator names.
#[test]
fn neutral_the_connections_allowed_leave_the_peers_named_alone() {
    let mut scene = Scene::start("named-allowed", &["-maxconnections=3"]);

    let named = scene.named_addresses();
    scene.wait_for(&named);
}

/// A node added comes beside them, and takes the place of none.
#[test]
fn derived_a_node_added_takes_the_place_of_no_peer_named() {
    let added = TellingNode::serving(ChainName::Regtest);
    let add = format!("-addnode={}", added.address);
    let mut scene = Scene::start("named-and-added", &[&add]);

    let mut expected = scene.named_addresses();
    expected.insert(added.address.to_string());
    scene.wait_for(&expected);
}

/// `count` nodes that wait for a call.
fn nodes(count: usize) -> Vec<TellingNode> {
    (0..count)
        .map(|_| TellingNode::serving(ChainName::Regtest))
        .collect()
}

/// A node that picks no peer, told to add `added`, in this order.
fn node_that_adds(name: &str, added: &[String]) -> Scene {
    let options: Vec<String> = added
        .iter()
        .map(|address| format!("-addnode={address}"))
        .collect();
    let mut options: Vec<&str> = options.iter().map(String::as_str).collect();
    options.push("-connect=0");
    Scene {
        daemon: Daemon::start_with(name, &options),
        named: Vec::new(),
    }
}

fn addresses_of(nodes: &[TellingNode]) -> Vec<String> {
    let addresses = nodes.iter().map(|node| node.address.to_string());
    addresses.collect()
}

/// The first eight, in the order they were given; the others wait.
#[test]
fn breaking_no_more_than_eight_nodes_added_are_peers_at_a_time() {
    let added = nodes(ADDED_AT_A_TIME + 2);
    let addresses = addresses_of(&added);
    let mut scene = node_that_adds("added-eight", &addresses);
    let first: BTreeSet<String> = addresses[..ADDED_AT_A_TIME].iter().cloned().collect();
    scene.wait_for(&first);

    thread::sleep(WATCHED_FOR);

    assert_eq!(scene.peers(), first);
}

/// A node taken out of the list and sent away leaves its place: one that waited has it.
#[test]
fn inverse_a_place_left_goes_to_a_node_that_waits() {
    let added = nodes(ADDED_AT_A_TIME + 1);
    let addresses = addresses_of(&added);
    let mut scene = node_that_adds("added-place", &addresses);
    let mut expected: BTreeSet<String> = addresses[..ADDED_AT_A_TIME].iter().cloned().collect();
    scene.wait_for(&expected);

    let leaving = &addresses[0];
    scene.daemon.expect("addnode", &json!([leaving, "remove"]));
    scene.daemon.expect("disconnectnode", &json!([leaving]));

    expected.remove(leaving);
    expected.insert(addresses[ADDED_AT_A_TIME].clone());
    scene.wait_for(&expected);
}

/// Those that do not answer hold no place: the eight that do are called at once, though they come after.
#[test]
fn passing_the_nodes_added_that_answer_are_all_called() {
    let answering = nodes(ADDED_AT_A_TIME);
    let mut addresses: Vec<String> = (0..ADDED_AT_A_TIME)
        .map(|_| format!("127.0.0.1:{}", unused_local_port()))
        .collect();
    addresses.extend(addresses_of(&answering));
    let mut scene = node_that_adds("added-away", &addresses);

    let expected: BTreeSet<String> = addresses_of(&answering).into_iter().collect();
    scene.wait_for(&expected);
}

/// The command adds as the option does; one try needs no place.
#[test]
fn derived_the_command_waits_as_the_option_does_and_one_try_does_not() {
    let added = nodes(ADDED_AT_A_TIME);
    let mut scene = node_that_adds("added-command", &addresses_of(&added));
    let mut expected: BTreeSet<String> = addresses_of(&added).into_iter().collect();
    scene.wait_for(&expected);
    let [waiting, tried] = [0, 1].map(|_| TellingNode::serving(ChainName::Regtest));

    let waiting_address = waiting.address.to_string();
    scene
        .daemon
        .expect("addnode", &json!([waiting_address, "add"]));
    let tried_address = tried.address.to_string();
    scene
        .daemon
        .expect("addnode", &json!([tried_address, "onetry"]));

    expected.insert(tried_address);
    scene.wait_for(&expected);
    thread::sleep(WATCHED_FOR);
    assert_eq!(scene.peers(), expected);
    let shown = scene
        .daemon
        .expect("getaddednodeinfo", &json!([waiting_address]));
    assert_eq!(shown[0]["connected"], json!(false));
}
