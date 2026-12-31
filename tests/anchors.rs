//! The two peers for blocks alone, kept in `anchors.dat` when the node stops and called first when it starts again: whoever has it
//! start anew does not get to choose all its peers.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/fake_proxy.rs"]
mod fake_proxy;
#[path = "support/rpc_client.rs"]
mod rpc_client;
#[path = "support/telling_node.rs"]
mod telling_node;

use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

use bitcoin2050::chain::ChainName;
use daemon::Daemon;
use fake_proxy::FakeProxy;
use serde_json::{Value, json};
use telling_node::TellingNode;

/// Far more than a loaded machine needs.
const WITHIN: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(50);
/// Two nodes of the Internet, and one that shares the group of the first.
const FIRST: &str = "11.1.0.1:18444";
const SECOND: &str = "12.1.0.1:18444";
const OF_THE_GROUP_OF_THE_FIRST: &str = "11.1.0.9:18444";
const BLOCKS_ALONE: &str = "block-relay-only";
const FULL_RELAY: &str = "outbound-full-relay";
const CALLED: &str = "Trying to make an anchor connection to ";

/// A node that knows nobody, the others behind its proxy.
struct Scene {
    daemon: Daemon,
    proxy_option: String,
    _peer: TellingNode,
}

impl Scene {
    fn start(name: &str) -> Scene {
        let peer = TellingNode::serving(ChainName::Regtest);
        let routes = [FIRST, SECOND, OF_THE_GROUP_OF_THE_FIRST].map(|host| (host, peer.address));
        let proxy = FakeProxy::leading_to(&routes);
        let proxy_option = format!("-proxy={}", proxy.address);
        let daemon = Daemon::start_with(name, &[&proxy_option, "-dnsseed=0"]);
        Scene {
            daemon,
            proxy_option,
            _peer: peer,
        }
    }

    fn call(&mut self, address: &str, purpose: &str) {
        let target = json!([address, purpose, false]);
        self.daemon.expect("addconnection", &target);
        // An address given by hand is in no book: what it offers is known from its own version alone.
        self.wait_until(address, |peer| peer["version"] != 0);
    }

    fn peers(&mut self) -> Vec<Value> {
        let peers = self.daemon.expect("getpeerinfo", &json!([]));
        peers.as_array().unwrap().clone()
    }

    fn wait_for(&mut self, address: &str) {
        self.wait_until(address, |_| true);
    }

    fn wait_until(&mut self, address: &str, is_ready: impl Fn(&Value) -> bool) {
        let started = Instant::now();
        while !self
            .peers()
            .iter()
            .any(|peer| peer["addr"] == address && is_ready(peer))
        {
            assert!(started.elapsed() < WITHIN, "{address} never came");
            thread::sleep(POLL);
        }
    }

    fn start_again(&mut self) {
        let proxy_option = self.proxy_option.clone();
        self.daemon.restart(&[&proxy_option, "-dnsseed=0"]);
    }

    fn anchors_file(&self) -> PathBuf {
        self.daemon.directory.join("regtest/anchors.dat")
    }

    /// The addresses called as anchors since the node first started, in order.
    fn called_as_anchors(&self) -> Vec<String> {
        let log = self.daemon.log();
        let lines = log.lines();
        lines
            .filter_map(|line| line.split_once(CALLED))
            .map(|(_, address)| address.to_owned())
            .collect()
    }
}

#[test]
fn passing_the_peers_for_blocks_alone_are_called_again_after_a_stop() {
    let mut scene = Scene::start("anchors-again");
    scene.call(FIRST, BLOCKS_ALONE);
    scene.call(SECOND, BLOCKS_ALONE);

    scene.start_again();

    scene.wait_for(FIRST);
    scene.wait_for(SECOND);
    for peer in scene.peers() {
        assert_eq!(peer["connection_type"], BLOCKS_ALONE, "{peer}");
    }
    assert!(!scene.anchors_file().exists(), "it serves once");
}

/// A peer for transactions is easier to find from outside: it is no anchor.
#[test]
fn neutral_the_other_peers_are_not_anchors() {
    let mut scene = Scene::start("anchors-others");
    scene.call(FIRST, FULL_RELAY);

    scene.start_again();

    assert_eq!(scene.called_as_anchors(), Vec::<String>::new());
    let told = "0 block-relay-only anchors will be tried for connections.";
    assert_eq!(scene.daemon.log().matches(told).count(), 2);
}

/// Whoever makes the node fail does not keep it with the same peers.
#[test]
fn breaking_after_a_power_cut_no_anchor_is_called() {
    let mut scene = Scene::start("anchors-power-cut");
    scene.call(FIRST, BLOCKS_ALONE);
    scene.start_again();
    scene.wait_for(FIRST);
    let called_before = scene.called_as_anchors();

    let options = [scene.proxy_option.clone()];
    scene
        .daemon
        .restart_after_a_kill(&[&options[0], "-dnsseed=0"]);

    assert_eq!(called_before, [FIRST]);
    assert_eq!(scene.called_as_anchors(), called_before);
}

/// A damaged file costs the anchors, not the start.
#[test]
fn breaking_a_damaged_file_is_told_and_the_node_starts() {
    let mut scene = Scene::start("anchors-damaged");
    scene.call(FIRST, BLOCKS_ALONE);
    let (file, proxy_option) = (scene.anchors_file(), scene.proxy_option.clone());

    scene
        .daemon
        .restart_after(&[&proxy_option, "-dnsseed=0"], || {
            let mut contents = std::fs::read(&file).unwrap();
            contents[12] ^= 1;
            std::fs::write(&file, contents).unwrap();
        });

    let log = scene.daemon.log();
    assert!(log.contains("anchors file: the checksum does not match"));
    assert_eq!(scene.called_as_anchors(), Vec::<String>::new());
    assert!(!file.exists());
}

/// A node whose operator names its peers calls these alone, and keeps no anchor.
#[test]
fn inverse_a_node_told_its_peers_neither_writes_nor_calls_any() {
    let mut scene = Scene::start("anchors-named");
    scene.call(FIRST, BLOCKS_ALONE);

    scene.daemon.restart(&["-connect=0"]);
    let is_kept = scene.anchors_file().exists();
    scene.daemon.restart(&["-connect=0"]);

    assert!(is_kept, "it is not this node's to use");
    assert_eq!(scene.called_as_anchors(), Vec::<String>::new());
}

/// Two anchors of one group are in the same hands more often than not: one place is enough for them.
#[test]
fn derived_one_anchor_of_a_group_is_called() {
    let mut scene = Scene::start("anchors-one-group");
    scene.call(FIRST, BLOCKS_ALONE);
    scene.call(OF_THE_GROUP_OF_THE_FIRST, BLOCKS_ALONE);

    scene.start_again();

    assert_eq!(scene.called_as_anchors().len(), 1);
}
