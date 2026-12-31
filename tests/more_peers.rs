//! A node told to call more peers than usual (`-outboundpeers`), as the mining pools do to hear of a block sooner.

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

use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use bitcoin2050::address::{GossipedAddress, NetworkAddress};
use bitcoin2050::chain::ChainName;
use bitcoin2050::handshake::REQUIRED_PEER_SERVICES;
use daemon::local_ports::unused_local_port;
use daemon::{Daemon, fresh_directory};
use fake_proxy::FakeProxy;
use serde_json::{Value, json};
use telling_node::TellingNode;

/// How long a test waits for what it expects: far more than a loaded machine needs.
const WITHIN: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(50);
/// How long a node is watched for a call it must not make: the follower looks at its peers every second.
const WATCHED_FOR: Duration = Duration::from_secs(3);
const SEED_NODE: &str = "99.99.0.1:18444";
const PORT: u16 = 18_444;
/// The groups of addresses (one for each 65,536 of them) that the seed node tells of, two nodes in each.
const GROUP_COUNT: u8 = 30;
const FULL_RELAY: &str = "outbound-full-relay";
const SOME_ADDRESS: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";

/// A node that picks its peers among sixty, all behind its proxy.
struct AmongMany {
    daemon: Daemon,
    _proxy: FakeProxy,
}

impl AmongMany {
    fn start(name: &str, options: &[&str]) -> AmongMany {
        AmongMany::start_beside(name, options, &[])
    }

    /// The proxy leads to each of `others` as well, addresses of this computer.
    fn start_beside(name: &str, options: &[&str], others: &[&str]) -> AmongMany {
        let groups = 1..=GROUP_COUNT;
        let hosts: Vec<Ipv4Addr> = groups
            .flat_map(|group| [1, 2].map(|last| Ipv4Addr::new(11, group, 0, last)))
            .collect();
        let told: Vec<GossipedAddress> = hosts.iter().map(|host| told(*host)).collect();
        let seed_node = TellingNode::telling(ChainName::Regtest, &told);
        let peer = TellingNode::serving(ChainName::Regtest);
        let names: Vec<String> = hosts.iter().map(|host| format!("{host}:{PORT}")).collect();
        let mut routes = vec![(SEED_NODE, seed_node.address)];
        routes.extend(names.iter().map(|host| (host.as_str(), peer.address)));
        routes.extend(others.iter().map(|other| (*other, other.parse().unwrap())));
        let proxy = FakeProxy::leading_to(&routes);
        let (proxy_option, seed_option) = (
            format!("-proxy={}", proxy.address),
            format!("-seednode={SEED_NODE}"),
        );
        let mut arguments = vec![proxy_option.as_str(), seed_option.as_str(), "-dnsseed=0"];
        arguments.extend(options);
        AmongMany {
            daemon: Daemon::start_with(name, &arguments),
            _proxy: proxy,
        }
    }

    /// The addresses of its peers for blocks and transactions.
    fn full_relay_peers(&mut self) -> Vec<String> {
        let peers = self.daemon.expect("getpeerinfo", &json!([]));
        let peers = peers.as_array().unwrap().iter();
        peers
            .filter(|peer| peer["connection_type"] == FULL_RELAY)
            .map(|peer| peer["addr"].as_str().unwrap().to_owned())
            .collect()
    }

    /// Waits until it has `count` of them, then checks that it calls no other.
    fn check_it_stays_at(&mut self, count: usize) {
        let started = Instant::now();
        while self.full_relay_peers().len() != count {
            let held = self.full_relay_peers();
            assert!(started.elapsed() < WITHIN, "never {count} peers: {held:?}");
            thread::sleep(POLL);
        }
        let reached = Instant::now();
        while reached.elapsed() < WATCHED_FOR {
            let held = self.full_relay_peers();
            assert_eq!(held.len(), count, "{held:?}");
            thread::sleep(POLL);
        }
    }

    /// Its chain gets a block of this very moment: the node is at the tip from then on.
    fn reach_the_tip(&mut self) {
        let mined = self
            .daemon
            .expect("generatetoaddress", &json!([1, SOME_ADDRESS]));
        assert_eq!(mined.as_array().map(Vec::len), Some(1));
    }
}

fn told(host: Ipv4Addr) -> GossipedAddress {
    GossipedAddress {
        time_seconds: 1_798_000_000,
        services: REQUIRED_PEER_SERVICES,
        address: NetworkAddress::Ipv4(host),
        port: PORT,
    }
}

fn has_left_within(process: &mut Child, patience: Duration) -> bool {
    let started = Instant::now();
    while started.elapsed() < patience {
        if process.try_wait().unwrap().is_some() {
            return true;
        }
        thread::sleep(POLL);
    }
    false
}

/// The two first numbers of an address: its group.
fn group_of(address: &str) -> String {
    let numbers: Vec<&str> = address.split('.').take(2).collect();
    numbers.join(".")
}

/// The first synchronisation is that of any node: the peers past eight are called at the tip.
#[test]
fn passing_the_peers_asked_for_are_called_at_the_tip_and_not_before() {
    let mut node = AmongMany::start("more-peers", &["-outboundpeers=18"]);
    node.check_it_stays_at(8);

    node.reach_the_tip();

    node.check_it_stays_at(18);
}

/// Started from a snapshot, at the tip at once, a node still asks its peers for the whole history: they are those of any node, and
/// none of them gives it here.
#[test]
fn neutral_no_other_peer_is_called_while_the_history_is_missing() {
    let port = unused_local_port();
    let bind = format!("-bind=127.0.0.1:{port}");
    // A node that keeps its last blocks alone is asked for no old one.
    let alone = ["-connect=0", "-listen=1", "-prune=550", bind.as_str()];
    let mut source = Daemon::start_with("history-source", &alone);
    source.expect("generatetoaddress", &json!([10, SOME_ADDRESS]));
    let written = source.expect("dumptxoutset", &json!(["base.dat", "latest"]));
    let tip = source.expect("generatetoaddress", &json!([1, SOME_ADDRESS]))[0].clone();
    let text_of = |name: &str| written[name].as_str().unwrap().to_owned();
    let snapshot = format!("-snapshot={}", text_of("path"));
    let anchor = format!(
        "-regtest-snapshot-anchor={}:{}:{}",
        written["base_height"],
        text_of("base_hash"),
        text_of("txoutset_hash")
    );
    let added = format!("127.0.0.1:{port}");
    let add = format!("-addnode={added}");

    let options = [
        "-outboundpeers=18",
        "-utxo-state=disk",
        &snapshot,
        &anchor,
        &add,
    ];
    let mut node = AmongMany::start_beside("history-missing", &options, &[&added]);

    let started = Instant::now();
    while node.daemon.expect("getbestblockhash", &json!([])) != tip {
        assert!(started.elapsed() < WITHIN, "never at the tip");
        thread::sleep(POLL);
    }
    let states = node.daemon.expect("getchainstates", &json!([]));
    assert_eq!(states["chainstates"].as_array().map(Vec::len), Some(2));
    node.check_it_stays_at(8);
}

#[test]
fn neutral_without_the_option_the_tip_calls_no_other_peer() {
    let mut node = AmongMany::start("usual-peers", &[]);
    node.check_it_stays_at(8);

    node.reach_the_tip();

    node.check_it_stays_at(8);
}

/// Whoever holds many addresses of one group gets one place among the peers, however many are called.
#[test]
fn derived_no_two_of_the_peers_called_are_of_one_group() {
    let mut node = AmongMany::start("more-groups", &["-outboundpeers=25"]);
    node.reach_the_tip();
    node.check_it_stays_at(25);

    let peers = node.daemon.expect("getpeerinfo", &json!([]));

    let peers = peers.as_array().unwrap();
    let address_of = |peer: &Value| peer["addr"].as_str().unwrap().to_owned();
    let groups: HashSet<String> = peers
        .iter()
        .map(|peer| group_of(&address_of(peer)))
        .collect();
    assert_eq!(groups.len(), peers.len());
}

/// The total that the operator gave comes first, below eight as well.
#[test]
fn inverse_the_connections_allowed_are_never_passed() {
    let options = ["-outboundpeers=18", "-maxconnections=5"];
    let mut node = AmongMany::start("few-connections", &options);
    node.reach_the_tip();

    node.check_it_stays_at(5);

    let warning = "-outboundpeers=18 lowered to 5: 5 connections at most leave no more";
    assert!(node.daemon.log().contains(warning));
}

#[test]
fn breaking_a_count_out_of_bounds_or_beside_named_peers_stops_the_start() {
    let cases = [
        (
            vec!["-outboundpeers=7"],
            "-outboundpeers `7`: it goes from 8 to 40",
        ),
        (
            vec!["-outboundpeers=41"],
            "-outboundpeers `41`: it goes from 8 to 40",
        ),
        (
            vec!["-outboundpeers=18", "-connect=127.0.0.1:18444"],
            "Cannot set -connect together with -outboundpeers",
        ),
    ];
    let directory = fresh_directory("more-refused");
    for (options, reason) in cases {
        let mut started = Command::new(env!("CARGO_BIN_EXE_bitcoin2050d"))
            .args(["-regtest", "-listen=0"])
            .arg(format!("-datadir={}", directory.display()))
            .args(&options)
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // A node that takes them would run on: it is stopped, and the test says so.
        let has_left = has_left_within(&mut started, WITHIN);
        started.kill().ok();
        let refused = started.wait_with_output().unwrap();

        assert!(has_left, "the node started with {options:?}");
        let errors = String::from_utf8(refused.stderr).unwrap();
        assert_eq!(refused.status.code(), Some(1), "{options:?}");
        assert!(errors.contains(&format!("Error: {reason}")), "{errors}");
    }
    std::fs::remove_dir_all(&directory).unwrap();
}
