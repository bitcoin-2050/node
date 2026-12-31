//! A node on CJDNS (`-cjdnsreachable`): the addresses that start with `fc` are of that network. No test has it: a proxy stands for the way there.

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

use std::net::{Ipv4Addr, Ipv6Addr};
use std::thread;
use std::time::{Duration, Instant};

use bitcoin2050::address::{BIP155_CJDNS, GossipedAddress, NetworkAddress};
use bitcoin2050::chain::ChainName;
use bitcoin2050::handshake::REQUIRED_PEER_SERVICES;
use daemon::{Daemon, Network, fresh_directory, refusal_to_start};
use fake_proxy::FakeProxy;
use serde_json::{Value, json};
use telling_node::TellingNode;

/// How long a test waits for what it expects: far more than a loaded machine needs.
const WITHIN: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(50);
const PORT: u16 = 18_444;
const ON_CJDNS: &str = "-cjdnsreachable";
const SEED: &str = "fc32:17ea:e415:c3bf:9808:149d:b5a2:c9aa";
const TOLD: &str = "fc68:7026:cb27:b014:5910:e609:dcdb:22a2";

fn told(address: NetworkAddress) -> GossipedAddress {
    GossipedAddress {
        time_seconds: 1_798_000_000,
        services: REQUIRED_PEER_SERVICES,
        address,
        port: PORT,
    }
}

fn on_cjdns(written: &str) -> NetworkAddress {
    let address: Ipv6Addr = written.parse().unwrap();
    NetworkAddress::Other {
        network_id: BIP155_CJDNS,
        address_bytes: address.octets().to_vec(),
    }
}

/// The answer of `method`, once `is_there` holds of it.
fn wait_for(
    node: &mut Daemon,
    method: &str,
    parameters: &Value,
    is_there: impl Fn(&Value) -> bool,
) -> Value {
    let started = Instant::now();
    loop {
        let answer = node.expect(method, parameters);
        if is_there(&answer) {
            return answer;
        }
        assert!(started.elapsed() < WITHIN, "{method}: {answer}");
        thread::sleep(POLL);
    }
}

fn cjdns_among(networkinfo: &Value) -> Value {
    let networks = networkinfo["networks"].as_array().unwrap();
    let is_cjdns = |network: &&Value| network["name"] == "cjdns";
    networks.iter().find(is_cjdns).unwrap().clone()
}

/// Kept to CJDNS, the node asks a node there for addresses, and calls the one of CJDNS among those it is told.
#[test]
fn passing_a_node_kept_to_cjdns_finds_its_peers_there() {
    let addresses = [
        told(NetworkAddress::Ipv4(Ipv4Addr::new(11, 1, 0, 1))),
        told(on_cjdns(TOLD)),
    ];
    let seed_node = TellingNode::telling(ChainName::Regtest, &addresses);
    let peer = TellingNode::serving(ChainName::Regtest);
    let (seed_place, told_place) = (format!("{SEED}:{PORT}"), format!("{TOLD}:{PORT}"));
    let proxy = FakeProxy::leading_to(&[
        (&seed_place, seed_node.address),
        (&told_place, peer.address),
    ]);

    let mut node = Daemon::start_with(
        "kept-to-cjdns",
        &[
            ON_CJDNS,
            "-onlynet=cjdns",
            &format!("-proxy={}", proxy.address),
            &format!("-seednode=[{SEED}]:{PORT}"),
        ],
    );

    assert!(proxy.wait_for(WITHIN, |hosts| hosts.contains(&told_place)));
    for host in proxy.hosts() {
        assert!(host == seed_place || host == told_place, "{host}");
    }
    let version = peer.next_version();
    assert!(version.receiver.ip_address.is_unspecified());
    let is_there = |peers: &Value| *peers != json!([]);
    let peers = wait_for(&mut node, "getpeerinfo", &json!([]), is_there);
    assert_eq!(peers[0]["addr"], format!("[{TOLD}]:{PORT}"));
    assert_eq!(peers[0]["network"], "cjdns");
}

/// Without the option, an address that starts with `fc` is of somebody's own network: it is not kept, and CJDNS is out of reach.
#[test]
fn neutral_without_the_option_nothing_is_on_cjdns() {
    let known = "11.1.0.1";
    let addresses = [
        told(on_cjdns(TOLD)),
        told(NetworkAddress::Ipv4(known.parse().unwrap())),
    ];
    let teller = TellingNode::telling(ChainName::Regtest, &addresses);

    let mut node = Daemon::start_with("not-on-cjdns", &[&format!("-seednode={}", teller.address)]);

    let is_there = |answer: &Value| *answer != json!([]);
    let told_of = wait_for(&mut node, "getnodeaddresses", &json!([0]), is_there);
    assert_eq!(told_of.as_array().unwrap().len(), 1, "{told_of}");
    assert_eq!(told_of[0]["address"], known);
    let added = node.expect("addpeeraddress", &json!([TOLD, PORT]));
    assert_eq!(added["success"], false);
    let networkinfo = node.expect("getnetworkinfo", &json!([]));
    assert_eq!(cjdns_among(&networkinfo)["reachable"], false);
}

#[test]
fn breaking_onlynet_cjdns_needs_a_machine_that_is_there() {
    let directory = fresh_directory("cjdns-alone");

    let refusal = refusal_to_start(Network::Regtest, &directory, &["-onlynet=cjdns"]);

    let told = "Error: Outbound connections restricted to CJDNS (-onlynet=cjdns) but -cjdnsreachable is not provided";
    assert!(refusal.contains(told), "{refusal}");
}

/// The address of the node on CJDNS, given by its operator, is one of its own; a node without the option does not keep it.
#[test]
fn inverse_the_address_of_the_node_there_is_its_own() {
    let own = format!("-externalip=[{SEED}]:{PORT}");
    let mut there = Daemon::start_with("own-cjdns", &["-connect=0", ON_CJDNS, &own]);
    let mut elsewhere = Daemon::start_with("own-not-cjdns", &["-connect=0", &own]);

    let own_addresses =
        |node: &mut Daemon| node.expect("getnetworkinfo", &json!([]))["localaddresses"].clone();
    let expected = json!([{"address": SEED, "port": PORT, "score": 4}]);
    assert_eq!(own_addresses(&mut there), expected);
    assert_eq!(own_addresses(&mut elsewhere), json!([]));
}

/// The commands count and name these addresses.
#[test]
fn derived_the_commands_know_the_network() {
    let mut node = Daemon::start_with("cjdns-told", &["-connect=0", ON_CJDNS]);

    let added = node.expect("addpeeraddress", &json!([TOLD, PORT]));

    assert_eq!(added["success"], true);
    let counts = node.expect("getaddrmaninfo", &json!([]));
    assert_eq!(counts["cjdns"], json!({"new": 1, "tried": 0, "total": 1}));
    assert_eq!(counts["ipv6"]["total"], 0);
    let known = node.expect("getnodeaddresses", &json!([0, "cjdns"]));
    assert_eq!(known[0]["address"], TOLD);
    assert_eq!(known[0]["network"], "cjdns");
    let networkinfo = node.expect("getnetworkinfo", &json!([]));
    assert_eq!(cjdns_among(&networkinfo)["reachable"], true);
}
