//! The node on I2P (`-i2psam`): it calls the peers that are there through the bridge of a router, and may be called by them.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/fake_router.rs"]
mod fake_router;
#[path = "support/rpc_client.rs"]
mod rpc_client;
#[path = "support/telling_node.rs"]
mod telling_node;

use std::net::Ipv4Addr;
use std::thread;
use std::time::{Duration, Instant};

use bitcoin2050::address::{BIP155_I2P, GossipedAddress, NetworkAddress};
use bitcoin2050::chain::ChainName;
use bitcoin2050::handshake::REQUIRED_PEER_SERVICES;
use daemon::local_ports::unused_local_port;
use daemon::{Daemon, Network, fresh_directory, refusal_to_start};
use fake_router::{
    DRAWN_FOR_A_NODE, DRAWN_FOR_A_SESSION, FakeRouter, address_of, private_destination,
};
use serde_json::{Value, json};
use telling_node::TellingNode;

/// How long a test waits for what it expects: far more than a loaded machine needs.
const WITHIN: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(50);
const ANYBODY: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
/// The destinations of the tests.
const SEED: u8 = 3;
const PEER: u8 = 4;
const KEY_FILE: &str = "i2p_private_key";

fn told(address: NetworkAddress, port: u16) -> GossipedAddress {
    GossipedAddress {
        time_seconds: 1_798_000_000,
        services: REQUIRED_PEER_SERVICES,
        address,
        port,
    }
}

fn on_i2p(seed: u8) -> NetworkAddress {
    NetworkAddress::Other {
        network_id: BIP155_I2P,
        address_bytes: address_of(seed).hash().to_vec(),
    }
}

/// The answer of `method`, once `is_there` holds of it.
fn wait_for(node: &mut Daemon, method: &str, is_there: impl Fn(&Value) -> bool) -> Value {
    let started = Instant::now();
    loop {
        let answer = node.expect(method, &json!([]));
        if is_there(&answer) {
            return answer;
        }
        assert!(started.elapsed() < WITHIN, "{method}: {answer}");
        thread::sleep(POLL);
    }
}

fn has_a_peer(peers: &Value) -> bool {
    *peers != json!([])
}

/// Kept to I2P, the node asks a node there for addresses, and calls the one of I2P among those it is told: each from an address of its own.
#[test]
fn passing_a_node_kept_to_i2p_finds_its_peers_there() {
    let addresses = [
        told(NetworkAddress::Ipv4(Ipv4Addr::new(11, 1, 0, 1)), 18_444),
        told(on_i2p(PEER), 0),
    ];
    let seed_node = TellingNode::telling(ChainName::Regtest, &addresses);
    let peer = TellingNode::serving(ChainName::Regtest);
    let router = FakeRouter::leading_to(&[(SEED, seed_node.address), (PEER, peer.address)]);

    let mut node = Daemon::start_with(
        "kept-to-i2p",
        &[
            &format!("-i2psam={}", router.address),
            "-i2pacceptincoming=0",
            "-onlynet=i2p",
            &format!("-seednode={}", address_of(SEED)),
        ],
    );

    let version = peer.next_version();
    assert!(version.receiver.ip_address.is_unspecified());
    let peers = wait_for(&mut node, "getpeerinfo", has_a_peer);
    assert_eq!(peers[0]["addr"], format!("{}:0", address_of(PEER)));
    assert_eq!(peers[0]["network"], "i2p");
    let sessions = router.wait_for("SESSION CREATE", 2, WITHIN);
    let is_passing = |session: &String| session.contains("DESTINATION=TRANSIENT");
    assert!(sessions.iter().all(is_passing), "{sessions:?}");
    let key_file = node.directory.join("regtest").join(KEY_FILE);
    assert!(!key_file.exists());
}

/// One node calls the other through I2P, and has its block. The one called is found at the same address from one start to the next; none of the two knows
/// where the other is.
#[test]
fn inverse_a_node_of_i2p_is_called_by_another() {
    let router = FakeRouter::leading_to(&[]);
    let bridge = format!("-i2psam={}", router.address);
    let bind = format!("-bind=127.0.0.1:{}", unused_local_port());
    let callable = [&bridge, "-listen=1", &bind, "-connect=0"];
    let mut host = Daemon::start_with("called-on-i2p", &callable);
    let own_address = address_of(DRAWN_FOR_A_NODE);
    let own = json!([{"address": own_address.to_string(), "port": 0, "score": 4}]);
    let is_told = |info: &Value| info["localaddresses"] == own;
    wait_for(&mut host, "getnetworkinfo", is_told);
    let key_file = host.directory.join("regtest").join(KEY_FILE);
    let keys = std::fs::read(&key_file).unwrap();
    assert_eq!(keys, private_destination(DRAWN_FOR_A_NODE));
    host.restart(&callable);
    wait_for(&mut host, "getnetworkinfo", is_told);
    assert_eq!(router.wait_for("DEST GENERATE", 1, WITHIN).len(), 1);
    host.expect("generatetoaddress", &json!([1, ANYBODY]));

    let connect = format!("-connect={own_address}");
    let mut visitor =
        Daemon::start_with("calls-on-i2p", &[&bridge, "-i2pacceptincoming=0", &connect]);

    visitor.expect("waitforblockheight", &json!([1, 60_000]));
    assert_eq!(visitor.expect("getblockcount", &json!([])), 1);
    let sides = [
        (&mut host, DRAWN_FOR_A_SESSION, true),
        (&mut visitor, DRAWN_FOR_A_NODE, false),
    ];
    for (node, other_side, is_inbound) in sides {
        let peers = wait_for(node, "getpeerinfo", has_a_peer);
        assert_eq!(peers[0]["addr"], format!("{}:0", address_of(other_side)));
        assert_eq!(peers[0]["network"], "i2p");
        assert_eq!(peers[0]["inbound"], is_inbound);
    }
}

/// Without the option, nothing leads there: the addresses of I2P are not kept, and `-onlynet=i2p` says what is missing.
#[test]
fn neutral_without_the_option_nothing_is_on_i2p() {
    let mut node = Daemon::start_with("not-on-i2p", &["-connect=0"]);

    let info = node.expect("getnetworkinfo", &json!([]));

    let networks = info["networks"].as_array().unwrap();
    let is_i2p = |network: &&Value| network["name"] == "i2p";
    let there = networks.iter().find(is_i2p).unwrap();
    assert_eq!(there["reachable"], false);
    assert_eq!(there["proxy"], "");
    let directory = fresh_directory("i2p-alone");
    let refusal = refusal_to_start(Network::Regtest, &directory, &["-onlynet=i2p"]);
    let told =
        "Error: Outbound connections restricted to i2p (-onlynet=i2p) but -i2psam is not provided";
    assert!(refusal.contains(told), "{refusal}");
}

/// A router that is not there, a port that none of its peers has: the log says which, and the node runs on.
#[test]
fn breaking_what_no_router_leads_to_is_told_in_the_log() {
    let nobody = format!("127.0.0.1:{}", unused_local_port());
    let bridge = format!("-i2psam={nobody}");
    let mut node = Daemon::start_with("no-router", &["-connect=0", "-debug=i2p", &bridge]);
    let peer = address_of(PEER);

    for port in ["", ":8333"] {
        node.expect("addnode", &json!([format!("{peer}{port}"), "onetry"]));
    }

    let expected = [
        format!("Error connecting to {peer}:0: Cannot connect to {nobody}"),
        format!("Error connecting to {peer}:8333, connection refused due to arbitrary port 8333"),
    ];
    let started = Instant::now();
    while !expected.iter().all(|line| node.log().contains(line)) {
        assert!(started.elapsed() < WITHIN, "{}", node.log());
        thread::sleep(POLL);
    }
    let directory = fresh_directory("i2p-nowhere");
    let refusal = refusal_to_start(Network::Regtest, &directory, &["-i2psam=not a host"]);
    let told = "Error: Invalid -i2psam address or hostname: 'not a host'";
    assert!(refusal.contains(told), "{refusal}");
}

/// The commands know the network: its bridge, its addresses, and a ban of one of them.
#[test]
fn derived_the_commands_know_the_network() {
    let router = FakeRouter::leading_to(&[]);
    let bridge = format!("-i2psam={}", router.address);
    let mut node = Daemon::start_with("i2p-told", &["-connect=0", &bridge]);
    let peer = address_of(PEER).to_string();

    let added = node.expect("addpeeraddress", &json!([peer, 0]));

    assert_eq!(added["success"], true);
    let counts = node.expect("getaddrmaninfo", &json!([]));
    assert_eq!(counts["i2p"], json!({"new": 1, "tried": 0, "total": 1}));
    let known = node.expect("getnodeaddresses", &json!([0, "i2p"]));
    assert_eq!(known[0]["address"], peer);
    let info = node.expect("getnetworkinfo", &json!([]));
    let networks = info["networks"].as_array().unwrap();
    let is_i2p = |network: &&Value| network["name"] == "i2p";
    let there = networks.iter().find(is_i2p).unwrap();
    assert_eq!(there["reachable"], true);
    assert_eq!(there["proxy"], router.address.to_string());
    node.expect("setban", &json!([peer, "add"]));
    let banned = node.expect("listbanned", &json!([]));
    assert_eq!(banned[0]["address"], peer);
}
