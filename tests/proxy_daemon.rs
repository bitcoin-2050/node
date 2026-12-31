//! The program itself behind `-proxy`: what it asks the proxy for, and what it leaves closed.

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

use std::net::Ipv4Addr;
use std::thread;
use std::time::{Duration, Instant};

use bitcoin2050::address::{GossipedAddress, NetworkAddress};
use bitcoin2050::chain::ChainName;
use bitcoin2050::handshake::REQUIRED_PEER_SERVICES;
use bitcoin2050::peer_endpoint::PeerEndpoint;
use daemon::test_folders;
use daemon::{Daemon, Network, local_ports::unused_local_port};
use fake_proxy::FakeProxy;
use serde_json::{Value, json};
use telling_node::TellingNode;

/// How long a test waits for what it expects: far more than a loaded machine needs.
const WITHIN: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(50);
const FAR_AWAY: &str = "203.0.114.7:18444";

/// The peers of the node once it has one: a peer has the node's `version` before the two have done greeting each other.
fn peers_once_there(daemon: &mut Daemon) -> Value {
    let started = Instant::now();
    loop {
        let peers = daemon.expect("getpeerinfo", &json!([]));
        if peers != json!([]) {
            return peers;
        }
        assert!(started.elapsed() < WITHIN, "no peer");
        thread::sleep(POLL);
    }
}

/// The program without a peer named asks the proxy for each DNS seed, by its name; it listens to
/// nobody and learns no address of its own.
#[test]
fn passing_the_program_finds_its_peers_through_the_proxy_alone() {
    let proxy = FakeProxy::leading_nowhere();
    let option = format!("-proxy={}", proxy.address);

    let daemon = Daemon::start_on_with(Network::Testnet4, "proxy-seeds", &["-server=1", &option]);

    let seeds = [
        "seed.testnet4.bitcoin.sprovoost.nl:48333",
        "seed.testnet4.wiz.biz:48333",
    ];
    assert!(proxy.wait_for(WITHIN, |hosts| hosts.len() >= seeds.len()));
    let mut hosts = proxy.hosts();
    hosts.truncate(seeds.len());
    hosts.sort();
    assert_eq!(hosts, seeds);
    let log = daemon.log();
    assert!(log.contains("not listening"), "{log}");
}

/// The options of a node that asks for `FAR_AWAY`: as its one peer, or as an archive to sample.
const NAMED_PEER: &[&str] = &["-connect=203.0.114.7:18444"];
const NAMED_ARCHIVE: &[&str] = &[
    "-connect=0",
    "-archivepeer=203.0.114.7:18444",
    "-archiveclasses=2:0",
    "-archiveroundseconds=1",
    "-prune=550",
];

/// A peer named, or a node whose archive is sampled, is asked of the proxy: with credentials, or
/// without any when the operator turns them off.
#[test]
fn inverse_proxyrandomize_0_gives_the_proxy_no_credentials() {
    let cases = [
        ("peer", NAMED_PEER, "-proxyrandomize=1", true),
        ("peer-plain", NAMED_PEER, "-noproxyrandomize", false),
        ("archive", NAMED_ARCHIVE, "-proxyrandomize=1", true),
        ("archive-plain", NAMED_ARCHIVE, "-proxyrandomize=0", false),
    ];
    for (name, named, switch, has_credentials) in cases {
        let proxy = FakeProxy::leading_nowhere();
        let option = format!("-proxy={}", proxy.address);
        let mut arguments = named.to_vec();
        arguments.extend([option.as_str(), switch]);

        let _daemon = Daemon::start_with(&format!("proxy-{name}"), &arguments);

        assert!(proxy.wait_for(WITHIN, |hosts| !hosts.is_empty()), "{name}");
        let request = proxy.requests()[0].clone();
        assert_eq!(format!("{}:{}", request.host, request.port), FAR_AWAY);
        assert_eq!(request.credentials.is_some(), has_credentials, "{name}");
    }
}

/// The proxy named and turned off again: the node is as without the option.
#[test]
fn neutral_noproxy_is_as_no_option() {
    let mut without = Daemon::start("proxy-none");
    let mut turned_off = Daemon::start_with("proxy-off", &["-connect=0", "-noproxy"]);

    for method in ["getnetworkinfo", "getconnectioncount", "getaddrmaninfo"] {
        let mut answers = [&mut without, &mut turned_off].map(|daemon| {
            let mut answer = daemon.expect(method, &json!([]));
            // They fill with time, whatever the options.
            if let Some(fields) = answer.as_object_mut() {
                fields.remove("inv_buckets");
            }
            answer
        });
        let expected = std::mem::take(&mut answers[0]);
        assert_eq!(answers[1], expected, "{method}");
    }
    assert!(!turned_off.log().contains("proxies: "));
}

/// A value that names no proxy stops the program before anything is opened.
#[test]
fn breaking_a_proxy_that_does_not_read_stops_the_start() {
    let refused = std::process::Command::new(env!("CARGO_BIN_EXE_bitcoin2050d"))
        .arg("-natpmp=0")
        .args(["-regtest", "-proxy=127.0.0.1:99999"])
        .arg(format!("-datadir={}", test_folders::own_folder().display()))
        .output()
        .unwrap();

    let errors = String::from_utf8(refused.stderr).unwrap();
    assert_eq!(refused.status.code(), Some(1));
    assert!(
        errors.contains("Error: Invalid port specified in -proxy: '127.0.0.1:99999'"),
        "{errors}"
    );
}

const SEED_ONION: &str = "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion:18444";
const TOLD_ONION: &str = "aaaqeayeaudaocajbifqydiob4ibceqtcqkrmfyydenbwha5dyp3kead.onion:18444";

fn told(address: NetworkAddress) -> GossipedAddress {
    GossipedAddress {
        time_seconds: 1_798_000_000,
        services: REQUIRED_PEER_SERVICES,
        address,
        port: 18_444,
    }
}

/// A node kept to Tor, which knows one onion service: it asks it for addresses, dials the onion
/// services it is told of, and never the addresses of the Internet told beside them.
#[test]
fn passing_a_node_kept_to_tor_finds_its_peers_there_and_dials_nothing_else() {
    let told_onion: PeerEndpoint = TOLD_ONION.parse().unwrap();
    let addresses = [
        told(NetworkAddress::Ipv4(Ipv4Addr::new(11, 1, 0, 1))),
        told(told_onion.network_address()),
        told(NetworkAddress::Ipv4(Ipv4Addr::new(12, 1, 0, 1))),
    ];
    let seed_node = TellingNode::telling(ChainName::Regtest, &addresses);
    let peer = TellingNode::serving(ChainName::Regtest);
    let proxy =
        FakeProxy::leading_to(&[(SEED_ONION, seed_node.address), (TOLD_ONION, peer.address)]);

    let mut daemon = Daemon::start_with(
        "kept-to-tor",
        &[
            &format!("-onion={}", proxy.address),
            "-onlynet=onion",
            &format!("-seednode={SEED_ONION}"),
        ],
    );

    assert!(proxy.wait_for(WITHIN, |hosts| hosts.iter().any(|host| host == TOLD_ONION)));
    for host in proxy.hosts() {
        assert!(host == SEED_ONION || host == TOLD_ONION, "{host}");
    }
    let version = peer.next_version();
    assert!(version.receiver.ip_address.is_unspecified());
    assert!(version.sender.ip_address.is_unspecified());
    let peers = peers_once_there(&mut daemon);
    assert_eq!(peers[0]["addr"], TOLD_ONION);
    assert_eq!(peers[0]["network"], "onion");
    assert_eq!(peers[0]["connection_type"], "outbound-full-relay");
}

/// A node added, by the option or by the command, is dialled whatever `-onlynet` says: the operator
/// named it.
#[test]
fn derived_a_node_the_operator_adds_is_dialled_beside_onlynet() {
    let node = TellingNode::serving(ChainName::Regtest);
    let proxy = FakeProxy::leading_to(&[(TOLD_ONION, node.address)]);
    let mut daemon = Daemon::start_with(
        "added-beside-onlynet",
        &[
            "-connect=0",
            &format!("-onion={}", proxy.address),
            "-onlynet=onion",
            &format!("-addnode={}", node.address),
        ],
    );

    node.next_version();
    daemon.expect("addnode", &json!([TOLD_ONION, "add"]));
    assert!(proxy.wait_for(WITHIN, |hosts| !hosts.is_empty()));
    node.next_version();

    let added = daemon.expect("getaddednodeinfo", &json!([]));
    assert_eq!(added[0]["addednode"], node.address.to_string());
    assert_eq!(added[1]["addednode"], TOLD_ONION);
    // Once more in v1 when the peer does not speak v2, and never beside the proxy.
    assert!(proxy.hosts().iter().all(|host| host == TOLD_ONION));
}

/// An address of this computer told by a peer, as somebody would who wants the node to call the programs of its own machine.
fn local_address_told(victim: &TellingNode) -> GossipedAddress {
    GossipedAddress {
        port: victim.address.port(),
        ..told(NetworkAddress::Ipv4(Ipv4Addr::LOCALHOST))
    }
}

/// The node knows the address `told_too`, told in the same message as the local one: it has read them both.
fn wait_until_it_knows(daemon: &mut Daemon, told_too: &str) -> Vec<Value> {
    let started = Instant::now();
    loop {
        let known = daemon.expect("getnodeaddresses", &json!([0]));
        let known = known.as_array().unwrap().clone();
        if known.iter().any(|entry| entry["address"] == told_too) {
            return known;
        }
        assert!(started.elapsed() < WITHIN, "the peer told nothing");
        thread::sleep(POLL);
    }
}

/// Behind a proxy, which could not lead there, the node calls directly the address of this computer that the operator named,
/// and that one alone: a public address goes through the proxy, though the operator named it too, and the address of this
/// computer that a peer tells is never called.
#[test]
fn passing_a_local_node_that_the_operator_names_is_called_beside_the_proxy() {
    const TOLD_TOO: &str = "11.1.0.1";
    let own_second_node = TellingNode::serving(ChainName::Regtest);
    let victim = TellingNode::serving(ChainName::Regtest);
    let addresses = [
        local_address_told(&victim),
        told(NetworkAddress::Ipv4(TOLD_TOO.parse().unwrap())),
    ];
    let teller = TellingNode::telling(ChainName::Regtest, &addresses);
    let proxy = FakeProxy::leading_to(&[(FAR_AWAY, teller.address)]);

    let mut daemon = Daemon::start_with(
        "local-beside-proxy",
        &[
            &format!("-proxy={}", proxy.address),
            &format!("-addnode={}", own_second_node.address),
            &format!("-seednode={FAR_AWAY}"),
        ],
    );

    own_second_node.next_version();
    teller.next_version();
    let known = wait_until_it_knows(&mut daemon, TOLD_TOO);
    assert!(known.iter().all(|entry| entry["address"] != "127.0.0.1"));
    let called_through_the_proxy = format!("{TOLD_TOO}:18444");
    assert!(proxy.wait_for(WITHIN, |hosts| hosts.contains(&called_through_the_proxy)));
    for host in proxy.hosts() {
        assert!(
            host == FAR_AWAY || host == called_through_the_proxy,
            "{host}"
        );
    }
    assert!(victim.is_left_alone());
}

/// The same address told by a peer to a node without a proxy.
#[test]
fn breaking_a_local_address_that_a_peer_tells_is_never_called() {
    const TOLD_TOO: &str = "240.1.0.1";
    let victim = TellingNode::serving(ChainName::Regtest);
    let addresses = [
        local_address_told(&victim),
        told(NetworkAddress::Ipv4(TOLD_TOO.parse().unwrap())),
    ];
    let teller = TellingNode::telling(ChainName::Regtest, &addresses);

    let mut daemon = Daemon::start_with("local-told", &[&format!("-seednode={}", teller.address)]);

    teller.next_version();
    let known = wait_until_it_knows(&mut daemon, TOLD_TOO);
    assert!(known.iter().all(|entry| entry["address"] != "127.0.0.1"));
    assert!(victim.is_left_alone());
}

/// A peer of any kind that the operator asks for by its address: when it is one of this computer, no proxy could lead there.
#[test]
fn passing_a_local_address_that_a_command_gives_is_called_beside_the_proxy() {
    let called = TellingNode::serving(ChainName::Regtest);
    let nobody = format!("-proxy=127.0.0.1:{}", unused_local_port());
    let mut daemon = Daemon::start_with("local-asked", &["-connect=0", &nobody]);

    let asked = json!([called.address.to_string(), "outbound-full-relay", false]);
    daemon.expect("addconnection", &asked);

    called.next_version();
}

/// The proxy is down, and every call fails at once: the node goes on trying, and spends nothing on it.
#[test]
fn derived_behind_a_proxy_that_is_down_the_node_calls_twice_a_second_at_most() {
    const WATCHED: Duration = Duration::from_secs(3);
    /// Six, and those that fill the empty places at the start, with a margin for a loaded machine.
    const MOST_CALLS: usize = 26;
    let nobody = format!("-proxy=127.0.0.1:{}", unused_local_port());
    let mut daemon = Daemon::start_with("proxy-down", &["-debug=net", &nobody]);
    for place in 1..=10 {
        let address = format!("{}.1.0.1", 11 + place);
        daemon.expect("addpeeraddress", &json!([address, 18_444]));
    }
    let calls_in = |node: &Daemon| {
        let log = node.log();
        log.lines()
            .filter(|line| line.contains(" connection ("))
            .count()
    };
    let started = Instant::now();
    while calls_in(&daemon) == 0 {
        assert!(started.elapsed() < WITHIN, "nobody is called");
        thread::sleep(POLL);
    }

    thread::sleep(WATCHED);

    let call_count = calls_in(&daemon);
    assert!(
        call_count <= MOST_CALLS,
        "{call_count} calls in {WATCHED:?}"
    );
}
