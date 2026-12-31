//! The options that say where the peers come from, read from a command line.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

use bitcoin2050::arguments::{ArgumentError, NodeArguments, parse_arguments};
use bitcoin2050::local_address::LocalDiscovery;
use bitcoin2050::peer_directions::{DnsSeeding, PeerDirections};
use bitcoin2050::peer_endpoint::{PeerNetwork, ReachableNetworks};
use bitcoin2050::sync::PeerSource;
use bitcoin2050::tor::WayToTor;

const ONION: &str = "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion";

fn read(more: &str) -> Result<NodeArguments, ArgumentError> {
    let line = format!("--chain main --state-file /tmp/state.bin {more}");
    let words: Vec<String> = line.split_whitespace().map(str::to_owned).collect();
    parse_arguments(&words)
}

fn directions_of(more: &str) -> PeerDirections {
    match read(more).unwrap().peers {
        PeerSource::Directed(directions) => *directions,
        other => panic!("{more} says more than {other:?}"),
    }
}

#[test]
fn passing_an_onion_only_node_names_its_peers_and_asks_no_dns_seed() {
    let more = format!("--proxy 127.0.0.1 --onlynet onion --addnode {ONION} --seednode {ONION}:1");

    let directions = directions_of(&more);

    assert_eq!(directions.dns_seeding, DnsSeeding::Off);
    assert_eq!(directions.only, None);
    assert_eq!(directions.added.len(), 1);
    assert_eq!(
        directions.added.first().unwrap().node.to_string(),
        format!("{ONION}:8333")
    );
    let seed_node = directions.seed_nodes.first().unwrap().to_string();
    assert_eq!(seed_node, format!("{ONION}:1"));
    let reachable = read(&more).unwrap().network.outbound.reachable;
    assert_eq!(
        reachable,
        ReachableNetworks::none().with(PeerNetwork::Onion)
    );
}

#[test]
fn breaking_the_dns_seeds_asked_for_without_the_internet_are_refused() {
    let refusal = read("--proxy 127.0.0.1 --onlynet onion --dnsseed 1").unwrap_err();

    assert_eq!(
        refusal.to_string(),
        "Incompatible options: -dnsseed=1 was explicitly specified, but -onlynet forbids connections to IPv4/IPv6"
    );
    let mistyped = read(&format!("--peer {}", ONION.replacen('p', "q", 1))).unwrap_err();
    assert!(
        mistyped
            .to_string()
            .ends_with("the onion address is mistyped: its checksum does not match"),
        "{mistyped}"
    );
}

/// A peer that no host can be is told of and left out.
#[test]
fn breaking_an_added_node_that_no_host_can_be_is_left_out_and_told() {
    let arguments = read("--addnode not/a/node --seednode not/a/name").unwrap();

    assert_eq!(arguments.peers, PeerSource::DnsSeeds);
    let told: Vec<String> = arguments
        .unread_peers
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(told.len(), 2);
    assert!(
        told.iter()
            .any(|line| line.starts_with("--addnode `not/a/node` is not used"))
    );
}

/// Every option that names a peer takes the name of a host, its port with it or that of the chain.
#[test]
fn passing_a_peer_is_named_by_its_host_or_by_its_address() {
    let directions = directions_of(
        "--peer node.example.com --peer 8.8.8.8 --peer other.example.com:1 --addnode third.example.com --seednode fourth.example.com",
    );

    let by_name: Vec<String> = directions
        .only_by_name
        .iter()
        .map(|peer| peer.node.to_string())
        .collect();
    assert_eq!(by_name, ["node.example.com:8333", "other.example.com:1"]);
    assert_eq!(directions.only, Some(vec!["8.8.8.8:8333".parse().unwrap()]));
    let added = directions.added.first().unwrap();
    assert_eq!(added.text, "third.example.com");
    assert_eq!(added.node.to_string(), "third.example.com:8333");
    let seed_node = directions.seed_nodes.first().unwrap().to_string();
    assert_eq!(seed_node, "fourth.example.com:8333");
}

#[test]
fn neutral_without_these_options_the_peers_come_from_where_they_did() {
    let arguments = read("").unwrap();

    assert_eq!(arguments.peers, PeerSource::DnsSeeds);
    assert_eq!(
        arguments.network.outbound.reachable,
        ReachableNetworks::default()
    );
    assert_eq!(arguments.unread_peers, []);
    let named = read("--peer 8.8.8.8:8333").unwrap().peers;
    assert_eq!(
        named,
        PeerSource::Operator(vec!["8.8.8.8:8333".parse().unwrap()])
    );
}

/// The service is asked for by default, at Tor's usual place, and its key kept beside the state;
/// what the node does not listen for, or the operator says, turns it off.
#[test]
fn passing_the_onion_service_is_asked_for_unless_the_node_does_not_listen() {
    let service = read("").unwrap().network.onion.service.unwrap();
    assert_eq!(service.control.to_string(), "127.0.0.1:9051");
    assert_eq!(service.password, None);
    assert_eq!(
        service.key_file,
        std::path::Path::new("/tmp/onion_v3_private_key")
    );
    assert_eq!(service.way_to_tor, WayToTor::AskedOfTor);

    for quiet in [
        "--listenonion 0",
        "--listen 0",
        "--peer 8.8.8.8",
        "--proxy 127.0.0.1",
        "--max-connections 0",
    ] {
        let onion = read(quiet).unwrap().network.onion;
        assert_eq!(onion.service, None, "{quiet}");
    }
    let given = read("--onion 127.0.0.1:1 --torcontrol tor:7 --torpassword secret").unwrap();
    let named = given.network.onion.service.unwrap();
    assert_eq!(named.way_to_tor, WayToTor::Given);
    assert_eq!(named.control.to_string(), "tor:7");
    assert!(named.password.is_some());
    assert!(!format!("{named:?}").contains("secret"));
}

/// Behind a proxy, one address kept for Tor makes the node reached by its onion service, and by
/// nothing else.
#[test]
fn derived_behind_a_proxy_the_node_may_be_reached_by_tor_alone() {
    let network = read("--proxy 127.0.0.1 --bind 127.0.0.1=onion")
        .unwrap()
        .network;

    assert_eq!(network.binds, []);
    assert_eq!(
        network.onion.listening.target,
        Some("127.0.0.1:8334".parse().unwrap())
    );
    assert!(network.onion.service.is_some());
    assert_eq!(network.local_addresses.discovery, LocalDiscovery::Disabled);
}

/// A node kept to Tor may start without knowing the way, when Tor will say it.
#[test]
fn derived_kept_to_tor_the_node_waits_for_tor_to_say_the_way() {
    let outbound = read("--onlynet onion").unwrap().network.outbound;
    assert_eq!(outbound.reachable, ReachableNetworks::none());
    assert!(outbound.is_onion_wanted);

    let internet = read("--onlynet ipv4").unwrap().network.outbound;
    assert!(!internet.is_onion_wanted);
}

/// `-connect` keeps to its peers, and `-addnode` adds to them.
#[test]
fn inverse_connect_keeps_to_its_peers_and_addnode_adds_to_them() {
    let directions = directions_of(&format!("--peer {ONION} --addnode 8.8.8.8"));

    let only: Vec<String> = directions
        .only
        .unwrap()
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(only, [format!("{ONION}:8333")]);
    assert_eq!(directions.added.len(), 1);
}

/// `-dnsseed 0` alone turns the seeds off; naming the Internet keeps them.
#[test]
fn derived_the_dns_seeds_follow_the_networks_unless_told() {
    assert_eq!(directions_of("--dnsseed 0").dns_seeding, DnsSeeding::Off);
    assert_eq!(read("--dnsseed 1").unwrap().peers, PeerSource::DnsSeeds);
    assert_eq!(read("--onlynet ipv6").unwrap().peers, PeerSource::DnsSeeds);
}
