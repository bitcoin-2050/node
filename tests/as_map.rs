//! `-asmap`: the addresses are grouped by the networks that announce them, as the map given says, and the operator sees which.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use daemon::{Daemon, Network, refusal_to_go_on};
use serde_json::{Value, json};

/// A map where 101.0.0.0/9 is of network 7, 101.128.0.0/9 of network 70 000, and the rest of IPv4 of network 9.
const MAP: [u8; 38] = [
    0xfb, 0x03, 0xec, 0x0f, 0xb0, 0x3f, 0xc0, 0xfe, 0x00, 0xfb, 0x03, 0xec, 0x0f, 0xb0, 0x3f, 0xc0,
    0xfe, 0x00, 0xfb, 0x03, 0xec, 0x0f, 0xb0, 0xff, 0xff, 0xfe, 0xff, 0x07, 0x80, 0xd8, 0xdf, 0x34,
    0x00, 0x00, 0x98, 0x12, 0xed, 0x01,
];
/// The SHA-256 of the file.
const VERSION: &str = "a56d325da9c2e4026400e2fd60ecd190a94cb032a7a3e43f9169c745a4b4899d";
const MAP_FILE_NAME: &str = "networks.map";
const WITH_THE_MAP: [&str; 2] = ["-connect=0", "-asmap=networks.map"];
/// One in each network, and a second in the first; then one that the map does not know.
const ADDRESSES: [&str; 5] = [
    "101.0.0.1",
    "101.1.0.1",
    "101.200.0.1",
    "102.0.0.1",
    "2a01:4f8::1",
];

/// The keys that the node may draw before all the addresses have a place: all of them leave one out once in some sixteen million runs.
const MOST_DRAWS: usize = 4;

/// A node that knows the addresses above, started again with `options`, the map being in the folder of its network.
///
/// With the map, the first two are of one network, so of one bucket of 64 places, and the key that gives the places is drawn at each start: once in 64 they
/// draw the same one, and the second is not kept. The node is then made again.
fn node_with(name: &str, options: &[&str]) -> Daemon {
    for _ in 0..MOST_DRAWS {
        let mut node = node_told_of_the_addresses(name, options);
        if addresses_known(&mut node) == ADDRESSES.len() {
            return node;
        }
    }
    panic!("the addresses do not all have a place after {MOST_DRAWS} draws");
}

fn addresses_known(node: &mut Daemon) -> usize {
    let tables = node.expect("getrawaddrman", &json!([]));
    tables["new"].as_object().unwrap().len()
}

fn node_told_of_the_addresses(name: &str, options: &[&str]) -> Daemon {
    let mut node = Daemon::start_with(name, &["-connect=0"]);
    for address in ADDRESSES {
        let added = node.expect("addpeeraddress", &json!([address, 8_333]));
        assert_eq!(added["success"], true, "{address}");
    }
    let file = node.directory.join("regtest").join(MAP_FILE_NAME);
    node.restart_after(options, || std::fs::write(&file, MAP).unwrap());
    node
}

/// The network of each of the addresses above, as the operator sees it.
fn networks_shown(node: &mut Daemon) -> Vec<Value> {
    let tables = node.expect("getrawaddrman", &json!([]));
    let table = tables["new"].as_object().unwrap();
    let network_of = |address: &&str| {
        let shown = table.values().find(|one| one["address"] == *address);
        shown.unwrap()["mapped_as"].clone()
    };
    ADDRESSES.iter().map(network_of).collect()
}

#[test]
fn passing_each_address_is_shown_with_the_network_that_announces_it() {
    let mut node = node_with("as-map", &WITH_THE_MAP);

    let expected = [json!(7), json!(7), json!(70_000), json!(9), Value::Null];
    assert_eq!(networks_shown(&mut node), expected);
    let network = node.expect("getnetworkinfo", &json!([]));
    assert_eq!(network["asmap_version"], VERSION);
}

/// Without the option, or with a no, the addresses are grouped by their ranges, and nothing is said of a map.
#[test]
fn neutral_without_a_map_no_network_is_shown() {
    for options in [&["-connect=0"][..], &["-connect=0", "-noasmap"][..]] {
        let mut node = node_with("as-map-none", options);

        assert_eq!(
            networks_shown(&mut node),
            vec![Value::Null; ADDRESSES.len()]
        );
        let network = node.expect("getnetworkinfo", &json!([]));
        assert_eq!(network["asmap_version"], Value::Null);
        assert!(node.log().contains("Using /16 prefix for IP bucketing"));
    }
}

/// The node does not start without the map asked for: it says which file it wanted.
#[test]
fn breaking_a_map_that_is_missing_or_damaged_stops_the_start() {
    let directory = daemon::fresh_directory("as-map-refused");
    let chain_directory = directory.join("regtest");
    std::fs::create_dir_all(&chain_directory).unwrap();
    let damaged = chain_directory.join("damaged.map");
    std::fs::write(&damaged, &MAP[1..]).unwrap();
    let missing = chain_directory.join("missing.map");
    let cases = [
        (
            "-asmap=missing.map",
            format!("Error: Could not find asmap file \"{}\"", missing.display()),
        ),
        (
            "-asmap=damaged.map",
            format!(
                "Error: Could not parse asmap file \"{}\"",
                damaged.display()
            ),
        ),
        (
            "-asmap",
            "Error: Embedded asmap data not available".to_owned(),
        ),
    ];
    for (option, expected) in cases {
        let refusal = refusal_to_go_on(Network::Regtest, &directory, &["-connect=0", option]);
        assert_eq!(refusal.trim_end(), expected);
    }
}

/// A whole path is taken as it is.
#[test]
fn inverse_a_map_given_by_its_whole_path_is_the_same_map() {
    let mut node = Daemon::start_with("as-map-path", &["-connect=0"]);
    let file = node.directory.join("elsewhere.map");
    std::fs::write(&file, MAP).unwrap();
    let option = format!("-asmap={}", file.display());

    node.restart_after(&["-connect=0", &option], || {});

    let network = node.expect("getnetworkinfo", &json!([]));
    assert_eq!(network["asmap_version"], VERSION);
}

/// The log says which map is used, then what it makes of the addresses that the node knows.
#[test]
fn derived_the_log_counts_the_networks_of_the_addresses_known() {
    let node = node_with("as-map-told", &WITH_THE_MAP);

    let log = node.log();
    assert!(log.contains(&format!("Using asmap version {VERSION} for IP bucketing")));
    let counted =
        "ASMap Health Check: 5 clearnet peers are mapped to 3 ASNs with 1 peers being unmapped";
    assert!(log.contains(counted), "{log}");
}
