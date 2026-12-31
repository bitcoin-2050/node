//! Tests of `-netinfo`: the dashboard for known replies.

use super::{NetinfoContext, NetinfoSelection, netinfo_help};
use crate::chain::ChainName;
use crate::tools::cli::CliError;
use crate::tools::univalue::{JsonValue, parse};

const PEERS: &str = r#"[{"id":0,"addr":"127.0.0.1:18444","network":"not_publicly_routable","inbound":false,"connection_type":"manual","relaytxes":true,"servicesnames":["NETWORK","WITNESS","NETWORK_LIMITED"],"version":70016,"subver":"/Satoshi:32.1.0/","conntime":0,"last_block":0,"lastrecv":0,"lastsend":0,"last_transaction":0,"minping":0.000123,"pingtime":0.000456,"addr_processed":0,"addr_rate_limited":0,"addr_relay_enabled":true,"transport_protocol_type":"v2","bip152_hb_from":true,"bip152_hb_to":false},
{"id":7,"addr":"192.0.2.10:8333","network":"ipv4","inbound":true,"connection_type":"inbound","relaytxes":false,"servicesnames":["NETWORK","BLOOM","WITNESS","COMPACT_FILTERS","P2P_V2"],"version":70015,"subver":"/Satoshi:0.20.1/","conntime":0,"last_block":0,"lastrecv":0,"lastsend":0,"last_transaction":0,"minping":0.0042,"pingtime":1500.0,"addr_processed":12,"addr_rate_limited":3,"addr_relay_enabled":false,"transport_protocol_type":"v1","bip152_hb_from":false,"bip152_hb_to":true,"mapped_as":64512},
{"id":12,"addr":"[2001:db8::1]:8333","network":"ipv6","inbound":false,"connection_type":"block-relay-only","relaytxes":false,"servicesnames":[],"version":70016,"subver":"","conntime":0,"last_block":0,"lastrecv":0,"lastsend":0,"last_transaction":0,"addr_processed":0,"addr_rate_limited":0,"addr_relay_enabled":false,"transport_protocol_type":"detecting","bip152_hb_from":false,"bip152_hb_to":false}]"#;

fn network_info(version: u32, local_addresses: &str) -> String {
    format!(
        r#"{{"version":{version},"subversion":"/Satoshi:32.1.0/","protocolversion":70016,"localservicesnames":["NETWORK","WITNESS","NETWORK_LIMITED","P2P_V2"],"networks":[{{"name":"ipv4","reachable":true}},{{"name":"ipv6","reachable":true}},{{"name":"onion","reachable":false}}],"localaddresses":{local_addresses}}}"#
    )
}

fn batch(network: &str) -> JsonValue {
    let text = format!(
        r#"[{{"result":{PEERS},"error":null,"id":0}},{{"result":{network},"error":null,"id":1}}]"#
    );
    parse(text.as_bytes()).unwrap()
}

fn context() -> NetinfoContext {
    NetinfoContext {
        chain: ChainName::Regtest,
        now_seconds: 1_766_000_000,
    }
}

fn dashboard(levels: &[&str], network: &str) -> Result<String, CliError> {
    let arguments: Vec<Vec<u8>> = levels.iter().map(|word| word.as_bytes().to_vec()).collect();
    let mut selection = NetinfoSelection::default();
    selection.prepare_request(&arguments)?;
    let reply = selection.process_reply(&batch(network), &context())?;
    Ok(String::from_utf8(reply.get("result").get_text()?.to_vec()).unwrap())
}

fn header(services: &str) -> String {
    format!(
        "Bitcoin 2050 client v{} regtest - server 70016/Satoshi:32.1.0/{services}\n\n",
        env!("CARGO_PKG_VERSION")
    )
}

const COUNTS: &str = "         ipv4    ipv6     npr   total   block  manual\nin          1       0       0       1\nout         0       1       1       2       1       1\ntotal       1       1       1       3";

#[test]
fn passing_level_zero_counts_peers_by_network() {
    let text = dashboard(&[], &network_info(320_100, "[]")).unwrap();
    assert_eq!(
        text,
        format!(
            "{}{COUNTS}\n\nLocal services: network, witness, network limited, p2p v2\n\nLocal addresses: n/a\n",
            header("")
        )
    );
}

#[test]
fn passing_level_two_lists_the_peers_sorted_with_their_addresses() {
    let text = dashboard(&["2"], &network_info(320_100, "[]")).unwrap();
    let listing = "<->   type   net   serv  v  mping   ping send recv  txn  blk  hb addrp addrl  age  asmap id address            \n in         ipv4  nbwc2  1      4      -              *       .     12     3       64512  7 192.0.2.10:8333    \nout  block  ipv6                                      *              .                   12 [2001:db8::1]:8333 \nout manual   npr    nwl  2      0      0                       *                          0 127.0.0.1:18444    \n                               ms     ms  sec  sec  min  min                  min\n\n";
    assert_eq!(
        text,
        format!(
            "{}{listing}{COUNTS}\n\nLocal addresses: n/a\n",
            header(" - services nwl2")
        )
    );
}

#[test]
fn breaking_levels_and_outonly_out_of_the_rules_are_refused_with_its_reason() {
    let network = network_info(320_100, "[]");
    let cases: [(&[&str], &str); 4] = [
        (
            &["256"],
            "invalid -netinfo level argument: 256\nFor more information, run: bitcoin2050-cli -netinfo help",
        ),
        (
            &["-1"],
            "invalid -netinfo level argument: -1\nFor more information, run: bitcoin2050-cli -netinfo help",
        ),
        (
            &["1", "x"],
            "invalid -netinfo outonly argument: x\nFor more information, run: bitcoin2050-cli -netinfo help",
        ),
        (
            &["0", "outonly"],
            "invalid -netinfo outonly argument: outonly\nThe outonly argument is only valid for a level greater than 0 (the first argument). For more information, run: bitcoin2050-cli -netinfo help",
        ),
    ];
    for (levels, message) in cases {
        assert_eq!(
            dashboard(levels, &network),
            Err(CliError::Runtime(message.to_owned())),
            "{levels:?}"
        );
    }
    assert_eq!(
        dashboard(&[], &network_info(200_000, "[]")),
        Err(CliError::Runtime(
            "-netinfo requires a node of version 0.21.0 or later".to_owned()
        ))
    );
}

#[test]
fn neutral_a_level_above_four_reads_as_four() {
    let network = network_info(320_100, "[]");
    assert_eq!(dashboard(&["255"], &network), dashboard(&["4"], &network));
    assert_eq!(
        dashboard(&["4", "o"], &network),
        dashboard(&["4", "outonly"], &network)
    );
}

#[test]
fn inverse_outonly_drops_inbound_peers_from_the_listing_but_not_from_the_counts() {
    let text = dashboard(&["4", "outonly"], &network_info(320_100, "[]")).unwrap();
    let listing = "<->   type   net   serv  v  mping   ping send recv  txn  blk  hb addrp addrl  age id address            version\nout  block  ipv6                                      *              .            12 [2001:db8::1]:8333 70016\nout manual   npr    nwl  2      0      0                       *                   0 127.0.0.1:18444    70016/Satoshi:32.1.0/\n                               ms     ms  sec  sec  min  min                  min\n\n";
    assert_eq!(
        text,
        format!(
            "{}{listing}{COUNTS}\n\nLocal addresses: n/a\n",
            header(" - services nwl2")
        )
    );
}

#[test]
fn derived_local_addresses_are_aligned_and_the_help_names_this_program() {
    let addresses = r#"[{"address":"203.0.113.7","port":18444,"score":4},{"address":"2001:db8::7","port":18444,"score":1}]"#;
    let text = dashboard(&[], &network_info(320_100, addresses)).unwrap();
    assert!(text.ends_with("\n\nLocal addresses\n203.0.113.7     port  18444    score      4\n2001:db8::7     port  18444    score      1"));
    let help = netinfo_help();
    assert!(help.starts_with("-netinfo (level [outonly]) | help\n\n"));
    assert!(help.ends_with("> bitcoin2050-cli -netinfo help\n"));
    assert!(!help.contains("bitcoin-cli"));
}

/// `getnetworkinfo` of a server with `version` and `subversion`, the other fields.
fn network_info_of(version: u32, subversion: &str) -> String {
    network_info(version, "[]").replace("/Satoshi:32.1.0/", subversion)
}

/// A node that says a version below the minimum of 209900.
#[test]
fn passing_our_node_is_accepted_by_its_user_agent() {
    let our_node_agent = format!("/Bitcoin2050:{}/", env!("CARGO_PKG_VERSION"));
    let text = dashboard(&[], &network_info_of(100, &our_node_agent)).unwrap();
    let expected_header = header("").replace("/Satoshi:32.1.0/", &our_node_agent);
    assert!(
        text.starts_with(&format!("{expected_header}{COUNTS}")),
        "{text}"
    );
}

/// Only our node's user agent lifts the minimum: another server below it is refused in the words,
/// whatever it names itself.
#[test]
fn breaking_another_old_server_stays_refused_with_its_reason() {
    let refusal = Err(CliError::Runtime(
        "-netinfo requires a node of version 0.21.0 or later".to_owned(),
    ));
    for subversion in [
        "/Satoshi:0.20.1/",
        "/Bitcoin2050/",
        "Bitcoin2050:1.0.0/",
        "",
    ] {
        assert_eq!(
            dashboard(&[], &network_info_of(100, subversion)),
            refusal,
            "{subversion}"
        );
    }
}

/// Recognising our node changes nothing for the servers at or above the minimum.
#[test]
fn neutral_a_server_at_the_minimum_version_is_laid_out_as_before() {
    let text = dashboard(&[], &network_info_of(209_900, "/Satoshi:0.21.0/")).unwrap();
    assert!(text.starts_with(&header("").replace("32.1.0", "0.21.0")));
}

/// The prefix recognised is the start of the user agent our node announces to its peers and writes
/// in `getnetworkinfo`'s `subversion`.
#[test]
fn derived_the_recognised_prefix_is_our_nodes_user_agent() {
    let prefix = super::OUR_NODE_USER_AGENT_PREFIX.as_bytes();
    assert!(crate::handshake::NODE_USER_AGENT.starts_with(prefix));
}
