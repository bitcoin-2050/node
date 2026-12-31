//! A host that a node asks for the addresses it knows: shown among the peers while it answers, and left like one.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
mod support;

use std::net::{Ipv4Addr, TcpListener};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bitcoin2050::address::{AddressEncoding, AddressMessage, GossipedAddress, NetworkAddress};
use bitcoin2050::handshake::NODE_SERVICES;
use bitcoin2050_p2p::command::CommandName;
use bitcoin2050_p2p::message::{MessageFrame, ServiceFlags};
use daemon::Daemon;
use serde_json::{Value, json};
use support::RegtestChain;
use support::rpc_client;
use support::scripted_peer::ScriptedPeer;

const WITHIN: Duration = Duration::from_secs(30);
const POLL: Duration = Duration::from_millis(20);
/// How long the node waits for the addresses, and a little more.
const PAST_THE_PATIENCE_SECONDS: u64 = 5 * 60 + 5;
const NOW_SECONDS: u64 = 1_800_000_000;

fn unix_seconds_now() -> u32 {
    let since_1970 = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    u32::try_from(since_1970.as_secs()).unwrap()
}

fn has_heard(host: &ScriptedPeer, command: &str) -> bool {
    host.heard.iter().any(|heard| heard == command)
}

/// A node, and a host that it asks for addresses.
struct Asked {
    node: Daemon,
    host: ScriptedPeer,
    host_address: String,
}

impl Asked {
    /// The host offers `services`, and has not greeted the node yet.
    fn new(name: &str, services: ServiceFlags) -> Asked {
        Asked::by_a_node_with(name, services, &[])
    }

    /// The same, of a node started with `options` too.
    fn by_a_node_with(name: &str, services: ServiceFlags, options: &[&str]) -> Asked {
        let every_option = [&["-connect=0", "-v2transport=0"], options].concat();
        let mut node = Daemon::start_with(name, &every_option);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let host_address = listener.local_addr().unwrap().to_string();
        let asked = json!([host_address, "addr-fetch", false]);
        node.expect("addconnection", &asked);
        let mut host = ScriptedPeer::accept(&listener, &RegtestChain::new());
        host.services = services;
        Asked {
            node,
            host,
            host_address,
        }
    }

    /// The host has said who it is, and was asked for the addresses it knows.
    fn greeted(name: &str) -> Asked {
        let mut asked = Asked::new(name, NODE_SERVICES);
        assert!(
            asked
                .host
                .serve_until(WITHIN, |host| has_heard(host, "getaddr"))
        );
        asked
    }

    fn shown_peers(&mut self) -> Vec<Value> {
        let peers = self.node.expect("getpeerinfo", &json!([]));
        peers.as_array().unwrap().clone()
    }

    fn wait_until_no_peer_is_shown(&mut self) {
        let deadline = Instant::now() + WITHIN;
        while !self.shown_peers().is_empty() {
            assert!(Instant::now() < deadline, "the host is still shown");
            thread::sleep(POLL);
        }
    }

    fn tell_addresses(&mut self, count: u8) {
        let mut addresses = Vec::new();
        for last_octet in 1..=count {
            addresses.push(GossipedAddress {
                time_seconds: unix_seconds_now(),
                services: NODE_SERVICES,
                address: NetworkAddress::Ipv4(Ipv4Addr::new(8, last_octet, 8, 8)),
                port: 18_444,
            });
        }
        let encoding = AddressEncoding::Addr;
        let payload = AddressMessage::new(encoding, addresses).unwrap().encode();
        self.host.send_frame(&MessageFrame {
            command: CommandName::from_text(encoding.command_text()).unwrap(),
            payload,
        });
    }

    /// Whether the node closes the connection.
    fn is_left(&mut self) -> bool {
        self.host.serve_until(WITHIN, |host| host.is_closed)
    }
}

#[test]
fn passing_a_host_asked_for_addresses_is_shown_until_it_told_them() {
    let mut asked = Asked::greeted("fetch-shown");

    asked.tell_addresses(1);
    let peer = asked.shown_peers().remove(0);
    assert_eq!(peer["connection_type"], "addr-fetch");
    assert_eq!(peer["addr"], asked.host_address);
    assert_eq!(peer["inbound"], false);
    assert!(peer["version"].as_u64().unwrap() > 0);
    assert_eq!(asked.node.expect("getconnectioncount", &json!([])), 1);

    asked.tell_addresses(3);
    assert!(asked.is_left());
    asked.wait_until_no_peer_is_shown();
    let known = asked.node.expect("getnodeaddresses", &json!([0]));
    assert_eq!(known.as_array().unwrap().len(), 3);
}

#[test]
fn breaking_a_host_that_serves_no_block_is_not_asked() {
    let mut asked = Asked::new("fetch-no-blocks", ServiceFlags::WITNESS);

    assert!(asked.is_left());

    assert!(!has_heard(&asked.host, "getaddr"));
    asked.wait_until_no_peer_is_shown();
    let log = asked.node.log();
    assert!(
        log.contains("does not offer the expected services"),
        "{log}"
    );
}

#[test]
fn neutral_a_host_asked_for_addresses_is_asked_for_nothing_else() {
    let mut asked = Asked::greeted("fetch-nothing-else");

    asked
        .node
        .expect("generatetodescriptor", &json!([1, "raw(51)"]));
    asked.tell_addresses(2);

    assert!(asked.is_left());
    for never in ["getheaders", "getdata", "headers", "inv", "cmpctblock"] {
        assert!(
            !has_heard(&asked.host, never),
            "{never}: {:?}",
            asked.host.heard
        );
    }
}

#[test]
fn inverse_a_host_asked_for_addresses_is_left_on_demand() {
    let mut asked = Asked::greeted("fetch-left");
    let peer = asked.shown_peers().remove(0);

    asked
        .node
        .expect("disconnectnode", &json!(["", peer["id"]]));

    assert!(asked.is_left());
    assert_eq!(asked.shown_peers(), Vec::<Value>::new());
}

/// The clock of the node says that five minutes went by: a host that tells nothing is not kept.
#[test]
fn derived_a_host_that_tells_nothing_is_left_after_a_while() {
    // The clock is set from the start: moved during the greeting, it would end the time given for it.
    let clock = format!("-mocktime={NOW_SECONDS}");
    let mut asked = Asked::by_a_node_with("fetch-silent", NODE_SERVICES, &[&clock]);
    assert!(
        asked
            .host
            .serve_until(WITHIN, |host| has_heard(host, "getaddr"))
    );

    asked.node.expect(
        "setmocktime",
        &json!([NOW_SECONDS + PAST_THE_PATIENCE_SECONDS]),
    );

    assert!(asked.is_left());
    asked.wait_until_no_peer_is_shown();
}
