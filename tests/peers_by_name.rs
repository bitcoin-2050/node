//! Peers named by their host: `-connect`, `-addnode` and the command `addnode`, looked up by the
//! system, or by the proxy alone when there is one.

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

use std::net::TcpListener;
use std::thread;
use std::time::{Duration, Instant};

use daemon::Daemon;
use fake_proxy::FakeProxy;
use serde_json::{Value, json};

/// How long a test waits for what it expects: far more than a loaded machine needs.
const WITHIN: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(50);
/// A name that no name server knows (RFC 6761).
const UNKNOWN_NAME: &str = "nobody.invalid";
const NODE_ALREADY_ADDED: i64 = -23;
const NODE_NOT_ADDED: i64 = -24;
const NODE_NOT_CONNECTED: i64 = -29;

/// A node that others can reach, and the port it listens on.
fn listening(name: &str) -> (Daemon, u16) {
    let port = TcpListener::bind("127.0.0.1:0")
        .and_then(|listener| listener.local_addr())
        .unwrap()
        .port();
    let bind = format!("-bind=127.0.0.1:{port}");
    let node = Daemon::start_with(name, &["-connect=0", "-listen=1", &bind]);
    (node, port)
}

/// The peers of `daemon` once it has `count` of them.
fn peers_once(daemon: &mut Daemon, count: usize) -> Vec<Value> {
    let started = Instant::now();
    loop {
        let peers = daemon.expect("getpeerinfo", &json!([]));
        let peers = peers.as_array().unwrap().clone();
        if peers.len() == count || started.elapsed() > WITHIN {
            assert_eq!(peers.len(), count, "{peers:?}");
            return peers;
        }
        thread::sleep(POLL);
    }
}

#[test]
fn passing_connect_takes_the_name_of_a_host() {
    let (_node, port) = listening("name-connect-node");
    let name = format!("localhost:{port}");

    let mut daemon = Daemon::start_with("name-connect", &[&format!("-connect={name}")]);

    let peers = peers_once(&mut daemon, 1);
    assert_eq!(peers[0]["addr"], json!(name));
    assert_eq!(peers[0]["connection_type"], json!("manual"));
    // It is not one of the nodes added.
    assert_eq!(daemon.expect("getaddednodeinfo", &json!([])), json!([]));
}

/// An added node, by the option and by the command: shown with the address found, dialled again
/// when it leaves, and forgotten by the name it was given.
#[test]
fn inverse_a_node_added_by_its_name_is_shown_then_taken_out_by_it() {
    let (_node, port) = listening("name-added-node");
    let name = format!("localhost:{port}");
    let mut daemon = Daemon::start_with("name-added", &["-connect=0"]);

    daemon.expect("addnode", &json!([name, "add"]));

    peers_once(&mut daemon, 1);
    let shown = daemon.expect("getaddednodeinfo", &json!([name]));
    let address = format!("127.0.0.1:{port}");
    let expected = json!([{
        "addednode": name,
        "connected": true,
        "addresses": [{"address": address, "connected": "outbound"}],
    }]);
    assert_eq!(shown, expected);
    daemon.assert_refused(
        "addnode",
        &json!([name, "add"]),
        NODE_ALREADY_ADDED,
        "Error: Node already added",
    );
    daemon.expect("addnode", &json!([name, "remove"]));
    daemon.assert_refused(
        "getaddednodeinfo",
        &json!([name]),
        NODE_NOT_ADDED,
        "Error: Node has not been added.",
    );
    // The name it is shown by is the one it is known by.
    daemon.assert_refused(
        "disconnectnode",
        &json!([address]),
        NODE_NOT_CONNECTED,
        "Node not found in connected nodes",
    );
    daemon.expect("disconnectnode", &json!([name]));
    peers_once(&mut daemon, 0);
}

/// Two names of one node, and its address: one connection.
#[test]
fn derived_a_node_named_twice_is_connected_once() {
    let (_node, port) = listening("name-twice-node");
    let address = format!("-connect=127.0.0.1:{port}");
    let mut daemon = Daemon::start_with("name-twice", &[&address]);
    peers_once(&mut daemon, 1);

    daemon.expect("addnode", &json!([format!("localhost:{port}"), "add"]));

    let started = Instant::now();
    while started.elapsed() < WITHIN && !daemon.log().contains("connected to its address already") {
        thread::sleep(POLL);
    }
    peers_once(&mut daemon, 1);
    let shown = daemon.expect("getaddednodeinfo", &json!([]));
    assert_eq!(shown[0]["connected"], json!(true));
}

/// The other way round: known by its name, then added and tried by its address.
#[test]
fn neutral_the_address_of_a_peer_known_by_its_name_is_not_dialled_again() {
    let (_node, port) = listening("name-then-address-node");
    let connect = format!("-connect=localhost:{port}");
    let mut daemon = Daemon::start_with("name-then-address", &[&connect]);
    peers_once(&mut daemon, 1);

    let address = format!("127.0.0.1:{port}");
    daemon.expect("addnode", &json!([address, "onetry"]));
    daemon.expect("addnode", &json!([address, "add"]));

    let shown = daemon.expect("getaddednodeinfo", &json!([address]));
    assert_eq!(shown[0]["connected"], json!(true));
    peers_once(&mut daemon, 1);
}

/// Shown to the operator from the moment its connection opens, a peer known by its name has an address from then on, long before
/// it says who it is.
#[test]
fn breaking_a_peer_by_its_name_that_has_said_nothing_yet_is_not_dialled_by_its_address() {
    // The system takes the connections in, and nobody ever speaks on them.
    let silent_host = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = silent_host.local_addr().unwrap().to_string();
    let connect = format!(
        "-connect=localhost:{}",
        silent_host.local_addr().unwrap().port()
    );
    let mut daemon = Daemon::start_with("name-silent", &[&connect, "-debug=net"]);
    peers_once(&mut daemon, 1);

    daemon.expect("addnode", &json!([address, "onetry"]));
    daemon.expect("addnode", &json!([address, "add"]));

    // A dial is written before its command is answered.
    let dialled_by_address = format!("connection (manual) to {address}");
    assert!(
        !daemon.log().contains(&dialled_by_address),
        "{}",
        daemon.log()
    );
    let shown = daemon.expect("getaddednodeinfo", &json!([address]));
    assert_eq!(shown[0]["connected"], json!(true));
    peers_once(&mut daemon, 1);
}

/// A name that leads nowhere is kept, and tried again: a name server may know it later. The node runs.
#[test]
fn breaking_a_name_that_nobody_knows_stops_nothing() {
    let connect = format!("-connect={UNKNOWN_NAME}");
    let mut daemon = Daemon::start_with("name-unknown", &[&connect]);
    daemon.expect("addnode", &json!(["not/a/name", "add"]));

    let shown = daemon.expect("getaddednodeinfo", &json!([]));

    let expected = json!([{"addednode": "not/a/name", "connected": false, "addresses": []}]);
    assert_eq!(shown, expected);
    assert_eq!(daemon.expect("getconnectioncount", &json!([])), json!(0));
    daemon.assert_refused(
        "disconnectnode",
        &json!([UNKNOWN_NAME]),
        NODE_NOT_CONNECTED,
        "Node not found in connected nodes",
    );
}

/// Behind a proxy, the names go to it as they are, each of them: the system is never asked, and a name
/// server learns nothing.
#[test]
fn neutral_behind_a_proxy_the_names_are_looked_up_by_the_proxy_alone() {
    let proxy = FakeProxy::leading_nowhere();
    let option = format!("-proxy={}", proxy.address);
    let connect = format!("-connect={UNKNOWN_NAME}");
    let added = "-addnode=other.invalid:7";
    let mut daemon = Daemon::start_with("name-proxy", &[&option, &connect, added]);

    daemon.expect("addnode", &json!(["third.invalid", "onetry"]));

    let expected = [
        "nobody.invalid:18444".to_owned(),
        "other.invalid:7".to_owned(),
        "third.invalid:18444".to_owned(),
    ];
    let has_all = |hosts: &[String]| expected.iter().all(|name| hosts.contains(name));
    assert!(proxy.wait_for(WITHIN, has_all), "{:?}", proxy.hosts());
}
