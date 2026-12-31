//! A peer whose connection is open and that has not said who it is: what an operator sees of it, and does with it.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use std::io::Read;
use std::net::TcpStream;
use std::thread;
use std::time::{Duration, Instant};

use daemon::{Daemon, local_ports::unused_local_port};
use serde_json::{Value, json};

const WITHIN: Duration = Duration::from_secs(20);
const POLL: Duration = Duration::from_millis(20);
/// Long enough for a node to dial an address several times.
const A_FEW_DIALS: Duration = Duration::from_secs(3);
/// What the node answers when nobody it is connected to is the one named.
const NOT_CONNECTED_CODE: i64 = -29;

/// A node that takes connections, and where it does.
struct Listener {
    node: Daemon,
    port: u16,
}

impl Listener {
    fn new(name: &str, options: &[&str]) -> Listener {
        let port = unused_local_port();
        let bind = format!("-bind=127.0.0.1:{port}");
        let mut all = vec!["-listen=1", bind.as_str()];
        all.extend(options);
        let node = Daemon::start_with(name, &all);
        Listener { node, port }
    }

    /// Opens a connection, and says nothing on it.
    fn silent_connection(&self) -> TcpStream {
        let connection = TcpStream::connect(("127.0.0.1", self.port)).unwrap();
        connection.set_read_timeout(Some(WITHIN)).unwrap();
        connection
    }

    fn peers(&mut self) -> Vec<Value> {
        let peers = self.node.expect("getpeerinfo", &json!([]));
        peers.as_array().unwrap().clone()
    }

    fn wait_for_peers(&mut self, count: usize) -> Vec<Value> {
        let started = Instant::now();
        loop {
            let peers = self.peers();
            if peers.len() == count {
                return peers;
            }
            assert!(started.elapsed() < WITHIN, "{count} peers never shown");
            thread::sleep(POLL);
        }
    }
}

#[test]
fn passing_a_peer_is_shown_as_soon_as_its_connection_is_open() {
    let mut listener = Listener::new("opening-shown", &[]);
    let silent = listener.silent_connection();
    let peer = listener.wait_for_peers(1).remove(0);
    assert_eq!(peer["addr"], silent.local_addr().unwrap().to_string());
    assert_eq!(peer["inbound"], true);
    assert_eq!(peer["version"], 0);
    assert_eq!(peer["subver"], "");
    assert_eq!(peer["servicesnames"], json!([]));
    assert_eq!(peer["synced_headers"], -1);
    assert_eq!(peer["transport_protocol_type"], "detecting");
}

#[test]
fn breaking_a_peer_that_left_without_a_word_is_not_shown_and_cannot_be_left() {
    let mut listener = Listener::new("opening-gone", &[]);
    let silent = listener.silent_connection();
    let peer = listener.wait_for_peers(1).remove(0);
    drop(silent);
    listener.wait_for_peers(0);
    let nobody = json!(["", peer["id"]]);
    listener.node.assert_refused(
        "disconnectnode",
        &nobody,
        NOT_CONNECTED_CODE,
        "Node not found in connected nodes",
    );
}

#[test]
fn neutral_an_address_that_does_not_answer_is_not_a_peer() {
    let mut listener = Listener::new("opening-unreachable", &[]);
    let nobody = format!("127.0.0.1:{}", unused_local_port());
    listener.node.expect("addnode", &json!([nobody, "add"]));
    let started = Instant::now();
    while started.elapsed() < A_FEW_DIALS {
        assert_eq!(listener.peers(), Vec::<Value>::new());
        thread::sleep(POLL);
    }
}

#[test]
fn inverse_a_peer_is_left_on_demand_before_it_says_who_it_is() {
    let mut listener = Listener::new("opening-left", &[]);
    let mut silent = listener.silent_connection();
    let peer = listener.wait_for_peers(1).remove(0);
    listener
        .node
        .expect("disconnectnode", &json!(["", peer["id"]]));
    let mut unread = Vec::new();
    silent.read_to_end(&mut unread).unwrap();
    assert_eq!(listener.peers(), Vec::<Value>::new());
}

#[test]
fn derived_the_count_of_connections_and_the_transport_agree_with_the_list() {
    let mut listener = Listener::new("opening-counted", &["-v2transport=0"]);
    let _silent = [listener.silent_connection(), listener.silent_connection()];
    let peers = listener.wait_for_peers(2);
    assert_eq!(listener.node.expect("getconnectioncount", &json!([])), 2);
    let known = listener.node.expect("getnetworkinfo", &json!([]));
    assert_eq!(known["connections_in"], 2);
    for peer in &peers {
        assert_eq!(peer["transport_protocol_type"], "v1");
        assert_eq!(peer["session_id"], "");
    }
    assert!(peers[0]["id"].as_u64() < peers[1]["id"].as_u64());
}

/// The two commands say the same of a node added by hand that has not said who it is.
#[test]
fn inverse_a_node_added_by_hand_is_connected_for_both_commands_at_once() {
    let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = silent.local_addr().unwrap().to_string();
    let mut node = Listener::new("opening-added", &["-connect=0"]);
    node.node.expect("addnode", &json!([address, "add"]));
    let _connection = silent.accept().unwrap();
    assert_eq!(node.wait_for_peers(1)[0]["addr"], address);
    let added = node.node.expect("getaddednodeinfo", &json!([address]));
    assert_eq!(added[0]["connected"], true);
    assert_eq!(added[0]["addresses"][0]["connected"], "outbound");
}

/// The command answers once the connection is open, and not before: whoever looks at the peers then finds the one just called.
#[test]
fn derived_a_node_tried_once_is_among_the_peers_when_the_command_answers() {
    const CALLS: usize = 20;
    let mut node = Listener::new("opening-once", &["-connect=0"]);
    let mut called = Vec::with_capacity(CALLS);
    for count in 1..=CALLS {
        let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = silent.local_addr().unwrap().to_string();
        node.node.expect("addnode", &json!([address, "onetry"]));
        assert_eq!(node.peers().len(), count);
        called.push(silent);
    }
}

/// A node that takes no connection is no fault of the command, which answers all the same.
#[test]
fn breaking_a_node_tried_once_that_does_not_answer_leaves_no_peer() {
    let mut node = Listener::new("opening-once-refused", &["-connect=0"]);
    let nobody = format!("127.0.0.1:{}", unused_local_port());

    let answer = node.node.expect("addnode", &json!([nobody, "onetry"]));

    assert_eq!(answer, Value::Null);
    assert_eq!(node.peers(), Vec::<Value>::new());
}
