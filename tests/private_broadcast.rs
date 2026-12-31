//! `-privatebroadcast`: a payment given to the node goes to a few peers through Tor, and nothing tells that it comes from here.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/fake_proxy.rs"]
mod fake_proxy;
#[path = "support/fake_router.rs"]
mod fake_router;
mod support;

use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::thread;
use std::time::{Duration, Instant};

use bitcoin2050::onion_address::OnionAddress;
use bitcoin2050::tx_relay::MSG_TX;
use bitcoin2050_p2p::command::CommandName;
use bitcoin2050_p2p::message::{
    InventoryEntry, InventoryList, MessageFrame, NetworkMessage, PeerAddress, PingNonce,
    RelayField, ServiceFlags,
};
use bitcoin2050_primitives::Transaction;
use daemon::{Daemon, Network, fresh_directory, refusal_to_start};
use fake_proxy::FakeProxy;
use fake_router::{FakeRouter, address_of, value_in};
use serde_json::{Value, json};
use support::RegtestChain;
use support::rpc_client::{self, RpcError};
use support::scripted_peer::ScriptedPeer;

const WITHIN: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(20);
/// Long enough for a connection that nobody wants to be opened.
const A_WHILE: Duration = Duration::from_secs(2);
/// To how many peers a payment goes at first.
const FIRST_PEERS: usize = 3;
/// The onion services that the node may know, and how many of them it does: two may have the same place in its book, and the
/// second is then not taken.
const ONION_COUNT: u8 = 16;
const KNOWN_COUNT: usize = 8;
const PORT: u16 = 18_444;
const FOREIGN_ADDRESS: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
const METHOD_NOT_FOUND: i64 = -32_601;
const NOT_THERE: i64 = -5;
const REJECTED: i64 = -26;

fn onion_host(number: u8) -> String {
    let mut key = [0x55; 32];
    key[0] = number;
    OnionAddress::from_public_key(key).to_string()
}

/// A node that knows onion services, all of them this test behind a proxy, and calls none by itself.
struct Scene {
    node: Daemon,
    proxy: FakeProxy,
    services: TcpListener,
    payment: Value,
    txid: Value,
}

impl Scene {
    fn new(name: &str) -> Scene {
        let services = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let place = services.local_addr().unwrap();
        let hosts: Vec<String> = (0..ONION_COUNT)
            .map(|number| format!("{}:{PORT}", onion_host(number)))
            .collect();
        let routes: Vec<(&str, SocketAddr)> =
            hosts.iter().map(|host| (host.as_str(), place)).collect();
        let proxy = FakeProxy::leading_to(&routes);
        let through_proxy = format!("-onion={}", proxy.address);
        let options = [
            "-privatebroadcast=1",
            through_proxy.as_str(),
            "-maxconnections=0",
            "-v2transport=0",
            "-debug=privatebroadcast",
        ];
        let mut node = Daemon::start_with(name, &options);
        let mut known_count = 0;
        for number in 0..ONION_COUNT {
            let added = node.expect("addpeeraddress", &json!([onion_host(number), PORT]));
            known_count += usize::from(added["success"] == json!(true));
            if known_count == KNOWN_COUNT {
                break;
            }
        }
        assert_eq!(known_count, KNOWN_COUNT);
        let payment = a_payment_of(&mut node);
        let decoded = node.expect("decoderawtransaction", &json!([payment]));
        Scene {
            node,
            proxy,
            services,
            payment,
            txid: decoded["txid"].clone(),
        }
    }

    fn send(&mut self) {
        let sent = self
            .node
            .expect("sendrawtransaction", &json!([self.payment]));
        assert_eq!(sent, self.txid);
    }

    /// The peer at the other end of the node's connection number `position`, of those since the start.
    fn peer(&self, position: usize) -> ScriptedPeer {
        let has_come = |hosts: &[String]| hosts.len() >= position;
        assert!(self.proxy.wait_for(WITHIN, has_come), "never called");
        let mut peer = ScriptedPeer::accept(&self.services, &RegtestChain::new());
        peer.relay = RelayField::Present(1);
        peer
    }

    /// What the node says of its payments on their way.
    fn on_their_way(&mut self) -> Vec<Value> {
        let info = self.node.expect("getprivatebroadcastinfo", &json!([]));
        info["transactions"].as_array().unwrap().clone()
    }

    fn wait_until_nobody_is_connected(&mut self) {
        let deadline = Instant::now() + WITHIN;
        while self.node.expect("getconnectioncount", &json!([])) != 0 {
            assert!(Instant::now() < deadline, "a peer is still connected");
            thread::sleep(POLL);
        }
    }
}

/// A payment signed by a wallet of the node, not sent.
fn a_payment_of(node: &mut Daemon) -> Value {
    node.expect("createwallet", &json!(["payer"]));
    let address = node.expect("getnewaddress", &json!([]));
    node.expect("generatetoaddress", &json!([101, address]));
    let coin = node.expect("listunspent", &json!([]))[0].clone();
    let spent = json!([{"txid": coin["txid"], "vout": coin["vout"]}]);
    let outputs = json!([{FOREIGN_ADDRESS: 49.999}]);
    let made = node.expect("createrawtransaction", &json!([spent, outputs]));
    node.expect("signrawtransactionwithwallet", &json!([made]))["hex"].clone()
}

fn bytes_of(payment: &Value) -> Vec<u8> {
    bitcoin::hex::FromHex::from_hex(payment.as_str().unwrap()).unwrap()
}

fn entry_of(payment: &Value) -> InventoryEntry {
    let transaction = Transaction::decode_exact(&bytes_of(payment)).unwrap();
    InventoryEntry {
        kind: MSG_TX,
        hash: *transaction.txid().as_hash(),
    }
}

/// Asks for the payment it was told of, and hears the node to the end.
fn take_the_payment(peer: &mut ScriptedPeer, payment: &Value) {
    assert!(peer.serve_until(WITHIN, |peer| !peer.inventories.is_empty()));
    let asked = InventoryList::new(vec![entry_of(payment)]).unwrap();
    peer.send(&NetworkMessage::GetData(asked));
    assert!(peer.serve_until(WITHIN, |peer| peer.is_closed));
}

#[test]
fn passing_a_payment_goes_to_three_peers_and_to_no_mempool() {
    let mut scene = Scene::new("private-sent");
    scene.send();

    for position in 1..=FIRST_PEERS {
        let mut peer = scene.peer(position);
        take_the_payment(&mut peer, &scene.payment);
        assert_eq!(peer.heard, ["version", "verack", "inv", "tx", "ping"]);
        let given = &peer.given_to_a_light_wallet[0].payload;
        assert_eq!(given, &bytes_of(&scene.payment));
    }

    scene.wait_until_nobody_is_connected();
    assert_eq!(scene.node.expect("getrawmempool", &json!([])), json!([]));
    let sent = scene.on_their_way().remove(0);
    assert_eq!(sent["txid"], scene.txid);
    assert_eq!(sent["hex"], scene.payment);
    let peers = sent["peers"].as_array().unwrap();
    assert_eq!(peers.len(), FIRST_PEERS);
    assert!(peers.iter().all(|peer| peer["received"].is_u64()));
    thread::sleep(A_WHILE);
    assert_eq!(scene.proxy.hosts().len(), FIRST_PEERS);
}

/// The peer learns nothing of the node: neither from what it says first, nor by its questions.
#[test]
fn derived_nothing_on_such_a_connection_tells_which_node_it_is() {
    let mut scene = Scene::new("private-nameless");
    scene.send();
    let mut peer = scene.peer(1);
    assert!(peer.serve_until(WITHIN, |peer| !peer.inventories.is_empty()));

    let said = peer.their_version.clone().unwrap();
    assert_eq!(said.services, ServiceFlags::NONE);
    assert_eq!(said.timestamp_seconds, 0);
    assert_eq!(said.start_height, 0);
    assert_eq!(said.receiver, PeerAddress::UNSPECIFIED);
    assert_eq!(said.sender, PeerAddress::UNSPECIFIED);
    assert_eq!(said.relay, RelayField::Present(0));
    let own = scene.node.expect("getnetworkinfo", &json!([]))["subversion"].clone();
    assert_ne!(said.user_agent.to_display_text(), own.as_str().unwrap());

    peer.send(&NetworkMessage::Ping(PingNonce(7)));
    for command in ["getaddr", "mempool"] {
        peer.send_frame(&MessageFrame {
            command: CommandName::from_text(command).unwrap(),
            payload: Vec::new(),
        });
    }
    take_the_payment(&mut peer, &scene.payment);
    assert_eq!(peer.heard, ["version", "verack", "inv", "tx", "ping"]);
    let shown = scene.node.expect("getpeerinfo", &json!([]));
    for connected in shown.as_array().unwrap() {
        assert_eq!(connected["connection_type"], "private-broadcast");
    }
}

/// One that wants no payment is left at once, and one that asks for another gets none; the first one has a peer in its place.
#[test]
fn breaking_a_peer_that_wants_another_thing_is_left() {
    let mut scene = Scene::new("private-refused");
    scene.send();

    let mut unwilling = scene.peer(1);
    unwilling.relay = RelayField::Present(0);
    assert!(unwilling.serve_until(WITHIN, |peer| peer.is_closed));
    assert_eq!(unwilling.heard, ["version"]);

    let mut curious = scene.peer(2);
    assert!(curious.serve_until(WITHIN, |peer| !peer.inventories.is_empty()));
    let mut another = entry_of(&scene.payment);
    another.hash = bitcoin2050_primitives::Hash256::from_bytes([7; 32]);
    let asked = InventoryList::new(vec![another]).unwrap();
    curious.send(&NetworkMessage::GetData(asked));
    assert!(curious.serve_until(WITHIN, |peer| peer.is_closed));
    assert_eq!(curious.heard, ["version", "verack", "inv"]);

    let in_its_place = |hosts: &[String]| hosts.len() == FIRST_PEERS + 1;
    assert!(scene.proxy.wait_for(WITHIN, in_its_place));
}

/// Without a way to Tor, or with peers named, the payments would say where they come from: the node does not start.
#[test]
fn breaking_a_node_that_could_not_hide_does_not_start() {
    let requested = "Private broadcast of own transactions requested (-privatebroadcast)";
    let cases = [
        (
            vec!["-listenonion=0"],
            "none of Tor or I2P networks is reachable",
        ),
        (
            vec!["-proxy=127.0.0.1:1", "-connect=127.0.0.1:1"],
            "-connect is also configured",
        ),
    ];
    for (options, reason) in cases {
        let directory = fresh_directory("private-no-start");
        let mut arguments = vec!["-privatebroadcast"];
        arguments.extend(options);

        let told = refusal_to_start(Network::Regtest, &directory, &arguments);

        assert!(told.contains(requested) && told.contains(reason), "{told}");
    }
}

/// Without Tor, a payment goes to the peers of I2P: each is called from a new address, though the node has one where others find it.
#[test]
fn inverse_a_payment_leaves_through_i2p_from_another_address_than_the_nodes() {
    let services = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let place = services.local_addr().unwrap();
    let seeds = 10..10 + ONION_COUNT;
    let places: Vec<(u8, SocketAddr)> = seeds.clone().map(|seed| (seed, place)).collect();
    let router = FakeRouter::leading_to(&places);
    let bridge = format!("-i2psam={}", router.address);
    let options = [
        "-privatebroadcast=1",
        bridge.as_str(),
        "-i2pacceptincoming=1",
        "-maxconnections=0",
        "-v2transport=0",
    ];
    let mut node = Daemon::start_with("private-i2p", &options);
    for seed in seeds {
        node.expect("addpeeraddress", &json!([address_of(seed).to_string(), 0]));
    }
    router.wait_for("STREAM ACCEPT", 1, WITHIN);
    let payment = a_payment_of(&mut node);

    node.expect("sendrawtransaction", &json!([payment]));

    let mut peer = ScriptedPeer::accept(&services, &RegtestChain::new());
    peer.relay = RelayField::Present(1);
    take_the_payment(&mut peer, &payment);
    let mut new_sessions = router.wait_for("SESSION CREATE", 2, WITHIN);
    new_sessions.retain(|session| session.contains("DESTINATION=TRANSIENT"));
    let new_names: Vec<String> = new_sessions
        .iter()
        .map(|session| value_in(session, "ID="))
        .collect();
    for call in router.wait_for("STREAM CONNECT", 1, WITHIN) {
        assert!(new_names.contains(&value_in(&call, "ID=")), "{call}");
    }
}

/// Without the option, a payment goes to the mempool, and the two calls say that nothing is sent in private.
#[test]
fn neutral_without_the_option_a_payment_goes_the_usual_way() {
    let mut node = Daemon::start("private-off");
    let payment = a_payment_of(&mut node);

    let txid = node.expect("sendrawtransaction", &json!([payment]));

    assert_eq!(node.expect("getrawmempool", &json!([])), json!([txid]));
    let reason = "Private broadcast is not enabled. Ensure you're running the node with -privatebroadcast=1.";
    node.assert_refused(
        "getprivatebroadcastinfo",
        &json!([]),
        METHOD_NOT_FOUND,
        reason,
    );
    node.assert_refused(
        "abortprivatebroadcast",
        &json!([txid]),
        METHOD_NOT_FOUND,
        reason,
    );
}

#[test]
fn neutral_a_payment_that_no_node_takes_is_not_sent() {
    let mut scene = Scene::new("private-not-valid");
    let mut spoilt = bytes_of(&scene.payment);
    // The last byte before the lock time: the witness, a key or a signature.
    let position = spoilt.len() - 5;
    spoilt[position] ^= 1;
    let spoilt_hex = bitcoin::hex::DisplayHex::to_lower_hex_string(&spoilt[..]);

    let refused = scene
        .node
        .call("sendrawtransaction", &json!([spoilt_hex]))
        .unwrap_err();

    assert!(
        matches!(refused, RpcError::Remote { code: REJECTED, .. }),
        "{refused:?}"
    );

    thread::sleep(A_WHILE);
    assert_eq!(scene.on_their_way(), Vec::<Value>::new());
    assert_eq!(scene.proxy.hosts(), Vec::<String>::new());
}

/// It comes back from the network: the node keeps it then, and tells its peers, as that of anybody else.
#[test]
fn inverse_a_payment_that_comes_back_is_one_among_others() {
    let mut scene = Scene::new("private-back");
    scene.send();
    let mut peers = Vec::new();
    for position in 1..=FIRST_PEERS {
        let mut peer = scene.peer(position);
        take_the_payment(&mut peer, &scene.payment);
        peers.push(peer);
    }
    assert_eq!(scene.on_their_way().len(), 1);

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let place = listener.local_addr().unwrap().to_string();
    scene.node.expect("addnode", &json!([place, "onetry"]));
    let mut stranger = ScriptedPeer::accept(&listener, &RegtestChain::new());
    assert!(stranger.serve_until(WITHIN, |peer| {
        peer.heard.iter().any(|heard| heard == "verack")
    }));
    stranger.send_frame(&MessageFrame {
        command: CommandName::from_text("tx").unwrap(),
        payload: bytes_of(&scene.payment),
    });

    let deadline = Instant::now() + WITHIN;
    while scene.node.expect("getrawmempool", &json!([])) != json!([scene.txid]) {
        assert!(Instant::now() < deadline, "the payment never came back");
        stranger.serve_once();
    }
    assert_eq!(scene.on_their_way(), Vec::<Value>::new());
}

#[test]
fn inverse_a_payment_aborted_is_sent_no_more() {
    let mut scene = Scene::new("private-aborted");
    scene.node.expect("setnetworkactive", &json!([false]));
    scene.send();
    assert_eq!(scene.on_their_way().len(), 1);

    let aborted = scene
        .node
        .expect("abortprivatebroadcast", &json!([scene.txid]));

    assert_eq!(aborted["removed_transactions"][0]["hex"], scene.payment);
    scene.node.assert_refused(
        "abortprivatebroadcast",
        &json!([scene.txid]),
        NOT_THERE,
        "Transaction not in private broadcast queue. Check getprivatebroadcastinfo.",
    );
    scene.node.expect("setnetworkactive", &json!([true]));
    thread::sleep(A_WHILE);
    assert_eq!(scene.proxy.hosts(), Vec::<String>::new());
}
