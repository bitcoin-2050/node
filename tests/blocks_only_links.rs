//! The links that the node keeps for blocks alone: nothing on them may tell which transactions it knows, or somebody who follows
//! a transaction from node to node would find them. And the node that its operator wants for blocks alone, on every link.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
mod support;

use std::io::ErrorKind;
use std::net::Ipv4Addr;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bitcoin2050::address::{AddressEncoding, AddressMessage, GossipedAddress, NetworkAddress};
use bitcoin2050::compact_relay::BandwidthMode;
use bitcoin2050::handshake::REQUIRED_PEER_SERVICES;
use bitcoin2050::tx_relay::{MSG_TX, MSG_WTX};
use bitcoin2050_p2p::command::CommandName;
use bitcoin2050_p2p::message::{
    InventoryEntry, InventoryKind, InventoryList, MessageFrame, NetworkMessage, PingNonce,
    RelayField,
};
use bitcoin2050_primitives::Hash256;
use daemon::Daemon;
use serde_json::{Value, json};
use support::RegtestChain;
use support::recent_chain::recent_base_chain;
use support::rpc_client;
use support::running_node::listener;
use support::scripted_peer::{ScriptedPeer, header_of};

/// Far more than a loaded machine needs.
const WITHIN: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(50);
/// Four times the mean of the wait before a peer that the node called is told of a payment.
const LONG_ENOUGH_TO_BE_TOLD: Duration = Duration::from_secs(8);
/// A node calls the address it lacks at its next turn, a second later at most.
const LONG_ENOUGH_TO_CALL_AGAIN: Duration = Duration::from_secs(3);
/// How a block is asked for whole, with its witnesses, and in its short form.
const WHOLE_BLOCK: InventoryKind = InventoryKind::WITNESS_BLOCK;
const SHORT_BLOCK: InventoryKind = InventoryKind::from_bits(4);
const BLOCKS_ALONE: &str = "block-relay-only";
const FULL_RELAY: &str = "outbound-full-relay";
const FEELER: &str = "feeler";
/// What a link for blocks alone never hears: transactions, how to be told of them, and addresses.
const NEVER_SAID: [&str; 9] = [
    "tx",
    "inv",
    "feefilter",
    "mempool",
    "notfound",
    "sendtxrcncl",
    "getaddr",
    "addr",
    "addrv2",
];

/// A node at the tip of its chain, a payment ready that it has not seen, and its peers.
struct Scene {
    daemon: Daemon,
    payment_hex: String,
}

impl Scene {
    fn start(name: &str) -> Scene {
        Scene::start_with(name, &[])
    }

    fn start_with(name: &str, more_options: &[&str]) -> Scene {
        let mut options = vec!["-connect=0", "-fallbackfee=0.0002"];
        options.extend(more_options);
        let mut daemon = Daemon::start_with(name, &options);
        daemon.expect("createwallet", &json!(["payer"]));
        let own = daemon.expect("getnewaddress", &json!([]));
        daemon.expect("generatetoaddress", &json!([101, own]));
        let unfunded = daemon.expect(
            "createrawtransaction",
            &json!([[], [{own.as_str().unwrap(): 1}]]),
        );
        let funded = daemon.expect("fundrawtransaction", &json!([unfunded]));
        let signed = daemon.expect("signrawtransactionwithwallet", &json!([funded["hex"]]));
        Scene {
            daemon,
            payment_hex: signed["hex"].as_str().unwrap().to_owned(),
        }
    }

    /// A peer that the node calls for `purpose`, once the two have greeted each other.
    fn called(&mut self, purpose: &str) -> ScriptedPeer {
        let (listener, address) = listener();
        let target = json!([address.to_string(), purpose, false]);
        self.daemon.expect("addconnection", &target);
        let mut peer = ScriptedPeer::accept(&listener, &RegtestChain::new());
        peer.relay = RelayField::Present(1);
        wait_for_an_answer(&mut peer);
        peer
    }

    fn payment_bytes(&self) -> Vec<u8> {
        bitcoin::hex::FromHex::from_hex(&self.payment_hex).unwrap()
    }

    fn waiting_payments(&mut self) -> Value {
        self.daemon.expect("getrawmempool", &json!([]))
    }
}

/// The node has read all that `peer` sent before, and `peer` all that the node sent it before.
fn wait_for_an_answer(peer: &mut ScriptedPeer) {
    let count_of = |heard: &ScriptedPeer, command: &str| {
        let commands = heard.heard.iter();
        commands.filter(|said| *said == command).count()
    };
    assert!(peer.serve_until(WITHIN, |heard| count_of(heard, "verack") > 0));
    let answers_before = count_of(peer, "pong");
    peer.send(&NetworkMessage::Ping(PingNonce(2_050)));
    let is_answered = |heard: &ScriptedPeer| count_of(heard, "pong") > answers_before;
    assert!(peer.serve_until(WITHIN, is_answered));
}

fn payment_message(payload: Vec<u8>) -> MessageFrame {
    MessageFrame {
        command: CommandName::from_text("tx").unwrap(),
        payload,
    }
}

/// One address of the network, as a peer tells it.
fn address_message() -> MessageFrame {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let told = GossipedAddress {
        time_seconds: u32::try_from(now.as_secs()).unwrap(),
        services: REQUIRED_PEER_SERVICES,
        address: NetworkAddress::Ipv4(Ipv4Addr::new(9, 9, 9, 9)),
        port: 8_333,
    };
    let message = AddressMessage::new(AddressEncoding::AddrV2, vec![told]).unwrap();
    MessageFrame {
        command: CommandName::from_text("addrv2").unwrap(),
        payload: message.encode(),
    }
}

fn relay_said(peer: &ScriptedPeer) -> RelayField {
    peer.their_version.as_ref().unwrap().relay
}

/// The addresses told on a link for blocks alone are neither kept nor counted, and its peer stays; those of a full link are.
#[test]
fn breaking_the_addresses_told_on_a_link_for_blocks_alone_are_not_read() {
    let mut scene = Scene::start("blocks-link-addresses");
    let mut blocks_alone = scene.called(BLOCKS_ALONE);
    let mut full = scene.called(FULL_RELAY);

    for peer in [&mut blocks_alone, &mut full] {
        peer.send_frame(&address_message());
        wait_for_an_answer(peer);
    }

    let peers = scene.daemon.expect("getpeerinfo", &json!([]));
    let read_from = |position: usize| peers[position]["addr_processed"].as_u64();
    assert_eq!([read_from(0), read_from(1)], [Some(0), Some(1)], "{peers}");
}

/// What the log says of the peers that the node calls: one that asks it for addresses is told nothing, and one called to know whether it
/// is there is left once it answered.
#[test]
fn derived_the_log_says_why_a_peer_that_was_called_hears_nothing_or_is_left() {
    let mut scene = Scene::start("called-peers-log");
    let mut full = scene.called(FULL_RELAY);
    full.send_frame(&MessageFrame {
        command: CommandName::from_text("getaddr").unwrap(),
        payload: Vec::new(),
    });
    wait_for_an_answer(&mut full);

    let (listener, address) = listener();
    let target = json!([address.to_string(), FEELER, false]);
    scene.daemon.expect("addconnection", &target);
    let mut felt = ScriptedPeer::accept(&listener, &RegtestChain::new());
    assert!(felt.serve_until(WITHIN, |peer| peer.is_closed));

    let unanswered = "Ignoring \"getaddr\" from outbound-full-relay connection. peer=0";
    assert!(scene.daemon.log().contains(unanswered));
    // The thread of the call says it once the connection is closed.
    let done = format!("feeler connection completed, disconnecting {address}");
    let started = Instant::now();
    while !scene.daemon.log().contains(&done) {
        assert!(started.elapsed() < WITHIN, "{done}");
        thread::sleep(POLL);
    }
}

/// The node says so in its first words, and in what it tells its operator; the same peer called for everything is told otherwise.
#[test]
fn passing_the_node_says_that_a_link_for_blocks_alone_takes_no_transaction() {
    let mut scene = Scene::start("blocks-link-version");

    let blocks_alone = scene.called(BLOCKS_ALONE);
    let full = scene.called(FULL_RELAY);

    assert_eq!(relay_said(&blocks_alone), RelayField::Present(0));
    assert_eq!(relay_said(&full), RelayField::Present(1));
    let peers = scene.daemon.expect("getpeerinfo", &json!([]));
    assert_eq!(peers.as_array().map(Vec::len), Some(2));
    for peer in peers.as_array().unwrap() {
        let carries_all = peer["connection_type"] == FULL_RELAY;
        assert_eq!(peer["relaytxes"], carries_all, "{peer}");
    }
}

/// A payment made here goes to one and not to the other, which is still told of the next block.
#[test]
fn neutral_a_payment_is_never_told_on_a_link_for_blocks_alone() {
    let mut scene = Scene::start("blocks-link-silent");
    let mut blocks_alone = scene.called(BLOCKS_ALONE);
    let mut full = scene.called(FULL_RELAY);

    let payment_hex = scene.payment_hex.clone();
    scene
        .daemon
        .expect("sendrawtransaction", &json!([payment_hex]));

    let is_told = |peer: &ScriptedPeer| peer.heard.iter().any(|command| command == "inv");
    assert!(full.serve_until(WITHIN, is_told));
    blocks_alone.serve_until(LONG_ENOUGH_TO_BE_TOLD, |_peer| false);
    wait_for_an_answer(&mut blocks_alone);
    for said in &blocks_alone.heard {
        assert!(!NEVER_SAID.contains(&said.as_str()), "{said}");
    }
    let own = scene.daemon.expect("getnewaddress", &json!([]));
    scene.daemon.expect("generatetoaddress", &json!([1, own]));
    assert!(blocks_alone.serve_until(WITHIN, |peer| !peer.told_blocks.is_empty()));
}

/// The node said that it takes none: whoever sends one all the same, or names one, is left, and the payment is not taken.
#[test]
fn breaking_a_payment_sent_on_a_link_for_blocks_alone_ends_it() {
    let mut scene = Scene::start("blocks-link-breach");
    let mut sender = scene.called(BLOCKS_ALONE);
    let mut announcer = scene.called(BLOCKS_ALONE);

    sender.send_frame(&payment_message(scene.payment_bytes()));
    // It never said that it names them by `wtxid`.
    let named = InventoryEntry {
        kind: MSG_TX,
        hash: Hash256::from_bytes([7; 32]),
    };
    let named = InventoryList::new(vec![named]).unwrap();
    announcer.send(&NetworkMessage::Inventory(named));

    for peer in [&mut sender, &mut announcer] {
        assert!(peer.serve_until(WITHIN, |peer| peer.is_closed));
    }
    assert_eq!(scene.waiting_payments(), json!([]));
    let log = scene.daemon.log();
    for breach in ["transaction sent", "inv sent"] {
        let line = format!("{breach} in violation of protocol, disconnecting peer=");
        assert!(log.contains(&line), "{line}");
    }
}

/// The same payment on a link that carries everything is taken.
#[test]
fn inverse_a_payment_sent_on_a_full_link_is_taken() {
    let mut scene = Scene::start("full-link-payment");
    let mut full = scene.called(FULL_RELAY);

    full.send_frame(&payment_message(scene.payment_bytes()));
    wait_for_an_answer(&mut full);

    let started = Instant::now();
    while scene.waiting_payments() == json!([]) {
        assert!(started.elapsed() < WITHIN, "the payment was not taken");
        thread::sleep(POLL);
    }
    assert!(!full.is_closed);
}

/// Asked for a payment, the node does not even say that it has none to give.
#[test]
fn derived_a_question_about_a_payment_is_left_without_an_answer() {
    let mut scene = Scene::start("blocks-link-question");
    let mut blocks_alone = scene.called(BLOCKS_ALONE);
    let asked = InventoryEntry {
        kind: MSG_WTX,
        hash: Hash256::from_bytes([7; 32]),
    };

    let question = InventoryList::new(vec![asked]).unwrap();
    blocks_alone.send(&NetworkMessage::GetData(question));
    blocks_alone.serve_until(Duration::from_secs(1), |_peer| false);
    wait_for_an_answer(&mut blocks_alone);

    assert!(!blocks_alone.heard.iter().any(|said| said == "notfound"));
    assert!(!blocks_alone.is_closed);
}

/// Once the peer is gone, or was only felt, a node told to pick none does not call it again by itself.
#[test]
fn neutral_a_peer_called_once_on_request_is_not_called_again() {
    for purpose in [BLOCKS_ALONE, FEELER] {
        let options = ["-connect=0"];
        let mut daemon = Daemon::start_with(&format!("called-once-{purpose}"), &options);
        let (listener, address) = listener();
        let target = json!([address.to_string(), purpose, false]);
        daemon.expect("addconnection", &target);
        let mut peer = ScriptedPeer::accept(&listener, &RegtestChain::new());
        assert!(peer.serve_until(WITHIN, |peer| peer.their_version.is_some()));

        drop(peer);
        listener.set_nonblocking(true).unwrap();
        thread::sleep(LONG_ENOUGH_TO_CALL_AGAIN);

        let called_again = listener.accept().map(|_| ());
        let called_again = called_again.map_err(|absence| absence.kind());
        assert_eq!(called_again, Err(ErrorKind::WouldBlock), "{purpose}");
    }
}

fn hears(peer: &ScriptedPeer, command: &str) -> bool {
    peer.heard.iter().any(|heard| heard == command)
}

/// The node says so in its first words and to its operator, never says what the payments given to it must pay, and leaves
/// whoever gives one all the same.
#[test]
fn passing_a_node_for_blocks_alone_takes_no_payment_of_its_peers() {
    let mut scene = Scene::start_with("blocks-only", &["-blocksonly"]);
    let mut peer = scene.called(FULL_RELAY);

    assert_eq!(relay_said(&peer), RelayField::Present(0));
    let network = scene.daemon.expect("getnetworkinfo", &json!([]));
    assert_eq!(network["localrelay"], false);
    let mempool = scene.daemon.expect("getmempoolinfo", &json!([]));
    assert_eq!(mempool["maxmempool"], 5_000_000);
    assert!(!hears(&peer, "feefilter"));
    peer.send_frame(&payment_message(scene.payment_bytes()));
    assert!(peer.serve_until(WITHIN, |peer| peer.is_closed));
    assert_eq!(scene.waiting_payments(), json!([]));
    let line = "transaction sent in violation of protocol, disconnecting peer=";
    assert!(scene.daemon.log().contains(line));
}

/// What its operator gives it goes to the peers as it does from any node.
#[test]
fn inverse_a_node_for_blocks_alone_sends_the_payment_that_its_operator_gives() {
    let mut scene = Scene::start_with("blocks-only-own", &["-blocksonly"]);
    let mut peer = scene.called(FULL_RELAY);
    let payment_hex = scene.payment_hex.clone();

    let given = json!([payment_hex]);
    scene.daemon.expect("sendrawtransaction", &given);

    assert!(peer.serve_until(WITHIN, |peer| hears(peer, "inv")));
}

/// A peer that the operator trusts for it gives its payments, and is told that it may.
#[test]
fn neutral_the_payments_of_a_peer_that_may_relay_are_taken_by_a_node_for_blocks_alone() {
    let options = ["-blocksonly", "-whitelist=relay,out@127.0.0.1"];
    let mut scene = Scene::start_with("blocks-only-trusted", &options);
    let mut peer = scene.called(FULL_RELAY);

    assert_eq!(relay_said(&peer), RelayField::Present(1));
    peer.send_frame(&payment_message(scene.payment_bytes()));
    wait_for_an_answer(&mut peer);

    let started = Instant::now();
    while scene.waiting_payments() == json!([]) {
        assert!(started.elapsed() < WITHIN, "the payment was not taken");
        thread::sleep(POLL);
    }
    assert!(!peer.is_closed);
}

/// Its wallets keep their payments for their owner to send, unless it asks otherwise.
#[test]
fn derived_the_wallets_of_a_node_for_blocks_alone_send_nothing_by_themselves() {
    for (more_options, sent_count) in [(&[][..], 0), (&["-walletbroadcast=1"][..], 1)] {
        let mut options = vec!["-blocksonly"];
        options.extend(more_options);
        let mut scene = Scene::start_with(&format!("blocks-only-wallet-{sent_count}"), &options);
        let own = scene.daemon.expect("getnewaddress", &json!([]));

        let txid = scene.daemon.expect("sendtoaddress", &json!([own, 1]));

        let waiting = scene.waiting_payments();
        assert_eq!(waiting.as_array().unwrap().len(), sent_count, "{options:?}");
        let kept = scene.daemon.expect("gettransaction", &json!([txid]));
        assert_eq!(kept["confirmations"], 0);
    }
}

/// It has next to no payment to rebuild a block from: it asks for whole blocks, from whoever announces them, and leaves aside
/// the short ones that it did not ask for.
#[test]
fn derived_a_node_for_blocks_alone_asks_for_whole_blocks() {
    for (option, form) in [
        ("-blocksonly=1", WHOLE_BLOCK),
        ("-blocksonly=0", SHORT_BLOCK),
    ] {
        let base = recent_base_chain();
        let mut chain = base.clone();
        chain.mine_empty_blocks(2);
        let bytes = chain.block_bytes();
        let (first, second) = (&bytes[bytes.len() - 2], &bytes[bytes.len() - 1]);
        let (listener, address) = listener();
        let serving = thread::spawn(move || {
            let mut peer = ScriptedPeer::accept(&listener, &base);
            peer.offers_compact_blocks = true;
            peer.serve_until_followed();
            peer
        });
        let connect = format!("-connect={address}");
        let name = format!("whole-blocks{option}");
        let mut node = Daemon::start_with(&name, &[&connect, "-v2transport=0", option]);
        let mut peer = serving.join().unwrap();
        for block in [first, second] {
            peer.blocks.push(block.clone());
            peer.send_headers(vec![header_of(block)]);
            let block_hash = header_of(block).block_hash();
            assert!(peer.serve_until(WITHIN, |peer| peer.asked_blocks.last() == Some(&block_hash)));
            assert_eq!(peer.asked_forms.last(), Some(&form), "{option}");
            wait_for_an_answer(&mut peer);
        }
        assert_eq!(peer.is_announcer, form == SHORT_BLOCK, "{option}");
        assert_eq!(
            node.expect("getblockcount", &json!([])),
            json!(bytes.len() - 1)
        );
    }
}

/// A short announcement that nobody asked for is left aside: its sender stays, and the block is not asked for.
#[test]
fn breaking_a_short_block_sent_to_a_node_for_blocks_alone_is_left_aside() {
    let mut scene = Scene::start_with("blocks-only-short", &["-blocksonly", "-debug=cmpctblock"]);
    let mut peer = scene.called(FULL_RELAY);
    peer.send(&BandwidthMode::High.send_compact_message());

    peer.send_frame(&MessageFrame {
        command: CommandName::from_text("cmpctblock").unwrap(),
        payload: vec![0; 100],
    });
    wait_for_an_answer(&mut peer);

    let line = "gave a compact block to a node that takes no payment";
    assert!(scene.daemon.log().contains(line));
    assert!(!peer.is_closed);
    assert_eq!(peer.asked_blocks, []);
}
