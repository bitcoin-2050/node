//! The peers that give a filter (BIP37): each hears of the payments its filter lets through, and gets their proof in a block,
//! when the operator lets it.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
mod support;

use std::time::{Duration, Instant};

use bitcoin2050::bloom_filter::{FILTER_SERVICE, MAX_FILTER_BYTES};
use bitcoin2050::partial_merkle_tree::TransactionsProof;
use bitcoin2050_p2p::command::CommandName;
use bitcoin2050_p2p::message::{
    InventoryEntry, InventoryKind, InventoryList, MessageFrame, NetworkMessage, PingNonce,
    RelayField,
};
use bitcoin2050_primitives::{Hash256, Transaction, write_compact_size};
use daemon::Daemon;
use serde_json::{Value, json};
use support::RegtestChain;
use support::rpc_client;
use support::running_node::listener;
use support::scripted_peer::ScriptedPeer;

/// Far more than a loaded machine needs.
const WITHIN: Duration = Duration::from_secs(60);
const TAKING_FILTERS: &str = "-peerbloomfilters";
/// How a filtered block is asked for.
const FILTERED_BLOCK: InventoryKind = InventoryKind::from_bits(3);
const FOREIGN_ADDRESS: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
/// Large enough for a mistake to be out of the question.
const FILTER_BYTES: usize = 1_000;
const HASH_FUNCTIONS: u32 = 10;

/// A node with a wallet that can pay, and the light wallets that it calls.
struct Scene {
    daemon: Daemon,
}

impl Scene {
    fn start(name: &str, more_options: &[&str]) -> Scene {
        let mut options = vec!["-connect=0", "-fallbackfee=0.0002"];
        options.extend(more_options);
        let mut daemon = Daemon::start_with(name, &options);
        daemon.expect("createwallet", &json!(["payer"]));
        let own = daemon.expect("getnewaddress", &json!([]));
        daemon.expect("generatetoaddress", &json!([102, own]));
        Scene { daemon }
    }

    /// A light wallet, which says at first that it wants no payment.
    fn light_wallet(&mut self) -> ScriptedPeer {
        let (listener, address) = listener();
        let target = json!([address.to_string(), "outbound-full-relay", false]);
        self.daemon.expect("addconnection", &target);
        let mut peer = ScriptedPeer::accept(&listener, &RegtestChain::new());
        peer.relay = RelayField::Present(0);
        wait_for_an_answer(&mut peer);
        peer
    }

    /// An address of the node's wallet, and what its payments show.
    fn watched_address(&mut self) -> (Value, Vec<u8>) {
        let address = self.daemon.expect("getnewaddress", &json!([]));
        let info = self.daemon.expect("getaddressinfo", &json!([address]));
        let program = info["witness_program"].as_str().unwrap();
        (address, bitcoin::hex::FromHex::from_hex(program).unwrap())
    }

    fn pay(&mut self, address: &Value) -> String {
        let txid = self.daemon.expect("sendtoaddress", &json!([address, 1]));
        txid.as_str().unwrap().to_owned()
    }

    fn says_that_it_wants_payments(&mut self) -> Value {
        self.daemon.expect("getpeerinfo", &json!([]))[0]["relaytxes"].clone()
    }
}

fn count_of(peer: &ScriptedPeer, command: &str) -> usize {
    let heard = peer.heard.iter();
    heard.filter(|heard| *heard == command).count()
}

/// The node has read all that `peer` sent before, and `peer` all that the node sent it before.
fn wait_for_an_answer(peer: &mut ScriptedPeer) {
    assert!(peer.serve_until(WITHIN, |peer| count_of(peer, "verack") > 0));
    let answers_before = count_of(peer, "pong");
    peer.send(&NetworkMessage::Ping(PingNonce(2_050)));
    assert!(peer.serve_until(WITHIN, |peer| count_of(peer, "pong") > answers_before));
}

fn send(peer: &mut ScriptedPeer, command: &str, payload: Vec<u8>) {
    let command = CommandName::from_text(command).unwrap();
    peer.send_frame(&MessageFrame { command, payload });
}

fn with_its_length(bytes: &[u8]) -> Vec<u8> {
    let mut payload = Vec::new();
    write_compact_size(&mut payload, bytes.len() as u64);
    payload.extend_from_slice(bytes);
    payload
}

/// A filter of `size_bytes` with nothing in it, to which the node adds nothing by itself.
fn empty_filter(size_bytes: usize) -> Vec<u8> {
    let mut payload = with_its_length(&vec![0; size_bytes]);
    payload.extend_from_slice(&HASH_FUNCTIONS.to_le_bytes());
    payload.extend_from_slice(&[0; 5]);
    payload
}

/// Has the node filter for `peer` what shows `element`.
fn watch(peer: &mut ScriptedPeer, element: &[u8]) {
    send(peer, "filterload", empty_filter(FILTER_BYTES));
    send(peer, "filteradd", with_its_length(element));
    wait_for_an_answer(peer);
}

fn ask_for_filtered_block(peer: &mut ScriptedPeer, block_hash: &str) {
    let mut bytes: [u8; 32] = bitcoin::hex::FromHex::from_hex(block_hash).unwrap();
    bytes.reverse();
    let entry = InventoryEntry {
        kind: FILTERED_BLOCK,
        hash: Hash256::from_bytes(bytes),
    };
    let asked = InventoryList::new(vec![entry]).unwrap();
    peer.send(&NetworkMessage::GetData(asked));
    wait_for_an_answer(peer);
}

/// What the node gave for the last filtered block: the transactions proved, and those that followed.
fn proved_and_given(peer: &ScriptedPeer) -> (Vec<String>, Vec<String>) {
    let mut frames = peer.given_to_a_light_wallet.iter();
    let proof = frames.next().unwrap();
    assert_eq!(proof.command.as_text(), "merkleblock");
    let proof = TransactionsProof::decode(&proof.payload).unwrap();
    let proved = proof.proved_transactions().unwrap();
    assert_eq!(proved.merkle_root, *proof.header.merkle_root.as_hash());
    let given = frames.map(|frame| {
        assert_eq!(frame.command.as_text(), "tx");
        Transaction::decode_exact(&frame.payload).unwrap().txid()
    });
    let given = given.map(|txid| txid.to_string()).collect();
    let proved = proved.txids.iter().map(ToString::to_string).collect();
    (proved, given)
}

/// The node offers it to all; the wallet that asked for nothing at first hears of its own payments, and of no other.
#[test]
fn passing_a_light_wallet_hears_of_its_own_payments_alone() {
    let mut scene = Scene::start("light-wallet", &[TAKING_FILTERS]);
    let mut peer = scene.light_wallet();
    let offered = peer.their_version.as_ref().unwrap().services;
    assert!(offered.contains(FILTER_SERVICE));
    assert_eq!(scene.says_that_it_wants_payments(), false);
    let (watched, shown) = scene.watched_address();

    watch(&mut peer, &shown);
    assert_eq!(scene.says_that_it_wants_payments(), true);
    scene.pay(&json!(FOREIGN_ADDRESS));
    let own = scene.pay(&watched);

    assert!(peer.serve_until(WITHIN, |peer| !peer.inventories.is_empty()));
    let told: Vec<String> = peer
        .inventories
        .concat()
        .iter()
        .map(ToString::to_string)
        .collect();
    let entry = scene.daemon.expect("getmempoolentry", &json!([own]));
    assert!(told == [own] || json!(told) == json!([entry["wtxid"]]));
}

/// A block is given as the proof that the wallet's payments are in it, then these payments; one without any, as a proof of
/// nothing.
#[test]
fn passing_a_filtered_block_proves_the_payments_of_the_wallet() {
    let mut scene = Scene::start("filtered-block", &[TAKING_FILTERS]);
    let (watched, shown) = scene.watched_address();
    let mut peer = scene.light_wallet();
    watch(&mut peer, &shown);
    scene.pay(&json!(FOREIGN_ADDRESS));
    let own = scene.pay(&watched);
    let place = json!([1, FOREIGN_ADDRESS]);
    let with_it = scene.daemon.expect("generatetoaddress", &place)[0].clone();
    let without_it = scene.daemon.expect("generatetoaddress", &place)[0].clone();

    ask_for_filtered_block(&mut peer, with_it.as_str().unwrap());
    assert_eq!(proved_and_given(&peer), (vec![own.clone()], vec![own]));

    peer.given_to_a_light_wallet.clear();
    ask_for_filtered_block(&mut peer, without_it.as_str().unwrap());
    assert_eq!(proved_and_given(&peer), (Vec::new(), Vec::new()));
}

/// The filter taken back, all payments are told again, and nobody is given a filtered block.
#[test]
fn inverse_a_filter_taken_back_leaves_an_ordinary_peer() {
    let mut scene = Scene::start("filter-taken-back", &[TAKING_FILTERS]);
    let mut peer = scene.light_wallet();
    watch(&mut peer, &[7; 20]);

    send(&mut peer, "filterclear", Vec::new());
    wait_for_an_answer(&mut peer);
    scene.pay(&json!(FOREIGN_ADDRESS));

    assert!(peer.serve_until(WITHIN, |peer| !peer.inventories.is_empty()));
    let tip = scene.daemon.expect("getbestblockhash", &json!([]));
    ask_for_filtered_block(&mut peer, tip.as_str().unwrap());
    assert_eq!(peer.given_to_a_light_wallet, []);
    assert!(!peer.is_closed);
}

/// Too large a filter, or something added to none: the sender is left.
#[test]
fn breaking_a_filter_that_breaks_the_rules_ends_the_link() {
    let mut scene = Scene::start("bad-filters", &[TAKING_FILTERS]);
    for (command, payload, reason) in [
        (
            "filterload",
            empty_filter(MAX_FILTER_BYTES + 1),
            "too-large bloom filter",
        ),
        ("filteradd", with_its_length(&[1]), "bad filteradd message"),
    ] {
        let mut peer = scene.light_wallet();
        send(&mut peer, command, payload);
        assert!(peer.serve_until(WITHIN, |peer| peer.is_closed), "{command}");
        assert!(scene.daemon.log().contains(reason), "{reason}");
    }
}

/// Without the option, the node does not offer it and leaves who gives a filter all the same.
#[test]
fn neutral_no_filter_is_taken_unless_the_operator_says_so() {
    let mut scene = Scene::start("no-filters", &[]);
    let mut peer = scene.light_wallet();
    let offered = peer.their_version.as_ref().unwrap().services;
    assert!(!offered.contains(FILTER_SERVICE));
    send(&mut peer, "filterload", empty_filter(FILTER_BYTES));
    assert!(peer.serve_until(WITHIN, |peer| peer.is_closed));
    let line = "filterload for a node without the filters of light wallets";
    assert!(scene.daemon.log().contains(line));
}

/// The operator may let one peer alone give its filter: a wallet of theirs.
#[test]
fn inverse_the_filter_of_one_peer_is_taken_when_the_operator_lets_it() {
    let allowed = ["-whitelist=bloomfilter,out@127.0.0.1"];
    let mut scene = Scene::start("filters-of-one", &allowed);
    let mut peer = scene.light_wallet();
    let offered = peer.their_version.as_ref().unwrap().services;
    assert!(offered.contains(FILTER_SERVICE));
    watch(&mut peer, &[7; 20]);
    assert!(!peer.is_closed);
}

/// All the payments that wait may be asked for at once (BIP35): the filter holds for them too.
#[test]
fn derived_the_payments_that_wait_are_told_through_the_filter() {
    let mut scene = Scene::start("filtered-mempool", &[TAKING_FILTERS]);
    let (watched, shown) = scene.watched_address();
    scene.pay(&json!(FOREIGN_ADDRESS));
    scene.pay(&watched);
    let mut peer = scene.light_wallet();
    watch(&mut peer, &shown);

    send(&mut peer, "mempool", Vec::new());

    assert!(peer.serve_until(WITHIN, |peer| !peer.inventories.is_empty()));
    assert_eq!(peer.inventories.concat().len(), 1);
}

/// More than the node may send in a day: it is reached before any payment is told.
const LIMIT_OF_THE_DAY: &str = "-maxuploadtarget=1k";

fn send_until_the_limit_is_reached(scene: &mut Scene, peer: &mut ScriptedPeer) {
    let deadline = Instant::now() + WITHIN;
    while scene.daemon.expect("getnettotals", &json!([]))["uploadtarget"]["target_reached"] != true
    {
        assert!(Instant::now() < deadline, "the limit is never reached");
        wait_for_an_answer(peer);
    }
}

/// Every payment that waits is a lot to tell: past the limit of the day, who asks for it is left, and who asks for nothing stays.
#[test]
fn breaking_past_the_limit_of_the_day_who_asks_for_every_payment_is_left() {
    let mut scene = Scene::start("mempool-limit", &[TAKING_FILTERS, LIMIT_OF_THE_DAY]);
    let mut peer = scene.light_wallet();
    let mut silent = scene.light_wallet();
    send_until_the_limit_is_reached(&mut scene, &mut peer);

    send(&mut peer, "mempool", Vec::new());

    assert!(peer.serve_until(WITHIN, |peer| peer.is_closed));
    let line = "mempool request with bandwidth limit reached";
    assert!(scene.daemon.log().contains(line));
    wait_for_an_answer(&mut silent);
    assert!(!silent.is_closed);
}

/// The operator lets one peer ask at any time.
#[test]
fn neutral_past_the_limit_of_the_day_who_may_ask_for_every_payment_is_answered() {
    let allowed = "-whitelist=mempool,out@127.0.0.1";
    let options = [TAKING_FILTERS, LIMIT_OF_THE_DAY, allowed];
    let mut scene = Scene::start("mempool-limit-allowed", &options);
    let (watched, shown) = scene.watched_address();
    scene.pay(&watched);
    let mut peer = scene.light_wallet();
    watch(&mut peer, &shown);
    send_until_the_limit_is_reached(&mut scene, &mut peer);

    send(&mut peer, "mempool", Vec::new());

    assert!(peer.serve_until(WITHIN, |peer| !peer.inventories.is_empty()));
    assert!(!peer.is_closed);
}
