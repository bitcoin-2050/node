//! `-txreconciliation`: the node tells its peers that payments may be reconciled with it, at the only moment when it may be said.

#![allow(
    clippy::unwrap_used,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
mod support;

use std::time::Duration;

use bitcoin2050_p2p::command::CommandName;
use bitcoin2050_p2p::message::{MessageFrame, RelayField};
use daemon::Daemon;
use serde_json::json;
use support::RegtestChain;
use support::rpc_client;
use support::running_node::listener;
use support::scripted_peer::ScriptedPeer;

const WITHIN: Duration = Duration::from_secs(60);
const OFFER: &str = "sendtxrcncl";
/// Version 1, salt 2.
const OFFER_PAYLOAD: [u8; 12] = [1, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0];

/// A node with `options`, and a peer that it called and that takes payments, once the node has greeted it.
fn greeted_by_a_node(name: &str, options: &[&str]) -> (Daemon, ScriptedPeer) {
    let mut all = vec!["-connect=0"];
    all.extend(options);
    let mut node = Daemon::start_with(name, &all);
    let (listener, address) = listener();
    node.expect("addnode", &json!([address.to_string(), "onetry", false]));
    let mut peer = ScriptedPeer::accept(&listener, &RegtestChain::new());
    peer.relay = RelayField::Present(1);
    assert!(peer.serve_until(WITHIN, |greeted| place_of(greeted, "verack").is_some()));
    (node, peer)
}

fn place_of(peer: &ScriptedPeer, command: &str) -> Option<usize> {
    peer.heard.iter().position(|said| *said == command)
}

#[test]
fn passing_the_node_offers_it_before_the_end_of_its_greetings() {
    let (_node, peer) = greeted_by_a_node("reconciles", &["-txreconciliation"]);

    assert!(place_of(&peer, OFFER).unwrap() < place_of(&peer, "verack").unwrap());
}

/// A node that was not asked to says nothing of it, and one that takes no payment of its peers neither.
#[test]
fn neutral_nothing_is_offered_without_the_option_or_without_payments() {
    let blocks_alone = ["-txreconciliation", "-blocksonly"];
    for options in [&[][..], &blocks_alone[..]] {
        let (_node, peer) = greeted_by_a_node("reconciles-not", options);

        assert_eq!(place_of(&peer, OFFER), None, "{options:?}");
    }
}

/// An offer after the greetings has the peer left; a node that was not asked to passes over it.
#[test]
fn breaking_an_offer_that_comes_too_late_has_the_peer_left() {
    let offer = MessageFrame {
        command: CommandName::from_text(OFFER).unwrap(),
        payload: OFFER_PAYLOAD.to_vec(),
    };
    let (node, mut peer) = greeted_by_a_node("reconciles-late", &["-txreconciliation"]);
    let (other_node, mut other_peer) = greeted_by_a_node("reconciles-never", &[]);

    peer.send_frame(&offer);
    other_peer.send_frame(&offer);

    assert!(peer.serve_until(WITHIN, |left| left.is_closed));
    let told = "sendtxrcncl received after verack, disconnecting peer=0";
    assert!(node.log().contains(told));
    let ignored =
        "sendtxrcncl from peer=0 ignored, as our node does not have txreconciliation enabled";
    let is_told = |_peer: &ScriptedPeer| other_node.log().contains(ignored);
    assert!(other_peer.serve_until(WITHIN, is_told));
    assert!(!other_peer.is_closed);
}
