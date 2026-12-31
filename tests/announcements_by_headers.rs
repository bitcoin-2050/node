//! When the node asks a peer to announce its blocks by their headers (`sendheaders`, BIP130): over the wire, on the node itself.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
mod support;

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use bitcoin2050_p2p::message::{NetworkMessage, PingNonce};
use daemon::Daemon;
use support::local_ports::unused_local_port;
use support::recent_chain::recent_base_chain;
use support::running_node::listener;
use support::scripted_peer::{AskedForBlocks, ScriptedPeer, header_of};
use support::{RegtestChain, rpc_client};

/// Far more than a loaded machine needs.
const WITHIN: Duration = Duration::from_secs(60);
const SENDHEADERS: &str = "sendheaders";
/// What the node does without being told.
const NO_OPTION: &str = "-server=1";
/// The work of a header of regtest: every other hash meets its target.
const WORK_OF_A_BLOCK: usize = 2;

fn times_asked(peer: &ScriptedPeer) -> usize {
    times_heard(peer, SENDHEADERS)
}

fn times_heard(peer: &ScriptedPeer, wanted: &str) -> usize {
    let commands = peer.heard.iter();
    commands.filter(|command| *command == wanted).count()
}

/// How many times `peer` is asked for headers, all that the node said up to now included: it answers a ping after them.
fn times_asked_once_answered(peer: &mut ScriptedPeer) -> usize {
    // The follower's word may leave after the pong that the reader gives by itself: two turns.
    for turn in 1..=2 {
        let before = times_heard(peer, "pong");
        peer.send(&NetworkMessage::Ping(PingNonce(turn)));
        assert!(peer.serve_until(WITHIN, |peer| times_heard(peer, "pong") > before));
        peer.serve_until(Duration::from_millis(200), |_| false);
    }
    times_asked(peer)
}

/// A node that takes `chain` from its one peer, and listens to others at the address.
fn node_and_its_peer(
    name: &str,
    chain: &RegtestChain,
    option: &str,
) -> (Daemon, ScriptedPeer, SocketAddr) {
    let (its_peer, address) = listener();
    let place = SocketAddr::from((Ipv4Addr::LOCALHOST, unused_local_port()));
    let connect = format!("-connect={address}");
    let bind = format!("-bind={place}");
    let options = [&connect, "-v2transport=0", "-listen=1", &bind, option];
    let node = Daemon::start_with(name, &options);
    let peer = ScriptedPeer::accept(&its_peer, chain);
    (node, peer, place)
}

/// `peer` tells of one more block by its header, and the node asks for it.
fn tell_of_the_next_block(peer: &mut ScriptedPeer, chain: &mut RegtestChain) {
    chain.mine_empty_blocks(1);
    peer.blocks = chain.block_bytes();
    let next = header_of(peer.blocks.last().unwrap());
    peer.send_headers(vec![next]);
    let next_hash = next.block_hash();
    assert!(peer.serve_until(WITHIN, |peer| peer.asked_blocks.contains(&next_hash)));
}

/// The headers are enough: the node has none of the blocks yet.
#[test]
fn passing_a_peer_is_asked_once_as_soon_as_its_headers_show_enough_work() {
    let mut chain = recent_base_chain();
    let (_node, mut peer, _place) = node_and_its_peer("asked-for-headers", &chain, NO_OPTION);
    peer.asked_for_blocks = AskedForBlocks::SaysNothing;
    assert!(peer.serve_until(WITHIN, |peer| !peer.asked_blocks.is_empty()));
    let asked_before_its_blocks = times_asked_once_answered(&mut peer);

    peer.asked_for_blocks = AskedForBlocks::GivesThem;
    for block_hash in std::mem::take(&mut peer.asked_blocks) {
        peer.give_block(block_hash);
    }
    peer.serve_until_followed();
    tell_of_the_next_block(&mut peer, &mut chain);

    assert_eq!(asked_before_its_blocks, 1);
    assert_eq!(times_asked_once_answered(&mut peer), 1);
}

/// As much work as the least there must be is not more: the peer is asked at its next block.
#[test]
fn breaking_a_peer_that_shows_no_more_than_the_least_work_is_not_asked() {
    let mut chain = recent_base_chain();
    let work_of_the_chain = WORK_OF_A_BLOCK * chain.blocks.len();
    let least_work = format!("-minimumchainwork={work_of_the_chain:x}");
    let (_node, mut peer, _place) = node_and_its_peer("least-work", &chain, &least_work);
    peer.serve_until_followed();
    let asked_at_the_least_work = times_asked_once_answered(&mut peer);

    tell_of_the_next_block(&mut peer, &mut chain);

    assert_eq!(asked_at_the_least_work, 0);
    assert_eq!(times_asked_once_answered(&mut peer), 1);
}

/// A peer that calls the node at the tip is asked for the last header, shows its chain by it, and is asked for the next ones.
#[test]
fn inverse_a_peer_that_calls_at_the_tip_is_asked_as_soon_as_it_shows_its_chain() {
    let chain = recent_base_chain();
    let (_node, mut peer, place) = node_and_its_peer("asked-when-it-calls", &chain, NO_OPTION);
    peer.serve_until_followed();

    let mut caller = ScriptedPeer::call(place, &chain);

    assert!(caller.serve_until(WITHIN, |caller| times_asked(caller) == 1));
    let heard = caller.heard.iter();
    let mut heard_before = heard.take_while(|command| *command != SENDHEADERS);
    assert!(
        heard_before.any(|command| command == "getheaders"),
        "{:?}",
        caller.heard
    );
}

/// One that has no header to give, whatever it says of itself, has shown no chain.
#[test]
fn breaking_a_peer_that_shows_no_chain_is_never_asked() {
    let chain = recent_base_chain();
    let (_node, mut peer, place) = node_and_its_peer("never-asked", &chain, NO_OPTION);
    peer.serve_until_followed();

    let mut caller = ScriptedPeer::call(place, &RegtestChain::new());
    assert!(caller.serve_until(WITHIN, |caller| !caller.asked_headers_from.is_empty()));

    assert_eq!(times_asked_once_answered(&mut caller), 0);
}
