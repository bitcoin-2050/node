//! The node as an ordinary peer to the peers it dialled.

mod support;

use std::num::NonZeroUsize;
use std::time::Duration;

use bitcoin2050::follow::{FollowOptions, FollowUntil, StopRequest, sync_and_follow};
use bitcoin2050::handshake::NODE_SERVICES;
use bitcoin2050::sync::{PeerSource, Persistence, SyncRequest, SyncTarget};
use bitcoin2050_primitives::{Block, TransactionEncoding};
use bitcoin2050_validation::ScriptVerifier;
use support::{
    PeerRecord, RegtestChain, TestDirectory, serve_announcing_unknown_blocks, serve_requesting,
    test_options,
};

/// The height of the block the requesting peer asks for.
const ASKED_HEIGHT: u32 = 5;
/// How long the node may follow the tip before the peer has every answer: a bound against hanging
/// only, far above any wait seen under load (7 s).
const ANSWERS_AWAITED_AT_MOST: Duration = Duration::from_secs(60);

/// Syncs `chain` from a peer that, once the node follows the tip, asks it for headers and blocks.
fn record_of_a_requesting_peer(chain: &RegtestChain, name: &str) -> PeerRecord {
    let directory = TestDirectory::new(name);
    let persistence = Persistence {
        blocks_root: None,
        state_file: directory.path.join("utxo-set.bin"),
        checkpoint_interval_blocks: NonZeroUsize::new(40).unwrap(),
        checkpoint_heavy_bytes: 0,
    };
    let stop = StopRequest::new();
    let (address, peer) = serve_requesting(chain, ASKED_HEIGHT, stop.clone());
    let request = SyncRequest {
        chain: bitcoin2050::chain::ChainName::Regtest,
        peers: PeerSource::Operator(vec![address.into()]),
        target: SyncTarget::BestChain,
    };
    let follow = FollowOptions {
        until: FollowUntil::StopRequested {
            stop,
            within: ANSWERS_AWAITED_AT_MOST,
        },
        state_write_interval: Duration::from_secs(3_600),
    };
    let verifier = ScriptVerifier::new();
    let report = sync_and_follow(&request, &persistence, &verifier, test_options(2), follow);
    report.unwrap();
    peer.join()
}

/// The headers from the genesis block are the chain's, every one after it, in one answer.
#[test]
fn passing_the_node_answers_getheaders_with_its_active_chain() {
    let chain = RegtestChain::with_spends();

    let record = record_of_a_requesting_peer(&chain, "serving-headers");

    assert!(record.has_requested);
    assert_eq!(record.served_headers.len(), 1);
    let mut expected = Vec::new();
    for block_bytes in chain.block_bytes().iter().skip(1) {
        expected.push(Block::decode_exact(block_bytes).unwrap().header);
    }
    assert_eq!(record.served_headers[0], expected);
}

/// A block the node does not have gets silence, never `notfound`; and a transaction asked by a peer
/// that wants no transaction relay gets nothing either.
#[test]
fn breaking_an_unknown_block_and_a_transaction_get_no_answer() {
    let chain = RegtestChain::with_spends();

    let record = record_of_a_requesting_peer(&chain, "serving-silence");

    assert_eq!(record.served_blocks.len(), 2);
    assert_eq!(record.not_found, Vec::new());
}

/// The block asked with witnesses comes back as stored, byte for byte.
#[test]
fn neutral_a_block_served_is_the_block_received() {
    let chain = RegtestChain::with_spends();

    let record = record_of_a_requesting_peer(&chain, "serving-witness-block");

    let stored = &chain.block_bytes()[usize::try_from(ASKED_HEIGHT).unwrap()];
    assert_eq!(&record.served_blocks[0], stored);
}

/// The block asked without witnesses is the block serialized without them.
#[test]
fn inverse_a_block_asked_without_witnesses_comes_without_them() {
    let chain = RegtestChain::with_spends();

    let record = record_of_a_requesting_peer(&chain, "serving-legacy-block");

    let stored = &chain.block_bytes()[usize::try_from(ASKED_HEIGHT).unwrap()];
    let without = Block::decode_exact(stored)
        .unwrap()
        .encode(TransactionEncoding::WithoutWitness);
    assert_eq!(record.served_blocks[1], without);
}

/// A node that stores its blocks offers the services when it does not prune.
#[test]
fn derived_a_storing_node_offers_the_services() {
    let chain = RegtestChain::with_spends();

    let record = record_of_a_requesting_peer(&chain, "serving-services");

    assert_eq!(record.our_version.unwrap().services, NODE_SERVICES);
}

// The limit on `getheaders`: a `getheaders` leaves only when the one sent before to the same peer
// is more than two minutes old, or was answered by headers that connect or by an empty `headers`.

/// How long the node may follow the tip while the announcing peer counts: a bound against hanging
/// only.
const ANNOUNCEMENTS_COUNTED_AT_MOST: Duration = Duration::from_secs(120);

/// Syncs `chain` from a peer that, once the node follows the tip, names unknown blocks and counts
/// the node's `getheaders` ([`support::PeerBehaviour::AnnouncesUnknownBlocksOnceFollowed`]).
fn record_of_an_announcing_peer(chain: &RegtestChain, name: &str) -> PeerRecord {
    let directory = TestDirectory::new(name);
    let persistence = Persistence {
        blocks_root: None,
        state_file: directory.path.join("utxo-set.bin"),
        checkpoint_interval_blocks: NonZeroUsize::new(40).unwrap(),
        checkpoint_heavy_bytes: 0,
    };
    let stop = StopRequest::new();
    let (address, peer) = serve_announcing_unknown_blocks(chain, stop.clone());
    let request = SyncRequest {
        chain: bitcoin2050::chain::ChainName::Regtest,
        peers: PeerSource::Operator(vec![address.into()]),
        target: SyncTarget::BestChain,
    };
    let follow = FollowOptions {
        until: FollowUntil::StopRequested {
            stop,
            within: ANNOUNCEMENTS_COUNTED_AT_MOST,
        },
        state_write_interval: Duration::from_secs(3_600),
    };
    let verifier = ScriptVerifier::new();
    let report = sync_and_follow(&request, &persistence, &verifier, test_options(2), follow);
    report.unwrap();
    peer.join()
}

/// Unknown blocks named one after the other, the node's `getheaders` unanswered, draw one
/// `getheaders` in two minutes, not one each.
#[test]
fn breaking_announcements_that_do_not_connect_ask_for_headers_once_per_two_minutes() {
    let chain = RegtestChain::with_spends();

    let record = record_of_an_announcing_peer(&chain, "headers-once-per-two-minutes");

    assert_eq!(record.getheaders_after_announcements, 1, "{record:?}");
}

/// A header that connects answers the request, and the next unknown block draws its `getheaders` at
/// once.
#[test]
fn inverse_headers_received_allow_the_next_getheaders_at_once() {
    let chain = RegtestChain::with_spends();

    let record = record_of_an_announcing_peer(&chain, "headers-after-answer");

    assert_eq!(record.getheaders_after_connecting_header, 1, "{record:?}");
}
