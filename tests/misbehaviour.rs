//! Hostile peers on the loopback interface: the node leaves each of them, and discourages some, and the sync goes on with an honest peer.

mod support;

use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::time::Duration;

use bitcoin2050::block_download::{DownloadError, DownloadOptions};
use bitcoin2050::block_rules::ReceiptRefusal;
use bitcoin2050::chain_work::{ChainWork, LowWorkGuard};
use bitcoin2050::header_sync::HeaderSyncError;
use bitcoin2050::misbehaviour::{BlockVerdict, DropCause, DroppedPeer};
use bitcoin2050::peer::PeerError;
use bitcoin2050::peer_pool::Discouragement;
use bitcoin2050::sync::{
    PeerSource, SyncError, SyncOptions, SyncRequest, SyncTarget, SyncedChain, sync_from_peer,
};
use bitcoin2050_consensus::BlockRuleViolation;
use bitcoin2050_p2p::header_chain::HeaderChainError;
use bitcoin2050_p2p::transport::TransportError;
use bitcoin2050_validation::ScriptVerifier;
use support::{
    CoinbaseClaim, FLOOD_HEADER_COUNT, PeerBehaviour, PeerRecord, RegtestChain, expected_coins,
    serve, synced_coins, test_options,
};

/// One test peer per `(chain, behaviour)`, offered in that order, synced to `target`.
fn sync_from(
    peers: &[(&RegtestChain, PeerBehaviour)],
    target: SyncTarget,
    options: &SyncOptions,
) -> (Result<SyncedChain, SyncError>, Vec<SocketAddr>) {
    let (synced, addresses, _) = sync_from_with_records(peers, target, options);
    (synced, addresses)
}

/// As [`sync_from`], with what each peer saw.
fn sync_from_with_records(
    peers: &[(&RegtestChain, PeerBehaviour)],
    target: SyncTarget,
    options: &SyncOptions,
) -> (
    Result<SyncedChain, SyncError>,
    Vec<SocketAddr>,
    Vec<PeerRecord>,
) {
    let mut addresses = Vec::new();
    let mut served = Vec::new();
    for (chain, behaviour) in peers {
        let (address, peer) = serve(chain, *behaviour);
        addresses.push(address);
        served.push(peer);
    }
    let request = SyncRequest {
        chain: bitcoin2050::chain::ChainName::Regtest,
        peers: PeerSource::Operator(addresses.iter().map(Into::into).collect()),
        target,
    };
    let verifier = ScriptVerifier::new();
    let synced = sync_from_peer(&request, None, &verifier, *options);
    let records = served.into_iter().map(support::ServedPeer::join).collect();
    (synced, addresses, records)
}

fn one_connection_at_a_time() -> SyncOptions {
    let mut options = test_options(2);
    options.outbound_peers = NonZeroUsize::MIN;
    options
}

/// The only peer the node left, which must be `address`.
fn only_dropped_peer(synced: &SyncedChain, address: SocketAddr) -> &DroppedPeer {
    assert_eq!(synced.dropped_peers.len(), 1, "{:?}", synced.dropped_peers);
    let dropped = &synced.dropped_peers[0];
    assert_eq!(dropped.address, address);
    dropped
}

/// The height of the invalid block: the first above the chain with spends.
const INVALID_HEIGHT: u32 = 104;

/// A chain whose block 104 claims one satoshi too many, two blocks on it; and the honest branch
/// from block 103, one block longer than the common part only.
fn invalid_and_honest_branches() -> (RegtestChain, RegtestChain) {
    let common = RegtestChain::with_spends();
    assert_eq!(common.tip_height() + 1, INVALID_HEIGHT);
    let mut invalid_branch = common.clone();
    invalid_branch.mine(Vec::new(), CoinbaseClaim::OneSatoshiTooMany);
    invalid_branch.mine_empty_blocks(2);
    let mut honest_branch = common;
    honest_branch.mine_empty_blocks(1);
    (invalid_branch, honest_branch)
}

#[test]
fn breaking_garbage_on_the_wire_disconnects_the_peer_without_discouraging_it() {
    let chain = RegtestChain::with_spends();
    let peers = [
        (&chain, PeerBehaviour::GarbageOnBlocks),
        (&chain, PeerBehaviour::Honest),
    ];

    let (synced, addresses) = sync_from(
        &peers,
        SyncTarget::Tip(chain.tip()),
        &one_connection_at_a_time(),
    );

    let synced = synced.unwrap();
    assert_eq!(synced_coins(&synced), expected_coins(&chain.blocks));
    let dropped = only_dropped_peer(&synced, addresses[0]);
    assert!(matches!(
        dropped.cause,
        DropCause::Link(PeerError::Transport(
            TransportError::WrongNetworkMagic { .. }
        ))
    ));
    assert_eq!(dropped.discouragement, Discouragement::DisconnectOnly);
}

#[test]
fn breaking_a_message_larger_than_any_block_disconnects_the_peer() {
    let chain = RegtestChain::with_spends();
    let peers = [
        (&chain, PeerBehaviour::OversizedMessageOnBlocks),
        (&chain, PeerBehaviour::Honest),
    ];

    let (synced, addresses) = sync_from(
        &peers,
        SyncTarget::Tip(chain.tip()),
        &one_connection_at_a_time(),
    );

    let synced = synced.unwrap();
    let dropped = only_dropped_peer(&synced, addresses[0]);
    assert_eq!(
        dropped.cause,
        DropCause::Link(PeerError::Transport(TransportError::PayloadTooLarge {
            command_field: *b"block\0\0\0\0\0\0\0",
            announced_bytes: 4_000_001,
            limit_bytes: 4_000_000,
        }))
    );
    assert_eq!(dropped.discouragement, Discouragement::DisconnectOnly);
}

/// The block is not taken, and its peer gives the whole chain.
#[test]
fn breaking_a_block_never_asked_for_is_let_go_of_and_its_peer_stays() {
    let chain = RegtestChain::with_spends();
    let peers = [
        (&chain, PeerBehaviour::UnrequestedBlockBeforeHeaders),
        (&chain, PeerBehaviour::Honest),
    ];

    let (synced, _, records) = sync_from_with_records(
        &peers,
        SyncTarget::Tip(chain.tip()),
        &one_connection_at_a_time(),
    );

    let synced = synced.unwrap();
    assert_eq!(synced.tip, chain.tip());
    assert_eq!(synced_coins(&synced), expected_coins(&chain.blocks));
    assert!(
        synced.dropped_peers.is_empty(),
        "{:?}",
        synced.dropped_peers
    );
    let blocks_from_the_second = records[1].sent_block_count;
    assert_eq!(blocks_from_the_second, 0);
}

/// A peer that gives another block in place of one it owes still owes it: once it is late, the next peer is asked.
#[test]
fn passing_a_block_that_a_peer_never_gives_is_asked_of_the_next_one() {
    const BLOCK_DEADLINE: Duration = Duration::from_millis(500);
    let chain = RegtestChain::with_spends();
    let peers = [
        (&chain, PeerBehaviour::WrongBlockAt(30)),
        (&chain, PeerBehaviour::Honest),
    ];
    let mut options = one_connection_at_a_time();
    options.download = DownloadOptions::new(
        NonZeroUsize::new(4).unwrap(),
        NonZeroUsize::new(2).unwrap(),
        BLOCK_DEADLINE,
    );

    let (synced, addresses) = sync_from(&peers, SyncTarget::Tip(chain.tip()), &options);

    let synced = synced.unwrap();
    assert_eq!(synced.tip, chain.tip());
    let dropped = only_dropped_peer(&synced, addresses[0]);
    let never_given = DownloadError::Timeout {
        height: 30,
        block_hash: chain.tip_at(30).block_hash,
    };
    assert_eq!(dropped.cause, DropCause::Download(never_given));
}

/// A header without its proof of work is a misbehaviour: the peer is discouraged, and the headers
/// come from the next peer.
#[test]
fn breaking_a_header_without_its_proof_of_work_discourages_its_peer() {
    let chain = RegtestChain::with_spends();
    let peers = [
        (&chain, PeerBehaviour::HeaderWithoutWorkAt(10)),
        (&chain, PeerBehaviour::Honest),
    ];

    let (synced, addresses) = sync_from(
        &peers,
        SyncTarget::Tip(chain.tip()),
        &one_connection_at_a_time(),
    );

    let synced = synced.unwrap();
    assert_eq!(synced.tip, chain.tip());
    let dropped = only_dropped_peer(&synced, addresses[0]);
    assert!(matches!(
        dropped.cause,
        DropCause::Headers(HeaderSyncError::HeaderChain(
            HeaderChainError::InvalidProofOfWork { height: 10, .. }
        ))
    ));
    assert_eq!(dropped.discouragement, Discouragement::Discourage);
}

/// Syncing to the best chain, a block found invalid is marked with its descendants, its sender
/// discouraged, and the sync goes on along the honest branch, from the start.
#[test]
fn passing_an_invalid_block_marks_its_chain_and_the_sync_ends_on_the_honest_branch() {
    let (invalid_branch, honest_branch) = invalid_and_honest_branches();
    let peers = [
        (&invalid_branch, PeerBehaviour::Honest),
        (&honest_branch, PeerBehaviour::Honest),
    ];

    let (synced, addresses) = sync_from(&peers, SyncTarget::BestChain, &one_connection_at_a_time());

    let synced = synced.unwrap();
    assert_eq!(synced.tip, honest_branch.tip());
    assert_eq!(synced_coins(&synced), expected_coins(&honest_branch.blocks));
    let refused = &synced.refused_blocks[0];
    assert_eq!(refused.verdict, BlockVerdict::Invalid);
    assert_eq!(refused.block.height, INVALID_HEIGHT);
    assert_eq!(refused.block.error.reject_reason(), Some("bad-cb-amount"));
    assert_eq!(refused.sender, Some(addresses[0].into()));
    let dropped = only_dropped_peer(&synced, addresses[0]);
    assert_eq!(dropped.discouragement, Discouragement::Discourage);
}

/// A block marked invalid is never followed again: a second peer offering the same chain is refused
/// on its header, and left.
#[test]
fn derived_a_header_on_a_block_found_invalid_is_refused_from_any_other_peer() {
    let (invalid_branch, honest_branch) = invalid_and_honest_branches();
    let peers = [
        (&invalid_branch, PeerBehaviour::Honest),
        (&invalid_branch, PeerBehaviour::Honest),
        (&honest_branch, PeerBehaviour::Honest),
    ];

    let (synced, addresses) = sync_from(&peers, SyncTarget::BestChain, &one_connection_at_a_time());

    let synced = synced.unwrap();
    assert_eq!(synced.tip, honest_branch.tip());
    assert_eq!(synced.dropped_peers[1].address, addresses[1]);
    assert_eq!(
        synced.dropped_peers[1].cause,
        DropCause::Headers(HeaderSyncError::HeaderOnInvalidChain {
            height: INVALID_HEIGHT,
            block_hash: invalid_branch.tip_at(INVALID_HEIGHT).block_hash,
        })
    );
}

/// A block that fails its own checks, here for a second coinbase, costs each peer that sends it and
/// is never marked.
#[test]
fn breaking_a_block_check_block_refuses_costs_its_senders_and_is_never_marked() {
    let (_, honest_branch) = invalid_and_honest_branches();
    let mut two_coinbases = RegtestChain::with_spends();
    let second_coinbase = support::spend(
        &[bitcoin::OutPoint::null()],
        vec![support::anyone_can_spend(1)],
    );
    two_coinbases.mine(vec![second_coinbase], CoinbaseClaim::Subsidy);
    two_coinbases.mine_empty_blocks(2);
    let peers = [
        (&two_coinbases, PeerBehaviour::Honest),
        (&two_coinbases, PeerBehaviour::Honest),
        (&honest_branch, PeerBehaviour::Honest),
    ];

    let (synced, addresses) = sync_from(&peers, SyncTarget::BestChain, &one_connection_at_a_time());

    let synced = synced.unwrap();
    assert_eq!(synced.tip, honest_branch.tip());
    let refused: Vec<_> = synced
        .refused_blocks
        .iter()
        .map(|refused| {
            (
                refused.verdict,
                refused.block.error.reject_reason(),
                refused.sender,
            )
        })
        .collect();
    let expected = [addresses[0], addresses[1]].map(|sender| {
        (
            BlockVerdict::RefusedUnmarked,
            Some("bad-cb-multiple"),
            Some(sender.into()),
        )
    });
    assert_eq!(refused, expected);
    for dropped in &synced.dropped_peers {
        assert!(matches!(dropped.cause, DropCause::InvalidBlock(_)));
        assert_eq!(dropped.discouragement, Discouragement::Discourage);
    }
}

/// A mutated copy of a valid block costs its sender only: the block is not marked, the next peer's
/// copy is taken, and a sync to a named tip reaches it.
#[test]
fn inverse_a_mutated_copy_leaves_its_sender_and_the_block_is_taken_from_another_peer() {
    let chain = RegtestChain::with_spends();
    let peers = [
        (&chain, PeerBehaviour::MutatedBlockAt(50)),
        (&chain, PeerBehaviour::Honest),
    ];

    let (synced, addresses) = sync_from(
        &peers,
        SyncTarget::Tip(chain.tip()),
        &one_connection_at_a_time(),
    );

    let synced = synced.unwrap();
    assert_eq!(synced.tip, chain.tip());
    assert_eq!(synced_coins(&synced), expected_coins(&chain.blocks));
    let refused = &synced.refused_blocks[0];
    assert_eq!(refused.verdict, BlockVerdict::MutatedCopy);
    assert_eq!(refused.block.error.reject_reason(), Some("bad-txnmrklroot"));
    let dropped = only_dropped_peer(&synced, addresses[0]);
    assert!(matches!(dropped.cause, DropCause::MutatedBlock(_)));
}

/// Twenty hostile peers in a row, each sending one mutated copy, which costs them nothing.
#[test]
fn breaking_many_mutated_copies_never_end_the_sync() {
    const HOSTILE_PEERS: u32 = 20;
    let chain = RegtestChain::with_spends();
    let mut peers = Vec::new();
    for hostile in 0..HOSTILE_PEERS {
        peers.push((&chain, PeerBehaviour::MutatedBlockAt(10 + hostile)));
    }
    peers.push((&chain, PeerBehaviour::Honest));

    let (synced, _addresses) =
        sync_from(&peers, SyncTarget::BestChain, &one_connection_at_a_time());

    let synced = synced.unwrap();
    assert_eq!(synced.tip, chain.tip());
    assert_eq!(synced_coins(&synced), expected_coins(&chain.blocks));
    let hostile_count = usize::try_from(HOSTILE_PEERS).unwrap();
    let left = &synced.dropped_peers;
    assert_eq!(left.len(), hostile_count, "{left:?}");
    assert_eq!(synced.refused_blocks.len(), hostile_count, "{left:?}");
}

/// To an honest peer, the best chain is its own tip: the same set as a sync named to it.
#[test]
fn neutral_the_best_chain_of_an_honest_peer_is_the_set_of_its_named_tip() {
    let chain = RegtestChain::with_spends();
    let peers = [(&chain, PeerBehaviour::Honest)];

    let (best_chain, _) = sync_from(&peers, SyncTarget::BestChain, &test_options(2));
    let (named_tip, _) = sync_from(&peers, SyncTarget::Tip(chain.tip()), &test_options(2));

    let best_chain = best_chain.unwrap();
    assert_eq!(best_chain.tip, chain.tip());
    assert_eq!(synced_coins(&best_chain), synced_coins(&named_tip.unwrap()));
}

/// The coinbase claiming too much, on the way to a tip named past it: the tip can never be reached,
/// so the sync ends, with the block's verdict.
#[test]
fn breaking_an_invalid_block_below_a_named_tip_ends_the_sync() {
    let (invalid_branch, _) = invalid_and_honest_branches();
    let peers = [(&invalid_branch, PeerBehaviour::Honest)];

    let (refusal, _) = sync_from(
        &peers,
        SyncTarget::Tip(invalid_branch.tip()),
        &test_options(2),
    );

    let Err(SyncError::Validation(bitcoin2050_validation::chain::ChainError::InvalidBlock(
        refused,
    ))) = refusal
    else {
        panic!("expected the invalid block, got {refusal:?}");
    };
    assert_eq!(refused.height, INVALID_HEIGHT);
}

/// The budget of low-work headers the flood test sets: small, so that the test stays short, the
/// bound is what is tested.
const FLOOD_BUDGET_HEADERS: usize = 10_000;

/// A peer ready to stream a million headers, each with its proof of work, on a chain below the
/// floor of work the test sets (every regtest header proves 2).
#[test]
fn breaking_a_flood_of_low_work_headers_is_cut_at_the_budget_and_its_peer_left() {
    let chain = RegtestChain::new();
    let mut options = one_connection_at_a_time();
    let unreachable_work = u128::try_from(2 * FLOOD_HEADER_COUNT + 2).unwrap();
    options.low_work = Some(LowWorkGuard {
        minimum_chain_work: ChainWork::from_u128(unreachable_work),
        budget_headers: FLOOD_BUDGET_HEADERS,
        known_message_ends: &[],
    });

    let (refusal, _, records) = sync_from_with_records(
        &[(&chain, PeerBehaviour::LowWorkHeaderFlood)],
        SyncTarget::BestChain,
        &options,
    );

    let Err(SyncError::Headers(HeaderSyncError::LowWorkChain { height, .. })) = refusal else {
        panic!("expected the low-work chain refused, got {refusal:?}");
    };
    let held_headers = usize::try_from(height).unwrap();
    assert!(held_headers > FLOOD_BUDGET_HEADERS);
    assert!(held_headers <= FLOOD_BUDGET_HEADERS + 2_000);
    assert!(records[0].sent_header_count < FLOOD_HEADER_COUNT);
}

/// A branch whose block at [`INVALID_HEIGHT`] claims another height in its coinbase (BIP34,
/// `bad-cb-height`), then two blocks on it, and the honest branch beside it.
fn bip34_breaking_and_honest_branches() -> (RegtestChain, RegtestChain) {
    let common = RegtestChain::with_spends();
    let mut breaking_branch = common.clone();
    breaking_branch.mine_claiming_height(7);
    breaking_branch.mine_empty_blocks(2);
    let mut honest_branch = common;
    honest_branch.mine_empty_blocks(1);
    (breaking_branch, honest_branch)
}

/// To the best chain, a block that breaks BIP34 on receipt is marked invalid and its sender left,
/// discouraged, and the sync goes on along the honest branch.
#[test]
fn passing_a_block_breaking_bip34_on_receipt_is_marked_and_the_sync_reaches_the_honest_branch() {
    let (breaking_branch, honest_branch) = bip34_breaking_and_honest_branches();
    let peers = [
        (&breaking_branch, PeerBehaviour::Honest),
        (&honest_branch, PeerBehaviour::Honest),
    ];

    let (synced, addresses) = sync_from(&peers, SyncTarget::BestChain, &one_connection_at_a_time());

    let synced = synced.unwrap();
    assert_eq!(synced.tip, honest_branch.tip());
    assert_eq!(synced_coins(&synced), expected_coins(&honest_branch.blocks));
    let refused = &synced.refused_on_receipt[0];
    assert_eq!(
        refused.refusal,
        ReceiptRefusal::RuleBroken {
            height: INVALID_HEIGHT,
            block_hash: breaking_branch.tip_at(INVALID_HEIGHT).block_hash,
            violation: BlockRuleViolation::CoinbaseHeightMismatch,
        }
    );
    assert_eq!(refused.sender, Some(addresses[0].into()));
    let dropped = only_dropped_peer(&synced, addresses[0]);
    assert_eq!(
        dropped.cause,
        DropCause::BlockRuleBroken(refused.refusal.clone())
    );
    assert_eq!(dropped.discouragement, Discouragement::Discourage);
}

/// The same block on the way to a tip named past it still ends the sync: that tip can never be
/// reached.
#[test]
fn breaking_a_block_breaking_bip34_below_a_named_tip_still_ends_the_sync() {
    let (breaking_branch, _) = bip34_breaking_and_honest_branches();
    let peers = [(&breaking_branch, PeerBehaviour::Honest)];

    let (synced, _) = sync_from(
        &peers,
        SyncTarget::Tip(breaking_branch.tip()),
        &one_connection_at_a_time(),
    );

    let Err(SyncError::RefusedOnReceipt(refusal)) = synced else {
        panic!("expected a refusal on receipt, got {synced:?}");
    };
    assert_eq!(refusal.reason(), Some("bad-cb-height"));
}

/// A mutated copy is found on receipt: the sync never restarts, so the honest peer sends only the
/// blocks from the mutated one on, never the ones before it again.
#[test]
fn derived_a_mutated_copy_found_on_receipt_costs_no_restart() {
    const MUTATED_HEIGHT: u32 = 50;
    let chain = RegtestChain::with_spends();
    let peers = [
        (&chain, PeerBehaviour::MutatedBlockAt(MUTATED_HEIGHT)),
        (&chain, PeerBehaviour::Honest),
    ];

    let (synced, _, records) = sync_from_with_records(
        &peers,
        SyncTarget::Tip(chain.tip()),
        &one_connection_at_a_time(),
    );

    let synced = synced.unwrap();
    assert_eq!(synced_coins(&synced), expected_coins(&chain.blocks));
    let blocks_from_the_mutated_one =
        usize::try_from(chain.tip_height() - MUTATED_HEIGHT + 1).unwrap();
    assert_eq!(records[1].sent_block_count, blocks_from_the_mutated_one);
    assert_eq!(synced.refused_blocks.len(), 1);
}
