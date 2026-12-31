//! The check on receipt spread over a few threads.

mod support;

use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use bitcoin2050::block_download::DownloadError;
use bitcoin2050::misbehaviour::{BlockVerdict, DropCause};
use bitcoin2050::sync::{PeerSource, SyncError, SyncOptions, SyncRequest, SyncTarget, SyncedChain};
use bitcoin2050_validation::ScriptVerifier;
use support::{
    PeerBehaviour, PeerRecord, RegtestChain, expected_coins, serve, synced_coins, test_options,
};

/// Threads spinning while a sync runs under load.
const LOAD_THREADS: usize = 4;
/// Syncs repeated under load.
const REPEATS_UNDER_LOAD: usize = 8;
/// The height of the block a hostile peer mutates.
const MUTATED_HEIGHT: u32 = 50;

/// Runs `work` while [`LOAD_THREADS`] threads spin, and stops them afterwards.
fn under_load<Outcome>(work: impl FnOnce() -> Outcome) -> Outcome {
    let is_done = Arc::new(AtomicBool::new(false));
    let mut spinners = Vec::new();
    for _ in 0..LOAD_THREADS {
        let spinner_is_done = Arc::clone(&is_done);
        spinners.push(thread::spawn(move || {
            let mut turns: u64 = 0;
            while !spinner_is_done.load(Ordering::Relaxed) {
                turns = turns.wrapping_add(1);
                std::hint::black_box(turns);
            }
        }));
    }
    let outcome = work();
    is_done.store(true, Ordering::Relaxed);
    for spinner in spinners {
        spinner.join().unwrap();
    }
    outcome
}

/// Sync options checking copies on `check_threads` threads, `outbound_peers` at once.
fn options_with(check_threads: usize, outbound_peers: usize) -> SyncOptions {
    let mut options = test_options(2);
    options.download = options
        .download
        .with_receipt_check_threads(NonZeroUsize::new(check_threads).unwrap());
    options.outbound_peers = NonZeroUsize::new(outbound_peers).unwrap();
    options
}

/// One test peer per behaviour, all serving `chain`, synced to its tip with `options`.
fn sync_from(
    chain: &RegtestChain,
    behaviours: &[PeerBehaviour],
    options: &SyncOptions,
) -> (
    Result<SyncedChain, SyncError>,
    Vec<SocketAddr>,
    Vec<PeerRecord>,
) {
    let mut addresses = Vec::new();
    let mut served = Vec::new();
    for behaviour in behaviours {
        let (address, peer) = serve(chain, *behaviour);
        addresses.push(address);
        served.push(peer);
    }
    let request = SyncRequest {
        chain: bitcoin2050::chain::ChainName::Regtest,
        peers: PeerSource::Operator(addresses.iter().map(Into::into).collect()),
        target: SyncTarget::Tip(chain.tip()),
    };
    let verifier = ScriptVerifier::new();
    let synced = bitcoin2050::sync::sync_from_peer(&request, None, &verifier, *options);
    let records = served.into_iter().map(support::ServedPeer::join).collect();
    (synced, addresses, records)
}

/// Whether a peer was left only for being slow, which a loaded machine may cause.
fn is_left_for_slowness(cause: &DropCause) -> bool {
    matches!(
        cause,
        DropCause::Download(DownloadError::Stalling { .. } | DownloadError::Timeout { .. })
    )
}

#[test]
fn passing_three_peers_and_four_check_threads_reach_the_chains_set() {
    let chain = RegtestChain::with_spends();
    let honest = [PeerBehaviour::Honest; 3];

    let (synced, _, _) = sync_from(&chain, &honest, &options_with(4, 3));

    let synced = synced.unwrap();
    assert_eq!(synced.tip, chain.tip());
    assert_eq!(synced_coins(&synced), expected_coins(&chain.blocks));
    assert_eq!(synced.refused_blocks, Vec::new());
}

/// Under load, a mutated copy checked on another thread costs its sender only, and: the honest peer
/// sends every block from the mutated one on.
#[test]
fn breaking_a_mutated_copy_under_load_costs_its_sender_and_what_it_sent_after() {
    let chain = RegtestChain::with_spends();
    let behaviours = [
        PeerBehaviour::MutatedBlockAt(MUTATED_HEIGHT),
        PeerBehaviour::Honest,
    ];
    for repeat in 0..REPEATS_UNDER_LOAD {
        let (synced, addresses, records) =
            under_load(|| sync_from(&chain, &behaviours, &options_with(4, 1)));

        let synced = synced.unwrap();
        assert_eq!(synced_coins(&synced), expected_coins(&chain.blocks));
        assert_eq!(synced.refused_blocks.len(), 1, "repeat {repeat}");
        assert_eq!(synced.refused_blocks[0].verdict, BlockVerdict::MutatedCopy);
        assert_eq!(
            synced.refused_blocks[0].block.error.reject_reason(),
            Some("bad-txnmrklroot")
        );
        assert_eq!(synced.dropped_peers.len(), 1, "{:?}", synced.dropped_peers);
        assert_eq!(synced.dropped_peers[0].address, addresses[0]);
        assert!(matches!(
            synced.dropped_peers[0].cause,
            DropCause::MutatedBlock(_)
        ));
        let blocks_from_the_mutated_one =
            usize::try_from(chain.tip_height() - MUTATED_HEIGHT + 1).unwrap();
        assert_eq!(
            records[1].sent_block_count, blocks_from_the_mutated_one,
            "repeat {repeat}"
        );
    }
}

/// One checking thread or four: the same set, the same refusals, the same peer left.
#[test]
fn neutral_one_check_thread_or_four_give_the_same_outcome() {
    let chain = RegtestChain::with_spends();
    let behaviours = [
        PeerBehaviour::MutatedBlockAt(MUTATED_HEIGHT),
        PeerBehaviour::Honest,
    ];

    let (on_one, _, records_on_one) = sync_from(&chain, &behaviours, &options_with(1, 1));
    let (on_four, _, records_on_four) = sync_from(&chain, &behaviours, &options_with(4, 1));

    let on_one = on_one.unwrap();
    let on_four = on_four.unwrap();
    assert_eq!(synced_coins(&on_four), synced_coins(&on_one));
    assert_eq!(on_four.refused_blocks.len(), on_one.refused_blocks.len());
    assert_eq!(
        on_four.refused_blocks[0].block,
        on_one.refused_blocks[0].block
    );
    assert_eq!(
        records_on_four[1].sent_block_count,
        records_on_one[1].sent_block_count
    );
}

/// A peer that closes while its copies are under check: they go back to waiting, and to the other
/// peer, and the set is the chain's.
#[test]
fn inverse_a_peer_closing_with_copies_under_check_changes_nothing() {
    let chain = RegtestChain::with_spends();
    let behaviours = [PeerBehaviour::ClosesAfterBlocks(30), PeerBehaviour::Honest];

    let (synced, _, _) = under_load(|| sync_from(&chain, &behaviours, &options_with(4, 1)));

    let synced = synced.unwrap();
    assert_eq!(synced.tip, chain.tip());
    assert_eq!(synced_coins(&synced), expected_coins(&chain.blocks));
    assert_eq!(synced.refused_blocks, Vec::new());
}

/// Repeated syncs from three peers under load: always the chain's set, no copy refused, and no peer
/// left for anything but the slowness the load may cause.
#[test]
fn derived_repeated_syncs_under_load_always_reach_the_same_set() {
    let chain = RegtestChain::with_spends();
    let honest = [PeerBehaviour::Honest; 3];
    let expected = expected_coins(&chain.blocks);
    for repeat in 0..REPEATS_UNDER_LOAD {
        let (synced, _, _) = under_load(|| sync_from(&chain, &honest, &options_with(4, 3)));

        let synced = synced.unwrap();
        assert_eq!(synced_coins(&synced), expected, "repeat {repeat}");
        assert_eq!(synced.refused_blocks, Vec::new(), "repeat {repeat}");
        for dropped in &synced.dropped_peers {
            assert!(is_left_for_slowness(&dropped.cause), "{dropped:?}");
        }
    }
}
