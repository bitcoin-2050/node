//! The first blocks after a snapshot's base downloaded while the snapshot still loads beside the
//! headers.

mod support;

use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use bitcoin2050::archive::served_history::ServedHistory;
use bitcoin2050::chain::ChainName;
use bitcoin2050::local_address::LocalAddressPolicy;
use bitcoin2050::paged_state::PagedUtxoState;
use bitcoin2050::pending_state::{LoadedState, PendingStateLoad};
use bitcoin2050::snapshot_load::{
    load_snapshot_anchored, load_snapshot_keeping_state, utxo_state_hash,
};
use bitcoin2050::state::paged_checkpoint_of;
use bitcoin2050::sync::{
    Listening, Persistence, SyncError, SyncSetup, SyncedChain, sync_with_state_keeping_history,
};
use bitcoin2050_snapshot::{
    Network, SnapshotAnchor, SnapshotCoin, SnapshotMetadata, UtxoSetHash, write_sorted_snapshot,
};
use bitcoin2050_utxo_store::{Coin, OutPoint};
use bitcoin2050_validation::ScriptVerifier;
use bitcoin2050_validation::chain::ChainTip;
use bitcoin2050_validation::prepared_set::PreparedSet;
use support::{
    CoinEntry, PeerBehaviour, RegtestChain, TestDirectory, expected_coins, regtest_request,
    serve_counting_blocks, test_options,
};

/// The snapshot's base block, before the chain's spends and its empty blocks.
const BASE_HEIGHT: u32 = 102;
/// Empty blocks mined after the spends: blocks after the base to download.
const BLOCKS_AFTER_SPENDS: u32 = 3;
/// Threads of the tests' syncs.
const TEST_THREADS: usize = 2;
/// The longest a load waits for the peer's first block before it goes on regardless.
const FIRST_BLOCK_WAIT_LIMIT: Duration = Duration::from_secs(30);
/// How often a waiting load looks at the peer's count.
const COUNT_LOOK: Duration = Duration::from_millis(20);
/// The message of a load refused in these tests.
const REFUSED_LOAD_MESSAGE: &str = "snapshot: refused in this test";

fn chain() -> RegtestChain {
    let mut chain = RegtestChain::with_spends();
    chain.mine_empty_blocks(BLOCKS_AFTER_SPENDS);
    chain
}

fn persistence_in(directory: &TestDirectory) -> Persistence {
    Persistence {
        blocks_root: None,
        state_file: directory.path.join("utxo-set.bin"),
        checkpoint_interval_blocks: NonZeroUsize::new(25).unwrap(),
        checkpoint_heavy_bytes: 0,
    }
}

/// The coins of `entries`, as the set holds them.
fn coins_of(entries: &[CoinEntry]) -> Vec<(OutPoint, Coin)> {
    let mut coins = Vec::new();
    for ((txid, output_index), (height, is_coinbase, amount_sats, script_pubkey)) in entries {
        coins.push((
            OutPoint {
                txid: *txid,
                output_index: *output_index,
            },
            Coin {
                height: *height,
                is_coinbase: *is_coinbase,
                amount_sats: *amount_sats,
                script_pubkey: script_pubkey.clone().into(),
            },
        ));
    }
    coins
}

/// The `hash_serialized_3` of the chain's set after the block at `height`.
fn set_hash_at(chain: &RegtestChain, height: u32) -> UtxoSetHash {
    let last_index = usize::try_from(height).unwrap();
    let coins = coins_of(&expected_coins(&chain.blocks[..=last_index]));
    let set = PreparedSet::holding(&coins).unwrap();
    utxo_state_hash(&set).unwrap().0
}

/// A snapshot of `chain` at the base block, written in `directory`, and its anchor.
fn write_snapshot(chain: &RegtestChain, directory: &TestDirectory) -> (PathBuf, SnapshotAnchor) {
    let base_index = usize::try_from(BASE_HEIGHT).unwrap();
    let coins = coins_of(&expected_coins(&chain.blocks[..=base_index]));
    let set = PreparedSet::holding(&coins).unwrap();
    let (hash_serialized, _count) = utxo_state_hash(&set).unwrap();
    let base = chain.tip_at(BASE_HEIGHT);
    let metadata = SnapshotMetadata {
        network: Network::Regtest,
        base_block_hash: base.block_hash,
        coin_count: u64::try_from(coins.len()).unwrap(),
    };
    let mut snapshot_coins: Vec<SnapshotCoin> = coins
        .into_iter()
        .map(|(outpoint, coin)| SnapshotCoin { outpoint, coin })
        .collect();
    let path = directory.path.join("utxos.dat");
    let file = std::fs::File::create(&path).unwrap();
    write_sorted_snapshot(file, &metadata, &mut snapshot_coins).unwrap();
    let anchor = SnapshotAnchor::from_trusted_values(
        Network::Regtest,
        BASE_HEIGHT,
        base.block_hash,
        hash_serialized,
    );
    (path, anchor)
}

/// Loads `snapshot` into `persistence` and hands over the state it opened, as the node's load does
/// ([`bitcoin2050::background_validation::open_chainstates_overlapping`]).
fn hand_over_loaded(
    snapshot: &std::path::Path,
    persistence: &Persistence,
    anchor: &SnapshotAnchor,
) -> Result<LoadedState, String> {
    let (_, state) = load_snapshot_keeping_state(snapshot, persistence, ChainName::Regtest, anchor)
        .map_err(|error| error.to_string())?;
    Ok(LoadedState::new(paged_checkpoint_of(
        state,
        ChainName::Regtest,
    )))
}

/// How a test's load ends once the peer sent its first block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LoadEnd {
    /// The snapshot is loaded.
    Loaded,
    /// The load is refused with [`REFUSED_LOAD_MESSAGE`].
    Refused,
}

/// A load of `snapshot` into `persistence` that first waits for the peer's first block, and whether
/// that block came while it waited.
fn load_after_first_block(
    snapshot: PathBuf,
    anchor: SnapshotAnchor,
    persistence: Persistence,
    blocks_sent: Arc<AtomicUsize>,
    end: LoadEnd,
) -> (PendingStateLoad, Arc<AtomicBool>) {
    let saw_a_block = Arc::new(AtomicBool::new(false));
    let seen = Arc::clone(&saw_a_block);
    let base = ChainTip {
        height: anchor.base_height(),
        block_hash: anchor.base_block_hash(),
    };
    let load = move || {
        let wait_start = Instant::now();
        while blocks_sent.load(Ordering::SeqCst) == 0
            && wait_start.elapsed() < FIRST_BLOCK_WAIT_LIMIT
        {
            thread::sleep(COUNT_LOOK);
        }
        seen.store(blocks_sent.load(Ordering::SeqCst) > 0, Ordering::SeqCst);
        match end {
            LoadEnd::Loaded => hand_over_loaded(&snapshot, &persistence, &anchor).map(Some),
            LoadEnd::Refused => Err(REFUSED_LOAD_MESSAGE.to_owned()),
        }
    };
    (PendingStateLoad::start(base, load).unwrap(), saw_a_block)
}

/// The sync to `tip` into `persistence` from the peer at `peer_address`, `pending` loading
/// meanwhile.
fn sync_beside(
    persistence: &Persistence,
    tip: ChainTip,
    pending: Option<PendingStateLoad>,
    peer_address: std::net::SocketAddr,
) -> Result<SyncedChain<PagedUtxoState>, SyncError> {
    let setup = SyncSetup {
        listening: Listening {
            binds: &[],
            local_addresses: LocalAddressPolicy::default(),
            lent_mempool_limit_bytes: 0,
        },
        served_history: ServedHistory::default(),
        pending_state: pending,
    };
    sync_with_state_keeping_history::<PagedUtxoState>(
        &regtest_request(peer_address, tip),
        Some(persistence),
        &ScriptVerifier::new(),
        test_options(TEST_THREADS),
        &setup,
    )
}

#[test]
fn passing_blocks_after_the_base_come_while_the_snapshot_loads() {
    let chain = chain();
    let directory = TestDirectory::new("blocks-beside-passing");
    let persistence = persistence_in(&directory);
    let (snapshot, anchor) = write_snapshot(&chain, &directory);
    let (peer_address, peer, blocks_sent) = serve_counting_blocks(&chain, PeerBehaviour::Honest);
    let (pending, saw_a_block) = load_after_first_block(
        snapshot,
        anchor,
        persistence.clone(),
        blocks_sent,
        LoadEnd::Loaded,
    );

    let synced = sync_beside(&persistence, chain.tip(), Some(pending), peer_address);
    peer.join();

    let synced = synced.unwrap();
    assert!(
        saw_a_block.load(Ordering::SeqCst),
        "a block came while the snapshot loaded"
    );
    assert_eq!(synced.tip, chain.tip());
    assert_eq!(
        utxo_state_hash(&synced.set).unwrap().0,
        set_hash_at(&chain, chain.tip().height)
    );
}

/// A load that fails while the blocks come stops the sync with its own message.
#[test]
fn breaking_a_load_failing_while_the_blocks_come_stops_the_sync_with_its_message() {
    let chain = chain();
    let directory = TestDirectory::new("blocks-beside-breaking");
    let persistence = persistence_in(&directory);
    let (snapshot, anchor) = write_snapshot(&chain, &directory);
    let (peer_address, peer, blocks_sent) = serve_counting_blocks(&chain, PeerBehaviour::Honest);
    let (pending, _) = load_after_first_block(
        snapshot,
        anchor,
        persistence.clone(),
        blocks_sent,
        LoadEnd::Refused,
    );

    let refused = sync_beside(&persistence, chain.tip(), Some(pending), peer_address);
    peer.join();

    assert!(
        matches!(&refused, Err(SyncError::SnapshotLoad(message)) if message == REFUSED_LOAD_MESSAGE),
        "{:?}",
        refused.err()
    );
}

/// A load already over when the blocks start, which handed over no state, takes the starting
/// point's way and reads the state from the disk: the same state at the tip.
#[test]
fn neutral_a_load_already_over_syncs_to_the_same_state() {
    let chain = chain();
    let directory = TestDirectory::new("blocks-beside-neutral");
    let persistence = persistence_in(&directory);
    let (snapshot, anchor) = write_snapshot(&chain, &directory);
    let (peer_address, peer) = support::serve(&chain, PeerBehaviour::Honest);
    let base = chain.tip_at(BASE_HEIGHT);
    let loading_persistence = persistence.clone();
    let pending = PendingStateLoad::start(base, move || {
        load_snapshot_anchored(&snapshot, &loading_persistence, ChainName::Regtest, &anchor)
            .map(|_| None)
            .map_err(|error| error.to_string())
    })
    .unwrap();
    pending.wait().unwrap();

    let synced = sync_beside(&persistence, chain.tip(), Some(pending), peer_address);
    peer.join();

    let synced = synced.unwrap();
    assert_eq!(synced.resumed_from, Some(base));
    assert_eq!(
        utxo_state_hash(&synced.set).unwrap().0,
        set_hash_at(&chain, chain.tip().height)
    );
}

/// A tip at the snapshot's base leaves no block to download: the validator is made once the load
/// ends, and the sync stands at the base.
#[test]
fn inverse_a_tip_at_the_base_waits_for_the_load_with_nothing_to_download() {
    let chain = chain();
    let directory = TestDirectory::new("blocks-beside-inverse");
    let persistence = persistence_in(&directory);
    let (snapshot, anchor) = write_snapshot(&chain, &directory);
    let (peer_address, peer) = support::serve(&chain, PeerBehaviour::Honest);
    let base = chain.tip_at(BASE_HEIGHT);
    let loading_persistence = persistence.clone();
    let pending = PendingStateLoad::start(base, move || {
        thread::sleep(Duration::from_millis(300));
        hand_over_loaded(&snapshot, &loading_persistence, &anchor).map(Some)
    })
    .unwrap();

    let synced = sync_beside(&persistence, base, Some(pending), peer_address);
    peer.join();

    let synced = synced.unwrap();
    assert_eq!(synced.tip, base);
    assert_eq!(synced.resumed_from, Some(base));
    assert_eq!(
        utxo_state_hash(&synced.set).unwrap().0,
        set_hash_at(&chain, BASE_HEIGHT)
    );
}

/// The sync whose blocks came while the snapshot loaded resumes from the base and ends on the same
/// state as a sync whose snapshot loaded before it.
#[test]
fn derived_the_state_matches_a_sync_whose_snapshot_loaded_before() {
    let chain = chain();
    let beside_directory = TestDirectory::new("blocks-beside-derived");
    let before_directory = TestDirectory::new("blocks-before-derived");
    let beside = persistence_in(&beside_directory);
    let before = persistence_in(&before_directory);
    let (snapshot, anchor) = write_snapshot(&chain, &beside_directory);
    load_snapshot_anchored(&snapshot, &before, ChainName::Regtest, &anchor).unwrap();
    let (before_address, before_peer) = support::serve(&chain, PeerBehaviour::Honest);
    let (beside_address, beside_peer, blocks_sent) =
        serve_counting_blocks(&chain, PeerBehaviour::Honest);
    let (pending, _) = load_after_first_block(
        snapshot,
        anchor,
        beside.clone(),
        blocks_sent,
        LoadEnd::Loaded,
    );

    let synced_before = sync_beside(&before, chain.tip(), None, before_address).unwrap();
    let synced_beside = sync_beside(&beside, chain.tip(), Some(pending), beside_address).unwrap();
    before_peer.join();
    beside_peer.join();

    assert_eq!(synced_beside.resumed_from, Some(chain.tip_at(BASE_HEIGHT)));
    assert_eq!(synced_beside.resumed_from, synced_before.resumed_from);
    assert_eq!(
        utxo_state_hash(&synced_beside.set).unwrap(),
        utxo_state_hash(&synced_before.set).unwrap()
    );
}

/// A load that hands over a state of another kind than the sync's.
#[test]
fn neutral_a_handed_over_state_of_another_kind_is_read_from_the_disk_instead() {
    let chain = chain();
    let directory = TestDirectory::new("blocks-beside-other-kind");
    let persistence = persistence_in(&directory);
    let (snapshot, anchor) = write_snapshot(&chain, &directory);
    let (peer_address, peer) = support::serve(&chain, PeerBehaviour::Honest);
    let base = chain.tip_at(BASE_HEIGHT);
    let loading_persistence = persistence.clone();
    let pending = PendingStateLoad::start(base, move || {
        let (_, state) = load_snapshot_keeping_state(
            &snapshot,
            &loading_persistence,
            ChainName::Regtest,
            &anchor,
        )
        .map_err(|error| error.to_string())?;
        Ok(Some(LoadedState::new(state)))
    })
    .unwrap();

    let synced = sync_beside(&persistence, chain.tip(), Some(pending), peer_address);
    peer.join();

    let synced = synced.unwrap();
    assert_eq!(synced.resumed_from, Some(base));
    assert_eq!(
        utxo_state_hash(&synced.set).unwrap().0,
        set_hash_at(&chain, chain.tip().height)
    );
}
