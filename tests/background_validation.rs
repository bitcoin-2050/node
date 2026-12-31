//! The history under a snapshot validated in the background.

mod support;

use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::sync::mpsc;

use bitcoin2050::background_validation::{
    BackgroundError, BackgroundExtras, BackgroundRemoval, BackgroundSetup, ChainstatesStart,
    ChainstatesStartError, STARTUP_VALIDATION_FAILURE, SnapshotTarget, SnapshotVerdict,
    StartingChainstates, compare_at_base, fatal_error_message, invalid_snapshot_message,
    open_chainstates, spawn_background_validation, spawn_background_validation_keeping,
    spawn_background_validation_with_swiftsync,
};
use bitcoin2050::chain::ChainName;
use bitcoin2050::chainstate_share::{ChainstateShare, ChainstatesPhase};
use bitcoin2050::handshake::PRUNED_NODE_SERVICES;
use bitcoin2050::lent_blocks::LentBlocks;
use bitcoin2050::outbound_upkeep::OutboundTimings;
use bitcoin2050::paged_state::PagedUtxoState;
use bitcoin2050::peer::TransportChoice;
use bitcoin2050::peer_pool::{PeerEvent, RequestedConnection};
use bitcoin2050::services::chain_view::PublishedChain;
use bitcoin2050::services::chainstates::{
    ChainstatesPublication, HistoryValidation, SnapshotChainstates,
};
use bitcoin2050::services::requests::{LocalRequest, LocalRequests};
use bitcoin2050::snapshot_chainstates::{
    background_directory, background_persistence, invalid_chainstate_directory,
    invalidate_snapshot_chainstate, read_state_base, snapshot_marker_file,
};
use bitcoin2050::snapshot_load::utxo_state_hash;
use bitcoin2050::state::UtxoState;
use bitcoin2050::swiftsync::history::SwiftSyncConfig;
use bitcoin2050::sync::{PeerSource, Persistence, sync_with_state};
use bitcoin2050::unfinished_state::{creation_mark_file, start_state_creation};
use bitcoin2050_snapshot::{
    Network, SnapshotAnchor, SnapshotCoin, SnapshotMetadata, write_sorted_snapshot,
};
use bitcoin2050_utxo_store::{Coin, OutPoint};
use bitcoin2050_validation::ScriptVerifier;
use bitcoin2050_validation::prepared_set::PreparedSet;
use support::local_ports::unused_local_port;
use support::scripted_peer::{AskedForBlocks, ScriptedPeer};
use support::{
    CoinEntry, CoinbaseClaim, PeerBehaviour, RegtestChain, TestDirectory, expected_coins,
    regtest_request, serve, test_options,
};

/// The snapshot's base block: after the block that splits the first coinbase, before the block that
/// spends one half (`RegtestChain::with_spends`).
const BASE_HEIGHT: u32 = 102;
/// Empty blocks mined after the chain's spends, so that the active chain runs past the base block.
const BLOCKS_AFTER_SPENDS: u32 = 3;
/// A restart in the middle of the background validation stands here.
const MIDDLE_HEIGHT: u32 = 50;
/// Threads of the tests' syncs.
const TEST_THREADS: usize = 2;

/// Whether the snapshot written is the chain's set, or has a coin altered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SnapshotContent {
    /// The set of the chain at the base block.
    ChainsSet,
    /// The base block's coinbase output worth one satoshi less: never spent before the chain's tip,
    /// so the active chain could run on it, but the history contradicts it.
    CoinbaseAmountAltered,
}

fn history_chain() -> RegtestChain {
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

fn snapshot_coins(
    entries: &[CoinEntry],
    content: SnapshotContent,
    base_txid: [u8; 32],
) -> Vec<(OutPoint, Coin)> {
    let mut coins = Vec::new();
    for ((txid, output_index), (height, is_coinbase, amount_sats, script_pubkey)) in entries {
        let is_altered = content == SnapshotContent::CoinbaseAmountAltered && *txid == base_txid;
        let amount_sats = if is_altered {
            amount_sats - 1
        } else {
            *amount_sats
        };
        coins.push((
            OutPoint {
                txid: *txid,
                output_index: *output_index,
            },
            Coin {
                height: *height,
                is_coinbase: *is_coinbase,
                amount_sats,
                script_pubkey: script_pubkey.clone().into(),
            },
        ));
    }
    coins
}

/// A snapshot of `chain` at the base block in the format, written in `directory`, and the anchor of
/// what it holds: the regtest test parameter (`-regtest-snapshot-anchor`).
fn write_snapshot(
    chain: &RegtestChain,
    directory: &TestDirectory,
    content: SnapshotContent,
) -> (PathBuf, SnapshotAnchor) {
    let base_index = usize::try_from(BASE_HEIGHT).unwrap();
    let entries = expected_coins(&chain.blocks[..=base_index]);
    let base_coinbase = chain.coinbase_outpoint(BASE_HEIGHT);
    let base_txid = bitcoin::hashes::Hash::to_byte_array(base_coinbase.txid);
    let coins = snapshot_coins(&entries, content, base_txid);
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

/// Told to stop while it compares the sets, the node does not walk every coin first; it gives no
/// verdict, and says why. Left alone, it gives the one it gave.
#[test]
fn breaking_the_comparison_at_the_base_ends_when_the_node_stops() {
    let chain = RegtestChain::with_spends();
    let base_index = usize::try_from(BASE_HEIGHT).unwrap();
    let entries = expected_coins(&chain.blocks[..=base_index]);
    let base_coinbase = chain.coinbase_outpoint(BASE_HEIGHT);
    let base_txid = bitcoin::hashes::Hash::to_byte_array(base_coinbase.txid);
    let coins = snapshot_coins(&entries, SnapshotContent::ChainsSet, base_txid);
    let set = PreparedSet::holding(&coins).unwrap();
    let (hash_serialized, _count) = utxo_state_hash(&set).unwrap();
    let anchor = SnapshotAnchor::from_trusted_values(
        Network::Regtest,
        BASE_HEIGHT,
        chain.tip_at(BASE_HEIGHT).block_hash,
        hash_serialized,
    );
    let target = SnapshotTarget::of_anchor(&anchor);

    let stopped = compare_at_base(&set, &target, &|| true);
    let left_alone = compare_at_base(&set, &target, &|| false);

    assert_eq!(stopped, Err(BackgroundError::StoppedBeforeTheVerdict));
    assert_eq!(
        left_alone,
        Ok(SnapshotVerdict::Validated { hash_serialized })
    );
}

fn start_with(
    persistence: &Persistence,
    snapshot: Option<&PathBuf>,
    anchor: Option<&SnapshotAnchor>,
) -> Result<StartingChainstates, ChainstatesStartError> {
    open_chainstates::<PagedUtxoState>(&ChainstatesStart {
        persistence,
        chain: ChainName::Regtest,
        snapshot: snapshot.map(PathBuf::as_path),
        regtest_anchor: anchor,
        is_reindex: false,
    })
}

/// What a background run hands back: the verdict, the publication, the requests the follower would
/// have received.
struct BackgroundRun {
    validation: HistoryValidation,
    publication: ChainstatesPublication,
    follower_events: mpsc::Receiver<PeerEvent>,
    phase_after: ChainstatesPhase,
}

/// Runs the background chainstate of `starting` against a peer serving `chain`, the active
/// chainstate having caught up.
fn run_background(
    chain: &RegtestChain,
    starting: StartingChainstates,
) -> (BackgroundRun, support::PeerRecord) {
    run_background_with(chain, starting, BackgroundExtras::default())
}

/// The same with `extras`.
fn run_background_with(
    chain: &RegtestChain,
    starting: StartingChainstates,
    extras: BackgroundExtras,
) -> (BackgroundRun, support::PeerRecord) {
    let StartingChainstates::UnvalidatedSnapshot {
        target,
        background,
        resumed_height,
    } = starting
    else {
        panic!("expected an unvalidated snapshot, got {starting:?}");
    };
    let (peer_address, peer) = serve(chain, PeerBehaviour::Honest);
    let options = test_options(TEST_THREADS);
    let (active_share, background_share) = ChainstateShare::pair(
        options.coins_cache,
        ChainstatesPhase::ActiveInInitialDownload,
    );
    let background_chain = PublishedChain::new(ChainName::Regtest, None);
    let publication = ChainstatesPublication::with_snapshot(
        bitcoin2050::coins_cache::DbCache::from_mebibytes(450).sizes(),
        SnapshotChainstates {
            base: target.base,
            base_chain_transaction_count: target.base_chain_transaction_count,
            background_chain: background_chain.clone(),
            resumed_height,
            share: active_share.clone(),
        },
    );
    let stop_requests = LocalRequests::new();
    let (events, follower_events) = mpsc::channel();
    stop_requests.attach(events);
    let setup = BackgroundSetup {
        chain: ChainName::Regtest,
        peers: PeerSource::Operator(vec![peer_address.into()]),
        persistence: background,
        options,
        share: background_share,
        target,
        chainstates: publication.clone(),
        background_chain,
        active_chain: PublishedChain::new(ChainName::Regtest, None),
        stop_requests,
        resumed_height,
    };
    let handle = spawn_background_validation_keeping::<PagedUtxoState, _>(
        setup,
        extras,
        ScriptVerifier::new(),
    )
    .unwrap();
    active_share.note_active_caught_up();
    let validation = handle.join().unwrap();
    let record = peer.join();
    let run = BackgroundRun {
        validation,
        publication,
        follower_events,
        phase_after: active_share.phase(),
    };
    (run, record)
}

fn coins_at_base(chain: &RegtestChain) -> Vec<CoinEntry> {
    expected_coins(&chain.blocks[..=usize::try_from(BASE_HEIGHT).unwrap()])
}

fn coins_of_state(persistence: &Persistence) -> (u32, Vec<CoinEntry>) {
    let checkpoint = PagedUtxoState::read_checkpoint(persistence, ChainName::Regtest)
        .unwrap()
        .unwrap();
    let mut coins = Vec::new();
    checkpoint
        .set
        .for_each_coin(&mut |outpoint, coin| {
            coins.push((
                (outpoint.txid, outpoint.output_index),
                (
                    coin.height,
                    coin.is_coinbase,
                    coin.amount_sats,
                    coin.script_pubkey.to_vec(),
                ),
            ));
        })
        .unwrap();
    coins.sort();
    (checkpoint.tip.height, coins)
}

/// The background chainstate validates the history from the genesis block to the base block, finds
/// the anchor's hash, and validates the snapshot.
#[test]
fn passing_the_history_validates_the_snapshot_and_the_next_start_cleans_up() {
    let chain = history_chain();
    let directory = TestDirectory::new("background-valid");
    let persistence = persistence_in(&directory);
    let (snapshot, anchor) = write_snapshot(&chain, &directory, SnapshotContent::ChainsSet);

    let starting = start_with(&persistence, Some(&snapshot), Some(&anchor)).unwrap();
    assert!(snapshot_marker_file(&persistence).exists());
    let (run, _record) = run_background(&chain, starting);

    assert_eq!(run.validation, HistoryValidation::Validated);
    assert_eq!(run.publication.validation(), HistoryValidation::Validated);
    assert!(run.publication.is_active_validated());
    assert_eq!(run.phase_after, ChainstatesPhase::SingleChainstate);
    assert!(
        run.follower_events.try_recv().is_err(),
        "a valid snapshot stops nothing"
    );
    let background = background_persistence(&persistence);
    assert_eq!(
        coins_of_state(&background),
        (BASE_HEIGHT, coins_at_base(&chain))
    );

    let restarted = start_with(&persistence, Some(&snapshot), Some(&anchor)).unwrap();

    assert_eq!(restarted, StartingChainstates::Single);
    assert!(!background_directory(&persistence).exists());
    assert!(!snapshot_marker_file(&persistence).exists());
    assert_eq!(
        coins_of_state(&persistence),
        (BASE_HEIGHT, coins_at_base(&chain))
    );
}

/// The daemon asks for the disk back at once: nothing reads the background chainstate any more. The
/// next start has nothing to count again.
#[test]
fn passing_a_validated_history_gives_its_disk_back_without_a_restart() {
    let chain = history_chain();
    let directory = TestDirectory::new("background-removed");
    let persistence = persistence_in(&directory);
    let (snapshot, anchor) = write_snapshot(&chain, &directory, SnapshotContent::ChainsSet);
    let starting = start_with(&persistence, Some(&snapshot), Some(&anchor)).unwrap();
    let extras = BackgroundExtras {
        removal: BackgroundRemoval::AtOnce,
        ..BackgroundExtras::default()
    };

    let (run, _record) = run_background_with(&chain, starting, extras);

    assert_eq!(run.validation, HistoryValidation::Validated);
    assert!(!background_directory(&persistence).exists());
    assert!(!snapshot_marker_file(&persistence).exists());
    let base = read_state_base(&persistence).unwrap();
    assert_eq!(base, Some(chain.tip_at(BASE_HEIGHT).block_hash));
    let restarted = start_with(&persistence, Some(&snapshot), Some(&anchor)).unwrap();
    assert_eq!(restarted, StartingChainstates::Single);
}

/// A history that contradicts the snapshot keeps both chainstates: the next start needs them.
#[test]
fn inverse_a_history_that_contradicts_the_snapshot_removes_nothing() {
    let chain = history_chain();
    let directory = TestDirectory::new("background-contradicts-kept");
    let persistence = persistence_in(&directory);
    let altered = SnapshotContent::CoinbaseAmountAltered;
    let (snapshot, anchor) = write_snapshot(&chain, &directory, altered);
    let starting = start_with(&persistence, Some(&snapshot), Some(&anchor)).unwrap();
    let extras = BackgroundExtras {
        removal: BackgroundRemoval::AtOnce,
        ..BackgroundExtras::default()
    };

    let (run, _record) = run_background_with(&chain, starting, extras);

    assert!(matches!(run.validation, HistoryValidation::Invalid { .. }));
    assert!(background_directory(&persistence).exists());
    assert!(snapshot_marker_file(&persistence).exists());
}

/// A snapshot whose file matches its anchor but whose set the history contradicts: the verdict, the
/// message, the follower asked to stop, the snapshot's chainstate set aside.
#[test]
fn breaking_a_snapshot_the_history_contradicts_is_set_aside_with_the_message() {
    let chain = history_chain();
    let directory = TestDirectory::new("background-invalid");
    let persistence = persistence_in(&directory);
    let (snapshot, anchor) =
        write_snapshot(&chain, &directory, SnapshotContent::CoinbaseAmountAltered);
    let starting = start_with(&persistence, Some(&snapshot), Some(&anchor)).unwrap();

    let (run, _record) = run_background(&chain, starting);

    assert_eq!(
        run.validation,
        HistoryValidation::Invalid {
            message: invalid_snapshot_message(BASE_HEIGHT, BASE_HEIGHT)
        }
    );
    let Ok(PeerEvent::Local(request)) = run.follower_events.try_recv() else {
        panic!("the follower is asked to stop");
    };
    assert!(matches!(*request, LocalRequest::Stop));
    assert!(!run.publication.is_active_validated());
    let invalid = invalidate_snapshot_chainstate(&persistence).unwrap();
    assert_eq!(invalid, invalid_chainstate_directory(&persistence));
    assert!(invalid.join("base_blockhash").exists());

    let restarted = start_with(&persistence, Some(&snapshot), Some(&anchor)).unwrap();

    assert_eq!(restarted, StartingChainstates::Single);
    assert!(!snapshot_marker_file(&persistence).exists());
    assert_eq!(
        coins_of_state(&persistence),
        (BASE_HEIGHT, coins_at_base(&chain))
    );
}

/// The background chainstate reached the base block in an earlier run, which stopped before
/// comparing.
#[test]
fn breaking_a_contradiction_found_at_the_next_start_stops_the_start() {
    let chain = history_chain();
    let directory = TestDirectory::new("background-invalid-at-start");
    let persistence = persistence_in(&directory);
    let (snapshot, anchor) =
        write_snapshot(&chain, &directory, SnapshotContent::CoinbaseAmountAltered);
    start_with(&persistence, Some(&snapshot), Some(&anchor)).unwrap();
    let (peer_address, peer) = serve(&chain, PeerBehaviour::Honest);
    let background = background_persistence(&persistence);
    sync_with_state::<PagedUtxoState>(
        &regtest_request(peer_address, chain.tip_at(BASE_HEIGHT)),
        Some(&background),
        &ScriptVerifier::new(),
        test_options(TEST_THREADS),
    )
    .unwrap();
    peer.join();

    let refused = start_with(&persistence, Some(&snapshot), Some(&anchor)).unwrap_err();

    let message = invalid_snapshot_message(BASE_HEIGHT, BASE_HEIGHT);
    assert_eq!(
        refused,
        ChainstatesStartError::InvalidSnapshot {
            message: message.clone()
        }
    );
    assert_eq!(
        refused.to_string(),
        format!(
            "{}\n{STARTUP_VALIDATION_FAILURE}",
            fatal_error_message(&message)
        )
    );
    assert!(invalid_chainstate_directory(&persistence).exists());
}

/// Without a snapshot, the node starts with one chainstate: no marker, no background directory,
/// whatever it holds.
#[test]
fn neutral_a_node_without_a_snapshot_starts_with_one_chainstate() {
    let chain = history_chain();
    let directory = TestDirectory::new("background-none");
    let persistence = persistence_in(&directory);
    let (peer_address, peer) = serve(&chain, PeerBehaviour::Honest);
    sync_with_state::<PagedUtxoState>(
        &regtest_request(peer_address, chain.tip()),
        Some(&persistence),
        &ScriptVerifier::new(),
        test_options(TEST_THREADS),
    )
    .unwrap();
    peer.join();

    let starting = start_with(&persistence, None, None).unwrap();

    assert_eq!(starting, StartingChainstates::Single);
    assert!(!snapshot_marker_file(&persistence).exists());
    assert!(!background_directory(&persistence).exists());
}

/// A restart in the middle of the background validation resumes it from its last write: only the
/// blocks after it are downloaded.
#[test]
fn inverse_a_restart_in_the_middle_resumes_from_the_last_write() {
    let chain = history_chain();
    let directory = TestDirectory::new("background-resume");
    let persistence = persistence_in(&directory);
    let (snapshot, anchor) = write_snapshot(&chain, &directory, SnapshotContent::ChainsSet);
    start_with(&persistence, Some(&snapshot), Some(&anchor)).unwrap();
    let (peer_address, peer) = serve(&chain, PeerBehaviour::Honest);
    sync_with_state::<PagedUtxoState>(
        &regtest_request(peer_address, chain.tip_at(MIDDLE_HEIGHT)),
        Some(&background_persistence(&persistence)),
        &ScriptVerifier::new(),
        test_options(TEST_THREADS),
    )
    .unwrap();
    peer.join();

    let restarted = start_with(&persistence, Some(&snapshot), Some(&anchor)).unwrap();
    let StartingChainstates::UnvalidatedSnapshot { resumed_height, .. } = &restarted else {
        panic!("expected the snapshot unvalidated, got {restarted:?}");
    };
    assert_eq!(*resumed_height, MIDDLE_HEIGHT);
    let (run, record) = run_background(&chain, restarted);

    assert_eq!(run.validation, HistoryValidation::Validated);
    let blocks_after_the_middle = usize::try_from(BASE_HEIGHT - MIDDLE_HEIGHT).unwrap();
    assert_eq!(record.sent_block_count, blocks_after_the_middle);
}

/// The snapshot agrees with the chain, but a block of the history under it pays its miner one
/// satoshi too much.
#[test]
fn breaking_an_invalid_block_in_the_history_condemns_the_snapshot() {
    let invalid_height = MIDDLE_HEIGHT;
    let mut chain = RegtestChain::new();
    chain.mine_empty_blocks(invalid_height - 1);
    chain.mine(Vec::new(), CoinbaseClaim::OneSatoshiTooMany);
    chain.mine_empty_blocks(BASE_HEIGHT + BLOCKS_AFTER_SPENDS - invalid_height);
    let directory = TestDirectory::new("background-invalid-block");
    let persistence = persistence_in(&directory);
    let (snapshot, anchor) = write_snapshot(&chain, &directory, SnapshotContent::ChainsSet);
    let starting = start_with(&persistence, Some(&snapshot), Some(&anchor)).unwrap();

    let (run, _record) = run_background(&chain, starting);

    assert_eq!(
        run.validation,
        HistoryValidation::Invalid {
            message: invalid_snapshot_message(BASE_HEIGHT, invalid_height - 1)
        }
    );
    let Ok(PeerEvent::Local(request)) = run.follower_events.try_recv() else {
        panic!("the follower is asked to stop");
    };
    assert!(matches!(*request, LocalRequest::Stop));
}

/// The verdict compares the history's set with the anchor, never with the file.
#[test]
fn derived_the_comparison_judges_the_history_not_the_file() {
    let chain = history_chain();
    let honest_directory = TestDirectory::new("background-honest-file");
    let altered_directory = TestDirectory::new("background-altered-file");
    let (_honest_snapshot, honest_anchor) =
        write_snapshot(&chain, &honest_directory, SnapshotContent::ChainsSet);
    let (altered_snapshot, altered_anchor) = write_snapshot(
        &chain,
        &altered_directory,
        SnapshotContent::CoinbaseAmountAltered,
    );
    let persistence = persistence_in(&altered_directory);
    let starting =
        start_with(&persistence, Some(&altered_snapshot), Some(&altered_anchor)).unwrap();

    let (run, _record) = run_background(&chain, starting);

    assert!(matches!(run.validation, HistoryValidation::Invalid { .. }));
    let background = background_persistence(&persistence);
    let checkpoint = PagedUtxoState::read_checkpoint(&background, ChainName::Regtest)
        .unwrap()
        .unwrap();
    let (history_hash, _count) = utxo_state_hash(&checkpoint.set).unwrap();
    assert_eq!(history_hash, honest_anchor.hash_serialized());
    assert_ne!(history_hash, altered_anchor.hash_serialized());
}

/// While the snapshot is not validated, the node offers the services of a limited node, unpruned as
/// it is here: it cannot serve the blocks under the base.
#[test]
fn derived_an_unvalidated_snapshot_offers_the_services_of_a_limited_node() {
    let chain = history_chain();
    let directory = TestDirectory::new("background-services");
    let persistence = persistence_in(&directory);
    let (snapshot, anchor) = write_snapshot(&chain, &directory, SnapshotContent::ChainsSet);
    let starting = start_with(&persistence, Some(&snapshot), Some(&anchor)).unwrap();

    let (run, record) = run_background(&chain, starting);

    assert_eq!(run.validation, HistoryValidation::Validated);
    assert_eq!(record.our_version.unwrap().services, PRUNED_NODE_SERVICES);
}

// --- The history borrowed from the active chainstate's peers.

/// How long the active chainstate's follower may run before the test gives up.
const BORROWED_RUN_PATIENCE: std::time::Duration = std::time::Duration::from_secs(120);

/// What a node of two chainstates sharing one peer hands back: the background's verdict, what the
/// active chainstate's follower came to, the one peer's record.
struct BorrowedRun {
    validation: HistoryValidation,
    followed: Result<(), String>,
    record: support::PeerRecord,
    active_coins: (u32, Vec<CoinEntry>),
}

/// What the active chainstate's thread needs: its peer, its state, its share with the background
/// chainstate, its interfaces' chain and requests, and when it stops.
struct ActiveParts {
    peer_address: std::net::SocketAddr,
    persistence: Persistence,
    share: ChainstateShare,
    chain: PublishedChain,
    requests: LocalRequests,
    /// Where it listens.
    binds: Vec<std::net::SocketAddr>,
    timings: OutboundTimings,
    stop: bitcoin2050::follow::StopRequest,
}

/// The active chainstate on its thread, as the binary runs it: its session on the snapshot's state,
/// then its follower, until `parts.stop`.
fn spawn_active(parts: ActiveParts) -> std::thread::JoinHandle<Result<(), String>> {
    use bitcoin2050::follow::{
        FollowOptions, FollowSetup, FollowUntil, Following, NodeInterfaces,
        sync_and_follow_with_local_addresses,
    };
    std::thread::spawn(move || {
        let request = bitcoin2050::sync::SyncRequest {
            chain: ChainName::Regtest,
            peers: PeerSource::Operator(vec![parts.peer_address.into()]),
            target: bitcoin2050::sync::SyncTarget::BestChain,
        };
        let following = Following {
            follow: FollowOptions {
                until: FollowUntil::StopRequested {
                    stop: parts.stop,
                    within: BORROWED_RUN_PATIENCE,
                },
                state_write_interval: BORROWED_RUN_PATIENCE,
            },
            mempool: None,
            binds: parts.binds,
            interfaces: Some(NodeInterfaces {
                chain: parts.chain,
                requests: parts.requests,
                mining: None,
                notifications: Vec::new(),
            }),
        };
        let follow_setup = FollowSetup {
            following,
            local_addresses: bitcoin2050::local_address::LocalAddressPolicy::default(),
            chainstate_share: Some(parts.share),
            served_history: bitcoin2050::archive::served_history::ServedHistory::default(),
            pending_state: None,
        };
        let verifier = ScriptVerifier::new();
        sync_and_follow_with_local_addresses::<PagedUtxoState>(
            &request,
            &parts.persistence,
            &verifier,
            bitcoin2050::sync::SyncOptions {
                outbound_timings: parts.timings,
                ..test_options(TEST_THREADS)
            },
            follow_setup,
        )
        .map(|_report| ())
        .map_err(|error| error.to_string())
    })
}

/// The background chainstate of `starting` on its thread, borrowing its blocks through `share` from
/// the active chainstate whose headers `active_chain` publishes, and asking `requests`' follower to
/// stop on an invalid snapshot.
fn spawn_borrowing_background(
    starting: StartingChainstates,
    share: ChainstateShare,
    active_chain: &PublishedChain,
    requests: &LocalRequests,
    active_share: &ChainstateShare,
) -> std::thread::JoinHandle<HistoryValidation> {
    let StartingChainstates::UnvalidatedSnapshot {
        target,
        background,
        resumed_height,
    } = starting
    else {
        panic!("expected an unvalidated snapshot, got {starting:?}");
    };
    let background_chain = PublishedChain::new(ChainName::Regtest, None);
    let publication = ChainstatesPublication::with_snapshot(
        bitcoin2050::coins_cache::DbCache::from_mebibytes(450).sizes(),
        SnapshotChainstates {
            base: target.base,
            base_chain_transaction_count: target.base_chain_transaction_count,
            background_chain: background_chain.clone(),
            resumed_height,
            share: active_share.clone(),
        },
    );
    let setup = BackgroundSetup {
        chain: ChainName::Regtest,
        peers: PeerSource::ActiveChainstate,
        persistence: background,
        options: test_options(TEST_THREADS),
        share,
        target,
        chainstates: publication,
        background_chain,
        active_chain: active_chain.clone(),
        stop_requests: requests.clone(),
        resumed_height,
    };
    spawn_background_validation::<PagedUtxoState, _>(setup, ScriptVerifier::new()).unwrap()
}

/// Runs, as the binary does, the active chainstate on the snapshot's state (its session, then its
/// follower) against one peer serving `chain`, and the background chainstate of `starting`
/// borrowing its blocks through their share.
fn run_borrowing_node(
    chain: &RegtestChain,
    persistence: &Persistence,
    starting: StartingChainstates,
) -> BorrowedRun {
    let (peer_address, peer) = serve(chain, PeerBehaviour::Honest);
    let (active_share, background_share) = ChainstateShare::pair(
        test_options(TEST_THREADS).coins_cache,
        ChainstatesPhase::ActiveInInitialDownload,
    );
    let active_chain = PublishedChain::new(ChainName::Regtest, None);
    let requests = LocalRequests::new();
    let background_thread = spawn_borrowing_background(
        starting,
        background_share,
        &active_chain,
        &requests,
        &active_share,
    );
    let stop = bitcoin2050::follow::StopRequest::new();
    let active_thread = spawn_active(ActiveParts {
        peer_address,
        persistence: persistence.clone(),
        share: active_share,
        chain: active_chain,
        requests,
        binds: Vec::new(),
        timings: OutboundTimings::EXPECTED,
        stop: stop.clone(),
    });
    let validation = background_thread.join().unwrap();
    stop.request();
    let followed = active_thread.join().unwrap();
    let record = peer.join();
    BorrowedRun {
        validation,
        followed,
        record,
        active_coins: coins_of_state(persistence),
    }
}

/// The background chainstate validates the history with blocks the active chainstate's peer sent.
#[test]
fn passing_the_history_is_borrowed_from_the_active_chainstates_peer() {
    let chain = history_chain();
    let directory = TestDirectory::new("background-borrowed");
    let persistence = persistence_in(&directory);
    let (snapshot, anchor) = write_snapshot(&chain, &directory, SnapshotContent::ChainsSet);
    let starting = start_with(&persistence, Some(&snapshot), Some(&anchor)).unwrap();

    let run = run_borrowing_node(&chain, &persistence, starting);

    assert_eq!(run.validation, HistoryValidation::Validated);
    assert_eq!(run.followed, Ok(()));
    assert_eq!(
        coins_of_state(&background_persistence(&persistence)),
        (BASE_HEIGHT, coins_at_base(&chain))
    );
    assert_eq!(run.active_coins.0, chain.tip_height());
    assert!(
        run.record.sent_block_count >= usize::try_from(chain.tip_height()).unwrap(),
        "the one peer served the history and the tip: {} blocks",
        run.record.sent_block_count
    );
}

/// A node at the tip of its chain, which still lacks the history under its snapshot: the test borrows its
/// blocks as the validation of the history does.
struct NodeAtTheTip {
    chain: RegtestChain,
    address: std::net::SocketAddr,
    loan: LentBlocks,
    requests: LocalRequests,
    stop: bitcoin2050::follow::StopRequest,
    active_thread: std::thread::JoinHandle<Result<(), String>>,
    synced_from: support::ServedPeer,
    _directory: TestDirectory,
}

impl NodeAtTheTip {
    fn start(name: &str, timings: OutboundTimings) -> NodeAtTheTip {
        let chain = history_chain();
        let directory = TestDirectory::new(name);
        let persistence = persistence_in(&directory);
        let (snapshot, anchor) = write_snapshot(&chain, &directory, SnapshotContent::ChainsSet);
        start_with(&persistence, Some(&snapshot), Some(&anchor)).unwrap();
        let (peer_address, synced_from) = serve(&chain, PeerBehaviour::Honest);
        let phase = ChainstatesPhase::ActiveInInitialDownload;
        let (active_share, background_share) =
            ChainstateShare::pair(test_options(TEST_THREADS).coins_cache, phase);
        let active_chain = PublishedChain::new(ChainName::Regtest, None);
        let address = std::net::SocketAddr::from(([127, 0, 0, 1], unused_local_port()));
        let stop = bitcoin2050::follow::StopRequest::new();
        let requests = LocalRequests::new();
        let active_thread = spawn_active(ActiveParts {
            peer_address,
            persistence,
            share: active_share,
            chain: active_chain.clone(),
            requests: requests.clone(),
            binds: vec![address],
            timings,
            stop: stop.clone(),
        });
        wait_until("the node never followed its chain", || {
            let height = active_chain.tip().map_or(0, |tip| tip.height);
            height == chain.tip_height() && requests.is_following()
        });
        NodeAtTheTip {
            chain,
            address,
            loan: background_share.loan(),
            requests,
            stop,
            active_thread,
            synced_from,
            _directory: directory,
        }
    }

    /// The node opens a connection of its own to a peer that says nothing when it is asked for blocks.
    fn connected_to_a_silent_peer(&self) -> ScriptedPeer {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let opened = self.requests.ask(|reply| LocalRequest::AddConnection {
            address: address.into(),
            requested: RequestedConnection::FullRelay,
            transport: TransportChoice::V1Plaintext,
            reply,
        });
        opened.unwrap().unwrap();
        let mut peer = ScriptedPeer::accept(&listener, &self.chain);
        peer.asked_for_blocks = AskedForBlocks::SaysNothing;
        peer
    }

    fn stop(self) {
        self.stop.request();
        assert_eq!(self.active_thread.join().unwrap(), Ok(()));
        self.synced_from.join();
    }
}

/// Many that call a node say they have every block and give none. This one is asked for one old block, which
/// then comes from the node's own peer as the fifteen others do.
#[test]
fn breaking_a_caller_that_gives_nothing_is_asked_for_one_old_block() {
    const OLD_BLOCKS: u32 = 16;
    let node = NodeAtTheTip::start("background-silent-caller", OutboundTimings::EXPECTED);
    let mut caller = ScriptedPeer::call(node.address, &node.chain);
    caller.asked_for_blocks = AskedForBlocks::SaysNothing;
    assert!(caller.serve_until(BORROWED_RUN_PATIENCE, |peer| {
        !peer.asked_headers_from.is_empty()
    }));
    let hashes = caller.hashes();
    for height in 1..=OLD_BLOCKS {
        let block_hash = hashes[usize::try_from(height).unwrap()];
        node.loan.want(height, block_hash);
    }

    // The history takes its blocks in their order, as its validation does.
    let loan = node.loan.clone();
    let borrower = std::thread::spawn(move || {
        let taken =
            (1..=OLD_BLOCKS).map_while(|height| loan.take_delivered(height, BORROWED_RUN_PATIENCE));
        taken.count()
    });
    caller.serve_until(BORROWED_RUN_PATIENCE, |_| borrower.is_finished());

    let taken_count = borrower.join().unwrap();
    let asked_count = caller.asked_blocks.len();
    drop(caller);
    node.stop();
    assert_eq!(taken_count, usize::try_from(OLD_BLOCKS).unwrap());
    assert_eq!(asked_count, 1);
}

/// Three peers the node chose owe the history a block each. Two still send something, the third nothing:
/// while the history waits, it leaves its place to another.
#[test]
fn passing_the_slowest_lender_leaves_the_node_at_the_tip_while_the_history_waits() {
    const JUDGEMENT: std::time::Duration = std::time::Duration::from_secs(1);
    const SENT_AT_ONCE_BYTES: usize = 100_000;
    /// Half the time after which any peer that owes a block and says nothing is left.
    const WITHIN: std::time::Duration = std::time::Duration::from_secs(30);
    /// One wait of the history for its next block.
    const ONE_WAIT: std::time::Duration = std::time::Duration::from_millis(200);
    let node = NodeAtTheTip::start(
        "background-slow-lender",
        OutboundTimings {
            lender_judgement: JUDGEMENT,
            ..OutboundTimings::EXPECTED
        },
    );
    let mut peers = [(); 3].map(|()| node.connected_to_a_silent_peer());
    for number in 1..=8_u8 {
        // No peer has these: they stay owed.
        let block_hash = bitcoin2050_primitives::BlockHash::from_hash(
            bitcoin2050_primitives::Hash256::from_bytes([number; 32]),
        );
        node.loan.want(u32::from(number), block_hash);
    }
    let loan = node.loan.clone();
    let history = std::thread::spawn(move || {
        while loan.is_open() {
            assert!(loan.take_delivered(1, ONE_WAIT).is_none());
        }
    });

    let started = std::time::Instant::now();
    while !peers[2].is_closed && started.elapsed() < WITHIN {
        for (place, peer) in peers.iter_mut().enumerate() {
            if place < 2 && !peer.asked_blocks.is_empty() {
                peer.send_bytes_of_no_use(SENT_AT_ONCE_BYTES);
            }
            peer.serve_once();
        }
    }

    let closed = [0, 1, 2].map(|place: usize| peers[place].is_closed);
    drop(peers);
    node.loan.close();
    history.join().unwrap();
    node.stop();
    assert_eq!(closed, [false, false, true]);
}

fn wait_until(what: &str, is_reached: impl Fn() -> bool) {
    let started = std::time::Instant::now();
    while !is_reached() {
        assert!(started.elapsed() < BORROWED_RUN_PATIENCE, "{what}");
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

/// A history that contradicts the snapshot, borrowed from the active chainstate's peer.
#[test]
fn breaking_a_borrowed_history_that_contradicts_the_snapshot_stops_the_follower() {
    let chain = history_chain();
    let directory = TestDirectory::new("background-borrowed-invalid");
    let persistence = persistence_in(&directory);
    let (snapshot, anchor) =
        write_snapshot(&chain, &directory, SnapshotContent::CoinbaseAmountAltered);
    let starting = start_with(&persistence, Some(&snapshot), Some(&anchor)).unwrap();

    let run = run_borrowing_node(&chain, &persistence, starting);

    let HistoryValidation::Invalid { message } = &run.validation else {
        panic!("expected an invalid snapshot, got {:?}", run.validation);
    };
    // The active chainstate's height when the verdict came: anywhere from the base to the tip, as
    // the two chainstates run side by side.
    let is_expected_message = (BASE_HEIGHT..=chain.tip_height())
        .any(|active_height| *message == invalid_snapshot_message(active_height, BASE_HEIGHT));
    assert!(is_expected_message, "another message: {message}");
    assert_eq!(run.followed, Ok(()));
}

// --- SwiftSync: the history validated with BIP-456 hints, BIP-455 spent coins served by a test
// server, and BIP-457's aggregates; on any fault, the ordered validation from the genesis block.

/// Blocks whose outputs the state keeps in the `SwiftSync` cases that use own records.
const OWN_RECORDS_WINDOW: u32 = 6;

/// The outpoints of `chain`'s set at the base block.
fn outpoints_at_base(chain: &RegtestChain) -> std::collections::HashSet<([u8; 32], u32)> {
    coins_at_base(chain)
        .into_iter()
        .map(|(outpoint, _)| outpoint)
        .collect()
}

/// The BIP-456 hintsfile of `chain` at the base block: for each block from height 1, the indices
/// among its spendable outputs of those unspent at the base, computed with the `bitcoin` crate.
fn hints_at_base(chain: &RegtestChain, flipped: Option<(u32, usize)>) -> Vec<u8> {
    use bitcoin2050_swiftsync::{HintsfileWriter, UnspentIndices};
    let unspent = outpoints_at_base(chain);
    let mut writer = HintsfileWriter::new(BASE_HEIGHT);
    for height in 1..=BASE_HEIGHT {
        let block = &chain.blocks[usize::try_from(height).unwrap()];
        let mut indices = Vec::new();
        let mut position = 0_usize;
        for transaction in &block.txdata {
            let txid = bitcoin::hashes::Hash::to_byte_array(transaction.compute_txid());
            for (vout, output) in transaction.output.iter().enumerate() {
                let script = output.script_pubkey.as_bytes();
                if script.first() == Some(&0x6a) || script.len() > 10_000 {
                    continue;
                }
                let mut is_unspent = unspent.contains(&(txid, u32::try_from(vout).unwrap()));
                if flipped == Some((height, position)) {
                    is_unspent = !is_unspent;
                }
                if is_unspent {
                    indices.push(u32::try_from(position).unwrap());
                }
                position += 1;
            }
        }
        writer
            .add_block(&UnspentIndices::new(indices).unwrap())
            .unwrap();
    }
    writer.finish().unwrap()
}

/// A background chainstate's setup on the block peer at `block_address`, with what the test reads
/// afterwards.
struct BackgroundParts {
    setup: BackgroundSetup,
    publication: ChainstatesPublication,
    active_share: ChainstateShare,
    follower_events: mpsc::Receiver<PeerEvent>,
}

fn background_parts(
    target: SnapshotTarget,
    background: Persistence,
    resumed_height: u32,
    block_address: std::net::SocketAddr,
) -> BackgroundParts {
    let options = test_options(TEST_THREADS);
    let (active_share, background_share) = ChainstateShare::pair(
        options.coins_cache,
        ChainstatesPhase::ActiveInInitialDownload,
    );
    let background_chain = PublishedChain::new(ChainName::Regtest, None);
    let publication = ChainstatesPublication::with_snapshot(
        bitcoin2050::coins_cache::DbCache::from_mebibytes(450).sizes(),
        SnapshotChainstates {
            base: target.base,
            base_chain_transaction_count: target.base_chain_transaction_count,
            background_chain: background_chain.clone(),
            resumed_height,
            share: active_share.clone(),
        },
    );
    let stop_requests = LocalRequests::new();
    let (events, follower_events) = mpsc::channel();
    stop_requests.attach(events);
    let setup = BackgroundSetup {
        chain: ChainName::Regtest,
        peers: PeerSource::Operator(vec![block_address.into()]),
        persistence: background,
        options,
        share: background_share,
        target,
        chainstates: publication.clone(),
        background_chain,
        active_chain: PublishedChain::new(ChainName::Regtest, None),
        stop_requests,
        resumed_height,
    };
    BackgroundParts {
        setup,
        publication,
        active_share,
        follower_events,
    }
}

/// What a `SwiftSync` run hands back besides the verdict: the block peer's connections and the
/// BIP-455 server's record.
struct SwiftSyncRun {
    run: BackgroundRun,
    block_connections: Vec<support::PeerRecord>,
    server: support::PeerRecord,
}

/// Runs the background chainstate of `starting` with `SwiftSync`.
fn run_background_with_swiftsync(
    chain: &RegtestChain,
    starting: StartingChainstates,
    hints: &[u8],
    answers: support::SpentCoinsAnswers,
    own_records_window: u32,
) -> SwiftSyncRun {
    let StartingChainstates::UnvalidatedSnapshot {
        target,
        background,
        resumed_height,
    } = starting
    else {
        panic!("expected an unvalidated snapshot, got {starting:?}");
    };
    let hints_file = background
        .state_file
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("hints.bip456");
    std::fs::write(&hints_file, hints).unwrap();
    let (block_address, block_peer) = support::serve_connections(chain, PeerBehaviour::Honest, 2);
    let (server_address, server) = serve(chain, PeerBehaviour::ServesSpentCoins(answers));
    let parts = background_parts(target, background, resumed_height, block_address);
    let swiftsync = SwiftSyncConfig {
        hints_file,
        servers: vec![server_address],
        own_records_window,
    };
    let handle = spawn_background_validation_with_swiftsync::<PagedUtxoState, _>(
        parts.setup,
        swiftsync,
        ScriptVerifier::new(),
    )
    .unwrap();
    parts.active_share.note_active_caught_up();
    let validation = handle.join().unwrap();
    let run = BackgroundRun {
        validation,
        publication: parts.publication,
        follower_events: parts.follower_events,
        phase_after: parts.active_share.phase(),
    };
    SwiftSyncRun {
        run,
        block_connections: block_peer.join(),
        server: server.join(),
    }
}

/// A snapshot of the chain's own set, loaded: the start of every `SwiftSync` case.
fn snapshot_started(
    chain: &RegtestChain,
    directory: &TestDirectory,
) -> (Persistence, StartingChainstates) {
    let persistence = persistence_in(directory);
    let (snapshot, anchor) = write_snapshot(chain, directory, SnapshotContent::ChainsSet);
    let starting = start_with(&persistence, Some(&snapshot), Some(&anchor)).unwrap();
    (persistence, starting)
}

/// `SwiftSync` validates the history alone: one pass over the blocks, the spent coins from the
/// server, the final set the chain's own at the base block, the verdict.
#[test]
fn passing_swiftsync_validates_the_history_in_one_pass() {
    let chain = history_chain();
    let directory = TestDirectory::new("swiftsync-valid");
    let (persistence, starting) = snapshot_started(&chain, &directory);
    let hints = hints_at_base(&chain, None);

    let outcome = run_background_with_swiftsync(
        &chain,
        starting,
        &hints,
        support::SpentCoinsAnswers::Honest,
        0,
    );

    assert_eq!(outcome.run.validation, HistoryValidation::Validated);
    assert_eq!(outcome.run.phase_after, ChainstatesPhase::SingleChainstate);
    assert_eq!(outcome.block_connections.len(), 1, "no ordered pass");
    assert!(outcome.server.spent_coins_answers > 0);
    let background = background_persistence(&persistence);
    assert!(!bitcoin2050::swiftsync::history::swiftsync_directory(&background).exists());
    assert_eq!(
        coins_of_state(&background),
        (BASE_HEIGHT, coins_at_base(&chain))
    );
    let (snapshot, anchor) = write_snapshot(&chain, &directory, SnapshotContent::ChainsSet);
    let restarted = start_with(&persistence, Some(&snapshot), Some(&anchor)).unwrap();
    assert_eq!(restarted, StartingChainstates::Single);
    assert!(!background_directory(&persistence).exists());
}

/// The state's own records of its last blocks change nothing to the verdict nor to the final set:
/// only fewer coins come from the server.
#[test]
fn neutral_own_records_change_neither_the_verdict_nor_the_final_set() {
    let chain = history_chain();
    let directory = TestDirectory::new("swiftsync-own-records");
    let (persistence, starting) = snapshot_started(&chain, &directory);
    let hints = hints_at_base(&chain, None);

    let outcome = run_background_with_swiftsync(
        &chain,
        starting,
        &hints,
        support::SpentCoinsAnswers::Honest,
        OWN_RECORDS_WINDOW,
    );

    assert_eq!(outcome.run.validation, HistoryValidation::Validated);
    assert_eq!(outcome.block_connections.len(), 1, "no ordered pass");
    assert_eq!(
        coins_of_state(&background_persistence(&persistence)),
        (BASE_HEIGHT, coins_at_base(&chain))
    );
}

/// One hint inverted: the aggregates differ at the base block, nothing is accepted from
/// `SwiftSync`, and the ordered validation, from the genesis block, gives the verdict and the
/// chain's own set.
#[test]
fn breaking_a_flipped_hint_falls_back_to_the_ordered_validation() {
    let chain = history_chain();
    let directory = TestDirectory::new("swiftsync-flipped-hint");
    let (persistence, starting) = snapshot_started(&chain, &directory);
    let hints = hints_at_base(&chain, Some((BASE_HEIGHT, 0)));

    let outcome = run_background_with_swiftsync(
        &chain,
        starting,
        &hints,
        support::SpentCoinsAnswers::Honest,
        0,
    );

    assert_eq!(outcome.run.validation, HistoryValidation::Validated);
    assert_eq!(outcome.block_connections.len(), 2, "the ordered pass ran");
    let background = background_persistence(&persistence);
    assert!(!bitcoin2050::swiftsync::history::swiftsync_directory(&background).exists());
    assert_eq!(
        coins_of_state(&background),
        (BASE_HEIGHT, coins_at_base(&chain))
    );
}

/// A server that leaves a coin out of an answer is dropped (its connection closed, as BIP-455
/// requires), and the ordered validation takes the history over.
#[test]
fn breaking_a_server_leaving_a_coin_out_is_dropped_and_the_ordered_validation_decides() {
    let chain = history_chain();
    let directory = TestDirectory::new("swiftsync-coin-dropped");
    let (persistence, starting) = snapshot_started(&chain, &directory);
    let hints = hints_at_base(&chain, None);

    let outcome = run_background_with_swiftsync(
        &chain,
        starting,
        &hints,
        support::SpentCoinsAnswers::CoinDroppedAt(BASE_HEIGHT),
        0,
    );

    assert_eq!(outcome.run.validation, HistoryValidation::Validated);
    assert_eq!(outcome.block_connections.len(), 2, "the ordered pass ran");
    assert_eq!(
        coins_of_state(&background_persistence(&persistence)),
        (BASE_HEIGHT, coins_at_base(&chain))
    );
}

/// A server whose answer fits its block but lies on an amount: refused, by a rule that reads the
/// coin or by the aggregates, never accepted; the ordered validation decides.
#[test]
fn breaking_a_server_lying_on_an_amount_is_never_accepted() {
    let chain = history_chain();
    let directory = TestDirectory::new("swiftsync-amount-raised");
    let (persistence, starting) = snapshot_started(&chain, &directory);
    let hints = hints_at_base(&chain, None);

    let outcome = run_background_with_swiftsync(
        &chain,
        starting,
        &hints,
        support::SpentCoinsAnswers::AmountRaisedAt(BASE_HEIGHT),
        0,
    );

    assert_eq!(outcome.run.validation, HistoryValidation::Validated);
    assert_eq!(outcome.block_connections.len(), 2, "the ordered pass ran");
    assert_eq!(
        coins_of_state(&background_persistence(&persistence)),
        (BASE_HEIGHT, coins_at_base(&chain))
    );
}

/// A truncated hintsfile: the attempt never starts its session, the server is never asked, and the
/// ordered validation takes the history over.
#[test]
fn breaking_a_truncated_hintsfile_falls_back_before_any_request() {
    let chain = history_chain();
    let directory = TestDirectory::new("swiftsync-truncated-hints");
    let (persistence, starting) = snapshot_started(&chain, &directory);
    let hints = hints_at_base(&chain, None);

    let outcome = run_background_with_swiftsync(
        &chain,
        starting,
        &hints[..hints.len() - 1],
        support::SpentCoinsAnswers::Honest,
        0,
    );

    assert_eq!(outcome.run.validation, HistoryValidation::Validated);
    assert_eq!(outcome.server.spent_coins_answers, 0);
    assert_eq!(
        coins_of_state(&background_persistence(&persistence)),
        (BASE_HEIGHT, coins_at_base(&chain))
    );
}

/// The hintsfile reader's exact errors, as the attempt meets them: a truncated file, a file for
/// another height.
#[test]
fn breaking_a_malformed_hintsfile_is_refused_with_the_exact_error() {
    use bitcoin2050::swiftsync::hints::{HintsLoadError, LoadedHints};
    use bitcoin2050_primitives::{DecodeError, DecodeErrorKind};
    use bitcoin2050_swiftsync::HintsfileError;
    let chain = history_chain();
    let hints = hints_at_base(&chain, None);
    let truncated = hints[..hints.len() - 1].to_vec();

    let truncated_refusal = LoadedHints::from_bytes(truncated, BASE_HEIGHT).unwrap_err();
    let other_height = LoadedHints::from_bytes(hints, BASE_HEIGHT + 1).unwrap_err();

    let HintsLoadError::Refused(HintsfileError::Decode(DecodeError { kind, .. })) =
        truncated_refusal
    else {
        panic!("{truncated_refusal:?}");
    };
    assert!(matches!(kind, DecodeErrorKind::UnexpectedEnd { .. }));
    assert_eq!(
        other_height,
        HintsLoadError::Refused(HintsfileError::ForAnotherHeight {
            expected: BASE_HEIGHT + 1,
            found: BASE_HEIGHT,
        })
    );
}

// --- SwiftSync served by one of our nodes: the spent coins come from our node's undo data,
// negotiated with BIP-434's feature, where the cases above take them from a test server.

/// Runs the background chainstate of `starting` with `SwiftSync`, the spent coins asked of the
/// BIP-455 `servers`, the hints in `hints`.
fn run_background_with_swiftsync_from(
    chain: &RegtestChain,
    starting: StartingChainstates,
    hints: &[u8],
    servers: Vec<std::net::SocketAddr>,
) -> (BackgroundRun, Vec<support::PeerRecord>) {
    let StartingChainstates::UnvalidatedSnapshot {
        target,
        background,
        resumed_height,
    } = starting
    else {
        panic!("expected an unvalidated snapshot, got {starting:?}");
    };
    let data_directory = background.state_file.parent().unwrap().parent().unwrap();
    let hints_file = data_directory.join("hints.bip456");
    std::fs::write(&hints_file, hints).unwrap();
    let (block_address, block_peer) = support::serve_connections(chain, PeerBehaviour::Honest, 2);
    let parts = background_parts(target, background, resumed_height, block_address);
    let swiftsync = SwiftSyncConfig {
        hints_file,
        servers,
        own_records_window: 0,
    };
    let handle = spawn_background_validation_with_swiftsync::<PagedUtxoState, _>(
        parts.setup,
        swiftsync,
        ScriptVerifier::new(),
    )
    .unwrap();
    parts.active_share.note_active_caught_up();
    let validation = handle.join().unwrap();
    let run = BackgroundRun {
        validation,
        publication: parts.publication,
        follower_events: parts.follower_events,
        phase_after: parts.active_share.phase(),
    };
    (run, block_peer.join())
}

/// A snapshot node validates its history with `SwiftSync` from one of our nodes, which syncs the
/// same chain and serves its spent coins.
#[test]
fn inverse_a_snapshot_node_validates_its_history_from_our_serving_node() {
    let chain = history_chain();
    let server = support::OurServingNode::start(&chain, "swiftsync-our-server");
    let directory = TestDirectory::new("swiftsync-from-our-node");
    let (persistence, starting) = snapshot_started(&chain, &directory);
    let hints = hints_at_base(&chain, None);

    let (run, block_connections) =
        run_background_with_swiftsync_from(&chain, starting, &hints, vec![server.address]);
    server.stop();

    assert_eq!(run.validation, HistoryValidation::Validated);
    assert_eq!(block_connections.len(), 1, "no ordered pass");
    assert_eq!(
        coins_of_state(&background_persistence(&persistence)),
        (BASE_HEIGHT, coins_at_base(&chain))
    );
}

/// Our serving node gone before the history is asked: no server left, nothing accepted from
/// `SwiftSync`, and the ordered validation gives the verdict and the set.
#[test]
fn breaking_our_serving_node_gone_falls_back_to_the_ordered_validation() {
    let chain = history_chain();
    let server = support::OurServingNode::start(&chain, "swiftsync-server-gone");
    let gone_address = server.address;
    server.stop();
    let directory = TestDirectory::new("swiftsync-server-gone-node");
    let (persistence, starting) = snapshot_started(&chain, &directory);
    let hints = hints_at_base(&chain, None);

    let (run, block_connections) =
        run_background_with_swiftsync_from(&chain, starting, &hints, vec![gone_address]);

    assert_eq!(run.validation, HistoryValidation::Validated);
    assert_eq!(block_connections.len(), 2, "the ordered pass ran");
    assert_eq!(
        coins_of_state(&background_persistence(&persistence)),
        (BASE_HEIGHT, coins_at_base(&chain))
    );
}

// --- BIP-456 hints generated from the blocks one of our nodes stored, compared with the hints the
// `bitcoin` crate computes above.

/// The chain's base block, as the generator is given it.
fn base_of(chain: &RegtestChain) -> bitcoin2050_validation::chain::ChainTip {
    chain.tip_at(BASE_HEIGHT)
}

/// The hints generated at the base from the store of one of our nodes synced to `chain`.
fn hints_from_our_node(chain: &RegtestChain, name: &str) -> Vec<u8> {
    use bitcoin2050::swiftsync::hints_generation::hintsfile_from_storage;
    let stopped = support::OurServingNode::start(chain, name).stop_keeping_storage();
    let storage = stopped.open_storage();
    let rule_chain = ChainName::Regtest.rule_chain();
    hintsfile_from_storage(&storage, rule_chain, base_of(chain))
        .unwrap()
        .bytes
}

/// The hintsfile generated from our node's store is the one another library computes from the
/// chain, byte for byte.
#[test]
fn passing_hints_generated_from_our_nodes_store_are_another_librarys() {
    let chain = history_chain();

    let generated = hints_from_our_node(&chain, "hints-generated");

    assert_eq!(generated, hints_at_base(&chain, None));
}

/// A base the store does not hold, or one given at another height, is refused with its exact error.
#[test]
fn breaking_a_base_not_stored_or_at_another_height_is_refused() {
    use bitcoin2050::swiftsync::hints_generation::{HintsGenerationError, hintsfile_from_storage};
    let chain = history_chain();
    let stopped =
        support::OurServingNode::start(&chain, "hints-refused-base").stop_keeping_storage();
    let storage = stopped.open_storage();
    let rule_chain = ChainName::Regtest.rule_chain();
    let unknown = bitcoin2050_validation::chain::ChainTip {
        height: BASE_HEIGHT,
        block_hash: bitcoin2050_primitives::BlockHash::from_hash(
            bitcoin2050_primitives::Hash256::from_bytes([0xee; 32]),
        ),
    };
    let misplaced = bitcoin2050_validation::chain::ChainTip {
        height: BASE_HEIGHT + 1,
        ..base_of(&chain)
    };

    let not_stored = hintsfile_from_storage(&storage, rule_chain, unknown).unwrap_err();
    let wrong_height = hintsfile_from_storage(&storage, rule_chain, misplaced).unwrap_err();

    assert_eq!(
        not_stored,
        HintsGenerationError::BaseNotStored {
            block_hash: unknown.block_hash
        }
    );
    assert_eq!(
        wrong_height,
        HintsGenerationError::BaseHeightMismatch {
            expected: BASE_HEIGHT + 1,
            found: BASE_HEIGHT,
        }
    );
}

/// The blocks stored above the base change nothing: a node synced only to the base and one synced
/// beyond it give the same file.
#[test]
fn neutral_blocks_above_the_base_change_no_hint() {
    let chain = history_chain();
    let base_index = usize::try_from(BASE_HEIGHT).unwrap();
    let chain_to_base = chain.first_blocks(base_index + 1);

    let from_longer = hints_from_our_node(&chain, "hints-longer-chain");
    let from_base_only = hints_from_our_node(&chain_to_base, "hints-chain-to-base");

    assert_eq!(from_longer, from_base_only);
}

/// Read back by the `swiftsync` crate's strict reader, the file hints unspent exactly the outputs
/// of the set at the base, no more, no less.
#[test]
fn inverse_the_generated_file_reads_back_to_the_set_at_the_base() {
    use bitcoin2050_swiftsync::Hintsfile;
    let chain = history_chain();

    let generated = hints_from_our_node(&chain, "hints-read-back");
    let read_back = Hintsfile::parse_for_height(&generated, BASE_HEIGHT).unwrap();

    let coin_count = u64::try_from(coins_at_base(&chain).len()).unwrap();
    assert_eq!(read_back.unspent_output_count().unwrap(), coin_count);
}

/// The whole flow of the regtest proof, in process.
#[test]
fn derived_a_snapshot_node_validates_with_hints_and_spent_coins_from_our_node() {
    let chain = history_chain();
    let hints = hints_from_our_node(&chain, "hints-whole-flow");
    let server = support::OurServingNode::start(&chain, "hints-whole-flow-server");
    let directory = TestDirectory::new("hints-whole-flow-node");
    let (persistence, starting) = snapshot_started(&chain, &directory);

    let (run, block_connections) =
        run_background_with_swiftsync_from(&chain, starting, &hints, vec![server.address]);
    server.stop();

    assert_eq!(run.validation, HistoryValidation::Validated);
    assert_eq!(block_connections.len(), 1, "no ordered pass");
    assert_eq!(
        coins_of_state(&background_persistence(&persistence)),
        (BASE_HEIGHT, coins_at_base(&chain))
    );
}

// --- The speed pass: the client names the blocks by our own header chain, and its requests and
// answers go on a thread of their own.

/// The client names the blocks by our own header chain, synced and validated by the session before
/// its first block.
#[test]
fn derived_the_bip455_server_is_asked_for_no_header() {
    let chain = history_chain();
    let directory = TestDirectory::new("swiftsync-no-server-headers");
    let (persistence, starting) = snapshot_started(&chain, &directory);
    let hints = hints_at_base(&chain, None);

    let outcome = run_background_with_swiftsync(
        &chain,
        starting,
        &hints,
        support::SpentCoinsAnswers::Honest,
        0,
    );

    assert_eq!(outcome.run.validation, HistoryValidation::Validated);
    assert_eq!(outcome.block_connections.len(), 1, "no ordered pass");
    assert_eq!(
        outcome.server.sent_header_count, 0,
        "no header asked of the server"
    );
    assert!(outcome.server.spent_coins_answers > 0);
    assert_eq!(
        coins_of_state(&background_persistence(&persistence)),
        (BASE_HEIGHT, coins_at_base(&chain))
    );
}

/// Leaves the state of `persistence` as a node killed while it loaded its snapshot does.
fn cut_the_load_short(persistence: &Persistence) {
    start_state_creation(persistence).unwrap();
    let chainstate = persistence.chainstate_directory();
    let mut removed_count = 0;
    for entry in std::fs::read_dir(&chainstate).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if name.starts_with("MANIFEST") {
            std::fs::remove_file(&path).unwrap();
            removed_count += 1;
        }
    }
    assert_eq!(removed_count, 1);
    std::fs::write(chainstate.join("OBFUSCATION"), b"").unwrap();
}

/// A node killed while its snapshot loads starts the load over at its next start, and holds the
/// snapshot's very coins: it refused every start.
#[test]
fn breaking_a_snapshot_load_cut_short_is_started_over() {
    let chain = history_chain();
    let directory = TestDirectory::new("load-cut-short");
    let persistence = persistence_in(&directory);
    let (snapshot, anchor) = write_snapshot(&chain, &directory, SnapshotContent::ChainsSet);
    start_with(&persistence, Some(&snapshot), Some(&anchor)).unwrap();
    cut_the_load_short(&persistence);

    let restarted = start_with(&persistence, Some(&snapshot), Some(&anchor)).unwrap();

    assert!(matches!(
        restarted,
        StartingChainstates::UnvalidatedSnapshot {
            resumed_height: 0,
            ..
        }
    ));
    assert_eq!(
        coins_of_state(&persistence),
        (BASE_HEIGHT, coins_at_base(&chain))
    );
    assert!(!creation_mark_file(&persistence).exists());
}

/// A load that ended is not made again, whatever became of the snapshot's file.
#[test]
fn neutral_a_snapshot_loaded_whole_is_not_loaded_again() {
    let chain = history_chain();
    let directory = TestDirectory::new("load-whole");
    let persistence = persistence_in(&directory);
    let (snapshot, anchor) = write_snapshot(&chain, &directory, SnapshotContent::ChainsSet);
    start_with(&persistence, Some(&snapshot), Some(&anchor)).unwrap();
    assert!(!creation_mark_file(&persistence).exists());
    std::fs::remove_file(&snapshot).unwrap();

    let restarted = start_with(&persistence, Some(&snapshot), Some(&anchor)).unwrap();

    assert!(matches!(
        restarted,
        StartingChainstates::UnvalidatedSnapshot { .. }
    ));
}

/// Started again without the snapshot, a node whose load was cut short keeps nothing of it: no
/// state, and no marker that would name one.
#[test]
fn inverse_a_load_cut_short_leaves_nothing_to_a_start_without_the_snapshot() {
    let chain = history_chain();
    let directory = TestDirectory::new("load-given-up");
    let persistence = persistence_in(&directory);
    let (snapshot, anchor) = write_snapshot(&chain, &directory, SnapshotContent::ChainsSet);
    start_with(&persistence, Some(&snapshot), Some(&anchor)).unwrap();
    cut_the_load_short(&persistence);

    let restarted = start_with(&persistence, None, None).unwrap();

    assert_eq!(restarted, StartingChainstates::Single);
    assert!(!persistence.chainstate_directory().exists());
    assert!(!snapshot_marker_file(&persistence).exists());
}
