//! The archive mode under a snapshot.

mod support;

use std::num::{NonZeroU32, NonZeroUsize};
use std::path::Path;

use bitcoin2050::archive::history_blocks::HistoryBlocks;
use bitcoin2050::archive::layout::{
    ArchiveLayoutError, HistoryStorageFormat, archive_directory, archive_limit_file,
    history_at_start, preserve_history_blocks,
};
use bitcoin2050::archive::ledger::ArchiveLedger;
use bitcoin2050::archive::plan::PartialArchivePlan;
use bitcoin2050::archive::served_history::{ArchiveMode, HistoryValidity, ServedHistory};
use bitcoin2050::background_validation::{
    BackgroundExtras, BackgroundSetup, ChainstatesStart, ChainstatesStartError,
    HistoryBlocksOnValidation, StartingChainstates, open_chainstates_keeping,
    spawn_background_validation_keeping,
};
use bitcoin2050::chain::ChainName;
use bitcoin2050::chainstate_share::{ChainstateShare, ChainstatesPhase};
use bitcoin2050::last_blocks_check::{
    CheckLevel, CheckMeans, CheckReach, LastBlocks, LastBlocksCheck, reach_of_the_check,
};
use bitcoin2050::paged_state::PagedUtxoState;
use bitcoin2050::services::chain_view::PublishedChain;
use bitcoin2050::services::chainstates::{
    ChainstatesPublication, HistoryValidation, SnapshotChainstates,
};
use bitcoin2050::services::requests::LocalRequests;
use bitcoin2050::snapshot_chainstates::{background_directory, background_persistence};
use bitcoin2050::state::UtxoState;
use bitcoin2050::storage::NodeStorage;
use bitcoin2050::storage::block_encoding::BlockEncoding;
use bitcoin2050::swiftsync::history::SwiftSyncConfig;
use bitcoin2050::sync::{PeerSource, Persistence};
use bitcoin2050_block_files::NetworkMagic;
use bitcoin2050_partial_archives::{ArchiveClasses, UnitSize};
use bitcoin2050_snapshot::SnapshotAnchor;
use bitcoin2050_validation::ScriptVerifier;
use support::{
    PeerBehaviour, RegtestChain, SpentCoinsAnswers, TestDirectory, bip456_hints_at, serve,
    test_options, write_regtest_snapshot,
};

/// The snapshot's base block, as in the background validation's tests.
const BASE_HEIGHT: u32 = 102;
/// Empty blocks mined after the chain's spends, so that the active chain runs past the base block.
const BLOCKS_AFTER_SPENDS: u32 = 3;
/// Threads of the tests' syncs.
const TEST_THREADS: usize = 2;
/// The tests' units: 10 blocks; the plan `4:1` keeps the heights 10 to 19, 50 to 59 and 90 to 99
/// under the base block.
const UNIT_BLOCKS: u32 = 10;
/// The heights a partial archive of `4:1` keeps under the base block.
const KEPT_HEIGHTS: [std::ops::RangeInclusive<u32>; 3] = [10..=19, 50..=59, 90..=99];
/// A budget the test chain never reaches.
const LARGE_BUDGET_BYTES: u64 = 1 << 40;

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

fn format() -> HistoryStorageFormat {
    HistoryStorageFormat {
        magic: NetworkMagic::REGTEST,
        max_block_file_size_bytes: test_options(TEST_THREADS).block_file_size.max_bytes(),
        encoding: BlockEncoding::Compact,
    }
}

fn partial_mode(persistence: &Persistence) -> ArchiveMode {
    let plan = PartialArchivePlan {
        classes: ArchiveClasses::parse("4:1").unwrap(),
        unit_size: UnitSize::of_blocks(NonZeroU32::new(UNIT_BLOCKS).unwrap()),
        budget_bytes: LARGE_BUDGET_BYTES,
    };
    let ledger = ArchiveLedger::open(&archive_limit_file(persistence), plan).unwrap();
    ArchiveMode::Partial(ledger)
}

fn start_keeping(
    persistence: &Persistence,
    snapshot: &Path,
    anchor: &SnapshotAnchor,
) -> Result<StartingChainstates, ChainstatesStartError> {
    open_chainstates_keeping::<PagedUtxoState>(
        &ChainstatesStart {
            persistence,
            chain: ChainName::Regtest,
            snapshot: Some(snapshot),
            regtest_anchor: Some(anchor),
            is_reindex: false,
        },
        HistoryBlocksOnValidation::Kept,
    )
}

/// Runs the background chainstate of `starting` against a peer serving `chain`, the active
/// chainstate having caught up, keeping the history as `history` says; gives the verdict.
fn run_background_keeping(
    chain: &RegtestChain,
    starting: StartingChainstates,
    history: &ServedHistory,
) -> HistoryValidation {
    run_background_with(chain, starting, history, None)
}

/// [`run_background_keeping`], the history tried with `SwiftSync` first when `swiftsync` says so.
fn run_background_with(
    chain: &RegtestChain,
    starting: StartingChainstates,
    history: &ServedHistory,
    swiftsync: Option<SwiftSyncConfig>,
) -> HistoryValidation {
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
    let setup = BackgroundSetup {
        chain: ChainName::Regtest,
        peers: PeerSource::Operator(vec![peer_address.into()]),
        persistence: background,
        options,
        share: background_share,
        target,
        chainstates: publication,
        background_chain,
        active_chain: PublishedChain::new(ChainName::Regtest, None),
        stop_requests: LocalRequests::new(),
        resumed_height,
    };
    let extras = BackgroundExtras {
        swiftsync,
        history: history.clone(),
        ..BackgroundExtras::default()
    };
    let handle = spawn_background_validation_keeping::<PagedUtxoState, _>(
        setup,
        extras,
        ScriptVerifier::new(),
    )
    .unwrap();
    active_share.note_active_caught_up();
    let validation = handle.join().unwrap();
    peer.join();
    validation
}

/// Every block `history` serves reads back as the chain's own; gives their heights.
fn served_heights(history: &ServedHistory, chain: &RegtestChain) -> Vec<u32> {
    let blocks = history.blocks().unwrap();
    let all_bytes = chain.block_bytes();
    let mut heights = Vec::new();
    for height in blocks.positions().heights() {
        let position = blocks.positions().position_at(height).unwrap();
        let block_hash = chain.tip_at(height).block_hash;
        let read = blocks.reader().read_block(position, &block_hash).unwrap();
        assert_eq!(
            read,
            all_bytes[usize::try_from(height).unwrap()],
            "{height}"
        );
        heights.push(height);
    }
    heights
}

fn kept_heights() -> Vec<u32> {
    KEPT_HEIGHTS.iter().flat_map(Clone::clone).collect()
}

/// A full archive: once the history is validated, every block from the genesis block to the base
/// block is served and `NODE_NETWORK` offered.
#[test]
fn passing_a_full_archive_keeps_and_serves_the_validated_history() {
    let chain = history_chain();
    let directory = TestDirectory::new("archive-full");
    let persistence = persistence_in(&directory);
    let (snapshot, anchor) = write_regtest_snapshot(&chain, &directory, BASE_HEIGHT);
    let starting = start_keeping(&persistence, &snapshot, &anchor).unwrap();
    let history = ServedHistory::new(
        ArchiveMode::Full,
        HistoryValidity::AwaitingBackgroundValidation,
    );

    let validation = run_background_keeping(&chain, starting, &history);

    assert_eq!(validation, HistoryValidation::Validated);
    assert!(history.offers_whole_history());
    let every_height: Vec<u32> = (0..=BASE_HEIGHT).collect();
    assert_eq!(served_heights(&history, &chain), every_height);

    let restarted = start_keeping(&persistence, &snapshot, &anchor).unwrap();
    let history_after = history_at_start(
        &persistence,
        format(),
        &ArchiveMode::Full,
        HistoryValidity::Validated,
    )
    .unwrap();

    assert_eq!(restarted, StartingChainstates::Single);
    assert!(!background_directory(&persistence).exists());
    assert!(archive_directory(&persistence).exists());
    assert_eq!(served_heights(&history_after, &chain), every_height);
}

/// A partial archive: the background chainstate's files are cut at units, those of the units the
/// plan does not keep are pruned once the history is validated, the kept ones served, then moved
/// into `archive/` at the next start.
#[test]
fn passing_a_partial_archive_keeps_only_its_units_of_the_validated_history() {
    let chain = history_chain();
    let directory = TestDirectory::new("archive-partial");
    let persistence = persistence_in(&directory);
    let (snapshot, anchor) = write_regtest_snapshot(&chain, &directory, BASE_HEIGHT);
    let starting = start_keeping(&persistence, &snapshot, &anchor).unwrap();
    let mode = partial_mode(&persistence);
    let history = ServedHistory::new(mode.clone(), HistoryValidity::AwaitingBackgroundValidation);

    let validation = run_background_keeping(&chain, starting, &history);

    assert_eq!(validation, HistoryValidation::Validated);
    assert!(!history.offers_whole_history());
    assert_eq!(served_heights(&history, &chain), kept_heights());

    start_keeping(&persistence, &snapshot, &anchor).unwrap();
    let history_after =
        history_at_start(&persistence, format(), &mode, HistoryValidity::Validated).unwrap();

    assert!(!background_directory(&persistence).exists());
    assert_eq!(served_heights(&history_after, &chain), kept_heights());
}

/// A full archive whose history `SwiftSync` validates: the attempt's blocks become the background
/// chainstate's, and are served as those of the ordered validation are.
#[test]
fn passing_a_full_archive_keeps_the_history_swiftsync_validated() {
    let chain = history_chain();
    let directory = TestDirectory::new("archive-swiftsync");
    let persistence = persistence_in(&directory);
    let (snapshot, anchor) = write_regtest_snapshot(&chain, &directory, BASE_HEIGHT);
    let starting = start_keeping(&persistence, &snapshot, &anchor).unwrap();
    let hints_file = directory.path.join("hints.bip456");
    std::fs::write(&hints_file, bip456_hints_at(&chain, BASE_HEIGHT)).unwrap();
    let (server_address, server) = serve(
        &chain,
        PeerBehaviour::ServesSpentCoins(SpentCoinsAnswers::Honest),
    );
    let swiftsync = SwiftSyncConfig {
        hints_file,
        servers: vec![server_address],
        own_records_window: 0,
    };
    let history = ServedHistory::new(
        ArchiveMode::Full,
        HistoryValidity::AwaitingBackgroundValidation,
    );

    let validation = run_background_with(&chain, starting, &history, Some(swiftsync));
    server.join();

    assert_eq!(validation, HistoryValidation::Validated);
    assert!(history.offers_whole_history());
    let every_height: Vec<u32> = (0..=BASE_HEIGHT).collect();
    assert_eq!(served_heights(&history, &chain), every_height);
}

/// A node that started from a snapshot and validated the history behind it has every block, in two folders: a check of the whole chain looks at all of them.
#[test]
fn breaking_a_check_of_a_whole_node_from_a_snapshot_goes_to_the_genesis_block() {
    let chain = history_chain();
    let directory = TestDirectory::new("archive-checked");
    let persistence = persistence_in(&directory);
    let (snapshot, anchor) = write_regtest_snapshot(&chain, &directory, BASE_HEIGHT);
    let starting = start_keeping(&persistence, &snapshot, &anchor).unwrap();
    let history = ServedHistory::new(
        ArchiveMode::Full,
        HistoryValidity::AwaitingBackgroundValidation,
    );
    run_background_keeping(&chain, starting, &history);
    let blocks_behind = history.blocks().unwrap();
    let found = PagedUtxoState::read_checkpoint(&persistence, ChainName::Regtest);
    let checkpoint = found.unwrap().unwrap();
    let mut storage =
        NodeStorage::open(&persistence.storage_directory(), NetworkMagic::REGTEST).unwrap();
    // The node knows every header, as after its first synchronization.
    for (height, block_bytes) in (0..=BASE_HEIGHT).zip(chain.block_bytes()) {
        storage.add_header_of_block(height, &block_bytes).unwrap();
    }
    let reach_with = |behind: Option<&HistoryBlocks>, level: CheckLevel| {
        let last_blocks = LastBlocks {
            chain: ChainName::Regtest,
            tip: checkpoint.tip,
            set: &checkpoint.set,
            storage: &storage,
            history: behind,
            state_base: Some(checkpoint.tip.block_hash),
        };
        let means = CheckMeans {
            memory_bytes: 64 << 20,
            verifier: &ScriptVerifier::new(),
            assembly: test_options(TEST_THREADS).assembly,
        };
        let check = LastBlocksCheck {
            level,
            block_count: 0,
        };
        reach_of_the_check(&last_blocks, check, &means).unwrap()
    };

    assert_eq!(checkpoint.tip, chain.tip_at(BASE_HEIGHT));
    for level in [CheckLevel::Read, CheckLevel::Undo, CheckLevel::Connect] {
        let reach = reach_with(Some(&blocks_behind), level);
        assert_eq!(reach, CheckReach::Whole, "{level:?}");
    }
    let without_them = CheckReach::NoBlockAt {
        height: BASE_HEIGHT,
    };
    assert_eq!(reach_with(None, CheckLevel::Read), without_them);
}

/// The coins are on a disk that is not there at one start, and the configuration still names the snapshot: it is loaded again in their place. The disk is back
/// at the next start, with coins whose history was validated long ago.
#[test]
fn breaking_one_start_without_the_coins_puts_no_doubt_on_a_validated_history() {
    let chain = history_chain();
    let directory = TestDirectory::new("archive-coins-away");
    let persistence = persistence_in(&directory);
    let (snapshot, anchor) = write_regtest_snapshot(&chain, &directory, BASE_HEIGHT);
    let starting = start_keeping(&persistence, &snapshot, &anchor).unwrap();
    let history = ServedHistory::new(
        ArchiveMode::Full,
        HistoryValidity::AwaitingBackgroundValidation,
    );
    run_background_keeping(&chain, starting, &history);
    drop(history);
    let validated = start_keeping(&persistence, &snapshot, &anchor).unwrap();
    assert_eq!(validated, StartingChainstates::Single);
    let coins = persistence.chainstate_directory();
    let away = directory.path.join("away");

    std::fs::rename(&coins, &away).unwrap();
    start_keeping(&persistence, &snapshot, &anchor).unwrap();
    std::fs::remove_dir_all(&coins).unwrap();
    std::fs::rename(&away, &coins).unwrap();
    let with_its_coins_back = start_keeping(&persistence, &snapshot, &anchor).unwrap();

    assert_eq!(with_its_coins_back, StartingChainstates::Single);
}

/// A partial archive whose history `SwiftSync` validates.
#[test]
fn derived_a_partial_archive_validated_by_swiftsync_keeps_only_its_units() {
    let chain = history_chain();
    let directory = TestDirectory::new("archive-swiftsync-partial");
    let persistence = persistence_in(&directory);
    let (snapshot, anchor) = write_regtest_snapshot(&chain, &directory, BASE_HEIGHT);
    let starting = start_keeping(&persistence, &snapshot, &anchor).unwrap();
    let hints_file = directory.path.join("hints.bip456");
    std::fs::write(&hints_file, bip456_hints_at(&chain, BASE_HEIGHT)).unwrap();
    let (server_address, server) = serve(
        &chain,
        PeerBehaviour::ServesSpentCoins(SpentCoinsAnswers::Honest),
    );
    let swiftsync = SwiftSyncConfig {
        hints_file,
        servers: vec![server_address],
        own_records_window: 0,
    };
    let history = ServedHistory::new(
        partial_mode(&persistence),
        HistoryValidity::AwaitingBackgroundValidation,
    );

    let validation = run_background_with(&chain, starting, &history, Some(swiftsync));
    server.join();

    assert_eq!(validation, HistoryValidation::Validated);
    assert_eq!(served_heights(&history, &chain), kept_heights());
    let background_blocks = background_persistence(&persistence).storage_directory();
    let storage = NodeStorage::open_with_encoding(
        &background_blocks,
        NetworkMagic::REGTEST,
        format().max_block_file_size_bytes,
        BlockEncoding::Compact,
    )
    .unwrap();
    let stored: Vec<u32> = storage.stored_positions(&|_| true).heights().collect();
    assert_eq!(stored, kept_heights());
}

/// `archive/` already there and not empty: the move is refused with the exact error, and
/// `background/` is left whole for the operator.
#[test]
fn breaking_a_move_onto_an_existing_archive_is_refused_with_the_exact_error() {
    let chain = history_chain();
    let directory = TestDirectory::new("archive-occupied");
    let persistence = persistence_in(&directory);
    let (snapshot, anchor) = write_regtest_snapshot(&chain, &directory, BASE_HEIGHT);
    let starting = start_keeping(&persistence, &snapshot, &anchor).unwrap();
    let history = ServedHistory::new(
        ArchiveMode::Full,
        HistoryValidity::AwaitingBackgroundValidation,
    );
    run_background_keeping(&chain, starting, &history);
    std::fs::create_dir_all(archive_directory(&persistence)).unwrap();
    std::fs::write(archive_directory(&persistence).join("left.dat"), b"earlier").unwrap();

    let refused = start_keeping(&persistence, &snapshot, &anchor).unwrap_err();

    assert_eq!(
        refused,
        ChainstatesStartError::Archive(ArchiveLayoutError::MoveFailed {
            from: background_persistence(&persistence).storage_directory(),
            destination: archive_directory(&persistence),
            kind: std::io::ErrorKind::DirectoryNotEmpty,
        })
    );
    assert!(
        background_persistence(&persistence)
            .storage_directory()
            .exists()
    );
}

/// The node lost its coins, started from the snapshot again, and checked the whole history again: the archive of its first life is still there.
#[test]
fn breaking_the_archive_of_a_former_life_gives_its_place() {
    let chain = history_chain();
    let directory = TestDirectory::new("archive-second-life");
    let persistence = persistence_in(&directory);
    let (snapshot, anchor) = write_regtest_snapshot(&chain, &directory, BASE_HEIGHT);
    for life in 1..=2 {
        let starting = start_keeping(&persistence, &snapshot, &anchor).unwrap();
        let history = ServedHistory::new(
            ArchiveMode::Full,
            HistoryValidity::AwaitingBackgroundValidation,
        );
        run_background_keeping(&chain, starting, &history);

        let restarted = start_keeping(&persistence, &snapshot, &anchor).unwrap();

        assert_eq!(restarted, StartingChainstates::Single, "life {life}");
        std::fs::remove_dir_all(persistence.chainstate_directory()).unwrap();
    }
    let history = history_at_start(
        &persistence,
        format(),
        &ArchiveMode::Full,
        HistoryValidity::Validated,
    )
    .unwrap();
    let every_height: Vec<u32> = (0..=BASE_HEIGHT).collect();
    assert_eq!(served_heights(&history, &chain), every_height);
    assert_eq!(archives_in(&directory), ["archive"]);
}

/// Killed between the two moves, or before the former archive is removed: the next start ends what was begun.
#[test]
fn inverse_a_kill_while_an_archive_gives_its_place_is_finished_at_the_next_start() {
    let chain = history_chain();
    for is_moved in [false, true] {
        let directory = TestDirectory::new(&format!("archive-former-{is_moved}"));
        let persistence = persistence_in(&directory);
        let (snapshot, anchor) = write_regtest_snapshot(&chain, &directory, BASE_HEIGHT);
        let starting = start_keeping(&persistence, &snapshot, &anchor).unwrap();
        let history = ServedHistory::new(
            ArchiveMode::Full,
            HistoryValidity::AwaitingBackgroundValidation,
        );
        run_background_keeping(&chain, starting, &history);
        if is_moved {
            preserve_history_blocks(&persistence).unwrap();
        }
        std::fs::create_dir(directory.path.join("archive.former")).unwrap();

        start_keeping(&persistence, &snapshot, &anchor).unwrap();

        assert_eq!(archives_in(&directory), ["archive"], "moved: {is_moved}");
    }
}

/// A directory of the memory file system, removed with the test: on Linux it is no part of the disk where the others are.
#[cfg(target_os = "linux")]
struct OtherDisk(std::path::PathBuf);

#[cfg(target_os = "linux")]
impl OtherDisk {
    fn new(name: &str) -> OtherDisk {
        let path = Path::new("/dev/shm").join(format!("{name}-{}", std::process::id()));
        std::fs::create_dir_all(&path).unwrap();
        OtherDisk(path)
    }
}

#[cfg(target_os = "linux")]
impl Drop for OtherDisk {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).ok();
    }
}

/// With `-blocksdir`, the blocks are on another disk than the coins: no directory moves from one to the other.
#[cfg(target_os = "linux")]
#[test]
fn breaking_a_history_on_another_disk_than_the_coins_is_kept() {
    let chain = history_chain();
    let directory = TestDirectory::new("archive-two-disks");
    let disk = OtherDisk::new("archive-two-disks");
    let persistence = Persistence {
        blocks_root: Some(disk.0.clone()),
        ..persistence_in(&directory)
    };
    let (snapshot, anchor) = write_regtest_snapshot(&chain, &directory, BASE_HEIGHT);
    let starting = start_keeping(&persistence, &snapshot, &anchor).unwrap();
    let history = ServedHistory::new(
        ArchiveMode::Full,
        HistoryValidity::AwaitingBackgroundValidation,
    );
    run_background_keeping(&chain, starting, &history);

    let restarted = start_keeping(&persistence, &snapshot, &anchor).unwrap();

    assert_eq!(restarted, StartingChainstates::Single);
    let every_height: Vec<u32> = (0..=BASE_HEIGHT).collect();
    let served = history_at_start(
        &persistence,
        format(),
        &ArchiveMode::Full,
        HistoryValidity::Validated,
    );
    assert_eq!(served_heights(&served.unwrap(), &chain), every_height);
}

/// The names of the archives of a node, whatever became of them.
fn archives_in(directory: &TestDirectory) -> Vec<String> {
    let entries = std::fs::read_dir(&directory.path).unwrap();
    let names = entries.map(|entry| entry.unwrap().file_name().into_string().unwrap());
    let mut archives: Vec<String> = names.filter(|name| name.starts_with("archive")).collect();
    archives.sort_unstable();
    archives
}

/// Without an archive, the next start removes the background's blocks as before: no `archive/`.
#[test]
fn neutral_without_an_archive_the_history_is_removed_as_before() {
    let chain = history_chain();
    let directory = TestDirectory::new("archive-without");
    let persistence = persistence_in(&directory);
    let (snapshot, anchor) = write_regtest_snapshot(&chain, &directory, BASE_HEIGHT);
    let start = ChainstatesStart {
        persistence: &persistence,
        chain: ChainName::Regtest,
        snapshot: Some(snapshot.as_path()),
        regtest_anchor: Some(&anchor),
        is_reindex: false,
    };
    let starting =
        open_chainstates_keeping::<PagedUtxoState>(&start, HistoryBlocksOnValidation::Removed)
            .unwrap();
    let history = ServedHistory::default();
    run_background_keeping(&chain, starting, &history);

    let restarted =
        open_chainstates_keeping::<PagedUtxoState>(&start, HistoryBlocksOnValidation::Removed)
            .unwrap();

    assert_eq!(restarted, StartingChainstates::Single);
    assert!(!background_directory(&persistence).exists());
    assert!(!archive_directory(&persistence).exists());
    assert!(history.blocks().is_none());
}

/// A kill after the move and before `background/` is removed: the next start finds the blocks in
/// `archive/`, validates again, and removes the rest.
#[test]
fn inverse_a_kill_after_the_move_is_finished_at_the_next_start() {
    let chain = history_chain();
    let directory = TestDirectory::new("archive-kill");
    let persistence = persistence_in(&directory);
    let (snapshot, anchor) = write_regtest_snapshot(&chain, &directory, BASE_HEIGHT);
    let starting = start_keeping(&persistence, &snapshot, &anchor).unwrap();
    let history = ServedHistory::new(
        ArchiveMode::Full,
        HistoryValidity::AwaitingBackgroundValidation,
    );
    run_background_keeping(&chain, starting, &history);
    let moved = preserve_history_blocks(&persistence).unwrap();

    let restarted = start_keeping(&persistence, &snapshot, &anchor).unwrap();
    let history_after = history_at_start(
        &persistence,
        format(),
        &ArchiveMode::Full,
        HistoryValidity::Validated,
    )
    .unwrap();

    assert!(moved);
    assert_eq!(restarted, StartingChainstates::Single);
    assert!(!background_directory(&persistence).exists());
    let every_height: Vec<u32> = (0..=BASE_HEIGHT).collect();
    assert_eq!(served_heights(&history_after, &chain), every_height);
}

/// The coins of a node that keeps its history are lost, and its configuration still names the snapshot: it is loaded again, and the history validated a second
/// time, beside the blocks kept the first time.
#[test]
fn breaking_a_history_validated_a_second_time_does_not_keep_the_node_from_starting() {
    let chain = history_chain();
    let directory = TestDirectory::new("archive-twice");
    let persistence = persistence_in(&directory);
    let (snapshot, anchor) = write_regtest_snapshot(&chain, &directory, BASE_HEIGHT);
    for _ in 0..2 {
        std::fs::remove_dir_all(persistence.chainstate_directory()).ok();
        let starting = start_keeping(&persistence, &snapshot, &anchor).unwrap();
        let history = ServedHistory::new(
            ArchiveMode::Full,
            HistoryValidity::AwaitingBackgroundValidation,
        );
        run_background_keeping(&chain, starting, &history);
        drop(history);

        let restarted = start_keeping(&persistence, &snapshot, &anchor).unwrap();

        assert_eq!(restarted, StartingChainstates::Single);
        assert!(!background_directory(&persistence).exists());
    }
    let history_after = history_at_start(
        &persistence,
        format(),
        &ArchiveMode::Full,
        HistoryValidity::Validated,
    )
    .unwrap();
    let every_height: Vec<u32> = (0..=BASE_HEIGHT).collect();
    assert_eq!(served_heights(&history_after, &chain), every_height);
}

/// A history not validated yet serves nothing at start, whatever lies in `archive/`; a partial
/// archive within its budget writes no limit.
#[test]
fn derived_an_unvalidated_history_serves_nothing_and_no_limit_is_written() {
    let directory = TestDirectory::new("archive-unvalidated");
    let persistence = persistence_in(&directory);
    std::fs::create_dir_all(archive_directory(&persistence)).unwrap();
    let mode = partial_mode(&persistence);

    let history = history_at_start(
        &persistence,
        format(),
        &mode,
        HistoryValidity::AwaitingBackgroundValidation,
    )
    .unwrap();

    assert!(history.blocks().is_none());
    assert_eq!(
        history.validity(),
        HistoryValidity::AwaitingBackgroundValidation
    );
    assert!(!archive_limit_file(&persistence).exists());
}
