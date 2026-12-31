//! What a node that prunes writes of its history's blocks while it validates a snapshot: those that
//! it may still read, and no other.

mod support;

use std::fs;
use std::num::{NonZeroU32, NonZeroUsize};
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use bitcoin2050::archive::layout::archive_limit_file;
use bitcoin2050::archive::ledger::ArchiveLedger;
use bitcoin2050::archive::plan::PartialArchivePlan;
use bitcoin2050::archive::served_history::{ArchiveMode, HistoryValidity, ServedHistory};
use bitcoin2050::arguments::PruneTarget;
use bitcoin2050::background_validation::{
    BackgroundExtras, BackgroundSetup, ChainstatesStart, StartingChainstates, open_chainstates,
    spawn_background_validation_keeping, stop_background_validation,
};
use bitcoin2050::block_filter_index::RunningIndex;
use bitcoin2050::chain::ChainName;
use bitcoin2050::chain_work::ChainWork;
use bitcoin2050::chainstate_share::{ChainstateShare, ChainstatesPhase};
use bitcoin2050::coin_stats_index::RunningCoinStatsIndex;
use bitcoin2050::coins_cache::{CoinsCacheBudget, DbCache};
use bitcoin2050::last_blocks_check::DEFAULT_CHECK_BLOCKS;
use bitcoin2050::paged_state::PagedUtxoState;
use bitcoin2050::services::chain_view::{ChainEntry, ChainPlace, PruneMode, PublishedChain};
use bitcoin2050::services::chainstates::{
    ChainstatesPublication, HistoryValidation, SnapshotChainstates,
};
use bitcoin2050::services::requests::LocalRequests;
use bitcoin2050::snapshot_chainstates::{
    background_directory, background_persistence, note_history_being_read,
};
use bitcoin2050::storage::NodeStorage;
use bitcoin2050::storage::block_index::BlockValidity;
use bitcoin2050::storage::prune::MIN_BLOCKS_TO_KEEP;
use bitcoin2050::sync::{BlockFileSize, PeerSource, Persistence, SyncOptions};
use bitcoin2050_block_files::NetworkMagic;
use bitcoin2050_partial_archives::{ArchiveClasses, UnitSize};
use bitcoin2050_primitives::Block;
use bitcoin2050_snapshot::SnapshotAnchor;
use bitcoin2050_validation::ScriptVerifier;
use support::{
    PeerBehaviour, RegtestChain, TestDirectory, copy_directory, copy_once_at_rest, serve,
    test_options, write_regtest_snapshot,
};

/// The snapshot's base block, further from the genesis block than what a pruned node keeps.
const BASE_HEIGHT: u32 = 330;
/// The blocks the active chainstate has after it.
const BLOCKS_AFTER_BASE: u32 = 3;
/// From here on, every block of the history is written.
const FIRST_OF_THE_LAST_BLOCKS: u32 = BASE_HEIGHT - MIN_BLOCKS_TO_KEEP;
/// The node is killed once it wrote the state after this block, which every block written follows.
const KILLED_AT_HEIGHT: u32 = 29;
const TEST_THREADS: usize = 2;
/// A base far enough for whole chunks of the index to be let go before the last publication.
const LONG_BASE_HEIGHT: u32 = 8_500;
/// A base far enough for the first files, as small as they can be, to be deleted. The state is written there once more, and the files pruned with it.
const INDEXED_BASE_HEIGHT: u32 = 1_510;
/// The indexes have read the history up to there when their node goes: far from its end.
const INDEXED_BEFORE_THE_END: u32 = 100;
/// How long a test waits for a state that the history writes.
const WRITE_PATIENCE: Duration = Duration::from_secs(60);

fn history_chain(base_height: u32) -> RegtestChain {
    let mut chain = RegtestChain::new();
    chain.mine_empty_blocks(base_height + BLOCKS_AFTER_BASE);
    chain
}

fn persistence_in(directory: &Path) -> Persistence {
    Persistence {
        blocks_root: None,
        state_file: directory.join("utxo-set.bin"),
        checkpoint_interval_blocks: NonZeroUsize::new(25).unwrap(),
        checkpoint_heavy_bytes: 0,
    }
}

fn pruning_options() -> SyncOptions {
    SyncOptions {
        prune: Some(PruneTarget::new(550).unwrap()),
        ..test_options(TEST_THREADS)
    }
}

/// A node started from a snapshot of a chain, whose history is not validated.
struct SnapshotNode {
    chain: RegtestChain,
    directory: TestDirectory,
    snapshot: PathBuf,
    anchor: SnapshotAnchor,
}

impl SnapshotNode {
    fn new(name: &str) -> SnapshotNode {
        SnapshotNode::with_base_at(name, BASE_HEIGHT)
    }

    fn with_base_at(name: &str, base_height: u32) -> SnapshotNode {
        let chain = history_chain(base_height);
        let directory = TestDirectory::new(name);
        let (snapshot, anchor) = write_regtest_snapshot(&chain, &directory, base_height);
        SnapshotNode {
            chain,
            directory,
            snapshot,
            anchor,
        }
    }

    fn persistence(&self) -> Persistence {
        persistence_in(&self.directory.path)
    }

    fn start_in(&self, persistence: &Persistence) -> StartingChainstates {
        open_chainstates::<PagedUtxoState>(&ChainstatesStart {
            persistence,
            chain: ChainName::Regtest,
            snapshot: Some(&self.snapshot),
            regtest_anchor: Some(&self.anchor),
            is_reindex: false,
        })
        .unwrap()
    }

    /// Validates the history of the node in `persistence`, all its blocks given by one peer: the
    /// verdict, and how many blocks the peer sent.
    fn validate_in(
        &self,
        persistence: &Persistence,
        options: &SyncOptions,
        history: ServedHistory,
    ) -> (HistoryValidation, usize) {
        let (address, peer) = serve(&self.chain, PeerBehaviour::Honest);
        let starting = self.start_in(persistence);
        let peers = PeerSource::Operator(vec![address.into()]);
        let (validating, _published) = spawn_history(starting, peers, options, history);
        let validation = validating.join().unwrap();
        (validation, peer.join().sent_block_count)
    }

    /// The heights of the blocks that the index of the history says were connected, written or not.
    fn heights_connected(&self, persistence: &Persistence) -> Vec<u32> {
        let directory = background_persistence(persistence).storage_directory();
        let storage = NodeStorage::open(&directory, NetworkMagic::REGTEST).unwrap();
        let is_connected = |height: &u32| {
            let entry = storage
                .index()
                .entry(&self.chain.tip_at(*height).block_hash);
            entry.is_some_and(|known| known.validity == BlockValidity::Scripts)
        };
        (1..=BASE_HEIGHT).filter(is_connected).collect()
    }

    /// The heights of the blocks that the history of `persistence` holds, each with its undo data.
    fn heights_written(&self, persistence: &Persistence) -> Vec<u32> {
        let directory = background_persistence(persistence).storage_directory();
        let storage = NodeStorage::open(&directory, NetworkMagic::REGTEST).unwrap();
        let mut heights = Vec::new();
        for height in 1..=BASE_HEIGHT {
            let block_hash = self.chain.tip_at(height).block_hash;
            let entry = storage.index().entry(&block_hash);
            if entry.is_some_and(|known| known.block_position.is_some()) {
                storage.read_undo(&block_hash).unwrap();
                heights.push(height);
            }
        }
        heights
    }
}

/// Validates the history of `starting` from `peers`, on a thread, and the chain it publishes.
fn spawn_history(
    starting: StartingChainstates,
    peers: PeerSource,
    options: &SyncOptions,
    history: ServedHistory,
) -> (JoinHandle<HistoryValidation>, PublishedChain) {
    let active_chain = PublishedChain::new(ChainName::Regtest, None);
    spawn_history_under(&active_chain, starting, peers, options, history)
}

/// The same, under the snapshot that `active_chain` stands on.
fn spawn_history_under(
    active_chain: &PublishedChain,
    starting: StartingChainstates,
    peers: PeerSource,
    options: &SyncOptions,
    history: ServedHistory,
) -> (JoinHandle<HistoryValidation>, PublishedChain) {
    let StartingChainstates::UnvalidatedSnapshot {
        target,
        background,
        resumed_height,
    } = starting
    else {
        panic!("expected an unvalidated snapshot, got {starting:?}");
    };
    let phase = ChainstatesPhase::ActiveInInitialDownload;
    let (active_share, background_share) = ChainstateShare::pair(options.coins_cache, phase);
    let background_chain = active_chain.history_chain();
    let publication = ChainstatesPublication::with_snapshot(
        DbCache::from_mebibytes(450).sizes(),
        SnapshotChainstates {
            base: target.base,
            base_chain_transaction_count: target.base_chain_transaction_count,
            background_chain: background_chain.clone(),
            resumed_height,
            share: active_share.clone(),
        },
    );
    active_chain.publish_chainstates(publication.clone());
    let setup = BackgroundSetup {
        chain: ChainName::Regtest,
        peers,
        persistence: background,
        options: *options,
        share: background_share,
        target,
        chainstates: publication,
        background_chain: background_chain.clone(),
        active_chain: active_chain.clone(),
        stop_requests: LocalRequests::new(),
        resumed_height,
    };
    let extras = BackgroundExtras {
        history,
        ..BackgroundExtras::default()
    };
    let handle = spawn_background_validation_keeping::<PagedUtxoState, _>(
        setup,
        extras,
        ScriptVerifier::new(),
    )
    .unwrap();
    active_share.note_active_caught_up();
    (handle, background_chain)
}

fn heights(range: RangeInclusive<u32>) -> Vec<u32> {
    range.collect()
}

/// The blocks far from the end of the history are validated and never written, but for the last
/// ones before those that all are.
#[test]
fn passing_a_pruned_history_writes_the_last_blocks_alone() {
    let node = SnapshotNode::new("pruned-history");
    let persistence = node.persistence();

    let (validation, _sent) =
        node.validate_in(&persistence, &pruning_options(), ServedHistory::default());

    assert_eq!(validation, HistoryValidation::Validated);
    let first_written = FIRST_OF_THE_LAST_BLOCKS - DEFAULT_CHECK_BLOCKS;
    assert_eq!(
        node.heights_written(&persistence),
        heights(first_written..=BASE_HEIGHT)
    );
    assert_eq!(
        node.heights_connected(&persistence),
        heights(1..=BASE_HEIGHT)
    );
}

/// What an operator reads of the progress counts the transactions of every block, those that the
/// index let go included.
#[test]
fn derived_the_blocks_never_written_still_count_in_the_progress() {
    let node = SnapshotNode::with_base_at("counted-history", LONG_BASE_HEIGHT);
    let (address, peer) = serve(&node.chain, PeerBehaviour::Honest);
    let starting = node.start_in(&node.persistence());
    let peers = PeerSource::Operator(vec![address.into()]);

    let history = ServedHistory::default();
    let (validating, published) = spawn_history(starting, peers, &pruning_options(), history);

    assert_eq!(validating.join().unwrap(), HistoryValidation::Validated);
    peer.join();
    // Each block has one transaction, its coinbase.
    let counted = published.chain_transaction_count_at(LONG_BASE_HEIGHT, |_| None);
    assert_eq!(counted, u64::from(LONG_BASE_HEIGHT) + 1);
}

/// The headers that the chain of a snapshot shows, down to the first one, and none of its blocks.
fn headers_shown_up_to(chain: &RegtestChain, last_height: u32) -> Vec<ChainEntry> {
    let mut entries = Vec::new();
    for (height, bytes) in (0..=last_height).zip(chain.block_bytes()) {
        let header = Block::decode_exact(&bytes).unwrap().header;
        entries.push(ChainEntry {
            block_hash: header.block_hash(),
            header,
            height,
            chain_work: ChainWork::from_u128(u128::from(height) + 1),
            transaction_count: 0,
            block_position: None,
            undo_position: None,
            place: ChainPlace::Active,
        });
    }
    entries
}

/// The node deletes the history as it validates it: an index reads each block before, and the history is said to be validated once it has read them all.
#[test]
fn passing_an_index_reads_a_history_that_is_deleted_as_it_goes() {
    let node = SnapshotNode::with_base_at("indexed-history", INDEXED_BASE_HEIGHT);
    let persistence = node.persistence();
    let options = SyncOptions {
        block_file_size: BlockFileSize::FastPrune,
        ..pruning_options()
    };
    let active_chain = PublishedChain::new(ChainName::Regtest, None);
    let indexes = node.directory.path.join("indexes");
    let running = RunningIndex::start(&indexes, active_chain.clone()).unwrap();
    active_chain.publish_prune_mode(Some(PruneMode::Manual));
    let (address, _peer) = serve(&node.chain, PeerBehaviour::Honest);
    let peers = PeerSource::Operator(vec![address.into()]);
    let starting = node.start_in(&persistence);
    let history = ServedHistory::default();

    let (validating, _published) =
        spawn_history_under(&active_chain, starting, peers, &options, history);
    active_chain.publish_all(
        &headers_shown_up_to(&node.chain, INDEXED_BASE_HEIGHT),
        Vec::new(),
    );

    assert_eq!(validating.join().unwrap(), HistoryValidation::Validated);
    let read_up_to = running.index.summary().best_block_height;
    active_chain.announce_shutdown();
    running.stop().unwrap();
    assert_eq!(read_up_to, INDEXED_BASE_HEIGHT);
    assert!(!node.heights_written(&persistence).contains(&1));
}

/// The two indexes that a node that prunes may have, both reading the history under `chain`.
struct TwoIndexes {
    chain: PublishedChain,
    filters: RunningIndex,
    statistics: RunningCoinStatsIndex,
}

impl TwoIndexes {
    /// Started before the history is, as the node does: it keeps each block for them.
    fn start_in(directory: &Path) -> TwoIndexes {
        let chain = PublishedChain::new(ChainName::Regtest, None);
        let filters = RunningIndex::start(&directory.join("filters"), chain.clone()).unwrap();
        let statistics =
            RunningCoinStatsIndex::start(&directory.join("statistics"), chain.clone()).unwrap();
        chain.publish_prune_mode(Some(PruneMode::Manual));
        TwoIndexes {
            chain,
            filters,
            statistics,
        }
    }

    fn heights_read(&self) -> [u32; 2] {
        [
            self.filters.index.summary().best_block_height,
            self.statistics.index.summary().best_block_height,
        ]
    }

    fn stop(self) {
        self.chain.announce_shutdown();
        self.filters.stop().unwrap();
        self.statistics.stop();
    }
}

/// Waits until `is_there`, which `what` says in words.
fn wait_until(what: &str, is_there: impl Fn() -> bool) {
    let started = Instant::now();
    while !is_there() {
        assert!(started.elapsed() < WRITE_PATIENCE, "never seen: {what}");
        thread::sleep(Duration::from_millis(20));
    }
}

/// A node that prunes whose history is validated to its last block, the state after it written, while its indexes have read the first blocks alone.
struct WaitingForItsIndexes {
    node: SnapshotNode,
    indexes: TwoIndexes,
    validating: JoinHandle<HistoryValidation>,
}

impl WaitingForItsIndexes {
    fn start(name: &str, options: &SyncOptions) -> WaitingForItsIndexes {
        let node = SnapshotNode::new(name);
        let indexes = TwoIndexes::start_in(&node.directory.path);
        let (address, _peer) = serve(&node.chain, PeerBehaviour::Honest);
        let peers = PeerSource::Operator(vec![address.into()]);
        let starting = node.start_in(&node.persistence());
        let history = ServedHistory::default();
        let (validating, _published) =
            spawn_history_under(&indexes.chain, starting, peers, options, history);
        // The indexes follow this chain: they read no further than its last header.
        let headers = headers_shown_up_to(&node.chain, INDEXED_BEFORE_THE_END);
        indexes.chain.publish_all(&headers, Vec::new());
        wait_until("the first blocks read by both indexes", || {
            indexes.heights_read() == [INDEXED_BEFORE_THE_END; 2]
        });
        WaitingForItsIndexes {
            node,
            indexes,
            validating,
        }
    }
}

/// Starts the node of `directory` once more, its indexes too, and has it end what it had begun: how far each index has read, and how many blocks the
/// node asked for.
fn end_the_history_in(node: &SnapshotNode, directory: &Path) -> ([u32; 2], usize) {
    let indexes = TwoIndexes::start_in(directory);
    let (address, peer) = serve(&node.chain, PeerBehaviour::Honest);
    let peers = PeerSource::Operator(vec![address.into()]);
    let starting = node.start_in(&persistence_in(directory));
    let history = ServedHistory::default();
    let (validating, _published) =
        spawn_history_under(&indexes.chain, starting, peers, &pruning_options(), history);
    let headers = headers_shown_up_to(&node.chain, BASE_HEIGHT);
    indexes.chain.publish_all(&headers, Vec::new());
    assert_eq!(validating.join().unwrap(), HistoryValidation::Validated);
    let heights_read = indexes.heights_read();
    indexes.stop();
    (heights_read, peer.join().sent_block_count)
}

/// The state after the last block of the history says that every block is validated. The indexes have not read them all, and they are nowhere else: the next
/// start gives them before it deletes them.
#[test]
fn breaking_a_node_killed_before_its_indexes_read_the_history_deletes_none_of_it() {
    let options = SyncOptions {
        // The state is written after each batch, the last one included.
        coins_cache: CoinsCacheBudget::of_bytes(0),
        ..pruning_options()
    };
    let waiting = WaitingForItsIndexes::start("killed-before-its-indexes", &options);
    let killed = TestDirectory::new("killed-before-its-indexes-files");
    // The state is open in its node: it is read in a copy.
    wait_until("the state after the last block of the history", || {
        copy_once_at_rest(&waiting.node.directory.path, &killed.path, WRITE_PATIENCE);
        height_of_history(&persistence_in(&killed.path)) == Some(BASE_HEIGHT)
    });

    let (heights_read, asked_block_count) = end_the_history_in(&waiting.node, &killed.path);

    assert_eq!(heights_read, [BASE_HEIGHT; 2]);
    assert_eq!(asked_block_count, 0);
}

/// The operator stops the node while it waits for its indexes: what it validated is written, and only what they have still to read is left to do.
#[test]
fn inverse_a_node_stopped_while_it_waits_for_its_indexes_validates_nothing_again() {
    let waiting = WaitingForItsIndexes::start("stopped-before-its-indexes", &pruning_options());
    let WaitingForItsIndexes {
        node,
        indexes,
        validating,
    } = waiting;
    let chainstates = indexes.chain.chainstates().unwrap();
    let snapshot = chainstates.snapshot().unwrap();
    wait_until("the whole history validated", || {
        let tip = snapshot.background_chain.tip();
        tip.is_some_and(|tip| tip.height == BASE_HEIGHT)
    });

    stop_background_validation(&snapshot.share, validating);
    indexes.stop();

    assert_eq!(chainstates.validation(), HistoryValidation::Pending);
    assert_eq!(height_of_history(&node.persistence()), Some(BASE_HEIGHT));
    let (heights_read, asked_block_count) = end_the_history_in(&node, &node.directory.path);
    assert_eq!(heights_read, [BASE_HEIGHT; 2]);
    assert_eq!(asked_block_count, 0);
}

/// The disk refuses an index in the middle of the history. The node stops, and does not wait for it for ever nor delete what it has still to read: once the disk
/// takes its files again, the next start ends both.
#[test]
fn breaking_an_index_refused_by_the_disk_goes_on_at_the_next_start() {
    let node = SnapshotNode::new("refused-index");
    let directory = &node.directory.path;
    let indexes = TwoIndexes::start_in(directory);
    // No file takes the place of a folder.
    let in_the_way = directory.join("statistics").join("best.dat");
    fs::create_dir(&in_the_way).unwrap();
    let (address, _peer) = serve(&node.chain, PeerBehaviour::Honest);
    let peers = PeerSource::Operator(vec![address.into()]);
    let starting = node.start_in(&node.persistence());
    let history = ServedHistory::default();

    let (validating, _published) =
        spawn_history_under(&indexes.chain, starting, peers, &pruning_options(), history);
    let headers = headers_shown_up_to(&node.chain, BASE_HEIGHT);
    indexes.chain.publish_all(&headers, Vec::new());

    assert_eq!(validating.join().unwrap(), HistoryValidation::Pending);
    let reason = indexes.chain.why_the_node_stops().unwrap();
    assert!(reason.starts_with("coinstatsindex: "), "{reason}");
    indexes.stop();
    fs::remove_dir(&in_the_way).unwrap();
    let (heights_read, _asked) = end_the_history_in(&node, directory);
    assert_eq!(heights_read, [BASE_HEIGHT; 2]);
}

/// A node killed after its indexes read the history, and before it deleted it: nobody needs it any more.
#[test]
fn neutral_a_history_read_to_its_end_is_deleted_by_the_next_start() {
    let node = SnapshotNode::new("read-history");
    let (heights_read, _asked) = end_the_history_in(&node, &node.directory.path);
    assert_eq!(heights_read, [BASE_HEIGHT; 2]);
    let persistence = node.persistence();
    assert!(background_directory(&persistence).exists());

    let starting = node.start_in(&persistence);

    assert_eq!(starting, StartingChainstates::Single);
    assert!(!background_directory(&persistence).exists());
}

/// The same node killed a moment sooner, or by a power cut: its files still say that an index reads. The indexes have nothing left to read, and nobody waits.
#[test]
fn neutral_a_node_killed_once_its_indexes_read_everything_only_ends() {
    let node = SnapshotNode::new("killed-after-its-indexes");
    end_the_history_in(&node, &node.directory.path);
    let persistence = node.persistence();
    let base = node.chain.tip_at(BASE_HEIGHT).block_hash;
    note_history_being_read(&background_persistence(&persistence), &base).unwrap();

    let (heights_read, asked_block_count) = end_the_history_in(&node, &node.directory.path);

    assert_eq!(heights_read, [BASE_HEIGHT; 2]);
    assert_eq!(asked_block_count, 0);
    assert_eq!(node.start_in(&persistence), StartingChainstates::Single);
}

/// The operator gives up the indexes: a node that waited for them would keep the history for ever.
#[test]
fn derived_a_history_kept_for_indexes_that_are_no_more_is_deleted() {
    let options = pruning_options();
    let waiting = WaitingForItsIndexes::start("given-up-indexes", &options);
    let chainstates = waiting.indexes.chain.chainstates().unwrap();
    let share = &chainstates.snapshot().unwrap().share;
    stop_background_validation(share, waiting.validating);
    waiting.indexes.stop();
    let node = waiting.node;
    let persistence = node.persistence();

    let (validation, _asked) = node.validate_in(&persistence, &options, ServedHistory::default());

    assert_eq!(validation, HistoryValidation::Validated);
    assert_eq!(node.start_in(&persistence), StartingChainstates::Single);
}

#[test]
fn neutral_a_node_that_does_not_prune_writes_every_block() {
    let node = SnapshotNode::new("whole-history");
    let persistence = node.persistence();

    let options = test_options(TEST_THREADS);
    let (validation, _sent) = node.validate_in(&persistence, &options, ServedHistory::default());

    assert_eq!(validation, HistoryValidation::Validated);
    assert_eq!(node.heights_written(&persistence), heights(1..=BASE_HEIGHT));
}

/// An archive keeps blocks of the whole history, far under those that every pruned node writes.
#[test]
fn neutral_a_pruned_node_that_keeps_an_archive_keeps_its_blocks() {
    let node = SnapshotNode::new("archived-history");
    let persistence = node.persistence();
    let plan = PartialArchivePlan {
        classes: ArchiveClasses::parse("4:1").unwrap(),
        unit_size: UnitSize::of_blocks(NonZeroU32::new(10).unwrap()),
        budget_bytes: 1 << 40,
    };
    let ledger = ArchiveLedger::open(&archive_limit_file(&persistence), plan).unwrap();
    let archive = ServedHistory::new(
        ArchiveMode::Partial(ledger),
        HistoryValidity::AwaitingBackgroundValidation,
    );

    let (validation, _sent) = node.validate_in(&persistence, &pruning_options(), archive);

    assert_eq!(validation, HistoryValidation::Validated);
    let mut written_early = node.heights_written(&persistence);
    written_early.retain(|height| *height < FIRST_OF_THE_LAST_BLOCKS);
    // One unit of ten blocks out of four, from the second one.
    assert_eq!(written_early, heights(10..=19));
}

/// The height of the state that the history of `persistence` holds; `None` while it is written.
fn height_of_history(persistence: &Persistence) -> Option<u32> {
    let background = background_persistence(persistence);
    let state = PagedUtxoState::open(&background.chainstate_directory()).ok()??;
    Some(state.written_tip().height)
}

/// Killed in the middle of the history, the node finds beside its state the blocks that it verifies
/// at its start, and asks for those after them alone.
#[test]
fn breaking_a_history_killed_in_the_middle_goes_on_from_its_last_state() {
    let node = SnapshotNode::new("killed-history");
    let (address, _peer) = serve(&node.chain, PeerBehaviour::StopsAt(KILLED_AT_HEIGHT + 1));
    let options = SyncOptions {
        // The state is written after each batch.
        coins_cache: CoinsCacheBudget::of_bytes(0),
        ..pruning_options()
    };
    let starting = node.start_in(&node.persistence());
    let peers = PeerSource::Operator(vec![address.into()]);
    // Left waiting for its peer for ever: once at rest, its files are those of a killed node.
    let _never_joined = spawn_history(starting, peers, &options, ServedHistory::default());
    let killed = TestDirectory::new("killed-history-files");
    let persistence = persistence_in(&killed.path);
    let started = Instant::now();
    while height_of_history(&persistence) != Some(KILLED_AT_HEIGHT) {
        assert!(
            started.elapsed() < WRITE_PATIENCE,
            "the state is not written"
        );
        thread::sleep(Duration::from_millis(50));
        fs::remove_dir_all(&killed.path).ok();
        // A copy cut short by a write of the state is made again.
        copy_directory(&node.directory.path, &killed.path).ok();
    }
    // That copy may hold a file from before the last writes beside one from after them, which no kill
    // leaves: it is made again, once the node is done with what follows them.
    copy_once_at_rest(&node.directory.path, &killed.path, WRITE_PATIENCE);
    let first_verified = KILLED_AT_HEIGHT + 1 - DEFAULT_CHECK_BLOCKS;
    let written = node.heights_written(&persistence);
    assert!(written.ends_with(&heights(first_verified..=KILLED_AT_HEIGHT)));

    let (validation, sent_block_count) =
        node.validate_in(&persistence, &pruning_options(), ServedHistory::default());

    assert_eq!(validation, HistoryValidation::Validated);
    let blocks_left = usize::try_from(BASE_HEIGHT - KILLED_AT_HEIGHT).unwrap();
    assert_eq!(sent_block_count, blocks_left);
}
