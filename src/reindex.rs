//! The node's `-reindex-chainstate`.

use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::time::Duration;
use std::{fmt, io};

use bitcoin2050_utxo_store::held_files;

use crate::paged_state::remove_paged_state;
use crate::shutdown_flush::{
    ShutdownFlushError, flush_at_shutdown, index_log_beside, remove_previous_index_log,
};
use crate::validation_options::ValidationOptions;
use bitcoin2050_block_files::{BlockDirectory, BlockReader};
use bitcoin2050_validation::chain::{
    BatchLimits, BatchSource, BlockBatch, ChainError, ChainTip, ChainValidator, FeedError,
    ReceivedBatch, ValidatedBatchStore,
};
use bitcoin2050_validation::from_files::{
    BatchReader, BlockFilesError, ChainPlan, check_off_chain_headers, plan_chain,
};
use bitcoin2050_validation::verify::{InputVerifier, VerificationTally};
use bitcoin2050_validation::{StageTimes, UndoRecord, UndoRetention};

use crate::cache_flush::last_block_of;
use crate::chain::ChainName;
use crate::clock::Instant;
use crate::coin_writes::CoinWrites;
use crate::coins_cache::{CacheReport, CacheWatch, CoinsCacheBudget, WriteCause};
use crate::snapshot_chainstates::{
    ChainstatesError, read_snapshot_marker, remove_background_chainstate, write_state_base,
};
use crate::state::{StateError, UtxoState, cache_calls_for_write};
use crate::storage::StorageError;
use crate::sync::Persistence;
use crate::system_files::{Refusal, is_there, remove_directory};
use crate::unfinished_state::{end_state_creation, start_state_creation};

mod from_the_files;
mod own_blocks;

pub use from_the_files::start_from_the_block_files;

use own_blocks::{OwnBatches, OwnChain, is_written_by_a_node};

/// How a refusal to start ends when the operator may have everything made again from the blocks.
pub const ASK_FOR_A_REBUILD: &str =
    "Please restart with -reindex or -reindex-chainstate to recover.";

/// What becomes of the block files that the last run left, at the start.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum BlockFilesAtStart {
    /// Their index says what they hold.
    #[default]
    AsIndexed,
    /// They are read from their start, and all the rest is made again from them (`-reindex`).
    ReadAgain,
}

/// Which chain to rebuild, from which block files, up to which block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReindexRequest {
    pub chain: ChainName,
    /// `blocks/` directory, only read: its `blk*.dat` files and `xor.dat`, or the blocks and the
    /// index of a node such as this one.
    pub blocks_directory: PathBuf,
    /// The last block, named by its height and hash.
    pub tip: ChainTip,
}

/// How the rebuild runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReindexOptions {
    /// How the validation runs (the `validation` crate): its threads, its window, the set's sizing,
    /// and the size of each batch read from the files.
    pub assembly: ValidationOptions,
    /// The bound of the state's coins cache, `-dbcache` share for its coins.
    pub coins_cache: CoinsCacheBudget,
    /// How the state on the disk writes its coins, for those who test the node.
    pub coin_writes: CoinWrites,
}

/// Why the rebuild stopped before the tip.
#[derive(Debug)]
pub enum ReindexError {
    /// The blocks directory cannot be opened.
    BlocksDirectory {
        /// The directory.
        path: PathBuf,
        /// What opening it said.
        detail: String,
    },
    /// The chain cannot be planned or read from the block files.
    ChainSource(BlockFilesError),
    /// The node's own blocks cannot be opened or read.
    OwnStorage(StorageError),
    /// The node's own blocks do not lead to the tip, or not at its height.
    TipNotStored { tip: ChainTip },
    /// The node's own blocks lack this one, pruned or never received.
    BlockNotStored { height: u32 },
    /// The chain planned from the block files holds no block, not even the genesis block.
    EmptyPlan,
    /// The thread that reads the block files stopped before the chain's last block.
    ReaderStopped,
    /// A block is invalid, or the validation stopped on a fault.
    Validation(ChainError),
    /// The previous state could not be wiped.
    Wipe {
        /// What could not be removed.
        path: PathBuf,
        /// Why.
        kind: io::ErrorKind,
    },
    /// The state could not be created, written or brought within its bound.
    State(StateError),
    /// The block files could not be synced, or the index record written.
    Flush(ShutdownFlushError),
    /// The file saying that the state came without its blocks could not be written.
    StateBase(ChainstatesError),
}

impl fmt::Display for ReindexError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReindexError::BlocksDirectory { path, detail } => {
                write!(formatter, "blocks directory {}: {detail}", path.display())
            }
            ReindexError::ChainSource(source_error) => {
                write!(formatter, "reading the block files: {source_error}")
            }
            ReindexError::OwnStorage(storage_error) => {
                write!(formatter, "reading the node's own blocks: {storage_error}")
            }
            ReindexError::TipNotStored { tip } => write!(
                formatter,
                "the node's own blocks do not lead to {} at height {}",
                tip.block_hash, tip.height
            ),
            ReindexError::BlockNotStored { height } => write!(
                formatter,
                "the node does not hold block {height}: only a node that keeps every block (-prune=0) can rebuild its state from them"
            ),
            ReindexError::EmptyPlan => {
                formatter.write_str("the block files hold no block of the chain")
            }
            ReindexError::ReaderStopped => {
                formatter.write_str("the thread that reads the block files stopped too early")
            }
            ReindexError::Validation(assembly_error) => {
                write!(formatter, "validation: {assembly_error}")
            }
            ReindexError::Wipe { path, kind } => {
                write!(
                    formatter,
                    "wiping the previous state {}: {reason}",
                    path.display(),
                    reason = Refusal(*kind)
                )
            }
            ReindexError::State(state_error) => write!(formatter, "state: {state_error}"),
            ReindexError::Flush(flush_error) => {
                write!(formatter, "writing at shutdown: {flush_error}")
            }
            ReindexError::StateBase(file_error) => write!(formatter, "state base: {file_error}"),
        }
    }
}

impl std::error::Error for ReindexError {}

/// Where the rebuild's wall time went.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReindexWallTimes {
    /// Wiping the previous state.
    pub wiping: Duration,
    /// Planning the chain from the files' headers, the headers off it checked.
    pub planning: Duration,
    /// Waiting for the reader's next batch.
    pub waiting_for_blocks: Duration,
    /// Inside the validation of the batches, the writes on the bound left out.
    pub validating: Duration,
    /// The writes on the bound: the files synced, the index record, the state.
    pub writes_on_bound: Duration,
    /// The tip's state written between the two flushes of the shutdown.
    pub shutdown: Duration,
}

/// What a rebuild reached.
#[derive(Debug)]
pub struct ReindexedChain<Set> {
    /// The UTXO state at the tip, written.
    pub set: Set,
    pub tip: ChainTip,
    /// Blocks of the chain, the genesis block's included.
    pub chain_block_count: usize,
    /// Headers in the files off the chain, their proof of work checked.
    pub off_chain_header_count: usize,
    /// What the verification of every block adds up to.
    pub tally: VerificationTally,
    /// Where the validation's time went, every batch added up.
    pub stage_times: StageTimes,
    /// Batches validated.
    pub batch_count: usize,
    /// What became of the coins cache: its writes on the bound, its peak.
    pub cache: CacheReport,
    /// Where the wall time went.
    pub wall_times: ReindexWallTimes,
}

/// The chain to rebuild, found where its blocks are.
enum ChainSource {
    /// In block files alone, read from end to end.
    Files {
        directory: BlockDirectory,
        plan: ChainPlan,
        genesis_bytes: Vec<u8>,
    },
    /// In the blocks of a node, by its index.
    OwnBlocks {
        chain: Box<OwnChain>,
        genesis_bytes: Vec<u8>,
    },
}

impl ChainSource {
    fn find(
        request: &ReindexRequest,
        options: ReindexOptions,
    ) -> Result<ChainSource, ReindexError> {
        if is_written_by_a_node(&request.blocks_directory) {
            return Ok(ChainSource::OwnBlocks {
                chain: Box::new(OwnChain::find(request)?),
                genesis_bytes: crate::genesis::genesis_block_bytes(request.chain),
            });
        }
        let directory = open_blocks_directory(request)?;
        let plan = planned_chain(&directory, request, options)?;
        let genesis_bytes = genesis_block_bytes(&directory, &plan)?;
        Ok(ChainSource::Files {
            directory,
            plan,
            genesis_bytes,
        })
    }

    fn genesis_bytes(&self) -> &[u8] {
        match self {
            ChainSource::Files { genesis_bytes, .. }
            | ChainSource::OwnBlocks { genesis_bytes, .. } => genesis_bytes,
        }
    }

    /// The blocks after the genesis block.
    fn batches(&self, limits: BatchLimits) -> ChainBatches<'_> {
        match self {
            ChainSource::Files {
                directory, plan, ..
            } => {
                let blocks_after_genesis = plan.chain_blocks().get(1..).unwrap_or_default();
                let reader = BatchReader::new(directory, blocks_after_genesis, 1, limits);
                ChainBatches::Files(reader)
            }
            ChainSource::OwnBlocks { chain, .. } => ChainBatches::OwnBlocks(chain.batches(limits)),
        }
    }

    /// The blocks of the chain, the genesis block's included.
    fn block_count(&self) -> usize {
        match self {
            ChainSource::Files { plan, .. } => plan.chain_blocks().len(),
            ChainSource::OwnBlocks { chain, .. } => chain.block_count(),
        }
    }

    fn off_chain_header_count(&self) -> usize {
        match self {
            ChainSource::Files { plan, .. } => plan.off_chain_blocks().len(),
            ChainSource::OwnBlocks { chain, .. } => chain.off_chain_header_count,
        }
    }
}

/// The batches of a [`ChainSource`].
enum ChainBatches<'source> {
    Files(BatchReader<'source, 'source>),
    OwnBlocks(OwnBatches<'source>),
}

impl BatchSource for ChainBatches<'_> {
    type Error = ReindexError;

    fn next_batch(&mut self) -> Option<Result<ReceivedBatch, ReindexError>> {
        match self {
            ChainBatches::Files(reader) => {
                let batch = reader.next_batch()?;
                Some(batch.map_err(ReindexError::ChainSource))
            }
            ChainBatches::OwnBlocks(reader) => reader.next_batch(),
        }
    }
}

/// The block files the state is rebuilt from.
fn open_blocks_directory(request: &ReindexRequest) -> Result<BlockDirectory, ReindexError> {
    let magic = request.chain.block_file_magic();
    BlockDirectory::open(&request.blocks_directory, magic).map_err(|open_error| {
        ReindexError::BlocksDirectory {
            path: request.blocks_directory.clone(),
            detail: format!("{open_error}"),
        }
    })
}

/// Rebuilds `request.chain`'s state from the block files of `request.blocks_directory` up to
/// `request.tip`, judging each input with `verifier`, the state kept in `persistence` within
/// `options.coins_cache`.
///
/// # Errors
///
/// [`ReindexError`]: the first step that failed; an invalid block comes as
/// [`ReindexError::Validation`] with [`ChainError::InvalidBlock`], its height and the reason.
pub fn reindex_chainstate<Set: UtxoState>(
    request: &ReindexRequest,
    persistence: &Persistence,
    verifier: &dyn InputVerifier,
    options: ReindexOptions,
) -> Result<ReindexedChain<Set>, ReindexError> {
    let mut wall_times = ReindexWallTimes::default();
    let parameters = request.chain.parameters();
    let planning_start = Instant::now();
    let source = ChainSource::find(request, options)?;
    wall_times.planning = planning_start.elapsed();
    // The previous state goes only once there is a chain to rebuild it from.
    let wiping_start = Instant::now();
    wipe_previous_state(persistence)?;
    wall_times.wiping = wiping_start.elapsed();
    let mut empty_set = Set::empty_after_genesis(
        Some(persistence),
        request.chain,
        options.assembly.expected_coin_count,
    )
    .map_err(ReindexError::State)?;
    empty_set.take_coin_writes(options.coin_writes);
    let mut validator = ChainValidator::starting_at_genesis(
        empty_set,
        source.genesis_bytes(),
        parameters,
        verifier,
        options.assembly.pipeline,
    )
    .map_err(ReindexError::Validation)?;
    let mut store = BoundWrites::new(request, persistence, options.coins_cache, &source);
    let batches = source.batches(options.assembly.batch_limits);
    let feed_times = validator
        .validate_every_batch_into(batches, &mut store, UndoRetention::Discard)
        .map_err(reindex_error_of_feed)?;
    wall_times.waiting_for_blocks = feed_times.waiting_for_batches;
    wall_times.validating = feed_times.validating;
    wall_times.writes_on_bound = store.write_time;
    let finished = validator.finish().map_err(ReindexError::Validation)?;
    let mut set = finished.set;
    let shutdown_start = Instant::now();
    store.shut_down(&mut set)?;
    if !is_own_directory(request, persistence) {
        // The blocks stay in the files they were read from: the node holds none of them.
        write_state_base(persistence, &request.tip.block_hash).map_err(ReindexError::StateBase)?;
    }
    wall_times.shutdown = shutdown_start.elapsed();
    Ok(ReindexedChain {
        set,
        tip: request.tip,
        chain_block_count: source.block_count(),
        off_chain_header_count: source.off_chain_header_count(),
        tally: finished.tally,
        stage_times: finished.stage_times,
        batch_count: finished.batch_count,
        cache: store.watch.report(),
        wall_times,
    })
}

/// Whether the blocks read are those the node goes on with.
fn is_own_directory(request: &ReindexRequest, persistence: &Persistence) -> bool {
    let read = request.blocks_directory.canonicalize();
    let own = persistence.storage_directory().canonicalize();
    matches!((read, own), (Ok(read), Ok(own)) if read == own)
}

/// Step 2, the wipe of its chainstate: the state on disk (`chainstate/` and its chain marker), the
/// state file, and the index record of a previous rebuild; then, when they came from a snapshot whose history was not validated, what says so.
fn wipe_previous_state(persistence: &Persistence) -> Result<(), ReindexError> {
    wipe_the_coins_on_disk(persistence)?;
    for file in [
        persistence.chain_marker_file(),
        persistence.state_file.clone(),
    ] {
        remove_file_if_present(&file)?;
    }
    remove_previous_index_log(&index_log_beside(&persistence.state_file))
        .map_err(ReindexError::Flush)?;
    let snapshot_base = read_snapshot_marker(persistence).map_err(ReindexError::StateBase)?;
    if snapshot_base.is_some() {
        crate::log_info!("[snapshot] the coins of the snapshot go: every block is read again");
        remove_background_chainstate(persistence).map_err(ReindexError::StateBase)?;
    }
    Ok(())
}

/// Killed in the middle, it leaves a state that the next start removes, and never one that it refuses to open.
pub(crate) fn wipe_the_coins_on_disk(persistence: &Persistence) -> Result<(), ReindexError> {
    let directory = persistence.chainstate_directory();
    let wipe_failed = |error: io::Error| ReindexError::Wipe {
        path: directory.clone(),
        kind: error.kind(),
    };
    if !is_there(&directory).map_err(wipe_failed)? {
        return Ok(());
    }
    let mark_failed = |error| ReindexError::State(StateError::Creation(error));
    start_state_creation(persistence).map_err(mark_failed)?;
    remove_paged_state(&directory)
        .map_err(|error| ReindexError::State(StateError::Paged(error)))?;
    remove_directory(&directory).map_err(wipe_failed)?;
    end_state_creation(persistence).map_err(mark_failed)
}

fn remove_file_if_present(file: &Path) -> Result<(), ReindexError> {
    match held_files::remove_file(file) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(ReindexError::Wipe {
            path: file.to_path_buf(),
            kind: error.kind(),
        }),
    }
}

/// Step 1, the chain in the files from the genesis block to the tip, and the proof of work of every
/// header off it.
fn planned_chain(
    directory: &BlockDirectory,
    request: &ReindexRequest,
    options: ReindexOptions,
) -> Result<ChainPlan, ReindexError> {
    let parameters = request.chain.parameters();
    let scan_threads =
        NonZeroUsize::new(options.assembly.pipeline.thread_count()).unwrap_or(NonZeroUsize::MIN);
    let plan = plan_chain(
        directory,
        parameters.genesis_block_hash(),
        request.tip,
        scan_threads,
    )
    .map_err(ReindexError::ChainSource)?;
    check_off_chain_headers(directory, &plan, parameters.network())
        .map_err(ReindexError::ChainSource)?;
    Ok(plan)
}

/// The genesis block's bytes, the plan's first block.
fn genesis_block_bytes(
    directory: &BlockDirectory,
    plan: &ChainPlan,
) -> Result<Vec<u8>, ReindexError> {
    let Some(genesis) = plan.chain_blocks().first() else {
        return Err(ReindexError::EmptyPlan);
    };
    let mut reader = BlockReader::new(directory);
    let delivered = reader.read_block(genesis).map_err(|delivery_error| {
        ReindexError::ChainSource(BlockFilesError::Delivery(delivery_error))
    })?;
    Ok(delivered.bytes.to_vec())
}

fn reindex_error_of_feed(feed_error: FeedError<ReindexError, ReindexError>) -> ReindexError {
    match feed_error {
        FeedError::Source(reindex_error) | FeedError::Store(reindex_error) => reindex_error,
        FeedError::Validation(assembly_error) => ReindexError::Validation(assembly_error),
        FeedError::SourceStopped => ReindexError::ReaderStopped,
    }
}

/// Step 3: after each batch, the state written once its coins cache calls for it; no block is kept,
/// the files hold them.
struct BoundWrites<'context> {
    watch: CacheWatch,
    persistence: &'context Persistence,
    chain: ChainName,
    /// The block files read, synced with their index record before each write of the state; `None`
    /// for the blocks of a node, which synced them itself.
    files_to_sync: Option<&'context Path>,
    index_log: PathBuf,
    last_validated_tip: Option<ChainTip>,
    tip: ChainTip,
    write_time: Duration,
}

impl<'context> BoundWrites<'context> {
    fn new(
        request: &'context ReindexRequest,
        persistence: &'context Persistence,
        coins_cache: CoinsCacheBudget,
        source: &ChainSource,
    ) -> BoundWrites<'context> {
        let files_to_sync = match source {
            ChainSource::Files { .. } => Some(request.blocks_directory.as_path()),
            ChainSource::OwnBlocks { .. } => None,
        };
        BoundWrites {
            watch: CacheWatch::new(coins_cache),
            persistence,
            chain: request.chain,
            files_to_sync,
            index_log: index_log_beside(&persistence.state_file),
            last_validated_tip: None,
            tip: request.tip,
            write_time: Duration::ZERO,
        }
    }

    /// Writes `set` as the state after `tip`: the block files first, then their index, both synced,
    /// and the coins last.
    fn write_blocks<Set: UtxoState>(
        &mut self,
        set: &mut Set,
        tip: ChainTip,
        cause: WriteCause,
    ) -> Result<(), ReindexError> {
        self.sync_files()?;
        set.write_checkpoint(self.persistence, self.chain, tip, cause)
            .map_err(ReindexError::State)?;
        let usage_after = set.cache_usage().unwrap_or_default();
        self.watch.record_write(cause, usage_after);
        Ok(())
    }

    /// Step 4, the shutdown at `-stopatheight`: the tip's state written by the first flush, then
    /// everything flushed a second time.
    fn shut_down<Set: UtxoState>(&mut self, set: &mut Set) -> Result<(), ReindexError> {
        self.write_blocks(set, self.tip, WriteCause::Checkpoint)?;
        self.sync_files()
    }

    fn sync_files(&self) -> Result<(), ReindexError> {
        if let Some(blocks_directory) = self.files_to_sync {
            flush_at_shutdown(blocks_directory, &self.index_log).map_err(ReindexError::Flush)?;
        }
        Ok(())
    }
}

impl<Set: UtxoState> ValidatedBatchStore<Set> for BoundWrites<'_> {
    type Error = ReindexError;

    fn store_validated_batch(
        &mut self,
        batch: BlockBatch,
        _undo_records: Vec<UndoRecord>,
    ) -> Result<(), ReindexError> {
        if let Some(tip) = last_block_of(&batch) {
            self.last_validated_tip = Some(tip);
        }
        Ok(())
    }

    fn after_batch_stored(&mut self, set: &mut Set) -> Result<(), ReindexError> {
        let Some(tip) = self.last_validated_tip else {
            return Ok(());
        };
        if !cache_calls_for_write(set, &mut self.watch) {
            return Ok(());
        }
        let writing_start = Instant::now();
        self.write_blocks(set, tip, WriteCause::CacheBound)?;
        self.write_time = self.write_time.saturating_add(writing_start.elapsed());
        Ok(())
    }
}
