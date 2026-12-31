//! The node's UTXO state on disk: the `utxo-store` crate's page engine, with the coins the blocks
//! since its last write touched held in memory in front of it.

use std::collections::{BTreeMap, HashSet};
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::time::Duration;
use std::{fmt, io};

use bitcoin2050_consensus::{Bip30Check, BlockHeight, Network, NetworkParameters, bip30_check};
use bitcoin2050_primitives::{BlockHash, Hash256};
use bitcoin2050_utxo_store::{
    ApplyError, BlockChanges, BlockTag, BulkLoad, Coin, CoinWalkSnapshot, DamagedJournal,
    DiskUsage, EngineError, OutPoint, PageStore, PageStoreOptions, ReadBytes, RoundStart,
    RunCounts, RunSource, ScriptCensus, SpentCoins, StoreStatistics, UtxoStore, YoungZonePolicy,
};
use bitcoin2050_validation::chain::ChainTip;
use bitcoin2050_validation::prepared_set::{OutPointSet, PreparedSet};

use crate::chain::ChainName;
use crate::clock::Instant;
use crate::coin_store::CoinReaders;
use crate::coin_writes::{CoinWrites, PlannedCrashes};
use crate::coins_cache::{
    CacheAfterWrite, CacheUsage, CoinsHeld, YOUNG_COINS_SHARE_DIVISOR, coin_set_bytes,
    kept_coins_bytes,
};
use crate::coins_not_whole::{coins_not_whole, made_again_from_the_blocks, started_over_without};
use crate::logging::{LogLevel, log};
use crate::snapshot_chainstates::BACKGROUND_DIRECTORY_NAME;
use crate::sync::{CHAINSTATE_DIRECTORY_NAME, STORAGE_DIRECTORY_NAME};
use crate::system_files::{self, Refusal};
use crate::validation_waits::StateWaits;

mod every_strand;
mod going_back;
mod layers;
mod linking;
mod started_write;

use every_strand::{coins_held_by_height, part_clean_coins};
use linking::WaitingBlockCoins;
use started_write::{StandingInWrite, StartedWrite};

/// Why the state on disk could not be opened, created or written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PagedStateError {
    /// The engine refused to open, create or write.
    Engine(String),
    /// The whole set was asked for while a write goes on.
    WriteUnderWay,
    /// The state is not the one whose spent coins were kept: it still holds this one.
    NotSpentSince {
        /// The coin.
        outpoint: OutPoint,
    },
    /// The directory holds files but no engine: a load that never finished, or another program's
    /// files. The node never writes over them.
    NotAnEngine {
        /// What the directory could not be read for, or the first entry found.
        detail: String,
    },
    /// A file of the engine is missing or damaged: nothing was changed.
    NotWhole {
        /// Which file, and what is wrong with it.
        detail: String,
        /// The directory of the engine.
        directory: PathBuf,
    },
    /// The same on a node whose blocks are in another directory, or in several: they go too.
    NotWholeAndBlocksElsewhere {
        /// Which file, and what is wrong with it.
        detail: String,
        /// The directory of the engine.
        directory: PathBuf,
        /// The folders of the blocks, as their owner is told to remove them.
        blocks: String,
    },
    /// The same on a node that has every block, and so can make its coins again.
    OnlyCoinsNotWhole {
        /// Which file, and what is wrong with it.
        detail: String,
        /// The directory of the engine.
        directory: PathBuf,
    },
    /// A later version of the node wrote these coins, in a format that this one does not read.
    LaterVersion {
        /// Which file, and its format.
        detail: String,
    },
    /// The directory's presence could not be checked.
    Inaccessible {
        directory: PathBuf,
        /// The kind of failure.
        kind: io::ErrorKind,
    },
}

impl fmt::Display for PagedStateError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PagedStateError::Engine(description) => write!(formatter, "engine: {description}"),
            PagedStateError::WriteUnderWay => formatter.write_str(
                "the coins are being written: they are read whole once the write is finished",
            ),
            PagedStateError::NotSpentSince { outpoint } => write!(
                formatter,
                "the state cannot go back: it still holds the coin {}:{}, kept as spent",
                Hash256::from_bytes(outpoint.txid),
                outpoint.output_index
            ),
            PagedStateError::NotAnEngine { detail } => write!(
                formatter,
                "the state directory holds files but no engine ({detail})"
            ),
            PagedStateError::NotWhole { detail, directory } => {
                let remedy = started_over_without(&folders_to_remove(directory));
                formatter.write_str(&coins_not_whole(
                    &format!("engine: {detail}"),
                    directory,
                    &remedy,
                ))
            }
            PagedStateError::NotWholeAndBlocksElsewhere {
                detail,
                directory,
                blocks,
            } => {
                let folders = format!("{blocks} and the folder {CHAINSTATE_DIRECTORY_NAME}");
                formatter.write_str(&coins_not_whole(
                    &format!("engine: {detail}"),
                    directory,
                    &started_over_without(&folders),
                ))
            }
            PagedStateError::OnlyCoinsNotWhole { detail, directory } => {
                let remedy =
                    made_again_from_the_blocks(&format!("the folder {CHAINSTATE_DIRECTORY_NAME}"));
                formatter.write_str(&coins_not_whole(
                    &format!("engine: {detail}"),
                    directory,
                    &remedy,
                ))
            }
            PagedStateError::LaterVersion { detail } => write!(formatter, "engine: {detail}"),
            PagedStateError::Inaccessible { directory, kind } => {
                write!(
                    formatter,
                    "the state directory {directory} cannot be checked: {reason}",
                    directory = directory.display(),
                    reason = Refusal(*kind)
                )
            }
        }
    }
}

impl std::error::Error for PagedStateError {}

/// What the owner of a node without all its blocks removes with the coins in `directory`.
fn folders_to_remove(directory: &Path) -> String {
    if is_background_chainstate(directory) {
        return format!(
            "the folders {STORAGE_DIRECTORY_NAME}, {CHAINSTATE_DIRECTORY_NAME} and {BACKGROUND_DIRECTORY_NAME}"
        );
    }
    format!("the folders {STORAGE_DIRECTORY_NAME} and {CHAINSTATE_DIRECTORY_NAME}")
}

/// The state's own fault: a walk would give this coin twice.
fn coin_held_twice(outpoint: &OutPoint) -> EngineError {
    EngineError::WalkStopped {
        reason: format!(
            "coin {}:{} is in the engine and in the memory, never copied from the engine",
            Hash256::from_bytes(outpoint.txid),
            outpoint.output_index
        ),
    }
}

fn engine_error(error: &EngineError) -> PagedStateError {
    PagedStateError::Engine(error.to_string())
}

/// The options the node opens its engine with: the `utxo-store` crate's defaults, under the runs
/// policy (phase 4), whose young zone the node flushes after each write.
///
/// The engine keeps no page in memory: the coins a block spends are seldom on a page read before,
/// and the memory goes to the coins cache, which holds them alone.
///
/// Every state opens on the way to the tip, where blocks change far more coins than the set gains:
/// its engine takes its runs in late, and so rewrites the whole set less often.
/// [`PagedUtxoState::note_tip_reached`] ends that; the state that validates the history never gets
/// there, and is thrown away.
///
/// A journal that the disk damaged takes the state back before the damage: the node has the blocks
/// after it, and applies them again.
#[must_use]
pub fn node_engine_options() -> PageStoreOptions {
    PageStoreOptions {
        young_zone_policy: YoungZonePolicy::SortedRuns,
        page_cache_bytes: 0,
        round_start: RoundStart::AtAQuarter,
        damaged_journal: DamagedJournal::GoBack,
        ..PageStoreOptions::default()
    }
}

/// Whether `directory` is that of the chainstate that validates the history under a snapshot.
fn is_background_chainstate(directory: &Path) -> bool {
    let holder = directory.parent().and_then(Path::file_name);
    holder.is_some_and(|name| name == BACKGROUND_DIRECTORY_NAME)
}

/// The line the node logs when it opens the state in `directory`, and its level. The node logs the
/// key it masks its chainstate with.
#[must_use]
pub fn obfuscation_notice(directory: &Path, is_obfuscated: bool) -> (LogLevel, String) {
    if is_obfuscated {
        let notice = format!("Using obfuscation key for {}", directory.display());
        return (LogLevel::Info, notice);
    }
    let notice = format!(
        "The UTXO state in {} has no obfuscation key (it was created before keys existed): \
         its files hold scripts in clear, which antivirus software may take for viruses and \
         quarantine. Rebuild the state (from a snapshot, or with -reindex-chainstate) to \
         mask its files.",
        directory.display()
    );
    (LogLevel::Warning, notice)
}

/// The engine's tag for the block `tip`: its height and its hash in internal byte order.
#[must_use]
pub fn tag_of(tip: ChainTip) -> BlockTag {
    BlockTag {
        height: tip.height,
        block_hash: *tip.block_hash.as_hash().as_bytes(),
    }
}

/// The block an engine's tag names.
#[must_use]
pub fn tip_of(tag: BlockTag) -> ChainTip {
    ChainTip {
        height: tag.height,
        block_hash: BlockHash::from_hash(Hash256::from_bytes(tag.block_hash)),
    }
}

/// What the engine did during a run, for its report: its statistics, the sorted runs it names and
/// the memory their directories and filters take, and its files.
#[derive(Debug, Clone, Copy)]
pub struct EngineReport {
    /// The engine's counters and times since it was opened.
    pub statistics: StoreStatistics,
    /// The sorted runs named now.
    pub runs: usize,
    /// The bytes of memory the runs' directories and filters take.
    pub runs_memory_bytes: usize,
    /// The bytes of memory the segments' directories and filters take: with the runs' and the
    /// script tables', the engine's resident memory, counted with the coins cache in `-dbcache`.
    pub segments_memory_bytes: usize,
    /// The bytes of the files the durable state names.
    pub disk: DiskUsage,
    /// The bytes read from the engine's files, by purpose.
    pub read: ReadBytes,
    /// Where the spent coins came from since the state was opened.
    pub spend_sources: SpendSources,
    /// How long the blocks waited for the coins read from the engine.
    pub lookup_wait: Duration,
    /// How the blocks were connected since the state was opened.
    pub connected: ConnectedBlocks,
}

/// How many blocks were connected with others, the work shared among the threads, and how many alone,
/// by one thread. A block that is refused counts in neither.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ConnectedBlocks {
    /// On every thread.
    pub together: u64,
    /// On one thread: those of a small cache, those after a block undone, and those that only one
    /// thread may judge.
    pub one_by_one: u64,
}

/// Where a block's new coins are looked up in the engine too, not only in the memory: where BIP30
/// applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DuplicateChecks {
    /// Every block: a state opened alone.
    EveryBlock,
    /// The blocks the node checks on this chain ([`bip30_check`]).
    ByRamOn(Network),
}

impl DuplicateChecks {
    /// Where BIP30 applies, the engine is asked too.
    #[must_use]
    pub fn of_chain(chain: ChainName) -> DuplicateChecks {
        DuplicateChecks::ByRamOn(chain.rule_chain())
    }

    /// Whether the new coins of a block at `height` are looked up in the engine.
    #[must_use]
    pub fn applies_at(self, height: u32) -> bool {
        match self {
            DuplicateChecks::EveryBlock => true,
            DuplicateChecks::ByRamOn(network) => {
                let parameters = NetworkParameters::for_network(network);
                bip30_check(BlockHeight::new(height), parameters) == Bip30Check::Checked
            }
        }
    }
}

/// Where the coins the blocks spent came from since the state was opened: the memory, or a read of
/// the engine, by how old the coin read was (blocks between its creation and its spend).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SpendSources {
    /// Coins the blocks spent, those created in the same block left out.
    pub spends: u64,
    /// Of them, read from the engine, created at most 250 blocks before their spend.
    pub read_within_250_blocks: u64,
    /// Read from the engine, created 251 to 1,000 blocks before.
    pub read_within_1_000_blocks: u64,
    /// Read from the engine, created 1,001 to 3,000 blocks before.
    pub read_within_3_000_blocks: u64,
    /// Read from the engine, created more than 3,000 blocks before.
    pub read_older: u64,
    /// Read from the engine for a block that creates no coin, whose height is unknown here.
    pub read_at_unknown_age: u64,
}

/// The ages a spend's read is counted under, in blocks.
const SPEND_AGE_CHECKPOINT_BLOCKS: u32 = 250;
const SPEND_AGE_YOUNG_BLOCKS: u32 = 1_000;
const SPEND_AGE_RECENT_BLOCKS: u32 = 3_000;

impl SpendSources {
    /// Counts a read from the engine of a coin created at `coin_height`, spent at `block_height`
    /// when known.
    fn count_read(&mut self, coin_height: u32, block_height: Option<u32>) {
        let Some(block_height) = block_height else {
            self.read_at_unknown_age = self.read_at_unknown_age.saturating_add(1);
            return;
        };
        let age_blocks = block_height.saturating_sub(coin_height);
        let bucket = if age_blocks <= SPEND_AGE_CHECKPOINT_BLOCKS {
            &mut self.read_within_250_blocks
        } else if age_blocks <= SPEND_AGE_YOUNG_BLOCKS {
            &mut self.read_within_1_000_blocks
        } else if age_blocks <= SPEND_AGE_RECENT_BLOCKS {
            &mut self.read_within_3_000_blocks
        } else {
            &mut self.read_older
        };
        *bucket = bucket.saturating_add(1);
    }

    /// The reads from the engine, every age.
    #[must_use]
    pub fn read_from_engine(&self) -> u64 {
        self.read_within_250_blocks
            .saturating_add(self.read_within_1_000_blocks)
            .saturating_add(self.read_within_3_000_blocks)
            .saturating_add(self.read_older)
            .saturating_add(self.read_at_unknown_age)
    }
}

/// The UTXO state on disk, with what the blocks since its last write changed in memory.
pub struct PagedUtxoState {
    engine: PageStore,
    /// The coins since the last write, in 256 tables.
    memory: PreparedSet,
    /// Coins copied from the engine into the memory since the last write: the engine holds each;
    /// one no longer in the memory was spent since.
    from_engine: OutPointSet,
    /// Where a block's new coins are looked up in the engine too.
    duplicate_checks: DuplicateChecks,
    /// Coins brought from the engine that a creation replaced since the last write (a BIP30 repeat,
    /// or a transaction confirmed again after a reorganisation).
    replaced_from_engine: HashSet<OutPoint>,
    /// Whether a block was undone since the last write: another branch may then create again a coin
    /// that the engine holds.
    has_undone_a_block: bool,
    /// Where the spent coins came from since the state was opened.
    spend_sources: SpendSources,
    /// How long the blocks waited for the engine's reads since the state was opened.
    lookup_wait: Duration,
    connected: ConnectedBlocks,
    /// The coins being read for the blocks that wait for their turn, by height.
    read_ahead: BTreeMap<u32, WaitingBlockCoins>,
    coin_readers: CoinReaders,
    /// The coins earlier writes wrote and kept, unspent and clean: the engine holds each, and a
    /// block that spends one takes it from here, without a page read.
    kept: PreparedSet,
    /// The write that goes on while blocks are connected: the engine may not have it yet, and a coin
    /// it touches is looked up in it first.
    started_write: Option<StartedWrite>,
    /// How long the last write that ended took, until it is asked for.
    last_write_time: Option<Duration>,
    /// When the engine makes its table of shared scripts again.
    table_renewal: TableRenewal,
    /// How long making that table held the blocks since the state was opened, the waits for the
    /// engine's maintenance left out.
    script_table_time: Duration,
    /// Those that the operator of a test asks for.
    planned_crashes: Option<PlannedCrashes>,
}

/// When the table of the scripts that many coins share is made again. A state loaded from a snapshot
/// starts with one; a state built from the first block starts with none, and would keep every script
/// as many times as it is paid: a third more bytes on the disk, at the tip of mainnet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TableRenewal {
    /// Never: the state is thrown away once it is built.
    Never,
    /// Once the set holds this many coins: half as many again as when the table was made last.
    AtCoins(usize),
}

/// The coins under which a table saves too little to be worth two walks of the set.
const FIRST_TABLE_COINS: usize = 4_000_000;

impl TableRenewal {
    /// For the state in `directory`, whose set of `coin_count` coins shares `shared_scripts`.
    fn of_state(directory: &Path, coin_count: usize, shared_scripts: usize) -> TableRenewal {
        if is_background_chainstate(directory) {
            return TableRenewal::Never;
        }
        if shared_scripts == 0 {
            return TableRenewal::AtCoins(FIRST_TABLE_COINS);
        }
        TableRenewal::after_one_made_at(coin_count)
    }

    fn after_one_made_at(coin_count: usize) -> TableRenewal {
        let half_as_many_again = coin_count.saturating_add(coin_count / 2);
        TableRenewal::AtCoins(half_as_many_again.max(FIRST_TABLE_COINS))
    }

    /// The same, but for a table that a stop cut short: it is made again at the next write.
    fn due_now(self) -> TableRenewal {
        match self {
            TableRenewal::Never => TableRenewal::Never,
            TableRenewal::AtCoins(_) => TableRenewal::AtCoins(0),
        }
    }

    fn is_due(self, coin_count: usize) -> bool {
        match self {
            TableRenewal::Never => false,
            TableRenewal::AtCoins(due_at) => coin_count >= due_at,
        }
    }
}

impl fmt::Debug for PagedUtxoState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PagedUtxoState")
            .field("written_tip", &self.written_tip())
            .field("coins_in_memory", &self.memory.coin_count())
            .field("from_engine", &self.from_engine.len())
            .field("kept", &self.kept.coin_count())
            .finish_non_exhaustive()
    }
}

impl PagedUtxoState {
    /// The state in `directory`, as its engine stands; `None` when the directory is absent or
    /// empty.
    ///
    /// # Errors
    ///
    /// [`PagedStateError::NotAnEngine`] for a directory that holds other files,
    /// [`PagedStateError::NotWhole`] when a file of the engine is missing or damaged, or the engine's
    /// refusal to open.
    pub fn open(directory: &Path) -> Result<Option<PagedUtxoState>, PagedStateError> {
        if is_absent_or_empty(directory)? {
            return Ok(None);
        }
        let (engine, recovery) =
            PageStore::open(directory, node_engine_options()).map_err(|error| match error {
                EngineError::NoManifest { .. } => PagedStateError::NotAnEngine {
                    detail: error.to_string(),
                },
                later if later.is_of_a_later_version() => PagedStateError::LaterVersion {
                    detail: later.to_string(),
                },
                damage if damage.is_damage() => PagedStateError::NotWhole {
                    detail: damage.to_string(),
                    directory: directory.to_path_buf(),
                },
                other => engine_error(&other),
            })?;
        let (level, notice) = obfuscation_notice(directory, engine.is_obfuscated());
        log(None, level, format_args!("{notice}"));
        let shared_scripts = engine.script_table().len();
        let mut renewal = TableRenewal::of_state(directory, engine.coin_count(), shared_scripts);
        if recovery.was_table_rebuild_cut_short {
            renewal = renewal.due_now();
        }
        Ok(Some(PagedUtxoState::over(engine).renewing_table(renewal)))
    }

    /// An empty state after `genesis`, the chain's genesis block, created in `directory`, which
    /// must be absent or empty: the genesis block's coinbase never enters the set.
    ///
    /// # Errors
    ///
    /// The engine's refusal to create its files.
    pub fn create_empty(
        directory: &Path,
        genesis: ChainTip,
    ) -> Result<PagedUtxoState, PagedStateError> {
        let empty_table = ScriptCensus::default()
            .into_ranking()
            .into_table()
            .map_err(|error| PagedStateError::Engine(error.to_string()))?;
        let load = BulkLoad::create(
            directory,
            empty_table,
            tag_of(genesis),
            node_engine_options(),
        )
        .map_err(|error| engine_error(&error))?;
        let (engine, _) = load.finish().map_err(|error| engine_error(&error))?;
        let renewal = TableRenewal::of_state(directory, 0, 0);
        Ok(PagedUtxoState::over(engine).renewing_table(renewal))
    }

    fn renewing_table(self, table_renewal: TableRenewal) -> PagedUtxoState {
        PagedUtxoState {
            table_renewal,
            ..self
        }
    }

    /// Writes the coins as `writes` says from now on.
    pub fn take_coin_writes(&mut self, writes: CoinWrites) {
        self.planned_crashes = writes.apply_to(&mut self.engine);
    }

    /// Whether some of the writes are to end the node.
    #[must_use]
    pub const fn has_planned_crashes(&self) -> bool {
        self.planned_crashes.is_some()
    }

    /// The state over `engine`, nothing in memory, its table of shared scripts kept as it is.
    #[must_use]
    pub fn over(engine: PageStore) -> PagedUtxoState {
        let memory = PreparedSet::new_in_shards();
        let kept = memory.empty_with_same_salt_in_shards();
        PagedUtxoState {
            engine,
            memory,
            from_engine: OutPointSet::default(),
            duplicate_checks: DuplicateChecks::EveryBlock,
            replaced_from_engine: HashSet::new(),
            has_undone_a_block: false,
            spend_sources: SpendSources::default(),
            lookup_wait: Duration::ZERO,
            connected: ConnectedBlocks::default(),
            read_ahead: BTreeMap::new(),
            coin_readers: CoinReaders::default(),
            kept,
            started_write: None,
            last_write_time: None,
            table_renewal: TableRenewal::Never,
            script_table_time: Duration::ZERO,
            planned_crashes: None,
        }
    }

    /// The same state, a block's new coins looked up in the engine where `checks` says: the node
    /// sets its chain's; a state opened alone looks them up at every block.
    #[must_use]
    pub fn with_duplicate_checks(mut self, checks: DuplicateChecks) -> PagedUtxoState {
        self.duplicate_checks = checks;
        self
    }

    /// Gives every current coin to `visit` in key order (txid bytes, then output index).
    ///
    /// # Errors
    ///
    /// [`PagedStateError::Engine`]: a page of the engine could not be read, or a coin is both in
    /// the engine and in the memory without having been copied from it (the state's own fault: the
    /// walk would give it twice).
    pub fn for_each_current_coin(
        &self,
        visit: &mut dyn FnMut(&OutPoint, &Coin),
    ) -> Result<(), PagedStateError> {
        let to_the_end = self.walk_current_coins(&mut |outpoint, coin| {
            visit(outpoint, coin);
            ControlFlow::Continue(())
        })?;
        debug_assert!(to_the_end.is_continue());
        Ok(())
    }

    /// [`PagedUtxoState::for_each_current_coin`], ended as soon as `visit` breaks: whether it went
    /// to the last coin.
    ///
    /// # Errors
    ///
    /// Those of [`PagedUtxoState::for_each_current_coin`].
    pub fn walk_current_coins(
        &self,
        visit: &mut dyn FnMut(&OutPoint, &Coin) -> ControlFlow<()>,
    ) -> Result<ControlFlow<()>, PagedStateError> {
        if self.started_write.is_some() {
            return Err(PagedStateError::WriteUnderWay);
        }
        let mut memory_coins: Vec<(&OutPoint, &Coin)> = self.memory.coins().collect();
        memory_coins.sort_unstable_by_key(|(outpoint, _)| **outpoint);
        let mut pending_memory = memory_coins.into_iter().peekable();
        let mut is_ended = false;
        let mut give = |outpoint: &OutPoint, coin: &Coin| {
            if visit(outpoint, coin).is_continue() {
                return Ok(());
            }
            is_ended = true;
            Err(EngineError::WalkStopped {
                reason: "the walk was ended before its last coin".to_owned(),
            })
        };
        let walked = self.engine.for_each_coin_in_key_order(|outpoint, coin| {
            while let Some((memory_outpoint, memory_coin)) =
                pending_memory.next_if(|(waiting, _)| *waiting < outpoint)
            {
                give(memory_outpoint, memory_coin)?;
            }
            if self.is_from_engine(outpoint) {
                return Ok(());
            }
            let is_also_in_memory = pending_memory
                .peek()
                .is_some_and(|(waiting, _)| *waiting == outpoint);
            if is_also_in_memory {
                return Err(coin_held_twice(outpoint));
            }
            give(outpoint, coin)
        });
        let walked = walked.and_then(|_engine_coins| {
            pending_memory.try_for_each(|(outpoint, coin)| give(outpoint, coin))
        });
        if is_ended {
            return Ok(ControlFlow::Break(()));
        }
        walked.map_err(|error| engine_error(&error))?;
        Ok(ControlFlow::Continue(()))
    }

    /// The block the engine's last unit stands after: the last written state.
    #[must_use]
    pub fn written_tip(&self) -> ChainTip {
        tip_of(self.engine.last_commit().tag)
    }

    /// The engine, for what reads it whole (the fingerprints, once the state is written).
    #[must_use]
    pub fn engine(&self) -> &PageStore {
        &self.engine
    }

    /// The state is at the tip: few coins change from now on, and its engine takes its runs in
    /// sooner, which leaves less on the disk.
    ///
    /// # Errors
    ///
    /// The engine's failure: it stopped, and reopening it finds the last written state.
    pub fn note_tip_reached(&mut self) -> Result<(), PagedStateError> {
        self.engine
            .start_rounds_at(RoundStart::AtATenth)
            .map_err(|error| engine_error(&error))
    }

    /// Who reads the coins of the blocks to come: before the first of them is announced.
    ///
    /// # Errors
    ///
    /// The engine's refusal: the system has no thread for them.
    pub fn take_coin_readers(&mut self, readers: CoinReaders) -> Result<(), PagedStateError> {
        if self.coin_readers == readers {
            return Ok(());
        }
        self.coin_readers = readers;
        self.engine
            .set_read_ahead_threads(readers.thread_count())
            .map_err(|error| engine_error(&error))
    }

    /// Puts the files of the coins together, however little there is to gain, and waits for it.
    ///
    /// # Errors
    ///
    /// The engine's failure.
    pub fn put_files_together(&mut self) -> Result<(), PagedStateError> {
        self.engine.compact().map_err(|error| engine_error(&error))
    }

    /// What the engine did since it was opened, for the run's report.
    #[must_use]
    pub fn engine_report(&self) -> EngineReport {
        let layers = self.engine.layer_counts();
        EngineReport {
            statistics: self.engine.statistics(),
            runs: layers.runs,
            runs_memory_bytes: layers.runs_memory_bytes,
            segments_memory_bytes: layers.segments_memory_bytes,
            disk: self.engine.disk_usage(),
            read: self.engine.read_bytes(),
            spend_sources: self.spend_sources,
            lookup_wait: self.lookup_wait,
            connected: self.connected,
        }
    }

    /// The bytes of memory the engine keeps resident (`utxo-store`, `PageStore::resident_bytes`).
    #[must_use]
    pub fn engine_resident_bytes(&self) -> u64 {
        let resident_bytes = self.engine.resident_bytes();
        u64::try_from(resident_bytes).unwrap_or(u64::MAX)
    }

    /// A snapshot of the coins at the last write, to walk on any thread while blocks connect and
    /// the state is written again (`utxo-store`, `CoinWalkSnapshot`).
    ///
    /// # Errors
    ///
    /// [`PagedStateError::Engine`]: the engine stopped after a failure.
    pub fn coin_walk_snapshot(&self) -> Result<CoinWalkSnapshot, PagedStateError> {
        self.engine
            .coin_walk_snapshot()
            .map_err(|error| engine_error(&error))
    }

    /// Whether the memory holds anything the engine does not.
    #[must_use]
    pub fn has_unwritten_changes(&self) -> bool {
        self.memory.coin_count() > 0 || !self.from_engine.is_empty() || self.started_write.is_some()
    }

    /// Whether the coin at `outpoint` was brought from the engine since the last write.
    fn is_from_engine(&self, outpoint: &OutPoint) -> bool {
        self.from_engine.contains(&self.memory.key_of(outpoint))
    }

    /// What the coins cache holds: the coins since the last write, the record of those brought from
    /// the engine, the coins being written, and those the writes kept.
    #[must_use]
    pub fn cache_usage(&self) -> CacheUsage {
        let brought_bytes = self.from_engine.table_bytes();
        let kept_bytes = coin_set_bytes(&self.kept);
        CacheUsage {
            since_last_write_bytes: coin_set_bytes(&self.memory).saturating_add(brought_bytes),
            kept_bytes: kept_bytes.saturating_add(self.bytes_being_written()),
        }
    }

    /// What the coins cache would hold after a write that keeps all of its coins
    /// ([`CacheAfterWrite::Kept`]): the memory's joined to the kept ones, in tables grown for both.
    #[must_use]
    pub fn cache_usage_if_kept(&self) -> CacheUsage {
        CacheUsage {
            since_last_write_bytes: 0,
            kept_bytes: self
                .kept
                .bytes_after_taking(&self.memory)
                .saturating_add(self.bytes_being_written()),
        }
    }

    /// Writes the state after `tip` and empties the coins cache, as `Flush`
    /// ([`PagedUtxoState::write_with`], [`CacheAfterWrite::Emptied`]).
    ///
    /// # Errors
    ///
    /// The engine's failure: it then stops, and reopening it finds the last written state.
    pub fn write_at(&mut self, tip: ChainTip) -> Result<(), PagedStateError> {
        self.write_with(tip, CacheAfterWrite::Emptied)
    }

    /// Writes the state after `tip`: the net change since the last write as one sorted run of the
    /// engine, named with the tip once written.
    ///
    /// # Errors
    ///
    /// The engine's failure: it then stops, and reopening it finds the last written state.
    pub fn write_with(
        &mut self,
        tip: ChainTip,
        cache: CacheAfterWrite,
    ) -> Result<(), PagedStateError> {
        let _named = self.start_write(tip, cache, None)?;
        self.finish_write()
    }

    /// Has the engine make its table of shared scripts once the next write ends, however little the set has
    /// grown.
    pub fn renew_table_after_the_next_write(&mut self) {
        self.table_renewal = TableRenewal::AtCoins(0);
    }

    /// Has the engine make its table of shared scripts again once the set has grown enough, beside the
    /// blocks and the writes: the segments written after it is made share them, and the others as the
    /// rounds rewrite them.
    fn renew_table_when_due(&mut self) -> Result<(), PagedStateError> {
        self.log_table_made();
        let coin_count = self.engine.coin_count();
        if !self.table_renewal.is_due(coin_count) {
            return Ok(());
        }
        self.table_renewal = TableRenewal::after_one_made_at(coin_count);
        let start = Instant::now();
        self.engine
            .start_script_table_rebuild()
            .map_err(|error| engine_error(&error))?;
        self.script_table_time = self.script_table_time.saturating_add(start.elapsed());
        Ok(())
    }

    /// Says, once, that the table asked for is in use.
    fn log_table_made(&mut self) {
        let Some(report) = self.engine.take_table_report() else {
            return;
        };
        crate::log_info!(
            "[chainstate] {} scripts paid by many of the {} coins are now stored once each ({} before)",
            report.entries,
            report.coins_walked,
            report.previous_entries
        );
    }

    /// What the writes of the state waited for since it was opened.
    #[must_use]
    pub fn write_waits(&self) -> StateWaits {
        StateWaits {
            maintenance: self.engine.statistics().maintenance_waits,
            script_table: self.script_table_time,
        }
    }

    /// The first creation height a write on the bound keeps.
    fn first_height_to_keep(&self) -> u32 {
        let target_bytes = self.cache_usage().total_bytes() / YOUNG_COINS_SHARE_DIVISOR;
        let held_by_height = coins_held_by_height(&self.memory, &self.kept);
        let mut kept = CoinsHeld::default();
        for (height, at_height) in held_by_height.iter().rev() {
            let coin_count = kept.coin_count.saturating_add(at_height.coin_count);
            let with_this_height = CoinsHeld {
                coin_count,
                coins_peak: coin_count,
                script_heap_bytes: kept
                    .script_heap_bytes
                    .saturating_add(at_height.script_heap_bytes),
            };
            if kept_coins_bytes(with_this_height) > target_bytes {
                return height.saturating_add(1);
            }
            kept = with_this_height;
        }
        0
    }

    /// Takes `coins`, known unspent in the engine (the mempool's confirmed coins), into the memory as if read from it; how many
    /// it did not have. Each is hashed once: a full block spends six thousand of them, and is about to be validated.
    pub fn take_known_coins(&mut self, coins: Vec<(OutPoint, Coin)>) -> usize {
        let mut taken_count = 0_usize;
        for (outpoint, coin) in coins {
            let key = self.memory.key_of(&outpoint);
            if self.from_engine.contains(&key) || self.memory.coin_at(&key).is_some() {
                continue;
            }
            self.from_engine.insert(key);
            if let Some(kept_coin) = self.kept.take_at(&key) {
                self.memory.put_at(key, kept_coin);
                continue;
            }
            self.memory.put_at(key, coin);
            taken_count = taken_count.saturating_add(1);
        }
        taken_count
    }
}

/// The change since the last write, taken whole from the memory: the coins created since and still
/// unspent, and the coins of the engine spent since.
#[derive(Debug)]
struct NetChange {
    created: PreparedSet,
    spent: OutPointSet,
}

impl NetChange {
    /// The change the memory holds, taken from it: `memory`, `from_engine` and `replaced` are left
    /// empty, in new tables, `memory` under its salt and in shards.
    fn taking(
        memory: &mut PreparedSet,
        from_engine: &mut OutPointSet,
        replaced: &mut HashSet<OutPoint>,
        kept: Option<&mut PreparedSet>,
    ) -> NetChange {
        let emptied = memory.empty_with_same_salt_in_shards();
        let mut created = std::mem::replace(memory, emptied);
        let mut spent = std::mem::take(from_engine);
        let replaced_from_engine = std::mem::take(replaced);
        let mut not_kept = created.empty_with_same_salt_in_shards();
        let clean_coins = kept.unwrap_or(&mut not_kept);
        part_clean_coins(&mut created, &mut spent, &replaced_from_engine, clean_coins);
        NetChange { created, spent }
    }
}

/// The run holds the coins created since the last write and still unspent; it deletes the coins of
/// the engine spent since.
impl RunSource for NetChange {
    fn for_each_coin<'source>(
        &'source self,
        visit: &mut dyn FnMut(&'source OutPoint, &'source Coin),
    ) {
        for (outpoint, coin) in self.created.coins() {
            visit(outpoint, coin);
        }
    }

    fn for_each_deletion<'source>(&'source self, visit: &mut dyn FnMut(&'source OutPoint)) {
        for key in self.spent.iter() {
            visit(key.outpoint());
        }
    }

    fn counts(&self) -> RunCounts {
        RunCounts {
            coins: u64::try_from(self.created.coin_count()).unwrap_or(u64::MAX),
            deletions: u64::try_from(self.spent.len()).unwrap_or(u64::MAX),
        }
    }
}

/// Takes away the engine in `directory`, whole or not: cut at any moment, it leaves an engine that opens, or files that are no engine.
///
/// # Errors
///
/// The engine's refusal: another program has it open, or the file system's.
pub(crate) fn remove_paged_state(directory: &Path) -> Result<(), PagedStateError> {
    PageStore::remove(directory).map_err(|error| engine_error(&error))
}

/// Whether `directory` is absent or empty.
fn is_absent_or_empty(directory: &Path) -> Result<bool, PagedStateError> {
    let holds_anything =
        system_files::holds_anything(directory).map_err(|error| PagedStateError::Inaccessible {
            directory: directory.to_path_buf(),
            kind: error.kind(),
        })?;
    Ok(!holds_anything)
}

impl UtxoStore for PagedUtxoState {
    fn apply_block(&mut self, changes: &BlockChanges) -> Result<SpentCoins, ApplyError> {
        self.bring_spent_coins(changes, None, None)?;
        self.bring_coins_creations_meet(changes)?;
        let spent = self.memory.apply_block(changes)?;
        self.note_replaced_engine_coins(changes);
        Ok(spent)
    }

    fn undo_block(
        &mut self,
        changes: &BlockChanges,
        spent_coins: &SpentCoins,
    ) -> Result<(), ApplyError> {
        self.bring_created_coins(changes)?;
        self.has_undone_a_block = true;
        self.memory.undo_block(changes, spent_coins)
    }

    fn coin(&self, outpoint: &OutPoint) -> Result<Option<Coin>, ApplyError> {
        if let Some(coin) = self.memory.coin(outpoint)? {
            return Ok(Some(coin));
        }
        if self.is_from_engine(outpoint) {
            return Ok(None);
        }
        if let Some(coin) = self.kept.coin(outpoint)? {
            return Ok(Some(coin));
        }
        match self.standing_in_write(outpoint) {
            StandingInWrite::Created(coin) => Ok(Some(coin)),
            StandingInWrite::Spent => Ok(None),
            StandingInWrite::Untouched => self.engine.coin(outpoint),
        }
    }

    fn coin_count(&self) -> usize {
        let mut created_since = 0_usize;
        for (outpoint, _) in self.memory.coins() {
            if !self.is_from_engine(outpoint) {
                created_since = created_since.saturating_add(1);
            }
        }
        let still_unspent = self.memory.coin_count().saturating_sub(created_since);
        let spent_since = self.from_engine.len().saturating_sub(still_unspent);
        self.engine_coin_count()
            .saturating_add(created_since)
            .saturating_sub(spent_since)
    }
}

#[cfg(test)]
mod tests {
    use std::ops::ControlFlow;
    use std::path::{Path, PathBuf};

    use bitcoin2050_primitives::{BlockHash, Hash256};
    use bitcoin2050_utxo_store::{
        ApplyError, BlockChanges, Coin, CoinCreation, CreationRule, OutPoint, TransactionChanges,
        UtxoStore,
    };
    use bitcoin2050_validation::chain::ChainTip;
    use bitcoin2050_validation::prepared_set::PreparedSet;

    use bitcoin2050_utxo_store::test_support::{FaultPlan, WriteStep};
    use bitcoin2050_utxo_store::{
        BulkLoad, CoinWalkSnapshot, FileObfuscation, PageStore, PageStoreOptions, ScriptCensus,
    };

    use bitcoin2050_consensus::Network;
    use bitcoin2050_validation::check::{BlockPlace, HeaderCheck, coinbase_creation_rule};

    use super::{
        DuplicateChecks, PagedStateError, PagedUtxoState, node_engine_options, obfuscation_notice,
        tag_of,
    };
    use super::{FIRST_TABLE_COINS, TableRenewal};
    use crate::chain::ChainName;
    use crate::coins_cache::{
        CacheAfterWrite, CacheWatch, CoinsCacheBudget, WriteCause, YOUNG_COINS_SHARE_DIVISOR,
    };
    use crate::logging::LogLevel;
    use crate::state::cache_calls_for_write;

    fn scratch_directory(name: &str) -> PathBuf {
        let directory = crate::test_folders::own_folder()
            .join(format!("node-paged-{}-{name}", std::process::id()));
        std::fs::remove_dir_all(&directory).ok();
        directory
    }

    fn tip(height: u32) -> ChainTip {
        let mut hash_bytes = [0_u8; 32];
        hash_bytes[..4].copy_from_slice(&height.to_le_bytes());
        ChainTip {
            height,
            block_hash: BlockHash::from_hash(Hash256::from_bytes(hash_bytes)),
        }
    }

    fn outpoint(seed: u8, output_index: u32) -> OutPoint {
        OutPoint {
            txid: [seed; 32],
            output_index,
        }
    }

    fn coin(height: u32, amount_sats: u64) -> Coin {
        Coin {
            height,
            is_coinbase: false,
            amount_sats,
            script_pubkey: vec![0x51].into(),
        }
    }

    /// A block of one transaction spending `spent` and creating `created`.
    fn block(spent: &[OutPoint], created: &[(OutPoint, Coin)]) -> BlockChanges {
        let creations = created
            .iter()
            .map(|(outpoint, coin)| CoinCreation {
                outpoint: *outpoint,
                coin: coin.clone(),
                rule: CreationRule::MustBeNew,
            })
            .collect();
        BlockChanges {
            transactions: vec![TransactionChanges {
                spent: spent.to_vec(),
                created: creations,
            }],
        }
    }

    /// Every coin the engine holds, once the state is written, in key order.
    fn written_coins(state: &PagedUtxoState) -> Vec<(OutPoint, Coin)> {
        let mut coins = Vec::new();
        state
            .engine()
            .for_each_coin_in_key_order(|outpoint, coin| {
                coins.push((*outpoint, coin.clone()));
                Ok(())
            })
            .unwrap();
        coins
    }

    fn sorted_coins_of(set: &PreparedSet) -> Vec<(OutPoint, Coin)> {
        let mut coins: Vec<(OutPoint, Coin)> = set
            .coins()
            .map(|(outpoint, coin)| (*outpoint, coin.clone()))
            .collect();
        coins.sort_by_key(|(outpoint, _)| *outpoint);
        coins
    }

    #[test]
    fn passing_blocks_written_then_reopened_are_read_from_the_engine() {
        let directory = scratch_directory("written-reopened");
        let mut state = PagedUtxoState::create_empty(&directory, tip(0)).unwrap();
        state
            .apply_block(&block(&[], &[(outpoint(1, 0), coin(1, 50))]))
            .unwrap();
        state
            .apply_block(&block(&[outpoint(1, 0)], &[(outpoint(2, 0), coin(2, 49))]))
            .unwrap();
        state.write_at(tip(2)).unwrap();
        drop(state);

        let reopened = PagedUtxoState::open(&directory).unwrap().unwrap();

        assert_eq!(reopened.written_tip(), tip(2));
        assert_eq!(reopened.coin(&outpoint(2, 0)), Ok(Some(coin(2, 49))));
        assert_eq!(reopened.coin(&outpoint(1, 0)), Ok(None));
        assert_eq!(reopened.coin_count(), 1);
    }

    /// A coin spent in a later block after a write is brought from the engine.
    #[test]
    fn breaking_a_coin_in_neither_the_memory_nor_the_engine_is_missing() {
        let directory = scratch_directory("missing");
        let mut state = PagedUtxoState::create_empty(&directory, tip(0)).unwrap();
        state
            .apply_block(&block(&[], &[(outpoint(1, 0), coin(1, 50))]))
            .unwrap();
        state.write_at(tip(1)).unwrap();

        let refused = state.apply_block(&block(&[outpoint(9, 0)], &[]));

        assert!(matches!(refused, Err(ApplyError::MissingCoin { .. })));
        assert_eq!(state.coin(&outpoint(1, 0)), Ok(Some(coin(1, 50))));
        assert_eq!(state.coin_count(), 1);
    }

    /// A coin spent by a written block is gone from the engine: a later block that spends it again
    /// is refused as spending a missing coin, the state unchanged.
    #[test]
    fn breaking_a_spend_of_a_coin_spent_before_a_write_is_a_missing_coin() {
        let directory = scratch_directory("spent-before-write");
        let mut state = PagedUtxoState::create_empty(&directory, tip(0)).unwrap();
        state
            .apply_block(&block(&[], &[(outpoint(1, 0), coin(1, 50))]))
            .unwrap();
        state.write_at(tip(1)).unwrap();
        state
            .apply_block(&block(&[outpoint(1, 0)], &[(outpoint(2, 0), coin(2, 49))]))
            .unwrap();
        state.write_at(tip(2)).unwrap();

        let refused = state.apply_block(&block(&[outpoint(1, 0)], &[]));

        assert!(
            matches!(refused, Err(ApplyError::MissingCoin { outpoint: missing, .. }) if missing == outpoint(1, 0)),
            "{refused:?}"
        );
        assert_eq!(state.coin(&outpoint(2, 0)), Ok(Some(coin(2, 49))));
        assert_eq!(state.coin_count(), 1);
    }

    /// A block of one transaction creating `outpoint` under `rule`, at the coin's height.
    fn block_creating_under(outpoint: OutPoint, coin: Coin, rule: CreationRule) -> BlockChanges {
        BlockChanges {
            transactions: vec![TransactionChanges {
                spent: Vec::new(),
                created: vec![CoinCreation {
                    outpoint,
                    coin,
                    rule,
                }],
            }],
        }
    }

    /// The BIP30 repeats (mainnet 91,842 and 91,880).
    #[test]
    fn passing_a_replacing_creation_over_an_engine_coin_merges_and_keeps_the_newer_coin() {
        let directory = scratch_directory("bip30-repeat");
        let mut state = PagedUtxoState::create_empty(&directory, tip(0)).unwrap();
        state
            .apply_block(&block(&[], &[(outpoint(9, 0), coin(1, 50))]))
            .unwrap();
        state.write_at(tip(1)).unwrap();
        let repeat = block_creating_under(
            outpoint(9, 0),
            coin(2, 50),
            CreationRule::MayReplaceExisting,
        );

        state.apply_block(&repeat).unwrap();
        state.write_at(tip(2)).unwrap();
        drop(state);
        let (mut engine, _) = PageStore::open(&directory, node_engine_options()).unwrap();
        let merged = engine.wait_for_maintenance();
        let reopened = PagedUtxoState::over(engine);

        assert_eq!(merged, Ok(()));
        assert_eq!(reopened.coin(&outpoint(9, 0)), Ok(Some(coin(2, 50))));
        assert_eq!(reopened.coin_count(), 1);
    }

    /// Where BIP30 applies, the engine is asked too.
    #[test]
    fn breaking_a_new_coin_over_an_engine_coin_is_a_duplicate_where_bip30_applies() {
        let directory = scratch_directory("bip30-duplicate");
        let mut state = PagedUtxoState::create_empty(&directory, tip(0)).unwrap();
        state
            .apply_block(&block(&[], &[(outpoint(9, 0), coin(1, 50))]))
            .unwrap();
        state.write_at(tip(1)).unwrap();
        let duplicate = block_creating_under(outpoint(9, 0), coin(2, 60), CreationRule::MustBeNew);

        let refused = state.apply_block(&duplicate);

        assert_eq!(
            refused,
            Err(ApplyError::DuplicateCoin {
                outpoint: outpoint(9, 0),
                transaction_position: 0,
            })
        );
        assert_eq!(state.coin(&outpoint(9, 0)), Ok(Some(coin(1, 50))));
        assert_eq!(state.coin_count(), 1);
    }

    /// On the mainnet, the node looks no coin up between BIP34's height and 1,983,702: BIP34 makes
    /// a duplicate impossible there.
    #[test]
    fn neutral_on_the_mainnet_the_engine_is_asked_only_where_bip30_applies() {
        let directory = scratch_directory("bip30-mainnet-range");
        let mut state = PagedUtxoState::create_empty(&directory, tip(0))
            .unwrap()
            .with_duplicate_checks(DuplicateChecks::of_chain(ChainName::Mainnet));
        state
            .apply_block(&block(&[], &[(outpoint(9, 0), coin(1, 50))]))
            .unwrap();
        state.write_at(tip(1)).unwrap();
        let at_height = |height: u32| {
            block_creating_under(outpoint(9, 0), coin(height, 60), CreationRule::MustBeNew)
        };

        let between = state.apply_block(&at_height(300_000));
        drop(state);
        let mut reopened = PagedUtxoState::open(&directory)
            .unwrap()
            .unwrap()
            .with_duplicate_checks(DuplicateChecks::of_chain(ChainName::Mainnet));
        let below_bip34 = reopened.apply_block(&at_height(100_000));
        let from_the_limit = reopened.apply_block(&at_height(1_983_702));

        assert!(matches!(below_bip34, Err(ApplyError::DuplicateCoin { .. })));
        assert!(matches!(
            from_the_limit,
            Err(ApplyError::DuplicateCoin { .. })
        ));
        assert!(between.is_ok(), "{between:?}");
    }

    /// Bytes: a txid or a block hash.
    fn bytes_from_display_hex(display_hex: &str) -> [u8; 32] {
        let mut bytes = [0_u8; 32];
        for (position, byte) in bytes.iter_mut().rev().enumerate() {
            let pair = &display_hex[position * 2..position * 2 + 2];
            *byte = u8::from_str_radix(pair, 16).unwrap();
        }
        bytes
    }

    /// The two BIP30 repeats: the coinbase of 91,842 repeats the txid of 91,812's, the coinbase of
    /// 91,880 that of 91,722's.
    #[test]
    fn derived_the_two_bip30_repeats_go_through_the_disk_state() {
        let repeats = [
            (
                91_842,
                "00000000000a4d0a398161ffc163c503763b1f4360639393e0e4c8e300e0caec",
                91_812,
                "d5d27987d2a3dfc724e359870c6644b40e497bdc0589a033220fe15429d88599",
            ),
            (
                91_880,
                "00000000000743f190a18c5577a3c2d2a1f610ae9601ac046a38084ccb7cd721",
                91_722,
                "e3bf3d07d4b0375638d5f1db5255fe07ba2c4cb067cd81b84ee974b6585fb468",
            ),
        ];
        for (repeat_height, repeat_hash, first_height, txid) in repeats {
            let directory = scratch_directory(&format!("bip30-repeat-{repeat_height}"));
            let mut state = PagedUtxoState::create_empty(&directory, tip(0))
                .unwrap()
                .with_duplicate_checks(DuplicateChecks::of_chain(ChainName::Mainnet));
            let coinbase_outpoint = OutPoint {
                txid: bytes_from_display_hex(txid),
                output_index: 0,
            };
            let first_coin = Coin {
                is_coinbase: true,
                ..coin(first_height, 5_000_000_000)
            };
            let repeat_coin = Coin {
                is_coinbase: true,
                ..coin(repeat_height, 5_000_000_000)
            };
            let place = BlockPlace {
                network: Network::Mainnet,
                height: repeat_height,
                header_check: HeaderCheck::AlreadyValidated,
            };
            let repeat_block_hash =
                BlockHash::from_hash(Hash256::from_bytes(bytes_from_display_hex(repeat_hash)));
            let rule = coinbase_creation_rule(place, &repeat_block_hash);

            state
                .apply_block(&block(&[], &[(coinbase_outpoint, first_coin)]))
                .unwrap();
            state.write_at(tip(first_height)).unwrap();
            state
                .apply_block(&block_creating_under(
                    coinbase_outpoint,
                    repeat_coin.clone(),
                    rule,
                ))
                .unwrap();
            state.write_at(tip(repeat_height)).unwrap();
            drop(state);
            let (mut engine, _) = PageStore::open(&directory, node_engine_options()).unwrap();
            let merged = engine.wait_for_maintenance();
            let reopened = PagedUtxoState::over(engine);

            assert_eq!(rule, CreationRule::MayReplaceExisting, "{repeat_height}");
            assert_eq!(merged, Ok(()), "{repeat_height}");
            assert_eq!(reopened.coin(&coinbase_outpoint), Ok(Some(repeat_coin)));
            assert_eq!(reopened.coin_count(), 1, "{repeat_height}");
        }
    }

    #[test]
    fn breaking_a_directory_of_other_files_is_no_engine() {
        let directory = scratch_directory("other-files");
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join("notes.txt"), b"not an engine").unwrap();

        let refused = PagedUtxoState::open(&directory);

        assert!(matches!(refused, Err(PagedStateError::NotAnEngine { .. })));
    }

    /// A directory copied while its node ran may miss a file: the node names it, and says what to do.
    #[test]
    fn breaking_coins_without_one_of_their_files_say_what_to_do() {
        let directory = scratch_directory("without-a-journal");
        let mut state = PagedUtxoState::create_empty(&directory, tip(0)).unwrap();
        state
            .apply_block(&block(&[], &[(outpoint(1, 0), coin(1, 50))]))
            .unwrap();
        state.write_at(tip(1)).unwrap();
        drop(state);
        let files = std::fs::read_dir(&directory).unwrap();
        let journals: Vec<PathBuf> = files
            .map(|entry| entry.unwrap().path())
            .filter(|path| {
                path.extension()
                    .is_some_and(|extension| extension == "journal")
            })
            .collect();
        // One that the coins need no more may still be there: all go, the one they need among them.
        for journal in &journals {
            std::fs::remove_file(journal).unwrap();
        }

        let refused = PagedUtxoState::open(&directory).unwrap_err().to_string();

        let is_named = journals.iter().any(|journal| {
            refused.starts_with(&format!("engine: opening journal {}: ", journal.display()))
        });
        let advice = format!(
            ".\nThe coins in {} are not whole: they were copied while their node ran, or the disk lost some.\nIf they are a copy, stop that node and copy its directory again. Otherwise remove the folders blocks and chainstate, leave the wallets, and start again: the node downloads and validates the chain anew.",
            directory.display()
        );
        assert!(is_named, "{refused}");
        assert!(refused.ends_with(&advice), "{refused}");
    }

    /// The coins of the history have a folder of their own, to remove with the others.
    #[test]
    fn derived_the_coins_of_the_history_name_their_folder_too() {
        let refused = PagedStateError::NotWhole {
            detail: "opening journal 7.journal: not found".to_owned(),
            directory: PathBuf::from("data/background/chainstate"),
        };

        let folders = "remove the folders blocks, chainstate and background, leave the wallets";
        assert!(refused.to_string().contains(folders), "{refused}");
    }

    /// The coins have a disk of their own, just made: the tools of Linux put this folder on each one.
    #[test]
    fn passing_the_coins_are_made_on_a_new_disk() {
        let directory = scratch_directory("new-disk");
        std::fs::create_dir_all(directory.join("lost+found")).unwrap();

        assert!(PagedUtxoState::open(&directory).unwrap().is_none());
        PagedUtxoState::create_empty(&directory, tip(0)).unwrap();

        let opened = PagedUtxoState::open(&directory).unwrap();
        assert!(opened.is_some());
    }

    /// Coins that another node has open are whole: nobody is told to remove them.
    #[test]
    fn neutral_coins_that_are_open_elsewhere_are_not_said_damaged() {
        let directory = scratch_directory("open-elsewhere");
        let _open = PagedUtxoState::create_empty(&directory, tip(0)).unwrap();

        let refused = PagedUtxoState::open(&directory).unwrap_err();

        assert!(matches!(refused, PagedStateError::Engine(_)), "{refused}");
    }

    /// Reading coins and writing without a change leave the coins as they were; an absent directory
    /// holds no state.
    #[test]
    fn neutral_reads_and_empty_writes_change_no_coin() {
        let directory = scratch_directory("neutral");
        assert!(PagedUtxoState::open(&directory).unwrap().is_none());
        let mut state = PagedUtxoState::create_empty(&directory, tip(0)).unwrap();
        state
            .apply_block(&block(&[], &[(outpoint(1, 0), coin(1, 50))]))
            .unwrap();
        state.write_at(tip(1)).unwrap();
        let before = written_coins(&state);

        state.coin(&outpoint(1, 0)).unwrap();
        state.coin(&outpoint(7, 3)).unwrap();
        state.write_at(tip(1)).unwrap();

        assert_eq!(written_coins(&state), before);
        assert!(!state.has_unwritten_changes());
    }

    /// A block connected and written, then undone after a reopening with its spent coins, leaves
    /// the set it found: the undo brings its created coins back from the engine.
    #[test]
    fn inverse_a_block_undone_across_a_write_restores_the_set() {
        let directory = scratch_directory("undo-across-write");
        let mut state = PagedUtxoState::create_empty(&directory, tip(0)).unwrap();
        state
            .apply_block(&block(&[], &[(outpoint(1, 0), coin(1, 50))]))
            .unwrap();
        state.write_at(tip(1)).unwrap();
        let before = written_coins(&state);
        let second = block(&[outpoint(1, 0)], &[(outpoint(2, 0), coin(2, 49))]);
        let spent = state.apply_block(&second).unwrap();
        state.write_at(tip(2)).unwrap();
        drop(state);

        let mut reopened = PagedUtxoState::open(&directory).unwrap().unwrap();
        reopened.undo_block(&second, &spent).unwrap();
        reopened.write_at(tip(1)).unwrap();

        assert_eq!(written_coins(&reopened), before);
    }

    /// A block connected, written at a checkpoint that keeps its coins, then undone in the same
    /// process (a reorganisation).
    #[test]
    fn inverse_a_block_undone_after_a_checkpoint_forgets_its_kept_coins() {
        let spent_by_block = outpoint(1, 0);
        let mut state = state_with_one_write(
            "undo-kept",
            CacheAfterWrite::Kept,
            spent_by_block,
            outpoint(2, 0),
        );
        let before = written_coins(&state);
        let height = BIP34_ERA_HEIGHT + 2;
        let created_by_block = outpoint(3, 0);
        let connected = block(&[spent_by_block], &[(created_by_block, coin(height, 49))]);
        let spent = state.apply_block(&connected).unwrap();
        state
            .write_with(tip(height), CacheAfterWrite::Kept)
            .unwrap();

        state.undo_block(&connected, &spent).unwrap();
        let created_after_undo = state.coin(&created_by_block);
        let spent_after_undo = state.coin(&spent_by_block);
        state
            .write_with(tip(BIP34_ERA_HEIGHT + 1), CacheAfterWrite::Kept)
            .unwrap();

        assert_eq!(created_after_undo, Ok(None));
        assert_eq!(spent_after_undo, Ok(Some(coin(BIP34_ERA_HEIGHT + 1, 50))));
        assert_eq!(state.coin(&created_by_block), Ok(None));
        assert_eq!(written_coins(&state), before);
    }

    /// After that undo, a block spending the undone block's coin is refused as spending a missing
    /// coin, before the next write and after it.
    #[test]
    fn breaking_a_coin_of_an_undone_block_kept_before_is_missing() {
        let spent_by_block = outpoint(1, 0);
        let mut state = state_with_one_write(
            "undo-kept-spend",
            CacheAfterWrite::Kept,
            spent_by_block,
            outpoint(2, 0),
        );
        let height = BIP34_ERA_HEIGHT + 2;
        let created_by_block = outpoint(3, 0);
        let connected = block(&[spent_by_block], &[(created_by_block, coin(height, 49))]);
        let spent = state.apply_block(&connected).unwrap();
        state
            .write_with(tip(height), CacheAfterWrite::Kept)
            .unwrap();
        state.undo_block(&connected, &spent).unwrap();
        let spending = block(&[created_by_block], &[(outpoint(4, 0), coin(height, 48))]);

        let before_write = state.apply_block(&spending);
        state
            .write_with(tip(BIP34_ERA_HEIGHT + 1), CacheAfterWrite::Kept)
            .unwrap();
        let after_write = state.apply_block(&spending);

        assert!(matches!(before_write, Err(ApplyError::MissingCoin { .. })));
        assert!(matches!(after_write, Err(ApplyError::MissingCoin { .. })));
    }

    /// The state on disk holds what the `validation` crate's set in memory holds after the same
    /// blocks, whatever the blocks between two writes.
    #[test]
    fn derived_the_state_on_disk_holds_the_coins_of_the_set_in_memory() {
        let directory = scratch_directory("differential");
        let mut state = PagedUtxoState::create_empty(&directory, tip(0)).unwrap();
        let mut reference = PreparedSet::new();
        let mut unspent: Vec<OutPoint> = Vec::new();
        for height in 1..=40_u32 {
            let seed = u8::try_from(height).unwrap();
            let spent: Vec<OutPoint> = unspent.drain(..unspent.len().min(2)).collect();
            let created = [
                (outpoint(seed, 0), coin(height, 1_000)),
                (outpoint(seed, 1), coin(height, 2_000)),
                (outpoint(seed, 2), coin(height, 3_000)),
            ];
            unspent.extend(
                created
                    .iter()
                    .map(|(created_outpoint, _)| *created_outpoint),
            );
            let changes = block(&spent, &created);
            let spent_by_state = state.apply_block(&changes).unwrap();
            let spent_by_reference = reference.apply_block(&changes).unwrap();
            assert_eq!(spent_by_state, spent_by_reference, "height {height}");
            if height % 7 == 0 {
                state.write_at(tip(height)).unwrap();
            }
        }
        state.write_at(tip(40)).unwrap();

        assert_eq!(written_coins(&state), sorted_coins_of(&reference));
        assert_eq!(state.coin_count(), reference.coin_count());
    }

    /// A script that no file of the state may hold as it is: any bytes a transaction chooses, here
    /// a plain marker.
    const MARKED_SCRIPT: &[u8] = b"bitcoin-2050 marked script, never written in clear";
    /// The file of the key the engine's files are obfuscated by (`utxo-store`, `obfuscation.rs`).
    const OBFUSCATION_KEY_FILE_NAME: &str = "OBFUSCATION";

    /// Whether `bytes` hold `needle` anywhere.
    fn holds(bytes: &[u8], needle: &[u8]) -> bool {
        bytes.windows(needle.len()).any(|window| window == needle)
    }

    /// `bytes`, a whole file, combined by exclusive or with `key` from its first byte.
    fn read_back_with(key: &[u8], bytes: &[u8]) -> Vec<u8> {
        let mut clear = bytes.to_vec();
        for (position, byte) in clear.iter_mut().enumerate() {
            *byte ^= key[position % key.len()];
        }
        clear
    }

    /// The bytes of each file of `directory`.
    fn file_contents(directory: &Path) -> Vec<Vec<u8>> {
        std::fs::read_dir(directory)
            .unwrap()
            .map(|entry| std::fs::read(entry.unwrap().path()).unwrap())
            .collect()
    }

    /// A state an engine wrote in clear, before keys existed: it opens, stays in clear, and the
    /// node warns at its opening, naming the way out.
    #[test]
    fn breaking_a_state_written_in_clear_opens_with_a_warning() {
        let directory = scratch_directory("written-in-clear");
        let empty_table = ScriptCensus::default().into_ranking().into_table().unwrap();
        let clear_options = PageStoreOptions {
            file_obfuscation: FileObfuscation::Clear,
            ..node_engine_options()
        };
        let load =
            BulkLoad::create(&directory, empty_table, tag_of(tip(0)), clear_options).unwrap();
        drop(load.finish().unwrap());

        let reopened = PagedUtxoState::open(&directory).unwrap().unwrap();
        let (level, notice) = obfuscation_notice(&directory, reopened.engine().is_obfuscated());

        assert!(!reopened.engine().is_obfuscated());
        assert_eq!(level, LogLevel::Warning);
        assert_eq!(
            notice,
            format!(
                "The UTXO state in {} has no obfuscation key (it was created before keys \
                 existed): its files hold scripts in clear, which antivirus software may take \
                 for viruses and quarantine. Rebuild the state (from a snapshot, or with \
                 -reindex-chainstate) to mask its files.",
                directory.display()
            )
        );
    }

    /// A state the node created is masked, and its opening says so.
    #[test]
    fn neutral_a_masked_state_opens_with_an_info_line() {
        let directory = scratch_directory("masked-notice");
        drop(PagedUtxoState::create_empty(&directory, tip(0)).unwrap());

        let reopened = PagedUtxoState::open(&directory).unwrap().unwrap();
        let (level, notice) = obfuscation_notice(&directory, reopened.engine().is_obfuscated());

        assert!(reopened.engine().is_obfuscated());
        assert_eq!(level, LogLevel::Info);
        assert_eq!(
            notice,
            format!("Using obfuscation key for {}", directory.display())
        );
    }

    /// The node's engine obfuscates its files with a key of its own.
    #[test]
    fn derived_the_state_on_disk_holds_no_script_in_clear() {
        let directory = scratch_directory("no-script-in-clear");
        let mut state = PagedUtxoState::create_empty(&directory, tip(0)).unwrap();
        let marked_coin = Coin {
            script_pubkey: MARKED_SCRIPT.to_vec().into(),
            ..coin(1, 1_000)
        };
        state
            .apply_block(&block(&[], &[(outpoint(1, 0), marked_coin)]))
            .unwrap();
        state.write_at(tip(1)).unwrap();
        // Closed, the engine's maintenance thread has finished deleting the files its write made
        // obsolete (it runs beside the writes, `engine/maintenance.rs`).
        drop(state);

        let key = std::fs::read(directory.join(OBFUSCATION_KEY_FILE_NAME)).unwrap();
        let contents = file_contents(&directory);
        let read_back: Vec<Vec<u8>> = contents
            .iter()
            .map(|bytes| read_back_with(&key, bytes))
            .collect();

        assert!(contents.iter().all(|bytes| !holds(bytes, MARKED_SCRIPT)));
        assert!(read_back.iter().any(|bytes| holds(bytes, MARKED_SCRIPT)));
    }

    /// `blocks` blocks of `coins_per_block` new coins each, from height 1, each written.
    fn write_blocks(state: &mut PagedUtxoState, blocks: u32, coins_per_block: u32) {
        for height in 1..=blocks {
            let seed = u8::try_from(height).unwrap();
            let mut created = Vec::new();
            for output_index in 0..coins_per_block {
                created.push((outpoint(seed, output_index), coin(height, 1_000)));
            }
            state.apply_block(&block(&[], &created)).unwrap();
            state.write_at(tip(height)).unwrap();
        }
    }

    /// A write is done once the engine names its run with the tip: the engine stands on it, holds
    /// every coin, keeps nothing in a young zone, and the coins cache starts empty again.
    #[test]
    fn passing_a_write_names_its_run_with_the_tip_and_empties_the_cache() {
        let directory = scratch_directory("write-as-run");
        let mut state = PagedUtxoState::create_empty(&directory, tip(0)).unwrap();

        write_blocks(&mut state, 5, 400);

        let layers = state.engine().layer_counts();
        assert_eq!(state.written_tip(), tip(5));
        assert_eq!(state.coin_count(), 2_000);
        assert_eq!((layers.young_coins, layers.tombstones), (0, 0));
        assert_eq!(state.cache_usage().total_bytes(), 0);
        assert_eq!(state.engine().statistics().flushes_installed, 5);
    }

    /// The coins cache counts the coins since the last write only: a write takes them whole into
    /// its run.
    #[test]
    fn breaking_a_bound_below_one_write_does_not_write_after_every_batch() {
        let directory = scratch_directory("bound-below-one-write");
        let mut state = PagedUtxoState::create_empty(&directory, tip(0)).unwrap();
        write_blocks(&mut state, 4, 400);
        let mut created = Vec::new();
        for output_index in 0..400 {
            created.push((outpoint(5, output_index), coin(5, 1_000)));
        }
        state.apply_block(&block(&[], &created)).unwrap();
        let one_write_bytes = state.cache_usage().total_bytes();
        let mut watch = CacheWatch::new(CoinsCacheBudget::of_bytes(one_write_bytes / 2));

        state.write_at(tip(5)).unwrap();
        let usage_after_write = state.cache_usage();
        watch.record_write(WriteCause::CacheBound, usage_after_write);
        state
            .apply_block(&block(&[], &[(outpoint(60, 0), coin(6, 1_000))]))
            .unwrap();

        assert_eq!(usage_after_write.total_bytes(), 0);
        assert!(!watch.calls_for_write(state.cache_usage()));
    }

    /// The bound is below what the engine alone keeps: a node that waits for the next block is not to write the same state again and again.
    #[test]
    fn breaking_a_bound_with_no_room_calls_for_one_write_after_a_block_and_for_none_after_it() {
        let directory = scratch_directory("bound-with-no-room");
        let mut state = PagedUtxoState::create_empty(&directory, tip(0)).unwrap();
        let mut watch = CacheWatch::new(CoinsCacheBudget::of_bytes(1));
        state
            .apply_block(&block(&[], &[(outpoint(1, 0), coin(1, 1_000))]))
            .unwrap();
        let is_called_for_after_the_block = cache_calls_for_write(&state, &mut watch);

        state.write_at(tip(1)).unwrap();
        watch.record_write(WriteCause::CacheBound, state.cache_usage());

        assert!(is_called_for_after_the_block);
        assert!(!cache_calls_for_write(&state, &mut watch));
    }

    /// The bytes of the runs the engine wrote for a state that wrote `coins` at height 1, with or
    /// without a coin created and spent before that write.
    fn run_bytes_of_one_write(name: &str, with_fresh_coin: bool) -> u64 {
        let directory = scratch_directory(name);
        let mut state = PagedUtxoState::create_empty(&directory, tip(0)).unwrap();
        let mut created = Vec::new();
        for output_index in 0..300 {
            created.push((outpoint(3, output_index), coin(1, 1_000)));
        }
        state.apply_block(&block(&[], &created)).unwrap();
        if with_fresh_coin {
            state
                .apply_block(&block(&[], &[(outpoint(90, 0), coin(1, 7))]))
                .unwrap();
            state.apply_block(&block(&[outpoint(90, 0)], &[])).unwrap();
        }
        state.write_at(tip(1)).unwrap();
        state.engine().statistics().run_written_bytes
    }

    /// `FRESH` semantics: a coin created and spent between two writes is written nowhere, and costs
    /// no byte on the disk.
    #[test]
    fn derived_a_coin_created_and_spent_between_writes_costs_no_byte_on_disk() {
        let without = run_bytes_of_one_write("fresh-without", false);
        let with_fresh_coin = run_bytes_of_one_write("fresh-with", true);

        assert!(without > 0);
        assert_eq!(with_fresh_coin, without);
    }

    /// A height where the mainnet checks no duplicate in the engine (BIP34 buried, below
    /// 1,983,702): the lookups the tests count are the spends' alone.
    const BIP34_ERA_HEIGHT: u32 = 300_000;

    /// A state on the mainnet's duplicate checks, its first coins created at `BIP34_ERA_HEIGHT + 1`
    /// and written with `cache`: `kept` created there and `other` too.
    fn state_with_one_write(
        name: &str,
        cache: CacheAfterWrite,
        kept: OutPoint,
        other: OutPoint,
    ) -> PagedUtxoState {
        let directory = scratch_directory(name);
        let mut state = PagedUtxoState::create_empty(&directory, tip(0))
            .unwrap()
            .with_duplicate_checks(DuplicateChecks::of_chain(ChainName::Mainnet));
        let height = BIP34_ERA_HEIGHT + 1;
        state
            .apply_block(&block(
                &[],
                &[(kept, coin(height, 50)), (other, coin(height, 40))],
            ))
            .unwrap();
        state.write_with(tip(height), cache).unwrap();
        state
    }

    /// `Sync`, its periodic write: a coin created before a checkpoint and spent after it comes from
    /// the memory, with no page read.
    #[test]
    fn passing_a_coin_written_by_a_checkpoint_and_spent_after_it_is_read_from_memory() {
        let kept = outpoint(1, 0);
        let mut state =
            state_with_one_write("sync-keeps", CacheAfterWrite::Kept, kept, outpoint(2, 0));
        let lookups_before = state.engine_report().read.lookup_bytes;

        let spending_height = BIP34_ERA_HEIGHT + 2;
        state
            .apply_block(&block(
                &[kept],
                &[(outpoint(3, 0), coin(spending_height, 49))],
            ))
            .unwrap();

        let report = state.engine_report();
        assert_eq!(report.spend_sources.spends, 1);
        assert_eq!(report.spend_sources.read_from_engine(), 0);
        assert_eq!(report.read.lookup_bytes, lookups_before);
    }

    /// The other write, `Flush`, on the cache's bound: the cache empties, and the same spend reads
    /// the coin's page.
    #[test]
    fn inverse_after_a_write_on_the_bound_the_same_spend_reads_its_page() {
        let kept = outpoint(1, 0);
        let mut state = state_with_one_write(
            "flush-empties",
            CacheAfterWrite::Emptied,
            kept,
            outpoint(2, 0),
        );
        let lookups_before = state.engine_report().read.lookup_bytes;

        let spending_height = BIP34_ERA_HEIGHT + 2;
        state
            .apply_block(&block(
                &[kept],
                &[(outpoint(3, 0), coin(spending_height, 49))],
            ))
            .unwrap();

        let report = state.engine_report();
        assert_eq!(report.spend_sources.read_within_250_blocks, 1);
        assert!(report.read.lookup_bytes > lookups_before);
    }

    /// A kept coin spent once is gone: a second spend, before the next write or after it, is
    /// refused as a missing coin, the exact refusal of the `utxo-store` crate's contract.
    #[test]
    fn breaking_a_kept_coin_spent_twice_is_a_missing_coin_before_and_after_a_write() {
        let kept = outpoint(1, 0);
        let mut state = state_with_one_write(
            "sync-double-spend",
            CacheAfterWrite::Kept,
            kept,
            outpoint(2, 0),
        );
        let height = BIP34_ERA_HEIGHT + 2;
        state
            .apply_block(&block(&[kept], &[(outpoint(3, 0), coin(height, 49))]))
            .unwrap();

        let before_write = state.apply_block(&block(&[kept], &[]));
        state
            .write_with(tip(height), CacheAfterWrite::Kept)
            .unwrap();
        let after_write = state.apply_block(&block(&[kept], &[]));

        assert!(matches!(before_write, Err(ApplyError::MissingCoin { .. })));
        assert!(matches!(after_write, Err(ApplyError::MissingCoin { .. })));
        assert_eq!(state.coin(&kept), Ok(None));
    }

    /// A coin that the engine still holds, spent since the last write: every later spend is refused, right
    /// after, while the write that takes it out of the engine goes on, and once it is done.
    #[test]
    fn breaking_a_coin_of_the_engine_is_spent_once_whatever_the_write_does() {
        let of_the_engine = outpoint(1, 0);
        let mut state = state_with_one_write(
            "engine-double-spend",
            CacheAfterWrite::Emptied,
            of_the_engine,
            outpoint(2, 0),
        );
        let height = BIP34_ERA_HEIGHT + 2;
        let created = outpoint(3, 0);
        state
            .apply_block(&block(&[of_the_engine], &[(created, coin(height, 49))]))
            .unwrap();
        let spent_again = block(&[of_the_engine], &[]);

        let right_after = state.apply_block(&spent_again);
        let _named = state
            .start_write(tip(height), CacheAfterWrite::Emptied, None)
            .unwrap();
        let during_the_write = state.apply_block(&spent_again);
        // The coin that the write creates is spent once too.
        state.apply_block(&block(&[created], &[])).unwrap();
        let created_spent_again = state.apply_block(&block(&[created], &[]));
        state.finish_write().unwrap();
        let once_written = state.apply_block(&spent_again);

        for refused in [
            right_after,
            during_the_write,
            created_spent_again,
            once_written,
        ] {
            assert!(
                matches!(refused, Err(ApplyError::MissingCoin { .. })),
                "{refused:?}"
            );
        }
        assert_eq!(state.coin(&of_the_engine), Ok(None));
        assert_eq!(state.coin(&created), Ok(None));
        assert_eq!(state.coin_count(), 1);
    }

    /// The engine still holds the coin while the write that takes it out goes on, and whoever asks for it is told that it is spent.
    #[test]
    fn breaking_a_coin_spent_is_not_told_as_unspent_during_the_write() {
        let of_the_engine = outpoint(1, 0);
        let mut state = state_with_one_write(
            "engine-asked-in-a-write",
            CacheAfterWrite::Emptied,
            of_the_engine,
            outpoint(2, 0),
        );
        let height = BIP34_ERA_HEIGHT + 2;
        state.apply_block(&block(&[of_the_engine], &[])).unwrap();

        let _named = state
            .start_write(tip(height), CacheAfterWrite::Emptied, None)
            .unwrap();
        let told = state.coin(&of_the_engine);
        state.finish_write().unwrap();

        assert_eq!(told, Ok(None));
    }

    /// Where no duplicate is looked for, a transaction undone then confirmed again, higher, still replaces the
    /// coin that the engine holds: the height decides when a coinbase may be spent.
    #[test]
    fn inverse_a_coin_undone_then_created_again_has_its_new_height_where_nothing_is_checked() {
        let directory = scratch_directory("confirmed-again-unchecked");
        let mut state = PagedUtxoState::create_empty(&directory, tip(0))
            .unwrap()
            .with_duplicate_checks(DuplicateChecks::of_chain(ChainName::Mainnet));
        let height = BIP34_ERA_HEIGHT + 1;
        let confirmed_twice = outpoint(1, 0);
        let first = block(&[], &[(confirmed_twice, coin(height, 50))]);
        let spent = state.apply_block(&first).unwrap();
        state
            .write_with(tip(height), CacheAfterWrite::Emptied)
            .unwrap();

        state.undo_block(&first, &spent).unwrap();
        let again = coin(height + 1, 50);
        state
            .apply_block(&block(&[], &[(confirmed_twice, again.clone())]))
            .unwrap();
        state
            .write_with(tip(height + 1), CacheAfterWrite::Emptied)
            .unwrap();

        assert_eq!(state.coin(&confirmed_twice), Ok(Some(again)));
        assert_eq!(state.coin_count(), 1);
    }

    /// The writes that keep the cache and those that empty it leave the same state.
    const SPENDS_BY_SEED: [(u8, u8); 6] =
        [(12, 1), (15, 2), (18, 11), (21, 13), (24, 19), (27, 22)];

    #[test]
    fn neutral_kept_and_emptied_caches_leave_the_same_state() {
        let mut written = Vec::new();
        for (name, cache) in [
            ("same-state-kept", CacheAfterWrite::Kept),
            ("same-state-emptied", CacheAfterWrite::Emptied),
        ] {
            let mut state = state_with_one_write(name, cache, outpoint(1, 0), outpoint(2, 0));
            let mut height = BIP34_ERA_HEIGHT + 1;
            for seed in 10..30_u8 {
                height += 1;
                let spent: Vec<OutPoint> = SPENDS_BY_SEED
                    .iter()
                    .filter(|(spending_seed, _)| *spending_seed == seed)
                    .map(|(_, spent_seed)| outpoint(*spent_seed, 0))
                    .collect();
                let created = [(outpoint(seed, 0), coin(height, u64::from(seed)))];
                state.apply_block(&block(&spent, &created)).unwrap();
                if seed % 4 == 0 {
                    state.write_with(tip(height), cache).unwrap();
                }
            }
            state.write_with(tip(height), cache).unwrap();
            let answers: Vec<_> = (1..30_u8)
                .map(|seed| state.coin(&outpoint(seed, 0)).unwrap())
                .collect();
            written.push((written_coins(&state), state.coin_count(), answers));
        }

        assert_eq!(written[0], written[1]);
    }

    /// The cache counts the coins a checkpoint kept, so that its bound holds them too; a write on
    /// the bound empties it.
    #[test]
    fn derived_the_cache_counts_the_kept_coins_until_a_write_on_the_bound() {
        let mut state = state_with_one_write(
            "sync-usage",
            CacheAfterWrite::Kept,
            outpoint(1, 0),
            outpoint(2, 0),
        );
        let after_checkpoint = state.cache_usage();

        state
            .write_with(tip(BIP34_ERA_HEIGHT + 1), CacheAfterWrite::Emptied)
            .unwrap();
        let after_bound = state.cache_usage();

        assert!(after_checkpoint.kept_bytes > 0);
        assert_eq!(after_checkpoint.since_last_write_bytes, 0);
        assert_eq!(after_bound.total_bytes(), 0);
    }

    /// The spends are counted by where their coin came from: a coin written before is read from the
    /// engine, counted by its age.
    #[test]
    fn derived_spends_read_from_the_engine_are_counted_by_the_age_of_their_coin() {
        let directory = scratch_directory("spend-sources");
        let mut state = PagedUtxoState::create_empty(&directory, tip(0)).unwrap();
        let young_written = outpoint(1, 0);
        let old_written = outpoint(2, 0);
        state
            .apply_block(&block(
                &[],
                &[(young_written, coin(1, 50)), (old_written, coin(1, 50))],
            ))
            .unwrap();
        state.write_at(tip(1)).unwrap();
        let since_the_write = outpoint(3, 0);
        state
            .apply_block(&block(
                &[young_written],
                &[(since_the_write, coin(200, 49))],
            ))
            .unwrap();
        let same_block = outpoint(4, 0);
        let creating = TransactionChanges {
            spent: Vec::new(),
            created: vec![CoinCreation {
                outpoint: same_block,
                coin: coin(5_000, 10),
                rule: CreationRule::MustBeNew,
            }],
        };
        let spending = TransactionChanges {
            spent: vec![same_block, old_written, since_the_write],
            created: Vec::new(),
        };
        state
            .apply_block(&BlockChanges {
                transactions: vec![creating, spending],
            })
            .unwrap();

        let sources = state.engine_report().spend_sources;

        assert_eq!(sources.spends, 3);
        assert_eq!(sources.read_within_250_blocks, 1);
        assert_eq!(sources.read_older, 1);
        assert_eq!(sources.read_within_1_000_blocks, 0);
        assert_eq!(sources.read_within_3_000_blocks, 0);
        assert_eq!(sources.read_at_unknown_age, 0);
        assert_eq!(sources.read_from_engine(), 2);
    }

    /// The other side: a coin spent that the engine holds is written as a deletion, and a coin
    /// brought from the engine and still unspent is not written again.
    #[test]
    fn inverse_a_coin_of_the_engine_spent_since_is_written_as_a_deletion() {
        let directory = scratch_directory("deletion-of-engine-coin");
        let mut state = PagedUtxoState::create_empty(&directory, tip(0)).unwrap();
        write_blocks(&mut state, 1, 300);
        let spent_coin = outpoint(1, 10);
        let unspent_but_read = outpoint(1, 11);

        state.coin(&unspent_but_read).unwrap();
        state.apply_block(&block(&[spent_coin], &[])).unwrap();
        state.write_at(tip(2)).unwrap();

        assert_eq!(state.coin(&spent_coin), Ok(None));
        assert_eq!(state.coin(&unspent_but_read), Ok(Some(coin(1, 1_000))));
        assert_eq!(state.coin_count(), 299);
    }

    /// A state over an engine opened in `directory`, created empty, with `faults`.
    fn state_with_faults(name: &str, faults: FaultPlan) -> (PathBuf, PagedUtxoState) {
        let directory = scratch_directory(name);
        drop(PagedUtxoState::create_empty(&directory, tip(0)).unwrap());
        let options = PageStoreOptions {
            faults,
            ..node_engine_options()
        };
        let (engine, _) = PageStore::open(&directory, options).unwrap();
        (directory, PagedUtxoState::over(engine))
    }

    /// A block creating 2,000 coins, applied and written at height 1.
    fn write_two_thousand_coins(state: &mut PagedUtxoState) {
        let mut created = Vec::new();
        for output_index in 0..2_000 {
            created.push((outpoint(7, output_index), coin(1, 1_000)));
        }
        state.apply_block(&block(&[], &created)).unwrap();
        state.write_at(tip(1)).unwrap();
    }

    /// A failure before the manifest names a write's run (a crash's effect on disk).
    #[test]
    fn inverse_a_run_never_named_leaves_the_last_written_state() {
        let faults = FaultPlan::none();
        let (directory, mut state) = state_with_faults("run-never-named", faults.clone());
        write_two_thousand_coins(&mut state);
        // The engine works on this run by itself afterwards, and names what it did: that manifest is not the one to stop.
        state.engine.wait_for_maintenance().unwrap();
        faults.stop_at_the_next(WriteStep::ManifestWrite);

        state
            .apply_block(&block(&[outpoint(7, 0)], &[(outpoint(8, 0), coin(2, 900))]))
            .unwrap();
        let refused = state.write_at(tip(2));
        drop(state);
        let reopened = PagedUtxoState::open(&directory).unwrap().unwrap();

        assert!(
            matches!(&refused, Err(PagedStateError::Engine(message)) if message.contains("stopped by the test before ManifestWrite")),
            "{refused:?}"
        );
        assert_eq!(reopened.written_tip(), tip(1));
        assert_eq!(reopened.coin_count(), 2_000);
        assert_eq!(reopened.coin(&outpoint(7, 0)), Ok(Some(coin(1, 1_000))));
        assert_eq!(reopened.coin(&outpoint(8, 0)), Ok(None));
    }

    /// The walk of `gettxoutsetinfo` sees what the set in memory holds after the same blocks.
    #[test]
    fn derived_the_coin_walk_between_writes_sees_the_coins_of_the_set_in_memory() {
        let directory = scratch_directory("coin-walk");
        let mut state = PagedUtxoState::create_empty(&directory, tip(0)).unwrap();
        let mut reference = PreparedSet::new();
        let mut unspent: Vec<OutPoint> = Vec::new();
        for height in 1..=12_u32 {
            let seed = u8::try_from(height).unwrap();
            let spent: Vec<OutPoint> = unspent.drain(..unspent.len().min(2)).collect();
            let created = [
                (outpoint(seed, 0), coin(height, 1_000)),
                (outpoint(seed, 1), coin(height, 2_000)),
            ];
            unspent.extend(
                created
                    .iter()
                    .map(|(created_outpoint, _)| *created_outpoint),
            );
            let changes = block(&spent, &created);
            state.apply_block(&changes).unwrap();
            reference.apply_block(&changes).unwrap();
            if height == 5 {
                state.write_at(tip(height)).unwrap();
            }
        }
        let mut walked = Vec::new();
        state
            .for_each_current_coin(&mut |outpoint, coin| walked.push((*outpoint, coin.clone())))
            .unwrap();
        walked.sort_by_key(|(outpoint, _)| *outpoint);

        assert!(state.has_unwritten_changes());
        assert_eq!(walked, sorted_coins_of(&reference));
    }

    /// A walk ends where it is told to, among the engine's coins as among those in memory, and says
    /// that it did not see the last one.
    #[test]
    fn breaking_a_walk_ends_at_the_coin_it_is_told_to() {
        let (state, reference) = state_across_a_write("walk-ended");
        let every_coin = sorted_coins_of(&reference);

        for wanted in 0..=every_coin.len() {
            let mut walked = Vec::new();
            let end = state
                .walk_current_coins(&mut |outpoint, coin| {
                    if walked.len() == wanted {
                        return ControlFlow::Break(());
                    }
                    walked.push((*outpoint, coin.clone()));
                    ControlFlow::Continue(())
                })
                .unwrap();

            assert_eq!(walked, every_coin[..wanted]);
            assert_eq!(end.is_continue(), wanted == every_coin.len());
        }
    }

    /// A state with a write in the middle, then, after the write, an engine coin spent, a block
    /// undone (so an engine coin is back in memory, copied from the engine) and coins created in
    /// memory.
    fn state_across_a_write(name: &str) -> (PagedUtxoState, PreparedSet) {
        let directory = scratch_directory(name);
        let mut state = PagedUtxoState::create_empty(&directory, tip(0)).unwrap();
        let mut reference = PreparedSet::new();
        let before_write = [
            block(
                &[],
                &[(outpoint(9, 0), coin(1, 10)), (outpoint(3, 2), coin(1, 20))],
            ),
            block(
                &[],
                &[(outpoint(5, 1), coin(2, 30)), (outpoint(1, 7), coin(2, 40))],
            ),
        ];
        for changes in &before_write {
            state.apply_block(changes).unwrap();
            reference.apply_block(changes).unwrap();
        }
        state.write_at(tip(2)).unwrap();
        let spending = block(&[outpoint(3, 2)], &[(outpoint(7, 0), coin(3, 19))]);
        state.apply_block(&spending).unwrap();
        reference.apply_block(&spending).unwrap();
        let undone = block(&[outpoint(5, 1)], &[(outpoint(2, 0), coin(4, 29))]);
        let state_spent = state.apply_block(&undone).unwrap();
        state.undo_block(&undone, &state_spent).unwrap();
        let after = block(&[], &[(outpoint(4, 3), coin(4, 50))]);
        state.apply_block(&after).unwrap();
        reference.apply_block(&after).unwrap();
        (state, reference)
    }

    fn walk_of(state: &PagedUtxoState) -> Vec<(OutPoint, Coin)> {
        let mut walked = Vec::new();
        state
            .for_each_current_coin(&mut |outpoint, coin| walked.push((*outpoint, coin.clone())))
            .unwrap();
        walked
    }

    /// `gettxoutsetinfo` hashes the coins as they come.
    #[test]
    fn passing_the_walk_gives_the_current_coins_in_key_order() {
        let (state, reference) = state_across_a_write("key-order-walk");

        assert!(state.has_unwritten_changes());
        assert_eq!(walk_of(&state), sorted_coins_of(&reference));
    }

    /// A coin in memory that the engine also holds, never copied from it, would be given twice: the
    /// walk refuses instead of hashing a wrong set.
    #[test]
    fn breaking_a_coin_both_in_memory_and_in_the_engine_stops_the_walk() {
        let directory = scratch_directory("walk-twice");
        let mut state = PagedUtxoState::create_empty(&directory, tip(0)).unwrap();
        state
            .apply_block(&block(&[], &[(outpoint(6, 0), coin(1, 10))]))
            .unwrap();
        state.write_at(tip(1)).unwrap();
        state
            .memory
            .apply_block(&block(&[], &[(outpoint(6, 0), coin(2, 11))]))
            .unwrap();

        let refused = state.for_each_current_coin(&mut |_, _| {});

        let Err(PagedStateError::Engine(reason)) = refused else {
            panic!("expected the engine's refusal, got {refused:?}");
        };
        assert!(reason.contains("never copied from the engine"), "{reason}");
    }

    #[test]
    fn neutral_walking_the_state_changes_nothing() {
        let (state, _) = state_across_a_write("walk-neutral");
        let count_before = state.coin_count();

        let first_walk = walk_of(&state);
        let second_walk = walk_of(&state);

        assert_eq!(first_walk, second_walk);
        assert_eq!(state.coin_count(), count_before);
        assert!(state.has_unwritten_changes());
    }

    /// The same set, whether its last changes are in memory or written to the engine.
    #[test]
    fn inverse_a_write_leaves_the_walk_unchanged() {
        let (mut state, _) = state_across_a_write("walk-write");
        let before_write = walk_of(&state);

        state.write_at(tip(4)).unwrap();

        assert!(!state.has_unwritten_changes());
        assert_eq!(walk_of(&state), before_write);
    }

    #[test]
    fn derived_the_walk_is_strictly_ascending_and_counts_the_set() {
        let (state, _) = state_across_a_write("walk-ascending");

        let walked = walk_of(&state);

        assert_eq!(walked.len(), state.coin_count());
        for pair in walked.windows(2) {
            let [(earlier, _), (later, _)] = pair else {
                panic!("windows of two");
            };
            assert!(earlier < later, "{earlier:?} before {later:?}");
        }
    }

    fn snapshot_coins(snapshot: &CoinWalkSnapshot) -> Vec<(OutPoint, Coin)> {
        let mut coins = Vec::new();
        snapshot
            .for_each_coin_in_key_order(|outpoint, coin| {
                coins.push((*outpoint, coin.clone()));
                Ok(())
            })
            .unwrap();
        coins
    }

    /// A block of the other branch at `height`: the same height as [`tip`], another hash.
    fn tip_of_the_other_branch(height: u32) -> ChainTip {
        let mut hash_bytes = [0xB0_u8; 32];
        hash_bytes[..4].copy_from_slice(&height.to_le_bytes());
        ChainTip {
            height,
            block_hash: BlockHash::from_hash(Hash256::from_bytes(hash_bytes)),
        }
    }

    /// `gettxoutsetinfo` walks a snapshot while blocks connect.
    #[test]
    fn inverse_a_snapshot_walked_after_a_reorganisation_keeps_its_block_and_its_set() {
        let directory = scratch_directory("snapshot-reorganisation");
        let mut state = PagedUtxoState::create_empty(&directory, tip(0)).unwrap();
        let first = block(
            &[],
            &[(outpoint(1, 0), coin(1, 50)), (outpoint(1, 1), coin(1, 40))],
        );
        state.apply_block(&first).unwrap();
        state.write_at(tip(1)).unwrap();
        let replaced = block(&[outpoint(1, 0)], &[(outpoint(2, 0), coin(2, 49))]);
        let replaced_spent = state.apply_block(&replaced).unwrap();
        state.write_at(tip(2)).unwrap();
        let set_at_snapshot = written_coins(&state);
        let snapshot = state.coin_walk_snapshot().unwrap();

        state.undo_block(&replaced, &replaced_spent).unwrap();
        state.write_at(tip(1)).unwrap();
        let replacing = block(&[outpoint(1, 1)], &[(outpoint(3, 0), coin(2, 39))]);
        state.apply_block(&replacing).unwrap();
        state.write_at(tip_of_the_other_branch(2)).unwrap();
        let next = block(&[outpoint(1, 0)], &[(outpoint(4, 0), coin(3, 48))]);
        state.apply_block(&next).unwrap();
        state.write_at(tip_of_the_other_branch(3)).unwrap();

        assert_ne!(written_coins(&state), set_at_snapshot);
        assert_eq!(snapshot.commit().tag, tag_of(tip(2)));
        assert_eq!(snapshot_coins(&snapshot), set_at_snapshot);
    }

    /// The mempool reads the chain through its `ChainView`: over the state on disk, a coin written
    /// into the engine is found there.
    #[test]
    fn derived_the_mempools_chain_view_reads_the_state_on_disk() {
        use crate::mempool::chain_view::ChainView;

        let directory = scratch_directory("chain-view");
        let mut state = PagedUtxoState::create_empty(&directory, tip(0)).unwrap();
        state
            .apply_block(&block(&[], &[(outpoint(1, 0), coin(1, 50))]))
            .unwrap();
        state.write_at(tip(1)).unwrap();
        let header_chain = bitcoin2050_p2p::header_chain::HeaderChain::new(
            bitcoin2050_p2p::network::Network::Regtest,
        );
        let active = crate::active_chain::ActiveChain::from_header_chain(header_chain, 0);
        let view = crate::mempool_runtime::FollowerChainView {
            set: &state,
            active: &active,
            chain: ChainName::Regtest,
        };
        let spent = bitcoin2050_primitives::OutPoint {
            txid: bitcoin2050_primitives::Txid::from_hash(Hash256::from_bytes([1; 32])),
            output_index: 0,
        };

        let found = view.coin(&spent).unwrap();

        assert_eq!(found.amount_sats, 50);
        assert_eq!(found.height, 1);
    }

    /// Coins of the keep-the-youngest tests: many old ones, a few young ones, so that the young
    /// ones fit in the kept share of the cache and the old ones do not.
    const OLD_COIN_COUNT: u32 = 200;
    const YOUNG_COIN_COUNT: u32 = 50;
    const OLD_HEIGHT: u32 = BIP34_ERA_HEIGHT + 1;
    const YOUNG_HEIGHT: u32 = BIP34_ERA_HEIGHT + 50;

    /// A state holding `OLD_COIN_COUNT` coins created at `OLD_HEIGHT` and `YOUNG_COIN_COUNT` at
    /// `YOUNG_HEIGHT` in its cache, none written yet.
    fn state_with_old_and_young_coins(name: &str) -> PagedUtxoState {
        let directory = scratch_directory(name);
        let mut state = PagedUtxoState::create_empty(&directory, tip(0))
            .unwrap()
            .with_duplicate_checks(DuplicateChecks::of_chain(ChainName::Mainnet));
        let old_coins: Vec<(OutPoint, Coin)> = (0..OLD_COIN_COUNT)
            .map(|index| (outpoint(1, index), coin(OLD_HEIGHT, 1_000)))
            .collect();
        state.apply_block(&block(&[], &old_coins)).unwrap();
        let young_coins: Vec<(OutPoint, Coin)> = (0..YOUNG_COIN_COUNT)
            .map(|index| (outpoint(2, index), coin(YOUNG_HEIGHT, 1_000)))
            .collect();
        state.apply_block(&block(&[], &young_coins)).unwrap();
        state
    }

    /// The coins `state` gives, in key order, with their heights.
    fn current_coins(state: &PagedUtxoState) -> Vec<(OutPoint, u32)> {
        let mut coins = Vec::new();
        state
            .for_each_current_coin(&mut |outpoint, coin| coins.push((*outpoint, coin.height)))
            .unwrap();
        coins
    }

    /// A write on the bound keeps the youngest coins: a young coin spent after it comes from the
    /// memory, with no page read.
    #[test]
    fn passing_a_young_coin_spent_after_a_write_on_the_bound_is_read_from_memory() {
        let mut state = state_with_old_and_young_coins("keeps-young-spend-young");
        state
            .write_with(tip(YOUNG_HEIGHT), CacheAfterWrite::KeptYoungest)
            .unwrap();

        let spending_height = YOUNG_HEIGHT + 1;
        state
            .apply_block(&block(
                &[outpoint(2, 0)],
                &[(outpoint(3, 0), coin(spending_height, 900))],
            ))
            .unwrap();

        let report = state.engine_report();
        assert_eq!(report.spend_sources.spends, 1);
        assert_eq!(report.spend_sources.read_from_engine(), 0);
    }

    /// When the youngest height alone holds more than the share, nothing is kept: the write empties
    /// the cache.
    #[test]
    fn breaking_a_youngest_height_past_the_share_keeps_nothing() {
        let directory = scratch_directory("keeps-young-one-height");
        let mut state = PagedUtxoState::create_empty(&directory, tip(0))
            .unwrap()
            .with_duplicate_checks(DuplicateChecks::of_chain(ChainName::Mainnet));
        let coins: Vec<(OutPoint, Coin)> = (0..OLD_COIN_COUNT)
            .map(|index| (outpoint(1, index), coin(OLD_HEIGHT, 1_000)))
            .collect();
        state.apply_block(&block(&[], &coins)).unwrap();

        state
            .write_with(tip(OLD_HEIGHT), CacheAfterWrite::KeptYoungest)
            .unwrap();

        assert_eq!(state.cache_usage().total_bytes(), 0);
        assert_eq!(state.coin_count(), usize::try_from(OLD_COIN_COUNT).unwrap());
    }

    /// The state written while keeping the youngest coins is the state written while emptying the
    /// cache: only the cache differs, never what the engine holds.
    #[test]
    fn neutral_keeping_the_youngest_coins_writes_the_same_state_as_emptying() {
        let mut keeping = state_with_old_and_young_coins("keeps-young-same-state-kept");
        let mut emptying = state_with_old_and_young_coins("keeps-young-same-state-emptied");

        keeping
            .write_with(tip(YOUNG_HEIGHT), CacheAfterWrite::KeptYoungest)
            .unwrap();
        emptying
            .write_with(tip(YOUNG_HEIGHT), CacheAfterWrite::Emptied)
            .unwrap();

        assert_eq!(current_coins(&keeping), current_coins(&emptying));
        assert_eq!(keeping.written_tip(), emptying.written_tip());
    }

    /// An old coin, which the write on the bound let go, is read from the engine when it is spent:
    /// the other side of keeping the young ones.
    #[test]
    fn inverse_an_old_coin_spent_after_a_write_on_the_bound_reads_its_page() {
        let mut state = state_with_old_and_young_coins("keeps-young-spend-old");
        state
            .write_with(tip(YOUNG_HEIGHT), CacheAfterWrite::KeptYoungest)
            .unwrap();
        let lookups_before = state.engine_report().read.lookup_bytes;

        let spending_height = YOUNG_HEIGHT + 1;
        state
            .apply_block(&block(
                &[outpoint(1, 0)],
                &[(outpoint(3, 0), coin(spending_height, 900))],
            ))
            .unwrap();

        let report = state.engine_report();
        assert_eq!(report.spend_sources.read_from_engine(), 1);
        assert!(report.read.lookup_bytes > lookups_before);
    }

    /// After a write on the bound, the cache holds at most its share of what it held before, the
    /// young coins all kept: the bound's room comes back at once, unlike a table that keeps its
    /// buckets.
    #[test]
    fn derived_the_cache_foretells_what_a_write_that_keeps_it_leaves() {
        let mut state = state_with_old_and_young_coins("foretells-kept");
        for height in [YOUNG_HEIGHT, YOUNG_HEIGHT + 1] {
            let foretold = state.cache_usage_if_kept();

            state
                .write_with(tip(height), CacheAfterWrite::Kept)
                .unwrap();

            assert_eq!(state.cache_usage(), foretold);
        }
    }

    #[test]
    fn derived_a_write_on_the_bound_leaves_at_most_its_share_of_the_cache_with_every_young_coin() {
        let mut state = state_with_old_and_young_coins("keeps-young-share");
        let bytes_before = state.cache_usage().total_bytes();

        state
            .write_with(tip(YOUNG_HEIGHT), CacheAfterWrite::KeptYoungest)
            .unwrap();

        let bytes_after = state.cache_usage().total_bytes();
        assert!(
            bytes_after <= bytes_before / YOUNG_COINS_SHARE_DIVISOR,
            "{bytes_after} of {bytes_before}"
        );
        assert_eq!(
            state.kept.coin_count(),
            usize::try_from(YOUNG_COIN_COUNT).unwrap()
        );
    }

    /// `MAX_SCRIPT_SIZE`: the largest script a coin can hold and still be spent.
    const MAX_SPENDABLE_SCRIPT_BYTES: usize = 10_000;

    fn coin_with_script(height: u32, script_bytes: usize) -> Coin {
        Coin {
            height,
            is_coinbase: false,
            amount_sats: 1_000,
            script_pubkey: vec![0x51; script_bytes].into(),
        }
    }

    /// A block creating a coin of the largest spendable script grows the cache by at least that
    /// script: the cache counts each script's heap, where it counted 48 bytes for any.
    #[test]
    fn breaking_a_coin_of_the_largest_spendable_script_counts_its_script_in_the_cache() {
        let directory = scratch_directory("largest-script-counted");
        let mut state = PagedUtxoState::create_empty(&directory, tip(0)).unwrap();
        let script_coin = coin_with_script(1, MAX_SPENDABLE_SCRIPT_BYTES);

        state
            .apply_block(&block(&[], &[(outpoint(1, 0), script_coin)]))
            .unwrap();

        let counted = state.cache_usage().since_last_write_bytes;
        assert!(
            counted >= u64::try_from(MAX_SPENDABLE_SCRIPT_BYTES).unwrap(),
            "one coin of a {MAX_SPENDABLE_SCRIPT_BYTES}-byte script counted {counted} bytes"
        );
    }

    /// The coin spent, its script's heap leaves the count, and only the table's room stays counted.
    #[test]
    fn inverse_a_spent_coin_takes_its_script_out_of_the_cache() {
        let directory = scratch_directory("spent-script-uncounted");
        let mut state = PagedUtxoState::create_empty(&directory, tip(0)).unwrap();
        let script_coin = coin_with_script(1, MAX_SPENDABLE_SCRIPT_BYTES);
        state
            .apply_block(&block(&[], &[(outpoint(1, 0), script_coin)]))
            .unwrap();

        state.apply_block(&block(&[outpoint(1, 0)], &[])).unwrap();

        assert_eq!(state.memory.script_heap_bytes(), 0);
        let counted = state.cache_usage().since_last_write_bytes;
        assert!(
            counted < u64::try_from(MAX_SPENDABLE_SCRIPT_BYTES).unwrap(),
            "{counted}"
        );
    }

    mod known_coins {
        use bitcoin2050_utxo_store::{ApplyError, UtxoStore};

        use super::super::PagedUtxoState;
        use super::{block, coin, outpoint, scratch_directory, tip, written_coins};

        /// A state whose engine holds one coin, written and emptied from the memory.
        fn state_with_written_coin(name: &str) -> PagedUtxoState {
            let directory = scratch_directory(name);
            let mut state = PagedUtxoState::create_empty(&directory, tip(0)).unwrap();
            state
                .apply_block(&block(&[], &[(outpoint(1, 0), coin(1, 50))]))
                .unwrap();
            state.write_at(tip(1)).unwrap();
            state
        }

        #[test]
        fn passing_a_known_coin_spent_next_is_not_read_from_the_engine() {
            let mut state = state_with_written_coin("known-taken");
            let reads_before = state.spend_sources.read_from_engine();

            let taken = state.take_known_coins(vec![(outpoint(1, 0), coin(1, 50))]);
            state
                .apply_block(&block(&[outpoint(1, 0)], &[(outpoint(2, 0), coin(2, 49))]))
                .unwrap();

            assert_eq!(taken, 1);
            assert_eq!(state.spend_sources.read_from_engine(), reads_before);
        }

        #[test]
        fn breaking_a_coin_already_in_the_memory_is_not_taken_twice() {
            let mut state = state_with_written_coin("known-twice");
            state.take_known_coins(vec![(outpoint(1, 0), coin(1, 50))]);

            let taken_again = state.take_known_coins(vec![(outpoint(1, 0), coin(1, 50))]);

            assert_eq!(taken_again, 0);
        }

        /// The mempool may still name a coin that a block has spent since the last write: the engine has it, and the chain not.
        #[test]
        fn breaking_a_known_coin_spent_since_the_last_write_does_not_come_back() {
            let mut state = state_with_written_coin("known-spent");
            let spent = outpoint(1, 0);
            state
                .apply_block(&block(&[spent], &[(outpoint(2, 0), coin(2, 49))]))
                .unwrap();

            let taken = state.take_known_coins(vec![(spent, coin(1, 50))]);
            let spent_again = state.apply_block(&block(&[spent], &[]));

            assert_eq!(taken, 0);
            assert!(
                matches!(spent_again, Err(ApplyError::MissingCoin { .. })),
                "{spent_again:?}"
            );
        }

        #[test]
        fn neutral_no_known_coin_leaves_the_state_as_it_was() {
            let mut state = state_with_written_coin("known-none");
            let count_before = state.coin_count();

            let taken = state.take_known_coins(Vec::new());

            assert_eq!(taken, 0);
            assert_eq!(state.coin_count(), count_before);
        }

        #[test]
        fn inverse_a_known_coin_spent_then_written_leaves_the_engine() {
            let mut state = state_with_written_coin("known-written");
            state.take_known_coins(vec![(outpoint(1, 0), coin(1, 50))]);
            state
                .apply_block(&block(&[outpoint(1, 0)], &[(outpoint(2, 0), coin(2, 49))]))
                .unwrap();

            state.write_at(tip(2)).unwrap();

            assert_eq!(written_coins(&state), vec![(outpoint(2, 0), coin(2, 49))]);
        }

        #[test]
        fn derived_taking_known_coins_counts_no_coin_twice() {
            let mut state = state_with_written_coin("known-count");

            state.take_known_coins(vec![(outpoint(1, 0), coin(1, 50))]);

            assert_eq!(state.coin_count(), 1);
            assert_eq!(state.coin(&outpoint(1, 0)), Ok(Some(coin(1, 50))));
        }
    }

    /// Synced from its first block, a node comes to store once the scripts that many coins pay.
    #[test]
    fn derived_a_state_built_from_the_first_block_comes_to_share_its_scripts() {
        let directory = scratch_directory("shares-scripts");
        let mut state = PagedUtxoState::create_empty(&directory, tip(0))
            .unwrap()
            .renewing_table(TableRenewal::AtCoins(1_500));
        let mut shared_scripts = Vec::new();
        for height in 1..=3 {
            let mut coins = Vec::new();
            for output_index in 0..600 {
                let mut paid = coin(height, 1_000);
                paid.script_pubkey = vec![0x51; 60].into();
                coins.push((outpoint(u8::try_from(height).unwrap(), output_index), paid));
            }
            state.apply_block(&block(&[], &coins)).unwrap();
            state.write_at(tip(height)).unwrap();
            // The table is made beside the blocks.
            state.engine.wait_for_maintenance().unwrap();
            shared_scripts.push(state.engine().script_table().len());
        }

        assert_eq!(shared_scripts, vec![0, 0, 1]);
        assert_eq!(
            state.table_renewal,
            TableRenewal::AtCoins(FIRST_TABLE_COINS)
        );
        assert_eq!(state.coin_count(), 1_800);
    }

    /// Six hundred coins at `height` that pay one script, applied and written.
    fn write_coins_of_one_script(state: &mut PagedUtxoState, height: u32) {
        let mut coins = Vec::new();
        for output_index in 0..600 {
            let mut paid = coin(height, 1_000);
            paid.script_pubkey = vec![0x51; 60].into();
            coins.push((outpoint(u8::try_from(height).unwrap(), output_index), paid));
        }
        state.apply_block(&block(&[], &coins)).unwrap();
        state.write_at(tip(height)).unwrap();
    }

    /// Stopped or killed while it made its table, a node makes it at its next write, and not only once its set
    /// has grown by half again.
    #[test]
    fn inverse_a_table_cut_short_is_made_after_the_next_start() {
        let directory = scratch_directory("table-cut-short");
        let mut state = PagedUtxoState::create_empty(&directory, tip(0)).unwrap();
        write_coins_of_one_script(&mut state, 1);
        drop(state);
        // What a store leaves when it ends during the count of the scripts.
        std::fs::create_dir(directory.join("table-census")).unwrap();

        let mut reopened = PagedUtxoState::open(&directory).unwrap().unwrap();
        write_coins_of_one_script(&mut reopened, 2);
        reopened.engine.wait_for_maintenance().unwrap();

        assert_eq!(reopened.engine().script_table().len(), 1);
        assert_eq!(reopened.coin_count(), 1_200);
        drop(reopened);
        let left_alone = PagedUtxoState::open(&directory).unwrap().unwrap();
        assert!(!left_alone.table_renewal.is_due(1_200));
    }

    #[test]
    fn neutral_a_state_thrown_away_or_loaded_with_a_table_is_left_as_it_is() {
        let background = Path::new("node/background/chainstate");
        let active = Path::new("node/chainstate");

        let thrown_away = TableRenewal::of_state(background, 160_000_000, 0);
        let loaded = TableRenewal::of_state(active, 160_000_000, 8_000_000);

        assert_eq!(thrown_away, TableRenewal::Never);
        assert!(!loaded.is_due(200_000_000));
        assert!(loaded.is_due(240_000_000));
    }

    /// Writes `coin_count` new coins at `height`, waits for what its engine does of them, and tells
    /// how many segments it has rewritten so far.
    fn segments_rewritten_after(state: &mut PagedUtxoState, height: u32, coin_count: u32) -> u64 {
        let transaction = u8::try_from(height).unwrap();
        let mut coins = Vec::new();
        for output_index in 0..coin_count {
            coins.push((outpoint(transaction, output_index), coin(height, 1_000)));
        }
        state.apply_block(&block(&[], &coins)).unwrap();
        state.write_at(tip(height)).unwrap();
        state.engine.wait_for_maintenance().unwrap();
        state.engine.statistics().segments_compacted
    }

    /// On the way to the tip, runs worth a sixth of the set wait; at the tip, they go into it.
    #[test]
    fn passing_the_tip_reached_takes_in_the_runs_that_wait() {
        let directory = scratch_directory("tip-reached");
        let mut state = PagedUtxoState::create_empty(&directory, tip(0)).unwrap();
        let after_the_set = segments_rewritten_after(&mut state, 1, 3_000);
        let after_a_sixth = segments_rewritten_after(&mut state, 2, 500);

        state.note_tip_reached().unwrap();

        state.engine.wait_for_maintenance().unwrap();
        let at_the_tip = state.engine.statistics().segments_compacted;
        assert_eq!(after_a_sixth, after_the_set);
        assert!(at_the_tip > after_a_sixth, "{at_the_tip}");
        assert_eq!(state.coin_count(), 3_500);
    }

    /// The memory of the node is counted without pages kept by its engines, whatever the
    /// `utxo-store` crate keeps by default.
    #[test]
    fn neutral_no_engine_of_the_node_keeps_pages_in_memory() {
        assert_eq!(node_engine_options().page_cache_bytes, 0);
    }
}
