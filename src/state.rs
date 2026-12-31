//! The node's UTXO state on disk: written at each checkpoint of the sync, read back when the node
//! starts again, so that a stop, even a hard kill, loses at most the blocks since the last
//! checkpoint.

use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::time::Duration;
use std::{fmt, io};

use crate::final_state::{FinalStateError, WrittenState, read_final_state, write_final_state};
use bitcoin2050_block_files::NetworkMagic;
use bitcoin2050_utxo_store::{ApplyError, Coin, OutPoint, held_files};
use bitcoin2050_validation::chain::ChainTip;
use bitcoin2050_validation::prepared_set::PreparedSet;

use bitcoin2050_utxo_store::{CoinWalkSnapshot, RunNamed, StoreStatistics, UtxoStore};
use bitcoin2050_validation::OrderedSet;

use crate::archive::small_files::write_replacing;
use crate::arguments::UtxoStateForm;
use crate::chain::ChainName;
use crate::coin_store::CoinReaders;
use crate::coin_writes::CoinWrites;
use crate::coins_cache::{CacheUsage, CacheWatch, WriteCause};
use crate::coins_not_whole::CoinsFileNotWhole;
use crate::later_version::CoinsOfALaterVersion;
use crate::paged_state::{DuplicateChecks, EngineReport, PagedStateError, PagedUtxoState};
use crate::storage_sink::SinkError;
use crate::storage_thread::BlocksDurable;
use crate::sync::Persistence;
use crate::system_files::Refusal;
use crate::unfinished_state::{UnfinishedStateError, end_state_creation, start_state_creation};
use crate::validation_waits::StateWaits;

/// Why the state could not be read or written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StateError {
    /// The state file could not be read back: missing pieces, damage, another format.
    Read(FinalStateError),
    /// The state could not be written.
    Write(FinalStateError),
    /// The creation of the state on disk could not be marked ([`crate::unfinished_state`]).
    Creation(UnfinishedStateError),
    /// The blocks the state comes from could not be made durable: the state is not written.
    BlocksNotStored(SinkError),
    /// The state file belongs to another chain.
    OtherChain {
        /// The magic of the chain synced.
        expected: NetworkMagic,
        /// The magic the file carries.
        found: NetworkMagic,
    },
    /// The coins read back do not form a set: one outpoint twice.
    Load(ApplyError),
    /// The state file, or the one that names its chain, could not be checked.
    Inaccessible {
        path: PathBuf,
        /// The kind of failure.
        kind: io::ErrorKind,
    },
    /// The state file is damaged or cut.
    FileNotWhole(Box<CoinsFileNotWhole>),
    /// A later version of the node wrote the coins.
    LaterVersion(Box<CoinsOfALaterVersion>),
    /// The state on disk (the page engine) could not be opened, created or written.
    Paged(PagedStateError),
    /// The state on disk needs a directory: a sync without persistence cannot keep it.
    NoDirectory,
    /// The file beside the state on disk, that names its chain, is missing or empty.
    ChainNotSaid {
        /// That file.
        marker: PathBuf,
        /// The chain synced.
        expected: ChainName,
    },
    /// The state on disk stands on another chain's genesis block, or was written for another chain.
    OtherChainOnDisk {
        /// The chain synced.
        expected: ChainName,
        /// What the directory's marker names.
        found: String,
        /// That file.
        marker: PathBuf,
    },
    /// A `SwiftSync` state could not be set up: its plan, its hints or its source
    /// ([`crate::swiftsync::state`]).
    SwiftSync {
        /// Why.
        reason: String,
    },
}

impl fmt::Display for StateError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StateError::Read(read_error) => write!(formatter, "reading the state: {read_error}"),
            StateError::FileNotWhole(coins) => write!(formatter, "{coins}"),
            StateError::LaterVersion(coins) => write!(formatter, "{coins}"),
            StateError::BlocksNotStored(sink_error) => {
                write!(
                    formatter,
                    "storing the blocks under the state: {sink_error}"
                )
            }
            StateError::Write(write_error) => {
                write!(formatter, "writing the state: {write_error}")
            }
            StateError::OtherChain { expected, found } => write!(
                formatter,
                "the state belongs to the chain of magic {:02x?}, not {:02x?}",
                found.as_bytes(),
                expected.as_bytes()
            ),
            StateError::Load(apply_error) => write!(formatter, "loading the state: {apply_error}"),
            StateError::Inaccessible { path, kind } => {
                write!(
                    formatter,
                    "the state file {path} cannot be checked: {reason}",
                    path = path.display(),
                    reason = Refusal(*kind)
                )
            }
            StateError::Paged(paged_error) => write!(formatter, "state on disk: {paged_error}"),
            StateError::NoDirectory => {
                formatter.write_str("the state on disk needs a data directory")
            }
            StateError::Creation(creation_error) => write!(formatter, "{creation_error}"),
            StateError::SwiftSync { reason } => write!(formatter, "swiftsync: {reason}"),
            StateError::ChainNotSaid { marker, expected } => write!(
                formatter,
                "{} is missing or empty: it names the chain of the state on disk beside it. If that is `{expected}`, write this word alone in it, and start again: nothing else is lost",
                marker.display()
            ),
            StateError::OtherChainOnDisk {
                expected,
                found,
                marker,
            } => write!(
                formatter,
                "the state on disk belongs to `{found}`, not `{expected}`: {} says so",
                marker.display()
            ),
        }
    }
}

impl std::error::Error for StateError {}

/// A UTXO set and the block it stands after, read back from the disk.
#[derive(Debug)]
pub struct Checkpoint<Set = PreparedSet> {
    /// The set after `tip`.
    pub set: Set,
    /// The last block the set holds.
    pub tip: ChainTip,
}

/// A write of the state: where, after which block, and why.
#[derive(Debug, Clone, Copy)]
pub struct CheckpointWrite<'write> {
    pub persistence: &'write Persistence,
    pub chain: ChainName,
    pub tip: ChainTip,
    pub cause: WriteCause,
}

/// A state on its way to the disk, for a thread that must not go ahead of it.
#[derive(Debug)]
pub enum StateDurable {
    Already,
    /// Once the engine names it.
    Once(RunNamed),
}

impl StateDurable {
    /// Waits until the state is on the disk; `false` when its write failed.
    #[must_use]
    pub fn wait(self) -> bool {
        match self {
            StateDurable::Already => true,
            StateDurable::Once(named) => named.wait(),
        }
    }
}

/// What the sync and the follower ask of the node's UTXO state, whatever keeps it.
pub trait UtxoState: OrderedSet + UtxoStore + Sized + Send + 'static {
    /// The form its coins have in a data directory; `None` for a state that is never one.
    const FORM: Option<UtxoStateForm> = None;

    /// The state the node left in `persistence`, if any.
    ///
    /// # Errors
    ///
    /// [`StateError`]: a state that does not read back, or belongs to another chain.
    fn read_checkpoint(
        persistence: &Persistence,
        chain: ChainName,
    ) -> Result<Option<Checkpoint<Self>>, StateError>;

    /// An empty state after `chain`'s genesis block, kept in `persistence` when the form needs a
    /// directory; `expected_coin_count` sizes a set in memory.
    ///
    /// # Errors
    ///
    /// [`StateError`]: the state cannot be created.
    fn empty_after_genesis(
        persistence: Option<&Persistence>,
        chain: ChainName,
        expected_coin_count: usize,
    ) -> Result<Self, StateError>;

    /// The session's header chain, synced and validated, before its first block is validated.
    fn note_header_chain(&mut self, _header_chain: &bitcoin2050_p2p::header_chain::HeaderChain) {}

    /// The one door the node's connections leave by, before its first block is validated: for a
    /// state that asks servers of its own ([`crate::swiftsync::state`]).
    fn take_dialer(&mut self, _dialer: &crate::dialer::Dialer) {}

    /// Writes its coins as `writes` says from now on: a state on the disk alone does.
    fn take_coin_writes(&mut self, _writes: CoinWrites) {}

    /// Whether some of its writes are to end the node ([`CoinWrites`]): each is then over before anybody is told of the block that calls for it. Who gave
    /// the block and has no answer finds it in the node that starts again.
    fn has_planned_crashes(&self) -> bool {
        false
    }

    /// Who reads the coins of the blocks to come, before the first of them is announced.
    ///
    /// # Errors
    ///
    /// [`StateError`]: the system has no thread for them.
    fn take_coin_readers(&mut self, _readers: CoinReaders) -> Result<(), StateError> {
        Ok(())
    }

    /// Puts the files of the state together, however little there is to gain, and waits for it.
    ///
    /// # Errors
    ///
    /// [`StateError`]: a failure of the disk.
    fn put_files_together(&mut self) -> Result<(), StateError> {
        Ok(())
    }

    /// The state is at the tip its peers have, and follows it from now on.
    ///
    /// # Errors
    ///
    /// [`StateError`]: the state stopped on a failure of its disk.
    fn note_tip_reached(&mut self) -> Result<(), StateError> {
        Ok(())
    }

    /// Takes coins known unspent from elsewhere (the confirmed coins the mempool's transactions
    /// spend, [`crate::mempool::confirmed_coins`]) before a block that may spend them is connected,
    /// so that the connection does not read them from the disk; how many it did not have.
    fn take_known_coins(&mut self, _coins: Vec<(OutPoint, Coin)>) -> usize {
        0
    }

    /// Writes the state after `tip` to `persistence`, for `cause`: a form with a coins cache keeps
    /// or empties it as the write for that cause does ([`WriteCause::cache_after`]).
    ///
    /// # Errors
    ///
    /// [`StateError`]: the write failed.
    fn write_checkpoint(
        &mut self,
        persistence: &Persistence,
        chain: ChainName,
        tip: ChainTip,
        cause: WriteCause,
    ) -> Result<(), StateError>;

    /// Takes the state, just written or read, back to the one after `base`, given the coins of that state spent since; a
    /// write of it follows. The set is unchanged when it fails.
    ///
    /// # Errors
    ///
    /// [`StateError`]: the coins are not those spent since, or a form that never goes back.
    fn go_back_to(
        &mut self,
        base: ChainTip,
        spent_since: Vec<(OutPoint, Coin)>,
    ) -> Result<(), StateError>;

    /// Starts the write [`UtxoState::write_checkpoint`] makes, once `blocks`, those the state comes
    /// from, are durable; [`UtxoState::finish_checkpoint`] ends it. The next blocks are validated
    /// meanwhile by a state that can; the others write whole before they return.
    ///
    /// # Errors
    ///
    /// [`StateError`]: the write failed, or the one started before; or the blocks are not durable.
    fn start_checkpoint(
        &mut self,
        write: CheckpointWrite<'_>,
        blocks: BlocksDurable,
    ) -> Result<StateDurable, StateError> {
        blocks.wait().map_err(StateError::BlocksNotStored)?;
        self.write_checkpoint(write.persistence, write.chain, write.tip, write.cause)?;
        Ok(StateDurable::Already)
    }

    /// Waits for the end of the write started, if any. How long the last one took, once.
    ///
    /// # Errors
    ///
    /// [`StateError`]: the write failed.
    fn finish_checkpoint(&mut self) -> Result<Option<Duration>, StateError> {
        Ok(None)
    }

    /// Ends the write started, if any, when it would not be waited for: what [`UtxoState::finish_checkpoint`]
    /// gives then.
    ///
    /// # Errors
    ///
    /// [`StateError`]: the write failed.
    fn finish_checkpoint_once_done(&mut self) -> Result<Option<Duration>, StateError> {
        Ok(None)
    }

    /// Gives every coin of the state to `visit` in key order, by txid bytes then output index (the
    /// `utxo-store` crate's `OutPoint` order, which is the engine's).
    ///
    /// # Errors
    ///
    /// [`StateError::Paged`]: the state on disk could not be read.
    fn for_each_coin(&self, visit: &mut dyn FnMut(&OutPoint, &Coin)) -> Result<(), StateError> {
        let to_the_end = self.walk_coins(&mut |outpoint, coin| {
            visit(outpoint, coin);
            ControlFlow::Continue(())
        })?;
        debug_assert!(to_the_end.is_continue());
        Ok(())
    }

    /// [`UtxoState::for_each_coin`], ended as soon as `visit` breaks: whether it went to the last
    /// coin.
    ///
    /// # Errors
    ///
    /// Those of [`UtxoState::for_each_coin`].
    fn walk_coins(
        &self,
        visit: &mut dyn FnMut(&OutPoint, &Coin) -> ControlFlow<()>,
    ) -> Result<ControlFlow<()>, StateError>;

    /// What the state's coins cache holds ([`crate::coins_cache`]); `None` for a form that keeps
    /// the whole set in memory: it has no cache a write would empty.
    fn cache_usage(&self) -> Option<CacheUsage> {
        None
    }

    /// What the coins cache would hold after a write that keeps all of its coins; `None` for a form
    /// without a cache.
    fn cache_usage_if_kept(&self) -> Option<CacheUsage> {
        None
    }

    /// What the state's engine did, for the run's report; `None` for a form without one.
    fn engine_report(&self) -> Option<EngineReport> {
        None
    }

    /// The counters of the state's engine since it was opened; `None` for a form without one.
    fn engine_statistics(&self) -> Option<StoreStatistics> {
        None
    }

    /// The bytes of memory the state's engine keeps resident beside its coins cache (its script
    /// tables, the directories and filters of its files), counted with the cache in `-dbcache`.
    fn engine_resident_bytes(&self) -> Option<u64> {
        None
    }

    /// What the writes of the state waited for since it was opened; nothing for a form without an
    /// engine.
    fn write_waits(&self) -> StateWaits {
        StateWaits::default()
    }

    /// Whether the state's coins are walked from a snapshot of their last write
    /// ([`UtxoState::coin_walk_snapshot`]), on another thread while blocks connect.
    fn walks_from_snapshots(&self) -> bool {
        false
    }

    /// A snapshot of the coins at the state's last write ([`CoinWalkSnapshot`]); `None` for a form
    /// held whole in memory.
    ///
    /// # Errors
    ///
    /// [`StateError::Paged`]: the engine stopped after a failure.
    fn coin_walk_snapshot(&self) -> Option<Result<CoinWalkSnapshot, StateError>> {
        None
    }

    /// The same when it holds every coin of the state: nothing changed since the last write.
    ///
    /// # Errors
    ///
    /// As [`UtxoState::coin_walk_snapshot`].
    fn walk_of_the_whole_set(&self) -> Option<Result<CoinWalkSnapshot, StateError>> {
        None
    }
}

impl UtxoState for PreparedSet {
    const FORM: Option<UtxoStateForm> = Some(UtxoStateForm::Memory);

    fn read_checkpoint(
        persistence: &Persistence,
        chain: ChainName,
    ) -> Result<Option<Checkpoint>, StateError> {
        read_checkpoint(&persistence.state_file, chain)
    }

    fn empty_after_genesis(
        _persistence: Option<&Persistence>,
        _chain: ChainName,
        expected_coin_count: usize,
    ) -> Result<PreparedSet, StateError> {
        Ok(PreparedSet::with_capacity(expected_coin_count))
    }

    /// The whole set is written; it has no cache for the cause to keep or empty.
    fn write_checkpoint(
        &mut self,
        persistence: &Persistence,
        chain: ChainName,
        tip: ChainTip,
        _cause: WriteCause,
    ) -> Result<(), StateError> {
        write_checkpoint(&persistence.state_file, self, chain, tip).map(|_| ())
    }

    fn go_back_to(
        &mut self,
        base: ChainTip,
        spent_since: Vec<(OutPoint, Coin)>,
    ) -> Result<(), StateError> {
        for (outpoint, _) in &spent_since {
            let held = UtxoStore::coin(self, outpoint).map_err(StateError::Load)?;
            if held.is_some_and(|coin| coin.height <= base.height) {
                return Err(StateError::Paged(PagedStateError::NotSpentSince {
                    outpoint: *outpoint,
                }));
            }
        }
        self.keep_only(|coin| coin.height <= base.height);
        for (outpoint, coin) in spent_since {
            self.take_in(&outpoint, coin).map_err(StateError::Load)?;
        }
        Ok(())
    }

    fn walk_coins(
        &self,
        visit: &mut dyn FnMut(&OutPoint, &Coin) -> ControlFlow<()>,
    ) -> Result<ControlFlow<()>, StateError> {
        let mut coins: Vec<(&OutPoint, &Coin)> = self.coins().collect();
        coins.sort_unstable_by_key(|(outpoint, _)| **outpoint);
        for (outpoint, coin) in coins {
            if visit(outpoint, coin).is_break() {
                return Ok(ControlFlow::Break(()));
            }
        }
        Ok(ControlFlow::Continue(()))
    }
}

/// The cause a write of `set` is made for, asked for `cause`: a checkpoint of a cache too large to
/// be kept whole says so ([`CacheWatch::cause_of_checkpoint`]).
pub(crate) fn cause_of_write<Set: UtxoState>(
    set: &Set,
    watch: &CacheWatch,
    cause: WriteCause,
) -> WriteCause {
    match cause {
        WriteCause::CacheBound | WriteCause::CheckpointOfLargeCache => cause,
        WriteCause::Checkpoint => match set.cache_usage_if_kept() {
            Some(usage_if_kept) => watch.cause_of_checkpoint(usage_if_kept),
            None => cause,
        },
    }
}

/// Whether the coins cache of `set`, with what its engine keeps resident, calls for a write of the
/// state under `watch`. An empty cache calls for none, however small the bound: a write would leave no more room, and the next check would ask for
/// another.
pub(crate) fn cache_calls_for_write<Set: UtxoState>(set: &Set, watch: &mut CacheWatch) -> bool {
    let Some(usage) = set.cache_usage() else {
        return false;
    };
    if let Some(engine_resident_bytes) = set.engine_resident_bytes() {
        watch.note_engine_resident(engine_resident_bytes);
    }
    let is_room_short = watch.calls_for_write(usage);
    is_room_short && usage.total_bytes() > 0
}

/// The checkpoint of `state`, opened on `chain`'s state: its set after the block it was last
/// written at, with the chain's duplicate checks.
#[must_use]
pub fn paged_checkpoint_of(state: PagedUtxoState, chain: ChainName) -> Checkpoint<PagedUtxoState> {
    let tip = state.written_tip();
    let set = state.with_duplicate_checks(DuplicateChecks::of_chain(chain));
    Checkpoint { set, tip }
}

/// The marker of the chain a state on disk belongs to, beside its directory: the engine records no
/// network.
const CHAIN_MARKER_FILE_NAME: &str = "chainstate.chain";

impl UtxoState for PagedUtxoState {
    const FORM: Option<UtxoStateForm> = Some(UtxoStateForm::Disk);

    fn take_coin_writes(&mut self, writes: CoinWrites) {
        PagedUtxoState::take_coin_writes(self, writes);
    }

    fn has_planned_crashes(&self) -> bool {
        PagedUtxoState::has_planned_crashes(self)
    }

    fn take_known_coins(&mut self, coins: Vec<(OutPoint, Coin)>) -> usize {
        PagedUtxoState::take_known_coins(self, coins)
    }

    fn read_checkpoint(
        persistence: &Persistence,
        chain: ChainName,
    ) -> Result<Option<Checkpoint<PagedUtxoState>>, StateError> {
        let Some(state) =
            PagedUtxoState::open(&persistence.chainstate_directory()).map_err(StateError::Paged)?
        else {
            return Ok(None);
        };
        check_chain_marker(persistence, chain)?;
        Ok(Some(paged_checkpoint_of(state, chain)))
    }

    fn empty_after_genesis(
        persistence: Option<&Persistence>,
        chain: ChainName,
        _expected_coin_count: usize,
    ) -> Result<PagedUtxoState, StateError> {
        let persistence = persistence.ok_or(StateError::NoDirectory)?;
        start_state_creation(persistence).map_err(StateError::Creation)?;
        write_chain_marker(persistence, chain)?;
        let genesis = ChainTip {
            height: 0,
            block_hash: chain.parameters().genesis_block_hash(),
        };
        let state = PagedUtxoState::create_empty(&persistence.chainstate_directory(), genesis)
            .map_err(StateError::Paged)?;
        end_state_creation(persistence).map_err(StateError::Creation)?;
        Ok(state.with_duplicate_checks(DuplicateChecks::of_chain(chain)))
    }

    fn note_tip_reached(&mut self) -> Result<(), StateError> {
        PagedUtxoState::note_tip_reached(self).map_err(StateError::Paged)
    }

    fn take_coin_readers(&mut self, readers: CoinReaders) -> Result<(), StateError> {
        PagedUtxoState::take_coin_readers(self, readers).map_err(StateError::Paged)
    }

    fn put_files_together(&mut self) -> Result<(), StateError> {
        PagedUtxoState::put_files_together(self).map_err(StateError::Paged)
    }

    fn write_checkpoint(
        &mut self,
        _persistence: &Persistence,
        _chain: ChainName,
        tip: ChainTip,
        cause: WriteCause,
    ) -> Result<(), StateError> {
        self.write_with(tip, cause.cache_after())
            .map_err(StateError::Paged)
    }

    fn go_back_to(
        &mut self,
        base: ChainTip,
        spent_since: Vec<(OutPoint, Coin)>,
    ) -> Result<(), StateError> {
        PagedUtxoState::go_back_to(self, base, spent_since).map_err(StateError::Paged)
    }

    fn start_checkpoint(
        &mut self,
        write: CheckpointWrite<'_>,
        blocks: BlocksDurable,
    ) -> Result<StateDurable, StateError> {
        self.start_write(write.tip, write.cause.cache_after(), Some(blocks))
            .map(StateDurable::Once)
            .map_err(StateError::Paged)
    }

    fn finish_checkpoint(&mut self) -> Result<Option<Duration>, StateError> {
        self.finish_write().map_err(StateError::Paged)?;
        Ok(self.take_last_write_time())
    }

    fn finish_checkpoint_once_done(&mut self) -> Result<Option<Duration>, StateError> {
        self.finish_write_once_done().map_err(StateError::Paged)?;
        Ok(self.take_last_write_time())
    }

    fn walk_coins(
        &self,
        visit: &mut dyn FnMut(&OutPoint, &Coin) -> ControlFlow<()>,
    ) -> Result<ControlFlow<()>, StateError> {
        self.walk_current_coins(visit).map_err(StateError::Paged)
    }

    fn cache_usage(&self) -> Option<CacheUsage> {
        Some(PagedUtxoState::cache_usage(self))
    }

    fn cache_usage_if_kept(&self) -> Option<CacheUsage> {
        Some(PagedUtxoState::cache_usage_if_kept(self))
    }

    fn engine_report(&self) -> Option<EngineReport> {
        Some(PagedUtxoState::engine_report(self))
    }

    fn engine_statistics(&self) -> Option<StoreStatistics> {
        Some(self.engine().statistics())
    }

    fn engine_resident_bytes(&self) -> Option<u64> {
        Some(PagedUtxoState::engine_resident_bytes(self))
    }

    fn write_waits(&self) -> StateWaits {
        PagedUtxoState::write_waits(self)
    }

    fn walks_from_snapshots(&self) -> bool {
        true
    }

    fn coin_walk_snapshot(&self) -> Option<Result<CoinWalkSnapshot, StateError>> {
        Some(PagedUtxoState::coin_walk_snapshot(self).map_err(StateError::Paged))
    }

    fn walk_of_the_whole_set(&self) -> Option<Result<CoinWalkSnapshot, StateError>> {
        if self.has_unwritten_changes() {
            return None;
        }
        UtxoState::coin_walk_snapshot(self)
    }
}

/// What the system refuses of the file or the folder at `path`.
pub(crate) fn inaccessible_at(path: &Path, error: &io::Error) -> StateError {
    StateError::Inaccessible {
        path: path.to_path_buf(),
        kind: error.kind(),
    }
}

/// Writes the marker naming `chain` beside the state on disk.
///
/// # Errors
///
/// [`StateError::Inaccessible`] when the file system refuses.
pub fn write_chain_marker(persistence: &Persistence, chain: ChainName) -> Result<(), StateError> {
    let marker = persistence.chain_marker_file();
    let inaccessible = |error: io::Error| inaccessible_at(&marker, &error);
    if let Some(directory) = marker.parent() {
        std::fs::create_dir_all(directory).map_err(inaccessible)?;
    }
    write_replacing(&marker, chain.text().as_bytes()).map_err(inaccessible)
}

/// Refuses a state on disk whose marker names another chain than `chain`, or none: the node writes
/// it before the state, and only a copy or a disk loses it.
fn check_chain_marker(persistence: &Persistence, chain: ChainName) -> Result<(), StateError> {
    let marker = persistence.chain_marker_file();
    let found = match held_files::read(&marker) {
        // Written by hand, as the node asks for when it is lost, the word ends with a new line.
        Ok(bytes) => String::from_utf8_lossy(&bytes).trim().to_owned(),
        Err(error) if error.kind() == io::ErrorKind::NotFound => String::new(),
        Err(error) => return Err(inaccessible_at(&marker, &error)),
    };
    if found == chain.text() {
        return Ok(());
    }
    // A disk gives zeros for what it never had.
    if found.trim_matches('\0').is_empty() {
        return Err(StateError::ChainNotSaid {
            marker,
            expected: chain,
        });
    }
    Err(StateError::OtherChainOnDisk {
        expected: chain,
        found,
        marker,
    })
}

/// The marker file's name, for [`Persistence::chain_marker_file`].
#[must_use]
pub const fn chain_marker_file_name() -> &'static str {
    CHAIN_MARKER_FILE_NAME
}

/// The checkpoint at `path`, or `None` when the node never wrote one there.
///
/// # Errors
///
/// [`StateError`]: a file that does not read back whole, belongs to another chain, or holds one
/// outpoint twice.
pub fn read_checkpoint(path: &Path, chain: ChainName) -> Result<Option<Checkpoint>, StateError> {
    match path.try_exists() {
        Ok(true) => {}
        Ok(false) => return Ok(None),
        Err(io_error) => {
            return Err(inaccessible_at(path, &io_error));
        }
    }
    let mut coins = Vec::new();
    let header = read_final_state(path, |outpoint, coin| {
        coins.push((*outpoint, coin.clone()));
    })
    .map_err(StateError::Read)?;
    let expected = chain.block_file_magic();
    if header.network_magic != expected {
        return Err(StateError::OtherChain {
            expected,
            found: header.network_magic,
        });
    }
    let set = PreparedSet::holding(&coins).map_err(StateError::Load)?;
    Ok(Some(Checkpoint {
        set,
        tip: header.tip,
    }))
}

/// Writes `set`, the set after `tip`, to `path` as the node's checkpoint.
///
/// # Errors
///
/// [`StateError::Write`] when the file system refuses.
pub fn write_checkpoint(
    path: &Path,
    set: &PreparedSet,
    chain: ChainName,
    tip: ChainTip,
) -> Result<WrittenState, StateError> {
    let network_magic = chain.block_file_magic();
    write_final_state(path, set, network_magic, tip).map_err(StateError::Write)
}

#[cfg(test)]
mod tests {
    use bitcoin2050_utxo_store::{
        ApplyError, BlockChanges, Coin, CoinCreation, CreationRule, OutPoint, TransactionChanges,
        UtxoStore,
    };
    use bitcoin2050_validation::prepared_set::PreparedSet;

    use super::UtxoState;
    use crate::chain::ChainName;
    use crate::validation_options::ValidationOptions;
    use bitcoin2050_validation::chain::BatchLimits;
    use std::num::NonZeroUsize;

    /// The outputs of the relay race's big blocks: 12 payments of 2,500 outputs each.
    const BIG_BLOCK_OUTPUT_COUNT: u32 = 30_000;
    /// Far below the table of a public chain's coins.
    const SMALL_TABLE_COINS: usize = 144_000;
    /// The most slots a table holds per coin once grown to hold its coins.
    const GROWN_TABLE_SLOTS_PER_COIN_AT_MOST: usize = 3;

    /// A txid made of `txid_tag` followed by zeros.
    fn txid_tagged(txid_tag: u8) -> [u8; 32] {
        let mut txid = [0_u8; 32];
        txid[0] = txid_tag;
        txid
    }

    /// A block creating `output_count` outputs of one transaction, [`txid_tagged`] by `txid_tag`.
    fn block_creating(txid_tag: u8, output_count: u32) -> BlockChanges {
        let txid = txid_tagged(txid_tag);
        let created = (0..output_count)
            .map(|output_index| CoinCreation {
                outpoint: OutPoint { txid, output_index },
                coin: Coin {
                    height: 1,
                    is_coinbase: false,
                    amount_sats: 1_000,
                    script_pubkey: vec![0x51].into(),
                },
                rule: CreationRule::MustBeNew,
            })
            .collect();
        BlockChanges {
            transactions: vec![TransactionChanges {
                spent: Vec::new(),
                created,
            }],
        }
    }

    /// The set a node starts with on `chain`, empty after the genesis block.
    fn empty_set_of(chain: ChainName) -> PreparedSet {
        let pipeline_threads = NonZeroUsize::MIN;
        let limits = BatchLimits {
            target_bytes: 1,
            max_blocks: 1,
        };
        let options = ValidationOptions::with_threads(pipeline_threads, limits);
        PreparedSet::empty_after_genesis(None, chain, options.expected_coin_count).unwrap()
    }

    #[test]
    fn passing_a_regtest_set_starts_without_a_table_sized_ahead() {
        let set = empty_set_of(ChainName::Regtest);

        assert_eq!(set.capacity(), 0);
    }

    #[test]
    fn breaking_a_regtest_set_grown_with_its_coins_still_refuses_a_coin_created_twice() {
        let mut set = empty_set_of(ChainName::Regtest);
        set.apply_block(&block_creating(1, BIG_BLOCK_OUTPUT_COUNT))
            .unwrap();

        let refusal = set.apply_block(&block_creating(1, 1));

        assert_eq!(
            refusal,
            Err(ApplyError::DuplicateCoin {
                outpoint: OutPoint {
                    txid: txid_tagged(1),
                    output_index: 0,
                },
                transaction_position: 0,
            })
        );
        assert_eq!(set.coin_count(), BIG_BLOCK_OUTPUT_COUNT as usize);
    }

    /// A private test chain, or the first blocks of a public one, take the memory of the coins they have.
    #[test]
    fn neutral_no_public_chain_starts_with_a_table_sized_ahead_either() {
        for chain in [ChainName::Mainnet, ChainName::Testnet4, ChainName::Signet] {
            assert_eq!(empty_set_of(chain).capacity(), 0, "{chain}");
        }
    }

    #[test]
    fn inverse_a_regtest_set_grown_by_a_block_is_empty_again_once_the_block_is_undone() {
        let mut set = empty_set_of(ChainName::Regtest);
        let block = block_creating(2, BIG_BLOCK_OUTPUT_COUNT);

        let spent = set.apply_block(&block).unwrap();
        let grown_capacity = set.capacity();
        set.undo_block(&block, &spent).unwrap();

        assert!(grown_capacity >= BIG_BLOCK_OUTPUT_COUNT as usize);
        assert_eq!(set.coin_count(), 0);
    }

    #[test]
    fn derived_a_regtest_table_holding_a_big_blocks_coins_stays_proportional_to_them() {
        let mut set = empty_set_of(ChainName::Regtest);

        set.apply_block(&block_creating(3, BIG_BLOCK_OUTPUT_COUNT))
            .unwrap();

        let coin_count = BIG_BLOCK_OUTPUT_COUNT as usize;
        assert!(set.capacity() >= coin_count);
        assert!(set.capacity() <= coin_count * GROWN_TABLE_SLOTS_PER_COIN_AT_MOST);
        assert!(set.capacity() < SMALL_TABLE_COINS);
    }
}
