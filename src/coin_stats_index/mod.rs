//! The statistics of the set of coins after each block (`-coinstatsindex`): what `gettxoutsetinfo` answers at once,
//! for any block, in place of a walk of the whole set.
//!
//! The hash of the set is a product: a coin that enters it multiplies, a coin that leaves it divides. So a block
//! changes the hash by itself, and gives it back when it leaves the chain.

mod block_change;
mod files;
mod follow;
mod record;
#[cfg(test)]
mod tests;

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;

pub use block_change::{BlockAmounts, Unspendables};
use files::{IndexFiles, Kept};
use follow::Follower;
pub use record::BlockRecord;

use crate::index_end::{EndsAnIndex, IndexFault, UnreadBlock};
use crate::index_progress::{IndexProgress, IndexSummary};
use crate::services::chain_view::{ChainEntry, ChainPlace, PruneLockHolder, PublishedChain};

/// The index's name, as `getindexinfo` lists it.
pub const COIN_STATS_INDEX_NAME: &str = "coinstatsindex";
/// The directory of the index, beside the node's state.
const INDEX_DIRECTORY: &str = "indexes/coinstats";

/// Why the index could not open, or goes no further.
#[derive(Debug)]
pub enum CoinStatsIndexError {
    /// A file could not be created, read or written.
    Disk(io::Error),
    /// The next block to index is not here and never will be: the node prunes.
    BlockNotHeld { height: u32 },
    /// A block spends more than the set holds: the index, or a file of the node, is damaged.
    Inconsistent { height: u32 },
    /// The record of a block that the index holds does not read: the disk changed it.
    RecordDamaged { height: u32 },
    /// The next block to index cannot be read, and the node prunes.
    BlockUnread(UnreadBlock),
}

impl EndsAnIndex for CoinStatsIndexError {
    fn fault(&self) -> IndexFault {
        match self {
            CoinStatsIndexError::Disk(_) => IndexFault::RefusedBySystem,
            CoinStatsIndexError::BlockNotHeld { .. } => IndexFault::BlockLost,
            CoinStatsIndexError::Inconsistent { .. }
            | CoinStatsIndexError::RecordDamaged { .. } => IndexFault::IndexDamaged,
            CoinStatsIndexError::BlockUnread(unread) => unread.fault,
        }
    }
}

impl fmt::Display for CoinStatsIndexError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CoinStatsIndexError::Disk(error) => {
                write!(formatter, "{COIN_STATS_INDEX_NAME}: {error}")
            }
            CoinStatsIndexError::BlockNotHeld { height } => write!(
                formatter,
                "{COIN_STATS_INDEX_NAME}: it needs every block, and this pruned node does not hold block {height}. Remove -coinstatsindex, or start with -prune=0 and without -snapshot in an empty data directory"
            ),
            CoinStatsIndexError::Inconsistent { height } => write!(
                formatter,
                "{COIN_STATS_INDEX_NAME}: block {height} does not follow from the one before. Delete {INDEX_DIRECTORY} in the data directory for the index to start again"
            ),
            CoinStatsIndexError::RecordDamaged { height } => write!(
                formatter,
                "{COIN_STATS_INDEX_NAME}: the record of block {height} is damaged on the disk. Stop the node and delete {INDEX_DIRECTORY} in the data directory: it makes the index again"
            ),
            CoinStatsIndexError::BlockUnread(unread) => {
                write!(formatter, "{COIN_STATS_INDEX_NAME}: {}", unread.reason)
            }
        }
    }
}

impl std::error::Error for CoinStatsIndexError {}

impl From<io::Error> for CoinStatsIndexError {
    fn from(error: io::Error) -> CoinStatsIndexError {
        CoinStatsIndexError::Disk(error)
    }
}

/// The index, shared by its thread and the interfaces.
#[derive(Debug)]
pub struct CoinStatsIndex {
    files: Mutex<IndexFiles>,
    progress: IndexProgress,
}

impl CoinStatsIndex {
    /// Opens the index in `directory`.
    ///
    /// # Errors
    ///
    /// [`CoinStatsIndexError::Disk`].
    pub fn open(directory: &Path) -> Result<CoinStatsIndex, CoinStatsIndexError> {
        Ok(CoinStatsIndex {
            files: Mutex::new(IndexFiles::open(directory)?),
            progress: IndexProgress::default(),
        })
    }

    /// The statistics after the block of `entry`, on the chain or gone from it; `None` when it is not indexed.
    ///
    /// # Errors
    ///
    /// [`CoinStatsIndexError::Disk`]; [`CoinStatsIndexError::RecordDamaged`] when its record was written and does not
    /// read any more, which is not a block that the index never saw.
    pub fn lookup(&self, entry: &ChainEntry) -> Result<Option<BlockRecord>, CoinStatsIndexError> {
        let kept = self.lock_files().kept_of(entry)?;
        match kept {
            Kept::Record(record) => Ok(Some(record)),
            Kept::Unreadable if self.was_written(entry) => {
                Err(CoinStatsIndexError::RecordDamaged {
                    height: entry.height,
                })
            }
            Kept::Nothing | Kept::Unreadable => Ok(None),
        }
    }

    /// Whether the record of `entry` was brought to the disk once: above the best block, a node killed while it wrote
    /// leaves bytes that are no record, and writes them again.
    fn was_written(&self, entry: &ChainEntry) -> bool {
        match entry.place {
            ChainPlace::Active => {
                let best = self.progress.best();
                best.is_some_and(|(_, best_height)| entry.height <= best_height)
            }
            ChainPlace::OffChain(_) => true,
        }
    }

    /// The index's progress.
    #[must_use]
    pub fn summary(&self) -> IndexSummary {
        self.progress.summary()
    }

    /// Why the index does not go on ([`IndexProgress::why_it_stays`]).
    #[must_use]
    pub fn why_it_stays(&self) -> Option<String> {
        self.progress.why_it_stays()
    }

    /// Waits for the index to reach the tip ([`IndexProgress::wait_until_synced_to`]).
    #[must_use]
    pub fn wait_until_synced_to(&self, tip: &ChainEntry) -> bool {
        self.progress.wait_until_synced_to(tip)
    }

    fn lock_files(&self) -> MutexGuard<'_, IndexFiles> {
        // A thread that panicked leaves whole records, or one that its check tells.
        self.files.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The index's thread, following the published chain until stopped.
#[derive(Debug)]
pub struct RunningCoinStatsIndex {
    /// The index the interfaces read.
    pub index: Arc<CoinStatsIndex>,
    stop_requested: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl RunningCoinStatsIndex {
    /// Opens the index in `directory` and starts its thread on `chain`.
    ///
    /// # Errors
    ///
    /// [`CoinStatsIndexError::Disk`]: the index could not open, or its thread not start.
    pub fn start(
        directory: &Path,
        chain: PublishedChain,
    ) -> Result<RunningCoinStatsIndex, CoinStatsIndexError> {
        let index = Arc::new(CoinStatsIndex::open(directory)?);
        chain.start_to_read_for(PruneLockHolder::CoinStatsIndex);
        if let Some(best) = index.lock_files().best()? {
            chain.branches_left().ask_for(best.record.block_hash);
        }
        let stop_requested = Arc::new(AtomicBool::new(false));
        let thread_index = Arc::clone(&index);
        let thread_stop = Arc::clone(&stop_requested);
        let thread = std::thread::Builder::new()
            .name(COIN_STATS_INDEX_NAME.to_owned())
            .spawn(move || {
                // Told where it ended.
                let _ended = Follower::new(&thread_index, &chain, &thread_stop).run();
            })?;
        Ok(RunningCoinStatsIndex {
            index,
            stop_requested,
            thread: Some(thread),
        })
    }

    /// Stops the thread: what it read is on the disk already.
    pub fn stop(mut self) {
        self.stop_requested.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take()
            && thread.join().is_err()
        {
            crate::log_error!("{COIN_STATS_INDEX_NAME}: its thread stopped on a panic");
        }
    }
}

/// The directory of the index for a node whose state file is `state_file`.
#[must_use]
pub fn index_directory_beside(state_file: &Path) -> PathBuf {
    let state_directory = state_file.parent().unwrap_or_else(|| Path::new("."));
    state_directory.join(INDEX_DIRECTORY)
}
