//! The address index (`-addressindex`): the block of each transaction, and what each script received
//! and spent in each block, kept by a node that deletes its old blocks.
//!
//! Both are read as the blocks connect, when their transactions and the coins they spend are in memory
//! ([`buffer`]), then written in sorted files that never change ([`table_file`], [`pages`]), put
//! together as they come ([`merging`]). The script and the transaction are known by a short key
//! ([`keys`]). The content of a transaction is not kept: its block is read, or asked of a peer again
//! ([`crate::old_blocks`]).

mod alignment;
mod block_rows;
mod buffer;
mod catching_up;
mod contents;
mod damage;
mod feed;
mod keys;
mod merging;
pub mod pages;
mod rows;
mod search;
mod table_file;
mod work_times;

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{
    Arc, Mutex, MutexGuard, OnceLock, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard,
};
use std::thread::JoinHandle;

use crate::services::chain_view::PublishedChain;
pub(crate) use alignment::align;
pub use alignment::{AlignmentError, BlockDeleted, refuse_a_snapshot};
pub(crate) use block_rows::BlockConnected;
pub use buffer::{CoinsMismatch, IndexedBlock};
pub use contents::BlockAt;
use contents::IndexContents;
use damage::{Damage, MendRequest};
pub use feed::FeedError;
use feed::WriteJob;
use keys::KeyMaker;
pub use keys::SecretError;
use merging::MergeSignal;
pub use rows::{Coverage, Row, Table};
pub use search::{Movement, ScriptTotals, TransactionPlace};
pub use table_file::TableFileError;
pub use work_times::WorkSoFar;
use work_times::WorkTimes;

/// The index's name, as `getindexinfo` lists it.
pub const ADDRESS_INDEX_NAME: &str = "addressindex";
/// Its directory beside the node's state.
const DIRECTORY: &str = "indexes/address";
/// The buffers on their way to the disk beside the one being written: none, the next one waits full.
const BUFFERS_QUEUED: usize = 0;
/// The mendings asked for at once: the thread that connects the blocks waits for its own.
const MENDINGS_QUEUED: usize = 1;

/// When the rows leave the memory, and when their files are put together.
#[derive(Debug, Clone, Copy)]
struct Sizes {
    /// The amounts gathered before they are sorted and written, and the transactions at most.
    full_movements: usize,
    /// The blocks gathered at most, those of the first years being nearly empty.
    full_blocks: usize,
    /// The files put together at once, once the node has reached the tip.
    files_gathered: usize,
    /// The same before: more than a synchronization writes, whose files are all put together at its end, so
    /// that each row is written twice and no more.
    files_gathered_before_the_tip: usize,
}

impl Sizes {
    /// 64 MB of amounts, 250 to 400 blocks of these last years, and 16 MB of transactions.
    const USUAL: Sizes = Sizes {
        full_movements: 4_000_000,
        full_blocks: buffer::MOST_BLOCKS,
        files_gathered: 64,
        files_gathered_before_the_tip: 2_000,
    };
}

/// Why the index cannot be opened, written or read.
#[derive(Debug)]
pub enum IndexError {
    /// Its directory cannot be read or written.
    Directory { path: PathBuf, source: io::Error },
    /// The secret of its keys.
    Secret(SecretError),
    /// One of its files.
    File(TableFileError),
    /// The keys of a file were made under another secret: that of the directory was lost or replaced.
    AnotherSecret { path: PathBuf },
    /// Two files hold the same blocks.
    OverlappingFiles { first: PathBuf, second: PathBuf },
    /// One of its threads cannot start.
    Thread(io::Error),
    /// A write failed before: the reason of the first one.
    Stopped { reason: String },
}

impl From<TableFileError> for IndexError {
    fn from(error: TableFileError) -> IndexError {
        IndexError::File(error)
    }
}

impl fmt::Display for IndexError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IndexError::Directory { path, source } => {
                write!(formatter, "address index, {}: {source}", path.display())
            }
            IndexError::Secret(error) => write!(formatter, "address index: {error}"),
            IndexError::File(error) => write!(formatter, "{error}"),
            IndexError::AnotherSecret { path } => write!(
                formatter,
                "address index: {} was written with another secret than the one beside it. {}",
                path.display(),
                keys::what_to_do_of_a_lost_secret(path)
            ),
            IndexError::OverlappingFiles { first, second } => write!(
                formatter,
                "address index: {} and {} hold the same blocks",
                first.display(),
                second.display()
            ),
            IndexError::Thread(error) => write!(formatter, "address index, its threads: {error}"),
            IndexError::Stopped { reason } => write!(formatter, "address index: {reason}"),
        }
    }
}

impl std::error::Error for IndexError {}

/// The index, shared by whoever connects the blocks, its two threads and the interfaces.
#[derive(Debug)]
pub struct AddressIndex {
    directory: PathBuf,
    keys: KeyMaker,
    sizes: Sizes,
    contents: RwLock<IndexContents>,
    write_jobs: SyncSender<WriteJob>,
    merge_signal: MergeSignal,
    is_stopping: AtomicBool,
    work_times: WorkTimes,
    /// Whether the files were put together since the start, once the node had reached the tip.
    is_tidied: AtomicBool,
    /// Why nothing is written any more, once a write failed.
    failure: Mutex<Option<String>>,
    /// Why the old blocks missing are not read any more, once one of them did not read.
    old_blocks_out: OnceLock<String>,
    /// To the thread that reads the old blocks: what must be read again.
    mend_requests: SyncSender<MendRequest>,
    /// The damaged files left out at the start, until the blocks they held are known to be there to read again.
    damages_at_the_start: Mutex<Vec<Damage>>,
    /// A damage met by who only reads, to mend with the next block.
    noted_damage: Mutex<Option<Damage>>,
    /// Why the index takes no block any more, after a damage that the node cannot mend.
    stopped_by: Mutex<Option<String>>,
}

/// The index's directory beside `state_file`.
#[must_use]
pub fn directory_beside(state_file: &Path) -> PathBuf {
    let state_directory = state_file.parent().unwrap_or_else(|| Path::new("."));
    state_directory.join(DIRECTORY)
}

/// The index with its threads: one writes, another puts the files together, the last reads the old
/// blocks of a node that has them and never gave them.
#[derive(Debug)]
pub struct RunningAddressIndex {
    pub index: Arc<AddressIndex>,
    threads: Vec<JoinHandle<()>>,
}

impl RunningAddressIndex {
    /// Opens the index in `directory`, made if it is not there, and starts its threads; the blocks it
    /// misses are read out of `chain` as long as that one has them, those of a damaged file too.
    ///
    /// # Errors
    ///
    /// [`IndexError`].
    pub fn start(
        directory: &Path,
        chain: PublishedChain,
    ) -> Result<RunningAddressIndex, IndexError> {
        let started = RunningAddressIndex::start_with(directory, chain.clone(), Sizes::USUAL);
        let damage = started.as_ref().err().and_then(IndexError::damage);
        match damage {
            Some(damage) => RunningAddressIndex::start_despite(damage, directory, chain),
            None => started,
        }
    }

    fn start_with(
        directory: &Path,
        chain: PublishedChain,
        sizes: Sizes,
    ) -> Result<RunningAddressIndex, IndexError> {
        let keys = open_keys(directory)?;
        let contents = IndexContents::open(directory, keys.tag())?;
        let (index, work) = AddressIndex::new(directory, keys, sizes, contents);
        index.cut_files_past_their_lane()?;
        RunningAddressIndex::with_threads(index, work, chain)
    }

    /// Starts an index in which `damage` was found, and maybe others. The damaged files are left where they are: their blocks are read
    /// again once the node has shown that it holds them ([`align`]).
    fn start_despite(
        damage: Damage,
        directory: &Path,
        chain: PublishedChain,
    ) -> Result<RunningAddressIndex, IndexError> {
        let keys = open_keys(directory)?;
        let (contents, mut damages) = IndexContents::open_what_is_whole(directory, keys.tag())?;
        // One found by reading a file further than its opening does.
        if !damages.contains(&damage) {
            damages.push(damage);
        }
        let (index, work) = AddressIndex::new(directory, keys, Sizes::USUAL, contents);
        *index.lock_damages_at_the_start() = damages;
        RunningAddressIndex::with_threads(index, work, chain)
    }

    fn with_threads(
        index: Arc<AddressIndex>,
        work: WorkOfTheThreads,
        chain: PublishedChain,
    ) -> Result<RunningAddressIndex, IndexError> {
        let WorkOfTheThreads {
            write_jobs,
            mend_requests,
        } = work;
        let threads = vec![
            start_thread("b2050-addresses", &index, move |index| {
                index.write_until_stopped(&write_jobs);
            })?,
            start_thread("b2050-addr-merge", &index, |index| {
                index.merge_until_stopped();
            })?,
            start_thread("b2050-addr-past", &index, move |index| {
                index.catch_up_until_stopped(&chain, &mend_requests);
            })?,
        ];
        Ok(RunningAddressIndex { index, threads })
    }

    /// Stops the threads. What was brought to the disk stays, a merge begun starts again another time,
    /// and the rows of the blocks connected since are read again with them.
    pub fn stop(self) {
        self.index.is_stopping.store(true, Ordering::Release);
        self.index.merge_signal.wake();
        // The thread may be gone after a failure: it has nothing left to stop.
        self.index.write_jobs.send(WriteJob::Stop).ok();
        for thread in self.threads {
            if thread.join().is_err() {
                crate::log_error!("address index: one of its threads ended abruptly");
            }
        }
    }
}

/// What the threads of the index are asked, each at its end.
struct WorkOfTheThreads {
    write_jobs: Receiver<WriteJob>,
    mend_requests: Receiver<MendRequest>,
}

/// The keys of the index in `directory`, made with it if it is not there.
fn open_keys(directory: &Path) -> Result<KeyMaker, IndexError> {
    std::fs::create_dir_all(directory).map_err(|source| IndexError::Directory {
        path: directory.to_path_buf(),
        source,
    })?;
    KeyMaker::open(directory).map_err(IndexError::Secret)
}

fn start_thread(
    name: &str,
    index: &Arc<AddressIndex>,
    work: impl FnOnce(&AddressIndex) + Send + 'static,
) -> Result<JoinHandle<()>, IndexError> {
    let index = Arc::clone(index);
    std::thread::Builder::new()
        .name(name.to_owned())
        .spawn(move || work(&index))
        .map_err(IndexError::Thread)
}

impl AddressIndex {
    fn new(
        directory: &Path,
        keys: KeyMaker,
        sizes: Sizes,
        contents: IndexContents,
    ) -> (Arc<AddressIndex>, WorkOfTheThreads) {
        let (write_jobs, jobs) = sync_channel(BUFFERS_QUEUED);
        let (mend_requests, requests) = sync_channel(MENDINGS_QUEUED);
        let index = AddressIndex {
            directory: directory.to_path_buf(),
            keys,
            sizes,
            contents: RwLock::new(contents),
            write_jobs,
            merge_signal: MergeSignal::default(),
            is_stopping: AtomicBool::new(false),
            work_times: WorkTimes::default(),
            is_tidied: AtomicBool::new(false),
            failure: Mutex::new(None),
            old_blocks_out: OnceLock::new(),
            mend_requests,
            damages_at_the_start: Mutex::default(),
            noted_damage: Mutex::default(),
            stopped_by: Mutex::default(),
        };
        let work = WorkOfTheThreads {
            write_jobs: jobs,
            mend_requests: requests,
        };
        (Arc::new(index), work)
    }

    /// The last block up to which it has every one.
    #[must_use]
    pub fn whole_up_to(&self) -> Option<BlockAt> {
        self.read_contents().whole_up_to()
    }

    /// The bytes of its files.
    #[must_use]
    pub fn disk_bytes(&self) -> u64 {
        self.read_contents().disk_bytes()
    }

    /// Whether it has the block `place`, as far as it can tell: of a block that no branch can replace any
    /// more, it keeps no hash.
    pub(crate) fn has(&self, place: BlockAt) -> bool {
        let contents = self.read_contents();
        contents.covers(place.height)
            && contents
                .hash_at(place.height)
                .is_none_or(|block_hash| block_hash == place.block_hash)
    }

    /// The files whose last block is at `height` or under it, each with that block, the highest first.
    pub(super) fn ends_of_files_down_from(&self, height: u32) -> Vec<(PathBuf, BlockAt)> {
        let mut ends = Vec::new();
        for file in self.read_contents().every_file() {
            let coverage = file.contents().coverage;
            if coverage.last_height <= height {
                let last_block = BlockAt {
                    height: coverage.last_height,
                    block_hash: coverage.last_block,
                };
                ends.push((file.path().to_path_buf(), last_block));
            }
        }
        ends.sort_by_key(|(_path, end)| std::cmp::Reverse(end.height));
        ends
    }

    /// Whether no block is missing under `height`.
    pub(crate) fn has_every_block_under(&self, height: u32) -> bool {
        self.read_contents().first_missing() >= height
    }

    /// The first block missing under others it has.
    fn first_missing(&self) -> Option<u32> {
        let contents = self.read_contents();
        let height = contents.first_missing();
        contents.is_before_the_last_lane(height).then_some(height)
    }

    fn is_stopping(&self) -> bool {
        self.is_stopping.load(Ordering::Acquire)
    }

    fn read_contents(&self) -> RwLockReadGuard<'_, IndexContents> {
        // Each change leaves the contents whole: a thread that panicked did not cut one.
        self.contents.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write_contents(&self) -> RwLockWriteGuard<'_, IndexContents> {
        self.contents
            .write()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn lock_failure(&self) -> MutexGuard<'_, Option<String>> {
        self.failure.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn lock_damages_at_the_start(&self) -> MutexGuard<'_, Vec<Damage>> {
        self.damages_at_the_start
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn take_damages_at_the_start(&self) -> Vec<Damage> {
        std::mem::take(&mut *self.lock_damages_at_the_start())
    }

    fn lock_noted_damage(&self) -> MutexGuard<'_, Option<Damage>> {
        self.noted_damage
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn lock_stopped_by(&self) -> MutexGuard<'_, Option<String>> {
        self.stopped_by
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The first height that the series of blocks from the first one does not have.
    fn end_of_the_first_series(&self) -> u32 {
        self.read_contents().first_missing()
    }

    fn probe_memory(&self) {
        let owner = crate::memory_owners::MemoryOwner::AddressIndex;
        crate::memory_owners::record_usize(owner, self.read_contents().heap_bytes());
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "a failure is the test failure, with its location"
)]
mod tests;
