//! The storage of validated batches on threads of its own: one batch is written, with its undo data,
//! while the records of the next are made and the one after is validated.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::thread::{self, Scope, ScopedJoinHandle};
use std::{fmt, io};

use bitcoin2050_primitives::BlockHash;
use bitcoin2050_validation::UndoRecord;
use bitcoin2050_validation::chain::BlockBatch;

use crate::block_memory::block_heap_bytes;
use crate::blocks_to_store::{BlocksToStore, LastBlocksHeld, StoringRule};
use crate::cache_flush::bytes_of;
use crate::chainstate_share::ChainstateRole;
use crate::memory_owners::{self, MemoryOwner};
use crate::storage::NodeStorage;
use crate::storage::batch_records::{BatchRecords, uncompressed_records};
use crate::storage::block_index::BlockIndexEntry;
use crate::storage::prune::{FilesTold, PruneError, PruneReport};
use crate::storage_sink::{BlocksPublication, RecordMadeAhead, SinkError, StorageSink};

/// Validated batches queued before their records are made: with the one whose records are being made and
/// the one being written, the validation never waits unless the disk falls three batches behind.
const QUEUED_BATCHES: usize = 1;
/// Batches queued between the making of their records and their writing: none, each is handed over once
/// the one before it is written, so that no more than those three are in memory.
const BATCHES_WITH_RECORDS_QUEUED: usize = 0;
/// The threads' names, as the system shows them.
const RECORDS_THREAD_NAME: &str = "b2050-batches";
const WRITING_THREAD_NAME: &str = "b2050-storage";

/// What the storage thread is asked to do, in order.
enum StorageJob {
    /// Keep one validated batch, and what disconnecting each of its blocks needs; the memory they
    /// hold, counted in the gauge until they are written.
    Batch {
        batch: BlockBatch,
        undo_records: Vec<UndoRecord>,
        held_bytes: usize,
    },
    /// Make every batch kept so far durable, then answer: a write of the state stands on them, in
    /// the order (the block files and the index, then the coins).
    Flush {
        answer: SyncSender<Result<(), SinkError>>,
    },
    /// Prune the block and undo files down to `target_bytes`, less the room of `blocks_to_come`, never a block above
    /// `last_prunable_height`, then answer
    Prune {
        target_bytes: u64,
        last_prunable_height: u32,
        blocks_to_come: u32,
        answer: SyncSender<Result<PruneReport, PruneError>>,
    },
    /// Answer what the index holds of each block of `block_hashes`, and the bytes of the block and
    /// undo files.
    Snapshot {
        block_hashes: Vec<BlockHash>,
        answer: SyncSender<StorageSnapshot>,
    },
    /// Publish every batch kept so far, then answer.
    Show { answer: SyncSender<()> },
    /// Forget from memory the entries of pruned blocks that a snapshot answered, when the storage
    /// lets them go ([`NodeStorage::forget_pruned_entries`]).
    ForgetPruned,
}

/// A job on its way to the thread that writes.
struct WritingJob {
    job: StorageJob,
    /// The record of each block of a batch, those made already.
    made_ahead: Vec<RecordMadeAhead>,
}

/// What the storage holds of some blocks, and the bytes of its files: what the sync publishes and
/// serves at a checkpoint while the storage is on its thread.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StorageSnapshot {
    /// The index entries of the blocks asked for that the index holds.
    pub entries: HashMap<BlockHash, BlockIndexEntry>,
    /// The bytes of the block and undo files.
    pub usage_bytes: u64,
}

/// Why the storage thread stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StorageThreadError {
    /// A batch could not be stored.
    Sink(SinkError),
    /// The thread ended without handing the storage back: a fault of the node.
    Lost,
    /// The system gave no thread: the storage was closed, no batch was stored.
    NotStarted {
        /// The kind of the refusal.
        kind: io::ErrorKind,
    },
}

impl fmt::Display for StorageThreadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StorageThreadError::Sink(sink_error) => write!(formatter, "{sink_error}"),
            StorageThreadError::Lost => formatter.write_str("the storage thread ended abruptly"),
            StorageThreadError::NotStarted { kind } => {
                write!(
                    formatter,
                    "the system gives no thread to the storage: {kind}"
                )
            }
        }
    }
}

impl std::error::Error for StorageThreadError {}

/// The validation's end of the storage thread: each validated batch goes down a bounded channel,
/// its bytes moved, never copied.
pub struct ThreadedStore {
    jobs: SyncSender<StorageJob>,
    queue: Arc<StorageQueueGauge>,
}

/// The memory of the batches the storage thread holds, queued or being written, shared by both ends
/// of the channel and set in the memory probe's gauge of its chainstate.
struct StorageQueueGauge {
    held_bytes: AtomicUsize,
    owner: MemoryOwner,
}

impl StorageQueueGauge {
    /// Counts a batch of `bytes` handed to the thread; the memory held now.
    fn add(&self, bytes: usize) -> usize {
        let held_bytes = self
            .held_bytes
            .fetch_add(bytes, Ordering::Relaxed)
            .saturating_add(bytes);
        memory_owners::record_usize(self.owner, held_bytes);
        held_bytes
    }

    /// Counts a batch of `bytes` written and dropped; the memory held now.
    fn remove(&self, bytes: usize) -> usize {
        let held_bytes = self
            .held_bytes
            .fetch_sub(bytes, Ordering::Relaxed)
            .saturating_sub(bytes);
        memory_owners::record_usize(self.owner, held_bytes);
        held_bytes
    }
}

/// The memory a validated batch holds: each block's bytes, and the decoded block and the spent
/// coins its undo record keeps (its changes are not counted).
fn batch_held_bytes(batch: &BlockBatch, undo_records: &[UndoRecord]) -> usize {
    let mut held_bytes: usize = 0;
    for block_bytes in batch.blocks() {
        held_bytes = held_bytes.saturating_add(block_bytes.capacity());
    }
    for undo_record in undo_records {
        let connected = undo_record.block();
        let decoded_bytes = block_heap_bytes(connected.checked().block());
        held_bytes = held_bytes
            .saturating_add(decoded_bytes)
            .saturating_add(connected.spent_bytes());
    }
    held_bytes
}

/// The storage's threads, while they run. Without either of them nothing is stored: a batch sent finds
/// the channel hung up.
pub struct StorageThread<'scope> {
    /// Makes the records of the batches, and hands them on.
    records: io::Result<ScopedJoinHandle<'scope, ()>>,
    /// Writes them.
    writing: io::Result<ScopedJoinHandle<'scope, (NodeStorage, Result<(), SinkError>)>>,
}

/// Which batches have their records made ahead of their writing.
struct RecordsWanted {
    /// Whether the storage writes compact records: plain ones are the blocks as they are.
    is_compact: bool,
    /// The blocks held back are not written, or not yet.
    held: LastBlocksHeld,
    /// The records of the blocks under this height are not compressed.
    compressed_from_height: u32,
}

/// How the records of a batch are made ahead of their writing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecordsMade {
    /// They are not.
    None,
    /// As the blocks are: pruning deletes them before long.
    Uncompressed,
    Compressed,
}

impl RecordsWanted {
    fn for_batch(&self, batch: &BlockBatch) -> RecordsMade {
        let block_count = u32::try_from(batch.len()).unwrap_or(u32::MAX);
        let end_height = batch.first_height().saturating_add(block_count);
        let last_height = end_height.saturating_sub(1);
        let mean_block_bytes = bytes_of(batch) / u64::from(block_count.max(1));
        if !self.is_compact || self.held.holds_back(last_height, mean_block_bytes) {
            return RecordsMade::None;
        }
        if last_height < self.compressed_from_height {
            return RecordsMade::Uncompressed;
        }
        RecordsMade::Compressed
    }
}

/// What a chainstate stores of its blocks, how, and where it publishes them.
#[derive(Clone)]
pub(crate) struct StoredBlocks<'session> {
    /// Those that it writes.
    pub(crate) rule: StoringRule,
    /// The first height whose record is compressed: pruning deletes the blocks under it before the sync
    /// ends, and compressing them would be for nothing.
    pub(crate) compressed_from_height: u32,
    /// Where the batches are published before their state is written ([`StorageSink::show_what_is_stored`]);
    /// nowhere without interfaces.
    pub(crate) publication: Option<BlocksPublication<'session>>,
    /// Where it tells what its files take, when somebody looks after their room.
    pub(crate) files: Option<Arc<FilesTold>>,
}

/// Starts the storage thread on `storage`, the active chainstate's, within `scope`: the store the
/// validation writes to, and the thread to join for the storage back.
#[must_use]
pub fn start_storage_thread<'scope>(
    scope: &'scope Scope<'scope, '_>,
    storage: NodeStorage,
) -> (ThreadedStore, StorageThread<'scope>) {
    let every_block = StoredBlocks {
        rule: StoringRule::alone(BlocksToStore::Every),
        compressed_from_height: 0,
        publication: None,
        files: None,
    };
    start_storage_thread_of(scope, storage, ChainstateRole::Active, every_block)
}

/// [`start_storage_thread`] for the chainstate of `role`, whose tip lines its storage sink writes
/// as that role does ([`StorageSink::of_chainstate`]), and which writes the blocks that `stored`
/// says.
#[must_use]
pub(crate) fn start_storage_thread_of<'scope>(
    scope: &'scope Scope<'scope, '_>,
    storage: NodeStorage,
    role: ChainstateRole,
    stored: StoredBlocks<'scope>,
) -> (ThreadedStore, StorageThread<'scope>) {
    let (jobs, received_jobs) = sync_channel(QUEUED_BATCHES);
    let (writing_jobs, received_writing_jobs) = sync_channel(BATCHES_WITH_RECORDS_QUEUED);
    let wanted = RecordsWanted {
        is_compact: storage.writes_compact_records(),
        held: LastBlocksHeld::under(stored.rule.clone()),
        compressed_from_height: stored.compressed_from_height,
    };
    let queue = Arc::new(StorageQueueGauge {
        held_bytes: AtomicUsize::new(0),
        owner: MemoryOwner::batches_to_store_of(role),
    });
    let writing_queue = Arc::clone(&queue);
    let writing = thread::Builder::new()
        .name(WRITING_THREAD_NAME.to_owned())
        .spawn_scoped(scope, move || {
            let received = &received_writing_jobs;
            store_every_batch(storage, received, (role, stored), &writing_queue)
        });
    let records_queue = Arc::clone(&queue);
    let records = thread::Builder::new()
        .name(RECORDS_THREAD_NAME.to_owned())
        .spawn_scoped(scope, move || {
            make_records_until_hung_up(&wanted, &received_jobs, &writing_jobs, &records_queue);
        });
    (
        ThreadedStore { jobs, queue },
        StorageThread { records, writing },
    )
}

impl StorageThread<'_> {
    /// Waits until every batch sent is stored; the storage back, and the first fault.
    ///
    /// # Errors
    ///
    /// [`StorageThreadError::NotStarted`] when the system gave no thread;
    /// [`StorageThreadError::Lost`] when it panicked: the storage is gone with it.
    pub fn join(self) -> Result<(NodeStorage, Result<(), SinkError>), StorageThreadError> {
        let not_started = |refusal: io::Error| StorageThreadError::NotStarted {
            kind: refusal.kind(),
        };
        let writing = self.writing.map_err(not_started)?;
        let stored = writing.join().map_err(|_| StorageThreadError::Lost)?;
        let records = self.records.map_err(not_started)?;
        records.join().map_err(|_| StorageThreadError::Lost)?;
        Ok(stored)
    }
}

/// The first thread: makes the records of each batch, and hands every job on in the order it came,
/// until the validation hangs up, or the thread that writes does, on a fault of its own that comes when it
/// is joined.
fn make_records_until_hung_up(
    wanted: &RecordsWanted,
    jobs: &Receiver<StorageJob>,
    writing_jobs: &SyncSender<WritingJob>,
    queue: &StorageQueueGauge,
) {
    let mut batch_records = BatchRecords::default();
    for mut job in jobs {
        let mut made_ahead = Vec::new();
        if let StorageJob::Batch {
            batch, held_bytes, ..
        } = &mut job
        {
            made_ahead = match wanted.for_batch(batch) {
                RecordsMade::None => Vec::new(),
                RecordsMade::Uncompressed => uncompressed_records(batch.blocks()),
                RecordsMade::Compressed => batch_records.make(batch.blocks()),
            };
            let record_bytes = record_bytes_of(&made_ahead);
            queue.add(record_bytes);
            *held_bytes = held_bytes.saturating_add(record_bytes);
        }
        if writing_jobs.send(WritingJob { job, made_ahead }).is_err() {
            return;
        }
    }
}

/// The memory the records made ahead hold.
fn record_bytes_of(made_ahead: &[RecordMadeAhead]) -> usize {
    let mut record_bytes: usize = 0;
    for record in made_ahead.iter().flatten() {
        record_bytes = record_bytes.saturating_add(record.held_bytes());
    }
    record_bytes
}

/// The second thread: stores each batch in order until the first one hangs up, or until a batch fails,
/// which hangs up the channels and so stops the validation.
fn store_every_batch(
    mut storage: NodeStorage,
    jobs: &Receiver<WritingJob>,
    (role, stored): (ChainstateRole, StoredBlocks<'_>),
    queue: &StorageQueueGauge,
) -> (NodeStorage, Result<(), SinkError>) {
    let outcome = StorageSink::of_chainstate(Some(&mut storage), role).and_then(|sink| {
        let sink = sink.storing(stored.rule).publishing(stored.publication);
        store_until_hung_up(sink, jobs, queue, stored.files.as_deref())
    });
    (storage, outcome)
}

/// Tells `files`, if somebody asked for it, what the storage of `sink` takes now.
fn tell_files(files: Option<&FilesTold>, sink: &mut StorageSink<'_>) {
    if let (Some(files), Some(storage)) = (files, sink.storage_mut()) {
        files.note(storage);
    }
}

fn store_until_hung_up(
    mut sink: StorageSink<'_>,
    jobs: &Receiver<WritingJob>,
    queue: &StorageQueueGauge,
    files: Option<&FilesTold>,
) -> Result<(), SinkError> {
    tell_files(files, &mut sink);
    while let Ok(WritingJob { job, made_ahead }) = jobs.recv() {
        match job {
            StorageJob::Batch {
                batch,
                undo_records,
                held_bytes,
            } => {
                let stored = sink.store_batch(&batch, &undo_records, made_ahead);
                drop(undo_records);
                drop(batch);
                queue.remove(held_bytes);
                stored?;
                tell_files(files, &mut sink);
            }
            StorageJob::Flush { answer } => {
                let flushed = sink.flush_storage();
                // An asker gone is a validation that stopped: its own error comes when the thread
                // is joined, and the flush's failure, if any, below.
                answer.send(flushed.clone()).ok();
                flushed?;
            }
            StorageJob::Prune {
                target_bytes,
                last_prunable_height,
                blocks_to_come,
                answer,
            } => {
                let pruned = match sink.storage_mut() {
                    Some(node_storage) => node_storage.prune_before(
                        target_bytes,
                        last_prunable_height,
                        blocks_to_come,
                    ),
                    None => Ok(PruneReport::default()),
                };
                tell_files(files, &mut sink);
                // An asker gone is a validation that stopped: its own error comes later.
                answer.send(pruned).ok();
            }
            StorageJob::Snapshot {
                block_hashes,
                answer,
            } => {
                let snapshot = snapshot_of(sink.storage_mut(), &block_hashes);
                // An asker gone is a validation that stopped: nothing waits for it.
                answer.send(snapshot).ok();
            }
            StorageJob::Show { answer } => {
                sink.show_what_is_stored();
                // An asker gone is a validation that stopped: nothing waits for it.
                answer.send(()).ok();
            }
            StorageJob::ForgetPruned => {
                if let Some(node_storage) = sink.storage_mut() {
                    node_storage.forget_pruned_entries();
                }
            }
        }
    }
    sink.write_blocks_held()
}

impl ThreadedStore {
    /// Hands `batch` and its undo records to the storage thread.
    ///
    /// # Errors
    ///
    /// [`SinkError::StorageThreadStopped`].
    pub fn store_batch(
        &mut self,
        batch: BlockBatch,
        undo_records: Vec<UndoRecord>,
    ) -> Result<(), SinkError> {
        let held_bytes = batch_held_bytes(&batch, &undo_records);
        self.queue.add(held_bytes);
        let job = StorageJob::Batch {
            batch,
            undo_records,
            held_bytes,
        };
        let sent = self.jobs.send(job);
        if sent.is_err() {
            // The job came back with the error and is dropped here: its memory is gone.
            self.queue.remove(held_bytes);
        }
        sent.map_err(|_| SinkError::StorageThreadStopped)
    }
}

/// What `storage` holds of `block_hashes`, and the bytes of its files.
fn snapshot_of(storage: Option<&mut NodeStorage>, block_hashes: &[BlockHash]) -> StorageSnapshot {
    let Some(storage) = storage else {
        return StorageSnapshot::default();
    };
    let mut entries = HashMap::with_capacity(block_hashes.len());
    for block_hash in block_hashes {
        if let Some(entry) = storage.index().entry(block_hash) {
            entries.insert(*block_hash, entry);
        }
    }
    StorageSnapshot {
        entries,
        usage_bytes: storage.current_usage_bytes(),
    }
}

impl ThreadedStore {
    /// Prunes the block files to `target_bytes`, none above `last_prunable_height`, once every
    /// batch sent so far is stored (the thread's prune job); the report of what was pruned.
    ///
    /// # Errors
    ///
    /// The outer error: [`SinkError::StorageThreadStopped`] when the thread stopped before
    /// answering; the inner one: the prune's failure.
    pub fn prune_stored(
        &mut self,
        target_bytes: u64,
        last_prunable_height: u32,
    ) -> Result<Result<PruneReport, PruneError>, SinkError> {
        self.prune_stored_before(target_bytes, last_prunable_height, 0)
    }

    /// As [`ThreadedStore::prune_stored`], and leaves room for `blocks_to_come` ([`NodeStorage::prune_before`]).
    ///
    /// # Errors
    ///
    /// As [`ThreadedStore::prune_stored`].
    pub fn prune_stored_before(
        &mut self,
        target_bytes: u64,
        last_prunable_height: u32,
        blocks_to_come: u32,
    ) -> Result<Result<PruneReport, PruneError>, SinkError> {
        let (answer, answered) = sync_channel(1);
        let job = StorageJob::Prune {
            target_bytes,
            last_prunable_height,
            blocks_to_come,
            answer,
        };
        self.jobs
            .send(job)
            .map_err(|_| SinkError::StorageThreadStopped)?;
        answered.recv().map_err(|_| SinkError::StorageThreadStopped)
    }

    /// What the storage holds of `block_hashes`, and the bytes of its files, once every batch sent
    /// so far is stored.
    ///
    /// # Errors
    ///
    /// [`SinkError::StorageThreadStopped`] when the thread stopped before answering.
    pub fn snapshot(&mut self, block_hashes: Vec<BlockHash>) -> Result<StorageSnapshot, SinkError> {
        let (answer, answered) = sync_channel(1);
        let job = StorageJob::Snapshot {
            block_hashes,
            answer,
        };
        self.jobs
            .send(job)
            .map_err(|_| SinkError::StorageThreadStopped)?;
        answered.recv().map_err(|_| SinkError::StorageThreadStopped)
    }

    /// Publishes every batch sent so far, once it is stored, and waits for that.
    ///
    /// # Errors
    ///
    /// [`SinkError::StorageThreadStopped`] when the thread stopped before answering.
    pub(crate) fn show_what_is_stored(&mut self) -> Result<(), SinkError> {
        let (answer, answered) = sync_channel(1);
        self.jobs
            .send(StorageJob::Show { answer })
            .map_err(|_| SinkError::StorageThreadStopped)?;
        answered.recv().map_err(|_| SinkError::StorageThreadStopped)
    }

    /// Lets the storage forget the entries of its pruned blocks, now that they are published.
    ///
    /// # Errors
    ///
    /// [`SinkError::StorageThreadStopped`].
    pub fn forget_pruned_entries(&mut self) -> Result<(), SinkError> {
        self.jobs
            .send(StorageJob::ForgetPruned)
            .map_err(|_| SinkError::StorageThreadStopped)
    }

    /// Waits until every batch sent so far is stored and made durable.
    ///
    /// # Errors
    ///
    /// The storage's failure to sync, or [`SinkError::StorageThreadStopped`] when the thread
    /// stopped before answering (its own error comes when it is joined).
    pub fn flush_stored_batches(&mut self) -> Result<(), SinkError> {
        self.start_flush()?.wait()
    }

    /// Asks for every batch sent so far to be stored and made durable, and returns what waits for it.
    ///
    /// # Errors
    ///
    /// [`SinkError::StorageThreadStopped`].
    pub fn start_flush(&mut self) -> Result<BlocksDurable, SinkError> {
        let (answer, answered) = sync_channel(1);
        self.jobs
            .send(StorageJob::Flush { answer })
            .map_err(|_| SinkError::StorageThreadStopped)?;
        Ok(BlocksDurable::told_by(answered))
    }

    /// Another end of the same storage thread, for another thread: the storage ends once both hung up.
    pub(crate) fn another_end(&self) -> ThreadedStore {
        ThreadedStore {
            jobs: self.jobs.clone(),
            queue: Arc::clone(&self.queue),
        }
    }
}

/// The batches sent to the storage thread before a flush, on their way to the disk.
#[derive(Debug)]
pub struct BlocksDurable {
    answered: Receiver<Result<(), SinkError>>,
}

impl BlocksDurable {
    /// Those `answered` tells of, by whoever stores them.
    #[must_use]
    pub fn told_by(answered: Receiver<Result<(), SinkError>>) -> BlocksDurable {
        BlocksDurable { answered }
    }

    /// Waits until they are durable.
    ///
    /// # Errors
    ///
    /// The storage's failure to sync, or [`SinkError::StorageThreadStopped`] when the thread
    /// stopped before answering (its own error comes when it is joined).
    pub fn wait(self) -> Result<(), SinkError> {
        self.answered
            .recv()
            .map_err(|_| SinkError::StorageThreadStopped)?
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc::sync_channel;
    use std::thread;
    use std::time::Duration;

    use bitcoin2050_block_files::NetworkMagic;
    use bitcoin2050_primitives::constants::BLOCK_HEADER_SIZE_BYTES;
    use bitcoin2050_validation::chain::BlockBatch;

    use super::{
        RecordsMade, RecordsWanted, StorageJob, StorageQueueGauge, WritingJob,
        make_records_until_hung_up, record_bytes_of, start_storage_thread,
    };
    use crate::blocks_to_store::{BlocksToStore, LastBlocksHeld, StoringRule};
    use crate::clock::Instant;
    use crate::memory_owners::MemoryOwner;
    use crate::storage::NodeStorage;
    use crate::storage_sink::SinkError;

    const PATIENCE: Duration = Duration::from_secs(60);

    fn storage_in(name: &str) -> (NodeStorage, PathBuf) {
        let directory = crate::test_folders::own_folder()
            .join(format!("node-storage-thread-{}-{name}", std::process::id()));
        let storage = NodeStorage::open(&directory, NetworkMagic::REGTEST).unwrap();
        (storage, directory)
    }

    /// A batch of `block_count` blocks of zeros, no longer than a header.
    fn batch_of(block_count: usize) -> BlockBatch {
        let mut batch = BlockBatch::starting_at(1);
        for _ in 0..block_count {
            batch.push(vec![0; BLOCK_HEADER_SIZE_BYTES]).unwrap();
        }
        batch
    }

    #[test]
    fn passing_an_empty_batch_is_stored_and_the_storage_comes_back() {
        let (storage, directory) = storage_in("empty-batch");

        let joined = thread::scope(|scope| {
            let (mut store, storage_thread) = start_storage_thread(scope, storage);
            store.store_batch(batch_of(0), Vec::new()).unwrap();
            drop(store);
            storage_thread.join()
        });

        let (handed_back, stored) = joined.unwrap();
        assert_eq!(stored, Ok(()));
        assert_eq!(handed_back.directory(), directory.as_path());
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// A flush asked after a batch answers once the batch is stored and synced, and the thread goes
    /// on.
    #[test]
    fn passing_a_flush_answers_after_the_batches_before_it() {
        let (storage, directory) = storage_in("flush");

        let joined = thread::scope(|scope| {
            let (mut store, storage_thread) = start_storage_thread(scope, storage);
            store.store_batch(batch_of(0), Vec::new()).unwrap();
            assert_eq!(store.flush_stored_batches(), Ok(()));
            store.store_batch(batch_of(0), Vec::new()).unwrap();
            drop(store);
            storage_thread.join()
        });

        let (_, stored) = joined.unwrap();
        assert_eq!(stored, Ok(()));
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// A flush asked of a thread a refused batch stopped is refused as a stopped thread; the
    /// thread's own error comes when it is joined.
    #[test]
    fn breaking_a_flush_after_a_refused_batch_finds_the_thread_stopped() {
        let (storage, directory) = storage_in("flush-after-refusal");

        let joined = thread::scope(|scope| {
            let (mut store, storage_thread) = start_storage_thread(scope, storage);
            store.store_batch(batch_of(2), Vec::new()).unwrap();
            assert_eq!(
                store.flush_stored_batches(),
                Err(SinkError::StorageThreadStopped)
            );
            drop(store);
            storage_thread.join()
        });

        let (_, stored) = joined.unwrap();
        assert!(matches!(stored, Err(SinkError::UndoRecordsMismatch { .. })));
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// A batch the sink refuses stops the thread with the sink's own error.
    #[test]
    fn breaking_a_batch_without_its_undo_records_stops_the_thread_with_the_sinks_error() {
        let (storage, directory) = storage_in("refused-batch");

        let joined = thread::scope(|scope| {
            let (mut store, storage_thread) = start_storage_thread(scope, storage);
            store.store_batch(batch_of(2), Vec::new()).unwrap();
            drop(store);
            storage_thread.join()
        });

        let (_, stored) = joined.unwrap();
        assert_eq!(
            stored,
            Err(SinkError::UndoRecordsMismatch {
                first_height: 1,
                block_count: 2,
                record_count: 0,
            })
        );
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// Without any batch, the storage comes back as it went.
    #[test]
    fn neutral_without_any_batch_the_storage_comes_back_unchanged() {
        let (storage, directory) = storage_in("no-batch");
        let known_before = storage.index().len();

        let joined = thread::scope(|scope| {
            let (store, storage_thread) = start_storage_thread(scope, storage);
            drop(store);
            storage_thread.join()
        });

        let (handed_back, stored) = joined.unwrap();
        assert_eq!(stored, Ok(()));
        assert_eq!(handed_back.index().len(), known_before);
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// Once the thread stopped on a fault, the validation's next batch is refused as the thread
    /// stopped: the validation ends, and the fault comes at the join.
    #[test]
    fn inverse_once_the_thread_stopped_the_next_batch_is_refused() {
        let (storage, directory) = storage_in("after-stop");

        let next_send = thread::scope(|scope| {
            let (mut store, storage_thread) = start_storage_thread(scope, storage);
            store.store_batch(batch_of(1), Vec::new()).unwrap();
            let mut refused = Ok(());
            for _ in 0..3 {
                refused = store.store_batch(batch_of(0), Vec::new());
                if refused.is_err() {
                    break;
                }
            }
            drop(store);
            let (_, stored) = storage_thread.join().unwrap();
            (refused, stored.is_err())
        });

        assert_eq!(next_send, (Err(SinkError::StorageThreadStopped), true));
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// A batch handed to the thread is counted until it is written; the gauge comes back to what it
    /// held before.
    #[test]
    fn derived_the_storage_queue_counts_each_batch_until_it_is_written() {
        let queue = StorageQueueGauge {
            held_bytes: AtomicUsize::new(0),
            owner: MemoryOwner::BackgroundBatchesToStore,
        };
        let mut batch = BlockBatch::starting_at(1);
        for size_bytes in [300, 200] {
            batch.push(vec![0; size_bytes]).unwrap();
        }
        let batch_bytes = super::batch_held_bytes(&batch, &[]);

        let queued = queue.add(batch_bytes);
        let both_queued = queue.add(batch_bytes);
        let one_written = queue.remove(batch_bytes);
        let both_written = queue.remove(batch_bytes);

        assert_eq!(batch_bytes, 500);
        assert_eq!((queued, both_queued), (500, 1_000));
        assert_eq!((one_written, both_written), (500, 0));
    }

    /// A batch large enough for its records to be made ahead, its first block at `first_height`.
    fn heavy_batch_job(first_height: u32) -> StorageJob {
        const BLOCK_BYTES: usize = 700_000;
        let mut batch = BlockBatch::starting_at(first_height);
        for number in 1..=2 {
            batch.push(vec![number; BLOCK_BYTES]).unwrap();
        }
        StorageJob::Batch {
            batch,
            undo_records: Vec::new(),
            held_bytes: 0,
        }
    }

    fn empty_queue() -> StorageQueueGauge {
        StorageQueueGauge {
            held_bytes: AtomicUsize::new(0),
            owner: MemoryOwner::BackgroundBatchesToStore,
        }
    }

    fn compact_records_of(stored: BlocksToStore) -> RecordsWanted {
        RecordsWanted {
            is_compact: true,
            held: LastBlocksHeld::under(StoringRule::alone(stored)),
            compressed_from_height: 0,
        }
    }

    fn first_height_of(job: &StorageJob) -> Option<u32> {
        match job {
            StorageJob::Batch { batch, .. } => Some(batch.first_height()),
            _ => None,
        }
    }

    /// The writing takes a batch and is slow with it: the records of the next one are made meanwhile, and
    /// their memory counted.
    #[test]
    fn passing_the_records_of_a_batch_are_made_while_the_one_before_is_written() {
        let queue = empty_queue();
        let wanted = compact_records_of(BlocksToStore::Every);
        thread::scope(|scope| {
            let (jobs, received_jobs) = sync_channel(1);
            let (writing_jobs, received_writing_jobs) = sync_channel(0);
            let queue = &queue;
            let wanted = &wanted;
            scope.spawn(move || {
                make_records_until_hung_up(wanted, &received_jobs, &writing_jobs, queue);
            });
            jobs.send(heavy_batch_job(1)).unwrap();
            jobs.send(heavy_batch_job(3)).unwrap();

            let being_written: WritingJob = received_writing_jobs.recv().unwrap();
            let bytes_of_one_batch = record_bytes_of(&being_written.made_ahead);
            assert!(being_written.made_ahead.iter().all(Option::is_some));
            assert!(bytes_of_one_batch > 0);
            let started = Instant::now();
            while queue.held_bytes.load(Ordering::Relaxed) < 2 * bytes_of_one_batch {
                assert!(started.elapsed() < PATIENCE, "the next records wait");
                thread::sleep(Duration::from_millis(5));
            }

            let next = received_writing_jobs.recv().unwrap();
            assert_eq!(first_height_of(&next.job), Some(3));
            assert_eq!(next.made_ahead.len(), 2);
            drop(jobs);
        });
    }

    /// A writing that stopped, on a fault of its own, ends the making of the records: the validation then
    /// finds its channel hung up.
    #[test]
    fn breaking_a_writing_that_stopped_ends_the_making_of_the_records() {
        let queue = empty_queue();
        let wanted = compact_records_of(BlocksToStore::Every);
        thread::scope(|scope| {
            let (jobs, received_jobs) = sync_channel(1);
            let (writing_jobs, received_writing_jobs) = sync_channel(0);
            let (queue, wanted) = (&queue, &wanted);
            let making = scope.spawn(move || {
                make_records_until_hung_up(wanted, &received_jobs, &writing_jobs, queue);
            });
            drop(received_writing_jobs);
            jobs.send(heavy_batch_job(1)).unwrap();

            making.join().unwrap();
            let given_back = jobs.send(heavy_batch_job(3)).unwrap_err().0;
            assert_eq!(first_height_of(&given_back), Some(3));
        });
    }

    /// Plain records are the blocks as they are, and blocks held back are not written: nothing is made for
    /// either.
    #[test]
    fn neutral_no_record_is_made_of_plain_blocks_nor_of_those_held_back() {
        let held_under_ten = BlocksToStore::StillRead {
            before_each_write: 6,
            every_from_height: 10,
        };
        let plain = RecordsWanted {
            is_compact: false,
            held: LastBlocksHeld::under(StoringRule::alone(BlocksToStore::Every)),
            compressed_from_height: 0,
        };
        let compact = compact_records_of(held_under_ten);

        assert_eq!(plain.for_batch(&batch_from(1, 1)), RecordsMade::None);
        assert_eq!(compact.for_batch(&batch_from(9, 1)), RecordsMade::None);
        assert_eq!(
            compact.for_batch(&batch_from(10, 1)),
            RecordsMade::Compressed
        );
    }

    /// `block_count` blocks no longer than a header, from `first_height` on.
    fn batch_from(first_height: u32, block_count: usize) -> BlockBatch {
        let mut batch = BlockBatch::starting_at(first_height);
        for _ in 0..block_count {
            batch.push(vec![0; BLOCK_HEADER_SIZE_BYTES]).unwrap();
        }
        batch
    }

    /// The blocks that pruning deletes before the sync ends are not compressed; those of a batch that holds
    /// one that stays all are.
    #[test]
    fn inverse_only_the_blocks_that_stay_are_compressed() {
        let wanted = RecordsWanted {
            compressed_from_height: 100,
            ..compact_records_of(BlocksToStore::Every)
        };

        assert_eq!(
            wanted.for_batch(&batch_from(90, 10)),
            RecordsMade::Uncompressed
        );
        assert_eq!(
            wanted.for_batch(&batch_from(91, 10)),
            RecordsMade::Compressed
        );
        assert_eq!(
            wanted.for_batch(&batch_from(100, 1)),
            RecordsMade::Compressed
        );
    }

    /// A flush asked between two batches is answered between them: the jobs keep their order.
    #[test]
    fn derived_the_jobs_reach_the_writing_in_the_order_they_were_given() {
        let queue = empty_queue();
        let wanted = compact_records_of(BlocksToStore::Every);
        let order = thread::scope(|scope| {
            let (jobs, received_jobs) = sync_channel(1);
            let (writing_jobs, received_writing_jobs) = sync_channel(0);
            let (queue, wanted) = (&queue, &wanted);
            scope.spawn(move || {
                make_records_until_hung_up(wanted, &received_jobs, &writing_jobs, queue);
            });
            let giver = scope.spawn(move || {
                let (answer, _answered) = sync_channel(1);
                jobs.send(heavy_batch_job(1)).unwrap();
                jobs.send(StorageJob::Flush { answer }).unwrap();
                jobs.send(heavy_batch_job(3)).unwrap();
            });
            let mut order = Vec::new();
            for writing_job in received_writing_jobs {
                order.push(first_height_of(&writing_job.job));
            }
            giver.join().unwrap();
            order
        });

        assert_eq!(order, [Some(1), None, Some(3)]);
    }
}
