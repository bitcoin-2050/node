//! Compact block records made off the connection path.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::thread::{self, JoinHandle};
use std::{fmt, io};

use crate::storage::block_encoding::{CompactBlockData, RecordCompressor, UndoForm};

/// Records being made or waiting for their store, at most.
pub const MAX_HELD_PREPARATIONS: usize = 4;

/// The worker thread's name, as the system shows it.
const WORKER_THREAD_NAME: &str = "b2050-record-prep";

/// Why a block's record is not made ahead: the block is then compressed when stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreparationRefusal {
    /// [`MAX_HELD_PREPARATIONS`] records are being made or wait for their store.
    Full {
        /// The records held.
        held: usize,
    },
    WorkerStopped,
}

impl fmt::Display for PreparationRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PreparationRefusal::Full { held } => write!(
                formatter,
                "{held} block records are being made or wait for their store already"
            ),
            PreparationRefusal::WorkerStopped => {
                formatter.write_str("the worker making block records stopped")
            }
        }
    }
}

impl std::error::Error for PreparationRefusal {}

/// Why the worker could not start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PreparerStartError {
    /// The system's answer to the thread's creation.
    pub kind: io::ErrorKind,
}

impl fmt::Display for PreparerStartError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "the thread {WORKER_THREAD_NAME} could not start: {}",
            self.kind
        )
    }
}

impl std::error::Error for PreparerStartError {}

/// One block to compress, and where its record goes.
struct PreparationJob {
    block_bytes: Vec<u8>,
    wanted: Arc<AtomicBool>,
    answer: SyncSender<CompactBlockData>,
    _place: Arc<HeldPlace>,
}

/// A place among the [`MAX_HELD_PREPARATIONS`], given back when dropped.
#[derive(Debug)]
struct HeldPlace {
    held: Arc<AtomicUsize>,
}

impl HeldPlace {
    /// A place, if one is free.
    fn take(held: &Arc<AtomicUsize>) -> Result<HeldPlace, PreparationRefusal> {
        let taken = held.try_update(Ordering::AcqRel, Ordering::Acquire, |count| {
            if count < MAX_HELD_PREPARATIONS {
                count.checked_add(1)
            } else {
                None
            }
        });
        match taken {
            Ok(_) => Ok(HeldPlace {
                held: Arc::clone(held),
            }),
            Err(count) => Err(PreparationRefusal::Full { held: count }),
        }
    }
}

impl Drop for HeldPlace {
    fn drop(&mut self) {
        self.held.fetch_sub(1, Ordering::AcqRel);
    }
}

/// The record of one block, being made or made: the storage waits for it when it stores the block
/// ([`PreparedBlockRecord::wait`]); dropped, the record is no longer wanted.
#[derive(Debug)]
pub struct PreparedBlockRecord {
    progress: RecordProgress,
}

/// How far a record is.
#[derive(Debug)]
enum RecordProgress {
    /// The worker has it.
    BeingMade(AwaitedRecord),
    /// Made, with those of its batch ([`crate::storage::batch_records`]).
    Made(CompactBlockData),
}

/// A record the worker makes, or will.
#[derive(Debug)]
struct AwaitedRecord {
    answer: Receiver<CompactBlockData>,
    wanted: Arc<AtomicBool>,
    _place: Arc<HeldPlace>,
}

impl PreparedBlockRecord {
    /// How the undo data of the block are written: as its record is. The worker compresses.
    #[must_use]
    pub fn undo_form(&self) -> UndoForm {
        match &self.progress {
            RecordProgress::BeingMade(_) => UndoForm::Compressed,
            RecordProgress::Made(record) => record.undo_form(),
        }
    }

    /// A record already made.
    pub(crate) fn made(compact: CompactBlockData) -> PreparedBlockRecord {
        PreparedBlockRecord {
            progress: RecordProgress::Made(compact),
        }
    }

    /// The memory the record holds, once made.
    pub(crate) fn held_bytes(&self) -> usize {
        match &self.progress {
            RecordProgress::BeingMade(_) => 0,
            RecordProgress::Made(compact) => compact.data_bytes(),
        }
    }

    /// The record's compact data, once made: at once when the worker is done, after the rest of its
    /// work otherwise.
    #[must_use]
    pub fn wait(self) -> Option<CompactBlockData> {
        match self.progress {
            // A worker gone hung up without an answer: the block is compressed when stored.
            RecordProgress::BeingMade(awaited) => awaited.answer.recv().ok(),
            RecordProgress::Made(compact) => Some(compact),
        }
    }
}

impl Drop for AwaitedRecord {
    fn drop(&mut self) {
        self.wanted.store(false, Ordering::Release);
    }
}

/// The worker that makes compact block records ahead of their store.
#[derive(Debug)]
pub struct RecordPreparer {
    jobs: Option<SyncSender<PreparationJob>>,
    worker: Option<JoinHandle<()>>,
    held: Arc<AtomicUsize>,
}

impl RecordPreparer {
    /// Starts the worker.
    ///
    /// # Errors
    ///
    /// [`PreparerStartError`] when the system refuses the thread.
    pub fn start() -> Result<RecordPreparer, PreparerStartError> {
        let (jobs, received_jobs) = sync_channel(MAX_HELD_PREPARATIONS);
        let worker = thread::Builder::new()
            .name(WORKER_THREAD_NAME.to_owned())
            .spawn(move || prepare_until_hung_up(&received_jobs))
            .map_err(|error| PreparerStartError { kind: error.kind() })?;
        Ok(RecordPreparer {
            jobs: Some(jobs),
            worker: Some(worker),
            held: Arc::new(AtomicUsize::new(0)),
        })
    }

    /// Starts compressing the block `block_bytes`, a copy of it handed to the worker, and returns
    /// its record to come.
    ///
    /// # Errors
    ///
    /// [`PreparationRefusal`]: every place held, or the worker stopped.
    pub fn prepare(&self, block_bytes: &[u8]) -> Result<PreparedBlockRecord, PreparationRefusal> {
        let jobs = self
            .jobs
            .as_ref()
            .ok_or(PreparationRefusal::WorkerStopped)?;
        let place = Arc::new(HeldPlace::take(&self.held)?);
        let wanted = Arc::new(AtomicBool::new(true));
        let (answer, record) = sync_channel(1);
        let job = PreparationJob {
            block_bytes: block_bytes.to_vec(),
            wanted: Arc::clone(&wanted),
            answer,
            _place: Arc::clone(&place),
        };
        match jobs.try_send(job) {
            Ok(()) => Ok(PreparedBlockRecord {
                progress: RecordProgress::BeingMade(AwaitedRecord {
                    answer: record,
                    wanted,
                    _place: place,
                }),
            }),
            // Each job queued holds a place: a full queue means every place is held.
            Err(TrySendError::Full(_)) => Err(PreparationRefusal::Full {
                held: MAX_HELD_PREPARATIONS,
            }),
            Err(TrySendError::Disconnected(_)) => Err(PreparationRefusal::WorkerStopped),
        }
    }

    /// The records being made or waiting for their store.
    #[must_use]
    pub fn held_count(&self) -> usize {
        self.held.load(Ordering::Acquire)
    }
}

impl Drop for RecordPreparer {
    fn drop(&mut self) {
        // Hung up, the worker ends once the jobs queued are done or skipped.
        self.jobs = None;
        if let Some(worker) = self.worker.take()
            && worker.join().is_err()
        {
            crate::log_warning!("the thread {WORKER_THREAD_NAME} ended in a panic");
        }
    }
}

/// The worker: compresses each block still wanted, in order, until hung up.
fn prepare_until_hung_up(jobs: &Receiver<PreparationJob>) {
    let mut compressor = RecordCompressor::new();
    while let Ok(job) = jobs.recv() {
        if !job.wanted.load(Ordering::Acquire) {
            continue;
        }
        let compact = compressor.compact_block(&job.block_bytes);
        // A record nobody waits for any more belongs to a block dropped meanwhile: it goes with the
        // job.
        job.answer.send(compact).ok();
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "a failure is the test failure, with its location"
)]
mod tests {
    use std::time::Duration;

    use super::{MAX_HELD_PREPARATIONS, PreparationRefusal, RecordPreparer};
    use crate::clock::Instant;
    use crate::storage::block_encoding::RecordCompressor;

    /// Mainnet block 413,567 (976 KiB, before segregated witness).
    const MAINNET_BLOCK_413567: &[u8] = include_bytes!("../../tests/data/blocks/413567.raw");

    /// How long a test waits for the worker to settle: far more than a loaded machine needs to
    /// compress one block.
    const SETTLE_WITHIN: Duration = Duration::from_secs(60);

    fn wait_until_held(preparer: &RecordPreparer, expected: usize) {
        let start = Instant::now();
        while preparer.held_count() != expected && start.elapsed() < SETTLE_WITHIN {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(preparer.held_count(), expected);
    }

    /// A record made ahead is the record the storage makes itself: the same frame, made from that
    /// block.
    #[test]
    fn passing_a_record_made_ahead_is_the_storages_own() {
        let preparer = RecordPreparer::start().unwrap();

        let compact = preparer
            .prepare(MAINNET_BLOCK_413567)
            .unwrap()
            .wait()
            .unwrap();

        assert!(compact.is_made_from(MAINNET_BLOCK_413567));
        let own = RecordCompressor::new().block_data(MAINNET_BLOCK_413567);
        assert_eq!(compact.into_data(), own);
    }

    /// Past the bound, a block gets no record ahead, refused with the count held; a place given
    /// back is taken again.
    #[test]
    fn breaking_past_the_bound_a_block_is_refused_with_the_count_held() {
        let preparer = RecordPreparer::start().unwrap();
        let mut records = Vec::new();
        for _ in 0..MAX_HELD_PREPARATIONS {
            records.push(preparer.prepare(MAINNET_BLOCK_413567).unwrap());
        }

        let refusal = preparer.prepare(MAINNET_BLOCK_413567).err();

        assert_eq!(
            refusal,
            Some(PreparationRefusal::Full {
                held: MAX_HELD_PREPARATIONS
            })
        );
        drop(records.pop());
        wait_until_held(&preparer, MAX_HELD_PREPARATIONS - 1);
        assert!(preparer.prepare(MAINNET_BLOCK_413567).is_ok());
    }

    /// Records dropped while their jobs wait in the queue keep their places until the worker skips
    /// the jobs.
    #[test]
    fn derived_records_dropped_hold_their_places_until_their_jobs_are_skipped() {
        let preparer = RecordPreparer::start().unwrap();
        let mut records = Vec::new();
        for _ in 0..MAX_HELD_PREPARATIONS {
            records.push(preparer.prepare(MAINNET_BLOCK_413567).unwrap());
        }
        records.clear();
        wait_until_held(&preparer, 0);

        let mut taken_again = Vec::new();
        for _ in 0..MAX_HELD_PREPARATIONS {
            taken_again.push(preparer.prepare(MAINNET_BLOCK_413567));
        }

        assert!(taken_again.iter().all(Result::is_ok));
    }

    /// The worker's compressor kept from block to block makes the frame a fresh one makes: a
    /// block's record does not depend on the blocks before it.
    #[test]
    fn neutral_the_blocks_before_do_not_change_a_record() {
        let preparer = RecordPreparer::start().unwrap();
        let small_block = MAINNET_BLOCK_413567.get(..50_000).unwrap();
        let before = preparer.prepare(small_block).unwrap().wait().unwrap();

        let after = preparer
            .prepare(MAINNET_BLOCK_413567)
            .unwrap()
            .wait()
            .unwrap();

        assert_eq!(
            before.into_data(),
            RecordCompressor::new().block_data(small_block)
        );
        assert_eq!(
            after.into_data(),
            RecordCompressor::new().block_data(MAINNET_BLOCK_413567)
        );
    }

    /// A record dropped before its store gives its place back, made or not: blocks refused or never
    /// connected hold nothing.
    #[test]
    fn inverse_a_record_dropped_gives_its_place_back() {
        let preparer = RecordPreparer::start().unwrap();
        let first = preparer.prepare(MAINNET_BLOCK_413567).unwrap();
        let second = preparer.prepare(MAINNET_BLOCK_413567).unwrap();
        assert_eq!(preparer.held_count(), 2);

        drop(first);
        drop(second);

        wait_until_held(&preparer, 0);
    }

    /// A record is bound to its block: another block's bytes are not those it was made from, nor
    /// are the same bytes cut short.
    #[test]
    fn derived_a_record_is_bound_to_the_block_it_was_made_from() {
        let preparer = RecordPreparer::start().unwrap();

        let compact = preparer
            .prepare(MAINNET_BLOCK_413567)
            .unwrap()
            .wait()
            .unwrap();

        let shortened = MAINNET_BLOCK_413567
            .get(..MAINNET_BLOCK_413567.len() - 1)
            .unwrap();
        let mut other_header = MAINNET_BLOCK_413567.to_vec();
        other_header[0] ^= 0x01;
        assert!(!compact.is_made_from(shortened));
        assert!(!compact.is_made_from(&other_header));
        assert!(compact.is_made_from(MAINNET_BLOCK_413567));
    }
}
