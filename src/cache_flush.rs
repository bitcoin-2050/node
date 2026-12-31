//! The writes of the state its coins cache calls for during the sync, between two batches
//! ([`crate::coins_cache`]).

use std::fmt;
use std::sync::mpsc::{Receiver, SyncSender};
use std::time::Duration;

use bitcoin2050_validation::UndoRecord;
use bitcoin2050_validation::chain::{BlockBatch, ChainTip, ValidatedBatchStore};

use crate::block_download::CheckpointHeights;
use crate::blocks_to_store::StoringRule;
use crate::chain::ChainName;
use crate::chainstate_share::ChainstateRole;
use crate::clock::Instant;
use crate::coin_answers::{
    CoinQuestions, TIME_BETWEEN_LOOKS, answer_about_coins, refuse_without_coins,
};
use crate::coins_cache::{CacheUsage, CacheWatch, WriteCause};
use crate::logging::LogCategory;
use crate::memory_owners::{MemoryOwner, PeriodicLine};
use crate::services::requests::LocalRequest;
use crate::state::{
    CheckpointWrite, StateDurable, StateError, UtxoState, cache_calls_for_write, cause_of_write,
};
use crate::storage::prune::PruneError;
use crate::storage_sink::SinkError;
use crate::storage_thread::ThreadedStore;
use crate::sync::Persistence;
use crate::sync::room_for_blocks::RoomForBlocks;
use crate::validation_waits::{StepWaits, WaitedFor};

/// Why a validated batch could not be kept, or the state its cache called for not written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheFlushError {
    /// The batch could not be stored, or the stored batches not made durable.
    Sink(SinkError),
    /// The state could not be written, or its young zone not brought within its share.
    State(StateError),
    /// The block files could not be pruned at a checkpoint.
    Prune(PruneError),
    /// The thread that prunes and publishes after each checkpoint ended: its own error comes when it
    /// is joined.
    DutiesStopped,
}

impl fmt::Display for CacheFlushError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CacheFlushError::Sink(sink_error) => write!(formatter, "storing: {sink_error}"),
            CacheFlushError::Prune(prune_error) => write!(formatter, "pruning: {prune_error}"),
            CacheFlushError::DutiesStopped => {
                formatter.write_str("the thread that prunes after each checkpoint ended")
            }
            CacheFlushError::State(state_error) => {
                write!(
                    formatter,
                    "writing the state on its cache bound: {state_error}"
                )
            }
        }
    }
}

impl std::error::Error for CacheFlushError {}

/// Where the state is written when its cache calls for it, and the watch over the cache.
pub(crate) struct CacheBound<'watch> {
    pub(crate) watch: &'watch mut CacheWatch,
    pub(crate) persistence: &'watch Persistence,
    pub(crate) chain: ChainName,
}

impl<'watch> CacheBound<'watch> {
    /// That of the state kept in `persistence`; a state that is kept nowhere has none.
    pub(crate) fn of_a_state(
        persistence: Option<&'watch Persistence>,
        watch: &'watch mut CacheWatch,
        chain: ChainName,
    ) -> Option<CacheBound<'watch>> {
        persistence.map(|persistence| CacheBound {
            watch,
            persistence,
            chain,
        })
    }
}

/// What a sync does once its state is written at a checkpoint height while its download goes on:
/// prune, serve and publish the blocks stored ([`crate::sync`]).
pub(crate) trait AfterCheckpoint {
    /// After the state is written as the state after `tip`, `writing_start` the start of that
    /// write; `store` is the storage thread's end.
    ///
    /// # Errors
    ///
    /// The storage thread's or the prune's failure.
    fn after_checkpoint(
        &mut self,
        store: &mut ThreadedStore,
        tip: ChainTip,
        writing_start: Instant,
    ) -> Result<(), CacheFlushError>;
}

/// The checkpoints of one continuous download, the heights its batches close at, and what the sync
/// does after each.
pub(crate) struct CheckpointPlan<'plan> {
    pub(crate) heights: CheckpointHeights,
    pub(crate) duties: &'plan mut (dyn AfterCheckpoint + Send),
}

/// A checkpoint whose state is on its way to the disk, for the thread of the duties.
pub(crate) struct CheckpointOrder {
    tip: ChainTip,
    writing_start: Instant,
    state: StateDurable,
}

/// The checkpoints that wait for their duties, beside the one they are done for: more, and the
/// validation waits, or the blocks to prune would pile up on the disk.
pub(crate) const CHECKPOINTS_WAITING: usize = 1;

/// Does `duties` after each checkpoint of `orders`, once its state is on the disk, on a thread of
/// their own: the next blocks are validated meanwhile.
///
/// # Errors
///
/// The first failure of the duties. A state that never reaches the disk ends them without a word:
/// the validation tells of it.
pub(crate) fn do_duties_until_hung_up(
    orders: &Receiver<CheckpointOrder>,
    duties: &mut (dyn AfterCheckpoint + Send),
    mut store: ThreadedStore,
) -> Result<(), CacheFlushError> {
    while let Ok(order) = orders.recv() {
        if !order.state.wait() {
            return Ok(());
        }
        duties.after_checkpoint(&mut store, order.tip, order.writing_start)?;
    }
    Ok(())
}

/// The heights the state is written at, and the way to the thread that does what follows.
pub(crate) struct OrderedCheckpoints {
    pub(crate) heights: CheckpointHeights,
    pub(crate) orders: SyncSender<CheckpointOrder>,
}

/// A write of the state that goes on beside the validation.
#[derive(Debug, Clone, Copy)]
struct WriteUnderWay {
    tip: ChainTip,
    cause: WriteCause,
}

/// The longest time between two writes of the state while blocks come, whatever their number.
const TIME_BETWEEN_WRITES: Duration = Duration::from_mins(10);
/// How many times its own length a write waits before the next one, unless the blocks to prune call
/// for it.
const WRITE_REST_FACTOR: u32 = 20;

/// When the state is written at a checkpoint of the plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WritePace {
    /// Once the last write has rested, or the blocks since weigh enough to prune.
    RestedOrHeavy,
    /// Once the blocks since weigh this much, what a kill makes the node validate again: nothing
    /// waits to be pruned.
    Heavier {
        /// The bytes of the blocks.
        than_bytes: u64,
    },
}

impl WritePace {
    /// Whether a checkpoint at `now` is written, `bytes_since` of blocks stored since the last one,
    /// `heavy_bytes` of them being enough to prune.
    fn lets_one_be_made(
        self,
        last_write: LastWrite,
        bytes_since: u64,
        heavy_bytes: u64,
        now: Instant,
    ) -> bool {
        match self {
            WritePace::RestedOrHeavy => {
                last_write.lets_another_be_made(bytes_since >= heavy_bytes, now)
            }
            WritePace::Heavier { than_bytes } => bytes_since >= than_bytes,
        }
    }

    /// Whether the blocks since the last checkpoint weigh half of what calls for the next one: a write
    /// that the cache asks for now is that checkpoint, and no other follows it at once.
    fn is_next_one_near(self, bytes_since: u64, heavy_bytes: u64) -> bool {
        let called_for_at = match self {
            WritePace::RestedOrHeavy => heavy_bytes,
            WritePace::Heavier { than_bytes } => than_bytes,
        };
        bytes_since >= called_for_at / 2
    }
}

/// How near the next checkpoint is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NextCheckpoint {
    Due,
    /// A height of the plan went by without one, and its blocks came for half
    /// ([`WritePace::is_next_one_near`]).
    Near,
    Far,
}

/// What the coins cache asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CacheCall {
    /// The next batch may pass its bound.
    Write,
    Nothing,
}

/// The write of the state that starts now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DueWrite {
    /// One that the sync prunes, serves and publishes after.
    Checkpoint,
    /// One that only empties the cache.
    ForTheCache,
}

/// The write to start, if any. A checkpoint that is due is made whatever the cache asks: a kill loses no
/// more blocks than the plan says.
fn due_write(next_checkpoint: NextCheckpoint, cache_call: CacheCall) -> Option<DueWrite> {
    match (next_checkpoint, cache_call) {
        (NextCheckpoint::Due, _) | (NextCheckpoint::Near, CacheCall::Write) => {
            Some(DueWrite::Checkpoint)
        }
        (NextCheckpoint::Far, CacheCall::Write) => Some(DueWrite::ForTheCache),
        (NextCheckpoint::Near | NextCheckpoint::Far, CacheCall::Nothing) => None,
    }
}

/// When the state was last written, and how long that took.
#[derive(Debug, Clone, Copy)]
struct LastWrite {
    ended_at: Instant,
    took: Duration,
}

impl LastWrite {
    /// No write yet: the first is due [`TIME_BETWEEN_WRITES`] after `started_at`.
    fn none_since(started_at: Instant) -> LastWrite {
        LastWrite {
            ended_at: started_at,
            took: Duration::ZERO,
        }
    }

    /// A write that started at `writing_start` and ends now.
    fn since(writing_start: Instant) -> LastWrite {
        LastWrite {
            ended_at: Instant::now(),
            took: writing_start.elapsed(),
        }
    }

    /// Whether time alone calls for a write at `now`.
    fn is_old(self, now: Instant) -> bool {
        let since_the_write = now.saturating_duration_since(self.ended_at);
        since_the_write >= TIME_BETWEEN_WRITES && self.has_rested(now)
    }

    /// Whether a checkpoint at `now` is written: the blocks since the last one are heavy enough to
    /// prune, or the last write has rested.
    fn lets_another_be_made(self, is_heavy: bool, now: Instant) -> bool {
        is_heavy || self.has_rested(now)
    }

    /// Whether another write at `now` leaves the writes a twentieth of the time at most.
    fn has_rested(self, now: Instant) -> bool {
        let rest = self.took.saturating_mul(WRITE_REST_FACTOR);
        now.saturating_duration_since(self.ended_at) >= rest
    }
}

/// The storage thread's end, which writes the state between two batches once its cache nears its
/// bound, and at each checkpoint of its plan; without a bound, the storage thread's end alone.
pub(crate) struct BoundedStore<'watch> {
    store: ThreadedStore,
    bound: Option<CacheBound<'watch>>,
    checkpoints: Option<OrderedCheckpoints>,
    under_way: Option<WriteUnderWay>,
    last_stored_tip: Option<ChainTip>,
    last_checkpoint_height: Option<u32>,
    /// The bytes of the blocks stored since the last checkpoint.
    bytes_since_checkpoint: u64,
    /// The blocks written, which say how often the state is.
    rule: StoringRule,
    last_write: LastWrite,
    /// How long the last orders for the prune waited, until the step they belong to is counted.
    ordering_time: Duration,
    /// The memory probe's line after the batches, at most one in ten seconds.
    memory_line: PeriodicLine,
    /// What is asked of the coins meanwhile, when somebody may ask.
    questions: Option<CoinQuestions>,
    /// The room of the block files, for a node that prunes them.
    room: Option<RoomForBlocks<'watch>>,
}

/// Why the whole set is not read once the last batch is in: the follower answers in a moment.
const FIRST_DOWNLOAD_ENDS: &str = "the first download has just ended: ask again";

impl<'watch> BoundedStore<'watch> {
    /// `store`, writing the state on `bound` when there is one, and at the checkpoints of
    /// `checkpoints` that the pace of `rule` lets through.
    pub(crate) fn new(
        store: ThreadedStore,
        bound: Option<CacheBound<'watch>>,
        checkpoints: Option<OrderedCheckpoints>,
        rule: StoringRule,
    ) -> Self {
        BoundedStore {
            store,
            bound,
            checkpoints,
            under_way: None,
            last_stored_tip: None,
            last_checkpoint_height: None,
            bytes_since_checkpoint: 0,
            rule,
            last_write: LastWrite::none_since(Instant::now()),
            ordering_time: Duration::ZERO,
            memory_line: PeriodicLine::new(),
            questions: None,
            room: None,
        }
    }

    /// The same, which answers `questions` between two batches and while it waits for one.
    pub(crate) fn answering(self, questions: Option<CoinQuestions>) -> Self {
        BoundedStore { questions, ..self }
    }

    /// The same, which writes the state as soon as `room` is gone: the files are pruned after it.
    pub(crate) fn within(self, room: Option<RoomForBlocks<'watch>>) -> Self {
        BoundedStore { room, ..self }
    }

    /// The oldest question that waits, and the block that the set stands after.
    fn next_question(&self) -> Option<(LocalRequest, ChainTip)> {
        let questions = self.questions.as_ref()?;
        let stands_after = self.last_stored_tip.unwrap_or(questions.base());
        Some((questions.next_waiting()?, stands_after))
    }

    /// Answers what was asked of the coins since the last look. The state is written for whoever
    /// reads the whole set of a state on disk, as the follower does.
    fn answer_questions<Set: UtxoState>(&mut self, set: &mut Set) -> Result<(), CacheFlushError> {
        let mut is_shown = false;
        while let Some((question, tip)) = self.next_question() {
            if !is_shown {
                // Whoever asks finds in the chain the block that the answer names.
                let shown = self.store.show_what_is_stored();
                shown.map_err(CacheFlushError::Sink)?;
                is_shown = true;
            }
            let Some(about_the_set) = answer_about_coins(set, tip, question) else {
                continue;
            };
            // Nothing was validated since the state was read: it is written already.
            let is_written = self.last_stored_tip.is_none();
            if set.walks_from_snapshots() && !is_written {
                let _durable = self.start_write(set, tip, WriteCause::Checkpoint)?;
                self.finish_write(set)?;
            }
            about_the_set.answer(set, tip);
        }
        Ok(())
    }

    /// Takes no question any more, and answers those that wait, `set` being as the last batch left it.
    pub(crate) fn stop_answering<Set: UtxoState>(&mut self, set: &Set) {
        if let Some(questions) = self.questions.as_ref() {
            questions.close();
        }
        while let Some((question, tip)) = self.next_question() {
            // The storage tells its own failure when its thread is joined.
            if self.store.show_what_is_stored().is_err() {
                refuse_without_coins(question);
                continue;
            }
            if let Some(about_the_set) = answer_about_coins(set, tip, question) {
                about_the_set.refuse(FIRST_DOWNLOAD_ENDS);
            }
        }
    }

    /// Starts writing the state as the state after `tip`, a checkpoint, and orders what follows it:
    /// prune, serve and publish. Nothing without a bound or a plan.
    fn write_at_checkpoint<Set: UtxoState>(
        &mut self,
        set: &mut Set,
        tip: ChainTip,
    ) -> Result<(), CacheFlushError> {
        let Some(bound) = self.bound.as_ref() else {
            return Ok(());
        };
        let cause = cause_of_write(set, bound.watch, WriteCause::Checkpoint);
        let writing_start = Instant::now();
        let state = self.start_write(set, tip, cause)?;
        self.bytes_since_checkpoint = 0;
        self.last_checkpoint_height = Some(tip.height);
        let Some(checkpoints) = self.checkpoints.as_ref() else {
            return Ok(());
        };
        let ordering_start = Instant::now();
        let ordered = checkpoints.orders.send(CheckpointOrder {
            tip,
            writing_start,
            state,
        });
        self.ordering_time = ordering_start.elapsed();
        ordered.map_err(|_| CacheFlushError::DutiesStopped)
    }

    /// Starts writing the state after `tip` for `cause`, once the blocks stored so far are durable.
    fn start_write<Set: UtxoState>(
        &mut self,
        set: &mut Set,
        tip: ChainTip,
        cause: WriteCause,
    ) -> Result<StateDurable, CacheFlushError> {
        self.finish_write(set)?;
        let Some(bound) = self.bound.as_mut() else {
            return Ok(StateDurable::Already);
        };
        let writing_start = Instant::now();
        let blocks = self.store.start_flush().map_err(CacheFlushError::Sink)?;
        let write = CheckpointWrite {
            persistence: bound.persistence,
            chain: bound.chain,
            tip,
            cause,
        };
        let state = set
            .start_checkpoint(write, blocks)
            .map_err(error_of_write)?;
        let usage_after = set.cache_usage().unwrap_or_default();
        bound.watch.record_write(cause, usage_after);
        self.last_write = LastWrite::since(writing_start);
        match state {
            StateDurable::Already => {
                log_state_written(tip, cause, usage_after, self.last_write.took);
            }
            StateDurable::Once(_) => self.under_way = Some(WriteUnderWay { tip, cause }),
        }
        Ok(state)
    }

    /// Takes note of the end of the write under way, once it has ended: the next batches do not wait for
    /// it, and only another write does.
    fn note_write_done<Set: UtxoState>(&mut self, set: &mut Set) -> Result<(), CacheFlushError> {
        let written_in = set
            .finish_checkpoint_once_done()
            .map_err(CacheFlushError::State)?;
        self.note_written(set, written_in);
        Ok(())
    }

    /// Waits for the write under way, if any: a second one starts from what it leaves.
    fn finish_write<Set: UtxoState>(&mut self, set: &mut Set) -> Result<(), CacheFlushError> {
        let written_in = set.finish_checkpoint().map_err(CacheFlushError::State)?;
        self.note_written(set, written_in);
        Ok(())
    }

    fn note_written<Set: UtxoState>(&mut self, set: &Set, written_in: Option<Duration>) {
        let Some(took) = written_in else {
            return;
        };
        self.last_write = LastWrite {
            ended_at: Instant::now(),
            took,
        };
        if let Some(WriteUnderWay { tip, cause }) = self.under_way.take() {
            let usage = set.cache_usage().unwrap_or_default();
            log_state_written(tip, cause, usage, took);
        }
    }

    /// Whether the state is written after the block at `height`: one of the plan's checkpoints, once
    /// the pace says so, or the last write is old; or whether that comes soon.
    fn next_checkpoint_after(&self, height: u32) -> NextCheckpoint {
        let (Some(bound), Some(plan)) = (self.bound.as_ref(), self.checkpoints.as_ref()) else {
            return NextCheckpoint::Far;
        };
        let now = Instant::now();
        let pace = self.rule.write_pace();
        let heavy_bytes = bound.persistence.checkpoint_heavy_bytes;
        let is_time = pace.lets_one_be_made(
            self.last_write,
            self.bytes_since_checkpoint,
            heavy_bytes,
            now,
        );
        let is_at_its_height = is_time && plan.heights.contains(height);
        if is_checkpoint_due_at(is_at_its_height, self.last_write, now) {
            return NextCheckpoint::Due;
        }
        let is_one_passed = plan
            .heights
            .passed_one_since(self.last_checkpoint_height, height);
        if is_one_passed && pace.is_next_one_near(self.bytes_since_checkpoint, heavy_bytes) {
            return NextCheckpoint::Near;
        }
        NextCheckpoint::Far
    }
}

/// Whether the state is written now: at a height of the plan that its pace lets through, or when the last write is old.
fn is_checkpoint_due_at(is_at_its_height: bool, last_write: LastWrite, now: Instant) -> bool {
    is_at_its_height || last_write.is_old(now)
}

/// Under `-debug=coindb`, a write of the state: where, why, what the cache holds after it, and how
/// long it took.
pub(crate) fn log_state_written(
    tip: ChainTip,
    cause: WriteCause,
    usage_after: CacheUsage,
    took: Duration,
) {
    crate::log_debug!(
        LogCategory::CoinDb,
        "state written at height {} ({cause:?}): cache {} bytes after, {:.3} s",
        tip.height,
        usage_after.total_bytes(),
        took.as_secs_f64()
    );
}

/// The failure of a write: that of the blocks under it, when they are what failed.
fn error_of_write(error: StateError) -> CacheFlushError {
    match error {
        StateError::BlocksNotStored(sink_error) => CacheFlushError::Sink(sink_error),
        other => CacheFlushError::State(other),
    }
}

impl<Set: UtxoState> ValidatedBatchStore<Set> for BoundedStore<'_> {
    type Error = CacheFlushError;

    fn store_validated_batch(
        &mut self,
        batch: BlockBatch,
        undo_records: Vec<UndoRecord>,
    ) -> Result<(), CacheFlushError> {
        if let Some(tip) = last_block_of(&batch) {
            self.last_stored_tip = Some(tip);
        }
        let batch_bytes = bytes_of(&batch);
        self.bytes_since_checkpoint = self.bytes_since_checkpoint.saturating_add(batch_bytes);
        let storing_start = Instant::now();
        let stored = self.store.store_batch(batch, undo_records);
        self.note_waits(&StepWaits::one(
            WaitedFor::BlockStorage,
            storing_start.elapsed(),
        ));
        stored.map_err(CacheFlushError::Sink)
    }

    fn after_waiting_for_a_batch(&mut self, waited: Duration) {
        self.note_waits(&StepWaits::one(WaitedFor::Blocks, waited));
    }

    fn while_waiting_for_a_batch(
        &mut self,
        set: &mut Set,
    ) -> Result<Option<Duration>, CacheFlushError> {
        self.answer_questions(set)?;
        Ok(self.questions.as_ref().map(|_open| TIME_BETWEEN_LOOKS))
    }

    fn after_batch_stored(&mut self, set: &mut Set) -> Result<(), CacheFlushError> {
        let start = Instant::now();
        let waits_before = set.write_waits();
        self.write_when_called_for(set)?;
        let pruning = std::mem::take(&mut self.ordering_time);
        let waits_after = set.write_waits();
        self.note_waits(&StepWaits::of_state_write(
            waits_before,
            waits_after,
            pruning,
            start.elapsed(),
        ));
        self.answer_questions(set)
    }
}

impl BoundedStore<'_> {
    /// Counts what the validation waited for in the step that ends now.
    fn note_waits(&self, step: &StepWaits) {
        let role = self
            .bound
            .as_ref()
            .map_or(ChainstateRole::Active, |bound| bound.watch.role());
        let height = self.last_stored_tip.map(|tip| tip.height);
        crate::validation_waits::note_step(role, height, step);
    }

    /// Takes note of a write that ended, and starts another when a checkpoint or the cache calls for
    /// it.
    fn write_when_called_for<Set: UtxoState>(
        &mut self,
        set: &mut Set,
    ) -> Result<(), CacheFlushError> {
        self.note_write_done(set)?;
        self.probe_memory(set);
        let Some(tip) = self.last_stored_tip else {
            return Ok(());
        };
        let cache_call = self.call_of_the_cache(set)?;
        let is_room_gone = self
            .room
            .as_mut()
            .is_some_and(|room| room.is_gone_at(tip.height));
        let next_checkpoint = if is_room_gone {
            NextCheckpoint::Due
        } else {
            self.next_checkpoint_after(tip.height)
        };
        match due_write(next_checkpoint, cache_call) {
            Some(DueWrite::Checkpoint) => self.write_at_checkpoint(set, tip),
            Some(DueWrite::ForTheCache) => {
                // The bytes since the last checkpoint still count: only a checkpoint prunes.
                let _durable = self.start_write(set, tip, WriteCause::CacheBound)?;
                Ok(())
            }
            None => Ok(()),
        }
    }

    /// Whether the coins cache calls for a write. What the write under way holds counts in the cache: when
    /// the bound is reached meanwhile, its end is waited for, and may leave room enough. A second write
    /// would start with the few coins of the blocks since.
    fn call_of_the_cache<Set: UtxoState>(
        &mut self,
        set: &mut Set,
    ) -> Result<CacheCall, CacheFlushError> {
        if !self.is_cache_at_its_bound(set) {
            return Ok(CacheCall::Nothing);
        }
        if self.under_way.is_some() {
            self.finish_write(set)?;
            if !self.is_cache_at_its_bound(set) {
                return Ok(CacheCall::Nothing);
            }
        }
        if let Some(bound) = self.bound.as_ref() {
            log_write_on_bound(set.cache_usage().unwrap_or_default(), bound.watch);
        }
        Ok(CacheCall::Write)
    }

    fn is_cache_at_its_bound<Set: UtxoState>(&mut self, set: &Set) -> bool {
        let Some(bound) = self.bound.as_mut() else {
            return false;
        };
        cache_calls_for_write(set, bound.watch)
    }

    /// Sets the memory probe's gauges of the state after a batch, and writes its line when one is
    /// due ([`crate::memory_owners`]).
    fn probe_memory<Set: UtxoState>(&self, set: &Set) {
        let Some(bound) = self.bound.as_ref() else {
            return;
        };
        let role = bound.watch.role();
        let coins_bytes = set.cache_usage().unwrap_or_default().total_bytes();
        let engine_bytes = set.engine_resident_bytes().unwrap_or(0);
        crate::memory_owners::record(MemoryOwner::coins_cache_of(role), coins_bytes);
        crate::memory_owners::record(MemoryOwner::engine_of(role), engine_bytes);
        if let Some(statistics) = set.engine_statistics() {
            crate::disk_writes::take_engine_totals(role, &statistics);
        }
        let Some(tip) = self.last_stored_tip else {
            return;
        };
        let step = match role {
            ChainstateRole::Active => format!("batch stored at height {}", tip.height),
            ChainstateRole::Background => {
                format!(
                    "[background validation] batch stored at height {}",
                    tip.height
                )
            }
        };
        self.memory_line.log_when_due(&step);
    }
}

/// Under `-debug=coindb`, why the state is written on the coins cache's bound: what the cache
/// holds, and the growth of one batch the watch expects.
fn log_write_on_bound(usage: CacheUsage, watch: &CacheWatch) {
    crate::log_debug!(
        LogCategory::CoinDb,
        "writing the state on the coins cache bound: since the last write {} bytes of coins and {} resident in the engine, of {} bytes; largest growth of one batch {} bytes",
        usage.total_bytes(),
        watch.engine_resident_bytes(),
        watch.budget().bytes(),
        watch.report().largest_batch_growth_bytes
    );
}

/// The bytes of the blocks of `batch`.
pub(crate) fn bytes_of(batch: &BlockBatch) -> u64 {
    let mut total_bytes = 0_u64;
    for block in batch.blocks() {
        let block_bytes = u64::try_from(block.len()).unwrap_or(u64::MAX);
        total_bytes = total_bytes.saturating_add(block_bytes);
    }
    total_bytes
}

/// The last block of `batch`; `None` for an empty batch, or a height past the last.
pub(crate) fn last_block_of(batch: &BlockBatch) -> Option<ChainTip> {
    let last_hash = batch.block_hashes().last()?;
    let blocks_after_first = u32::try_from(batch.len().checked_sub(1)?).ok()?;
    let height = batch.first_height().checked_add(blocks_after_first)?;
    Some(ChainTip {
        height,
        block_hash: *last_hash,
    })
}

#[cfg(test)]
mod duties_tests;
#[cfg(test)]
mod one_write_tests;

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::BlockHash;
    use bitcoin2050_primitives::constants::BLOCK_HEADER_SIZE_BYTES;
    use bitcoin2050_validation::chain::{BlockBatch, ChainTip};

    use std::time::Duration;

    use super::{
        CacheCall, DueWrite, LastWrite, NextCheckpoint, TIME_BETWEEN_WRITES, WritePace, due_write,
        is_checkpoint_due_at, last_block_of,
    };
    use crate::blocks_to_store::{BlocksToStore, StoringRule};
    use crate::clock::Instant;

    #[test]
    fn passing_a_write_older_than_the_interval_calls_for_another() {
        let ended_at = Instant::now();
        let last_write = LastWrite::none_since(ended_at);

        assert!(last_write.is_old(ended_at + TIME_BETWEEN_WRITES));
    }

    #[test]
    fn neutral_a_recent_write_calls_for_none() {
        let ended_at = Instant::now();
        let last_write = LastWrite::none_since(ended_at);

        let just_before = ended_at
            + TIME_BETWEEN_WRITES
                .checked_sub(Duration::from_secs(1))
                .unwrap();
        assert!(!last_write.is_old(just_before));
    }

    /// A write of a minute is not made again for twenty: time spent writing stays a twentieth of
    /// the sync.
    #[test]
    fn derived_a_long_write_waits_longer() {
        let ended_at = Instant::now();
        let last_write = LastWrite {
            ended_at,
            took: Duration::from_mins(1),
        };

        assert!(!last_write.is_old(ended_at + TIME_BETWEEN_WRITES));
        assert!(last_write.is_old(ended_at + Duration::from_mins(20)));
    }

    /// The node rests between two writes in proportion to what the last one took: writing must not
    /// fill its time.
    #[test]
    fn breaking_a_write_of_a_second_is_not_made_again_for_twenty() {
        let ended_at = Instant::now();
        let last_write = LastWrite {
            ended_at,
            took: Duration::from_secs(1),
        };

        let soon = ended_at + Duration::from_secs(19);
        assert!(!last_write.lets_another_be_made(false, soon));
        assert!(last_write.lets_another_be_made(false, ended_at + Duration::from_secs(20)));
    }

    /// With block files to prune, a checkpoint is written at once, whatever the last one took: the
    /// disk stays within its target.
    #[test]
    fn neutral_blocks_heavy_enough_to_prune_never_wait() {
        let ended_at = Instant::now();
        let last_write = LastWrite {
            ended_at,
            took: Duration::from_mins(1),
        };

        assert!(last_write.lets_another_be_made(true, ended_at));
    }

    /// Where a write costs next to nothing, every checkpoint is one, and a `kill -9` loses no more
    /// blocks than before; the first checkpoint of a sync always is.
    #[test]
    fn inverse_a_cheap_write_or_none_yet_leaves_every_checkpoint() {
        let started_at = Instant::now();
        let cheap = LastWrite {
            ended_at: started_at,
            took: Duration::from_millis(10),
        };

        let first = LastWrite::none_since(started_at);
        assert!(first.lets_another_be_made(false, started_at));
        assert!(cheap.lets_another_be_made(false, started_at + Duration::from_millis(200)));
    }

    /// With nothing to prune, a write waits for the blocks that a kill may cost, rested or not;
    /// pruning asks for it long before.
    #[test]
    fn derived_without_files_to_prune_a_write_waits_for_heavier_blocks() {
        const HEAVY_BYTES: u64 = 256;
        const MOST_LOST_BYTES: u64 = 2_048;
        let now = Instant::now();
        let last_write = LastWrite::none_since(now);
        let nothing_to_prune = WritePace::Heavier {
            than_bytes: MOST_LOST_BYTES,
        };
        let is_written =
            |pace: WritePace, bytes| pace.lets_one_be_made(last_write, bytes, HEAVY_BYTES, now);

        assert!(is_written(WritePace::RestedOrHeavy, HEAVY_BYTES));
        assert!(!is_written(nothing_to_prune, HEAVY_BYTES));
        assert!(is_written(nothing_to_prune, MOST_LOST_BYTES));
    }

    /// On a slow line, the blocks never weigh enough between two writes: the time since the last one calls for the next, so
    /// that a kill costs ten minutes of it at most.
    #[test]
    fn passing_on_a_slow_line_the_state_is_written_every_ten_minutes() {
        const FEW_BYTES: u64 = 10;
        let started_at = Instant::now();
        let last_write = LastWrite::none_since(started_at);
        let rule = StoringRule::alone(BlocksToStore::StillRead {
            before_each_write: 6,
            every_from_height: u32::MAX,
        });
        let is_written_at = |now| {
            let is_heavy = rule
                .write_pace()
                .lets_one_be_made(last_write, FEW_BYTES, 0, now);
            is_checkpoint_due_at(is_heavy, last_write, now)
        };

        assert!(!is_written_at(
            started_at + Duration::from_secs(9 * 60 + 59)
        ));
        assert!(is_written_at(started_at + Duration::from_mins(10)));
    }

    /// A cache with no room left is written; the write is the next checkpoint when that one is near, so that
    /// no other follows it at once.
    #[test]
    fn passing_a_write_for_the_cache_is_the_checkpoint_that_comes_next() {
        let write_when = |next| due_write(next, CacheCall::Write);

        assert_eq!(write_when(NextCheckpoint::Due), Some(DueWrite::Checkpoint));
        assert_eq!(write_when(NextCheckpoint::Near), Some(DueWrite::Checkpoint));
        assert_eq!(write_when(NextCheckpoint::Far), Some(DueWrite::ForTheCache));
    }

    /// With room in the cache, a checkpoint is made when it is due, and nothing is written before.
    #[test]
    fn neutral_with_room_in_the_cache_only_a_due_checkpoint_is_written() {
        let write_when = |next| due_write(next, CacheCall::Nothing);

        assert_eq!(write_when(NextCheckpoint::Due), Some(DueWrite::Checkpoint));
        assert_eq!(write_when(NextCheckpoint::Near), None);
        assert_eq!(write_when(NextCheckpoint::Far), None);
    }

    /// A checkpoint is near from half of the bytes that call for it, under each pace.
    #[test]
    fn derived_a_checkpoint_is_near_from_half_of_its_bytes() {
        const HEAVY_BYTES: u64 = 256;
        const MOST_LOST_BYTES: u64 = 2_048;
        let nothing_to_prune = WritePace::Heavier {
            than_bytes: MOST_LOST_BYTES,
        };
        for (pace, called_for_at) in [
            (WritePace::RestedOrHeavy, HEAVY_BYTES),
            (nothing_to_prune, MOST_LOST_BYTES),
        ] {
            let half = called_for_at / 2;
            assert!(!pace.is_next_one_near(half - 1, HEAVY_BYTES));
            assert!(pace.is_next_one_near(half, HEAVY_BYTES));
        }
    }

    /// A batch of blocks no longer than a header, each filled with its own byte, and the hash of
    /// the last.
    fn batch_from(first_height: u32, fillings: &[u8]) -> (BlockBatch, BlockHash) {
        let mut batch = BlockBatch::starting_at(first_height);
        let mut last_hash = BlockHash::default();
        for filling in fillings {
            last_hash = batch.push(vec![*filling; BLOCK_HEADER_SIZE_BYTES]).unwrap();
        }
        (batch, last_hash)
    }

    /// A batch of three blocks from 10 ends at 12, with its last hash.
    #[test]
    fn passing_the_last_block_of_a_batch_is_its_tip() {
        let (batch, last_hash) = batch_from(10, &[1, 2, 3]);

        assert_eq!(
            last_block_of(&batch),
            Some(ChainTip {
                height: 12,
                block_hash: last_hash,
            })
        );
    }

    /// An empty batch has no tip, and one past the last height neither.
    #[test]
    fn breaking_an_empty_or_overflowing_batch_has_no_tip() {
        let empty = BlockBatch::starting_at(10);
        let (overflowing, _last_hash) = batch_from(u32::MAX, &[1, 2]);

        assert_eq!(last_block_of(&empty), None);
        assert_eq!(last_block_of(&overflowing), None);
    }
}
