//! The files put together, part by part, behind the rest of the node: fewer files to look in, and each
//! key written once.
//!
//! During a synchronization the files stay as they come, then all of them make a whole one: a row is
//! written twice. At the tip, the files fresh from the memory are gathered by sixty-four, and those
//! gathered join the whole one by sixty-four.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};

use super::contents::IndexContents;
use super::rows::{Coverage, PART_COUNT, Row, Table};
use super::table_file::{Contents, RowStream, TableFile, TableWriter, Tier};
use super::work_times::Work;
use super::{AddressIndex, IndexError};
use crate::clock::Instant;
use crate::disk_writes::WritePurpose;
use crate::logging::LogCategory;
use crate::thread_priority::go_behind_the_others;

/// The index is tidied, at the end of a long synchronization, when what is not in the whole file weighs
/// this part of it.
const TIDIED_SHARE_DIVISOR: u64 = 16;
/// The rows put together between two looks at whether to go on.
const ROWS_BETWEEN_LOOKS: u64 = 1 << 16;

/// Wakes the merging thread, and keeps it still.
#[derive(Debug, Default)]
pub(super) struct MergeSignal {
    state: Mutex<SignalState>,
    changed: Condvar,
    /// Held by the thread as long as it changes files.
    working: Mutex<()>,
    is_pause_asked: AtomicBool,
}

#[derive(Debug, Default)]
struct SignalState {
    is_woken: bool,
    /// Whether every settled file is to be put together once.
    is_tidying_asked: bool,
}

/// No file is put together as long as this lives.
#[derive(Debug)]
pub(super) struct MergePause<'signal> {
    signal: &'signal MergeSignal,
    _working: MutexGuard<'signal, ()>,
}

impl Drop for MergePause<'_> {
    fn drop(&mut self) {
        self.signal.is_pause_asked.store(false, Ordering::Release);
        self.signal.wake();
    }
}

impl MergeSignal {
    fn lock(&self) -> MutexGuard<'_, SignalState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// There may be files to put together.
    pub(super) fn wake(&self) {
        self.lock().is_woken = true;
        self.changed.notify_all();
    }

    fn ask_to_tidy(&self) {
        self.lock().is_tidying_asked = true;
        self.wake();
    }

    fn is_tidying_asked(&self) -> bool {
        self.lock().is_tidying_asked
    }

    /// Ends the merge under way, if any, and keeps the thread still.
    pub(super) fn pause(&self) -> MergePause<'_> {
        self.is_pause_asked.store(true, Ordering::Release);
        MergePause {
            signal: self,
            _working: self.working.lock().unwrap_or_else(PoisonError::into_inner),
        }
    }

    /// Waits for something to do: whether to tidy.
    fn wait(&self) -> bool {
        let mut state = self.lock();
        while !state.is_woken {
            state = self
                .changed
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
        state.is_woken = false;
        std::mem::take(&mut state.is_tidying_asked)
    }
}

/// Files of one part whose blocks follow one another, to put together.
#[derive(Debug)]
struct MergeJob {
    part: usize,
    inputs: Vec<Arc<TableFile>>,
    output: Contents,
}

/// How a merge ended.
enum MergeEnd {
    Done(Arc<TableFile>),
    /// Something else goes first: nothing changed.
    PutOff,
}

/// How eagerly the files are put together.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Eagerness {
    /// As they come.
    Usual,
    /// All those that may be, at the end of a synchronization.
    Tidying,
}

fn job_of(part: usize, inputs: Vec<Arc<TableFile>>, tier: Tier) -> Option<MergeJob> {
    let first = inputs.first()?.contents();
    let last = inputs.last()?.contents();
    let output = Contents {
        table: first.table,
        part: Some(u8::try_from(part).ok()?),
        tier,
        coverage: Coverage {
            first_height: first.coverage.first_height,
            ..last.coverage
        },
        secret_tag: first.secret_tag,
    };
    Some(MergeJob {
        part,
        inputs,
        output,
    })
}

/// The bytes `file` has for one part.
fn part_bytes(file: &TableFile) -> u64 {
    let parts = u64::try_from(PART_COUNT).unwrap_or(1);
    match file.contents().part {
        Some(_) => file.file_bytes(),
        None => file.file_bytes() / parts,
    }
}

/// The files of `part` of `table` that may be put together: settled, and following the first one without
/// a gap.
fn settled_files(contents: &IndexContents, table: Table, part: usize) -> Vec<Arc<TableFile>> {
    let mut settled: Vec<Arc<TableFile>> = Vec::new();
    for file in contents.files_of(table, part) {
        let follows = settled.last().is_none_or(|last| {
            let end = last.contents().coverage.last_height;
            end.saturating_add(1) == file.contents().coverage.first_height
        });
        if !follows || !contents.is_settled(file) {
            break;
        }
        settled.push(Arc::clone(file));
    }
    settled
}

/// What to put together next in `part` of `table`, if anything.
fn next_job(
    contents: &IndexContents,
    table: Table,
    part: usize,
    eagerness: Eagerness,
    files_gathered: usize,
) -> Option<MergeJob> {
    let settled = settled_files(contents, table, part);
    match eagerness {
        Eagerness::Usual => usual_job(part, &settled, files_gathered),
        Eagerness::Tidying => tidying_job(part, settled),
    }
}

/// The first files gathered once they are enough, else the first fresh ones.
fn usual_job(part: usize, settled: &[Arc<TableFile>], files_gathered: usize) -> Option<MergeJob> {
    let of_tier = |tier: Tier| {
        let files = settled
            .iter()
            .filter(move |file| file.contents().tier == tier);
        files.cloned().collect::<Vec<_>>()
    };
    if of_tier(Tier::Gathered).len() >= files_gathered {
        let not_fresh = settled
            .iter()
            .take_while(|file| file.contents().tier != Tier::Fresh);
        return job_of(part, not_fresh.cloned().collect(), Tier::Whole);
    }
    let mut fresh = of_tier(Tier::Fresh);
    if fresh.len() < files_gathered {
        return None;
    }
    fresh.truncate(files_gathered);
    job_of(part, fresh, Tier::Gathered)
}

/// Every file, when those beside the whole one weigh enough to have it written again.
fn tidying_job(part: usize, settled: Vec<Arc<TableFile>>) -> Option<MergeJob> {
    let mut whole_bytes: u64 = 0;
    let mut other_bytes: u64 = 0;
    for file in &settled {
        let bytes = part_bytes(file);
        match file.contents().tier {
            Tier::Whole => whole_bytes = whole_bytes.saturating_add(bytes),
            Tier::Gathered | Tier::Fresh => other_bytes = other_bytes.saturating_add(bytes),
        }
    }
    let is_worth_it = settled.len() > 1 && other_bytes > whole_bytes / TIDIED_SHARE_DIVISOR;
    if !is_worth_it {
        return None;
    }
    job_of(part, settled, Tier::Whole)
}

impl AddressIndex {
    /// Has every file put together, if much is not, once a run: the node has reached the tip.
    pub(crate) fn tidy_at_the_tip(&self) {
        if !self.is_tidied.swap(true, Ordering::AcqRel) {
            self.tidy();
        }
    }

    /// Has every file that may be put together once, when much is not.
    pub(super) fn tidy(&self) {
        self.merge_signal.ask_to_tidy();
    }

    /// The merging thread.
    pub(super) fn merge_until_stopped(&self) {
        go_behind_the_others();
        while !self.is_stopping() {
            let eagerness = if self.merge_signal.wait() {
                Eagerness::Tidying
            } else {
                Eagerness::Usual
            };
            let merged = self.merge_what_may_be(eagerness);
            if let Err(IndexError::File(error)) = &merged
                && error.damaged_file().is_some()
            {
                self.note_damage(error);
                continue;
            }
            if let Err(error) = merged {
                // The files are whole, and go on being read as they are.
                crate::log_error!("{error}: the files of the address index stay as they are");
                return;
            }
            self.probe_memory();
        }
    }

    fn merge_what_may_be(&self, eagerness: Eagerness) -> Result<(), IndexError> {
        for table in Table::BOTH {
            for part in 0..PART_COUNT {
                loop {
                    let _working = self
                        .merge_signal
                        .working
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    // Put together a few at a time, then all of them: the first would be for nothing.
                    let is_overtaken =
                        eagerness == Eagerness::Usual && self.merge_signal.is_tidying_asked();
                    if self.must_put_off() || is_overtaken {
                        return Ok(());
                    }
                    let job = next_job(
                        &self.read_contents(),
                        table,
                        part,
                        eagerness,
                        self.files_gathered(),
                    );
                    let Some(job) = job else {
                        break;
                    };
                    let MergeEnd::Done(merged) = self.merge(&job)? else {
                        return Ok(());
                    };
                    self.replace(&job, &merged);
                }
            }
        }
        Ok(())
    }

    /// How many files are put together at once now.
    fn files_gathered(&self) -> usize {
        if self.is_tidied.load(Ordering::Acquire) {
            self.sizes.files_gathered
        } else {
            self.sizes.files_gathered_before_the_tip
        }
    }

    fn must_put_off(&self) -> bool {
        self.is_stopping() || self.merge_signal.is_pause_asked.load(Ordering::Acquire)
    }

    fn merge(&self, job: &MergeJob) -> Result<MergeEnd, IndexError> {
        let started = Instant::now();
        let table = job.output.table;
        let first_key = table.first_key_of(job.part);
        let next_part = job.part.saturating_add(1);
        let end_key = (next_part < PART_COUNT).then(|| table.first_key_of(next_part));
        let mut sources = Vec::with_capacity(job.inputs.len());
        for input in &job.inputs {
            sources.push(RowStream::between(input, first_key, end_key)?);
        }
        let mut rows = MergedRows::merging(sources)?;
        let purpose = WritePurpose::AddressIndexMerges;
        let mut writer = TableWriter::create(&self.directory, job.output, purpose)?;
        let mut row_count: u64 = 0;
        while let Some(row) = rows.next_row()? {
            if row_count.is_multiple_of(ROWS_BETWEEN_LOOKS) && self.must_put_off() {
                writer.abandon();
                return Ok(MergeEnd::PutOff);
            }
            row_count = row_count.saturating_add(1);
            writer.push(row)?;
        }
        let merged = writer.finish(Vec::new())?;
        self.work_times.add_since(Work::Merging, started);
        crate::log_debug!(
            LogCategory::Bench,
            "address index: {} files of part {} of the {} in one, blocks {} to {}, {row_count} rows, {} bytes, in {:.3} s",
            job.inputs.len(),
            job.part,
            table.name(),
            job.output.coverage.first_height,
            job.output.coverage.last_height,
            merged.file_bytes(),
            started.elapsed().as_secs_f64()
        );
        Ok(MergeEnd::Done(Arc::new(merged)))
    }

    fn replace(&self, job: &MergeJob, merged: &Arc<TableFile>) {
        let mut contents = self.write_contents();
        for input in &job.inputs {
            contents.remove(input, job.part);
        }
        contents.add(merged);
    }
}

/// The rows of several files in order, those of the same key by height: the files come in the order of
/// their blocks, and no block is in two of them.
///
/// The sources play a tournament whose winner has the smallest key: once it has given its row, only the
/// matches it won are played again.
struct MergedRows<'table> {
    sources: Vec<RowStream<'table>>,
    /// The next row of each source.
    heads: Vec<Option<Row>>,
    /// The loser of each match, from the last one at place 1; at place 0, the winner of all.
    losers: Vec<Contender>,
}

/// The key a source has next, then its number, so that of the same key the oldest blocks come first; a
/// source without a row comes after all the others.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Contender(u128);

impl Contender {
    fn new(source: usize, head: Option<&Row>) -> Contender {
        let number = u128::try_from(source).unwrap_or(0);
        let key = head.map_or(1 << u64::BITS, |row| u128::from(row.key));
        Contender(key << u32::BITS | number)
    }

    fn source(self) -> usize {
        let number = self.0 & u128::from(u32::MAX);
        usize::try_from(number).unwrap_or(usize::MAX)
    }
}

impl<'table> MergedRows<'table> {
    fn merging(mut sources: Vec<RowStream<'table>>) -> Result<MergedRows<'table>, IndexError> {
        let mut heads = Vec::with_capacity(sources.len());
        for source in &mut sources {
            heads.push(source.next_row()?);
        }
        let losers = first_round(&heads);
        Ok(MergedRows {
            sources,
            heads,
            losers,
        })
    }

    fn next_row(&mut self) -> Result<Option<Row>, IndexError> {
        let Some(winner) = self.losers.first().copied() else {
            return Ok(None);
        };
        let number = winner.source();
        let (Some(head), Some(source)) = (self.heads.get_mut(number), self.sources.get_mut(number))
        else {
            return Ok(None);
        };
        let Some(row) = head.take() else {
            return Ok(None);
        };
        *head = source.next_row()?;
        let mut best = Contender::new(number, head.as_ref());
        let mut place = number.saturating_add(self.sources.len()) / 2;
        while place > 0 {
            if let Some(loser) = self.losers.get_mut(place) {
                let smaller = best.min(*loser);
                *loser = best.max(*loser);
                best = smaller;
            }
            place /= 2;
        }
        if let Some(first) = self.losers.first_mut() {
            *first = best;
        }
        Ok(Some(row))
    }
}

/// Every match played once: the losers in their places, the winner at place 0.
fn first_round(heads: &[Option<Row>]) -> Vec<Contender> {
    let contenders = heads.iter().enumerate();
    let mut winners: Vec<Contender> = vec![Contender(0); heads.len()];
    winners.extend(contenders.map(|(source, head)| Contender::new(source, head.as_ref())));
    let mut losers = vec![Contender(0); heads.len()];
    for place in (1..heads.len()).rev() {
        let left = place.saturating_mul(2);
        let (Some(first), Some(second)) = (
            winners.get(left).copied(),
            winners.get(left.saturating_add(1)).copied(),
        ) else {
            continue;
        };
        if let (Some(winner), Some(loser)) = (winners.get_mut(place), losers.get_mut(place)) {
            *winner = first.min(second);
            *loser = first.max(second);
        }
    }
    let winner_of_all = winners.get(1).copied();
    if let (Some(place), Some(winner)) = (losers.first_mut(), winner_of_all) {
        *place = winner;
    }
    losers
}
