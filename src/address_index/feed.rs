//! The blocks given to the index as they connect, and its thread that writes.
//!
//! The rows of a block are on the disk before any state that stands on the block: after a cut, the
//! index has at least the blocks the state has. Those above it are taken back when the node connects
//! them again.

use std::fmt;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};

use bitcoin2050_primitives::BlockHash;

use super::block_rows::{BlockConnected, BlockRows, rows_of_blocks};
use super::buffer::{CoinsMismatch, IndexedBlock, SealedBuffer};
use super::contents::{BlockAt, FIRST_HEIGHT, Lane};
use super::damage::Damage;
use super::rows::{Coverage, Table};
use super::table_file::{Contents, RowStream, TableFile, TableFileError, TableWriter, Tier};
use super::work_times::{Work, WorkSoFar};
use super::{AddressIndex, IndexError};
use crate::clock::Instant;
use crate::disk_writes::WritePurpose;
use crate::index_walk::comes_after;
use crate::logging::LogCategory;

/// What the writing thread is asked to do, in order.
#[derive(Debug)]
pub(super) enum WriteJob {
    Write(Arc<SealedBuffer>),
    /// To say that everything asked before is done.
    Answer(SyncSender<()>),
    Stop,
}

/// Why a block cannot be taken.
#[derive(Debug)]
pub enum FeedError {
    /// The index does not have the blocks before it.
    MissingBlocks {
        /// The block given.
        height: u32,
        /// The last one the index has, if any.
        whole_up_to: Option<u32>,
    },
    /// The index has another block than its parent.
    AnotherBranch { height: u32, parent: BlockHash },
    /// A block the node keeps does not read.
    Unreadable { height: u32 },
    /// The coins given with a block are not those it spent.
    Coins(CoinsMismatch),
    /// The index itself.
    Index(IndexError),
}

impl From<CoinsMismatch> for FeedError {
    fn from(mismatch: CoinsMismatch) -> FeedError {
        FeedError::Coins(mismatch)
    }
}

impl From<IndexError> for FeedError {
    fn from(error: IndexError) -> FeedError {
        FeedError::Index(error)
    }
}

impl fmt::Display for FeedError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FeedError::MissingBlocks {
                height,
                whole_up_to,
            } => write!(
                formatter,
                "address index: the block at height {height} comes after blocks it never had, its last one being {}",
                whole_up_to.map_or_else(|| "none".to_owned(), |last| last.to_string())
            ),
            FeedError::AnotherBranch { height, parent } => write!(
                formatter,
                "address index: the parent {parent} of the block at height {height} is not the block it has there"
            ),
            FeedError::Unreadable { height } => write!(
                formatter,
                "address index: the block kept at height {height} does not read"
            ),
            FeedError::Coins(CoinsMismatch { height }) => write!(
                formatter,
                "address index: the block at height {height} has other inputs than the coins it came with"
            ),
            FeedError::Index(error) => write!(formatter, "{error}"),
        }
    }
}

impl std::error::Error for FeedError {}

impl AddressIndex {
    /// Takes `blocks`, just connected one after the other. The state may be written without them: at the next
    /// start, the index forgets what is above it.
    ///
    /// # Errors
    ///
    /// [`FeedError`]: the blocks before the one refused are taken.
    pub(crate) fn add_connected(&self, blocks: &[BlockConnected<'_>]) -> Result<(), FeedError> {
        let Some(first) = blocks.first() else {
            return Ok(());
        };
        if self.why_it_stopped().is_some() {
            return Ok(());
        }
        let started = Instant::now();
        self.mend_what_was_noted(first.height())?;
        let taken = self.take_blocks(blocks);
        let damage = taken.as_ref().err().and_then(FeedError::damage);
        let added = match damage {
            Some(damage) => self.mend_then_take(&damage, blocks),
            None => taken,
        };
        self.work_times.add_since(Work::Taking, started);
        added
    }

    pub(super) fn take_blocks(&self, blocks: &[BlockConnected<'_>]) -> Result<(), FeedError> {
        for rows in rows_of_blocks(blocks, &self.keys)? {
            self.take_block(&rows)?;
        }
        Ok(())
    }

    /// Takes `block`, just connected. A block the index has already, or another at its height, is
    /// replaced, with all those above.
    ///
    /// # Errors
    ///
    /// [`FeedError`].
    pub fn add_block(&self, block: &IndexedBlock<'_>) -> Result<(), FeedError> {
        let started = Instant::now();
        let added = self.take_block(&BlockRows::of_block(block, &self.keys));
        self.work_times.add_since(Work::Taking, started);
        added
    }

    fn take_block(&self, block: &BlockRows) -> Result<(), FeedError> {
        self.make_way_for(block)?;
        let mut contents = self.write_contents();
        let Some(lane) = contents.lane_for(block.height) else {
            let whole_up_to = contents.whole_up_to().map(|best| best.height);
            return Err(FeedError::MissingBlocks {
                height: block.height,
                whole_up_to,
            });
        };
        let last = lane.best.map(|best| best.block_hash);
        if !comes_after(last, block.previous_hash) {
            return Err(FeedError::AnotherBranch {
                height: block.height,
                parent: block.previous_hash,
            });
        }
        lane.open.add(block);
        lane.best = Some(BlockAt {
            height: block.height,
            block_hash: block.block_hash,
        });
        if !lane.open.is_full(&self.sizes) {
            return Ok(());
        }
        let sealed = lane.open.seal();
        self.hand_over(contents, sealed)?;
        Ok(())
    }

    /// Goes back under `block` when the index is there already, and starts a lane for the first block of
    /// the chain.
    fn make_way_for(&self, block: &BlockRows) -> Result<(), IndexError> {
        let mut contents = self.write_contents();
        if contents.lanes.is_empty() {
            contents.begin_at(FIRST_HEIGHT);
        }
        let has_it_already = contents
            .lane_for(block.height)
            .is_some_and(|lane| lane.next_height() > block.height);
        let is_under_a_lane = contents.is_under_a_lane(block.height);
        drop(contents);
        if !has_it_already && !is_under_a_lane {
            return Ok(());
        }
        self.go_back_to(BlockAt {
            height: block.height.saturating_sub(1),
            block_hash: block.previous_hash,
        })
    }

    /// Expects a block at `height` next, those between being given another time.
    pub fn begin_at(&self, height: u32) {
        self.write_contents().begin_at(height);
    }

    /// Gives `sealed` to the writing thread, the searches finding it meanwhile where it waits.
    fn hand_over(
        &self,
        mut contents: std::sync::RwLockWriteGuard<'_, super::contents::IndexContents>,
        sealed: Option<SealedBuffer>,
    ) -> Result<(), IndexError> {
        let Some(sealed) = sealed else {
            return Ok(());
        };
        let sealed = Arc::new(sealed);
        contents.being_written.push(Arc::clone(&sealed));
        drop(contents);
        self.send(WriteJob::Write(sealed))
    }

    fn send(&self, job: WriteJob) -> Result<(), IndexError> {
        self.check_writes()?;
        self.write_jobs
            .send(job)
            .map_err(|_thread_gone| IndexError::Stopped {
                reason: "its writing thread stopped".to_owned(),
            })
    }

    fn check_writes(&self) -> Result<(), IndexError> {
        match self.lock_failure().as_ref() {
            Some(reason) => Err(IndexError::Stopped {
                reason: reason.clone(),
            }),
            None => Ok(()),
        }
    }

    /// Brings every block so far to the disk: before the state that stands on them is written.
    ///
    /// # Errors
    ///
    /// [`IndexError`].
    pub fn flush(&self) -> Result<(), IndexError> {
        let started = Instant::now();
        self.hand_over_every_block()?;
        self.work_times.add_since(Work::Taking, started);
        self.merge_signal.wake();
        self.probe_memory();
        self.log_its_size();
        Ok(())
    }

    fn hand_over_every_block(&self) -> Result<(), IndexError> {
        loop {
            let mut contents = self.write_contents();
            let open = contents.lanes.iter_mut().find(|lane| !lane.open.is_empty());
            let Some(lane) = open else {
                break;
            };
            let sealed = lane.open.seal();
            self.hand_over(contents, sealed)?;
        }
        self.wait_for_the_writes()?;
        let mut contents = self.write_contents();
        for lane in &mut contents.lanes {
            lane.note_flushed();
        }
        contents.join_lanes();
        Ok(())
    }

    /// How long it worked so far.
    #[must_use]
    pub fn work_so_far(&self) -> WorkSoFar {
        self.work_times.so_far()
    }

    fn log_its_size(&self) {
        let contents = self.read_contents();
        let last_height = contents.whole_up_to().map_or(0, |last| last.height);
        let work = self.work_so_far();
        crate::log_debug!(
            LogCategory::Bench,
            "address index: up to height {last_height}, {} bytes of transactions, {} of scripts, {} files; {:.3} s taking blocks, {:.3} s writing, {:.3} s putting files together",
            contents.disk_bytes_of(Table::Transactions),
            contents.disk_bytes_of(Table::Scripts),
            contents.every_file().len(),
            work.taking.as_secs_f64(),
            work.writing.as_secs_f64(),
            work.merging.as_secs_f64()
        );
    }

    fn wait_for_the_writes(&self) -> Result<(), IndexError> {
        let (answer, answered) = sync_channel(1);
        self.send(WriteJob::Answer(answer))?;
        answered
            .recv()
            .map_err(|_thread_gone| IndexError::Stopped {
                reason: "its writing thread stopped".to_owned(),
            })?;
        self.check_writes()
    }

    /// Forgets the blocks above `last`, which is the block the index has at that height, or the one the
    /// caller says it is.
    ///
    /// # Errors
    ///
    /// [`IndexError`].
    pub fn go_back_to(&self, last: BlockAt) -> Result<(), IndexError> {
        let next_height = last.height.saturating_add(1);
        let mut contents = self.write_contents();
        if contents.is_under_a_lane(next_height) {
            drop(contents);
            return self.restart_the_last_lane_at(next_height);
        }
        let Some(lane) = contents.lane_for(next_height) else {
            return Ok(());
        };
        lane.open.go_back_to(last.height);
        // The usual case: the blocks taken back are in memory.
        if lane.open.first_height() <= last.height.saturating_add(1) {
            lane.best = Some(last).filter(|last| last.height >= lane.first_height);
            return Ok(());
        }
        drop(contents);
        self.wait_for_the_writes()?;
        crate::log_debug!(
            LogCategory::Bench,
            "address index: back to height {}, in its files",
            last.height
        );
        // No file is put together with others meanwhile.
        let _no_merge = self.merge_signal.pause();
        self.cut_files_above(last)
    }

    /// Forgets every block: the state has none.
    ///
    /// # Errors
    ///
    /// [`IndexError`].
    pub(super) fn empty(&self) -> Result<(), IndexError> {
        let damages = self.take_damages_at_the_start();
        self.delete_damaged(&damages)?;
        self.forget_lanes_from(FIRST_HEIGHT)?;
        self.begin_at(FIRST_HEIGHT);
        Ok(())
    }

    /// Forgets the blocks from `first_height`, `last_kept` being the one under it, and deletes the files of `damages` without reading
    /// them. One series of blocks is left, from the first one of the chain.
    ///
    /// # Errors
    ///
    /// [`IndexError`]: another file is damaged, among others.
    pub(super) fn forget_from(
        &self,
        first_height: u32,
        last_kept: Option<BlockAt>,
        damages: &[Damage],
    ) -> Result<(), IndexError> {
        let Some(last_kept) = last_kept.filter(|kept| kept.height >= FIRST_HEIGHT) else {
            self.delete_damaged(damages)?;
            return self.empty();
        };
        self.wait_for_the_writes()?;
        let _no_merge = self.merge_signal.pause();
        let mut contents = self.write_contents();
        contents.keep_the_first_series();
        if let Some(lane) = contents.lanes.first_mut()
            && lane.next_height() > first_height
        {
            *lane = lane.cut_at(last_kept);
        }
        drop(contents);
        self.delete_damaged(damages)?;
        self.cut_files_past_their_lane()
    }

    fn delete_damaged(&self, damages: &[Damage]) -> Result<(), IndexError> {
        for damage in damages {
            self.write_contents().delete_damaged(damage.path())?;
        }
        Ok(())
    }

    /// Forgets the last lane, whose blocks all go, for one that starts at `height`.
    fn restart_the_last_lane_at(&self, height: u32) -> Result<(), IndexError> {
        self.forget_lanes_from(height)?;
        self.begin_at(height);
        Ok(())
    }

    /// Forgets the lanes that start at `first_height` or above, and deletes their files.
    fn forget_lanes_from(&self, first_height: u32) -> Result<(), IndexError> {
        self.wait_for_the_writes()?;
        let _no_merge = self.merge_signal.pause();
        let mut contents = self.write_contents();
        for file in contents.every_file() {
            if file.contents().coverage.first_height >= first_height {
                contents.shorten(&file, None)?;
            }
        }
        contents
            .lanes
            .retain(|lane| lane.first_height < first_height);
        Ok(())
    }

    fn cut_files_above(&self, last: BlockAt) -> Result<(), IndexError> {
        let mut contents = self.write_contents();
        if let Some(lane) = contents.lane_for(last.height.saturating_add(1)) {
            *lane = lane.cut_at(last);
        }
        drop(contents);
        self.cut_files_past_their_lane()
    }

    /// Takes out of the files the blocks past the end of their lane: those of a branch left, and those
    /// that a stop left in some files and not in the others.
    ///
    /// # Errors
    ///
    /// [`IndexError`].
    pub(super) fn cut_files_past_their_lane(&self) -> Result<(), IndexError> {
        let (ends, every_file) = {
            let contents = self.read_contents();
            let lanes = contents.lanes.iter();
            let ends: Vec<(u32, Option<BlockAt>)> =
                lanes.map(|lane| (lane.first_height, lane.best)).collect();
            (ends, contents.every_file())
        };
        for file in every_file {
            let coverage = file.contents().coverage;
            let its_lane = ends
                .iter()
                .rfind(|(first_height, _best)| *first_height <= coverage.first_height);
            let end = its_lane.and_then(|(_first_height, best)| *best);
            let shorter = match end {
                Some(end) if coverage.last_height <= end.height => continue,
                Some(end) if coverage.first_height <= end.height => {
                    Some(Arc::new(self.copy_up_to(&file, end)?))
                }
                Some(_) | None => None,
            };
            self.write_contents().shorten(&file, shorter.as_ref())?;
        }
        Ok(())
    }

    /// The rows of `file` up to the block `last`, in a file of their own.
    fn copy_up_to(&self, file: &TableFile, last: BlockAt) -> Result<TableFile, TableFileError> {
        let contents = *file.contents();
        let coverage = Coverage {
            first_height: contents.coverage.first_height,
            last_height: last.height,
            last_block: last.block_hash,
        };
        let cut = Contents {
            coverage,
            ..contents
        };
        let mut writer =
            TableWriter::create(&self.directory, cut, WritePurpose::AddressIndexMerges)?;
        let mut rows = RowStream::between(file, 0, None)?;
        while let Some(row) = rows.next_row()? {
            if row.height <= last.height {
                writer.push(row)?;
            }
        }
        let hashes =
            (coverage.first_height..=last.height).filter_map(|height| file.hash_at(height));
        writer.finish(hashes.collect())
    }

    /// The writing thread: each buffer in two files, one for each table.
    pub(super) fn write_until_stopped(&self, jobs: &Receiver<WriteJob>) {
        for job in jobs {
            match job {
                WriteJob::Write(sealed) => {
                    if let Err(error) = self.write_buffer(&sealed) {
                        crate::log_error!("{error}: the address index stops here");
                        self.lock_failure().get_or_insert(error.to_string());
                    }
                }
                WriteJob::Answer(answer) => {
                    // An asker gone meanwhile needs no answer.
                    answer.send(()).ok();
                }
                WriteJob::Stop => return,
            }
        }
    }

    fn write_buffer(&self, sealed: &Arc<SealedBuffer>) -> Result<(), IndexError> {
        self.check_writes()?;
        let started = Instant::now();
        let mut written = Vec::with_capacity(Table::BOTH.len());
        for table in Table::BOTH {
            written.push(Arc::new(self.write_table(table, sealed)?));
        }
        let mut contents = self.write_contents();
        for file in &written {
            contents.add(file);
        }
        contents
            .being_written
            .retain(|waiting| !Arc::ptr_eq(waiting, sealed));
        drop(contents);
        self.work_times.add_since(Work::Writing, started);
        let row_count: u64 = written.iter().map(|file| file.row_count()).sum();
        let file_bytes: u64 = written.iter().map(|file| file.file_bytes()).sum();
        crate::log_debug!(
            LogCategory::Bench,
            "address index: blocks {} to {}, {row_count} rows, {file_bytes} bytes written in {:.3} s",
            sealed.coverage.first_height,
            sealed.coverage.last_height,
            started.elapsed().as_secs_f64()
        );
        self.merge_signal.wake();
        Ok(())
    }

    fn write_table(
        &self,
        table: Table,
        sealed: &SealedBuffer,
    ) -> Result<TableFile, TableFileError> {
        let contents = Contents {
            table,
            part: None,
            tier: Tier::Fresh,
            coverage: sealed.coverage,
            secret_tag: self.keys.tag(),
        };
        let mut writer =
            TableWriter::create(&self.directory, contents, WritePurpose::AddressIndex)?;
        sealed.for_each_row(table, |row| writer.push(row))?;
        writer.finish(sealed.block_hashes().to_vec())
    }
}

impl Lane {
    /// The same lane, its last block being `last`; without a block when `last` is under its first one.
    fn cut_at(&self, last: BlockAt) -> Lane {
        if last.height < self.first_height {
            return Lane::starting_at(self.first_height);
        }
        Lane::ending_at(self.first_height, last)
    }
}
