//! Pruning: the oldest block and undo files deleted once the storage holds more than its target,
//! never one that holds a block among the last [`MIN_BLOCKS_TO_KEEP`] of the active chain.

use std::collections::BTreeSet;
use std::fmt;
use std::io;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use crate::archive::ledger::ArchiveLedgerError;
use crate::arguments::BYTES_PER_MEBIBYTE;

use crate::storage::block_files::BlockFilesError;
use crate::storage::block_index::BlockValidity;
use crate::storage::flat_files::{BLOCK_FILE_CHUNK_SIZE_BYTES, UNDO_FILE_CHUNK_SIZE_BYTES};
use crate::storage::{NodeStorage, StorageError};

/// The blocks below the tip a pruned node keeps whatever its target: 288, two days, so that it can
/// reorganise and serve recent blocks.
pub const MIN_BLOCKS_TO_KEEP: u32 = 288;

/// What a pruning did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PruneReport {
    /// The file numbers deleted, block and undo files both.
    pub pruned_files: Vec<u32>,
    /// Bytes of records they held.
    pub pruned_bytes: u64,
    /// The highest height of a block deleted, if any.
    pub highest_pruned_height: Option<u32>,
    /// Bytes of records the storage holds after it, less those a partial archive keeps
    /// ([`NodeStorage::usage_outside_archive_bytes`]).
    pub usage_after_bytes: u64,
}

/// What decides of the next pruning, told after each batch by the thread that writes the files.
#[derive(Debug)]
pub(crate) struct FilesTold {
    usage_bytes: AtomicU64,
    /// The top of the file that goes first; the highest height there is while only one is written.
    first_file_height: AtomicU32,
}

impl Default for FilesTold {
    fn default() -> FilesTold {
        FilesTold {
            usage_bytes: AtomicU64::new(0),
            first_file_height: AtomicU32::new(u32::MAX),
        }
    }
}

impl FilesTold {
    #[cfg(test)]
    pub(crate) fn taking(usage_bytes: u64, first_file_height: u32) -> FilesTold {
        FilesTold {
            usage_bytes: AtomicU64::new(usage_bytes),
            first_file_height: AtomicU32::new(first_file_height),
        }
    }

    pub(crate) fn usage_bytes(&self) -> u64 {
        self.usage_bytes.load(Ordering::Acquire)
    }

    pub(crate) fn first_file_height(&self) -> u32 {
        self.first_file_height.load(Ordering::Acquire)
    }

    /// Takes note of the files of `storage` as they are now.
    pub(crate) fn note(&self, storage: &NodeStorage) {
        let first_file_height = storage.first_file_height().unwrap_or(u32::MAX);
        self.first_file_height
            .store(first_file_height, Ordering::Release);
        self.usage_bytes
            .store(storage.current_usage_bytes(), Ordering::Release);
    }
}

/// Why a pruning stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PruneError {
    /// The index could not be written before the files were deleted: none was.
    Index(StorageError),
    /// A file could not be deleted; the index no longer names it.
    Remove(BlockFilesError),
    /// The archive's limit could not be written: nothing was pruned.
    Archive(ArchiveLedgerError),
}

impl fmt::Display for PruneError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PruneError::Index(storage_error) => {
                write!(formatter, "pruning, writing the index: {storage_error}")
            }
            PruneError::Remove(files_error) => {
                write!(formatter, "pruning, deleting a file: {files_error}")
            }
            PruneError::Archive(ledger_error) => {
                write!(
                    formatter,
                    "pruning, keeping the archive's units: {ledger_error}"
                )
            }
        }
    }
}

impl std::error::Error for PruneError {}

/// The highest height a pruned file may hold, for an active tip at `tip_height`: none within the
/// last [`MIN_BLOCKS_TO_KEEP`] blocks.
#[must_use]
pub fn last_prunable_height(tip_height: u32) -> Option<u32> {
    tip_height.checked_sub(MIN_BLOCKS_TO_KEEP)
}

impl NodeStorage {
    /// Bytes of block and undo records the storage holds.
    #[must_use]
    pub fn current_usage_bytes(&self) -> u64 {
        let mut usage_bytes = 0_u64;
        for (_, info) in self.files().file_infos() {
            let file_bytes = u64::from(info.size_bytes).saturating_add(info.undo_size_bytes);
            usage_bytes = usage_bytes.saturating_add(file_bytes);
        }
        usage_bytes
    }

    /// The top of the lowest file that is no longer written to, if there is one.
    pub(crate) fn first_file_height(&self) -> Option<u32> {
        let current_file_number = self.files().current_file_number();
        self.files()
            .file_infos()
            .filter(|(file_number, info)| {
                info.size_bytes > 0 && *file_number != current_file_number
            })
            .map(|(_, info)| info.highest_height)
            .min()
    }

    /// What a block of the last file takes with its undo data, on average.
    fn mean_record_bytes(&self) -> u64 {
        let mut mean_bytes = 0;
        for (_, info) in self.files().file_infos() {
            let file_bytes = u64::from(info.size_bytes).saturating_add(info.undo_size_bytes);
            mean_bytes = file_bytes
                .checked_div(u64::from(info.block_count))
                .unwrap_or(mean_bytes);
        }
        mean_bytes
    }

    /// The height of the last block that was connected and whose bytes are gone: a node that prunes deleted them, or never wrote them.
    pub(crate) fn last_height_without_its_bytes(&self) -> Option<u32> {
        self.index()
            .entries()
            .filter(|entry| {
                entry.validity == BlockValidity::Scripts && entry.block_position.is_none()
            })
            .map(|entry| entry.height)
            .max()
    }

    /// Prunes the oldest files while the storage holds more than `target_bytes`, never a file
    /// holding a block above `last_prunable_height`, nor the file blocks are being written to, nor
    /// a file a partial archive keeps.
    ///
    /// # Errors
    ///
    /// [`PruneError`]: the index or a file could not be written or deleted, or the archive's limit
    /// could not be written.
    pub fn prune(
        &mut self,
        target_bytes: u64,
        last_prunable_height: u32,
    ) -> Result<PruneReport, PruneError> {
        self.prune_before(target_bytes, last_prunable_height, 0)
    }

    /// As [`NodeStorage::prune`], and leaves room within `target_bytes` for the `blocks_to_come`, as large as the last ones: each of them would
    /// otherwise push out an old one, and call for a pruning of its own.
    ///
    /// # Errors
    ///
    /// As [`NodeStorage::prune`].
    pub fn prune_before(
        &mut self,
        target_bytes: u64,
        last_prunable_height: u32,
        blocks_to_come: u32,
    ) -> Result<PruneReport, PruneError> {
        let kept_files = self.files_kept_by_archive().map_err(PruneError::Archive)?;
        let bytes_to_come = u64::from(blocks_to_come).saturating_mul(self.mean_record_bytes());
        let target_now_bytes = target_bytes.saturating_sub(bytes_to_come);
        let chosen = self.files_to_prune(target_now_bytes, last_prunable_height, &kept_files);
        let mut report = self.prune_chosen_files(chosen)?;
        report.usage_after_bytes = self.usage_outside_archive_bytes();
        Ok(report)
    }

    /// Prunes every file whose blocks all lie at or below `last_height_can_prune`
    /// (`pruneblockchain`, `-prune=1`).
    ///
    /// # Errors
    ///
    /// [`PruneError`]: the index or a file could not be written or deleted, or the archive's limit
    /// could not be written.
    pub fn prune_up_to(&mut self, last_height_can_prune: u32) -> Result<PruneReport, PruneError> {
        let kept_files = self.files_kept_by_archive().map_err(PruneError::Archive)?;
        let mut chosen = PruneReport::default();
        for (file_number, info) in self.files().file_infos() {
            let is_empty = info.size_bytes == 0;
            let is_kept = kept_files.contains(&file_number);
            if is_empty || is_kept || info.highest_height > last_height_can_prune {
                continue;
            }
            let file_bytes = u64::from(info.size_bytes).saturating_add(info.undo_size_bytes);
            chosen.pruned_files.push(file_number);
            chosen.pruned_bytes = chosen.pruned_bytes.saturating_add(file_bytes);
            chosen.highest_pruned_height =
                chosen.highest_pruned_height.max(Some(info.highest_height));
        }
        self.prune_chosen_files(chosen)
    }

    /// The order for the files chosen: their blocks forgotten, the index written synced, then the
    /// files deleted. Those of an earlier pruning that another program held go first.
    fn prune_chosen_files(&mut self, chosen: PruneReport) -> Result<PruneReport, PruneError> {
        let held_before = std::mem::take(&mut self.held_pruned_files);
        self.remove_files_of(&held_before)
            .map_err(PruneError::Remove)?;
        if chosen.pruned_files.is_empty() {
            return Ok(chosen);
        }
        for file_number in &chosen.pruned_files {
            self.forget_blocks_in_file(*file_number);
        }
        self.flush().map_err(PruneError::Index)?;
        self.remove_files_of(&chosen.pruned_files)
            .map_err(PruneError::Remove)?;
        if let Some(last_height) = chosen.highest_pruned_height {
            crate::log_info!(
                "Pruned {} block files, up to height {last_height}: {} MiB",
                chosen.pruned_files.len(),
                chosen.pruned_bytes / BYTES_PER_MEBIBYTE
            );
        }
        Ok(chosen)
    }

    /// Deletes the files pruned that are still there: a stop came between the write of the index and
    /// their removal, or the file system refused one.
    pub(super) fn remove_files_left_by_a_prune(&mut self) -> Result<(), BlockFilesError> {
        let current_file_number = self.files().current_file_number();
        let mut pruned_files = Vec::new();
        for (file_number, info) in self.files().file_infos() {
            if info.size_bytes == 0 && file_number != current_file_number {
                pruned_files.push(file_number);
            }
        }
        self.remove_files_of(&pruned_files)
    }

    /// Deletes the block and undo files of `file_numbers`, all of them whatever one answers; the
    /// first refusal. One that another program holds, a backup that copies it, is left for the next
    /// pruning.
    fn remove_files_of(&mut self, file_numbers: &[u32]) -> Result<(), BlockFilesError> {
        let mut first_refusal = Ok(());
        for file_number in file_numbers {
            match self.files.remove_pruned_files(*file_number) {
                Err(BlockFilesError::File(refusal))
                    if refusal.kind == io::ErrorKind::ResourceBusy =>
                {
                    crate::log_warning!("a pruned file goes at the next pruning: {refusal}");
                    self.held_pruned_files.push(*file_number);
                }
                removed => first_refusal = first_refusal.and(removed),
            }
        }
        first_refusal
    }

    /// The files to prune, oldest first.
    fn files_to_prune(
        &self,
        target_bytes: u64,
        last_prunable_height: u32,
        kept_files: &BTreeSet<u32>,
    ) -> PruneReport {
        let buffer_bytes = BLOCK_FILE_CHUNK_SIZE_BYTES.saturating_add(UNDO_FILE_CHUNK_SIZE_BYTES);
        let mut usage_bytes = self.usage_outside_files_bytes(kept_files);
        let mut report = PruneReport::default();
        let current_file_number = self.files().current_file_number();
        for (file_number, info) in self.files().file_infos() {
            if usage_bytes.saturating_add(buffer_bytes) < target_bytes {
                break;
            }
            let is_empty = info.size_bytes == 0;
            let holds_recent_blocks = info.highest_height > last_prunable_height;
            let is_kept = kept_files.contains(&file_number);
            if is_empty || is_kept || holds_recent_blocks || file_number == current_file_number {
                continue;
            }
            let file_bytes = u64::from(info.size_bytes).saturating_add(info.undo_size_bytes);
            usage_bytes = usage_bytes.saturating_sub(file_bytes);
            report.pruned_files.push(file_number);
            report.pruned_bytes = report.pruned_bytes.saturating_add(file_bytes);
            report.highest_pruned_height =
                report.highest_pruned_height.max(Some(info.highest_height));
        }
        report
    }

    /// Clears the positions of the blocks in `file_number` and empties its record.
    fn forget_blocks_in_file(&mut self, file_number: u32) {
        for block_hash in self.index().blocks_in_file(file_number) {
            self.index.update(&block_hash, |entry| {
                entry.block_position = None;
                entry.undo_position = None;
            });
        }
        self.files.mark_pruned(file_number);
    }
}
