//! A partial archive's units kept out of pruning ([`crate::archive`]).

use std::collections::BTreeSet;

use crate::archive::history_blocks::HistoryPositions;
use crate::archive::ledger::{ArchiveLedger, ArchiveLedgerError, UnitUsage};
use crate::archive::plan::PartialArchivePlan;
use crate::storage::NodeStorage;
use crate::storage::block_index::BlockFileInfo;

/// The bytes of a file's block and undo records.
fn file_bytes(info: &BlockFileInfo) -> u64 {
    u64::from(info.size_bytes).saturating_add(info.undo_size_bytes)
}

/// Whether a file holding what `info` says holds a unit `ledger` keeps.
fn holds_kept_unit(
    ledger: &ArchiveLedger,
    plan: &PartialArchivePlan,
    info: &BlockFileInfo,
) -> bool {
    if info.block_count == 0 {
        return false;
    }
    let wanted = plan.wanted_units_between(info.lowest_height, info.highest_height);
    wanted.iter().any(|unit| ledger.keeps_unit(*unit))
}

impl NodeStorage {
    /// Keeps the units of `ledger`'s plan out of pruning from now on, and starts a new block file
    /// at each of their boundaries.
    pub fn keep_archive_units(&mut self, ledger: ArchiveLedger) {
        let unit_blocks = ledger.plan().unit_size.blocks();
        self.files.cut_files_at_units(unit_blocks);
        self.archive = Some(ledger);
    }

    /// The partial archive whose units this directory keeps, if any.
    #[must_use]
    pub fn archive_ledger(&self) -> Option<&ArchiveLedger> {
        self.archive.as_ref()
    }

    /// The bytes each unit of `plan` holds in this directory: a file's bytes count for the first
    /// wanted unit among its heights (one only, when files are cut at units).
    #[must_use]
    pub fn archive_unit_usage(&self, plan: &PartialArchivePlan) -> UnitUsage {
        let mut usage = UnitUsage::new();
        for (_, info) in self.files().file_infos() {
            if info.block_count == 0 {
                continue;
            }
            let wanted = plan.wanted_units_between(info.lowest_height, info.highest_height);
            let Some(first_wanted) = wanted.first() else {
                continue;
            };
            let unit_bytes = usage.entry(*first_wanted).or_default();
            *unit_bytes = unit_bytes.saturating_add(file_bytes(info));
        }
        usage
    }

    /// The files the archive keeps, once this directory reported its units to the ledger: those
    /// holding a unit below the budget's limit. None without an archive.
    ///
    /// # Errors
    ///
    /// [`ArchiveLedgerError::Unwritable`]: a limit lowered by this report could not be written;
    /// nothing must then be pruned for it.
    pub fn files_kept_by_archive(&self) -> Result<BTreeSet<u32>, ArchiveLedgerError> {
        let Some(ledger) = &self.archive else {
            return Ok(BTreeSet::new());
        };
        let plan = ledger.plan();
        let usage = self.archive_unit_usage(&plan);
        ledger.record_usage(self.directory(), usage)?;
        Ok(self.files_holding_kept_units(ledger, &plan))
    }

    /// Bytes of block and undo records outside `kept_files`: what the prune target bounds when a
    /// partial archive keeps those files.
    #[must_use]
    pub fn usage_outside_files_bytes(&self, kept_files: &BTreeSet<u32>) -> u64 {
        let mut usage_bytes = 0_u64;
        for (file_number, info) in self.files().file_infos() {
            if kept_files.contains(&file_number) {
                continue;
            }
            usage_bytes = usage_bytes.saturating_add(file_bytes(info));
        }
        usage_bytes
    }

    /// Bytes of block and undo records the prune target bounds: all of them, less those of the
    /// files a partial archive keeps under its limit as last written, without reporting to the
    /// ledger.
    #[must_use]
    pub fn usage_outside_archive_bytes(&self) -> u64 {
        let Some(ledger) = &self.archive else {
            return self.current_usage_bytes();
        };
        let plan = ledger.plan();
        let kept_files = self.files_holding_kept_units(ledger, &plan);
        self.usage_outside_files_bytes(&kept_files)
    }

    /// The files holding a unit `ledger` keeps.
    fn files_holding_kept_units(
        &self,
        ledger: &ArchiveLedger,
        plan: &PartialArchivePlan,
    ) -> BTreeSet<u32> {
        let mut kept_files = BTreeSet::new();
        for (file_number, info) in self.files().file_infos() {
            if holds_kept_unit(ledger, plan, info) {
                kept_files.insert(file_number);
            }
        }
        kept_files
    }

    /// Where each stored block at a height `is_served` accepts stands, from this directory's index:
    /// the history a node serves from it ([`crate::archive::history_blocks`]).
    #[must_use]
    pub fn stored_positions(&self, is_served: &dyn Fn(u32) -> bool) -> HistoryPositions {
        let mut stored = Vec::new();
        let mut stored_undo = Vec::new();
        let mut counts = Vec::new();
        for entry in self.index().entries() {
            let Some(position) = entry.block_position else {
                continue;
            };
            if !is_served(entry.height) {
                continue;
            }
            stored.push((entry.height, position));
            counts.push((entry.height, entry.transaction_count));
            if let Some(undo_position) = entry.undo_position {
                stored_undo.push((entry.height, undo_position));
            }
        }
        HistoryPositions::from_unsorted(stored)
            .with_undo_positions(stored_undo)
            .with_transaction_counts(&counts)
    }
}
