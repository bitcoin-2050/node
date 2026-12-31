//! The index's runs read back at the opening, as hostile data: a run half-written by a crash is
//! deleted.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use bitcoin2050_utxo_store::held_files;

use super::TransactionIndexError;
use super::runs::{Run, RunHeader, is_partial_run_name, run_file_name, sequence_of_file_name};
use crate::system_files::may_be_there;

/// The runs kept, oldest first, and the next sequence to give.
#[derive(Debug)]
pub(super) struct RecoveredRuns {
    /// The runs kept.
    pub(super) runs: Vec<Arc<Run>>,
    /// Right after those of the runs kept: a hole tells of a file that is gone. Above that of a file that could not be deleted.
    pub(super) next_sequence: u64,
}

/// Reads the runs of `directory` back.
pub(super) fn recover_runs(directory: &Path) -> Result<RecoveredRuns, TransactionIndexError> {
    let listed = list_runs(directory)?;
    let opened = open_until_damaged(&listed);
    let current = drop_replaced(opened);
    let contiguous = drop_after_gap(current);
    let left = listed.iter().filter(|(_, path)| may_be_there(path));
    let last_sequence = left.map(|(sequence, _)| *sequence).max();
    let next_sequence = last_sequence.map_or(1, |sequence| sequence.saturating_add(1));
    Ok(RecoveredRuns {
        runs: contiguous.into_iter().map(Arc::new).collect(),
        next_sequence,
    })
}

/// The runs of `directory` by sequence; the partial runs deleted.
fn list_runs(directory: &Path) -> Result<Vec<(u64, PathBuf)>, TransactionIndexError> {
    let directory_error = |source| TransactionIndexError::Directory {
        path: directory.to_path_buf(),
        source,
    };
    let mut listed = Vec::new();
    for item in std::fs::read_dir(directory).map_err(directory_error)? {
        let item = item.map_err(directory_error)?;
        let file_name = item.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        if is_partial_run_name(name) {
            delete_run(&item.path(), "half-written");
            continue;
        }
        if let Some(sequence) = sequence_of_file_name(name) {
            listed.push((sequence, item.path()));
        }
    }
    listed.sort_unstable();
    Ok(listed)
}

/// Opens the runs in order; at the first that does not read, deletes it and every newer one, whose
/// heights would follow a gap.
fn open_until_damaged(listed: &[(u64, PathBuf)]) -> Vec<Run> {
    let mut opened = Vec::new();
    for (position, (sequence, path)) in listed.iter().enumerate() {
        match Run::open(path, *sequence) {
            Ok(run) => opened.push(run),
            Err(error) => {
                crate::log_warning!("transaction index: {error}; indexed again");
                for (_, newer_path) in listed.iter().skip(position) {
                    delete_run(newer_path, "after a damaged run");
                }
                break;
            }
        }
    }
    opened
}

/// Deletes the runs a later merged run replaces: their sequences lie in its range.
fn drop_replaced(opened: Vec<Run>) -> Vec<Run> {
    let mut ranges = Vec::with_capacity(opened.len());
    for run in &opened {
        ranges.push((run.header().first_sequence, run.sequence()));
    }
    let mut kept = Vec::with_capacity(opened.len());
    for run in opened {
        let is_replaced = ranges.iter().any(|(first_sequence, merged_sequence)| {
            *first_sequence <= run.sequence() && run.sequence() < *merged_sequence
        });
        if is_replaced {
            delete_run(run.path(), "replaced by a merge");
        } else {
            kept.push(run);
        }
    }
    kept
}

/// Keeps the runs while no block is missing: the first one starts with the first block of the chain, and each of the others at most one
/// height above the end of the one before. When the chain changed branch, the heights of a file that is gone are those of another one too: the
/// sequences tell of it then.
fn drop_after_gap(current: Vec<Run>) -> Vec<Run> {
    let mut kept: Vec<Run> = Vec::with_capacity(current.len());
    let mut after_the_gap = Vec::new();
    let mut next_height = 0;
    let mut next_sequence = None;
    for run in current {
        let RunHeader {
            first_sequence,
            coverage,
            ..
        } = *run.header();
        let follows = next_sequence.is_none_or(|next| next == first_sequence)
            && coverage.first_height <= next_height;
        if after_the_gap.is_empty() && follows {
            next_height = coverage.last_height.saturating_add(1);
            next_sequence = Some(run.sequence().saturating_add(1));
            kept.push(run);
        } else {
            after_the_gap.push(run);
        }
    }
    if !after_the_gap.is_empty() {
        crate::log_warning!(
            "transaction index: {} is missing, and the {} after it do not go without it: the blocks from height {next_height} are indexed again",
            run_file_name(next_sequence.unwrap_or(1)),
            after_the_gap.len()
        );
    }
    for run in &after_the_gap {
        delete_run(run.path(), "after a gap in the heights");
    }
    kept
}

fn delete_run(path: &Path, reason: &str) {
    if let Err(error) = held_files::remove_file(path) {
        crate::log_warning!(
            "transaction index: run {} ({reason}) not deleted: {error}",
            path.display()
        );
    }
}
