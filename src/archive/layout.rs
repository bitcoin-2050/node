//! Where the archive lies in the data directory, and how the history under a snapshot becomes part
//! of it without a second download.

use std::collections::BTreeSet;
use std::num::NonZeroU16;
use std::path::{Path, PathBuf};
use std::{fmt, io};

use bitcoin2050_block_files::NetworkMagic;
use bitcoin2050_partial_archives::{ArchiveClasses, UnitSize};
use bitcoin2050_utxo_store::held_files;

use crate::archive::history_blocks::HistoryBlocks;
use crate::archive::plan::PartialArchivePlan;
use crate::archive::seed::{ARCHIVE_SEED_FILE_NAME, SeedError, class_of_seed, read_or_create_seed};
use crate::archive::served_history::{ArchiveMode, HistoryValidity, ServedHistory};
use crate::history_counts::history_counts_file;
use crate::snapshot_chainstates::background_persistence;
use crate::storage::block_encoding::BlockEncoding;
use crate::storage::prune::PruneError;
use crate::storage::{INDEX_LOG_FILE_NAME, NodeStorage, StorageError};
use crate::sync::Persistence;
use crate::system_files::{self, Refusal, is_there, sync_name_of};

/// The directory of the validated history's blocks, beside the others.
pub const ARCHIVE_DIRECTORY_NAME: &str = "archive";
/// Where the archive of a former life waits, beside its place, while the history just validated takes it.
const FORMER_ARCHIVE_DIRECTORY_NAME: &str = "archive.former";
/// The partial archive's limit file, beside the state file.
pub const ARCHIVE_LIMIT_FILE_NAME: &str = "archive.limit";
/// The archive keeper's choice of an extra class, beside the state file
/// ([`crate::archive::replication`]).
pub const ARCHIVE_CHOICE_FILE_NAME: &str = "archive.choice";
/// The file that says which blocks the partial archive keeps.
pub const ARCHIVE_PLAN_FILE_NAME: &str = "archive.plan";

/// Why the archive's directories could not be moved, opened or pruned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArchiveLayoutError {
    /// The history's blocks could not be moved into `archive/`.
    MoveFailed {
        /// The directory moved.
        from: PathBuf,
        /// Where it was to go.
        destination: PathBuf,
        /// The kind of failure.
        kind: io::ErrorKind,
    },
    /// The history's storage could not be opened.
    Storage(StorageError),
    /// The units a partial archive does not keep could not be pruned from it.
    Prune(PruneError),
}

impl fmt::Display for ArchiveLayoutError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ArchiveLayoutError::MoveFailed {
                from,
                destination,
                kind,
            } => write!(
                formatter,
                "archive: moving {} to {} failed ({reason}); move it by hand to keep the history, or remove it",
                from.display(),
                destination.display(),
                reason = Refusal(*kind)
            ),
            ArchiveLayoutError::Storage(storage_error) => {
                write!(formatter, "archive: {storage_error}")
            }
            ArchiveLayoutError::Prune(prune_error) => write!(formatter, "archive: {prune_error}"),
        }
    }
}

impl std::error::Error for ArchiveLayoutError {}

/// The directory the state file lives in.
fn data_directory(persistence: &Persistence) -> PathBuf {
    persistence
        .state_file
        .parent()
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
}

/// The validated history's directory of `persistence`.
#[must_use]
pub fn archive_directory(persistence: &Persistence) -> PathBuf {
    let [beside_the_blocks, beside_the_coins] = places_of_the_archive(persistence);
    if beside_the_coins.exists() && !beside_the_blocks.exists() {
        return beside_the_coins;
    }
    beside_the_blocks
}

/// On the disk of the blocks, since the history is moved from there and no directory moves from one disk to another; then beside the coins, where an earlier
/// version put it whatever `-blocksdir` said.
fn places_of_the_archive(persistence: &Persistence) -> [PathBuf; 2] {
    [
        persistence
            .root_of_the_blocks()
            .join(ARCHIVE_DIRECTORY_NAME),
        data_directory(persistence).join(ARCHIVE_DIRECTORY_NAME),
    ]
}

/// The partial archive's limit file of `persistence`.
#[must_use]
pub fn archive_limit_file(persistence: &Persistence) -> PathBuf {
    data_directory(persistence).join(ARCHIVE_LIMIT_FILE_NAME)
}

/// The file of `persistence` that says which blocks its partial archive keeps.
#[must_use]
pub fn archive_plan_file(persistence: &Persistence) -> PathBuf {
    data_directory(persistence).join(ARCHIVE_PLAN_FILE_NAME)
}

/// The archive keeper's choice file of `persistence`.
#[must_use]
pub fn archive_choice_file(persistence: &Persistence) -> PathBuf {
    data_directory(persistence).join(ARCHIVE_CHOICE_FILE_NAME)
}

/// The node's archive seed of `persistence` ([`crate::archive::seed`]).
#[must_use]
pub fn archive_seed_file(persistence: &Persistence) -> PathBuf {
    data_directory(persistence).join(ARCHIVE_SEED_FILE_NAME)
}

/// The plan of one class of `class_count` drawn from the node's seed (created at the first start),
/// in units of `unit_size`, within `budget_bytes`.
///
/// # Errors
///
/// [`SeedError`]: the seed could not be read or written, or no archive has `class_count` classes.
pub fn seed_class_plan(
    persistence: &Persistence,
    class_count: NonZeroU16,
    unit_size: UnitSize,
    budget_bytes: u64,
) -> Result<PartialArchivePlan, SeedError> {
    let seed = read_or_create_seed(&archive_seed_file(persistence))?;
    let class = class_of_seed(&seed, class_count);
    let classes =
        ArchiveClasses::new(class_count, BTreeSet::from([class])).map_err(SeedError::Classes)?;
    Ok(PartialArchivePlan {
        classes,
        unit_size,
        budget_bytes,
    })
}

/// Moves the background chainstate's blocks into `archive/`, unless done: called once the history
/// is validated, before `background/` is removed, by a node that keeps its history.
///
/// A node that lost its coins and started from its snapshot again has an archive already, that of its former life: the history just validated takes its
/// place. What no node wrote there stays, and is refused.
///
/// # Errors
///
/// [`ArchiveLayoutError::MoveFailed`]: `background/` is then left whole.
pub fn preserve_history_blocks(persistence: &Persistence) -> Result<bool, ArchiveLayoutError> {
    let from = background_persistence(persistence).storage_directory();
    // Taken for absent, the history would go with the coins that validated it.
    let is_to_move = is_there(&from).map_err(|error| ArchiveLayoutError::MoveFailed {
        from: from.clone(),
        destination: archive_directory(persistence),
        kind: error.kind(),
    })?;
    if is_to_move {
        let already_there = archive_directory(persistence);
        if already_there.join(INDEX_LOG_FILE_NAME).is_file() {
            move_directory(&already_there, &former_of(&already_there))?;
        }
        let destination = archive_directory(persistence);
        crate::log_info!(
            "archive: keeping the validated history's blocks, {} moved to {}",
            from.display(),
            destination.display()
        );
        move_directory(&from, &destination)?;
    }
    for place in places_of_the_archive(persistence) {
        remove_former_archive(&former_of(&place), &archive_directory(persistence));
    }
    Ok(is_to_move)
}

fn former_of(archive: &Path) -> PathBuf {
    archive.with_file_name(FORMER_ARCHIVE_DIRECTORY_NAME)
}

fn move_directory(from: &Path, destination: &Path) -> Result<(), ArchiveLayoutError> {
    system_files::rename(from, destination).map_err(|error| ArchiveLayoutError::MoveFailed {
        from: from.to_path_buf(),
        destination: destination.to_path_buf(),
        kind: error.kind(),
    })
}

/// Removes `former`, if it is there, once a power cut can no longer take `archive` away. One that stays costs room, and nothing else.
fn remove_former_archive(former: &Path, archive: &Path) {
    if !former.exists() {
        return;
    }
    let removed = sync_name_of(archive).and_then(|()| held_files::remove_dir_all(former));
    if let Err(error) = removed {
        crate::log_warning!(
            "archive: the former one is left in {} ({}); nothing reads it, and it can be removed",
            former.display(),
            Refusal(error.kind())
        );
    }
}

/// How the history's storage directory was written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HistoryStorageFormat {
    /// The chain's magic.
    pub magic: NetworkMagic,
    /// The size its block files never reach.
    pub max_block_file_size_bytes: u32,
    /// The encoding a new directory would take; an existing one keeps its own.
    pub encoding: BlockEncoding,
}

/// The validated history in `directory`, ready to be served as `mode` says: a full archive serves
/// every stored block.
///
/// # Errors
///
/// [`ArchiveLayoutError::Storage`] or [`ArchiveLayoutError::Prune`].
pub fn open_history_blocks(
    directory: &Path,
    format: HistoryStorageFormat,
    mode: &ArchiveMode,
) -> Result<Option<HistoryBlocks>, ArchiveLayoutError> {
    if !directory.exists() {
        return Ok(None);
    }
    let ledger = match mode {
        ArchiveMode::NoArchive => return Ok(None),
        ArchiveMode::Full => None,
        ArchiveMode::Partial(ledger) => Some(ledger.clone()),
    };
    let mut storage = NodeStorage::open_with_encoding(
        directory,
        format.magic,
        format.max_block_file_size_bytes,
        format.encoding,
    )
    .map_err(ArchiveLayoutError::Storage)?;
    let positions = match ledger {
        None => storage.stored_positions(&|_| true),
        Some(ledger) => {
            storage.keep_archive_units(ledger.clone());
            let report = storage
                .prune_up_to(u32::MAX)
                .map_err(ArchiveLayoutError::Prune)?;
            crate::log_info!(
                "archive: {} files the plan does not keep pruned from {}",
                report.pruned_files.len(),
                directory.display()
            );
            storage.stored_positions(&|height| ledger.keeps_height(height))
        }
    };
    crate::log_info!(
        "archive: {} blocks of the history served from {}",
        positions.len(),
        directory.display()
    );
    Ok(Some(HistoryBlocks::new(storage.block_reader(), positions)))
}

/// What the node serves of its history at start: kept as `mode` says, validated or not.
///
/// # Errors
///
/// [`ArchiveLayoutError`]: `archive/` could not be opened or pruned.
pub fn history_at_start(
    persistence: &Persistence,
    format: HistoryStorageFormat,
    mode: &ArchiveMode,
    validity: HistoryValidity,
) -> Result<ServedHistory, ArchiveLayoutError> {
    let history = ServedHistory::new(mode.clone(), validity);
    history.count_from(history_counts_file(persistence));
    if validity == HistoryValidity::AwaitingBackgroundValidation {
        return Ok(history);
    }
    let blocks = open_history_blocks(&archive_directory(persistence), format, mode)?;
    if blocks.is_some() {
        history.attach_validated(blocks);
    }
    Ok(history)
}
