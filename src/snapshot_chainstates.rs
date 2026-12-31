//! The two chainstates of a node started from a snapshot, as they lie in its data directory.

mod exchange;

use std::path::{Path, PathBuf};
use std::{fmt, fs, io};

use bitcoin2050_primitives::BlockHash;
use bitcoin2050_utxo_store::held_files;

use crate::archive::small_files::write_replacing;
use crate::storage::flat_files::sync_directory;
use crate::sync::{CHAINSTATE_DIRECTORY_NAME, Persistence, STORAGE_DIRECTORY_NAME};
use crate::system_files::{self, Refusal};

pub use exchange::{
    NotExchanged, exchange_chainstates, finish_exchange, forget_loading, loading_persistence,
};

/// The file naming the base block of the snapshot the active chainstate stands on, while the
/// snapshot is not validated.
pub const SNAPSHOT_MARKER_FILE_NAME: &str = "chainstate.snapshot";

/// The file naming the block the active chainstate started from without its blocks, once no
/// snapshot marker names it.
pub const STATE_BASE_FILE_NAME: &str = "chainstate.base";

/// The directory of the background chainstate, beside the state file: a whole session's persistence
/// (its state, its blocks and index, its peers).
pub const BACKGROUND_DIRECTORY_NAME: &str = "background";

/// The file, in the directory of the background chainstate, that names the same block as long as the history is not validated. The marker alone tells an
/// unvalidated snapshot from the rest of a cleanup: a copy that leaves it out must not make the snapshot validated.
const HISTORY_BEING_VALIDATED_FILE_NAME: &str = "history-being-validated";

/// The file, in the same directory, that is there as long as an index has still to read the history, which the node deletes. A state after the last block says that
/// every block is validated, not that they are all read: without this file, the next start would delete those that the index has still to read. It names the same
/// block, and what it holds is never read: damaged, it keeps the history all the same.
const HISTORY_BEING_READ_FILE_NAME: &str = "history-being-read";

/// The file, among the coins themselves, that names the block of their snapshot once the history under it is validated. The marker stands beside the coins: when their
/// disk is away for one start, the snapshot is loaded again in their place, and they would be taken for those once they are back.
const HISTORY_VALIDATED_FILE_NAME: &str = "history-validated";

/// The suffix of a directory set aside as invalid.
const INVALID_SUFFIX: &str = "_INVALID";

/// The marker's name inside the invalid chainstate's directory: its own name for it, since the
/// marker lives in the directory it renames.
const INVALID_MARKER_FILE_NAME: &str = "base_blockhash";

/// Why the chainstates' files could not be read, written or moved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainstatesError {
    /// The snapshot marker exists but could not be read.
    MarkerUnreadable {
        /// The marker.
        path: PathBuf,
        /// The kind of failure.
        kind: io::ErrorKind,
    },
    /// The snapshot marker holds no block hash: the "snapshot chainstate dir is malformed".
    MarkerMalformed {
        /// The marker.
        path: PathBuf,
    },
    /// The snapshot marker could not be written.
    MarkerUnwritten {
        /// The marker.
        path: PathBuf,
        /// The kind of failure.
        kind: io::ErrorKind,
    },
    /// The invalid snapshot's chainstate could not be set aside: the message.
    InvalidationRenameFailed {
        /// The chainstate's directory.
        from: PathBuf,
        /// Where it was to go.
        destination: PathBuf,
        /// The kind of failure.
        kind: io::ErrorKind,
    },
    /// A directory of the background chainstate could not be moved into the active one's place, or
    /// removed: the message for its own cleanup.
    CleanupFailed {
        /// The path moved or removed.
        from: PathBuf,
        /// Where it was to go, when moved.
        destination: Option<PathBuf>,
        /// The kind of failure.
        kind: io::ErrorKind,
    },
}

impl fmt::Display for ChainstatesError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ChainstatesError::MarkerUnreadable { path, kind } => {
                write!(
                    formatter,
                    "[snapshot] {}: {reason}",
                    path.display(),
                    reason = Refusal(*kind)
                )
            }
            ChainstatesError::MarkerMalformed { path } => write!(
                formatter,
                "[snapshot] snapshot chainstate marker is malformed: {}",
                path.display()
            ),
            ChainstatesError::MarkerUnwritten { path, kind } => {
                write!(
                    formatter,
                    "[snapshot] writing {}: {reason}",
                    path.display(),
                    reason = Refusal(*kind)
                )
            }
            ChainstatesError::InvalidationRenameFailed {
                from, destination, ..
            } => write!(
                formatter,
                "Rename of '{}' -> '{}' failed. Move the folder {} away, or delete it: the next start fails in the same way otherwise.",
                from.display(),
                destination.display(),
                from.display()
            ),
            ChainstatesError::CleanupFailed {
                from,
                destination,
                kind,
            } => match destination {
                Some(destination) => write!(
                    formatter,
                    "Rename of '{}' -> '{}' failed ({reason}). Cannot clean up the background chainstate directory. {advice}",
                    from.display(),
                    destination.display(),
                    reason = Refusal(*kind),
                    advice = advice_on_a_refused_rename(*kind, destination)
                ),
                None => write!(
                    formatter,
                    "Deletion of {} failed ({reason}). Please remove it manually.",
                    from.display(),
                    reason = Refusal(*kind)
                ),
            },
        }
    }
}

impl std::error::Error for ChainstatesError {}

/// What to do about a change of name that the system refuses, for whoever may find the node stopped by it. Each file is whole, under one name or the other.
fn advice_on_a_refused_rename(kind: io::ErrorKind, destination: &Path) -> String {
    let first = match kind {
        io::ErrorKind::ResourceBusy => {
            "Close the program that has one of its files open, which debug.log names".to_owned()
        }
        io::ErrorKind::PermissionDenied => {
            "Look at the rights on this folder, and whether a program has it open".to_owned()
        }
        io::ErrorKind::DirectoryNotEmpty => format!(
            "Move what is in '{}' to another place: the node did not expect it there",
            destination.display()
        ),
        _ => "See to the disk".to_owned(),
    };
    format!(
        "Nothing is lost. {first}. Then start the node again, or give the command again if it still runs."
    )
}

/// What the data directory holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainstatesOnDisk {
    /// One chainstate, validated from the genesis block (or a snapshot validated before).
    Single,
    /// The active chainstate stands on a snapshot not validated yet, whose base block is this one;
    /// the background chainstate, if it started, is in `background/`.
    UnvalidatedSnapshot {
        /// The snapshot's base block.
        base_block_hash: BlockHash,
    },
    /// The snapshot was found invalid: its chainstate is set aside, and the background chainstate
    /// waits to take the active one's place ([`promote_background_chainstate`]).
    AfterInvalidSnapshot,
}

/// The directory the state file lives in, where every chainstate file is.
fn data_directory(persistence: &Persistence) -> PathBuf {
    let chainstate = persistence.chainstate_directory();
    chainstate
        .parent()
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
}

/// The snapshot marker of `persistence`.
#[must_use]
pub fn snapshot_marker_file(persistence: &Persistence) -> PathBuf {
    data_directory(persistence).join(SNAPSHOT_MARKER_FILE_NAME)
}

/// The directory the invalid snapshot's chainstate is moved to.
#[must_use]
pub fn invalid_chainstate_directory(persistence: &Persistence) -> PathBuf {
    data_directory(persistence).join(format!("{CHAINSTATE_DIRECTORY_NAME}{INVALID_SUFFIX}"))
}

/// The directory the invalid snapshot's blocks are moved to when the background chainstate's blocks
/// take their place.
#[must_use]
pub fn invalid_blocks_directory(persistence: &Persistence) -> PathBuf {
    let root = persistence.root_of_the_blocks();
    root.join(format!("{STORAGE_DIRECTORY_NAME}{INVALID_SUFFIX}"))
}

/// The background chainstate's directory.
#[must_use]
pub fn background_directory(persistence: &Persistence) -> PathBuf {
    data_directory(persistence).join(BACKGROUND_DIRECTORY_NAME)
}

/// The background chainstate's persistence.
#[must_use]
pub fn background_persistence(persistence: &Persistence) -> Persistence {
    let state_file_name = persistence
        .state_file
        .file_name()
        .map_or_else(|| PathBuf::from("utxo-set.bin"), PathBuf::from);
    Persistence {
        state_file: background_directory(persistence).join(state_file_name),
        // Beside the other blocks: the two change places in one move.
        blocks_root: persistence
            .blocks_root
            .as_ref()
            .map(|root| root.join(BACKGROUND_DIRECTORY_NAME)),
        checkpoint_interval_blocks: persistence.checkpoint_interval_blocks,
        checkpoint_heavy_bytes: persistence.checkpoint_heavy_bytes,
    }
}

/// The active chainstate's persistence, from the background one's.
#[must_use]
pub fn active_persistence(background: &Persistence) -> Option<Persistence> {
    let state_file_name = background.state_file.file_name()?;
    let data_directory = background.state_file.parent()?.parent()?;
    let blocks_root = background
        .blocks_root
        .as_ref()
        .and_then(|root| root.parent());
    Some(Persistence {
        state_file: data_directory.join(state_file_name),
        blocks_root: blocks_root.map(Path::to_path_buf),
        checkpoint_interval_blocks: background.checkpoint_interval_blocks,
        checkpoint_heavy_bytes: background.checkpoint_heavy_bytes,
    })
}

/// Writes the snapshot marker naming `base_block_hash`, synced.
///
/// # Errors
///
/// [`ChainstatesError::MarkerUnwritten`] when the file system refuses.
pub fn write_snapshot_marker(
    persistence: &Persistence,
    base_block_hash: &BlockHash,
) -> Result<(), ChainstatesError> {
    let path = snapshot_marker_file(persistence);
    write_block_hash_file(persistence, &path, base_block_hash)
}

/// Where the coins say that the history under their snapshot is validated.
fn history_validated_file(persistence: &Persistence) -> PathBuf {
    persistence
        .chainstate_directory()
        .join(HISTORY_VALIDATED_FILE_NAME)
}

/// Where the background directory says that its history is being validated.
fn history_being_validated_file(persistence: &Persistence) -> PathBuf {
    background_directory(persistence).join(HISTORY_BEING_VALIDATED_FILE_NAME)
}

/// Writes in the background directory that the history under `base_block_hash` is being validated there.
///
/// # Errors
///
/// [`ChainstatesError`]: what is written there does not read, or the file system refuses.
pub fn note_history_being_validated(
    persistence: &Persistence,
    base_block_hash: &BlockHash,
) -> Result<(), ChainstatesError> {
    let path = history_being_validated_file(persistence);
    if read_block_hash_file(&path)?.as_ref() == Some(base_block_hash) {
        return Ok(());
    }
    fs::create_dir_all(background_directory(persistence)).map_err(|error| {
        ChainstatesError::MarkerUnwritten {
            path: path.clone(),
            kind: error.kind(),
        }
    })?;
    write_block_hash_file(persistence, &path, base_block_hash)
}

/// Where the directory of the background chainstate, of `background`, says that an index has still to read its history.
fn history_being_read_file(background: &Persistence) -> PathBuf {
    data_directory(background).join(HISTORY_BEING_READ_FILE_NAME)
}

/// Writes beside the background chainstate of `background` that an index has still to read the history under `base_block_hash`: no start deletes that history before
/// [`forget_history_being_read`].
///
/// # Errors
///
/// [`ChainstatesError::MarkerUnwritten`] when the file system refuses, and the error of [`is_history_being_read`].
pub fn note_history_being_read(
    background: &Persistence,
    base_block_hash: &BlockHash,
) -> Result<(), ChainstatesError> {
    if is_history_being_read(background)? {
        return Ok(());
    }
    let path = history_being_read_file(background);
    write_block_hash_file(background, &path, base_block_hash)
}

/// Whether an index has still to read the history of the background chainstate of `background`.
///
/// # Errors
///
/// [`ChainstatesError::MarkerUnreadable`]: the file system does not say whether the file is there.
pub fn is_history_being_read(background: &Persistence) -> Result<bool, ChainstatesError> {
    let path = history_being_read_file(background);
    is_there(&path)
}

/// The indexes have read the history of the background chainstate of `background`, or read it no more: the next start may delete it. A power cut that brings the file back has
/// the next start wait for them once more, and nothing else.
///
/// # Errors
///
/// [`ChainstatesError::CleanupFailed`] when the file exists and cannot be removed.
pub fn forget_history_being_read(background: &Persistence) -> Result<(), ChainstatesError> {
    remove_file_if_any(&history_being_read_file(background))
}

/// Writes that the active chainstate started from `base_block_hash` without its blocks
/// ([`STATE_BASE_FILE_NAME`]).
///
/// # Errors
///
/// [`ChainstatesError::MarkerUnwritten`] when the file system refuses.
pub fn write_state_base(
    persistence: &Persistence,
    base_block_hash: &BlockHash,
) -> Result<(), ChainstatesError> {
    let path = data_directory(persistence).join(STATE_BASE_FILE_NAME);
    write_block_hash_file(persistence, &path, base_block_hash)
}

/// Writes `block_hash` alone in the file `path` of the data directory, synced, whole or not at all:
/// a file cut short names no block, and stopped every start.
fn write_block_hash_file(
    persistence: &Persistence,
    path: &Path,
    block_hash: &BlockHash,
) -> Result<(), ChainstatesError> {
    let unwritten = |error: io::Error| ChainstatesError::MarkerUnwritten {
        path: path.to_path_buf(),
        kind: error.kind(),
    };
    fs::create_dir_all(data_directory(persistence)).map_err(unwritten)?;
    let content = format!("{block_hash}\n");
    write_replacing(path, content.as_bytes()).map_err(unwritten)
}

/// The base block the snapshot marker names, or `None` without a marker.
///
/// # Errors
///
/// [`ChainstatesError::MarkerUnreadable`] or [`ChainstatesError::MarkerMalformed`].
pub fn read_snapshot_marker(
    persistence: &Persistence,
) -> Result<Option<BlockHash>, ChainstatesError> {
    read_block_hash_file(&snapshot_marker_file(persistence))
}

/// The block the active chainstate started from without its blocks: a snapshot's base, validated
/// since or not, or the tip of a state rebuilt from other files.
///
/// # Errors
///
/// [`ChainstatesError::MarkerUnreadable`] or [`ChainstatesError::MarkerMalformed`].
pub fn read_state_base(persistence: &Persistence) -> Result<Option<BlockHash>, ChainstatesError> {
    if let Some(base_block_hash) = read_snapshot_marker(persistence)? {
        return Ok(Some(base_block_hash));
    }
    read_block_hash_file(&data_directory(persistence).join(STATE_BASE_FILE_NAME))
}

/// The block hash alone in the file `path`; `None` without a file.
fn read_block_hash_file(path: &Path) -> Result<Option<BlockHash>, ChainstatesError> {
    let content = match held_files::read_to_string(path) {
        Ok(content) => content,
        Err(error) if is_nothing_there(&error) => return Ok(None),
        Err(error) => {
            return Err(ChainstatesError::MarkerUnreadable {
                path: path.to_path_buf(),
                kind: error.kind(),
            });
        }
    };
    content
        .trim_end()
        .parse::<BlockHash>()
        .map(Some)
        .map_err(|_| ChainstatesError::MarkerMalformed {
            path: path.to_path_buf(),
        })
}

/// Removes the snapshot marker, if any: the snapshot was validated, or its load failed.
///
/// # Errors
///
/// [`ChainstatesError::CleanupFailed`] when the file exists and cannot be removed.
pub fn remove_snapshot_marker(persistence: &Persistence) -> Result<(), ChainstatesError> {
    remove_file_if_any(&snapshot_marker_file(persistence))
}

fn remove_file_if_any(path: &Path) -> Result<(), ChainstatesError> {
    match held_files::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if is_nothing_there(&error) => Ok(()),
        Err(error) => Err(ChainstatesError::CleanupFailed {
            from: path.to_path_buf(),
            destination: None,
            kind: error.kind(),
        }),
    }
}

fn is_nothing_there(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
    )
}

/// `looked`, what the system said of `path`: a refusal stops whoever would move or remove something for it.
fn told_of<Answer>(path: &Path, looked: io::Result<Answer>) -> Result<Answer, ChainstatesError> {
    looked.map_err(|error| ChainstatesError::MarkerUnreadable {
        path: path.to_path_buf(),
        kind: error.kind(),
    })
}

fn is_there(path: &Path) -> Result<bool, ChainstatesError> {
    told_of(path, system_files::is_there(path))
}

/// Whether `directory` exists and holds an entry.
fn has_entries(directory: &Path) -> Result<bool, ChainstatesError> {
    told_of(directory, system_files::holds_anything(directory))
}

/// Whether an invalid snapshot's chainstate is set aside in the data directory, or may be: no snapshot is then loaded.
#[must_use]
pub fn has_invalid_snapshot_chainstate(persistence: &Persistence) -> bool {
    system_files::may_be_there(&invalid_chainstate_directory(persistence))
}

/// What the data directory holds, after finishing what a kill may have interrupted.
///
/// # Errors
///
/// [`ChainstatesError`]: the marker does not read, or a step cannot be finished.
pub fn inspect_chainstates(
    persistence: &Persistence,
) -> Result<ChainstatesOnDisk, ChainstatesError> {
    let marker = read_snapshot_marker(persistence)?;
    let has_active_chainstate = has_entries(&persistence.chainstate_directory())?;
    let has_invalid = is_there(&invalid_chainstate_directory(persistence))?;
    if let Some(base_block_hash) = marker {
        if has_active_chainstate {
            let validated = read_block_hash_file(&history_validated_file(persistence))?;
            if validated != Some(base_block_hash) {
                return Ok(ChainstatesOnDisk::UnvalidatedSnapshot { base_block_hash });
            }
            crate::log_info!(
                "[snapshot] the history under the coins in {} is validated already: what another load of the snapshot left beside them is removed",
                persistence.chainstate_directory().display()
            );
            forget_the_validation(persistence)?;
            return Ok(ChainstatesOnDisk::Single);
        }
        if has_invalid {
            move_marker_into_invalid_chainstate(persistence)?;
        } else {
            // A load stopped before its engine existed: the next start loads again.
            remove_snapshot_marker(persistence)?;
        }
    }
    let has_background = is_there(&background_directory(persistence))?;
    if has_invalid && has_background {
        return Ok(ChainstatesOnDisk::AfterInvalidSnapshot);
    }
    let history_being_validated = read_block_hash_file(&history_being_validated_file(persistence))?;
    if let Some(base_block_hash) = history_being_validated.filter(|_| has_active_chainstate) {
        crate::log_warning!(
            "[snapshot] {} is missing, and the history under the snapshot is not validated yet: it is written again, and the validation goes on",
            snapshot_marker_file(persistence).display()
        );
        write_snapshot_marker(persistence, &base_block_hash)?;
        return Ok(ChainstatesOnDisk::UnvalidatedSnapshot { base_block_hash });
    }
    if has_background && has_active_chainstate {
        // Its snapshot was validated, and a kill stopped its removal.
        remove_background_directory(persistence)?;
    } else if has_background {
        crate::log_warning!(
            "[snapshot] {} holds a validated history and no other chainstate is left: it is kept, and the node starts again from nothing",
            background_directory(persistence).display()
        );
    }
    Ok(ChainstatesOnDisk::Single)
}

/// Renames `from` to `to` unless it was done: `from` gone and `to` there.
fn rename_unless_done(from: &Path, destination: &Path) -> io::Result<()> {
    if !system_files::is_there(from)? {
        return Ok(());
    }
    system_files::rename(from, destination)
}

/// Sets the invalid snapshot's chainstate aside: `chainstate/` renamed `chainstate_INVALID/`, left
/// on disk for the enquiry, then the marker moved into it as `base_blockhash`.
///
/// # Errors
///
/// [`ChainstatesError::InvalidationRenameFailed`], with the message.
pub fn invalidate_snapshot_chainstate(
    persistence: &Persistence,
) -> Result<PathBuf, ChainstatesError> {
    let from = persistence.chainstate_directory();
    let destination = invalid_chainstate_directory(persistence);
    crate::log_info!(
        "[snapshot] renaming snapshot datadir {} to {}",
        from.display(),
        destination.display()
    );
    rename_unless_done(&from, &destination).map_err(|error| {
        ChainstatesError::InvalidationRenameFailed {
            from: from.clone(),
            destination: destination.clone(),
            kind: error.kind(),
        }
    })?;
    move_marker_into_invalid_chainstate(persistence)?;
    Ok(destination)
}

/// The marker moved into the invalid chainstate, under the name for it.
fn move_marker_into_invalid_chainstate(persistence: &Persistence) -> Result<(), ChainstatesError> {
    let from = snapshot_marker_file(persistence);
    let destination = invalid_chainstate_directory(persistence).join(INVALID_MARKER_FILE_NAME);
    rename_unless_done(&from, &destination).map_err(|error| ChainstatesError::CleanupFailed {
        from,
        destination: Some(destination),
        kind: error.kind(),
    })
}

/// After an invalid snapshot, the background chainstate takes the active one's place.
///
/// # Errors
///
/// [`ChainstatesError::CleanupFailed`]: a move or the removal failed; the next start finishes what
/// is left.
pub fn promote_background_chainstate(persistence: &Persistence) -> Result<(), ChainstatesError> {
    let background = background_persistence(persistence);
    if is_there(&background.storage_directory())? {
        for (from, destination) in moves_of_a_promotion(persistence) {
            rename_unless_done(&from, &destination).map_err(|error| {
                ChainstatesError::CleanupFailed {
                    from: from.clone(),
                    destination: Some(destination.clone()),
                    kind: error.kind(),
                }
            })?;
        }
    }
    remove_background_directory(persistence)
}

/// What takes another name, and which, in this order. The blocks validated behind the snapshot are moved last: once they are gone from there, those in place are
/// the good ones, and only the removal is left.
fn moves_of_a_promotion(persistence: &Persistence) -> [(PathBuf, PathBuf); 4] {
    let background = background_persistence(persistence);
    [
        (
            persistence.storage_directory(),
            invalid_blocks_directory(persistence),
        ),
        (
            background.chainstate_directory(),
            persistence.chainstate_directory(),
        ),
        (
            background.chain_marker_file(),
            persistence.chain_marker_file(),
        ),
        (
            background.storage_directory(),
            persistence.storage_directory(),
        ),
    ]
}

/// Once the snapshot is validated: the marker removed, then the background chainstate. Killed
/// between the two, the node finds one chainstate, validated, and [`inspect_chainstates`] removes
/// the rest.
///
/// # Errors
///
/// [`ChainstatesError::CleanupFailed`].
pub fn remove_background_chainstate(persistence: &Persistence) -> Result<(), ChainstatesError> {
    crate::log_info!(
        "[snapshot] every block is validated: the coins used for that go ({})",
        background_directory(persistence).display()
    );
    // The history was validated in the directory removed: the node keeps none of its blocks.
    if let Some(base_block_hash) = read_snapshot_marker(persistence)? {
        write_state_base(persistence, &base_block_hash)?;
        if is_there(&persistence.chainstate_directory())? {
            let among_the_coins = history_validated_file(persistence);
            write_block_hash_file(persistence, &among_the_coins, &base_block_hash)?;
        }
    }
    forget_the_validation(persistence)
}

/// Removes what a validation of the history needs, in the order that a cut cannot turn against the coins.
fn forget_the_validation(persistence: &Persistence) -> Result<(), ChainstatesError> {
    // First: once the marker is gone, it would have the next start take the snapshot for unvalidated.
    remove_file_if_any(&history_being_validated_file(persistence))?;
    sync_if_there(&background_directory(persistence))?;
    remove_snapshot_marker(persistence)?;
    // A power cut must not bring back the marker beside a history half removed: the node would take
    // its snapshot for unvalidated and open it.
    sync_if_there(&data_directory(persistence))?;
    remove_background_directory(persistence)
}

fn sync_if_there(directory: &Path) -> Result<(), ChainstatesError> {
    if !is_there(directory)? {
        return Ok(());
    }
    sync_directory(directory).map_err(|error| ChainstatesError::CleanupFailed {
        from: directory.to_path_buf(),
        destination: None,
        kind: error.kind,
    })
}

/// The state goes last: what is left of a removal cut short is looked for beside it.
fn remove_background_directory(persistence: &Persistence) -> Result<(), ChainstatesError> {
    let background = background_persistence(persistence);
    let state_directory = background_directory(persistence);
    for directory in [background.root_of_the_blocks(), &state_directory] {
        remove_directory_if_any(directory)?;
    }
    Ok(())
}

fn remove_directory_if_any(directory: &Path) -> Result<(), ChainstatesError> {
    match held_files::remove_dir_all(directory) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(ChainstatesError::CleanupFailed {
            from: directory.to_path_buf(),
            destination: None,
            kind: error.kind(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroUsize;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};

    use bitcoin2050_primitives::{BlockHash, Hash256};

    use super::{
        ChainstatesError, ChainstatesOnDisk, active_persistence, background_directory,
        background_persistence, forget_history_being_read, history_being_read_file,
        history_being_validated_file, inspect_chainstates, invalid_blocks_directory,
        invalid_chainstate_directory, invalidate_snapshot_chainstate, is_history_being_read,
        moves_of_a_promotion, note_history_being_read, note_history_being_validated,
        promote_background_chainstate, read_snapshot_marker, remove_background_chainstate,
        rename_unless_done, snapshot_marker_file, write_snapshot_marker,
    };
    use crate::sync::Persistence;

    static NEXT_DIRECTORY: AtomicUsize = AtomicUsize::new(0);

    /// A data directory of its own for one test, emptied first.
    fn persistence_in_scratch(name: &str) -> Persistence {
        let number = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
        let directory = crate::test_folders::own_folder().join(format!(
            "node-chainstates-{}-{name}-{number}",
            std::process::id()
        ));
        // A directory left by an earlier run of the same process number is stale.
        let _stale = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        Persistence {
            blocks_root: None,
            state_file: directory.join("utxo-set.bin"),
            checkpoint_interval_blocks: NonZeroUsize::new(250).unwrap(),
            checkpoint_heavy_bytes: 0,
        }
    }

    fn base_block() -> BlockHash {
        BlockHash::from_hash(Hash256::from_bytes([7; 32]))
    }

    /// A directory holding one file, as an engine's directory holds its files.
    fn fill(directory: &PathBuf, file_name: &str) {
        std::fs::create_dir_all(directory).unwrap();
        std::fs::write(directory.join(file_name), b"engine file").unwrap();
    }

    #[test]
    fn passing_a_snapshot_marker_beside_its_chainstate_reads_as_unvalidated() {
        let persistence = persistence_in_scratch("unvalidated");
        fill(&persistence.chainstate_directory(), "segment");

        write_snapshot_marker(&persistence, &base_block()).unwrap();

        assert_eq!(
            read_snapshot_marker(&persistence).unwrap(),
            Some(base_block())
        );
        assert_eq!(
            inspect_chainstates(&persistence).unwrap(),
            ChainstatesOnDisk::UnvalidatedSnapshot {
                base_block_hash: base_block()
            }
        );
    }

    #[test]
    fn breaking_a_marker_without_a_block_hash_is_refused_as_malformed() {
        let persistence = persistence_in_scratch("malformed");
        std::fs::write(snapshot_marker_file(&persistence), "not a hash\n").unwrap();

        assert_eq!(
            inspect_chainstates(&persistence),
            Err(ChainstatesError::MarkerMalformed {
                path: snapshot_marker_file(&persistence)
            })
        );
    }

    /// Written again at each start that finds an index behind, and gone once it has read the history.
    #[test]
    fn passing_a_history_is_being_read_until_it_is_forgotten() {
        let background = background_persistence(&persistence_in_scratch("being-read"));
        assert_eq!(is_history_being_read(&background), Ok(false));

        note_history_being_read(&background, &base_block()).unwrap();
        note_history_being_read(&background, &base_block()).unwrap();
        assert_eq!(is_history_being_read(&background), Ok(true));

        forget_history_being_read(&background).unwrap();
        forget_history_being_read(&background).unwrap();
        assert_eq!(is_history_being_read(&background), Ok(false));
    }

    /// The disk changed the file: the history that an index has still to read stays, and the node starts.
    #[test]
    fn breaking_a_damaged_file_keeps_the_history_for_its_reader() {
        let background = background_persistence(&persistence_in_scratch("damaged-reader"));
        note_history_being_read(&background, &base_block()).unwrap();
        std::fs::write(history_being_read_file(&background), "not a hash\n").unwrap();

        note_history_being_read(&background, &base_block()).unwrap();

        assert_eq!(is_history_being_read(&background), Ok(true));
    }

    /// A node that never loaded a snapshot, or whose snapshot was validated and cleaned up, holds
    /// one chainstate: no marker, no background directory.
    #[test]
    fn neutral_a_node_without_a_snapshot_holds_a_single_chainstate() {
        let persistence = persistence_in_scratch("single");
        fill(&persistence.chainstate_directory(), "segment");

        assert_eq!(read_snapshot_marker(&persistence).unwrap(), None);
        assert_eq!(
            inspect_chainstates(&persistence).unwrap(),
            ChainstatesOnDisk::Single
        );
    }

    /// Setting the invalid snapshot aside, then promoting the background chainstate, leaves the
    /// background's state and blocks where the active ones were, the invalid ones kept apart, and
    /// no marker.
    #[test]
    fn inverse_an_invalid_snapshot_set_aside_gives_its_place_to_the_background() {
        let persistence = persistence_in_scratch("invalid");
        let background = background_persistence(&persistence);
        fill(&persistence.chainstate_directory(), "snapshot-segment");
        fill(&persistence.storage_directory(), "snapshot-blocks");
        fill(&background.chainstate_directory(), "history-segment");
        fill(&background.storage_directory(), "history-blocks");
        write_snapshot_marker(&persistence, &base_block()).unwrap();

        let invalid = invalidate_snapshot_chainstate(&persistence).unwrap();
        let after_invalidation = inspect_chainstates(&persistence).unwrap();
        promote_background_chainstate(&persistence).unwrap();

        assert_eq!(invalid, invalid_chainstate_directory(&persistence));
        assert!(invalid.join("snapshot-segment").exists());
        assert!(invalid.join("base_blockhash").exists());
        assert_eq!(after_invalidation, ChainstatesOnDisk::AfterInvalidSnapshot);
        assert!(
            persistence
                .chainstate_directory()
                .join("history-segment")
                .exists()
        );
        assert!(
            persistence
                .storage_directory()
                .join("history-blocks")
                .exists()
        );
        assert!(
            invalid_blocks_directory(&persistence)
                .join("snapshot-blocks")
                .exists()
        );
        assert!(!background.chainstate_directory().exists());
        assert_eq!(
            inspect_chainstates(&persistence).unwrap(),
            ChainstatesOnDisk::Single
        );
    }

    /// A kill between the rename of the invalid chainstate and the move of its marker is finished
    /// at the next start, which then promotes the background chainstate, never takes the missing
    /// chainstate for a fresh start.
    #[test]
    fn derived_an_invalidation_interrupted_by_a_kill_is_finished_at_the_next_start() {
        let persistence = persistence_in_scratch("interrupted");
        let background = background_persistence(&persistence);
        fill(&background.chainstate_directory(), "history-segment");
        fill(
            &invalid_chainstate_directory(&persistence),
            "snapshot-segment",
        );
        write_snapshot_marker(&persistence, &base_block()).unwrap();

        let found = inspect_chainstates(&persistence).unwrap();

        assert_eq!(found, ChainstatesOnDisk::AfterInvalidSnapshot);
        assert!(!snapshot_marker_file(&persistence).exists());
        assert!(
            invalid_chainstate_directory(&persistence)
                .join("base_blockhash")
                .exists()
        );
    }

    /// The background chainstate has taken its place, and the node was cut off before the last of `background/` was removed: the blocks in place are the good
    /// ones by then.
    #[test]
    fn breaking_a_promotion_cut_off_at_its_last_removal_is_finished_at_the_next_start() {
        let persistence = persistence_in_scratch("promoted-and-cut-off");
        let background = background_persistence(&persistence);
        fill(&persistence.chainstate_directory(), "snapshot-segment");
        fill(&persistence.storage_directory(), "snapshot-blocks");
        fill(&background.chainstate_directory(), "history-segment");
        fill(&background.storage_directory(), "history-blocks");
        write_snapshot_marker(&persistence, &base_block()).unwrap();
        invalidate_snapshot_chainstate(&persistence).unwrap();
        promote_background_chainstate(&persistence).unwrap();
        fill(&background_directory(&persistence), "what-a-cut-leaves");

        // What a start does.
        if inspect_chainstates(&persistence).unwrap() == ChainstatesOnDisk::AfterInvalidSnapshot {
            promote_background_chainstate(&persistence).unwrap();
        }

        let good_blocks = persistence.storage_directory().join("history-blocks");
        assert!(good_blocks.exists());
        let good_coins = persistence.chainstate_directory().join("history-segment");
        assert!(good_coins.exists());
        assert!(!background_directory(&persistence).exists());
    }

    /// A node whose snapshot was found invalid: its coins are set aside, and the history validated behind waits to take their place.
    fn node_after_an_invalid_snapshot(name: &str) -> Persistence {
        let persistence = persistence_in_scratch(name);
        let background = background_persistence(&persistence);
        fill(&persistence.chainstate_directory(), "snapshot-segment");
        fill(&persistence.storage_directory(), "snapshot-blocks");
        fill(&background.chainstate_directory(), "history-segment");
        fill(&background.storage_directory(), "history-blocks");
        std::fs::write(background.chain_marker_file(), "chain").unwrap();
        write_snapshot_marker(&persistence, &base_block()).unwrap();
        invalidate_snapshot_chainstate(&persistence).unwrap();
        persistence
    }

    fn names_in(directory: &Path) -> Vec<String> {
        let entries = std::fs::read_dir(directory).unwrap();
        let names = entries.map(|entry| entry.unwrap().file_name().into_string().unwrap());
        let mut names: Vec<String> = names.collect();
        names.sort();
        names
    }

    /// The good blocks and coins are in their place, and those of the snapshot are apart: no folder holds some of both.
    fn assert_promoted(persistence: &Persistence) {
        let places = [
            (persistence.storage_directory(), "history-blocks"),
            (persistence.chainstate_directory(), "history-segment"),
            (invalid_blocks_directory(persistence), "snapshot-blocks"),
        ];
        for (directory, expected) in places {
            assert_eq!(names_in(&directory), [expected], "{}", directory.display());
        }
        assert!(!background_directory(persistence).exists());
    }

    #[test]
    fn breaking_a_promotion_cut_after_any_of_its_moves_is_finished_at_the_next_start() {
        let move_count = moves_of_a_promotion(&persistence_in_scratch("moves")).len();
        for moves_made in 0..=move_count {
            let persistence = node_after_an_invalid_snapshot(&format!("cut-after-{moves_made}"));
            let moves = moves_of_a_promotion(&persistence);
            for (from, destination) in moves.iter().take(moves_made) {
                rename_unless_done(from, destination).unwrap();
            }

            // What a start does.
            let found = inspect_chainstates(&persistence);
            promote_background_chainstate(&persistence).unwrap();

            assert_eq!(found, Ok(ChainstatesOnDisk::AfterInvalidSnapshot));
            assert_promoted(&persistence);
        }
    }

    /// Blocks are where the good ones go, and it is not known whose they are: neither are they taken for those of the snapshot, nor mixed with the good ones.
    #[test]
    fn breaking_blocks_found_where_the_good_ones_go_are_mixed_with_no_others() {
        let persistence = node_after_an_invalid_snapshot("somebody-else");
        for (from, destination) in moves_of_a_promotion(&persistence).iter().take(3) {
            rename_unless_done(from, destination).unwrap();
        }
        let place = persistence.storage_directory();
        fill(&place, "unknown-blocks");

        let refusal = promote_background_chainstate(&persistence).unwrap_err();

        let named = place.display().to_string();
        assert!(refusal.to_string().contains(&named), "{refusal}");
        assert_eq!(names_in(&place), ["unknown-blocks"]);
        let set_aside = invalid_blocks_directory(&persistence);
        assert_eq!(names_in(&set_aside), ["snapshot-blocks"]);
        let good_ones = background_persistence(&persistence).storage_directory();
        assert_eq!(names_in(&good_ones), ["history-blocks"]);
        std::fs::remove_dir_all(&place).unwrap();
        promote_background_chainstate(&persistence).unwrap();
        assert_promoted(&persistence);
    }

    /// Another program reads one of the good blocks for longer than the node waits: they stay whole where they are, and the next start ends the promotion.
    #[cfg(windows)]
    #[test]
    fn breaking_a_good_block_file_that_stays_open_waits_for_the_next_start() {
        let persistence = node_after_an_invalid_snapshot("good-block-held");
        let good_ones = background_persistence(&persistence).storage_directory();
        fill(&good_ones, "another");
        let held = std::fs::File::open(good_ones.join("history-blocks")).unwrap();

        let refusal = promote_background_chainstate(&persistence).unwrap_err();

        let told = refusal.to_string();
        assert!(
            told.contains("Close the program that has one of its files open"),
            "{told}"
        );
        assert_eq!(names_in(&good_ones), ["another", "history-blocks"]);
        assert!(!persistence.storage_directory().exists());
        drop(held);
        std::fs::remove_file(good_ones.join("another")).unwrap();
        assert_eq!(
            inspect_chainstates(&persistence),
            Ok(ChainstatesOnDisk::AfterInvalidSnapshot)
        );
        promote_background_chainstate(&persistence).unwrap();
        assert_promoted(&persistence);
    }

    /// A marker left by a load stopped before its engine existed is removed: the next start loads
    /// the snapshot again, as a first start.
    #[test]
    fn derived_a_marker_without_any_chainstate_is_a_load_that_never_began() {
        let persistence = persistence_in_scratch("stale-marker");
        write_snapshot_marker(&persistence, &base_block()).unwrap();

        assert_eq!(
            inspect_chainstates(&persistence).unwrap(),
            ChainstatesOnDisk::Single
        );
        assert!(!snapshot_marker_file(&persistence).exists());
    }

    /// Once validated, the background directory and the marker go, the active chainstate stays.
    #[test]
    fn derived_the_cleanup_after_validation_keeps_only_the_active_chainstate() {
        let persistence = persistence_in_scratch("validated");
        let background = background_persistence(&persistence);
        fill(&persistence.chainstate_directory(), "snapshot-segment");
        fill(&background.chainstate_directory(), "history-segment");
        write_snapshot_marker(&persistence, &base_block()).unwrap();

        remove_background_chainstate(&persistence).unwrap();

        assert!(
            persistence
                .chainstate_directory()
                .join("snapshot-segment")
                .exists()
        );
        assert!(!background.chainstate_directory().exists());
        assert_eq!(
            inspect_chainstates(&persistence).unwrap(),
            ChainstatesOnDisk::Single
        );
    }

    /// Killed once the marker is gone and before the background directory is, the node finds its one
    /// chainstate, and removes the rest.
    #[test]
    fn breaking_a_kill_during_the_cleanup_leaves_one_valid_chainstate() {
        let persistence = persistence_in_scratch("killed-cleanup");
        let background = background_persistence(&persistence);
        fill(&persistence.chainstate_directory(), "snapshot-segment");
        fill(&background.chainstate_directory(), "history-segment");

        let layout = inspect_chainstates(&persistence).unwrap();

        assert_eq!(layout, ChainstatesOnDisk::Single);
        assert!(persistence.chainstate_directory().exists());
        assert!(!background_directory(&persistence).exists());
    }

    /// A copy of the directory left the marker out, a file of one line. The history is not validated yet, and the node goes on validating it: taken for
    /// the rest of a cleanup, it would be thrown away, and the snapshot said validated.
    #[test]
    fn breaking_a_lost_marker_does_not_make_the_snapshot_validated() {
        let persistence = persistence_in_scratch("lost-marker");
        let background = background_persistence(&persistence);
        fill(&persistence.chainstate_directory(), "snapshot-segment");
        fill(&background.chainstate_directory(), "history-segment");
        write_snapshot_marker(&persistence, &base_block()).unwrap();
        note_history_being_validated(&persistence, &base_block()).unwrap();
        std::fs::remove_file(snapshot_marker_file(&persistence)).unwrap();

        let layout = inspect_chainstates(&persistence).unwrap();

        assert_eq!(
            layout,
            ChainstatesOnDisk::UnvalidatedSnapshot {
                base_block_hash: base_block()
            }
        );
        assert_eq!(
            read_snapshot_marker(&persistence).unwrap(),
            Some(base_block())
        );
        assert!(background.chainstate_directory().exists());
    }

    /// Once the history is validated, nothing says any more that it is being so: a kill before the background directory is gone changes nothing.
    #[test]
    fn neutral_a_history_validated_is_not_taken_for_one_being_validated() {
        let persistence = persistence_in_scratch("validated-then-killed");
        let background = background_persistence(&persistence);
        fill(&persistence.chainstate_directory(), "snapshot-segment");
        write_snapshot_marker(&persistence, &base_block()).unwrap();
        note_history_being_validated(&persistence, &base_block()).unwrap();

        remove_background_chainstate(&persistence).unwrap();
        // What the kill left of it.
        fill(&background.chainstate_directory(), "history-segment");

        let layout = inspect_chainstates(&persistence).unwrap();
        assert_eq!(layout, ChainstatesOnDisk::Single);
        assert!(!background_directory(&persistence).exists());
    }

    /// The word in the background directory goes before the marker does. Killed between the two, the node compares the history once more.
    #[test]
    fn derived_the_word_of_the_background_goes_before_the_marker() {
        let persistence = persistence_in_scratch("word-first");
        fill(&persistence.chainstate_directory(), "snapshot-segment");
        write_snapshot_marker(&persistence, &base_block()).unwrap();
        // A directory where the word is expected: its removal fails.
        let word = history_being_validated_file(&persistence);
        std::fs::create_dir_all(&word).unwrap();

        let refused = remove_background_chainstate(&persistence);

        assert!(matches!(
            refused,
            Err(ChainstatesError::CleanupFailed { from, .. }) if from == word
        ));
        assert_eq!(
            read_snapshot_marker(&persistence).unwrap(),
            Some(base_block())
        );
    }

    /// The invalid snapshot thrown away by hand before the restart: the history, hours of
    /// validation, is all that is left.
    #[test]
    fn breaking_the_only_chainstate_left_is_never_removed() {
        let persistence = persistence_in_scratch("history-alone");
        let background = background_persistence(&persistence);
        fill(&background.chainstate_directory(), "history-segment");

        let layout = inspect_chainstates(&persistence).unwrap();

        assert_eq!(layout, ChainstatesOnDisk::Single);
        assert!(background.chainstate_directory().exists());
    }

    /// The marker left beside a history half removed would have the next start open it.
    #[test]
    fn breaking_the_marker_goes_before_the_history() {
        let persistence = persistence_in_scratch("marker-first");
        fill(&persistence.chainstate_directory(), "snapshot-segment");
        write_snapshot_marker(&persistence, &base_block()).unwrap();
        // A file where a directory is expected: the removal fails.
        std::fs::write(background_directory(&persistence), "no directory").unwrap();

        let refused = remove_background_chainstate(&persistence);

        assert!(matches!(
            refused,
            Err(ChainstatesError::CleanupFailed { from, .. })
                if from == background_directory(&persistence)
        ));
        assert_eq!(read_snapshot_marker(&persistence).unwrap(), None);
    }

    #[test]
    fn inverse_the_active_persistence_is_found_from_the_background_one() {
        let persistence = persistence_in_scratch("active-of-background");

        let active = active_persistence(&background_persistence(&persistence)).unwrap();

        assert_eq!(active.state_file, persistence.state_file);
        assert_eq!(
            active.checkpoint_interval_blocks,
            persistence.checkpoint_interval_blocks
        );
    }

    /// The background persistence lives in its own directory, with the same state file name and
    /// checkpoint interval.
    #[test]
    fn derived_the_background_persistence_lives_apart_with_the_same_interval() {
        let persistence = persistence_in_scratch("layout");

        let background = background_persistence(&persistence);

        assert_eq!(
            background.state_file.file_name(),
            persistence.state_file.file_name()
        );
        assert_eq!(
            background.checkpoint_interval_blocks,
            persistence.checkpoint_interval_blocks
        );
        assert_ne!(
            background.chainstate_directory(),
            persistence.chainstate_directory()
        );
        assert!(
            background
                .chainstate_directory()
                .starts_with(persistence.state_file.parent().unwrap().join("background"))
        );
    }
}
