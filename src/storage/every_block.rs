//! A storage directory that keeps every block goes on so until its owner gives `-prune`: on the main network a node prunes when nobody says
//! anything, and one start without `-prune=0` would delete a chain that took days to download.
//!
//! What was asked last is written in the directory, and read there. That no block is missing yet says nothing of it: a node with a target of
//! 50,000 MiB has deleted nothing either before its chain is that long.

use std::io;
use std::path::Path;

use bitcoin2050_block_files::NetworkMagic;
use bitcoin2050_utxo_store::held_files;

use crate::arguments::{BYTES_PER_MEBIBYTE, MINIMUM_PRUNE_TARGET_MEBIBYTES, PruneTarget};
use crate::blocks_to_store::MOST_BYTES_VALIDATED_AGAIN;
use crate::storage::flat_files::{FileOperation, file_error, sync_directory};
use crate::storage::{NodeStorage, StorageError};
use crate::sync::unread_blocks::MOST_UNREAD_BYTES;
use crate::system_files::replace_file;

/// The file of a storage directory whose blocks are all kept.
pub const EVERY_BLOCK_FILE_NAME: &str = "every-block";
/// What the file says to whoever opens it: that it is there is what counts.
const EVERY_BLOCK_TEXT: &str =
    "This node keeps every block, until it is started with -prune=<MiB to keep>.\n";

/// The file of a storage directory whose node was given a target: how many MiB of blocks to keep.
pub const LAST_TARGET_FILE_NAME: &str = "prune-target";

/// The target that the node of `directory` was last started with, in MiB; `None` when it keeps every block, deletes them by hand alone, or was never
/// asked by a version that writes it.
#[must_use]
pub fn last_target_mebibytes(directory: &Path) -> Option<u64> {
    let text = held_files::read(directory.join(LAST_TARGET_FILE_NAME)).ok()?;
    str::from_utf8(&text).ok()?.trim_end().parse().ok()
}

/// Whether the node is to keep every block of `directory`. A file system that does not answer is not taken for a no: the blocks would be deleted.
#[must_use]
pub fn keeps_every_block(directory: &Path) -> bool {
    !matches!(
        directory.join(EVERY_BLOCK_FILE_NAME).try_exists(),
        Ok(false)
    )
}

/// The most that the files of a node that prunes take, when nobody chose its target: this target, what its wallets have not read yet, and what comes
/// between two writes of its state.
pub const MOST_BYTES_WHEN_PRUNED_BY_DEFAULT: u64 = MINIMUM_PRUNE_TARGET_MEBIBYTES
    * BYTES_PER_MEBIBYTE
    + MOST_UNREAD_BYTES
    + MOST_BYTES_VALIDATED_AGAIN;

/// Whether `directory`, where no version of the node wrote what it was asked, keeps every block all the same: its files take more than
/// `most_bytes_when_pruned`, and no block that was connected is missing. Nobody can tell why, and what is deleted does not come back.
#[must_use]
pub fn was_kept_whole(directory: &Path, magic: NetworkMagic, most_bytes_when_pruned: u64) -> bool {
    if last_target_mebibytes(directory).is_some() {
        return false;
    }
    // Most nodes prune: nothing is opened for them.
    if bytes_of_the_files_in(directory) <= most_bytes_when_pruned {
        return false;
    }
    match NodeStorage::open(directory, magic) {
        Ok(storage) => {
            storage.current_usage_bytes() > most_bytes_when_pruned
                && storage.last_height_without_its_bytes().is_none()
        }
        // Nothing is deleted on a guess: the start says what is wrong with them.
        Err(_unreadable) => true,
    }
}

fn bytes_of_the_files_in(directory: &Path) -> u64 {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return 0;
    };
    let lengths = entries.filter_map(|entry| Some(entry.ok()?.metadata().ok()?.len()));
    lengths.fold(0, u64::saturating_add)
}

/// Writes in `directory` what the node was asked to keep of its blocks, for a start where nobody says it.
///
/// # Errors
///
/// [`StorageError::Directory`] when the file system refuses.
pub fn remember_what_was_asked(
    directory: &Path,
    prune: Option<PruneTarget>,
) -> Result<(), StorageError> {
    let target = prune.filter(|target| !target.is_manual());
    // Cut between the two, the directory says that every block is kept: nothing is deleted.
    if let Some(target) = target {
        remember_the_target(directory, target.bytes() / BYTES_PER_MEBIBYTE)?;
        return remember_what_is_kept(directory, prune);
    }
    remember_what_is_kept(directory, prune)?;
    forget_the_target(directory)
}

fn remember_the_target(directory: &Path, mebibytes: u64) -> Result<(), StorageError> {
    if last_target_mebibytes(directory) == Some(mebibytes) {
        return Ok(());
    }
    let file = directory.join(LAST_TARGET_FILE_NAME);
    replace_file(&file, format!("{mebibytes}\n").as_bytes())
        .map_err(|error| StorageError::Directory(file_error(&file, FileOperation::Write, &error)))
}

fn forget_the_target(directory: &Path) -> Result<(), StorageError> {
    let file = directory.join(LAST_TARGET_FILE_NAME);
    match held_files::remove_file(&file) {
        Ok(()) => sync_directory(directory).map_err(StorageError::Directory),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(StorageError::Directory(file_error(
            &file,
            FileOperation::Remove,
            &error,
        ))),
    }
}

/// Remembers in `directory` whether its blocks are all kept, as `prune` says.
///
/// # Errors
///
/// [`StorageError::Files`] when the file system refuses.
pub fn remember_what_is_kept(
    directory: &Path,
    prune: Option<PruneTarget>,
) -> Result<(), StorageError> {
    let file = directory.join(EVERY_BLOCK_FILE_NAME);
    let refused =
        |operation, error: &io::Error| StorageError::Directory(file_error(&file, operation, error));
    match (prune, keeps_every_block(directory)) {
        (None, true) | (Some(_), false) => Ok(()),
        (None, false) => replace_file(&file, EVERY_BLOCK_TEXT.as_bytes())
            .map_err(|error| refused(FileOperation::Write, &error)),
        (Some(_), true) => {
            held_files::remove_file(&file)
                .map_err(|error| refused(FileOperation::Remove, &error))?;
            sync_directory(directory).map_err(StorageError::Directory)
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        reason = "in a test, a failure is the test failure, with its location"
    )]

    use std::path::PathBuf;

    use super::{EVERY_BLOCK_FILE_NAME, keeps_every_block, remember_what_is_kept};
    use crate::arguments::PruneTarget;

    fn scratch(name: &str) -> PathBuf {
        let directory = crate::test_folders::own_folder()
            .join(format!("every-block-{}-{name}", std::process::id()));
        std::fs::remove_dir_all(&directory).ok();
        std::fs::create_dir_all(&directory).unwrap();
        directory
    }

    #[test]
    fn passing_a_directory_that_keeps_every_block_is_known_again() {
        let directory = scratch("kept");
        assert!(!keeps_every_block(&directory));

        remember_what_is_kept(&directory, None).unwrap();
        remember_what_is_kept(&directory, None).unwrap();

        assert!(keeps_every_block(&directory));
    }

    #[test]
    fn inverse_a_target_given_ends_it() {
        let directory = scratch("pruned");
        remember_what_is_kept(&directory, None).unwrap();

        remember_what_is_kept(&directory, Some(PruneTarget::manual())).unwrap();

        assert!(!keeps_every_block(&directory));
        assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 0);
    }

    /// A file in the place of the directory. Windows says of it that nothing is there, which is an answer: a name that no system takes does it.
    fn directory_that_does_not_answer() -> PathBuf {
        if cfg!(windows) {
            return PathBuf::from("no\0answer");
        }
        let not_a_directory = scratch("no-answer").join("file");
        std::fs::write(&not_a_directory, "").unwrap();
        not_a_directory
    }

    /// Blocks are deleted only when the file system says that nobody asked to keep them.
    #[test]
    fn breaking_a_directory_that_does_not_answer_is_not_taken_for_a_no() {
        assert!(keeps_every_block(&directory_that_does_not_answer()));
    }

    /// A stop between the making of the file and its text leaves it empty.
    #[test]
    fn derived_an_empty_file_says_it_as_well() {
        let directory = scratch("empty");
        std::fs::write(directory.join(EVERY_BLOCK_FILE_NAME), "").unwrap();

        assert!(keeps_every_block(&directory));
    }
}
