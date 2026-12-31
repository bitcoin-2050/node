//! One node at a time on a data directory: the lock the node takes before it opens anything there.

use std::fs::{self, File, OpenOptions, TryLockError};
use std::path::{Path, PathBuf};
use std::{fmt, io};

use bitcoin2050_utxo_store::held_files;

use crate::system_files::{Refusal, sync_names_in};

/// The file locked, the name.
pub const LOCK_FILE_NAME: &str = ".lock";

/// Why the data directory could not be locked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DataDirectoryLockError {
    /// Another node holds it.
    HeldByAnother { directory: PathBuf },
    /// The lock file could not be created or locked.
    Inaccessible {
        directory: PathBuf,
        /// What the system answered.
        kind: io::ErrorKind,
    },
    /// Its disk takes what is written, and does not say when it is safe from a power cut: some shares of other computers.
    ConfirmsNothing {
        directory: PathBuf,
        /// What the system answered.
        kind: io::ErrorKind,
    },
    /// One of its folders is a link, and what it leads to is not there.
    LinkToNowhere { link: PathBuf },
}

impl DataDirectoryLockError {
    /// What the system answered when it was asked to bring the files of `directory` to its disk.
    fn of_a_disk_asked_to_confirm(directory: &Path, error: &io::Error) -> DataDirectoryLockError {
        let directory = directory.to_path_buf();
        let kind = error.kind();
        match kind {
            // `ENOTSUP` for a file, `EINVAL` for a directory: this disk knows no such request.
            io::ErrorKind::Unsupported | io::ErrorKind::InvalidInput => {
                DataDirectoryLockError::ConfirmsNothing { directory, kind }
            }
            _ => DataDirectoryLockError::Inaccessible { directory, kind },
        }
    }
}

impl fmt::Display for DataDirectoryLockError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DataDirectoryLockError::HeldByAnother { directory } => write!(
                formatter,
                "Cannot obtain a lock on directory {}. The node is probably already running.",
                directory.display()
            ),
            DataDirectoryLockError::Inaccessible { directory, kind } => write!(
                formatter,
                "Cannot write to directory {}; check permissions: {reason}",
                directory.display(),
                reason = Refusal(*kind)
            ),
            DataDirectoryLockError::ConfirmsNothing { directory, kind } => write!(
                formatter,
                "The disk of {} does not confirm what is written on it ({reason}): a power cut could take the coins, the blocks and the wallets, and nothing would tell. Keep this directory on another disk.",
                directory.display(),
                reason = Refusal(*kind)
            ),
            DataDirectoryLockError::LinkToNowhere { link } => write!(
                formatter,
                "{} is a link, and what it leads to is not there: its disk may not be plugged in, or mounted. Put it back, and start again: nothing is lost. If it is gone for good, remove the link: the node goes on without what was there, and makes or downloads again what it needs.",
                link.display()
            ),
        }
    }
}

impl std::error::Error for DataDirectoryLockError {}

/// Refuses a node one of whose `folders` is a link that leads nowhere. It would take what is there for lost, start its chain again from the first block, and
/// take everything that follows the chain back with it.
///
/// # Errors
///
/// [`DataDirectoryLockError::LinkToNowhere`]
pub fn refuse_links_to_nowhere(folders: &[PathBuf]) -> Result<(), DataDirectoryLockError> {
    for folder in folders {
        if folder.is_symlink() && matches!(folder.try_exists(), Ok(false)) {
            return Err(DataDirectoryLockError::LinkToNowhere {
                link: folder.clone(),
            });
        }
    }
    Ok(())
}

/// A data directory held by this node, until dropped; the system lets it go when the process ends,
/// even by `kill -9`.
#[derive(Debug)]
pub struct DataDirectoryLock {
    file: File,
    /// The directory itself: whoever takes the lock file away while the node runs does not let another node in. `None` where the system locks no directory.
    directory: Option<File>,
}

impl DataDirectoryLock {
    /// Takes `directory`, created if it does not exist.
    ///
    /// # Errors
    ///
    /// [`DataDirectoryLockError`]: another node holds it, it cannot be written, or its disk confirms nothing.
    pub fn acquire(directory: &Path) -> Result<DataDirectoryLock, DataDirectoryLockError> {
        let inaccessible = |error: io::Error| DataDirectoryLockError::Inaccessible {
            directory: directory.to_path_buf(),
            kind: error.kind(),
        };
        fs::create_dir_all(directory).map_err(inaccessible)?;
        let file = held_files::open_with(
            OpenOptions::new().create(true).truncate(false).write(true),
            directory.join(LOCK_FILE_NAME),
        )
        .map_err(inaccessible)?;
        match file.try_lock() {
            Ok(()) => {
                // Asked before anything is kept there: refused at the first file that needs it, it would say nothing of the disk.
                file.sync_all()
                    .and_then(|()| sync_names_in(directory))
                    .map_err(|error| {
                        DataDirectoryLockError::of_a_disk_asked_to_confirm(directory, &error)
                    })?;
                let directory = lock_the_directory_itself(directory)?;
                Ok(DataDirectoryLock { file, directory })
            }
            Err(TryLockError::WouldBlock) => Err(DataDirectoryLockError::HeldByAnother {
                directory: directory.to_path_buf(),
            }),
            Err(TryLockError::Error(error)) => Err(inaccessible(error)),
        }
    }
}

/// Windows opens no directory as a file, and a share of another computer may refuse to lock one: the lock file is what is left then.
fn lock_the_directory_itself(directory: &Path) -> Result<Option<File>, DataDirectoryLockError> {
    let Ok(opened) = held_files::open(directory) else {
        return Ok(None);
    };
    match opened.try_lock() {
        Ok(()) => Ok(Some(opened)),
        Err(TryLockError::WouldBlock) => Err(DataDirectoryLockError::HeldByAnother {
            directory: directory.to_path_buf(),
        }),
        Err(TryLockError::Error(_)) => Ok(None),
    }
}

impl Drop for DataDirectoryLock {
    /// Unlocks before the file closes: a program that another thread is starting has a copy of the handle
    /// until its `exec`, and the lock would last as long as that copy.
    fn drop(&mut self) {
        // Were this to fail, the close that follows would still let the directory go.
        for locked in [Some(&self.file), self.directory.as_ref()]
            .into_iter()
            .flatten()
        {
            let _unlocked = locked.unlock().is_ok();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::{fs, io};

    use super::{DataDirectoryLock, DataDirectoryLockError, LOCK_FILE_NAME};

    fn scratch(name: &str) -> PathBuf {
        let directory = crate::test_folders::own_folder()
            .join(format!("node-lock-{name}-{}", std::process::id()));
        fs::remove_dir_all(&directory).ok();
        directory
    }

    #[test]
    fn passing_a_directory_that_does_not_exist_yet_is_created_and_held() {
        let directory = scratch("created").join("regtest");

        let held = DataDirectoryLock::acquire(&directory);

        assert!(held.is_ok());
        assert!(directory.join(LOCK_FILE_NAME).exists());
        fs::remove_dir_all(directory.parent().unwrap()).unwrap();
    }

    /// Its lock file looks like something left behind.
    #[cfg(unix)]
    #[test]
    fn breaking_the_lock_file_taken_away_lets_no_other_node_in() {
        let directory = scratch("taken-away");
        let held = DataDirectoryLock::acquire(&directory).unwrap();
        fs::remove_file(directory.join(LOCK_FILE_NAME)).unwrap();

        let refused = DataDirectoryLock::acquire(&directory).unwrap_err();

        let by_another = DataDirectoryLockError::HeldByAnother {
            directory: directory.clone(),
        };
        assert_eq!(refused, by_another);
        drop(held);
        DataDirectoryLock::acquire(&directory).unwrap();
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn breaking_a_second_node_on_the_directory_is_refused_with_its_reason() {
        let directory = scratch("second");
        let _held = DataDirectoryLock::acquire(&directory).unwrap();

        let refused = DataDirectoryLock::acquire(&directory).unwrap_err();

        assert_eq!(
            refused,
            DataDirectoryLockError::HeldByAnother {
                directory: directory.clone()
            }
        );
        assert!(
            refused
                .to_string()
                .starts_with("Cannot obtain a lock on directory")
        );
        fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn neutral_two_directories_are_held_at_once() {
        let first = scratch("first");
        let second = scratch("other");

        let _first_held = DataDirectoryLock::acquire(&first).unwrap();

        assert!(DataDirectoryLock::acquire(&second).is_ok());
        fs::remove_dir_all(&first).unwrap();
        fs::remove_dir_all(&second).unwrap();
    }

    #[test]
    fn inverse_a_directory_let_go_is_taken_again() {
        let directory = scratch("again");
        drop(DataDirectoryLock::acquire(&directory).unwrap());

        assert!(DataDirectoryLock::acquire(&directory).is_ok());
        fs::remove_dir_all(&directory).unwrap();
    }

    /// Another thread starts a program: until its `exec`, the child has a copy of our handle, and with it the lock.
    #[test]
    fn inverse_a_directory_let_go_is_free_while_a_starting_program_has_a_copy_of_its_lock() {
        let directory = scratch("starting-program");
        let held = DataDirectoryLock::acquire(&directory).unwrap();
        let copy_of_a_starting_program = held.file.try_clone().unwrap();
        drop(held);

        let taken_again = DataDirectoryLock::acquire(&directory);

        assert!(taken_again.is_ok(), "{:?}", taken_again.err());
        drop(copy_of_a_starting_program);
        fs::remove_dir_all(&directory).unwrap();
    }

    /// The lock is the system's, not the file's presence: a node killed leaves the file, and the
    /// next one starts.
    #[test]
    fn derived_a_lock_file_left_behind_holds_nothing() {
        let directory = scratch("left-behind");
        fs::create_dir_all(&directory).unwrap();
        fs::write(directory.join(LOCK_FILE_NAME), b"").unwrap();

        assert!(DataDirectoryLock::acquire(&directory).is_ok());
        fs::remove_dir_all(&directory).unwrap();
    }

    /// A share of another computer may refuse it: the owner has to know that it is the disk, and not the file that came first.
    #[test]
    fn breaking_a_disk_that_confirms_nothing_is_refused_as_such() {
        let directory = Path::new("/mnt/share");
        let refused_for = |kind: io::ErrorKind| {
            DataDirectoryLockError::of_a_disk_asked_to_confirm(directory, &kind.into()).to_string()
        };

        assert_eq!(
            refused_for(io::ErrorKind::Unsupported),
            "The disk of /mnt/share does not confirm what is written on it (unsupported): a power cut could take the coins, the blocks and the wallets, and nothing would tell. Keep this directory on another disk."
        );
        assert_eq!(
            refused_for(io::ErrorKind::PermissionDenied),
            "Cannot write to directory /mnt/share; check permissions: permission denied"
        );
    }
}
