//! One `SwiftSync` attempt of the background chainstate, before the ordered validation.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::{fmt, io};

use bitcoin2050_snapshot::UtxoSetHash;
use bitcoin2050_utxo_store::held_files;

use crate::reindex::wipe_the_coins_on_disk;
use crate::sync::Persistence;
use crate::system_files::{self, Refusal, is_a_directory, is_there, sync_name_of};

/// The directory of a `SwiftSync` attempt, inside the background chainstate's.
pub const SWIFTSYNC_DIRECTORY_NAME: &str = "swiftsync";

/// What the operator gives to validate the history with `SwiftSync`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwiftSyncConfig {
    /// The BIP-456 hintsfile of the snapshot's base height.
    pub hints_file: PathBuf,
    /// The BIP-455 servers, asked in this order.
    pub servers: Vec<SocketAddr>,
    /// Blocks whose outputs the state keeps to answer the newest inputs itself.
    pub own_records_window: u32,
}

/// Why an attempt did not validate the history: the ordered validation takes over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttemptFault {
    /// The attempt's directory or plan could not be prepared, or its result moved.
    Files(String),
    /// The session stopped before the base block (a server, a hint, a refused block).
    Session(String),
    /// The state at the base block fails a check of the whole chain.
    NotConcluded(String),
    /// The final set does not hash to the anchor.
    HashMismatch {
        /// The final set's hash.
        actual: UtxoSetHash,
        /// The anchor's.
        expected: UtxoSetHash,
    },
}

impl fmt::Display for AttemptFault {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AttemptFault::Files(reason) => write!(formatter, "files: {reason}"),
            AttemptFault::Session(reason) => write!(formatter, "session: {reason}"),
            AttemptFault::NotConcluded(reason) => write!(formatter, "not concluded: {reason}"),
            AttemptFault::HashMismatch { actual, expected } => write!(
                formatter,
                "final set hash {} is not the anchor's {}",
                actual.to_display_hex(),
                expected.to_display_hex()
            ),
        }
    }
}

impl std::error::Error for AttemptFault {}

/// The attempt's persistence, inside `background`'s directory: the same state file name and
/// checkpoint interval.
#[must_use]
pub fn swiftsync_persistence(background: &Persistence) -> Persistence {
    let directory = directory_of(background).join(SWIFTSYNC_DIRECTORY_NAME);
    let state_file_name = background
        .state_file
        .file_name()
        .map_or_else(|| PathBuf::from("utxo-set.bin"), PathBuf::from);
    Persistence {
        state_file: directory.join(state_file_name),
        blocks_root: background
            .blocks_root
            .as_ref()
            .map(|root| root.join(SWIFTSYNC_DIRECTORY_NAME)),
        checkpoint_interval_blocks: background.checkpoint_interval_blocks,
        checkpoint_heavy_bytes: background.checkpoint_heavy_bytes,
    }
}

/// The attempt's directory.
#[must_use]
pub fn swiftsync_directory(background: &Persistence) -> PathBuf {
    directory_of(background).join(SWIFTSYNC_DIRECTORY_NAME)
}

fn directory_of(persistence: &Persistence) -> &Path {
    persistence.state_file.parent().unwrap_or(Path::new("."))
}

/// Removes what an attempt left, if anything: an interrupted attempt is never resumed.
///
/// # Errors
///
/// [`AttemptFault::Files`] when the directory cannot be removed.
pub fn remove_attempt(background: &Persistence) -> Result<(), AttemptFault> {
    let attempt = swiftsync_persistence(background);
    let state_directory = swiftsync_directory(background);
    for directory in [attempt.root_of_the_blocks(), &state_directory] {
        if is_there(directory).map_err(|error| files_fault(directory, &error))? {
            held_files::remove_dir_all(directory)
                .map_err(|error| files_fault(directory, &error))?;
        }
    }
    Ok(())
}

/// Moves the attempt's blocks, its chain marker and its final set to the background chainstate's
/// places, over anything there, then removes the attempt's directory. The set goes last: the next start judges the history by it, and removes what is left of
/// the attempt.
///
/// # Errors
///
/// [`AttemptFault::Files`] when a move fails.
pub fn promote_final_set(background: &Persistence) -> Result<(), AttemptFault> {
    let attempt = swiftsync_persistence(background);
    replace_with(
        &attempt.storage_directory(),
        &background.storage_directory(),
    )?;
    replace_with(
        &attempt.chain_marker_file(),
        &background.chain_marker_file(),
    )?;
    let new_coins = attempt.chainstate_directory();
    if is_there(&new_coins).map_err(|error| files_fault(&new_coins, &error))? {
        // Killed here, the next start removes what is left of the old ones.
        wipe_the_coins_on_disk(background)
            .map_err(|error| AttemptFault::Files(error.to_string()))?;
        replace_with(&new_coins, &background.chainstate_directory())?;
    }
    remove_attempt(background)
}

/// Puts `source` at `destination`, removing what stood there; nothing when `source` is absent. One that the system does not let be looked at stops the moves: taken
/// for absent, it would be removed with what is left of the attempt.
fn replace_with(source: &Path, destination: &Path) -> Result<(), AttemptFault> {
    let source_fault = |error: io::Error| files_fault(source, &error);
    let destination_fault = |error: io::Error| files_fault(destination, &error);
    if !is_there(source).map_err(source_fault)? {
        return Ok(());
    }
    if is_a_directory(destination).map_err(destination_fault)? {
        held_files::remove_dir_all(destination).map_err(destination_fault)?;
    } else if is_there(destination).map_err(destination_fault)? {
        held_files::remove_file(destination).map_err(destination_fault)?;
    }
    system_files::rename(source, destination).map_err(source_fault)?;
    // On its disk before the next one moves: a power cut keeps their order.
    sync_name_of(destination).map_err(destination_fault)
}

fn files_fault(path: &Path, error: &io::Error) -> AttemptFault {
    AttemptFault::Files(format!("{}: {}", path.display(), Refusal(error.kind())))
}

#[cfg(all(test, unix))]
#[allow(
    clippy::unwrap_used,
    reason = "a failure is the test failure, with its location"
)]
mod tests {
    use std::fs::{self, Permissions};
    use std::num::NonZeroUsize;
    use std::os::unix::fs::PermissionsExt;

    use super::{promote_final_set, swiftsync_persistence};
    use crate::sync::Persistence;
    use crate::test_folders::own_folder;

    /// The coins at the base block are what the next start judges: put in place before the blocks and cut there, it says that the history is validated,
    /// and removes what is left of the attempt, every old block with it.
    #[test]
    fn breaking_the_coins_of_an_attempt_wait_for_its_blocks() {
        let root = own_folder();
        let blocks_root = root.join("disk-of-the-blocks");
        let background = Persistence {
            state_file: root.join("background/utxo-set.bin"),
            blocks_root: Some(blocks_root.clone()),
            checkpoint_interval_blocks: NonZeroUsize::MIN,
            checkpoint_heavy_bytes: 0,
        };
        let attempt = swiftsync_persistence(&background);
        fs::create_dir_all(attempt.chainstate_directory()).unwrap();
        fs::create_dir_all(attempt.storage_directory()).unwrap();
        fs::write(attempt.storage_directory().join("blocks-00000.dat"), [1]).unwrap();
        // The blocks cannot take their place.
        fs::set_permissions(&blocks_root, Permissions::from_mode(0o500)).unwrap();

        let promoted = promote_final_set(&background);

        fs::set_permissions(&blocks_root, Permissions::from_mode(0o700)).unwrap();
        assert!(promoted.is_err());
        assert!(!background.chainstate_directory().exists());
        promote_final_set(&background).unwrap();
        assert!(background.chainstate_directory().exists());
        assert!(
            background
                .storage_directory()
                .join("blocks-00000.dat")
                .exists()
        );
    }
}
