//! A state on disk being created, told apart from one that stands.
//!
//! Its mark is beside the folder of the coins, and that folder may be a disk of its own: when that disk comes back after a creation that was cut, the coins on
//! it are not what the mark tells of. What a creation makes stands on the first block of the chain, or on that of a snapshot: the rest stays.

use std::path::{Path, PathBuf};
use std::{fmt, fs, io};

use bitcoin2050_utxo_store::held_files;

use crate::genesis::GENESIS_HEIGHT;
use crate::paged_state::{PagedStateError, PagedUtxoState};
use crate::snapshot_chainstates::{read_snapshot_marker, snapshot_marker_file};
use crate::storage::flat_files::sync_directory;
use crate::sync::Persistence;
use crate::system_files::{Refusal, remove_directory};

/// The mark's file name, in the data directory of the chainstate.
pub const CREATION_MARK_FILE_NAME: &str = "chainstate.creating";

/// Why the mark could not be written, or an unfinished state not removed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnfinishedStateError {
    /// The file or the directory.
    pub path: PathBuf,
    /// What was being done.
    pub operation: &'static str,
    /// What the system answered.
    pub kind: io::ErrorKind,
}

impl fmt::Display for UnfinishedStateError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "the creation of the state: {} {}: {}",
            self.operation,
            self.path.display(),
            Refusal(self.kind)
        )
    }
}

impl std::error::Error for UnfinishedStateError {}

/// What a start found of an unfinished state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnfinishedState {
    /// None: every state on disk stands.
    Absent,
    Removed,
    /// Another state is in its place, or one that this version does not open: it stays.
    Kept,
}

/// What is in the folder of the coins, for a creation that was cut.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CoinsThere {
    /// What the creation left, if it left anything.
    OfTheCreation,
    /// Coins that went further, up to this height.
    Others { height: u32 },
    /// The system or the engine refuses them: the start says why.
    Unknown,
}

impl CoinsThere {
    fn found_in(persistence: &Persistence) -> CoinsThere {
        let state = match PagedUtxoState::open(&persistence.chainstate_directory()) {
            Ok(Some(state)) => state,
            // A creation, or a removal, that was cut leaves files that are no whole state.
            Ok(None)
            | Err(PagedStateError::NotAnEngine { .. } | PagedStateError::NotWhole { .. }) => {
                return CoinsThere::OfTheCreation;
            }
            Err(_) => return CoinsThere::Unknown,
        };
        let tip = state.written_tip();
        // A marker that does not read stops the start by itself.
        let snapshot_base = read_snapshot_marker(persistence).unwrap_or_default();
        if tip.height == GENESIS_HEIGHT || snapshot_base == Some(tip.block_hash) {
            CoinsThere::OfTheCreation
        } else {
            CoinsThere::Others { height: tip.height }
        }
    }
}

/// The mark of `persistence`'s chainstate.
#[must_use]
pub fn creation_mark_file(persistence: &Persistence) -> PathBuf {
    data_directory_of(persistence).join(CREATION_MARK_FILE_NAME)
}

/// The directory that holds the chainstate of `persistence`, its marks and its blocks.
#[must_use]
pub fn data_directory_of(persistence: &Persistence) -> PathBuf {
    let chainstate = persistence.chainstate_directory();
    chainstate
        .parent()
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
}

/// The creation of `persistence`'s state starts: the mark is durable before its first file.
///
/// # Errors
///
/// [`UnfinishedStateError`] when the file system refuses.
pub fn start_state_creation(persistence: &Persistence) -> Result<(), UnfinishedStateError> {
    let directory = data_directory_of(persistence);
    fs::create_dir_all(&directory).map_err(failed("creating", &directory))?;
    let mark = creation_mark_file(persistence);
    let file = held_files::create(&mark).map_err(failed("writing", &mark))?;
    file.sync_all().map_err(failed("syncing", &mark))?;
    sync(&directory)
}

/// The state is whole and durable: the mark goes.
///
/// # Errors
///
/// [`UnfinishedStateError`] when the file system refuses.
pub fn end_state_creation(persistence: &Persistence) -> Result<(), UnfinishedStateError> {
    let directory = data_directory_of(persistence);
    sync(&directory)?;
    remove_file_if_any(&creation_mark_file(persistence))?;
    sync(&directory)
}

/// Removes the state of `persistence` whose creation was cut short, with its snapshot's marker, if
/// the mark says that one was. Coins that came back in its place meanwhile stay, and the snapshot's marker with them: it may be theirs.
///
/// # Errors
///
/// [`UnfinishedStateError`] when the file system refuses.
pub fn remove_unfinished_state(
    persistence: &Persistence,
) -> Result<UnfinishedState, UnfinishedStateError> {
    let mark = creation_mark_file(persistence);
    let is_unfinished = mark.try_exists().map_err(failed("looking for", &mark))?;
    if !is_unfinished {
        return Ok(UnfinishedState::Absent);
    }
    let chainstate = persistence.chainstate_directory();
    match CoinsThere::found_in(persistence) {
        CoinsThere::OfTheCreation => {}
        CoinsThere::Others { height } => {
            crate::log_warning!(
                "the creation of a state in {} was cut short, and the coins there now are others, up to block {height}: they stay",
                chainstate.display()
            );
            end_state_creation(persistence)?;
            return Ok(UnfinishedState::Kept);
        }
        CoinsThere::Unknown => return Ok(UnfinishedState::Kept),
    }
    crate::log_warning!(
        "the creation of the state in {} was cut short: it is removed and started over",
        chainstate.display()
    );
    match remove_directory(&chainstate) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => {
            return Err(failed("removing", &chainstate)(error));
        }
        Ok(()) | Err(_) => {}
    }
    remove_file_if_any(&snapshot_marker_file(persistence))?;
    end_state_creation(persistence)?;
    Ok(UnfinishedState::Removed)
}

fn remove_file_if_any(path: &Path) -> Result<(), UnfinishedStateError> {
    match held_files::remove_file(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => {
            Err(failed("removing", path)(error))
        }
        Ok(()) | Err(_) => Ok(()),
    }
}

fn sync(directory: &Path) -> Result<(), UnfinishedStateError> {
    sync_directory(directory).map_err(|error| UnfinishedStateError {
        path: directory.to_path_buf(),
        operation: "syncing",
        kind: error.kind,
    })
}

fn failed(
    operation: &'static str,
    path: &Path,
) -> impl FnOnce(io::Error) -> UnfinishedStateError + use<> {
    let path = path.to_path_buf();
    move |error| UnfinishedStateError {
        path,
        operation,
        kind: error.kind(),
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::num::NonZeroUsize;
    use std::path::PathBuf;

    use bitcoin2050_primitives::{BlockHash, Hash256};
    use bitcoin2050_validation::chain::ChainTip;

    use super::{
        UnfinishedState, creation_mark_file, end_state_creation, remove_unfinished_state,
        start_state_creation,
    };
    use crate::paged_state::PagedUtxoState;
    use crate::snapshot_chainstates::{snapshot_marker_file, write_snapshot_marker};
    use crate::sync::Persistence;

    /// A persistence in a directory of its own for the test `name`, and that directory.
    fn scratch(name: &str) -> (Persistence, PathBuf) {
        let directory = crate::test_folders::own_folder()
            .join(format!("node-unfinished-{name}-{}", std::process::id()));
        fs::remove_dir_all(&directory).ok();
        fs::create_dir_all(&directory).unwrap();
        let persistence = Persistence {
            blocks_root: None,
            state_file: directory.join("utxo-set.bin"),
            checkpoint_interval_blocks: NonZeroUsize::new(1_000).unwrap(),
            checkpoint_heavy_bytes: 0,
        };
        (persistence, directory)
    }

    /// Writes some file of an engine, and the marker of its snapshot.
    fn write_some_state(persistence: &Persistence) {
        let chainstate = persistence.chainstate_directory();
        fs::create_dir_all(&chainstate).unwrap();
        fs::write(chainstate.join("OBFUSCATION"), b"").unwrap();
        let base = BlockHash::from_hash(Hash256::from_bytes([7; 32]));
        write_snapshot_marker(persistence, &base).unwrap();
    }

    #[test]
    fn passing_a_creation_that_ends_leaves_the_state_alone() {
        let (persistence, directory) = scratch("ends");
        start_state_creation(&persistence).unwrap();
        write_some_state(&persistence);
        end_state_creation(&persistence).unwrap();

        let found = remove_unfinished_state(&persistence).unwrap();

        assert_eq!(found, UnfinishedState::Absent);
        assert!(persistence.chainstate_directory().exists());
        assert!(snapshot_marker_file(&persistence).exists());
        fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn breaking_a_creation_cut_short_leaves_nothing_after_the_next_start() {
        let (persistence, directory) = scratch("cut");
        start_state_creation(&persistence).unwrap();
        write_some_state(&persistence);

        let found = remove_unfinished_state(&persistence).unwrap();

        assert_eq!(found, UnfinishedState::Removed);
        assert_eq!(fs::read_dir(&directory).unwrap().count(), 0);
        fs::remove_dir_all(&directory).unwrap();
    }

    /// Makes a state whose coins are those after the block at `height`, and gives this block.
    fn make_state_at(persistence: &Persistence, height: u32) -> BlockHash {
        let block_hash = BlockHash::from_hash(Hash256::from_bytes([9; 32]));
        let tip = ChainTip { height, block_hash };
        PagedUtxoState::create_empty(&persistence.chainstate_directory(), tip).unwrap();
        block_hash
    }

    /// The disk of the coins was not there when the creation was cut, and is there again.
    #[test]
    fn breaking_coins_that_came_back_since_stay() {
        let (persistence, directory) = scratch("came-back");
        start_state_creation(&persistence).unwrap();
        make_state_at(&persistence, 700);

        let found = remove_unfinished_state(&persistence).unwrap();

        assert_eq!(found, UnfinishedState::Kept);
        let kept = PagedUtxoState::open(&persistence.chainstate_directory()).unwrap();
        assert_eq!(kept.unwrap().written_tip().height, 700);
        assert!(!creation_mark_file(&persistence).exists());
        fs::remove_dir_all(&directory).unwrap();
    }

    /// Cut between its last file and the removal of its mark.
    #[test]
    fn inverse_a_state_that_went_no_further_than_its_creation_goes() {
        let (persistence, directory) = scratch("first-block");
        start_state_creation(&persistence).unwrap();
        make_state_at(&persistence, 0);

        let found = remove_unfinished_state(&persistence).unwrap();

        assert_eq!(found, UnfinishedState::Removed);
        assert!(!persistence.chainstate_directory().exists());
        fs::remove_dir_all(&directory).unwrap();
    }

    /// Its coins are all there, and nobody has hashed them again yet.
    #[test]
    fn derived_the_coins_of_a_snapshot_not_checked_yet_go() {
        let (persistence, directory) = scratch("snapshot-unchecked");
        start_state_creation(&persistence).unwrap();
        let base = make_state_at(&persistence, 700);
        write_snapshot_marker(&persistence, &base).unwrap();

        let found = remove_unfinished_state(&persistence).unwrap();

        assert_eq!(found, UnfinishedState::Removed);
        assert_eq!(fs::read_dir(&directory).unwrap().count(), 0);
        fs::remove_dir_all(&directory).unwrap();
    }

    /// Gone first, a power cut would leave a state without its last files, and nothing that says so.
    #[cfg(unix)]
    #[test]
    fn breaking_the_mark_stays_while_the_state_may_not_be_on_the_disk() {
        use std::os::unix::fs::PermissionsExt;

        let (persistence, directory) = scratch("not-synced");
        start_state_creation(&persistence).unwrap();
        let allow = |mode| fs::set_permissions(&directory, fs::Permissions::from_mode(mode));
        // Files may be removed there, and the directory is not opened to be brought to the disk.
        allow(0o300).unwrap();

        let refusal = end_state_creation(&persistence).unwrap_err();

        allow(0o700).unwrap();
        assert_eq!(refusal.operation, "syncing");
        assert!(creation_mark_file(&persistence).exists());
        fs::remove_dir_all(&directory).unwrap();
    }

    /// The files beside the chainstate are not the creation's: the blocks, the peers.
    #[test]
    fn neutral_the_rest_of_the_data_directory_stays() {
        let (persistence, directory) = scratch("rest");
        let blocks = directory.join("blocks");
        fs::create_dir_all(&blocks).unwrap();
        fs::write(directory.join("peers.dat"), b"peers").unwrap();
        start_state_creation(&persistence).unwrap();
        write_some_state(&persistence);

        remove_unfinished_state(&persistence).unwrap();

        assert!(blocks.exists());
        assert!(directory.join("peers.dat").exists());
        fs::remove_dir_all(&directory).unwrap();
    }

    /// Cut before its first file, a creation leaves its mark alone, which goes too.
    #[test]
    fn inverse_a_mark_without_a_state_goes() {
        let (persistence, directory) = scratch("mark-alone");
        start_state_creation(&persistence).unwrap();

        let found = remove_unfinished_state(&persistence).unwrap();

        assert_eq!(found, UnfinishedState::Removed);
        assert!(!creation_mark_file(&persistence).exists());
        fs::remove_dir_all(&directory).unwrap();
    }

    /// Killed while it removed an unfinished state, a start leaves the mark, the last to go: the
    /// next one finds it and ends the work.
    #[test]
    fn derived_a_removal_cut_short_is_made_again() {
        let (persistence, directory) = scratch("removal");
        start_state_creation(&persistence).unwrap();
        write_some_state(&persistence);
        fs::remove_dir_all(persistence.chainstate_directory()).unwrap();

        assert_eq!(
            remove_unfinished_state(&persistence).unwrap(),
            UnfinishedState::Removed
        );

        assert_eq!(
            remove_unfinished_state(&persistence).unwrap(),
            UnfinishedState::Absent
        );
        assert_eq!(fs::read_dir(&directory).unwrap().count(), 0);
        fs::remove_dir_all(&directory).unwrap();
    }
}
