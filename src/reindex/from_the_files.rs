//! `-reindex`: the node keeps its block files, and makes everything else again from them. Its coins, the index of its blocks and those of its
//! transactions go; the blocks are then validated from the first one, read from the disk rather than downloaded.

use std::io;
use std::path::PathBuf;

use bitcoin2050_utxo_store::held_files;

use super::{ReindexError, remove_file_if_present, wipe_previous_state};
use crate::chain::ChainName;
use crate::invalidated_blocks::INVALIDATED_BLOCKS_FILE_NAME;
use crate::snapshot_chainstates::{
    BACKGROUND_DIRECTORY_NAME, SNAPSHOT_MARKER_FILE_NAME, STATE_BASE_FILE_NAME,
};
use crate::storage::index_made_again::IndexMadeAgain;
use crate::sync::Persistence;

/// The folder of the indexes: transactions, filters, coins at each height.
const INDEXES_DIRECTORY_NAME: &str = "indexes";

/// Makes the block index of the node again from its block files, and wipes what was made from its blocks, before it starts.
///
/// # Errors
///
/// [`ReindexError::OwnStorage`]: the block files do not open, and nothing changed; [`ReindexError::Wipe`]: something could not be removed.
pub fn start_from_the_block_files(
    chain: ChainName,
    persistence: &Persistence,
) -> Result<(), ReindexError> {
    let directory = persistence.storage_directory();
    let made_again =
        IndexMadeAgain::from_the_files_of(&directory, chain).map_err(ReindexError::OwnStorage)?;
    // From here on, whatever stops the node leaves less than before, and never something false.
    wipe_what_the_blocks_made(persistence)?;
    let found = made_again
        .take_the_place_of_the_old_one(&directory)
        .map_err(ReindexError::OwnStorage)?;
    crate::log_info!(
        "Reindexing finished: {} blocks found in {} files. They are validated from the first one.",
        found.block_count,
        found.file_count
    );
    if found.blocks_without_a_parent > 0 {
        crate::log_warning!(
            "{} other blocks there come after one that is missing: they wait there until a peer gives the headers before them.",
            found.blocks_without_a_parent
        );
    }
    Ok(())
}

fn wipe_what_the_blocks_made(persistence: &Persistence) -> Result<(), ReindexError> {
    wipe_previous_state(persistence)?;
    let directory = persistence.state_directory();
    for name in [
        SNAPSHOT_MARKER_FILE_NAME,
        STATE_BASE_FILE_NAME,
        INVALIDATED_BLOCKS_FILE_NAME,
    ] {
        remove_file_if_present(&directory.join(name))?;
    }
    for name in [INDEXES_DIRECTORY_NAME, BACKGROUND_DIRECTORY_NAME] {
        remove_directory_if_present(directory.join(name))?;
    }
    Ok(())
}

fn remove_directory_if_present(path: PathBuf) -> Result<(), ReindexError> {
    match held_files::remove_dir_all(&path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(ReindexError::Wipe {
            path,
            kind: error.kind(),
        }),
    }
}
