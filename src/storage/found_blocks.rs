//! The blocks that a node found in its own files and that nothing it knows leads to: one before them is damaged, or their headers were lost. Where they
//! are is kept in a file of its own, until the peers give the headers; the blocks are then taken from the disk like the others.

use std::collections::HashMap;
use std::path::Path;

use bitcoin2050_primitives::BlockHash;

use crate::storage::block_index::BlockIndexEntry;
use crate::storage::index_log::{IndexBatch, IndexLog, IndexLogError, IndexRecord};
use crate::storage::index_made_again::remove_if_there;
use crate::storage::{NodeStorage, StorageError};

/// Written as the block index, but that the heights are not known.
const FOUND_BLOCKS_FILE_NAME: &str = "blocks-found.log";

/// Each of them, by its hash.
pub(super) type FoundBlocks = HashMap<BlockHash, BlockIndexEntry>;

/// Keeps `found` in `directory`, in the place of those that were kept there.
///
/// # Errors
///
/// [`StorageError`]: the file system refused.
pub(super) fn keep_found_blocks(
    directory: &Path,
    found: Vec<BlockIndexEntry>,
) -> Result<(), StorageError> {
    let path = directory.join(FOUND_BLOCKS_FILE_NAME);
    remove_if_there(&path)?;
    if found.is_empty() {
        return Ok(());
    }
    let (mut log, _nothing_yet) = IndexLog::open(&path).map_err(StorageError::Index)?;
    let batch = IndexBatch {
        last_file_number: 0,
        records: found.into_iter().map(IndexRecord::Block).collect(),
    };
    log.append_synced(&batch).map_err(StorageError::Index)?;
    Ok(())
}

/// Those kept in `directory`. A list that does not read is told and forgotten: its blocks are asked of the peers.
pub(super) fn found_blocks_of(directory: &Path) -> FoundBlocks {
    let path = directory.join(FOUND_BLOCKS_FILE_NAME);
    if !path.is_file() {
        return FoundBlocks::new();
    }
    let read = IndexLog::open(&path).map(|(_log, contents)| contents.entries);
    read.unwrap_or_else(|refusal: IndexLogError| {
        crate::log_warning!("{}: {refusal}", path.display());
        FoundBlocks::new()
    })
}

impl NodeStorage {
    /// Gives their places in the index to the blocks found whose headers it now has.
    ///
    /// # Errors
    ///
    /// [`StorageError::Directory`]: the list, of no more use, could not be removed.
    pub(crate) fn place_found_blocks(&mut self) -> Result<(), StorageError> {
        if self.found_blocks.is_empty() {
            return Ok(());
        }
        let index = &self.index;
        let has_a_header = |block_hash: &BlockHash| index.entry(block_hash).is_some();
        let (placed, waiting): (FoundBlocks, FoundBlocks) = std::mem::take(&mut self.found_blocks)
            .into_iter()
            .partition(|(block_hash, _)| has_a_header(block_hash));
        self.found_blocks = waiting;
        crate::log_info!(
            "{} blocks found in the files have their place in the chain, and {} still wait for the headers before them.",
            placed.len(),
            self.found_blocks.len()
        );
        for (block_hash, found) in placed {
            self.place_found_block(&block_hash, &found);
        }
        if self.found_blocks.is_empty() {
            // The index says it from now on.
            self.flush()?;
            remove_if_there(&self.directory.join(FOUND_BLOCKS_FILE_NAME))?;
        }
        Ok(())
    }

    fn place_found_block(&mut self, block_hash: &BlockHash, found: &BlockIndexEntry) {
        let (Some(known), Some(position)) = (self.index.entry(block_hash), found.block_position)
        else {
            return;
        };
        if known.block_position.is_some() {
            return;
        }
        self.files
            .count_found_block(position.file_number, known.height, known.header.time);
        self.index.update(block_hash, |status| {
            status.block_position = found.block_position;
            status.transaction_count = found.transaction_count;
            status.validity = status.validity.max(found.validity);
        });
    }
}
