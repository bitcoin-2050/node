//! The blocks that the node holds already, stored and not connected: those of files read again from their start (`-reindex`), or written
//! just before a stop; and those of the files that its operator gives (`-loadblock`). They wait on the disk like the others of the download, and no peer is asked for them, unless one does not read.

use std::sync::Arc;

use bitcoin2050_primitives::BlockHash;

use super::read_back::{BlockReadBack, WaitingPlace};
use super::{DownloadError, PoolDownload, ReceivedBlock};
use crate::receipt_check::{ExpectedBlock, ReceivedCopy, check_copy_on_receipt};
use crate::storage::block_index::BlockPosition;
use crate::storage::imported_blocks::{ImportedBlocks, ImportedPlace};
use crate::storage::{StorageError, StoredBlockReader};

/// Where a block that no peer is asked for is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnPlace {
    Stored(BlockPosition),
    Imported(ImportedPlace),
}

/// What reads the blocks of the node, wherever they are.
#[derive(Debug)]
pub struct OwnBlockReader {
    pub stored: StoredBlockReader,
    pub imported: Arc<ImportedBlocks>,
}

impl OwnBlockReader {
    fn read(&self, place: OwnPlace, block_hash: &BlockHash) -> Result<Vec<u8>, StorageError> {
        match place {
            OwnPlace::Stored(position) => self.stored.read_block(position, block_hash),
            OwnPlace::Imported(place) => self.imported.read(place),
        }
    }
}

/// The blocks of a download that the node holds.
#[derive(Debug)]
pub struct OwnBlocks {
    reader: Arc<OwnBlockReader>,
    /// Where each block of the download is, in its order; `None` for one to ask of the peers.
    places: Vec<Option<OwnPlace>>,
}

impl OwnBlocks {
    /// Those at `places`, one for each block of the download, read by `reader`; `None` when there is no block at all.
    #[must_use]
    pub fn new(reader: OwnBlockReader, places: Vec<Option<OwnPlace>>) -> Option<OwnBlocks> {
        let holds_some = places.iter().any(Option::is_some);
        holds_some.then(|| OwnBlocks {
            reader: Arc::new(reader),
            places,
        })
    }

    fn is_held(&self, position: usize) -> bool {
        self.places.get(position).is_some_and(Option::is_some)
    }

    /// Where the block at `position` is; it is then the business of whoever asked.
    fn take(&mut self, position: usize) -> Option<OwnPlace> {
        self.places.get_mut(position)?.take()
    }
}

/// A block of the node, for a thread to read.
#[derive(Debug)]
pub(super) struct OwnBlock {
    reader: Arc<OwnBlockReader>,
    place: OwnPlace,
    expected: ExpectedBlock,
}

impl OwnBlock {
    /// The block read and checked as the copy of a peer: what was written may have changed since.
    ///
    /// # Errors
    ///
    /// [`DownloadError::OwnBlockLost`].
    pub(super) fn read(&self) -> Result<ReceivedCopy, DownloadError> {
        let lost = |reason: String| DownloadError::OwnBlockLost {
            height: self.expected.height,
            reason,
        };
        let block_bytes = self
            .reader
            .read(self.place, &self.expected.block_hash)
            .map_err(|refusal| lost(refusal.to_string()))?;
        check_copy_on_receipt(block_bytes, &self.expected)
            .map_err(|refusal| lost(refusal.to_string()))
    }
}

impl PoolDownload<'_> {
    /// The same download, `own_blocks` taken from the disk: to say after [`Self::spilling_to`], whose threads read them.
    #[must_use]
    pub fn holding(mut self, own_blocks: Option<OwnBlocks>) -> Self {
        let Some(mut own_blocks) = own_blocks else {
            return self;
        };
        for (position, place) in own_blocks.places.iter_mut().enumerate() {
            if place.is_some() && !self.scheduler.take_kept(position) {
                *place = None;
            }
        }
        self.own_blocks = Some(own_blocks);
        self
    }

    /// Whether the node holds the block at `position`, and no thread has it yet.
    pub(super) fn is_own_block(&self, position: usize) -> bool {
        self.own_blocks
            .as_ref()
            .is_some_and(|own_blocks| own_blocks.is_held(position))
    }

    /// Whether the next block to hand over comes from the disk of the node.
    pub(super) fn is_next_block_its_own(&self) -> bool {
        let next = self.scheduler.next_delivery_position();
        let is_being_read = matches!(self.received.get(&next), Some(ReceivedBlock::BeingRead));
        is_being_read || self.is_own_block(next)
    }

    /// Has a thread read the block of the node at `position`.
    pub(super) fn read_own_block(&mut self, position: usize) -> Result<(), DownloadError> {
        let expected = self.expected_block_at(position);
        let held = self.own_blocks.as_mut().and_then(|own_blocks| {
            let place = own_blocks.take(position)?;
            Some((Arc::clone(&own_blocks.reader), place))
        });
        let (Some(expected), Some((reader, place))) = (expected, held) else {
            let height = self.height_of(position)?;
            return Err(DownloadError::LostBlock { height });
        };
        let own_block = OwnBlock {
            reader,
            place,
            expected,
        };
        self.received.insert(position, ReceivedBlock::BeingRead);
        self.make_ready_beside(position, WaitingPlace::Storage(own_block))
    }

    /// Takes what a thread read of a block of the node. One that does not read is asked of the peers, and theirs takes its place on the disk.
    pub(super) fn take_own_block(&mut self, back: BlockReadBack) -> Result<(), DownloadError> {
        let BlockReadBack {
            position,
            block_hash,
            outcome,
        } = back;
        match outcome {
            Ok(ready) => self.take_ready_own_block(position, ready),
            Err(DownloadError::OwnBlockLost { height, reason }) => {
                crate::log_warning!(
                    "Block {block_hash} at height {height} is on the disk and does not read ({reason}): it is asked of the peers."
                );
                self.received.remove(&position);
                self.scheduler.ask_for_a_kept_one(position);
                Ok(())
            }
            Err(failure) => Err(failure),
        }
    }
}
