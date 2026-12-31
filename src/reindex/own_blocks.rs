//! The blocks a node stored itself, as what its state is rebuilt from: its index says which they
//! are and where, and gives them in the order of the chain.

use std::path::Path;

use bitcoin2050_primitives::BlockHash;
use bitcoin2050_validation::chain::{BatchLimits, BatchSource, BlockBatch, ReceivedBatch};

use super::{ReindexError, ReindexRequest};
use crate::storage::block_index::{BlockIndex, BlockPosition};
use crate::storage::{INDEX_LOG_FILE_NAME, NodeStorage, StoredBlockReader};

const GENESIS_HEIGHT: u32 = 0;

/// Whether a node wrote `blocks_directory`, with its index beside the block files.
pub(super) fn is_written_by_a_node(blocks_directory: &Path) -> bool {
    blocks_directory.join(INDEX_LOG_FILE_NAME).is_file()
}

/// A block the node holds, where the validation wants it next.
#[derive(Debug, Clone, Copy)]
struct OwnBlock {
    block_hash: BlockHash,
    position: BlockPosition,
}

/// The chain to rebuild, in a node's own blocks.
pub(super) struct OwnChain {
    reader: StoredBlockReader,
    /// The blocks after the genesis block, which every node knows, up to the tip.
    blocks_after_genesis: Vec<OwnBlock>,
    /// The other headers of the index, checked when they were received.
    pub(super) off_chain_header_count: usize,
}

impl OwnChain {
    /// Finds the chain that ends at `request.tip`.
    ///
    /// # Errors
    ///
    /// [`ReindexError::OwnStorage`], [`ReindexError::TipNotStored`] or
    /// [`ReindexError::BlockNotStored`].
    pub(super) fn find(request: &ReindexRequest) -> Result<OwnChain, ReindexError> {
        let magic = request.chain.block_file_magic();
        let storage = NodeStorage::open(&request.blocks_directory, magic)
            .map_err(ReindexError::OwnStorage)?;
        let index = storage.index();
        let places = index
            .chain_places_to(&request.tip.block_hash)
            .ok_or(ReindexError::TipNotStored { tip: request.tip })?;
        let mut blocks_after_genesis = Vec::with_capacity(places.len());
        for (height, place) in (GENESIS_HEIGHT..).zip(&places) {
            if height == GENESIS_HEIGHT {
                continue;
            }
            let block =
                own_block_at(index, *place).ok_or(ReindexError::BlockNotStored { height })?;
            blocks_after_genesis.push(block);
        }
        if u32::try_from(blocks_after_genesis.len()) != Ok(request.tip.height) {
            return Err(ReindexError::TipNotStored { tip: request.tip });
        }
        Ok(OwnChain {
            reader: storage.block_reader(),
            blocks_after_genesis,
            off_chain_header_count: index.len().saturating_sub(places.len()),
        })
    }

    /// The blocks of the chain, the genesis block's included.
    pub(super) fn block_count(&self) -> usize {
        self.blocks_after_genesis.len().saturating_add(1)
    }

    /// Its blocks after the genesis block, read batch after batch within `limits`.
    pub(super) fn batches(&self, limits: BatchLimits) -> OwnBatches<'_> {
        OwnBatches {
            reader: &self.reader,
            remaining: &self.blocks_after_genesis,
            next_height: GENESIS_HEIGHT.saturating_add(1),
            limits,
        }
    }
}

fn own_block_at(index: &BlockIndex, place: u32) -> Option<OwnBlock> {
    let block_hash = index.header_at_place(place)?.block_hash();
    let position = index.entry(&block_hash)?.block_position?;
    Some(OwnBlock {
        block_hash,
        position,
    })
}

/// Reads an [`OwnChain`] in its order.
pub(super) struct OwnBatches<'chain> {
    reader: &'chain StoredBlockReader,
    remaining: &'chain [OwnBlock],
    next_height: u32,
    limits: BatchLimits,
}

impl OwnBatches<'_> {
    /// One block at the least, whatever the limits: the reader always goes on.
    fn read_one_batch(&mut self) -> Result<BlockBatch, ReindexError> {
        let mut batch = BlockBatch::starting_at(self.next_height);
        let mut batch_bytes = 0_usize;
        while let Some((block, rest)) = self.remaining.split_first() {
            let is_full =
                batch_bytes >= self.limits.target_bytes || batch.len() >= self.limits.max_blocks;
            if is_full && !batch.is_empty() {
                break;
            }
            let height = self.next_height;
            let block_bytes = self
                .reader
                .read_block(block.position, &block.block_hash)
                .map_err(ReindexError::OwnStorage)?;
            batch_bytes = batch_bytes.saturating_add(block_bytes.len());
            batch
                .push(block_bytes)
                .map_err(|_no_header| ReindexError::BlockNotStored { height })?;
            self.next_height = height.saturating_add(1);
            self.remaining = rest;
        }
        Ok(batch)
    }
}

impl BatchSource for OwnBatches<'_> {
    type Error = ReindexError;

    fn next_batch(&mut self) -> Option<Result<ReceivedBatch, ReindexError>> {
        if self.remaining.is_empty() {
            return None;
        }
        Some(self.read_one_batch().map(ReceivedBatch::from))
    }
}
