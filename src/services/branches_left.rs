//! The branches that the indexes stopped on before this start. The entries off the published chain come once the blocks up to the last header are there: an index
//! that waited for them to go back would hold the pruning for all the blocks that come meanwhile. It asks for its own branch, and has it with the first chain.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use bitcoin2050_primitives::BlockHash;

use super::chain_view::ChainEntry;

/// What the indexes ask for as they open, and what the files have of it.
#[derive(Debug, Clone, Default)]
pub struct BranchesLeft {
    shared: Arc<Mutex<AskedBranches>>,
}

#[derive(Debug, Default)]
struct AskedBranches {
    last_blocks: Vec<BlockHash>,
    /// `None` until the node knows the chain it starts on.
    told: Option<HashMap<BlockHash, ChainEntry>>,
}

impl BranchesLeft {
    /// An index had `last_block` as its last one when the node stopped.
    pub fn ask_for(&self, last_block: BlockHash) {
        self.lock().last_blocks.push(last_block);
    }

    #[must_use]
    pub fn asked_for(&self) -> Vec<BlockHash> {
        self.lock().last_blocks.clone()
    }

    /// `blocks` are those asked for that are off the chain, with the blocks before them down to it. The others are on the chain, or gone.
    pub fn tell(&self, blocks: Vec<ChainEntry>) {
        let by_hash = blocks.into_iter().map(|block| (block.block_hash, block));
        self.lock().told = Some(by_hash.collect());
    }

    #[must_use]
    pub fn are_told(&self) -> bool {
        self.lock().told.is_some()
    }

    #[must_use]
    pub fn entry_of(&self, block_hash: &BlockHash) -> Option<ChainEntry> {
        self.lock().told.as_ref()?.get(block_hash).copied()
    }

    fn lock(&self) -> MutexGuard<'_, AskedBranches> {
        self.shared.lock().unwrap_or_else(PoisonError::into_inner)
    }
}
