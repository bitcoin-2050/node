//! What the follower tells the interfaces that publish events (ZMQ).

use std::sync::Arc;

use bitcoin2050_primitives::{BlockHash, IdentifiedBlock, Txid};

use super::event_queue::OwnedBlockEvent;

/// A block connected or disconnected, as its subscribers see it.
#[derive(Debug, Clone, Copy)]
pub struct BlockEvent<'block> {
    /// The block's hash.
    pub block_hash: BlockHash,
    pub height: u32,
    /// The block that was validated, with the identifiers of its transactions: a subscriber that publishes bytes
    /// encodes them itself.
    pub block: &'block IdentifiedBlock,
}

/// Whether the node is still catching up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DownloadState {
    /// Catching up: the ZMQ publishes no new tip then.
    InitialDownload,
    /// Following the tip.
    Following,
}

/// A subscriber to the chain's and the mempool's events.
pub trait ChainNotifications: Send + Sync {
    /// A block was connected to the active chain (`BlockConnected`).
    fn block_connected(&self, block: &BlockEvent<'_>);

    /// A block was disconnected from the active chain (`BlockDisconnected`).
    fn block_disconnected(&self, block: &BlockEvent<'_>);

    /// The tip moved to `block`, after the blocks connected.
    fn tip_updated(&self, block: &BlockEvent<'_>, state: DownloadState);

    /// The operator had the chain step back to the block `tip_hash`, after the blocks disconnected. Whoever hears of these knows it already.
    fn tip_taken_back(&self, _tip_hash: &BlockHash, _state: DownloadState) {}

    /// A transaction entered the mempool, with the mempool's sequence number.
    fn transaction_added(&self, txid: Txid, transaction_bytes: &[u8], mempool_sequence: u64);

    /// A transaction left the mempool other than by a block, with the mempool's sequence number.
    fn transaction_removed(&self, txid: Txid, mempool_sequence: u64);

    /// [`ChainNotifications::transaction_removed`] for one that a block just connected leaves without its coins: that block, told next, spends them
    /// otherwise, or a transaction it came after lost them so.
    fn transaction_thrown_out(&self, txid: Txid, mempool_sequence: u64) {
        self.transaction_removed(txid, mempool_sequence);
    }

    /// [`ChainNotifications::block_connected`], for a subscriber that keeps the block for later.
    fn shared_block_connected(&self, block: &Arc<OwnedBlockEvent>) {
        self.block_connected(&block.as_event());
    }

    /// [`ChainNotifications::block_disconnected`], for the same.
    fn shared_block_disconnected(&self, block: &Arc<OwnedBlockEvent>) {
        self.block_disconnected(&block.as_event());
    }
}
