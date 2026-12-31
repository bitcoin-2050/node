//! `-blocknotify`: a command of the operator run each time the best block changes, once the first download is
//! over.

use bitcoin2050_primitives::{BlockHash, Txid};

use super::notifications::{BlockEvent, ChainNotifications, DownloadState};
use crate::notify_commands::{NotifyCommand, Told};

/// The command, told of each new tip, and of the one that the operator takes the chain back to.
#[derive(Debug)]
pub struct BlockCommand(pub NotifyCommand);

impl BlockCommand {
    fn tell(&self, tip_hash: &BlockHash, state: DownloadState) {
        match state {
            DownloadState::Following => self.0.run_apart(Told::Block(tip_hash)),
            // A command for each block of the history would be of no use to anybody.
            DownloadState::InitialDownload => {}
        }
    }
}

impl ChainNotifications for BlockCommand {
    fn block_connected(&self, _block: &BlockEvent<'_>) {}

    fn block_disconnected(&self, _block: &BlockEvent<'_>) {}

    fn tip_updated(&self, block: &BlockEvent<'_>, state: DownloadState) {
        self.tell(&block.block_hash, state);
    }

    fn tip_taken_back(&self, tip_hash: &BlockHash, state: DownloadState) {
        self.tell(tip_hash, state);
    }

    fn transaction_added(&self, _txid: Txid, _transaction_bytes: &[u8], _mempool_sequence: u64) {}

    fn transaction_removed(&self, _txid: Txid, _mempool_sequence: u64) {}
}
