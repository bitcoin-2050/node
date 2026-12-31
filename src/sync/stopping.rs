//! The initial sync stopped before its tip: what it holds is written before the node exits.

use bitcoin2050_p2p::header_chain::HeaderChain;
use bitcoin2050_primitives::BlockHash;

use crate::block_download::DownloadStop;
use crate::kept_blocks::KeptBlocks;
use crate::shared_chain::EarlyEnd;
use crate::storage::block_index::BlockIndex;
use crate::sync::{Session, SyncError, SyncTarget};

impl Session<'_> {
    /// How a download of the session ends when the node stops: the blocks that wait for their turn
    /// are kept beside the state, when the session keeps one.
    pub(super) fn download_stop(&self) -> DownloadStop {
        let kept_blocks = self
            .persistence
            .map(|persistence| KeptBlocks::in_directory(persistence.state_directory()));
        DownloadStop {
            stopped_at: EarlyEnd::default(),
            kept_blocks,
        }
    }

    /// The node stops while the headers come: those held go to the block index, and to the disk, so
    /// that the next start asks for the ones after them; the error that ends the sync.
    pub(super) fn stop_with_headers(&mut self, header_chain: &HeaderChain) -> SyncError {
        self.index_headers(header_chain);
        crate::log_info!(
            "headers: stopped at height {}; the headers are kept for the next start",
            header_chain.tip_height()
        );
        self.stop_with_everything_written()
    }

    /// The node stops once the state is written: the storage and the peers file are, and the sync
    /// ends with [`SyncError::StopRequested`], or with what the storage could not write.
    pub(super) fn stop_with_everything_written(&mut self) -> SyncError {
        let written = self.flush_storage_again_at_the_end();
        self.write_peers_file_or_tell();
        match written {
            Ok(()) => SyncError::StopRequested,
            Err(error) => error,
        }
    }

    /// The places, in the block index, of the chain the header sync goes on from.
    pub(super) fn stored_chain_places(
        &self,
        index: &BlockIndex,
        state_tip_hash: &BlockHash,
    ) -> Option<Vec<u32>> {
        let mut places = index.best_chain_places_through(state_tip_hash);
        if places.is_none() && self.pending_state.is_some() {
            let genesis_hash = self.request.chain.p2p_network().genesis_block_hash();
            places = index.best_chain_places_through(&genesis_hash);
        }
        let mut places = places?;
        if let SyncTarget::Tip(tip) = self.request.target {
            let count_to_target = usize::try_from(tip.height).ok()?.saturating_add(1);
            places.truncate(count_to_target);
        }
        Some(places)
    }
}
