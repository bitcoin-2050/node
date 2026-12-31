//! The sync waits for the wallets when the blocks kept for them take too much of the disk: it deletes none that a wallet
//! has not read, and connects no more until they are read. That of the history under a snapshot waits for the indexes in the same way, and once more at its
//! end: a node that prunes deletes the last blocks of that history too.

use std::thread;
use std::time::Duration;

use bitcoin2050_validation::chain::ChainTip;

use super::{
    CheckpointDuties, MEBIBYTE_BYTES, PruneRule, Session, SyncError, SyncTarget,
    locked_prunable_height,
};
use crate::cache_flush::CacheFlushError;
use crate::chainstate_share::{ChainstateRole, ChainstateShare};
use crate::genesis::GENESIS_HEIGHT;
use crate::snapshot_chainstates::{forget_history_being_read, note_history_being_read};
use crate::storage_thread::ThreadedStore;

/// How far past the prune target the blocks kept for the wallets may go.
pub(crate) const MOST_UNREAD_BYTES: u64 = 1024 * MEBIBYTE_BYTES;
/// How often the sync looks at what the wallets have read.
const WALLETS_LOOK_INTERVAL: Duration = Duration::from_millis(50);

impl PruneRule<'_> {
    /// Whether the files of a chain at `tip_height`, of `usage_bytes`, are more than `most_unread_bytes` past the target
    /// for blocks that would go if the wallets, which have read up to `wallets_height`, had read them.
    fn is_too_much_unread(
        &self,
        tip_height: u32,
        wallets_height: Option<u32>,
        usage_bytes: u64,
        most_unread_bytes: u64,
    ) -> bool {
        let (Some(target), Some(bounds)) = (self.target, self.bounds_at(tip_height, None)) else {
            return false;
        };
        let height_without_wallets = Some(bounds.last_prunable_height);
        let height_with_them = locked_prunable_height(bounds.last_prunable_height, wallets_height);
        let most_bytes = self
            .own_target_bytes(target)
            .saturating_add(most_unread_bytes);
        height_with_them != height_without_wallets && usage_bytes > most_bytes
    }
}

impl CheckpointDuties<'_> {
    /// Waits, once the chain is published up to `tip`, while the blocks that the wallets have not read take too much,
    /// and prunes as they read. The validation goes no further than the next checkpoint meanwhile. A wallet that reads
    /// up to `tip` holds nothing any more, and one that cannot read is not waited for: the wait ends.
    pub(super) fn wait_for_the_wallets(
        &mut self,
        store: &mut ThreadedStore,
        tip: ChainTip,
    ) -> Result<(), CacheFlushError> {
        let Some(publication) = self.publication else {
            return Ok(());
        };
        let chain = &publication.chain;
        let mut wallets_height = chain.lock_of_those_waited_for();
        if wallets_height.is_none() {
            return Ok(());
        }
        let mut usage_bytes = usage_of(store)?;
        while self.prune_rule.is_too_much_unread(
            tip.height,
            wallets_height,
            usage_bytes,
            self.most_unread_bytes,
        ) {
            let is_stopping = publication.requests.is_stop_asked()
                || chain.is_shutting_down()
                || self.prune_rule.share.is_some_and(is_node_stopping);
            if is_stopping {
                return Ok(());
            }
            self.tell_of_the_wait(usage_bytes);
            thread::sleep(WALLETS_LOOK_INTERVAL);
            let height_now = chain.lock_of_those_waited_for();
            if height_now != wallets_height {
                wallets_height = height_now;
                self.prune_at(store, tip)?;
                usage_bytes = usage_of(store)?;
            }
        }
        Ok(())
    }

    /// Once: the next waits have the same cause.
    fn tell_of_the_wait(&mut self, usage_bytes: u64) {
        if *self.has_told_of_the_wallets {
            return;
        }
        *self.has_told_of_the_wallets = true;
        crate::log_info!(
            "sync: the block files take {} MiB, for blocks that a wallet or an index has not read yet: the sync waits for it each time they do",
            usage_bytes / MEBIBYTE_BYTES
        );
    }
}

fn is_node_stopping(share: &ChainstateShare) -> bool {
    share.loan().is_stop_asked()
}

impl Session<'_> {
    /// Has no start delete the history before the indexes have read it. The state after its last block may be written long before: a node stopped or killed in between goes on
    /// from there, and waits for them again.
    pub(super) fn keep_the_history_for_the_indexes(&self) -> Result<(), SyncError> {
        let (Some(background), Some(base)) = (self.persistence, self.end_of_the_history()) else {
            return Ok(());
        };
        if !self.has_indexes_to_wait_for(base) {
            return Ok(());
        }
        note_history_being_read(background, &base.block_hash).map_err(SyncError::Chainstates)
    }

    /// Once the history is validated up to `tip`, if that is its end: waits for the indexes to read it, and lets it go.
    ///
    /// # Errors
    ///
    /// [`SyncError::StopRequested`]: the node stops before they did.
    pub(super) fn let_the_history_go_once_read(&mut self, tip: ChainTip) -> Result<(), SyncError> {
        let is_whole = self.end_of_the_history() == Some(tip);
        let Some(background) = self.persistence.filter(|_| is_whole) else {
            return Ok(());
        };
        if self.has_indexes_to_wait_for(tip) {
            crate::log_info!(
                "[snapshot] every block of the history is validated: the node waits for an index to read the last ones, then deletes them"
            );
        }
        self.wait_for_the_indexes(tip)?;
        // Now, and not after the comparison of the coins, which takes minutes.
        self.prune_after_checkpoint(tip)?;
        forget_history_being_read(background).map_err(SyncError::Chainstates)
    }

    /// The last block of the history that the session validates under a snapshot; `None` for the active chainstate.
    fn end_of_the_history(&self) -> Option<ChainTip> {
        match (self.chainstate_role(), self.request.target) {
            (ChainstateRole::Background, SyncTarget::Tip(base)) => Some(base),
            (ChainstateRole::Background, SyncTarget::BestChain) | (ChainstateRole::Active, _) => {
                None
            }
        }
    }

    /// Whether an index has still to read some of the history up to `tip`, which this node deletes.
    fn has_indexes_to_wait_for(&self, tip: ChainTip) -> bool {
        self.options.prune.is_some() && self.prune_lock().is_some_and(|height| height < tip.height)
    }

    /// Waits for the indexes to read the history up to `tip`. One that never can holds nothing, and is not waited for; one that could at the next start stops the node
    /// ([`crate::index_end`]).
    fn wait_for_the_indexes(&self, tip: ChainTip) -> Result<(), SyncError> {
        while self.has_indexes_to_wait_for(tip) {
            let is_stopped_by_an_index = self
                .publication
                .as_ref()
                .is_some_and(|publication| publication.chain.why_the_node_stops().is_some());
            let is_stopping = self.chainstate_share.as_ref().is_some_and(is_node_stopping);
            if is_stopping || is_stopped_by_an_index {
                return Err(SyncError::StopRequested);
            }
            thread::sleep(WALLETS_LOOK_INTERVAL);
        }
        Ok(())
    }
}

/// What the files that may be pruned take: a prune down to more than they take deletes none, and says it.
fn usage_of(store: &mut ThreadedStore) -> Result<u64, CacheFlushError> {
    let report = store
        .prune_stored(u64::MAX, GENESIS_HEIGHT)
        .map_err(CacheFlushError::Sink)?
        .map_err(CacheFlushError::Prune)?;
    Ok(report.usage_after_bytes)
}

#[cfg(test)]
mod tests {
    use super::{MEBIBYTE_BYTES, MOST_UNREAD_BYTES, PruneRule};
    use crate::arguments::PruneTarget;
    use crate::blocks_to_store::BlocksToStore;

    const TARGET_MEBIBYTES: u64 = 550;
    const TIP_HEIGHT: u32 = 400_000;
    const MOST_BYTES: u64 = (550 + 1_024) * MEBIBYTE_BYTES;
    /// A wallet that has read this far holds nothing: the last 288 blocks stay whoever reads them.
    const NEAR_THE_TIP: u32 = TIP_HEIGHT - 144;

    fn is_too_much(wallets_height: Option<u32>, usage_bytes: u64) -> bool {
        let rule = PruneRule {
            target: Some(PruneTarget::new(TARGET_MEBIBYTES).unwrap()),
            after_height: 100_000,
            // Far from the tip, nothing would stay of the blocks written.
            stored: BlocksToStore::StillRead {
                before_each_write: 6,
                every_from_height: 934_712,
            },
            batch_bytes: 0,
            share: None,
        };
        rule.is_too_much_unread(TIP_HEIGHT, wallets_height, usage_bytes, MOST_UNREAD_BYTES)
    }

    #[test]
    fn passing_up_to_a_gibibyte_past_the_target_the_blocks_wait_for_the_wallets() {
        assert!(!is_too_much(Some(300_000), MOST_BYTES));
    }

    #[test]
    fn breaking_a_byte_more_and_the_sync_waits() {
        assert!(is_too_much(Some(300_000), MOST_BYTES + 1));
        // A wallet at the first block, which leaves nothing to prune.
        assert!(is_too_much(Some(0), MOST_BYTES + 1));
    }

    #[test]
    fn inverse_a_wallet_that_has_read_the_chain_makes_nobody_wait() {
        assert!(!is_too_much(Some(NEAR_THE_TIP), u64::MAX));
        assert!(!is_too_much(None, u64::MAX));
    }
}
