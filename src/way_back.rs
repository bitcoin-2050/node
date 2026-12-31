//! A state read on a chain that is no longer the best one, taken back to where the best one left it.

use bitcoin2050_validation::chain::ChainTip;

use crate::chain::ChainName;
use crate::coins_cache::WriteCause;
use crate::snapshot_chainstates::read_state_base;
use crate::starting_over::ChainOnDisk;
use crate::state::{Checkpoint, UtxoState};
use crate::storage::{NodeStorage, StorageError};
use crate::sync::{NothingKeptUnder, Persistence, SyncError};

/// What the way back goes through.
pub(crate) struct WayBack<'node> {
    pub(crate) storage: &'node mut NodeStorage,
    pub(crate) persistence: &'node Persistence,
    pub(crate) chain: ChainName,
}

impl WayBack<'_> {
    /// Takes `checkpoint` back to `fork`, an ancestor of its block, or to a block under it when the blocks between are not
    /// stored: those up to the fork are connected again.
    ///
    /// # Errors
    ///
    /// [`SyncError`]: a block that does not read, or nothing kept that far back.
    pub(crate) fn go_to<Set: UtxoState>(
        mut self,
        checkpoint: Checkpoint<Set>,
        fork: ChainTip,
    ) -> Result<Checkpoint<Set>, SyncError> {
        if self.storage.holds_blocks_down_to(checkpoint.tip, fork) {
            let at_the_fork = self.through_blocks(checkpoint, fork)?;
            self.storage
                .settle_spent_logs_at(fork)
                .map_err(SyncError::Storage)?;
            return Ok(at_the_fork);
        }
        let logs = self.storage.spent_logs();
        let lowest_height = logs
            .first_base()
            .map_or(checkpoint.tip.height, |base| base.height);
        let Some(end) = logs.end().filter(|_| lowest_height <= fork.height) else {
            return Err(SyncError::NothingKeptUnder(NothingKeptUnder {
                lowest_height,
                chain: ChainOnDisk::kept_in(self.persistence),
                is_without_the_snapshot: self.is_under_the_snapshot(fork)?,
            }));
        };
        crate::log_info!(
            "another branch is the best chain from the block at height {}: the state goes back from height {}",
            fork.height,
            checkpoint.tip.height
        );
        let was_at_the_end = checkpoint.tip == end;
        let mut at_the_end = self.through_blocks(checkpoint, end)?;
        if !was_at_the_end {
            self.write(&mut at_the_end)?;
        }
        self.through_spent_coins(at_the_end, fork)
    }

    /// Whether `fork` comes before the block whose coins the node started from.
    fn is_under_the_snapshot(&self, fork: ChainTip) -> Result<bool, SyncError> {
        let base = read_state_base(self.persistence).map_err(SyncError::Chainstates)?;
        let base = base.and_then(|block_hash| self.storage.index().entry(&block_hash));
        Ok(base.is_some_and(|base| fork.height < base.height))
    }

    /// Takes each block above `target` out of the state, with its undo data.
    fn through_blocks<Set: UtxoState>(
        &self,
        checkpoint: Checkpoint<Set>,
        target: ChainTip,
    ) -> Result<Checkpoint<Set>, SyncError> {
        let Checkpoint { mut set, mut tip } = checkpoint;
        while tip.height > target.height {
            self.storage
                .disconnect_block(&tip.block_hash, self.chain.rule_chain(), &mut set)
                .map_err(SyncError::Disconnect)?;
            let Some(parent) = self.storage.parent_of(tip) else {
                break;
            };
            tip = parent;
        }
        Ok(Checkpoint { set, tip })
    }

    /// Takes the state, at the end of the logs, back from base to base, down to the first one at `fork` or under it. Each
    /// step is written before the log it came through is let go: a cut leaves a state and the logs under it.
    fn through_spent_coins<Set: UtxoState>(
        &mut self,
        mut checkpoint: Checkpoint<Set>,
        fork: ChainTip,
    ) -> Result<Checkpoint<Set>, SyncError> {
        while let Some(base) = self.storage.spent_logs().last_base() {
            let spent_since = self
                .storage
                .spent_logs()
                .coins_spent_since_last_base()
                .map_err(|error| SyncError::Storage(StorageError::SpentCoinsUnread(error)))?;
            checkpoint
                .set
                .go_back_to(base, spent_since)
                .map_err(SyncError::State)?;
            checkpoint.tip = base;
            self.write(&mut checkpoint)?;
            let logs = self.storage.spent_logs_mut();
            logs.return_to_last_base().map_err(refused_by_a_log)?;
            if base.height <= fork.height {
                break;
            }
            logs.drop_last().map_err(refused_by_a_log)?;
        }
        crate::log_info!("the state is back at height {}", checkpoint.tip.height);
        Ok(checkpoint)
    }

    fn write<Set: UtxoState>(&self, checkpoint: &mut Checkpoint<Set>) -> Result<(), SyncError> {
        checkpoint
            .set
            .write_checkpoint(
                self.persistence,
                self.chain,
                checkpoint.tip,
                WriteCause::Checkpoint,
            )
            .map_err(SyncError::State)
    }
}

fn refused_by_a_log(error: crate::storage::flat_files::FileError) -> SyncError {
    SyncError::Storage(StorageError::SpentCoins(error))
}
