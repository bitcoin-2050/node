//! The write of the coins that goes on while the next blocks are validated. The coins being written
//! stay readable from the memory until the engine has them.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bitcoin2050_utxo_store::{Coin, OutPoint, RunCounts, RunNamed, RunSource};
use bitcoin2050_validation::chain::ChainTip;
use bitcoin2050_validation::prepared_set::{KeyedOutPoints, PreparedSet};

use super::every_strand::{keep_from_height, keep_written_coins};
use super::{NetChange, PagedStateError, PagedUtxoState, engine_error, tag_of};
use crate::clock::Instant;
use crate::coins_cache::{CacheAfterWrite, coin_set_bytes};
use crate::storage_thread::BlocksDurable;

/// A write started and not finished.
pub(super) struct StartedWrite {
    pub(super) change: Arc<NetChange>,
    pub(super) tip: ChainTip,
    kept: KeptCoins,
    started_at: Instant,
}

/// The coins of a write that the cache keeps once it is done.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeptCoins {
    None,
    /// Those created at this height or after.
    CreatedFrom(u32),
}

/// What a write under way does to a coin.
pub(super) enum StandingInWrite {
    Untouched,
    Spent,
    Created(Coin),
}

impl StartedWrite {
    /// The memory it holds.
    fn held_bytes(&self) -> u64 {
        coin_set_bytes(&self.change.created).saturating_add(self.change.spent.table_bytes())
    }
}

impl NetChange {
    /// What the change does to the coin at `outpoint`. A coin replaced is among the spent ones too:
    /// the new one is what stands.
    pub(super) fn standing_of(&self, outpoint: &OutPoint) -> StandingInWrite {
        let key = self.created.key_of(outpoint);
        if let Some(coin) = self.created.coin_at(&key) {
            return StandingInWrite::Created(coin.clone());
        }
        if self.spent.contains(&key) {
            return StandingInWrite::Spent;
        }
        StandingInWrite::Untouched
    }
}

/// A change the engine writes once the blocks it comes from are durable: the coins on the disk never
/// go ahead of the blocks on the disk.
struct ChangeAfterItsBlocks {
    change: Arc<NetChange>,
    /// Waited for once; none for blocks already durable.
    blocks: Mutex<Option<BlocksDurable>>,
}

impl RunSource for ChangeAfterItsBlocks {
    fn for_each_coin<'source>(
        &'source self,
        visit: &mut dyn FnMut(&'source OutPoint, &'source Coin),
    ) {
        self.change.for_each_coin(visit);
    }

    fn for_each_deletion<'source>(&'source self, visit: &mut dyn FnMut(&'source OutPoint)) {
        self.change.for_each_deletion(visit);
    }

    fn counts(&self) -> RunCounts {
        self.change.counts()
    }

    fn wait_until_ready(&self) -> Result<(), String> {
        let waited_for = self
            .blocks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        match waited_for {
            Some(blocks) => blocks.wait().map_err(|error| error.to_string()),
            None => Ok(()),
        }
    }
}

impl PagedUtxoState {
    /// Starts what [`PagedUtxoState::write_with`] does, once `blocks` are durable, and returns: the
    /// next blocks are validated meanwhile. [`PagedUtxoState::finish_write`] ends it. What it gives
    /// tells another thread when the state is on the disk.
    ///
    /// # Errors
    ///
    /// The engine's failure, this write's or the one before: it then stops, and reopening it finds
    /// the last written state.
    pub fn start_write(
        &mut self,
        tip: ChainTip,
        cache: CacheAfterWrite,
        blocks: Option<BlocksDurable>,
    ) -> Result<RunNamed, PagedStateError> {
        self.finish_write()?;
        let started_at = Instant::now();
        let kept = match cache {
            CacheAfterWrite::Kept => KeptCoins::CreatedFrom(0),
            CacheAfterWrite::KeptYoungest => KeptCoins::CreatedFrom(self.first_height_to_keep()),
            CacheAfterWrite::Emptied => KeptCoins::None,
        };
        let change = Arc::new(NetChange::taking(
            &mut self.memory,
            &mut self.from_engine,
            &mut self.replaced_from_engine,
            (kept != KeptCoins::None).then_some(&mut self.kept),
        ));
        self.has_undone_a_block = false;
        match kept {
            KeptCoins::None => self.kept = self.memory.empty_with_same_salt_in_shards(),
            KeptCoins::CreatedFrom(0) => {}
            KeptCoins::CreatedFrom(first_height) => {
                keep_from_height(&mut self.kept, first_height);
            }
        }
        if let Some(planned) = &self.planned_crashes {
            planned.note_change_of(change.counts());
        }
        let source = ChangeAfterItsBlocks {
            change: Arc::clone(&change),
            blocks: Mutex::new(blocks),
        };
        let named = self
            .engine
            .start_run_write(Arc::new(source), tag_of(tip))
            .map_err(|error| engine_error(&error))?;
        self.started_write = Some(StartedWrite {
            change,
            tip,
            kept,
            started_at,
        });
        if self.has_planned_crashes() {
            self.end_every_write()?;
        }
        Ok(named)
    }

    /// Waits for the write started and for all the work it gives to the engine: no later moment is left for the node to end at.
    fn end_every_write(&mut self) -> Result<(), PagedStateError> {
        self.finish_write()?;
        self.engine
            .wait_for_maintenance()
            .map_err(|error| engine_error(&error))
    }

    /// Waits until the write started, if any, is on the disk; the cache then keeps what it was told
    /// to of the coins written.
    ///
    /// # Errors
    ///
    /// The engine's failure: it then stops, and reopening it finds the last written state.
    pub fn finish_write(&mut self) -> Result<(), PagedStateError> {
        if self.started_write.is_none() {
            return Ok(());
        }
        self.engine
            .finish_run_write()
            .map_err(|error| engine_error(&error))?;
        if let Some(started) = self.started_write.take() {
            self.last_write_time = Some(started.started_at.elapsed());
            self.keep_coins_of(started);
        }
        self.renew_table_when_due()
    }

    /// How long the last write that ended took; asked for again, nothing until another ends.
    pub fn take_last_write_time(&mut self) -> Option<Duration> {
        self.last_write_time.take()
    }

    /// Finishes the write started once it would not be waited for: its memory goes back early.
    pub(crate) fn finish_write_once_done(&mut self) -> Result<(), PagedStateError> {
        if self.started_write.is_none() || self.engine.is_run_write_in_progress() {
            return Ok(());
        }
        self.finish_write()
    }

    /// Takes among the kept coins those of the write that the cache keeps, but the ones the blocks
    /// since brought into the memory.
    fn keep_coins_of(&mut self, started: StartedWrite) {
        let KeptCoins::CreatedFrom(first_height) = started.kept else {
            return;
        };
        let Ok(written) = Arc::try_unwrap(started.change) else {
            // The engine holds every coin of the run: only the cache misses them, and a block that
            // spends one reads its page.
            crate::log_warning!(
                "coins cache: the engine still held the written run's coins, which the cache does not keep"
            );
            return;
        };
        keep_written_coins(
            written.created,
            &self.from_engine,
            first_height,
            &mut self.kept,
        );
    }

    /// Copies into the memory the coins of `outpoints` that the write under way creates, and leaves
    /// in `outpoints` those it does not touch: the engine may not have the write yet.
    pub(super) fn bring_from_the_write(
        &mut self,
        outpoints: &mut KeyedOutPoints,
    ) -> Vec<(OutPoint, Coin)> {
        let Some(started) = &self.started_write else {
            return Vec::new();
        };
        // The coins created first: one that was replaced is among the spent ones too.
        let created = started.change.created.copies_of_those_held(outpoints);
        let spent = &started.change.spent;
        outpoints.retain_keys(|key| !spent.contains(key));
        created
    }

    /// What the write under way, if any, does to the coin at `outpoint`.
    pub(super) fn standing_in_write(&self, outpoint: &OutPoint) -> StandingInWrite {
        match &self.started_write {
            Some(started) => started.change.standing_of(outpoint),
            None => StandingInWrite::Untouched,
        }
    }

    /// The memory of the coins being written.
    pub(super) fn bytes_being_written(&self) -> u64 {
        self.started_write
            .as_ref()
            .map_or(0, StartedWrite::held_bytes)
    }

    /// The coins of the engine once the write under way is in it.
    pub(super) fn engine_coin_count(&self) -> usize {
        let coin_count = self.engine.coin_count();
        let Some(started) = &self.started_write else {
            return coin_count;
        };
        if self.engine.last_commit().tag == tag_of(started.tip) {
            return coin_count;
        }
        coin_count
            .saturating_sub(started.change.spent.len())
            .saturating_add(PreparedSet::coin_count(&started.change.created))
    }
}
