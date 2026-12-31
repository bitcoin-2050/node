//! How far an index kept beside the chain has come, and the wait for it to reach a tip.

use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use bitcoin2050_primitives::BlockHash;

use crate::clock::Instant;
use crate::index_end::UnreadBlock;
use crate::index_walk::WaysToHaveTheBlockAgain;
use crate::services::chain_view::{ChainEntry, PublishedChain, TipWaitEnd};

/// How long a lookup waits for an index that is synced to reach a new tip.
pub const SYNC_WAIT: Duration = Duration::from_secs(5);

/// How far behind the tip an index is awaited: it takes a few blocks in [`SYNC_WAIT`], and not the history that it lacks
/// under a snapshot.
const MOST_BLOCKS_AWAITED: u32 = 100;

/// How long an index thread waits for a new tip before looking again.
pub const TIP_POLL: Duration = Duration::from_millis(500);

/// Whether the node goes on, once an index thread has waited for its chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainWait {
    /// The chain may be there: look again.
    LookAgain,
    /// The node shuts down: there will be none.
    ShuttingDown,
}

/// Waits for a node that starts to show its chain, and no longer: an index that begins late is still behind when the first
/// calls come.
#[must_use]
pub fn wait_for_the_chain(chain: &PublishedChain) -> ChainWait {
    let next_look = Instant::now() + TIP_POLL;
    let waited = chain.wait_for_tip_unless(None, Some(next_look), &|| false);
    match waited.ended_by {
        TipWaitEnd::ShuttingDown => ChainWait::ShuttingDown,
        TipWaitEnd::Moved | TipWaitEnd::DeadlinePassed | TipWaitEnd::Stopped => {
            ChainWait::LookAgain
        }
    }
}

/// An index's progress, as `getindexinfo` tells it (`IndexSummary`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IndexSummary {
    /// Whether it reached the active tip once.
    pub is_synced: bool,
    /// The height of its best block on the active chain.
    pub best_block_height: u32,
}

impl IndexSummary {
    /// What is said of it beside a tip at `tip_height`: too far behind to be awaited, it is not synced, though it was once.
    #[must_use]
    pub fn beside_a_tip_at(self, tip_height: u32) -> IndexSummary {
        let is_awaited = !is_too_far_behind(self.best_block_height, tip_height);
        IndexSummary {
            is_synced: self.is_synced && is_awaited,
            ..self
        }
    }
}

fn is_too_far_behind(best_height: u32, tip_height: u32) -> bool {
    tip_height.saturating_sub(best_height) > MOST_BLOCKS_AWAITED
}

/// Whether an index thread, at the end of a pass, stands at the active tip.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TipReach {
    /// Its best block is the tip: the index is synced from now on.
    Reached,
    /// It stopped below the tip (a block not readable yet, or a stop asked).
    Behind,
}

/// The best block an index holds and whether it was ever synced, with the condition its readers
/// wait on.
#[derive(Debug, Default)]
pub struct IndexProgress {
    state: Mutex<ProgressState>,
    progressed: Condvar,
}

#[derive(Debug, Default)]
struct ProgressState {
    best: Option<(BlockHash, u32)>,
    is_synced: bool,
    /// The block that comes next, when the node has it and cannot read it.
    unread: Option<StayedUnder>,
}

#[derive(Debug)]
struct StayedUnder {
    block_hash: BlockHash,
    told: String,
}

impl StayedUnder {
    fn block(block: &ChainEntry, reason: &str) -> StayedUnder {
        StayedUnder {
            block_hash: block.block_hash,
            told: format!("block {} cannot be read: {reason}", block.height),
        }
    }
}

impl IndexProgress {
    /// The best block indexed, with its height.
    #[must_use]
    pub fn best(&self) -> Option<(BlockHash, u32)> {
        self.lock_state().best
    }

    /// The index's progress, for `getindexinfo`.
    #[must_use]
    pub fn summary(&self) -> IndexSummary {
        let state = self.lock_state();
        IndexSummary {
            is_synced: state.is_synced,
            best_block_height: state.best.map_or(0, |(_, height)| height),
        }
    }

    /// Records a block just indexed as the best one, and wakes the readers waiting.
    pub fn advance_to(&self, best: (BlockHash, u32)) {
        let mut state = self.lock_state();
        state.best = Some(best);
        state.unread = None;
        drop(state);
        self.progressed.notify_all();
    }

    /// Records the best block at the end of a pass, and whether it is the tip.
    pub fn set_best(&self, best: Option<(BlockHash, u32)>, reach: TipReach) {
        let mut state = self.lock_state();
        state.best = best;
        match reach {
            TipReach::Reached => state.is_synced = true,
            TipReach::Behind => {}
        }
        drop(state);
        self.progressed.notify_all();
    }

    /// The index named `index_name` stays under `block`: the node has it and cannot read it, for this `reason`. The log says it once for each block.
    pub(crate) fn stay_under(&self, index_name: &str, block: &ChainEntry, reason: &str) {
        let unread = StayedUnder::block(block, reason);
        let line = format!("{index_name}: {}", unread.told);
        let before = self.lock_state().unread.replace(unread);
        if before.is_some_and(|before| before.block_hash == block.block_hash) {
            return;
        }
        crate::log_error!("{line}. The index stays under it.\n{WaysToHaveTheBlockAgain}");
    }

    /// What the index named `index_name` does under `block`, `unread`, which the node may delete: on a node that keeps every block it stays there, and looks again
    /// at the next pass.
    ///
    /// # Errors
    ///
    /// On a node that prunes, what ends the index: nothing would have the block wait for it.
    pub(crate) fn stay_or_end_under(
        &self,
        index_name: &str,
        chain: &PublishedChain,
        block: &ChainEntry,
        unread: &UnreadBlock,
    ) -> Result<(), UnreadBlock> {
        if chain.prune_mode().is_none() {
            self.stay_under(index_name, block, &unread.reason);
            return Ok(());
        }
        let stayed = StayedUnder::block(block, &unread.reason);
        let reason = stayed.told.clone();
        self.lock_state().unread = Some(stayed);
        Err(UnreadBlock {
            fault: unread.fault,
            reason,
        })
    }

    /// Why the index does not go on, when the block that comes next cannot be read.
    #[must_use]
    pub fn why_it_stays(&self) -> Option<String> {
        self.lock_state()
            .unread
            .as_ref()
            .map(|unread| unread.told.clone())
    }

    /// The index met something that it must index again: it is behind until a pass reaches the tip again.
    pub fn say_behind(&self) {
        self.lock_state().is_synced = false;
        self.progressed.notify_all();
    }

    /// Takes the index back to `best`, some of its blocks being forgotten: it is behind until a pass reaches the tip again.
    pub fn fall_back_to(&self, best: Option<(BlockHash, u32)>) {
        let mut state = self.lock_state();
        state.best = best;
        state.is_synced = false;
        drop(state);
        self.progressed.notify_all();
    }

    /// False at once while the index catches up, for the first time, after it fell back or from further than
    /// [`MOST_BLOCKS_AWAITED`]; once synced, waits up to [`SYNC_WAIT`] for it to reach `tip`.
    #[must_use]
    pub fn wait_until_synced_to(&self, tip: &ChainEntry) -> bool {
        let deadline = Instant::now() + SYNC_WAIT;
        let mut state = self.lock_state();
        loop {
            if !state.is_synced {
                return false;
            }
            if state.best.map(|(hash, _)| hash) == Some(tip.block_hash) {
                return true;
            }
            let best_height = state.best.map_or(0, |(_, height)| height);
            if is_too_far_behind(best_height, tip.height) {
                return false;
            }
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                return false;
            };
            let (next, _timed_out) = self
                .progressed
                .wait_timeout(state, remaining)
                .unwrap_or_else(PoisonError::into_inner);
            state = next;
        }
    }

    fn lock_state(&self) -> MutexGuard<'_, ProgressState> {
        // Each field is written whole, so a thread that panicked leaves a usable state.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use bitcoin2050_primitives::{BlockHeader, Hash256, MerkleRoot};

    use super::*;
    use crate::chain::ChainName;
    use crate::chain_work::ChainWork;
    use crate::services::chain_view::ChainPlace;

    fn block(byte: u8) -> BlockHash {
        BlockHash::from_hash(Hash256::from_bytes([byte; 32]))
    }

    /// An active entry named `block_hash` at `height`; its header is not read here.
    fn entry_at(block_hash: BlockHash, height: u32) -> ChainEntry {
        ChainEntry {
            block_hash,
            header: BlockHeader {
                version: 4,
                previous_block_hash: BlockHash::from_hash(Hash256::ZERO),
                merkle_root: MerkleRoot::from_hash(Hash256::ZERO),
                time: 0,
                bits: 0,
                nonce: 0,
            },
            height,
            chain_work: ChainWork::from_u128(u128::from(height)),
            transaction_count: 1,
            block_position: None,
            undo_position: None,
            place: ChainPlace::Active,
        }
    }

    #[test]
    fn passing_a_synced_index_at_the_tip_answers_at_once() {
        let progress = IndexProgress::default();
        progress.set_best(Some((block(1), 5)), TipReach::Reached);

        let tip = entry_at(block(1), 5);

        assert!(progress.wait_until_synced_to(&tip));
        assert_eq!(
            progress.summary(),
            IndexSummary {
                is_synced: true,
                best_block_height: 5
            }
        );
    }

    #[test]
    fn passing_the_chain_is_seen_as_soon_as_it_is_there() {
        let chain = PublishedChain::new(ChainName::Regtest, None);
        let writer = chain.clone();
        let publishing = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(20));
            writer.publish_all(&[entry_at(block(1), 0)], Vec::new());
        });
        let started = Instant::now();

        let waited = wait_for_the_chain(&chain);

        publishing.join().unwrap();
        assert_eq!(waited, ChainWait::LookAgain);
        assert!(started.elapsed() < TIP_POLL);
        assert!(chain.tip().is_some());
    }

    #[test]
    fn inverse_a_node_that_shuts_down_is_not_waited_for() {
        let chain = PublishedChain::new(ChainName::Regtest, None);
        chain.announce_shutdown();

        assert_eq!(wait_for_the_chain(&chain), ChainWait::ShuttingDown);
    }

    #[test]
    fn breaking_an_index_never_synced_is_not_waited_for() {
        let progress = IndexProgress::default();
        progress.set_best(Some((block(1), 5)), TipReach::Behind);
        let tip = entry_at(block(2), 6);

        let started = Instant::now();
        let is_ready = progress.wait_until_synced_to(&tip);

        assert!(!is_ready);
        assert!(started.elapsed() < SYNC_WAIT);
    }

    /// A node that starts from a snapshot lacks the blocks before it: each question would wait for nothing.
    #[test]
    fn breaking_an_index_far_behind_is_not_waited_for() {
        let progress = IndexProgress::default();
        progress.set_best(Some((block(1), 5)), TipReach::Reached);

        let started = Instant::now();
        let is_ready = progress.wait_until_synced_to(&entry_at(block(2), 900_000));

        assert!(!is_ready);
        assert!(started.elapsed() < SYNC_WAIT);
    }

    /// Whoever waits for `getindexinfo` to say so, then asks, has an answer.
    #[test]
    fn derived_an_index_is_said_synced_as_long_as_it_is_awaited() {
        let progress = IndexProgress::default();
        progress.set_best(Some((block(1), 5)), TipReach::Reached);
        let is_said_synced = |tip_height| {
            let summary = progress.summary().beside_a_tip_at(tip_height);
            assert_eq!(summary.best_block_height, 5);
            summary.is_synced
        };

        assert!(is_said_synced(5));
        assert!(is_said_synced(5 + MOST_BLOCKS_AWAITED));
        assert!(!is_said_synced(5 + MOST_BLOCKS_AWAITED + 1));
        progress.say_behind();
        assert!(!is_said_synced(5));
    }

    #[test]
    fn neutral_a_pass_behind_the_tip_keeps_the_index_synced() {
        let progress = IndexProgress::default();
        progress.set_best(Some((block(1), 5)), TipReach::Reached);

        progress.set_best(Some((block(1), 5)), TipReach::Behind);

        assert!(progress.summary().is_synced);
    }

    #[test]
    fn inverse_a_reader_waiting_wakes_when_the_index_reaches_the_tip() {
        let progress = Arc::new(IndexProgress::default());
        progress.set_best(Some((block(1), 5)), TipReach::Reached);
        let tip = entry_at(block(2), 6);
        let writer = Arc::clone(&progress);
        let advancing = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            writer.advance_to((block(2), 6));
        });

        let is_ready = progress.wait_until_synced_to(&tip);

        advancing.join().unwrap();
        assert!(is_ready);
        assert_eq!(progress.best(), Some((block(2), 6)));
    }

    #[test]
    fn derived_an_empty_index_reports_height_zero_and_not_synced() {
        let progress = IndexProgress::default();

        assert_eq!(
            progress.summary(),
            IndexSummary {
                is_synced: false,
                best_block_height: 0
            }
        );
        assert_eq!(progress.best(), None);
    }
}
