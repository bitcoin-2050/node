//! Which of the blocks received and not connected stay in memory.

use std::time::Duration;

use bitcoin2050_primitives::BlockHash;

use super::pacing::Pacing;
use crate::chain_work::ChainWork;
use crate::clock::Instant;

/// Bytes in a mebibyte.
const MEBIBYTE_BYTES: usize = 1 << 20;
/// The memory of the blocks of a branch of more work, their decoded form included: some tens of
/// full blocks, what the peers send out of order while the node catches up.
const EXPECTED_BLOCKS_BUDGET_BYTES: usize = 128 * MEBIBYTE_BYTES;
/// The memory of the tip's rivals: a few full blocks, one of which the next block may make the
/// better chain.
const RIVAL_BLOCKS_BUDGET_BYTES: usize = 32 * MEBIBYTE_BYTES;

/// The memory of the blocks received that calls for a look at them at once: what the tip's rivals
/// may take, so that the peak stays within the budgets and once this much.
const BYTES_BETWEEN_LOOKS: usize = RIVAL_BLOCKS_BUDGET_BYTES;
/// The time between two looks while the memory is far from full: a block that need not wait takes its place that much longer,
/// and a row of small blocks does not have them all looked at for each of them.
const LEAST_TIME_BETWEEN_LOOKS: Duration = Duration::from_millis(50);

/// Whether the node knows, at this turn, which of the blocks received are on a branch of more work.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Expectations {
    /// It has just walked the branches.
    UpToDate,
    /// The walk was put off: a block received since would pass for one that nobody expects.
    PutOff,
}

/// When to look at the blocks in memory for those that need not wait there.
#[derive(Debug, Default)]
pub(super) struct MemoryLooks {
    pacing: Pacing,
    bytes_since_last: usize,
}

impl MemoryLooks {
    /// A block that takes `memory_bytes` came to wait in memory.
    pub(super) fn note_received(&mut self, memory_bytes: usize) {
        self.bytes_since_last = self.bytes_since_last.saturating_add(memory_bytes);
    }

    /// Whether to look at `now`: once the expectations are known, unless the memory cannot wait.
    pub(super) fn take_turn(&mut self, now: Instant, expectations: Expectations) -> bool {
        let is_due = self.pacing.take_turn(now) && expectations == Expectations::UpToDate;
        is_due || self.bytes_since_last >= BYTES_BETWEEN_LOOKS
    }

    /// When the look that was put off may be made; `None` when none was.
    pub(super) fn awaited_at(&self) -> Option<Instant> {
        self.pacing.awaited_at()
    }

    /// The look lasted from `started` to `ended`.
    pub(super) fn note_done(&mut self, started: Instant, ended: Instant) {
        self.pacing
            .note_done_unhurried(started, ended, LEAST_TIME_BETWEEN_LOOKS);
        self.bytes_since_last = 0;
    }
}

/// What the active chain may make of a block that waits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Standing {
    /// It is on a branch of more work, whose other blocks are on their way.
    Expected,
    /// It has as much work as the tip.
    Rival,
    /// It is behind the tip.
    Behind,
}

impl Standing {
    /// The standing of a block whose chain has `chain_work`, the tip's being `tip_work`;
    /// `is_on_better_branch` when a header of more work follows it.
    pub(super) fn of_work(
        chain_work: ChainWork,
        tip_work: ChainWork,
        is_on_better_branch: bool,
    ) -> Standing {
        if is_on_better_branch || chain_work > tip_work {
            Standing::Expected
        } else if chain_work == tip_work {
            Standing::Rival
        } else {
            Standing::Behind
        }
    }

    /// The memory that all the blocks of this standing may take.
    const fn budget_bytes(self) -> usize {
        match self {
            Standing::Expected => EXPECTED_BLOCKS_BUDGET_BYTES,
            Standing::Rival => RIVAL_BLOCKS_BUDGET_BYTES,
            Standing::Behind => 0,
        }
    }
}

/// One block received and not connected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct WaitingBlock {
    pub(super) block_hash: BlockHash,
    pub(super) standing: Standing,
    pub(super) height: u32,
    pub(super) memory_bytes: usize,
}

/// Those of `waiting` that leave the memory, past what their standing may take: the nearest to the
/// tip stay first.
pub(super) fn blocks_leaving_memory(mut waiting: Vec<WaitingBlock>) -> Vec<BlockHash> {
    waiting.sort_by_key(|block| (block.standing, block.height, block.block_hash));
    let mut leaving = Vec::new();
    for same_standing in waiting.chunk_by(|block, next| block.standing == next.standing) {
        let mut kept_bytes: usize = 0;
        for block in same_standing {
            let bytes_with_it = kept_bytes.saturating_add(block.memory_bytes);
            if bytes_with_it <= block.standing.budget_bytes() {
                kept_bytes = bytes_with_it;
            } else {
                leaving.push(block.block_hash);
            }
        }
    }
    leaving
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{BlockHash, Hash256};

    use std::time::Duration;

    use super::{
        BYTES_BETWEEN_LOOKS, Expectations, LEAST_TIME_BETWEEN_LOOKS, MEBIBYTE_BYTES, MemoryLooks,
        Standing, WaitingBlock, blocks_leaving_memory,
    };
    use crate::chain_work::ChainWork;
    use crate::clock::Instant;

    fn hash(number: u8) -> BlockHash {
        BlockHash::from_hash(Hash256::from_bytes([number; 32]))
    }

    /// A block of 20 MiB at `height`.
    fn waiting(standing: Standing, height: u8) -> WaitingBlock {
        WaitingBlock {
            block_hash: hash(height),
            standing,
            height: u32::from(height),
            memory_bytes: 20 * MEBIBYTE_BYTES,
        }
    }

    #[test]
    fn passing_the_blocks_the_chain_may_take_next_stay_in_memory() {
        let blocks = vec![
            waiting(Standing::Expected, 11),
            waiting(Standing::Expected, 12),
            waiting(Standing::Rival, 10),
        ];

        assert_eq!(blocks_leaving_memory(blocks), []);
    }

    /// A block behind the tip never waits in memory; of its rivals, a few.
    #[test]
    fn breaking_blocks_beside_the_chain_do_not_pile_up_in_memory() {
        let blocks = vec![
            waiting(Standing::Rival, 10),
            waiting(Standing::Behind, 9),
            waiting(Standing::Rival, 20),
        ];

        assert_eq!(blocks_leaving_memory(blocks), [hash(20), hash(9)]);
    }

    /// After a long look, the loop rests, but not while a peer fills the memory.
    #[test]
    fn breaking_the_memory_received_during_a_rest_never_waits_for_its_end() {
        let started = Instant::now();
        let ended = started + Duration::from_millis(50);
        let mut looks = MemoryLooks::default();
        looks.note_done(started, ended);

        assert_eq!(looks.awaited_at(), None);
        looks.note_received(BYTES_BETWEEN_LOOKS - 1);
        assert!(!looks.take_turn(ended, Expectations::UpToDate));
        // The loop wakes for the look put off, though no message comes.
        assert!(
            looks
                .awaited_at()
                .is_some_and(|awaited_at| awaited_at > ended)
        );
        looks.note_received(1);
        assert!(looks.take_turn(ended, Expectations::UpToDate));

        looks.note_done(ended, ended + Duration::from_millis(50));
        let soon_after = ended + Duration::from_millis(51);
        assert!(!looks.take_turn(soon_after, Expectations::UpToDate));
    }

    /// The first block of a longer branch, received while the walk of the branches is put off, is not
    /// taken for one that nobody expects; a memory that fills up does not wait for the walk.
    #[test]
    fn inverse_a_look_waits_for_the_walk_of_the_branches_unless_the_memory_fills() {
        let now = Instant::now();
        let mut looks = MemoryLooks::default();

        assert!(!looks.take_turn(now, Expectations::PutOff));
        assert!(looks.take_turn(now, Expectations::UpToDate));

        looks.note_received(BYTES_BETWEEN_LOOKS);
        assert!(looks.take_turn(now, Expectations::PutOff));
    }

    /// A row of small blocks: one look for many of them.
    #[test]
    fn breaking_a_short_look_is_not_made_again_at_each_block() {
        let started = Instant::now();
        let ended = started + Duration::from_micros(10);
        let mut looks = MemoryLooks::default();
        looks.note_done(started, ended);
        looks.note_received(MEBIBYTE_BYTES);

        let too_soon = ended + LEAST_TIME_BETWEEN_LOOKS - Duration::from_millis(1);
        assert!(!looks.take_turn(too_soon, Expectations::UpToDate));
        assert_eq!(looks.awaited_at(), Some(ended + LEAST_TIME_BETWEEN_LOOKS));

        looks.note_received(BYTES_BETWEEN_LOOKS);
        assert!(looks.take_turn(too_soon, Expectations::UpToDate));
        let in_time = ended + LEAST_TIME_BETWEEN_LOOKS;
        assert!(looks.take_turn(in_time, Expectations::UpToDate));
    }

    #[test]
    fn neutral_nothing_waiting_leaves_nothing() {
        assert_eq!(blocks_leaving_memory(Vec::new()), []);
    }

    /// Past the budget, the furthest wait on the disk alone: the nearest is needed first.
    #[test]
    fn inverse_past_the_budget_the_furthest_blocks_leave_the_memory() {
        let heights = [18, 13, 15, 11, 17, 12, 16, 14];
        let blocks = heights.map(|height| waiting(Standing::Expected, height));

        assert_eq!(blocks_leaving_memory(blocks.to_vec()), [hash(17), hash(18)]);
    }

    /// A block behind the tip is expected all the same when a better header follows it: a longer
    /// branch arrives from its fork on.
    #[test]
    fn derived_the_standing_follows_the_work_and_what_comes_after() {
        let work = ChainWork::from_u128;
        let tip_work = work(100);

        let standings = [
            Standing::of_work(work(101), tip_work, false),
            Standing::of_work(work(100), tip_work, false),
            Standing::of_work(work(99), tip_work, false),
            Standing::of_work(work(99), tip_work, true),
        ];

        assert_eq!(
            standings,
            [
                Standing::Expected,
                Standing::Rival,
                Standing::Behind,
                Standing::Expected
            ]
        );
    }
}
