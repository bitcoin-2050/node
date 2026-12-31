//! Which blocks a pruned node writes while it is far from the tip. Pruning would delete almost all of them minutes
//! later: only those that somebody reads are written.

use std::collections::VecDeque;

use bitcoin2050_primitives::BlockHash;
use bitcoin2050_validation::UndoRecord;

use crate::blocks_wanted::{BlocksWanted, WantsHeldStill};
use crate::cache_flush::WritePace;
use crate::storage::prune::MIN_BLOCKS_TO_KEEP;
use crate::storage::undo::BlockUndo;

/// The bytes of blocks that a kill makes a chain stored this way download again, at most: the next
/// write of its state comes once they are validated.
pub(crate) const MOST_BYTES_VALIDATED_AGAIN: u64 = 2 * 1024 * 1024 * 1024;

/// The validated blocks that go to the storage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum BlocksToStore {
    /// Every one.
    #[default]
    Every,
    /// Those that the node may still read when pruning would have deleted the others.
    StillRead {
        /// The last blocks before each write of the state: the next start verifies them.
        before_each_write: usize,
        /// From this height on, every block: those that pruning may leave once the chain is at its tip, or the last ones
        /// before the end of a history, which the node goes on from should the snapshot be found false.
        every_from_height: u32,
    },
}

impl BlocksToStore {
    /// When the state is written: without files to prune, only so that a kill loses little.
    pub(crate) fn write_pace(self) -> WritePace {
        match self {
            BlocksToStore::Every => WritePace::RestedOrHeavy,
            BlocksToStore::StillRead { .. } => WritePace::Heavier {
                than_bytes: MOST_BYTES_VALIDATED_AGAIN,
            },
        }
    }

    /// How much of `target_bytes` its files may take. Those written before each write of the state are
    /// read until the next one: past it, nothing of them is kept, and the memory forgets their entries.
    pub(crate) fn prune_target_bytes(self, target_bytes: u64) -> u64 {
        match self {
            BlocksToStore::Every => target_bytes,
            BlocksToStore::StillRead { .. } => 0,
        }
    }
}

/// A block just validated.
#[derive(Clone, Copy)]
pub(crate) struct ValidatedBlock<'batch> {
    pub(crate) height: u32,
    pub(crate) block_hash: &'batch BlockHash,
    pub(crate) block_bytes: &'batch [u8],
    pub(crate) record: &'batch UndoRecord,
    /// How many blocks come after it in its batch.
    pub(crate) blocks_after: usize,
}

/// A block validated and not written, with what disconnecting it needs.
#[derive(Debug)]
pub(crate) struct UnwrittenBlock {
    pub(crate) block_hash: BlockHash,
    pub(crate) block_bytes: Vec<u8>,
    pub(crate) undo: BlockUndo,
    pub(crate) transaction_count: usize,
}

/// What decides of each block of a chain: the rule of the chain, and what the readers of its blocks ask for.
#[derive(Debug, Clone, Default)]
pub(crate) struct StoringRule {
    pub(crate) stored: BlocksToStore,
    /// Nothing is pruned up to this height: every block is written, as small as they are there.
    pub(crate) every_up_to_height: u32,
    pub(crate) wanted: BlocksWanted,
    /// What pruning leaves once the chain is at its tip; `None` for a history, of which it leaves nothing.
    pub(crate) left_at_the_tip: Option<LeftAtTheTip>,
}

/// The last blocks of a chain, those that pruning leaves within its target: all of them must be written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LeftAtTheTip {
    pub(crate) tip_height: u32,
    pub(crate) target_bytes: u64,
}

/// The blocks whose sizes are known before the size of the next ones is judged from them.
const LEAST_BLOCKS_MEASURED: u32 = 1_008;
/// The weight of the last block in the mean size of the blocks, as a divisor.
const MEAN_SIZE_DIVISOR: u64 = 256;
/// The record of a block with its undo data takes more than its size over this, compressed.
const MOST_COMPRESSION: u64 = 2;
/// Further from the tip than this, the sizes of the blocks say nothing of those of the last ones.
const MOST_BLOCKS_JUDGED: u32 = 400_000;

impl LeftAtTheTip {
    /// Whether the block at `height` may be among them, on a chain whose last blocks take `mean_block_bytes` each. Those that no pruning takes are,
    /// however large.
    fn may_hold(self, height: u32, mean_block_bytes: u64) -> bool {
        let blocks_left = self.tip_height.saturating_sub(height);
        if blocks_left <= MIN_BLOCKS_TO_KEEP {
            return true;
        }
        let least_record_bytes = (mean_block_bytes / MOST_COMPRESSION).max(1);
        blocks_left <= MOST_BLOCKS_JUDGED
            && u64::from(blocks_left).saturating_mul(least_record_bytes) <= self.target_bytes
    }
}

/// The mean size of the last blocks of a chain, and how many were measured.
#[derive(Debug, Clone, Copy, Default)]
struct MeasuredSizes {
    block_count: u32,
    /// In parts of a byte, [`MEAN_SIZE_DIVISOR`] of them: small sizes are not rounded away.
    mean_parts: u64,
}

impl MeasuredSizes {
    fn note(&mut self, block_bytes: usize) {
        let block_bytes = u64::try_from(block_bytes).unwrap_or(u64::MAX);
        let block_parts = block_bytes.saturating_mul(MEAN_SIZE_DIVISOR);
        // The mean of the first ones, then a mean that forgets the oldest.
        let measured_count = u64::from(self.block_count).saturating_add(1);
        let weight_divisor = measured_count.min(MEAN_SIZE_DIVISOR);
        let kept_parts = self
            .mean_parts
            .saturating_sub(self.mean_parts / weight_divisor);
        self.mean_parts = kept_parts.saturating_add(block_parts / weight_divisor);
        self.block_count = self.block_count.saturating_add(1);
    }

    /// The mean, in bytes, once enough blocks were measured.
    fn mean(self) -> Option<u64> {
        let is_measured = self.block_count >= LEAST_BLOCKS_MEASURED;
        is_measured.then_some(self.mean_parts / MEAN_SIZE_DIVISOR)
    }
}

impl StoringRule {
    /// `stored`, nobody asking for more.
    pub(crate) fn alone(stored: BlocksToStore) -> StoringRule {
        StoringRule {
            stored,
            ..StoringRule::default()
        }
    }

    /// Whether the block at `height` is held back rather than written at once, unless somebody wants it.
    fn leaves_out(&self, height: u32) -> bool {
        match self.stored {
            BlocksToStore::Every => false,
            BlocksToStore::StillRead {
                every_from_height, ..
            } => height > self.every_up_to_height && height < every_from_height,
        }
    }

    /// The same, once blocks of `mean_block_bytes` tell how many of the last ones stay. Before that they are taken for the smallest that a chain of
    /// today may have, and several times too many are written, to be pruned soon after.
    fn leaves_out_of_size(&self, height: u32, mean_block_bytes: Option<u64>) -> bool {
        let (Some(left), Some(mean_block_bytes)) = (self.left_at_the_tip, mean_block_bytes) else {
            return self.leaves_out(height);
        };
        self.stored != BlocksToStore::Every
            && height > self.every_up_to_height
            && !left.may_hold(height, mean_block_bytes)
    }

    /// When the state is written, as the blocks go now: once somebody wants them, there are files to prune.
    pub(crate) fn write_pace(&self) -> WritePace {
        if self.wanted.is_time_reached() {
            return BlocksToStore::Every.write_pace();
        }
        self.stored.write_pace()
    }
}

/// The last blocks validated, held in memory until the state is written.
#[derive(Debug, Default)]
pub(crate) struct LastBlocksHeld {
    rule: StoringRule,
    blocks: VecDeque<UnwrittenBlock>,
    sizes: MeasuredSizes,
    /// Whether a block came that pruning may leave: every one after it may stay too.
    are_last_blocks_reached: bool,
}

impl LastBlocksHeld {
    /// The blocks that `rule` holds back.
    pub(crate) fn under(rule: StoringRule) -> LastBlocksHeld {
        LastBlocksHeld {
            rule,
            blocks: VecDeque::new(),
            sizes: MeasuredSizes::default(),
            are_last_blocks_reached: false,
        }
    }

    /// Whether its chain leaves some blocks out.
    pub(crate) fn leaves_blocks_out(&self) -> bool {
        self.rule.stored != BlocksToStore::Every
    }

    /// What the readers of the blocks ask for.
    pub(crate) fn wanted(&self) -> &BlocksWanted {
        &self.rule.wanted
    }

    /// Whether the block at `height` is likely to be held back, as asked before its turn, for blocks of `mean_block_bytes` around it: what is
    /// wanted may change meanwhile.
    pub(crate) fn holds_back(&self, height: u32, mean_block_bytes: u64) -> bool {
        let is_left_out = self.rule.leaves_out_of_size(height, Some(mean_block_bytes));
        is_left_out && !self.rule.wanted.is_time_reached()
    }

    /// Whether `block`, of time `block_time_seconds`, is held back rather than written, its turn come. Asked of every
    /// block, in the order of the chain.
    pub(crate) fn holds_back_next(
        &mut self,
        block: &ValidatedBlock<'_>,
        block_time_seconds: u32,
        wants: &WantsHeldStill<'_>,
    ) -> bool {
        self.sizes.note(block.block_bytes.len());
        let is_left_out = self
            .rule
            .leaves_out_of_size(block.height, self.sizes.mean());
        let is_after_the_first_ones = block.height > self.rule.every_up_to_height;
        self.are_last_blocks_reached |= is_after_the_first_ones && !is_left_out;
        is_left_out && !self.are_last_blocks_reached && !wants.takes_block_of(block_time_seconds)
    }

    /// Holds `block` in place of the oldest one held; neither it nor those before it when the ones after it in its batch
    /// are enough.
    pub(crate) fn hold(&mut self, block: &ValidatedBlock<'_>) {
        let held_count = match self.rule.stored {
            BlocksToStore::Every => 0,
            BlocksToStore::StillRead {
                before_each_write, ..
            } => before_each_write,
        };
        if block.blocks_after >= held_count {
            self.blocks.clear();
            return;
        }
        while self.blocks.len() >= held_count {
            self.blocks.pop_front();
        }
        let connected = block.record.block();
        self.blocks.push_back(UnwrittenBlock {
            block_hash: *block.block_hash,
            block_bytes: block.block_bytes.to_vec(),
            undo: BlockUndo::from_spent_coins(connected.spent_coins()),
            transaction_count: connected.transaction_count(),
        });
    }

    /// Every block held, to be written, lowest first.
    pub(crate) fn take_all(&mut self) -> impl Iterator<Item = UnwrittenBlock> + '_ {
        self.blocks.drain(..)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        BlocksToStore, LEAST_BLOCKS_MEASURED, LeftAtTheTip, MOST_BLOCKS_JUDGED, MeasuredSizes,
        StoringRule,
    };
    use crate::cache_flush::WritePace;
    use crate::storage::prune::MIN_BLOCKS_TO_KEEP;

    const FAR_FROM_THE_TIP: BlocksToStore = BlocksToStore::StillRead {
        before_each_write: 6,
        every_from_height: 900,
    };
    const USUAL_TARGET: LeftAtTheTip = LeftAtTheTip {
        tip_height: 981_900,
        target_bytes: 550 * 1024 * 1024,
    };

    fn rule() -> StoringRule {
        StoringRule {
            every_up_to_height: 100,
            ..StoringRule::alone(FAR_FROM_THE_TIP)
        }
    }

    #[test]
    fn passing_the_blocks_between_the_first_ones_and_the_last_ones_are_left_out() {
        let left_out = [100, 101, 899, 900].map(|height| rule().leaves_out(height));
        assert_eq!(left_out, [false, true, true, false]);
    }

    /// Blocks that are written are pruned, once the state after them is: it is written as often as without the rule.
    #[test]
    fn derived_the_state_is_written_as_often_as_blocks_are_pruned_once_they_are_wanted() {
        let rule = rule();
        assert!(matches!(rule.write_pace(), WritePace::Heavier { .. }));
        rule.wanted.want_every_block();
        assert_eq!(rule.write_pace(), WritePace::RestedOrHeavy);
    }

    /// Small blocks: far more of them than usual stay within the target, and are all written.
    #[test]
    fn inverse_the_smaller_the_last_blocks_the_sooner_they_are_written() {
        const SMALL_BLOCK_BYTES: u64 = 20_000;
        // Of 10,000 bytes at least on the disk.
        let first_height = USUAL_TARGET.tip_height - 57_671;
        assert!(USUAL_TARGET.may_hold(first_height, SMALL_BLOCK_BYTES));
        assert!(!USUAL_TARGET.may_hold(first_height - 1, SMALL_BLOCK_BYTES));
        assert!(!USUAL_TARGET.may_hold(first_height, 2 * SMALL_BLOCK_BYTES));
    }

    /// The usual rule of a node that prunes: the last 2,306 blocks, before their size is known.
    fn usual_rule() -> StoringRule {
        StoringRule {
            every_up_to_height: 100_000,
            left_at_the_tip: Some(USUAL_TARGET),
            ..StoringRule::alone(BlocksToStore::StillRead {
                before_each_write: 6,
                every_from_height: USUAL_TARGET.tip_height - 2_306,
            })
        }
    }

    /// Large blocks: the target holds a few hundred of them, and those before are not written to be pruned a moment later.
    #[test]
    fn breaking_large_blocks_that_pruning_would_take_are_not_written() {
        const LARGE_BLOCK_BYTES: u64 = 1_700_000;
        // Of 850,000 bytes at least on the disk.
        let first_height = USUAL_TARGET.tip_height - 678;
        let is_left_out = |height| usual_rule().leaves_out_of_size(height, Some(LARGE_BLOCK_BYTES));

        assert!(is_left_out(USUAL_TARGET.tip_height - 2_306));
        assert!(is_left_out(first_height - 1));
        assert!(!is_left_out(first_height));
    }

    /// No pruning takes the last 288 blocks: they are written, were they too large for the target.
    #[test]
    fn derived_the_blocks_that_no_pruning_takes_are_written_however_large() {
        const LARGEST_BLOCK_BYTES: u64 = 4_000_000;
        let first_kept_height = USUAL_TARGET.tip_height - MIN_BLOCKS_TO_KEEP;
        let is_left_out =
            |height| usual_rule().leaves_out_of_size(height, Some(2 * LARGEST_BLOCK_BYTES));

        assert!(is_left_out(first_kept_height - 1));
        assert!(!is_left_out(first_kept_height));
    }

    #[test]
    fn neutral_blocks_of_a_size_not_known_yet_are_written_as_before() {
        let first_height = USUAL_TARGET.tip_height - 2_306;
        for height in [first_height - 1, first_height] {
            let rule = usual_rule();
            assert_eq!(
                rule.leaves_out_of_size(height, None),
                rule.leaves_out(height)
            );
        }
        assert!(!usual_rule().leaves_out_of_size(100_000, Some(1)));
    }

    /// The first blocks of a long chain are small too: they say nothing of the last ones.
    #[test]
    fn neutral_the_small_blocks_of_the_start_are_not_taken_for_the_last_ones() {
        let too_far = USUAL_TARGET.tip_height - MOST_BLOCKS_JUDGED - 1;
        assert!(!USUAL_TARGET.may_hold(too_far, 1));
        assert!(USUAL_TARGET.may_hold(too_far + 1, 1));
    }

    #[test]
    fn breaking_a_few_blocks_are_no_measure() {
        let mut sizes = MeasuredSizes::default();
        for _ in 1..LEAST_BLOCKS_MEASURED {
            sizes.note(1_000);
        }
        assert_eq!(sizes.mean(), None);
        sizes.note(1_000);
        // Rounded down at each block.
        assert!(
            sizes
                .mean()
                .is_some_and(|mean| (750..=1_000).contains(&mean)),
            "{sizes:?}"
        );
    }
}
