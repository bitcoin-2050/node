//! The blocks that left the active chain and are still served.

use std::collections::{HashSet, VecDeque};

use bitcoin2050_primitives::{BlockHash, BlockHeader};

use super::TARGET_BLOCK_SPACING_SECONDS;
use crate::chain_work::ChainWork;
use crate::storage::block_index::BlockPosition;

/// Thirty days.
const STALE_AGE_LIMIT_SECONDS: u64 = 30 * 24 * 60 * 60;
/// The blocks remembered: thirty days of them, one every ten minutes, the longest branch that the rule below has served whole. A peer that
/// follows a branch asks for all of it, and the node may leave that branch meanwhile. Past it, the oldest is forgotten, on a chain
/// reorganised for ever.
const MAX_STALE_BLOCKS: usize = 30 * 24 * 6;

/// A block that was on the active chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct StaleBlock {
    pub(super) header: BlockHeader,
    pub(super) block_hash: BlockHash,
    pub(super) height: u32,
    /// The work of its chain up to it.
    pub(super) chain_work: ChainWork,
    pub(super) position: BlockPosition,
}

/// The tip a stale block's age is judged against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct TipToJudgeBy {
    pub(super) header: BlockHeader,
    pub(super) chain_work: ChainWork,
}

impl StaleBlock {
    /// The rule: less than thirty days behind `tip`, by its header's time and by the work done
    /// since, counted in blocks of the tip's.
    fn is_recent(&self, tip: TipToJudgeBy) -> bool {
        let age_seconds = u64::from(tip.header.time.saturating_sub(self.header.time));
        let work_since = tip.chain_work.as_u128().abs_diff(self.chain_work.as_u128());
        let work_of_a_block = ChainWork::of_bits(tip.header.bits).as_u128().max(1);
        let blocks_since = work_since / work_of_a_block;
        let blocks_allowed = u128::from(STALE_AGE_LIMIT_SECONDS / TARGET_BLOCK_SPACING_SECONDS);
        age_seconds < STALE_AGE_LIMIT_SECONDS && blocks_since < blocks_allowed
    }
}

/// The blocks that left the active chain, the last to leave last.
#[derive(Debug, Default)]
pub(super) struct StaleBlocks {
    blocks: VecDeque<StaleBlock>,
    /// Their hashes: each block that joins the chain is looked for among them, and is almost never there.
    hashes: HashSet<BlockHash>,
}

impl StaleBlocks {
    /// `block` left the active chain.
    pub(super) fn add(&mut self, block: StaleBlock) {
        self.forget(&block.block_hash);
        if self.blocks.len() >= MAX_STALE_BLOCKS
            && let Some(oldest) = self.blocks.pop_front()
        {
            self.hashes.remove(&oldest.block_hash);
        }
        self.hashes.insert(block.block_hash);
        self.blocks.push_back(block);
    }

    /// `block_hash` came back to the active chain.
    pub(super) fn forget(&mut self, block_hash: &BlockHash) {
        if self.hashes.remove(block_hash) {
            self.blocks.retain(|block| block.block_hash != *block_hash);
        }
    }

    /// The blocks stored where `is_gone` says can no longer be read.
    pub(super) fn forget_stored_where(&mut self, is_gone: impl Fn(&StaleBlock) -> bool) {
        let hashes = &mut self.hashes;
        self.blocks.retain(|block| {
            let is_kept = !is_gone(block);
            if !is_kept {
                hashes.remove(&block.block_hash);
            }
            is_kept
        });
    }

    /// The stale block `block_hash`, when it is recent enough at `tip` to be served.
    pub(super) fn served(&self, block_hash: &BlockHash, tip: TipToJudgeBy) -> Option<StaleBlock> {
        if !self.hashes.contains(block_hash) {
            return None;
        }
        let block = self
            .blocks
            .iter()
            .find(|block| block.block_hash == *block_hash)?;
        block.is_recent(tip).then_some(*block)
    }

    pub(super) fn heap_bytes(&self) -> usize {
        let blocks_bytes = self
            .blocks
            .capacity()
            .saturating_mul(size_of::<StaleBlock>());
        let hashes_bytes = self
            .hashes
            .capacity()
            .saturating_mul(size_of::<BlockHash>());
        blocks_bytes.saturating_add(hashes_bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::{MAX_STALE_BLOCKS, STALE_AGE_LIMIT_SECONDS, StaleBlock, StaleBlocks, TipToJudgeBy};
    use crate::chain_work::ChainWork;
    use crate::storage::block_index::BlockPosition;
    use crate::test_blocks::genesis_header;
    use bitcoin2050_primitives::BlockHeader;

    const TIP_WORK: u128 = 1_000_000;
    /// Thirty days of blocks, one every ten minutes.
    const BLOCKS_IN_THE_LIMIT: u128 = 4_320;

    fn header(nonce: u32) -> BlockHeader {
        BlockHeader {
            nonce,
            ..genesis_header()
        }
    }

    fn work_of_a_block() -> u128 {
        ChainWork::of_bits(genesis_header().bits).as_u128()
    }

    fn stale(nonce: u32, blocks_behind: u128) -> StaleBlock {
        let header = header(nonce);
        StaleBlock {
            header,
            block_hash: header.block_hash(),
            height: nonce,
            chain_work: ChainWork::from_u128(TIP_WORK - blocks_behind * work_of_a_block()),
            position: BlockPosition {
                file_number: nonce,
                data_offset_bytes: 8,
            },
        }
    }

    fn tip_later_by(seconds: u64) -> TipToJudgeBy {
        let mut header = header(0);
        header.time += u32::try_from(seconds).unwrap();
        TipToJudgeBy {
            header,
            chain_work: ChainWork::from_u128(TIP_WORK),
        }
    }

    #[test]
    fn passing_a_block_that_just_left_the_chain_is_served() {
        let mut blocks = StaleBlocks::default();
        blocks.add(stale(1, 1));

        let served = blocks.served(&stale(1, 1).block_hash, tip_later_by(600));

        assert_eq!(served, Some(stale(1, 1)));
    }

    /// Thirty days by its time, or by the work done since: either is too old.
    #[test]
    fn breaking_a_block_a_month_old_is_kept_to_ourselves() {
        let mut blocks = StaleBlocks::default();
        blocks.add(stale(1, 1));
        blocks.add(stale(2, BLOCKS_IN_THE_LIMIT));
        blocks.add(stale(3, BLOCKS_IN_THE_LIMIT - 1));
        let last_second = STALE_AGE_LIMIT_SECONDS - 1;
        let is_served = |number: u32, tip: TipToJudgeBy| {
            blocks.served(&header(number).block_hash(), tip).is_some()
        };

        assert!(is_served(1, tip_later_by(last_second)));
        assert!(!is_served(1, tip_later_by(STALE_AGE_LIMIT_SECONDS)));
        assert!(!is_served(2, tip_later_by(600)));
        assert!(is_served(3, tip_later_by(600)));
    }

    #[test]
    fn neutral_a_block_never_seen_is_not_served() {
        let blocks = StaleBlocks::default();

        assert_eq!(
            blocks.served(&header(9).block_hash(), tip_later_by(0)),
            None
        );
    }

    /// The hashes looked at first are those of the blocks held, whatever made one leave.
    #[test]
    fn derived_the_hashes_are_those_of_the_blocks_held() {
        let mut blocks = StaleBlocks::default();
        let block_count = u32::try_from(MAX_STALE_BLOCKS).unwrap() + 3;
        for number in 0..block_count {
            blocks.add(stale(number, 1));
        }
        blocks.add(stale(10, 1));
        blocks.forget(&header(11).block_hash());
        blocks.forget_stored_where(|block| block.height % 2 == 0);

        assert!(!blocks.blocks.is_empty());
        assert_eq!(blocks.hashes.len(), blocks.blocks.len());
        for block in &blocks.blocks {
            assert!(blocks.hashes.contains(&block.block_hash));
        }
    }

    #[test]
    fn inverse_a_block_back_on_the_chain_is_stale_no_more() {
        let mut blocks = StaleBlocks::default();
        blocks.add(stale(1, 1));

        blocks.forget(&stale(1, 1).block_hash);

        assert_eq!(
            blocks.served(&stale(1, 1).block_hash, tip_later_by(0)),
            None
        );
    }

    /// A long branch leaves from its last block down to its first: the last is served as the first is.
    #[test]
    fn derived_a_branch_as_long_as_the_limit_is_served_whole() {
        let mut blocks = StaleBlocks::default();
        let length = u32::try_from(BLOCKS_IN_THE_LIMIT).unwrap() - 1;
        for blocks_behind in 1..=length {
            blocks.add(stale(blocks_behind, u128::from(blocks_behind)));
        }

        for number in [1, length / 2, length] {
            let block_hash = header(number).block_hash();
            assert!(blocks.served(&block_hash, tip_later_by(600)).is_some());
        }
    }

    #[test]
    fn derived_the_blocks_remembered_are_bounded_the_oldest_forgotten() {
        let mut blocks = StaleBlocks::default();
        for number in 0..=u32::try_from(MAX_STALE_BLOCKS).unwrap() {
            blocks.add(stale(number, 1));
        }

        assert_eq!(blocks.blocks.len(), MAX_STALE_BLOCKS);
        assert_eq!(
            blocks.served(&stale(0, 1).block_hash, tip_later_by(0)),
            None
        );
    }
}
