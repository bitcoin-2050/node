//! The blocks that broke a rule: those of an earlier start, that the files tell of, and the names of those judged since.
//!
//! Their bytes are not kept: once the operator takes back what is held against one, by itself or with a
//! block before it, the node cannot judge it again at once, as a node that has the bytes does. It waits
//! for them, and whoever gives a block built on it meanwhile is told of the verdict it had.

use std::collections::{HashMap, HashSet, VecDeque};

use bitcoin2050_primitives::BlockHash;

use crate::header_tree::TreeHeader;

/// Each of them cost its miner a block: far more than a node ever sees.
const MOST_NAMES_KEPT: usize = 1_000;

/// The blocks known to be false.
#[derive(Debug, Default)]
pub(super) struct FalseBlocks {
    /// Those that failed in an earlier start, or follow one that did, off the active chain: shown until a
    /// peer gives them again ([`super::remembered_branches`]).
    before_this_start: HashMap<BlockHash, TreeHeader>,
    /// Those that failed since.
    names: HashSet<BlockHash>,
    /// `names`, the oldest first.
    in_order: VecDeque<BlockHash>,
    /// Those that the operator took back, until the best chain is active again.
    taken_back: Vec<BlockHash>,
}

impl FalseBlocks {
    /// `block_hash` broke a rule when it was connected. The oldest name goes for it when there are too
    /// many.
    pub(super) fn note(&mut self, block_hash: BlockHash) {
        if !self.names.insert(block_hash) {
            return;
        }
        self.in_order.push_back(block_hash);
        if self.in_order.len() > MOST_NAMES_KEPT
            && let Some(oldest) = self.in_order.pop_front()
        {
            self.names.remove(&oldest);
        }
    }

    pub(super) fn note_before_this_start(&mut self, block_hash: BlockHash, entry: TreeHeader) {
        self.before_this_start.insert(block_hash, entry);
    }

    pub(super) fn before_this_start(&self, block_hash: &BlockHash) -> Option<&TreeHeader> {
        self.before_this_start.get(block_hash)
    }

    pub(super) fn failed_before_this_start(
        &self,
    ) -> impl Iterator<Item = (&BlockHash, &TreeHeader)> {
        self.before_this_start.iter()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.before_this_start.is_empty() && self.names.is_empty()
    }

    pub(super) fn contains(&self, block_hash: &BlockHash) -> bool {
        self.before_this_start.contains_key(block_hash) || self.names.contains(block_hash)
    }

    /// The operator holds nothing any more against `block_hash`. Of an earlier start, the files do not say
    /// which rule it broke, and it is a block like another.
    pub(super) fn note_taken_back(&mut self, block_hash: &BlockHash) {
        self.before_this_start.remove(block_hash);
        if self.names.contains(block_hash) {
            self.taken_back.push(*block_hash);
        }
    }

    /// The best chain is active again: of the blocks taken back, those that do not go before its tip, as
    /// `is_before_the_tip` says, were not to be connected, and nothing is known against them any more.
    pub(super) fn settle(&mut self, is_before_the_tip: impl Fn(&BlockHash) -> bool) {
        for block_hash in std::mem::take(&mut self.taken_back) {
            if !is_before_the_tip(&block_hash) {
                self.forget(&block_hash);
            }
        }
    }

    /// Nothing is known against `block_hash` any more.
    pub(super) fn forget(&mut self, block_hash: &BlockHash) {
        self.before_this_start.remove(block_hash);
        if self.names.remove(block_hash) {
            self.in_order.retain(|name| name != block_hash);
        }
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{BlockHash, Hash256};

    use super::{FalseBlocks, MOST_NAMES_KEPT};

    fn block(number: usize) -> BlockHash {
        let mut bytes = [0; 32];
        bytes[..8].copy_from_slice(&number.to_le_bytes());
        BlockHash::from_hash(Hash256::from_bytes(bytes))
    }

    #[test]
    fn passing_a_block_taken_back_that_goes_before_the_tip_is_still_known() {
        let mut false_blocks = FalseBlocks::default();
        false_blocks.note(block(1));
        false_blocks.note_taken_back(&block(1));

        false_blocks.settle(|_| true);

        assert!(false_blocks.contains(&block(1)));
    }

    #[test]
    fn neutral_a_block_taken_back_behind_the_tip_is_forgotten() {
        let mut false_blocks = FalseBlocks::default();
        false_blocks.note(block(1));
        false_blocks.note(block(2));
        false_blocks.note_taken_back(&block(1));

        false_blocks.settle(|_| false);

        assert!(!false_blocks.contains(&block(1)));
        assert!(false_blocks.contains(&block(2)), "nobody took it back");
    }

    #[test]
    fn derived_the_oldest_names_go_first_once_there_are_too_many() {
        let mut false_blocks = FalseBlocks::default();
        for number in 0..=MOST_NAMES_KEPT {
            false_blocks.note(block(number));
        }

        assert!(!false_blocks.contains(&block(0)));
        assert!(false_blocks.contains(&block(1)));
        assert_eq!(false_blocks.in_order.len(), MOST_NAMES_KEPT);
    }
}
