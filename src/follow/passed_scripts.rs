//! The last blocks connected whose scripts this node ran, and the rules under which they passed. When one of them leaves the
//! chain, its transactions go to the script cache with those rules: the block that takes its place holds most of them, and
//! only runs the scripts of the others.
//!
//! Scripts say the same of a transaction in whatever block it is, as long as the rules are the same: the coins it spends are
//! named by the hash of the transaction that made them, amounts and scripts included.

use std::collections::VecDeque;

use bitcoin2050_primitives::BlockHash;
use bitcoin2050_script::ScriptFlags;

use crate::mempool::script_cache::BlockScripts;

/// The most blocks remembered. No branch of the main network was ever that long before it was left.
const MOST_BLOCKS: usize = 100;

/// The blocks whose scripts were run, the last one last.
#[derive(Debug, Default)]
pub(super) struct PassedScripts {
    blocks: VecDeque<(BlockHash, ScriptFlags)>,
}

impl PassedScripts {
    /// Every script of the block `block_hash`, just connected, passed under `rules`.
    pub(super) fn note(&mut self, block_hash: BlockHash, rules: ScriptFlags) {
        if self.blocks.len() >= MOST_BLOCKS {
            self.blocks.pop_front();
        }
        self.blocks.push_back((block_hash, rules));
    }

    /// The block `block_hash` leaves the chain: what is known of its scripts. The last block connected is the first to leave.
    pub(super) fn take(&mut self, block_hash: &BlockHash) -> BlockScripts {
        let is_the_block = |(known, _): &(BlockHash, ScriptFlags)| known == block_hash;
        let Some(place) = self.blocks.iter().rposition(is_the_block) else {
            return BlockScripts::Unknown;
        };
        match self.blocks.remove(place) {
            Some((_, rules)) => BlockScripts::PassedUnder(rules),
            None => BlockScripts::Unknown,
        }
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::Hash256;

    use super::*;

    fn hash(number: usize) -> BlockHash {
        let mut bytes = [0; 32];
        bytes[..8].copy_from_slice(&number.to_le_bytes());
        BlockHash::from_hash(Hash256::from_bytes(bytes))
    }

    #[test]
    fn passing_a_block_that_leaves_says_under_which_rules_its_scripts_passed() {
        let mut passed = PassedScripts::default();
        passed.note(hash(1), ScriptFlags::NONE);
        passed.note(hash(2), ScriptFlags::POST_TAPROOT);

        let last = passed.take(&hash(2));
        let first = passed.take(&hash(1));

        assert_eq!(last, BlockScripts::PassedUnder(ScriptFlags::POST_TAPROOT));
        assert_eq!(first, BlockScripts::PassedUnder(ScriptFlags::NONE));
    }

    #[test]
    fn breaking_nothing_is_said_of_a_block_whose_scripts_were_not_run() {
        let mut passed = PassedScripts::default();
        passed.note(hash(1), ScriptFlags::POST_TAPROOT);

        assert_eq!(passed.take(&hash(2)), BlockScripts::Unknown);
    }

    #[test]
    fn neutral_asking_of_one_block_changes_nothing_of_the_others() {
        let mut passed = PassedScripts::default();
        for number in 0..5 {
            passed.note(hash(number), ScriptFlags::POST_TAPROOT);
        }

        passed.take(&hash(2));
        passed.take(&hash(9));

        let left: Vec<BlockHash> = passed.blocks.iter().map(|(known, _)| *known).collect();
        assert_eq!(left, [hash(0), hash(1), hash(3), hash(4)]);
    }

    #[test]
    fn inverse_a_block_that_left_is_known_no_more_until_it_is_connected_again() {
        let mut passed = PassedScripts::default();
        let known = BlockScripts::PassedUnder(ScriptFlags::POST_TAPROOT);
        passed.note(hash(1), ScriptFlags::POST_TAPROOT);

        assert_eq!(passed.take(&hash(1)), known);
        assert_eq!(passed.take(&hash(1)), BlockScripts::Unknown);
        passed.note(hash(1), ScriptFlags::POST_TAPROOT);
        assert_eq!(passed.take(&hash(1)), known);
    }

    #[test]
    fn derived_past_the_bound_the_oldest_blocks_are_forgotten() {
        let mut passed = PassedScripts::default();
        for number in 0..MOST_BLOCKS + 3 {
            passed.note(hash(number), ScriptFlags::POST_TAPROOT);
        }

        assert_eq!(passed.blocks.len(), MOST_BLOCKS);
        assert_eq!(passed.take(&hash(2)), BlockScripts::Unknown);
        assert_ne!(passed.take(&hash(3)), BlockScripts::Unknown);
    }
}
