//! The blocks a wallet remembers behind the last one it processed: the block locator, which its
//! wallet writes with each last block.

use bitcoin2050_primitives::BlockHash;

use super::LastBlock;

/// The blocks right behind the last one that are all kept.
const DENSE_DEPTH: i32 = 10;
/// Past [`DENSE_DEPTH`], a block is kept when its height is a multiple of a power of two that grows
/// with its depth: this many blocks a doubling, about.
const BLOCKS_PER_DOUBLING: i32 = 5;
/// The deepest block kept: no chain of proof of work was ever reorganised past it. The trail then
/// holds some fifty blocks.
const DEEPEST: i32 = 8_192;

/// The blocks remembered.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct BlockTrail {
    /// Those whose height is known, the lowest first, the last block included.
    placed: Vec<LastBlock>,
    /// Those read from the store, the last block first, until [`BlockTrail::place`].
    unplaced: Vec<BlockHash>,
}

impl BlockTrail {
    /// The trail read from a stored locator.
    pub(super) fn from_locator(hashes: Vec<BlockHash>) -> BlockTrail {
        BlockTrail {
            placed: Vec::new(),
            unplaced: hashes,
        }
    }

    /// The last block is now `block`: what stood at its height or above left the chain.
    pub(super) fn move_to(&mut self, block: LastBlock) {
        self.placed.retain(|kept| kept.height < block.height);
        self.placed.push(block);
        let last_height = block.height;
        self.placed
            .retain(|kept| is_kept(kept.height, last_height.saturating_sub(kept.height)));
    }

    /// Gives the blocks read from the store their heights; those off the active chain are
    /// forgotten, the wallet scanning again from the last one on it.
    pub(super) fn place(&mut self, active_height_of: &dyn Fn(&BlockHash) -> Option<i32>) {
        self.placed
            .retain(|kept| active_height_of(&kept.block_hash) == Some(kept.height));
        for block_hash in std::mem::take(&mut self.unplaced) {
            if let Some(height) = active_height_of(&block_hash) {
                self.placed.push(LastBlock { block_hash, height });
            }
        }
        self.placed.sort_unstable_by_key(|kept| kept.height);
        self.placed.dedup_by_key(|kept| kept.height);
    }

    /// The highest block remembered, once placed on the active chain.
    pub(super) fn last_placed(&self) -> Option<LastBlock> {
        self.placed.last().copied()
    }

    #[cfg(test)]
    fn highest_placed(&self) -> Option<i32> {
        self.last_placed().map(|kept| kept.height)
    }

    /// The locator to write, `last_block` first.
    pub(super) fn locator(&self, last_block: BlockHash) -> Vec<BlockHash> {
        let mut hashes = vec![last_block];
        let behind = self.placed.iter().rev().map(|kept| kept.block_hash);
        for block_hash in behind.chain(self.unplaced.iter().copied()) {
            if !hashes.contains(&block_hash) {
                hashes.push(block_hash);
            }
        }
        hashes
    }
}

/// Whether the block at `height`, `depth` blocks behind the last one, stays in the trail.
fn is_kept(height: i32, depth: i32) -> bool {
    if depth < DENSE_DEPTH {
        return true;
    }
    if depth > DEEPEST {
        return false;
    }
    let steps = u32::try_from(depth / BLOCKS_PER_DOUBLING).unwrap_or(1);
    let spacing = i32::try_from(steps.next_power_of_two()).unwrap_or(i32::MAX);
    height % spacing == 0
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{BlockHash, Hash256};

    use super::{BlockTrail, DEEPEST, DENSE_DEPTH};
    use crate::chain::ChainName;
    use crate::genesis::genesis_block;
    use crate::wallet::model::test_support::{loaded_again, test_wallet};
    use crate::wallet::model::{LastBlock, Wallet};
    use crate::wallet::storage::records::{decode_locator, prefix, record_key};

    fn hash_at(height: i32) -> BlockHash {
        let mut bytes = [0; 32];
        bytes[..4].copy_from_slice(&height.to_le_bytes());
        BlockHash::from_hash(Hash256::from_bytes(bytes))
    }

    fn block_at(height: i32) -> LastBlock {
        LastBlock {
            block_hash: hash_at(height),
            height,
        }
    }

    fn trail_to(last_height: i32) -> BlockTrail {
        let mut trail = BlockTrail::default();
        for height in 0..=last_height {
            trail.move_to(block_at(height));
        }
        trail
    }

    #[test]
    fn passing_the_last_blocks_are_all_remembered_the_last_one_first() {
        let locator = trail_to(100).locator(hash_at(100));

        let expected: Vec<BlockHash> = (91..=100).rev().map(hash_at).collect();
        assert_eq!(locator[..expected.len()], expected);
    }

    /// The last three blocks left the chain: the wallet goes on from the fourth.
    #[test]
    fn breaking_blocks_off_the_chain_leave_the_highest_one_still_on_it() {
        let mut trail = BlockTrail::from_locator(trail_to(100).locator(hash_at(100)));

        trail.place(&|block_hash| (0..=97).find(|height| hash_at(*height) == *block_hash));

        assert_eq!(trail.highest_placed(), Some(97));
    }

    #[test]
    fn neutral_a_locator_not_placed_yet_is_written_as_it_was_read() {
        let stored = trail_to(500).locator(hash_at(500));

        let trail = BlockTrail::from_locator(stored.clone());

        assert_eq!(trail.locator(hash_at(500)), stored);
    }

    #[test]
    fn inverse_a_last_block_that_goes_back_forgets_those_above_it() {
        let mut trail = trail_to(100);

        trail.move_to(block_at(95));

        assert_eq!(trail.highest_placed(), Some(95));
        assert!(!trail.locator(hash_at(95)).contains(&hash_at(96)));
    }

    /// The trail stays short however long the chain, and never leaves a gap wider than the depth it
    /// stands at.
    #[test]
    fn derived_the_trail_stays_short_and_its_gaps_grow_with_the_depth() {
        let trail = trail_to(20_000);

        assert!(trail.placed.len() < 80, "{} blocks", trail.placed.len());
        for pair in trail.placed.windows(2) {
            let depth = 20_000 - pair[0].height;
            let gap = pair[1].height - pair[0].height;
            assert!(gap <= depth.max(DENSE_DEPTH), "{gap} at depth {depth}");
        }
        assert!(20_000 - trail.placed[0].height <= DEEPEST);
    }

    /// The blocks written with `wallet`, its last one first.
    fn written_with(wallet: &Wallet) -> Vec<[u8; 32]> {
        let key = record_key(prefix::BEST_BLOCK_NO_MERKLE, &[]);
        decode_locator(&wallet.records()[&key]).unwrap()
    }

    fn first_block_of_regtest() -> [u8; 32] {
        let first_block = genesis_block(ChainName::Regtest).header.block_hash();
        *first_block.as_hash().as_bytes()
    }

    /// The program of another node tells by the last of them whether the wallet is of its chain.
    #[test]
    fn derived_the_blocks_written_with_a_wallet_end_at_the_first_of_its_chain() {
        let mut wallet = test_wallet();
        for height in 1..=40 {
            wallet.set_last_block(Some(block_at(height))).unwrap();
        }

        let written = written_with(&wallet);

        assert_eq!(written[0], *hash_at(40).as_hash().as_bytes());
        assert_eq!(*written.last().unwrap(), first_block_of_regtest());
        assert_eq!(written_with(&loaded_again(&wallet)), written);
    }

    /// A wallet that stands at the first block has it once.
    #[test]
    fn neutral_a_wallet_at_the_first_block_writes_it_alone() {
        let mut wallet = test_wallet();
        let first_block = LastBlock {
            block_hash: genesis_block(ChainName::Regtest).header.block_hash(),
            height: 0,
        };

        wallet.set_last_block(Some(first_block)).unwrap();

        assert_eq!(written_with(&wallet), [first_block_of_regtest()]);
    }
}
