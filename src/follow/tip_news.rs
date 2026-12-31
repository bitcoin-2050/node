//! What the peers are told when the chain moves: a tip better than the one they know, or the one where the chain stops,
//! with every block that leads to it. On the way to another branch, the tips between the two are not told: each is
//! worse than the one left.

use bitcoin2050_primitives::{BlockHash, Hash256};

use crate::chain_work::ChainWork;
use crate::tip_announcement::NewBlock;

/// The tip that the peers know, and the blocks connected since.
#[derive(Debug)]
pub(super) struct TipNews {
    told_tip: BlockHash,
    told_work: ChainWork,
    untold: Vec<NewBlock>,
}

impl Default for TipNews {
    fn default() -> TipNews {
        TipNews {
            told_tip: BlockHash::from_hash(Hash256::ZERO),
            told_work: ChainWork::ZERO,
            untold: Vec::new(),
        }
    }
}

impl TipNews {
    /// The chain may move from here, the tip `tip_hash` of work `tip_work`.
    pub(super) fn start_from(&mut self, tip_hash: BlockHash, tip_work: ChainWork) {
        self.told_tip = tip_hash;
        self.told_work = tip_work;
        self.untold.clear();
    }

    /// The chain went back to `fork_height`: the blocks above have left it.
    pub(super) fn go_back_to(&mut self, fork_height: u32) {
        self.untold.retain(|block| block.height <= fork_height);
    }

    /// `block` is the tip, of work `tip_work`: the blocks to tell now, none while the tip is no better than the one that
    /// the peers know.
    pub(super) fn take_with(&mut self, block: NewBlock, tip_work: ChainWork) -> Vec<NewBlock> {
        self.untold.push(block);
        if !self.tells_a_tip_of(tip_work) {
            return Vec::new();
        }
        self.told_tip = block.header.block_hash();
        self.told_work = tip_work;
        std::mem::take(&mut self.untold)
    }

    /// Whether a tip of work `tip_work` would be told as soon as it is connected: what telling it needs is made then alone.
    pub(super) fn tells_a_tip_of(&self, tip_work: ChainWork) -> bool {
        tip_work > self.told_work
    }

    /// Whether the peers know the tip.
    pub(super) const fn is_all_told(&self) -> bool {
        self.untold.is_empty()
    }

    /// The chain goes no further: the blocks to tell, though the tip is no better than the one that the peers know. The
    /// operator preferred it, or the branch turned out false after it. None when the chain is back where it was.
    pub(super) fn take_rest(&mut self) -> Vec<NewBlock> {
        let rest = std::mem::take(&mut self.untold);
        let tip = rest.last().map(|block| block.header.block_hash());
        if tip == Some(self.told_tip) {
            return Vec::new();
        }
        rest
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{BlockHeader, MerkleRoot};

    use super::*;

    fn block(height: u32) -> NewBlock {
        let header = BlockHeader {
            version: 0x2000_0000,
            previous_block_hash: BlockHash::from_hash(Hash256::ZERO),
            merkle_root: MerkleRoot::from_hash(Hash256::ZERO),
            time: 1_296_688_602,
            bits: 0x207f_ffff,
            nonce: height,
        };
        NewBlock { height, header }
    }

    fn work(amount: u128) -> ChainWork {
        ChainWork::from_u128(amount)
    }

    fn hash_of(height: u32) -> BlockHash {
        block(height).header.block_hash()
    }

    fn heights(blocks: &[NewBlock]) -> Vec<u32> {
        blocks.iter().map(|block| block.height).collect()
    }

    #[test]
    fn passing_each_block_after_the_tip_is_told_at_once() {
        let mut news = TipNews::default();
        news.start_from(hash_of(100), work(100));
        assert_eq!(heights(&news.take_with(block(101), work(102))), [101]);
        assert_eq!(heights(&news.take_with(block(102), work(104))), [102]);
    }

    #[test]
    fn breaking_a_tip_no_better_than_the_one_left_is_not_told() {
        let mut news = TipNews::default();
        news.start_from(hash_of(100), work(100));
        assert_eq!(heights(&news.take_with(block(99), work(98))), [0; 0]);
        assert_eq!(heights(&news.take_with(block(100), work(100))), [0; 0]);
    }

    #[test]
    fn derived_the_better_tip_is_told_with_all_that_leads_to_it() {
        let mut news = TipNews::default();
        news.start_from(hash_of(100), work(100));
        news.take_with(block(99), work(98));
        news.take_with(block(100), work(100));
        assert_eq!(
            heights(&news.take_with(block(101), work(102))),
            [99, 100, 101]
        );
        assert_eq!(heights(&news.take_with(block(102), work(104))), [102]);
    }

    /// What is known of a tip before it is connected is what is done once it is.
    #[test]
    fn derived_a_tip_is_known_to_be_told_before_it_is_connected() {
        let mut news = TipNews::default();
        news.start_from(hash_of(100), work(100));
        for (height, tip_work) in [(99, 98), (100, 100), (101, 102), (102, 104)] {
            let is_foreseen = news.tells_a_tip_of(work(tip_work));

            let told = news.take_with(block(height), work(tip_work));

            assert_eq!(!told.is_empty(), is_foreseen, "{height}");
        }
    }

    #[test]
    fn neutral_a_branch_given_up_leaves_nothing_to_tell() {
        let mut news = TipNews::default();
        news.start_from(hash_of(100), work(100));
        news.take_with(block(99), work(98));
        news.go_back_to(98);
        assert_eq!(heights(&news.take_rest()), [0; 0]);
    }

    #[test]
    fn inverse_the_way_back_to_the_tip_left_is_not_told() {
        let mut news = TipNews::default();
        news.start_from(hash_of(100), work(100));
        news.take_with(block(199), work(98));
        news.go_back_to(98);
        news.take_with(block(99), work(98));
        news.take_with(block(100), work(100));
        assert_eq!(heights(&news.take_rest()), [0; 0]);
    }

    #[test]
    fn passing_the_tip_where_the_chain_stops_is_told_with_all_that_leads_to_it() {
        let mut news = TipNews::default();
        news.start_from(hash_of(100), work(100));
        news.take_with(block(199), work(98));
        news.take_with(block(200), work(100));
        assert_eq!(heights(&news.take_rest()), [199, 200]);
        assert_eq!(heights(&news.take_rest()), [0; 0]);
    }

    #[test]
    fn derived_what_two_branches_share_is_told_with_the_second() {
        let mut news = TipNews::default();
        news.start_from(hash_of(100), work(100));
        news.take_with(block(99), work(98));
        news.take_with(block(100), work(100));
        news.go_back_to(99);
        assert_eq!(heights(&news.take_with(block(101), work(102))), [99, 101]);
    }
}
