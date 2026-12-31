//! The refused chain of most work: the node warns when it is far ahead of its own, which a faulty
//! disk or other rules than its peers' would explain.

use std::collections::HashMap;

use bitcoin2050_p2p::header_chain::HeaderChain;
use bitcoin2050_primitives::BlockHash;

use crate::chain_work::{ChainWork, work_between};
use crate::storage::block_index::{BlockIndex, BlockValidity};

/// How far ahead a refused chain must be for a warning, in blocks as hard as the tip.
const WARNED_LEAD_BLOCKS: u128 = 6;

/// The block refused whose chain has the most work, among those refused and not taken back.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct BestRefused {
    block: Option<(BlockHash, ChainWork)>,
}

impl BestRefused {
    /// The block `block_hash`, whose chain has `chain_work`, is refused.
    pub(crate) fn note(&mut self, block_hash: BlockHash, chain_work: ChainWork) {
        let is_best = self
            .block
            .is_none_or(|(_, best_work)| chain_work > best_work);
        if is_best {
            self.block = Some((block_hash, chain_work));
        }
    }

    /// Nothing is held any more against `block_hashes`.
    pub(crate) fn forget(&mut self, block_hashes: &[BlockHash]) {
        let is_among_them = self
            .block
            .is_some_and(|(best_hash, _)| block_hashes.contains(&best_hash));
        if is_among_them {
            self.block = None;
        }
    }

    /// Whether the refused chain is more than [`WARNED_LEAD_BLOCKS`] ahead of a tip whose chain has
    /// `tip_work`, the block of the tip itself `tip_block_work`.
    pub(crate) fn is_far_ahead_of(&self, tip_work: ChainWork, tip_block_work: ChainWork) -> bool {
        let lead = tip_block_work.as_u128().saturating_mul(WARNED_LEAD_BLOCKS);
        let warned_from = tip_work.saturating_add(ChainWork::from_u128(lead));
        self.block
            .is_some_and(|(_, refused_work)| refused_work > warned_from)
    }
}

/// A block that the index knows beside the chain.
struct BranchBlock {
    chain_work: ChainWork,
    is_refused: bool,
}

/// Whether a chain refused before this start, as `index` remembers it, is far ahead of the block of `chain` at `tip_height`: a
/// node says it from its first answer, before it follows its chain.
pub(crate) fn is_refused_chain_ahead(
    index: &BlockIndex,
    chain: &HeaderChain,
    tip_height: u32,
) -> bool {
    let beside = index.entries_of_shared_heights(tip_height);
    let has_a_refusal = beside
        .iter()
        .any(|entry| entry.validity == BlockValidity::Failed);
    let Some(tip) = chain.header_at(tip_height).filter(|_| has_a_refusal) else {
        return false;
    };
    let tip_work = work_between(chain, 0, tip_height);
    let mut branches: HashMap<BlockHash, BranchBlock> = HashMap::new();
    let mut best_refused = BestRefused::default();
    for entry in beside {
        let block_hash = entry.block_hash();
        if chain.height_of(&block_hash).is_some() {
            continue;
        }
        let parent_hash = entry.header.previous_block_hash;
        let parent = branches.get(&parent_hash);
        let parent_work = parent.map(|known| known.chain_work).or_else(|| {
            let height = chain.height_of(&parent_hash)?;
            Some(work_up_to(chain, height, (tip_height, tip_work)))
        });
        // An index cut short by a crash may hold a block without its parent: nothing leads to it.
        let Some(parent_work) = parent_work else {
            continue;
        };
        let is_after_a_refused_one = parent.is_some_and(|known| known.is_refused);
        let known = BranchBlock {
            chain_work: parent_work.saturating_add(ChainWork::of_bits(entry.header.bits)),
            is_refused: is_after_a_refused_one || entry.validity == BlockValidity::Failed,
        };
        if known.is_refused {
            best_refused.note(block_hash, known.chain_work);
        }
        branches.insert(block_hash, known);
    }
    best_refused.is_far_ahead_of(tip_work, ChainWork::of_bits(tip.bits))
}

/// The work of `chain` up to `height`, counted from `known`, a height and the work up to it: most branches leave near the tip.
fn work_up_to(chain: &HeaderChain, height: u32, known: (u32, ChainWork)) -> ChainWork {
    let (known_height, known_work) = known;
    if height >= known_height {
        let above = work_between(chain, known_height.saturating_add(1), height);
        return known_work.saturating_add(above);
    }
    let below = work_between(chain, height.saturating_add(1), known_height);
    ChainWork::from_u128(known_work.as_u128().saturating_sub(below.as_u128()))
}

#[cfg(test)]
mod tests {
    use bitcoin2050_p2p::header_chain::HeaderChain;
    use bitcoin2050_p2p::network::Network;
    use bitcoin2050_primitives::{BlockHash, BlockHeader, Hash256, MerkleRoot};

    use super::{BestRefused, is_refused_chain_ahead};
    use crate::chain_work::ChainWork;
    use crate::storage::block_index::{BlockIndex, BlockValidity};
    use crate::test_blocks::mined_regtest_headers;

    const TIP_WORK: ChainWork = ChainWork::from_u128(100);
    const BLOCK_WORK: ChainWork = ChainWork::from_u128(2);

    fn block(number: u8) -> BlockHash {
        BlockHash::from_hash(Hash256::from_bytes([number; 32]))
    }

    fn refused_with(chain_work: u128) -> BestRefused {
        let mut refused = BestRefused::default();
        refused.note(block(1), ChainWork::from_u128(chain_work));
        refused
    }

    /// A regtest chain of ten blocks after the first, and an index that holds it.
    fn indexed_chain() -> (HeaderChain, BlockIndex) {
        let mut chain = HeaderChain::new(Network::Regtest);
        chain.append(&mined_regtest_headers(10, 1)).unwrap();
        let mut index = BlockIndex::default();
        for height in 0..=chain.tip_height() {
            index.add_header(height, *chain.header_at(height).unwrap());
        }
        (chain, index)
    }

    /// `count` blocks after the one of `chain` at `fork_height`; the hash of the first.
    fn add_branch(
        index: &mut BlockIndex,
        chain: &HeaderChain,
        fork_height: u32,
        count: u32,
    ) -> BlockHash {
        let fork = chain.header_at(fork_height).unwrap();
        let mut parent = fork.block_hash();
        let mut hashes = Vec::new();
        for height in (fork_height + 1..).take(count as usize) {
            let header = BlockHeader {
                version: 1,
                previous_block_hash: parent,
                merkle_root: MerkleRoot::from_hash(Hash256::ZERO),
                time: 0,
                bits: fork.bits,
                nonce: height,
            };
            index.add_header(height, header);
            parent = header.block_hash();
            hashes.push(parent);
        }
        hashes[0]
    }

    fn refuse(index: &mut BlockIndex, block_hash: &BlockHash) {
        index.update(block_hash, |status| status.validity = BlockValidity::Failed);
    }

    /// All that follows a refused block is refused with it, and counts from the block where its branch leaves the chain.
    #[test]
    fn passing_a_chain_refused_before_the_start_is_seen_ahead() {
        let (chain, mut index) = indexed_chain();
        let refused = add_branch(&mut index, &chain, 5, 12);
        refuse(&mut index, &refused);

        assert!(is_refused_chain_ahead(&index, &chain, chain.tip_height()));
    }

    #[test]
    fn breaking_a_chain_refused_before_the_start_and_six_blocks_ahead_is_not_said() {
        let (chain, mut index) = indexed_chain();
        let refused = add_branch(&mut index, &chain, 5, 11);
        refuse(&mut index, &refused);

        assert!(!is_refused_chain_ahead(&index, &chain, chain.tip_height()));
    }

    #[test]
    fn neutral_a_longer_chain_that_nobody_refused_is_not_said() {
        let (chain, mut index) = indexed_chain();
        add_branch(&mut index, &chain, 5, 12);

        assert!(!is_refused_chain_ahead(&index, &chain, chain.tip_height()));
    }

    /// The blocks validated stop below the last header: the refused chain is compared to them.
    #[test]
    fn derived_the_refused_chain_is_compared_to_the_last_block_validated() {
        let (chain, mut index) = indexed_chain();
        let refused = add_branch(&mut index, &chain, 8, 5);
        refuse(&mut index, &refused);

        assert!(!is_refused_chain_ahead(&index, &chain, 7));
        assert!(is_refused_chain_ahead(&index, &chain, 6));
    }

    #[test]
    fn passing_a_refused_chain_seven_blocks_ahead_is_warned_of() {
        assert!(refused_with(114).is_far_ahead_of(TIP_WORK, BLOCK_WORK));
    }

    #[test]
    fn breaking_six_blocks_ahead_are_not_enough() {
        assert!(!refused_with(112).is_far_ahead_of(TIP_WORK, BLOCK_WORK));
    }

    #[test]
    fn neutral_without_a_refused_block_there_is_nothing_to_say() {
        assert!(!BestRefused::default().is_far_ahead_of(TIP_WORK, BLOCK_WORK));
    }

    #[test]
    fn inverse_a_block_taken_back_is_warned_of_no_more() {
        let mut refused = refused_with(114);
        refused.forget(&[block(2)]);
        assert!(refused.is_far_ahead_of(TIP_WORK, BLOCK_WORK));
        refused.forget(&[block(3), block(1)]);
        assert!(!refused.is_far_ahead_of(TIP_WORK, BLOCK_WORK));
    }

    #[test]
    fn derived_the_most_work_is_kept_whatever_the_order() {
        let mut refused = refused_with(114);
        refused.note(block(2), ChainWork::from_u128(90));
        assert_eq!(refused, refused_with(114));
    }
}
