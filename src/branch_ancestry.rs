//! The ancestry the header rules read for a header whose parent is off the active chain, or on it.

use std::cell::RefCell;
use std::collections::VecDeque;

use bitcoin2050_consensus::{AncestorHeader, BlockHeight, HeaderAncestry};
use bitcoin2050_primitives::{BlockHash, BlockHeader};

use crate::active_chain::ActiveChain;
use crate::header_tree::{HeaderTree, TreeHeader};

/// The headers up to a known block, by height.
pub struct BranchAncestry<'chain> {
    active: &'chain ActiveChain,
    tree: &'chain HeaderTree,
    last_height: u32,
    walk: RefCell<BranchWalk>,
}

/// The most headers of a walk kept for the next header: a period between two difficulties, the longest way that the rules go back.
const MOST_HEADERS_KEPT: usize = 2_016;

/// How far back a branch was read. The headers of a message follow one another, and the rules read the same ones before each:
/// the walk of one goes on with the next ([`BranchWalk::go_on_with`]). What leads to a block never changes: nor does a walk,
/// whatever joins or leaves the active chain.
#[derive(Debug)]
pub struct BranchWalk {
    /// The block that the walk went back from.
    last_block: BlockHash,
    /// The headers read off the active chain, the last of the branch first.
    headers: VecDeque<BlockHeader>,
    /// The block before them.
    next: BlockHash,
}

impl BranchWalk {
    /// The walk back from `last_block`, nothing read yet.
    #[must_use]
    pub fn from(last_block: BlockHash) -> BranchWalk {
        BranchWalk {
            last_block,
            headers: VecDeque::new(),
            next: last_block,
        }
    }

    /// The block that the walk goes back from.
    #[must_use]
    pub fn last_block(&self) -> BlockHash {
        self.last_block
    }

    /// The walk goes back from the block `block_hash` of `header`, whose parent it went back from.
    pub fn go_on_with(&mut self, block_hash: BlockHash, header: BlockHeader) {
        debug_assert_eq!(header.previous_block_hash, self.last_block);
        self.last_block = block_hash;
        self.headers.push_front(header);
        self.headers.truncate(MOST_HEADERS_KEPT);
        if let Some(first_read) = self.headers.back() {
            self.next = first_read.previous_block_hash;
        }
    }
}

impl<'chain> BranchAncestry<'chain> {
    /// The ancestry whose last header is the one of `last_block`, itself included; `None` when
    /// neither the active chain nor the tree holds it.
    #[must_use]
    pub fn ending_at(
        last_block: BlockHash,
        active: &'chain ActiveChain,
        tree: &'chain HeaderTree,
    ) -> Option<BranchAncestry<'chain>> {
        BranchAncestry::along(BranchWalk::from(last_block), active, tree)
    }

    /// The same, of the block that `walk` goes back from, what it read already kept.
    #[must_use]
    pub fn along(
        walk: BranchWalk,
        active: &'chain ActiveChain,
        tree: &'chain HeaderTree,
    ) -> Option<BranchAncestry<'chain>> {
        let last_block = walk.last_block;
        let in_tree = tree.get(&last_block).map(|entry| entry.height);
        let last_height = in_tree.or_else(|| active.height_of(&last_block))?;
        Some(BranchAncestry {
            active,
            tree,
            last_height,
            walk: RefCell::new(walk),
        })
    }

    /// The walk, with all that was read.
    #[must_use]
    pub fn into_walk(self) -> BranchWalk {
        self.walk.into_inner()
    }

    /// The height of the last header: the parent of the next one.
    #[must_use]
    pub fn last_height(&self) -> u32 {
        self.last_height
    }

    /// The header at `height` along the branch; `None` above its last header.
    #[must_use]
    pub fn header_at_height(&self, height: u32) -> Option<BlockHeader> {
        let depth = usize::try_from(self.last_height.checked_sub(height)?).ok()?;
        let mut walk = self.walk.borrow_mut();
        while walk.headers.len() <= depth {
            // The tree first: the active chain hashes a header to answer.
            let Some(TreeHeader { header, .. }) = self.tree.get(&walk.next).copied() else {
                self.active.height_of(&walk.next)?;
                return self.active.header_at(height).copied();
            };
            walk.next = header.previous_block_hash;
            walk.headers.push_back(header);
        }
        walk.headers.get(depth).copied()
    }
}

impl HeaderAncestry for BranchAncestry<'_> {
    fn header_at(&self, height: BlockHeight) -> Option<AncestorHeader> {
        let header = self.header_at_height(height.value())?;
        Some(AncestorHeader::from_header(&header))
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{BlockHash, BlockHeader, Hash256, MerkleRoot};

    use super::{BranchAncestry, BranchWalk, MOST_HEADERS_KEPT};
    use crate::active_chain::ActiveChain;
    use crate::chain_work::ChainWork;
    use crate::header_tree::{HeaderTree, TreeHeader, TreeStatus};

    /// The blocks of the active chain, heights 0 to 3, and those of the branch after it.
    const ACTIVE_COUNT: u32 = 4;
    const BRANCH_COUNT: u32 = 20;
    const REGTEST_BITS: u32 = 0x207f_ffff;

    /// A header chain whose first blocks are active and whose others are in the tree.
    struct ForkedChain {
        headers: Vec<BlockHeader>,
        active: ActiveChain,
        tree: HeaderTree,
    }

    impl ForkedChain {
        fn new() -> ForkedChain {
            let mut chain = ForkedChain {
                headers: Vec::new(),
                active: ActiveChain::default(),
                tree: HeaderTree::default(),
            };
            let mut chain_work = ChainWork::ZERO;
            for height in 0..ACTIVE_COUNT + BRANCH_COUNT {
                let header = chain.next_header(height);
                chain_work = chain_work.saturating_add(ChainWork::of_bits(header.bits));
                chain.headers.push(header);
                if height < ACTIVE_COUNT {
                    chain.active.push(header);
                    continue;
                }
                let entry = TreeHeader {
                    header,
                    height,
                    chain_work,
                    status: TreeStatus::Valid,
                    announced_by: None,
                };
                chain.tree.insert(entry).unwrap();
            }
            chain
        }

        /// The header after the last one, its height in its nonce, without proof of work: neither
        /// the active chain nor the tree checks it, the header rules do before.
        fn next_header(&self, height: u32) -> BlockHeader {
            let genesis_parent = BlockHash::from_hash(Hash256::ZERO);
            BlockHeader {
                version: 0x2000_0000,
                previous_block_hash: self
                    .headers
                    .last()
                    .map_or(genesis_parent, BlockHeader::block_hash),
                merkle_root: MerkleRoot::from_hash(Hash256::ZERO),
                time: 1_296_688_602,
                bits: REGTEST_BITS,
                nonce: height,
            }
        }

        fn ancestry_of(&self, height: u32) -> BranchAncestry<'_> {
            let last_block = self.headers[usize::try_from(height).unwrap()].block_hash();
            BranchAncestry::ending_at(last_block, &self.active, &self.tree).unwrap()
        }
    }

    fn heights_read(ancestry: &BranchAncestry<'_>, heights: &[u32]) -> Vec<Option<u32>> {
        let mut found = Vec::new();
        for height in heights {
            found.push(
                ancestry
                    .header_at_height(*height)
                    .map(|header| header.nonce),
            );
        }
        found
    }

    /// The walk of a header goes on with the next one: it reads the same headers as a new walk, those read before from what it
    /// kept, even once the tree has lost them to the active chain.
    #[test]
    fn neutral_a_walk_that_goes_on_reads_what_a_new_one_does() {
        let mut chain = ForkedChain::new();
        let hash_at = |headers: &[BlockHeader], height: usize| headers[height].block_hash();
        let ancestry = chain.ancestry_of(10);
        heights_read(&ancestry, &[10, 6]);
        let mut walk = ancestry.into_walk();
        for height in 11..=12_usize {
            walk.go_on_with(hash_at(&chain.headers, height), chain.headers[height]);
        }
        chain.active.push(chain.headers[4]);
        chain.tree.remove(&hash_at(&chain.headers, 4));

        let gone_on = BranchAncestry::along(walk, &chain.active, &chain.tree).unwrap();

        assert_eq!(gone_on.last_height(), 12);
        let heights = [12, 11, 10, 6, 5, 4, 3, 0, 13];
        assert_eq!(
            heights_read(&gone_on, &heights),
            heights_read(&chain.ancestry_of(12), &heights)
        );
    }

    /// A walk that goes on without end keeps as many headers as the rules read, and reads the others again.
    #[test]
    fn derived_a_walk_that_goes_on_for_long_keeps_one_period() {
        let chain = ForkedChain::new();
        let mut walk = BranchWalk::from(BlockHash::from_hash(Hash256::ZERO));
        let mut last = chain.headers[0];
        walk.go_on_with(last.block_hash(), last);
        for nonce in 1..5_000 {
            last = BlockHeader {
                previous_block_hash: last.block_hash(),
                nonce,
                ..last
            };
            walk.go_on_with(last.block_hash(), last);
        }

        assert_eq!(walk.headers.len(), MOST_HEADERS_KEPT);
        let first_kept = walk.headers.back().unwrap();
        assert_eq!(walk.next, first_kept.previous_block_hash);
        assert_eq!(walk.last_block(), last.block_hash());
    }

    #[test]
    fn passing_a_branch_ancestry_reads_the_branch_then_the_active_chain() {
        let chain = ForkedChain::new();
        let ancestry = chain.ancestry_of(10);

        assert_eq!(ancestry.last_height(), 10);
        assert_eq!(
            heights_read(&ancestry, &[10, 7, 4, 3, 0]),
            [Some(10), Some(7), Some(4), Some(3), Some(0)]
        );
    }

    #[test]
    fn breaking_a_height_above_the_last_header_or_an_unknown_block_has_no_ancestor() {
        let chain = ForkedChain::new();
        let unknown = chain.next_header(ACTIVE_COUNT + BRANCH_COUNT).block_hash();

        assert_eq!(chain.ancestry_of(10).header_at_height(11), None);
        assert!(BranchAncestry::ending_at(unknown, &chain.active, &chain.tree).is_none());
    }

    #[test]
    fn neutral_the_order_of_the_questions_does_not_change_the_answers() {
        let chain = ForkedChain::new();
        let from_the_genesis_block = chain.ancestry_of(20);
        let from_the_last_header = chain.ancestry_of(20);

        let mut upwards = heights_read(&from_the_genesis_block, &[0, 3, 4, 12, 20]);
        upwards.reverse();

        assert_eq!(
            upwards,
            heights_read(&from_the_last_header, &[20, 12, 4, 3, 0])
        );
    }

    /// The parent may be on the active chain, under its tip: the branch forks there.
    #[test]
    fn inverse_an_ancestry_that_ends_on_the_active_chain_reads_no_branch() {
        let chain = ForkedChain::new();
        let ancestry = chain.ancestry_of(2);

        assert_eq!(
            heights_read(&ancestry, &[3, 2, 0]),
            [None, Some(2), Some(0)]
        );
        assert_eq!(ancestry.walk.borrow().headers, []);
    }

    /// What the median time past asks for, eleven headers, reads eleven of the branch, whatever its
    /// length; asking again reads none.
    #[test]
    fn derived_a_branch_is_read_only_as_far_as_asked() {
        let chain = ForkedChain::new();
        let ancestry = chain.ancestry_of(ACTIVE_COUNT + BRANCH_COUNT - 1);

        for _ in 0..2 {
            for depth in 0..11 {
                let height = ancestry.last_height() - depth;
                assert!(ancestry.header_at_height(height).is_some());
            }
            assert_eq!(ancestry.walk.borrow().headers.len(), 11);
        }
    }
}
