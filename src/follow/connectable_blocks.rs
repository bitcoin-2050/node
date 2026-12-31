//! The blocks off the active chain that the node could connect at once: every block from the fork
//! to them is at hand.

use std::cmp::Reverse;
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};

use bitcoin2050_primitives::BlockHash;

use super::block_arrivals::BlockArrivals;
use crate::active_chain::ActiveChain;
use crate::chain_work::ChainWork;
use crate::header_tree::HeaderTree;

/// When a block came to hand.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Arrival {
    /// It was just received: it comes after every other.
    Now,
    /// The node had it already: found in its files, or disconnected.
    Before,
}

/// A block's place among the candidates, the best the greatest: the most work, then the first
/// there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Rank {
    chain_work: ChainWork,
    there_since: Reverse<i64>,
    block_hash: BlockHash,
}

/// Why a candidate cannot be connected after all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BranchFault {
    /// A block of its branch is invalid.
    Invalid,
    /// The bytes of a block of its branch are gone: its file was pruned.
    BytesGone,
    /// It leaves the chain under the snapshot that this one stands on, before the history there is validated.
    UnderTheSnapshot,
}

/// The blocks at hand off the active chain, those of a whole branch in order.
#[derive(Debug, Default)]
pub(super) struct ConnectableBlocks {
    /// The blocks whose branch is whole.
    ranks: HashMap<BlockHash, Rank>,
    by_rank: BTreeSet<Rank>,
    /// The blocks at hand after one that is not, by that parent, the first come first.
    waiting_on: HashMap<BlockHash, Vec<BlockHash>>,
    /// The same blocks, to find one.
    waiting: HashSet<BlockHash>,
    /// The first block of each branch given up for [`BranchFault::UnderTheSnapshot`].
    under_the_snapshot: Vec<BlockHash>,
    arrivals: BlockArrivals,
}

impl ConnectableBlocks {
    /// The bytes of `block_hash`, a header of `tree`, are at hand. Its branch and those of the
    /// blocks that waited for it are whole once its parent's is; it waits otherwise.
    pub(super) fn note_at_hand(
        &mut self,
        block_hash: BlockHash,
        arrival: Arrival,
        tree: &HeaderTree,
        active: &ActiveChain,
    ) {
        if self.ranks.contains_key(&block_hash) || self.waiting.contains(&block_hash) {
            return;
        }
        let Some(entry) = tree.get(&block_hash) else {
            return;
        };
        let parent_hash = entry.header.previous_block_hash;
        let is_parent_whole =
            active.height_of(&parent_hash).is_some() || self.ranks.contains_key(&parent_hash);
        if !is_parent_whole {
            self.wait_for(parent_hash, block_hash);
            return;
        }
        if arrival == Arrival::Now {
            self.arrivals.note(block_hash);
        }
        self.rank_with_those_waiting(block_hash, tree);
    }

    /// The files had `block_hash` when the node started, off the active chain: it comes after the
    /// blocks of that chain, and before those received since.
    pub(super) fn note_beside_the_chain(&mut self, block_hash: BlockHash) {
        self.arrivals.note(block_hash);
    }

    /// Ranks `block_hash`, whose branch is whole, then each block that waited for it, the nearest
    /// first: each takes its place in the order of arrival then.
    fn rank_with_those_waiting(&mut self, block_hash: BlockHash, tree: &HeaderTree) {
        let mut now_whole = VecDeque::from([block_hash]);
        while let Some(whole_hash) = now_whole.pop_front() {
            let Some(entry) = tree.get(&whole_hash) else {
                continue;
            };
            let rank = Rank {
                chain_work: entry.chain_work,
                there_since: Reverse(self.arrivals.place_of(&whole_hash)),
                block_hash: whole_hash,
            };
            self.ranks.insert(whole_hash, rank);
            self.by_rank.insert(rank);
            for next_hash in self.waiting_on.remove(&whole_hash).unwrap_or_default() {
                self.waiting.remove(&next_hash);
                self.arrivals.note(next_hash);
                now_whole.push_back(next_hash);
            }
        }
    }

    fn wait_for(&mut self, parent_hash: BlockHash, block_hash: BlockHash) {
        if !self.waiting.insert(block_hash) {
            return;
        }
        self.waiting_on
            .entry(parent_hash)
            .or_default()
            .push(block_hash);
    }

    /// Whether `block_hash` is at hand, and waits for a block before it that is not.
    pub(super) fn is_waiting(&self, block_hash: &BlockHash) -> bool {
        self.waiting.contains(block_hash)
    }

    /// The best block whose branch is whole, if it beats the tip of `active`: more work, or as much
    /// and there before it, which happens once a block after the tip was found invalid.
    pub(super) fn best_rival_of(&self, active: &ActiveChain) -> Option<BlockHash> {
        let best = self.by_rank.last()?;
        let beats_tip = self.is_before_the_tip(&best.block_hash, best.chain_work, active);
        beats_tip.then_some(best.block_hash)
    }

    /// Whether `block_hash`, the end of a branch of `chain_work`, goes before the tip of `active`: more
    /// work, or as much and there before it.
    pub(super) fn is_before_the_tip(
        &self,
        block_hash: &BlockHash,
        chain_work: ChainWork,
        active: &ActiveChain,
    ) -> bool {
        active.tip().is_some_and(|tip| {
            let there_since = |candidate| Reverse(self.arrivals.place_of(candidate));
            (chain_work, there_since(block_hash)) > (tip.chain_work, there_since(&tip.block_hash))
        })
    }

    /// Whether every block from the fork to `block_hash`, off the active chain, is at hand.
    pub(super) fn is_whole(&self, block_hash: &BlockHash) -> bool {
        self.ranks.contains_key(block_hash)
    }

    /// Treats `block_hash` as the first there of the blocks of as much work.
    pub(super) fn prefer(&mut self, block_hash: BlockHash) {
        self.arrivals.put_first(block_hash);
        let Some(mut rank) = self.ranks.get(&block_hash).copied() else {
            return;
        };
        self.remove_rank(&block_hash);
        rank.there_since = Reverse(self.arrivals.place_of(&block_hash));
        self.ranks.insert(block_hash, rank);
        self.by_rank.insert(rank);
    }

    /// `block_hash` joined the active chain: it is no candidate any more, and what follows it still
    /// is.
    pub(super) fn note_connected(&mut self, block_hash: &BlockHash) {
        self.remove_rank(block_hash);
    }

    /// The first block of `from_fault_on`, the end of a branch thought whole, has `fault`: none of
    /// them is a candidate. Those after bytes gone wait for them to come back.
    pub(super) fn give_up(&mut self, from_fault_on: &[BlockHash], fault: BranchFault) {
        for block_hash in from_fault_on {
            self.remove_rank(block_hash);
        }
        if fault == BranchFault::Invalid {
            return;
        }
        if fault == BranchFault::UnderTheSnapshot {
            self.under_the_snapshot.extend(from_fault_on.first());
        }
        let parents = from_fault_on.iter();
        for (parent_hash, block_hash) in parents.zip(from_fault_on.iter().skip(1)) {
            self.wait_for(*parent_hash, *block_hash);
        }
    }

    pub(super) fn leaves_some_under_the_snapshot(&self) -> bool {
        !self.under_the_snapshot.is_empty()
    }

    /// Whether `block_hash` is the first block of a branch given up for [`BranchFault::UnderTheSnapshot`].
    pub(super) fn is_left_under_the_snapshot(&self, block_hash: &BlockHash) -> bool {
        self.under_the_snapshot.contains(block_hash)
    }

    /// The history under the snapshot is validated: the branches given up for want of it are candidates again.
    pub(super) fn take_up_those_under_the_snapshot(
        &mut self,
        tree: &HeaderTree,
        active: &ActiveChain,
    ) {
        for first_block in std::mem::take(&mut self.under_the_snapshot) {
            self.note_at_hand(first_block, Arrival::Before, tree, active);
        }
    }

    fn remove_rank(&mut self, block_hash: &BlockHash) {
        if let Some(rank) = self.ranks.remove(block_hash) {
            self.by_rank.remove(&rank);
        }
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{BlockHash, BlockHeader, Hash256, MerkleRoot};

    use super::{Arrival, BranchFault, ConnectableBlocks};
    use crate::active_chain::ActiveChain;
    use crate::chain_work::ChainWork;
    use crate::header_tree::{HeaderTree, TreeHeader, TreeStatus};

    const REGTEST_BITS: u32 = 0x207f_ffff;

    /// An active chain of three blocks, a tree, and the blocks at hand beside it.
    struct Chains {
        active: ActiveChain,
        tree: HeaderTree,
        connectable: ConnectableBlocks,
    }

    fn header_on(parent: BlockHash, nonce: u32) -> BlockHeader {
        BlockHeader {
            version: 0x2000_0000,
            previous_block_hash: parent,
            merkle_root: MerkleRoot::from_hash(Hash256::ZERO),
            time: 1_296_688_602,
            bits: REGTEST_BITS,
            nonce,
        }
    }

    impl Chains {
        fn new() -> Chains {
            let mut active = ActiveChain::default();
            let mut parent = BlockHash::from_hash(Hash256::ZERO);
            for nonce in 0..3 {
                let header = header_on(parent, nonce);
                parent = header.block_hash();
                active.push(header);
            }
            Chains {
                active,
                tree: HeaderTree::new(),
                connectable: ConnectableBlocks::default(),
            }
        }

        fn active_hash(&self, height: u32) -> BlockHash {
            self.active.hash_at(height).unwrap()
        }

        /// The headers of `block_count` blocks after the active block at `fork_height`, told apart
        /// from other branches by `nonce`.
        fn add_branch(&mut self, fork_height: u32, block_count: u32, nonce: u32) -> Vec<BlockHash> {
            let mut parent = self.active_hash(fork_height);
            let mut chain_work = self.active.block_at(fork_height).unwrap().chain_work;
            let mut hashes = Vec::new();
            for height in fork_height + 1..=fork_height + block_count {
                let header = header_on(parent, nonce);
                parent = header.block_hash();
                chain_work = chain_work.saturating_add(ChainWork::of_bits(REGTEST_BITS));
                let entry = TreeHeader {
                    header,
                    height,
                    chain_work,
                    status: TreeStatus::Valid,
                    announced_by: None,
                };
                self.tree.insert(entry).unwrap();
                hashes.push(parent);
            }
            hashes
        }

        fn receive(&mut self, block_hashes: &[BlockHash]) {
            for block_hash in block_hashes {
                self.connectable
                    .note_at_hand(*block_hash, Arrival::Now, &self.tree, &self.active);
            }
        }

        fn best(&self) -> Option<BlockHash> {
            self.connectable.best_rival_of(&self.active)
        }
    }

    #[test]
    fn passing_a_branch_of_more_work_is_the_best_once_whole() {
        let mut chains = Chains::new();
        let branch = chains.add_branch(1, 2, 100);

        chains.receive(&branch[..1]);
        let with_as_much_work = chains.best();
        chains.receive(&branch[1..]);

        assert_eq!(with_as_much_work, None, "the tip was there before");
        assert_eq!(chains.best(), Some(branch[1]));
    }

    /// Blocks whose first is withheld are no candidates, however many: nothing is walked back for
    /// them. The missing block makes them all candidates at once.
    #[test]
    fn breaking_blocks_after_one_withheld_are_no_candidates() {
        let mut chains = Chains::new();
        let branch = chains.add_branch(2, 200, 100);

        chains.receive(&branch[1..]);
        let ranked_while_withheld = chains.connectable.by_rank.len();
        let best_while_withheld = chains.best();
        chains.receive(&branch[..1]);

        assert_eq!(ranked_while_withheld, 0);
        assert_eq!(best_while_withheld, None);
        assert_eq!(chains.best(), branch.last().copied());
        assert!(chains.connectable.waiting.is_empty());
        assert!(chains.connectable.waiting_on.is_empty());
    }

    #[test]
    fn neutral_a_block_noted_twice_is_kept_once() {
        let mut chains = Chains::new();
        let branch = chains.add_branch(2, 3, 100);

        chains.receive(&[branch[1], branch[1], branch[2], branch[0], branch[0]]);

        assert_eq!(chains.connectable.by_rank.len(), 3);
        assert_eq!(chains.connectable.ranks.len(), 3);
        assert_eq!(chains.best(), Some(branch[2]));
    }

    /// A branch connected, then disconnected, is a candidate again, at the place it had.
    #[test]
    fn inverse_a_block_disconnected_is_a_candidate_again() {
        let mut chains = Chains::new();
        let branch = chains.add_branch(2, 1, 100);
        chains.receive(&branch);
        let entry = *chains.tree.get(&branch[0]).unwrap();

        chains.active.push(entry.header);
        chains.tree.remove(&branch[0]);
        chains.connectable.note_connected(&branch[0]);
        let once_connected = chains.best();
        chains.active.pop_tip().unwrap();
        chains.tree.insert(entry).unwrap();
        chains
            .connectable
            .note_at_hand(branch[0], Arrival::Before, &chains.tree, &chains.active);

        assert_eq!(once_connected, None);
        assert_eq!(chains.best(), Some(branch[0]));
    }

    /// Of two branches of as much work, the first whole is the best, whichever block of theirs came
    /// first.
    #[test]
    fn derived_the_first_whole_of_two_equal_branches_is_the_best() {
        let mut chains = Chains::new();
        let first_begun = chains.add_branch(1, 2, 100);
        let first_whole = chains.add_branch(1, 2, 200);

        chains.receive(&[
            first_begun[1],
            first_whole[0],
            first_whole[1],
            first_begun[0],
        ]);

        assert_eq!(chains.best(), Some(first_whole[1]));
    }

    /// Of two chains of as much work, the operator's choice wins, until the next choice.
    #[test]
    fn passing_the_block_preferred_beats_a_tip_of_as_much_work() {
        let mut chains = Chains::new();
        let branch = chains.add_branch(1, 1, 100);
        chains.receive(&branch);
        assert_eq!(chains.best(), None);

        chains.connectable.prefer(branch[0]);
        assert_eq!(chains.best(), Some(branch[0]));

        chains.connectable.prefer(chains.active_hash(2));
        assert_eq!(chains.best(), None);
    }

    #[test]
    fn breaking_a_branch_found_invalid_gives_way_to_the_next() {
        let mut chains = Chains::new();
        let longest = chains.add_branch(1, 4, 100);
        let next = chains.add_branch(1, 3, 200);
        chains.receive(&longest);
        chains.receive(&next);

        chains
            .connectable
            .give_up(&longest[1..], BranchFault::Invalid);

        assert_eq!(chains.best(), Some(next[2]));
    }

    /// Blocks whose parent's bytes were pruned wait for them, and are candidates again when they
    /// come back: two branches that share that parent as well.
    #[test]
    fn inverse_bytes_that_come_back_make_the_branch_whole_again() {
        let mut chains = Chains::new();
        let branch = chains.add_branch(1, 4, 100);
        chains.receive(&branch);

        chains
            .connectable
            .give_up(&branch[1..], BranchFault::BytesGone);
        chains
            .connectable
            .give_up(&branch[1..], BranchFault::BytesGone);
        let once_gone = chains.best();
        chains.receive(&branch[1..2]);

        assert_eq!(once_gone, None);
        assert_eq!(chains.best(), Some(branch[3]));
        assert!(chains.connectable.waiting_on.is_empty());
    }
}
