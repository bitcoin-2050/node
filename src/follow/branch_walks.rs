//! The branches whose blocks the node asks for, kept from one walk to the next. Going back from
//! the end of a branch to the active chain takes as long as the branch is, and a branch that left
//! far back is thousands of blocks long: the walk rests after each time ([`super::pacing`]), and
//! the blocks would be asked for a handful at a time. Between two walks the node goes on asking
//! along the branches of the last one, as long as nothing changed but the blocks that came and
//! those that joined the chain.

use std::collections::HashMap;
use std::time::Duration;

use bitcoin2050_primitives::{BlockHash, BlockHeader};

use super::pacing::Pacing;
use crate::active_chain::ActiveChain;
use crate::clock::Instant;
use crate::header_tree::HeaderTree;
use crate::sync::BLOCK_DOWNLOAD_WINDOW;

/// How far past the first block that is missing the node asks between two walks: the window of
/// the first download. The next walk looks at the whole branch.
const BLOCKS_LOOKED_AT_BETWEEN_WALKS: usize = BLOCK_DOWNLOAD_WINDOW.get();

/// The most looks of a small walk: one or two tenths of a millisecond. That of an ordinary node at the tip, with a hundred peers and a block
/// or two that they announce, is one.
const MOST_LOOKS_OF_A_SMALL_WALK: usize = 1_000;

/// How long the branches of a walk are kept at most while nothing changes.
const TIME_BETWEEN_WALKS_OF_THE_SAME: Duration = Duration::from_secs(1);

/// What the branches were walked on. The same tree and the same tip give the same branches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ChainMoment {
    /// How many times the tree of headers had changed ([`HeaderTree::change_count`]).
    pub(super) tree_change: u64,
    pub(super) tip: Option<BlockHash>,
}

/// How far along a branch the node looks for blocks to ask for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Reach {
    /// To its end: at each walk.
    Whole,
    /// A window past the first block that is missing: between two walks.
    Window,
}

/// Whether a branch ends at the header of most work.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BranchStanding {
    MostWork,
    /// The best block of a peer, or the last one it announced.
    OfAPeer,
}

/// One branch, as it was walked: the blocks that no branch walked before it has, from the active chain or from such a branch on.
#[derive(Debug)]
pub(super) struct WalkedBranch {
    /// Its place among the branches of the walk.
    number: usize,
    standing: BranchStanding,
    /// The height of the first of its blocks.
    first_height: u32,
    /// The oldest first.
    blocks: Vec<BlockHash>,
    /// How many of its first blocks joined the active chain since the walk.
    connected_count: usize,
    /// Every block before this position was at hand when last looked at.
    first_missing: usize,
}

impl WalkedBranch {
    pub(super) fn leads_to_most_work(&self) -> bool {
        self.standing == BranchStanding::MostWork
    }

    /// The height of the block before the first of its blocks that is not on the active chain.
    pub(super) fn fork_height(&self) -> u32 {
        let connected_count = u32::try_from(self.connected_count).unwrap_or(u32::MAX);
        let before_the_first = self.first_height.saturating_sub(1);
        before_the_first.saturating_add(connected_count)
    }

    /// Moves past the blocks that came since the last look: `is_at_hand` tells of each whether its
    /// bytes are received or stored.
    fn pass_blocks_at_hand(&mut self, is_at_hand: impl Fn(&BlockHash) -> bool) {
        while let Some(block_hash) = self.blocks.get(self.first_missing) {
            if !is_at_hand(block_hash) {
                break;
            }
            self.first_missing = self.first_missing.saturating_add(1);
        }
    }

    /// The first block that was not at hand at the last look; `None` when they all were.
    pub(super) fn first_missing_block(&self) -> Option<BlockHash> {
        self.blocks.get(self.first_missing).copied()
    }

    /// The position after the last block looked at within `reach`.
    fn end_of(&self, reach: Reach) -> usize {
        let block_count = self.blocks.len();
        match reach {
            Reach::Whole => block_count,
            Reach::Window => self
                .first_missing
                .saturating_add(BLOCKS_LOOKED_AT_BETWEEN_WALKS)
                .min(block_count),
        }
    }

    /// Whether a look within `reach` goes to the end of the branch.
    pub(super) fn ends_within(&self, reach: Reach) -> bool {
        self.end_of(reach) == self.blocks.len()
    }

    /// The blocks from the first that is missing on, within `reach`, each with its position.
    pub(super) fn blocks_within(&self, reach: Reach) -> impl Iterator<Item = (usize, BlockHash)> {
        let looked_at_count = self.end_of(reach).saturating_sub(self.first_missing);
        let from_the_first = self.blocks.iter().copied().enumerate();
        from_the_first
            .skip(self.first_missing)
            .take(looked_at_count)
    }

    /// The block `block_hash` joined the active chain: it leaves the branch when it is its next one.
    fn note_connected(&mut self, block_hash: &BlockHash) {
        if self.blocks.get(self.connected_count) != Some(block_hash) {
            return;
        }
        self.connected_count = self.connected_count.saturating_add(1);
        self.first_missing = self.first_missing.max(self.connected_count);
    }
}

/// Where a block is among the branches of a walk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Place {
    branch_number: usize,
    position: usize,
}

/// The branches of the last walk, and what they were walked on. Peers that announce each a block of its own on one long branch
/// make as many branches: each block is held once, by the first branch that has it, so that all of them together hold no more
/// than the tree of headers.
#[derive(Debug, Default)]
pub(super) struct BranchWalks {
    /// `None` before the first walk.
    walked_on: Option<ChainMoment>,
    /// When.
    walked_at: Option<Instant>,
    branches: Vec<WalkedBranch>,
    places: HashMap<BlockHash, Place>,
}

impl BranchWalks {
    /// A walk at `moment`, no branch walked yet.
    pub(super) fn starting_at(moment: ChainMoment, now: Instant) -> Self {
        Self {
            walked_on: Some(moment),
            walked_at: Some(now),
            branches: Vec::new(),
            places: HashMap::new(),
        }
    }

    /// Walks back from `end` through `tree` to the first block that `active` or a branch walked before has, and keeps the blocks
    /// passed as a branch. A block that such a branch has makes none, nor does one that leads to neither.
    pub(super) fn walk_back_from(
        &mut self,
        end: BlockHash,
        standing: BranchStanding,
        tree: &HeaderTree,
        active: &ActiveChain,
    ) {
        let mut blocks = Vec::new();
        let mut first_height = 0;
        let mut next_hash = end;
        while !self.holds(&next_hash) {
            let Some(entry) = tree.get(&next_hash) else {
                break;
            };
            blocks.push(next_hash);
            first_height = entry.height;
            next_hash = entry.header.previous_block_hash;
        }
        let is_led_somewhere = self.holds(&next_hash) || active.height_of(&next_hash).is_some();
        if blocks.is_empty() || !is_led_somewhere {
            return;
        }
        blocks.reverse();
        let branch_number = self.branches.len();
        for (position, block_hash) in blocks.iter().enumerate() {
            let place = Place {
                branch_number,
                position,
            };
            self.places.insert(*block_hash, place);
        }
        self.branches.push(WalkedBranch {
            number: branch_number,
            standing,
            first_height,
            blocks,
            connected_count: 0,
            first_missing: 0,
        });
    }

    /// Whether a walk at `moment` would give the same branches.
    pub(super) fn are_current(&self, moment: ChainMoment) -> bool {
        self.walked_on == Some(moment)
    }

    /// Tells `pacing` that the walk, and the search along its branches for what `peer_count` peers may give, lasted from `started`
    /// to `ended`. A small one is told by what was looked at: on a busy computer it lasts as long as the other programs hold the
    /// processor, and a rest after it would let the block that a peer announces meanwhile wait unasked.
    pub(super) fn pace(
        &self,
        pacing: &mut Pacing,
        peer_count: usize,
        started: Instant,
        ended: Instant,
    ) {
        if self.is_small_for(peer_count) {
            pacing.note_small_done();
        } else {
            pacing.note_done(started, ended);
        }
    }

    fn is_small_for(&self, peer_count: usize) -> bool {
        let looks_at_peers = self.branches.len().saturating_mul(peer_count);
        let looks = self.places.len().saturating_add(looks_at_peers);
        looks <= MOST_LOOKS_OF_A_SMALL_WALK
    }

    /// Whether the branches need not be walked again at `now`, on `moment`, for the ends of `wanted_ends`: in a row of blocks, each
    /// one that joins the chain would have the whole branch gone back through. They are after a while, though nothing changed: the
    /// bytes of a block passed as at hand may be gone since, with its file.
    pub(super) fn may_be_kept(
        &self,
        moment: ChainMoment,
        wanted_ends: &[BlockHash],
        now: Instant,
    ) -> bool {
        let are_recent = self.walked_at.is_some_and(|walked_at| {
            now.saturating_duration_since(walked_at) < TIME_BETWEEN_WALKS_OF_THE_SAME
        });
        are_recent && self.are_current(moment) && wanted_ends.iter().all(|end| self.holds(end))
    }

    /// The branches, in the order they were walked.
    pub(super) fn branches(&self) -> impl Iterator<Item = &WalkedBranch> {
        self.branches.iter()
    }

    /// Whether `block_hash` is on a branch of the last walk: a block that the node expects.
    pub(super) fn holds(&self, block_hash: &BlockHash) -> bool {
        self.places.contains_key(block_hash)
    }

    /// Moves each branch past its blocks that came since the last look: `is_at_hand` tells of each whether its bytes are received
    /// or stored.
    pub(super) fn pass_blocks_at_hand(&mut self, is_at_hand: impl Fn(&BlockHash) -> bool) {
        for walked in &mut self.branches {
            walked.pass_blocks_at_hand(&is_at_hand);
        }
    }

    /// How many blocks of `walked`, from its first on, lead to `end`, itself included.
    pub(super) fn blocks_up_to(
        &self,
        end: &BlockHash,
        walked: &WalkedBranch,
        tree: &HeaderTree,
    ) -> usize {
        let position_of = |block_hash: &BlockHash| {
            let place = self.places.get(block_hash)?;
            (place.branch_number == walked.number).then_some(place.position)
        };
        let is_on_it = |block_hash: &BlockHash| position_of(block_hash).is_some();
        let last_shared = tree.first_met_from(end, walked.first_height, is_on_it);
        let position = last_shared.and_then(|block_hash| position_of(&block_hash));
        position.map_or(0, |position| position.saturating_add(1))
    }

    /// The block of `header` joined the active chain, and the tree of headers, which lost it, went
    /// from `tree_before` to `tree_after`. When nothing else changed since the walk, the branches
    /// are the same but for that block, and stay current.
    pub(super) fn note_connected(
        &mut self,
        header: &BlockHeader,
        tree_before: u64,
        tree_after: u64,
    ) {
        let before_the_block = ChainMoment {
            tree_change: tree_before,
            tip: Some(header.previous_block_hash),
        };
        if !self.are_current(before_the_block) {
            return;
        }
        let block_hash = header.block_hash();
        let place = self.places.get(&block_hash).copied();
        let its_branch = place.and_then(|place| self.branches.get_mut(place.branch_number));
        if let Some(walked) = its_branch {
            walked.note_connected(&block_hash);
        }
        self.walked_on = Some(ChainMoment {
            tree_change: tree_after,
            tip: Some(block_hash),
        });
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use bitcoin2050_primitives::{BlockHash, BlockHeader, Hash256, MerkleRoot};

    use super::{
        BLOCKS_LOOKED_AT_BETWEEN_WALKS, BranchStanding, BranchWalks, ChainMoment,
        MOST_LOOKS_OF_A_SMALL_WALK, Reach, TIME_BETWEEN_WALKS_OF_THE_SAME, WalkedBranch,
    };
    use crate::active_chain::ActiveChain;
    use crate::chain_work::ChainWork;
    use crate::clock::Instant;
    use crate::follow::pacing::Pacing;
    use crate::header_tree::{HeaderTree, TreeHeader, TreeStatus};

    const TREE_AT_THE_WALK: u64 = 7;

    fn header_on(parent_hash: BlockHash, nonce: u32) -> BlockHeader {
        BlockHeader {
            version: 1,
            previous_block_hash: parent_hash,
            merkle_root: MerkleRoot::from_hash(Hash256::ZERO),
            time: 1_296_688_602,
            bits: 0x207f_ffff,
            nonce,
        }
    }

    fn genesis() -> BlockHeader {
        header_on(BlockHash::from_hash(Hash256::ZERO), 0)
    }

    /// Puts `block_count` headers in a row after `parent` in `tree`, unlike those of another `variant`.
    fn tree_with_branch(
        tree: &mut HeaderTree,
        parent: BlockHeader,
        block_count: u32,
        variant: u32,
    ) -> Vec<BlockHeader> {
        let mut parent_hash = parent.block_hash();
        let parent_height = tree.get(&parent_hash).map_or(0, |entry| entry.height);
        let mut headers = Vec::new();
        for height in parent_height + 1..=parent_height + block_count {
            let header = header_on(parent_hash, variant.wrapping_mul(1_000_000) + height);
            parent_hash = header.block_hash();
            tree.insert_proven(TreeHeader {
                header,
                height,
                chain_work: ChainWork::from_u128(u128::from(height)),
                status: TreeStatus::Valid,
                announced_by: None,
            });
            headers.push(header);
        }
        headers
    }

    fn moment_on(tip: &BlockHeader, tree_change: u64) -> ChainMoment {
        ChainMoment {
            tree_change,
            tip: Some(tip.block_hash()),
        }
    }

    /// What the tests walk: a chain of the genesis block alone, and a tree with one branch after it.
    struct Walked {
        walks: BranchWalks,
        tree: HeaderTree,
        active: ActiveChain,
        headers: Vec<BlockHeader>,
    }

    /// The walk of one branch of `block_count` blocks after the genesis block, the tip.
    fn walked_branch(block_count: u32) -> Walked {
        let mut active = ActiveChain::default();
        active.push(genesis());
        let mut tree = HeaderTree::new();
        let headers = tree_with_branch(&mut tree, genesis(), block_count, 1);
        let end = headers.last().unwrap().block_hash();
        let moment = moment_on(&genesis(), TREE_AT_THE_WALK);
        let mut walks = BranchWalks::starting_at(moment, Instant::now());
        walks.walk_back_from(end, BranchStanding::MostWork, &tree, &active);
        Walked {
            walks,
            tree,
            active,
            headers,
        }
    }

    fn first_branch(walks: &BranchWalks) -> &WalkedBranch {
        walks.branches().next().unwrap()
    }

    fn positions_within(walked: &WalkedBranch, reach: Reach) -> Vec<usize> {
        let blocks = walked.blocks_within(reach);
        blocks.map(|(position, _)| position).collect()
    }

    #[test]
    fn passing_the_blocks_that_came_are_passed_and_the_next_ones_looked_at() {
        let Walked {
            mut walks, headers, ..
        } = walked_branch(5);
        let at_hand = [headers[0].block_hash(), headers[1].block_hash()];

        walks.pass_blocks_at_hand(|block_hash| at_hand.contains(block_hash));

        let walked = first_branch(&walks);
        assert_eq!(walked.first_missing_block(), Some(headers[2].block_hash()));
        assert_eq!(positions_within(walked, Reach::Window), [2, 3, 4]);
        assert!(walked.ends_within(Reach::Window));
    }

    #[test]
    fn passing_the_walks_stay_current_while_the_tree_and_the_tip_stay() {
        let Walked { walks, headers, .. } = walked_branch(3);

        assert!(walks.are_current(moment_on(&genesis(), TREE_AT_THE_WALK)));
        assert!(walks.holds(&headers[2].block_hash()));
    }

    /// A row of blocks joins the chain: the branch is gone back through once, for them all.
    #[test]
    fn passing_the_walks_are_kept_while_blocks_join_the_chain() {
        let Walked {
            mut walks, headers, ..
        } = walked_branch(20);
        let walked_at = walks.walked_at.unwrap();
        let end = [headers[19].block_hash()];

        for (tree_change, header) in (TREE_AT_THE_WALK..).zip(&headers) {
            walks.note_connected(header, tree_change, tree_change + 1);

            assert!(walks.may_be_kept(moment_on(header, tree_change + 1), &end, walked_at));
        }
    }

    /// A header, a block that a peer alone has, or a second gone by: they are walked again.
    #[test]
    fn breaking_what_may_change_the_branches_has_them_walked_again() {
        let Walked { walks, headers, .. } = walked_branch(3);
        let walked_at = walks.walked_at.unwrap();
        let moment = moment_on(&genesis(), TREE_AT_THE_WALK);
        let ends = [headers[2].block_hash(), headers[0].block_hash()];
        let elsewhere = [header_on(genesis().block_hash(), u32::MAX).block_hash()];
        let one_header_more = moment_on(&genesis(), TREE_AT_THE_WALK + 1);
        let a_second_later = walked_at + TIME_BETWEEN_WALKS_OF_THE_SAME;

        assert!(walks.may_be_kept(moment, &ends, walked_at));
        assert!(!walks.may_be_kept(one_header_more, &ends, walked_at));
        assert!(!walks.may_be_kept(moment, &elsewhere, walked_at));
        assert!(!walks.may_be_kept(moment, &ends, a_second_later));
        assert!(!BranchWalks::default().may_be_kept(moment, &[], walked_at));
    }

    #[test]
    fn breaking_a_tree_that_changed_makes_the_walks_stale() {
        let Walked { walks, .. } = walked_branch(3);

        assert!(!walks.are_current(moment_on(&genesis(), TREE_AT_THE_WALK + 1)));
    }

    #[test]
    fn breaking_another_tip_makes_the_walks_stale() {
        let Walked { walks, headers, .. } = walked_branch(3);

        assert!(!walks.are_current(moment_on(&headers[0], TREE_AT_THE_WALK)));
        assert!(!BranchWalks::default().are_current(moment_on(&genesis(), TREE_AT_THE_WALK)));
    }

    /// A block that joins the chain while the tree changed for another reason too: the branches
    /// may be others, and the node walks again.
    #[test]
    fn breaking_a_block_connected_after_another_change_leaves_the_walks_stale() {
        let Walked {
            mut walks, headers, ..
        } = walked_branch(3);

        walks.note_connected(&headers[0], TREE_AT_THE_WALK + 1, TREE_AT_THE_WALK + 2);

        assert!(!walks.are_current(moment_on(&headers[0], TREE_AT_THE_WALK + 2)));
    }

    /// The end of a branch that the tree does not hold back to the active chain.
    #[test]
    fn breaking_a_block_that_leads_nowhere_makes_no_branch() {
        let Walked {
            mut walks,
            mut tree,
            active,
            headers,
        } = walked_branch(3);
        let unknown = header_on(headers[2].block_hash(), u32::MAX);
        let orphans = tree_with_branch(&mut tree, unknown, 2, 3);

        for end in [unknown.block_hash(), orphans[1].block_hash()] {
            walks.walk_back_from(end, BranchStanding::OfAPeer, &tree, &active);
        }

        assert_eq!(walks.branches().count(), 1);
    }

    /// A block on the tip that is not of the branch: the branch leaves the chain where it did.
    #[test]
    fn neutral_a_block_connected_beside_a_branch_leaves_it_as_it_was() {
        let Walked { mut walks, .. } = walked_branch(3);
        let beside = header_on(genesis().block_hash(), u32::MAX);

        walks.note_connected(&beside, TREE_AT_THE_WALK, TREE_AT_THE_WALK);

        assert!(walks.are_current(moment_on(&beside, TREE_AT_THE_WALK)));
        let walked = first_branch(&walks);
        assert_eq!(walked.fork_height(), 0);
        assert_eq!(positions_within(walked, Reach::Whole), [0, 1, 2]);
    }

    #[test]
    fn inverse_a_block_that_joins_the_chain_leaves_its_branch_which_stays_current() {
        let Walked {
            mut walks, headers, ..
        } = walked_branch(3);

        walks.note_connected(&headers[0], TREE_AT_THE_WALK, TREE_AT_THE_WALK + 1);

        assert!(walks.are_current(moment_on(&headers[0], TREE_AT_THE_WALK + 1)));
        let walked = first_branch(&walks);
        assert_eq!(walked.fork_height(), 1);
        assert_eq!(positions_within(walked, Reach::Whole), [1, 2]);
    }

    /// Five milliseconds in the middle of a walk at the tip are those of another program: the block announced next is asked for at
    /// once. Those of a long walk are its own.
    #[test]
    fn breaking_a_walk_interrupted_at_the_tip_is_followed_by_no_rest() {
        let started = Instant::now();
        let ended = started + Duration::from_millis(5);
        let many_blocks = u32::try_from(MOST_LOOKS_OF_A_SMALL_WALK).unwrap();
        let mut after_the_tip = Pacing::default();
        let mut after_a_long_branch = Pacing::default();

        walked_branch(2)
            .walks
            .pace(&mut after_the_tip, 125, started, ended);
        walked_branch(many_blocks)
            .walks
            .pace(&mut after_a_long_branch, 125, started, ended);

        assert!(after_the_tip.is_due(ended));
        assert!(!after_a_long_branch.is_due(ended));
    }

    /// The walk of a node at the tip is small whatever its peers; that of a long branch is not, nor one with as many branches as
    /// peers when both are many.
    #[test]
    fn derived_a_walk_is_small_by_what_was_looked_at() {
        let at_the_tip = walked_branch(2).walks;
        assert!(at_the_tip.is_small_for(125));
        assert!(BranchWalks::default().is_small_for(1_000));

        let many_blocks = u32::try_from(MOST_LOOKS_OF_A_SMALL_WALK).unwrap();
        assert!(!walked_branch(many_blocks).walks.is_small_for(1));

        let Walked {
            mut walks,
            mut tree,
            active,
            ..
        } = walked_branch(1);
        for variant in 2..=100 {
            let own = tree_with_branch(&mut tree, genesis(), 1, variant);
            let end = own[0].block_hash();
            walks.walk_back_from(end, BranchStanding::OfAPeer, &tree, &active);
        }
        assert!(walks.is_small_for(5));
        assert!(!walks.is_small_for(100));
    }

    /// The tip goes back to the block before: nothing tells the walks, and they are stale.
    #[test]
    fn inverse_a_block_that_leaves_the_chain_again_makes_the_walks_stale() {
        let Walked {
            mut walks, headers, ..
        } = walked_branch(3);
        walks.note_connected(&headers[0], TREE_AT_THE_WALK, TREE_AT_THE_WALK + 1);

        assert!(!walks.are_current(moment_on(&genesis(), TREE_AT_THE_WALK + 2)));
    }

    #[test]
    fn derived_a_look_between_two_walks_stops_at_the_window() {
        let window = u32::try_from(BLOCKS_LOOKED_AT_BETWEEN_WALKS).unwrap();
        let Walked {
            mut walks, headers, ..
        } = walked_branch(window + 10);
        let first_hash = headers[0].block_hash();
        walks.pass_blocks_at_hand(|block_hash| *block_hash == first_hash);

        let walked = first_branch(&walks);
        let looked_at = positions_within(walked, Reach::Window);

        assert_eq!(looked_at.len(), BLOCKS_LOOKED_AT_BETWEEN_WALKS);
        assert_eq!(looked_at.first(), Some(&1));
        assert!(!walked.ends_within(Reach::Window));
        assert!(walked.ends_within(Reach::Whole));
        assert_eq!(
            positions_within(walked, Reach::Whole).len(),
            headers.len() - 1
        );
    }

    /// Two hundred peers, each with a block of its own at the end of the same long branch: the branch is held once, and each of
    /// these blocks beside it.
    #[test]
    fn derived_the_branches_of_many_peers_hold_each_block_once() {
        let Walked {
            mut walks,
            mut tree,
            active,
            headers,
        } = walked_branch(2_000);
        let shared = headers[1_989];
        let peer_count = 200;
        let mut ends = Vec::new();
        for variant in 2..2 + peer_count {
            let own = tree_with_branch(&mut tree, shared, 1, variant);
            ends.push(own[0].block_hash());
        }
        // And as many that announced a block of the long branch itself.
        ends.extend(headers.iter().rev().take(200).map(BlockHeader::block_hash));

        for end in &ends {
            walks.walk_back_from(*end, BranchStanding::OfAPeer, &tree, &active);
        }

        let held_count: usize = walks.branches().map(|walked| walked.blocks.len()).sum();
        assert_eq!(held_count, 2_000 + 200);
        assert_eq!(walks.places.len(), held_count);
        let of_a_peer = walks.branches().nth(1).unwrap();
        assert_eq!(of_a_peer.fork_height(), 1_990);
        assert_eq!(positions_within(of_a_peer, Reach::Whole), [0]);
    }

    /// The blocks of a long branch that a peer of another one has: up to where the two part, and none of the first blocks of the
    /// other for the branch that begins there.
    #[test]
    fn derived_a_peer_has_the_blocks_of_a_branch_up_to_where_its_own_leaves() {
        let Walked {
            mut walks,
            mut tree,
            active,
            headers,
        } = walked_branch(50);
        let other = tree_with_branch(&mut tree, headers[9], 40, 2);
        let other_end = other.last().unwrap().block_hash();
        let long_end = headers.last().unwrap().block_hash();

        walks.walk_back_from(other_end, BranchStanding::OfAPeer, &tree, &active);

        let branches: Vec<&WalkedBranch> = walks.branches().collect();
        let held =
            |end: &BlockHash, number: usize| walks.blocks_up_to(end, branches[number], &tree);
        assert_eq!((held(&other_end, 0), held(&other_end, 1)), (10, 40));
        assert_eq!((held(&long_end, 0), held(&long_end, 1)), (50, 0));
        let unknown = header_on(BlockHash::from_hash(Hash256::ZERO), u32::MAX).block_hash();
        assert_eq!(held(&unknown, 0), 0);
    }
}
