//! The headers the node knows off its active chain while it follows the tip: the blocks announced
//! ahead of the tip, and competing branches.

mod jumps;
mod shares;

use std::collections::{BTreeSet, HashMap, HashSet};

use bitcoin2050_primitives::{BlockHash, BlockHeader, Hash256};

use self::jumps::{Jump, jump_height};
use self::shares::{BranchEnd, Shares};

use crate::active_chain::ActiveChain;
use crate::chain_work::ChainWork;
use crate::peer_pool::PeerId;

/// The most headers kept off the active chain, besides those of the branches whose work was proven: eight peers' worth of full
/// `headers` messages.
pub const MAX_TREE_HEADERS: usize = 8 * 2_000;
/// The peer that fills the tree most gives up headers for a newcomer when it holds more than this
/// many times what the newcomer's peer holds.
const FILLING_FACTOR: usize = 2;

/// Whether a header off the active chain may lead to a better chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TreeStatus {
    /// Nothing is known against it.
    Valid,
    /// Its block, or the block of one of its ancestors, was found invalid.
    Invalid,
}

/// One header off the active chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TreeHeader {
    pub header: BlockHeader,
    pub height: u32,
    /// The work of its chain from the genesis block to it, included.
    pub chain_work: ChainWork,
    /// Whether it may lead to a better chain.
    pub status: TreeStatus,
    /// The peer that announced it, if it came from a peer.
    pub announced_by: Option<PeerId>,
}

impl TreeHeader {
    /// Whether it may lead to a better chain.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.status == TreeStatus::Valid
    }
}

/// The headers of a branch, from the block after its fork with the active chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Branch {
    /// The height of the last block it shares with the active chain.
    pub fork_height: u32,
    /// Its blocks after the fork, oldest first.
    pub blocks: Vec<(BlockHash, BlockHeader)>,
}

/// The tree is full of branches of as much work or more, and no peer fills it more than the
/// header's own: the header is not kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TreeFull;

/// One header as the tree holds it.
#[derive(Debug, Clone, Copy)]
struct HeldHeader {
    entry: TreeHeader,
    /// An ancestor further back than its parent, or its parent.
    jump: Jump,
}

impl HeldHeader {
    /// The next step back towards the ancestor at `height`, which is below this header: the jump, unless it goes past it.
    fn step_back_to(&self, height: u32) -> BlockHash {
        if self.jump.height >= height {
            self.jump.block_hash
        } else {
            self.entry.header.previous_block_hash
        }
    }
}

/// The headers off the active chain. A block is in the tree or on the active chain, never both: the way back from a header goes
/// through the tree, then through the active chain.
#[derive(Debug, Clone, Default)]
pub struct HeaderTree {
    entries: HashMap<BlockHash, HeldHeader>,
    /// Each header held, after its parent, held itself or not.
    children: BTreeSet<(BlockHash, BlockHash)>,
    /// The valid headers by their work.
    valid_by_work: BTreeSet<(ChainWork, BlockHash)>,
    shares: Shares,
    /// Those of a branch that was shown, before any of it was kept, to have nearly as much work as the active chain. They cost
    /// that work to make: they are not bounded, nor given up for others.
    proven: HashSet<BlockHash>,
    /// How many times the tree changed: a full one may forget and keep as many headers.
    change_count: u64,
}

impl HeaderTree {
    /// An empty tree.
    #[must_use]
    pub fn new() -> HeaderTree {
        HeaderTree::default()
    }

    /// Headers held.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether no header is held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// A number that changes whenever the tree does, for whoever keeps a copy of it.
    #[must_use]
    pub fn change_count(&self) -> u64 {
        self.change_count
    }

    /// Every header held, in no particular order: what the node's interfaces publish of the headers
    /// off the active chain (`getchaintips`, `getblockheader`).
    pub fn entries(&self) -> impl Iterator<Item = (&BlockHash, &TreeHeader)> {
        #[cfg(test)]
        WALKS.set(WALKS.get() + 1);
        let held_headers = self.entries.iter();
        held_headers.map(|(block_hash, held)| (block_hash, &held.entry))
    }

    /// Whether the lists by which the headers are looked for hold each of them once, and no other.
    pub(crate) fn has_whole_lists(&self) -> bool {
        let mut valid_count = 0_usize;
        for (block_hash, held) in &self.entries {
            let entry = &held.entry;
            let link = (entry.header.previous_block_hash, *block_hash);
            let is_by_work = self
                .valid_by_work
                .contains(&(entry.chain_work, *block_hash));
            if !self.children.contains(&link) || is_by_work != entry.is_valid() {
                return false;
            }
            valid_count = valid_count.saturating_add(usize::from(entry.is_valid()));
        }
        let is_nothing_else = self.children.len() == self.entries.len();
        is_nothing_else && self.valid_by_work.len() == valid_count
    }

    /// The header `block_hash`, if held.
    #[must_use]
    pub fn get(&self, block_hash: &BlockHash) -> Option<&TreeHeader> {
        let held = self.entries.get(block_hash)?;
        Some(&held.entry)
    }

    /// Whether a new header takes the place of another.
    #[must_use]
    pub fn is_full(&self) -> bool {
        self.free_places() == 0
    }

    /// How many headers may come before one takes the place of another.
    #[must_use]
    pub fn free_places(&self) -> usize {
        let bounded_count = self.entries.len().saturating_sub(self.proven.len());
        MAX_TREE_HEADERS.saturating_sub(bounded_count)
    }

    /// Keeps `entry`, for its own work: [`HeaderTree::insert_on_the_way_to`].
    ///
    /// # Errors
    ///
    /// [`TreeFull`].
    pub fn insert(&mut self, entry: TreeHeader) -> Result<(), TreeFull> {
        let own_work = entry.chain_work;
        self.insert_on_the_way_to(entry, own_work)
    }

    /// Keeps `entry`, which leads to a header of `promised_work`: the last of the message it came
    /// in.
    ///
    /// # Errors
    ///
    /// [`TreeFull`] when no end may be given up for it.
    pub fn insert_on_the_way_to(
        &mut self,
        entry: TreeHeader,
        promised_work: ChainWork,
    ) -> Result<(), TreeFull> {
        self.insert_sparing(entry, promised_work, |_| false)
    }

    /// The same, without giving up a header that `is_needed`: one whose block is asked for or at
    /// hand. A full tree first gives up as many ends of branches as it takes.
    ///
    /// # Errors
    ///
    /// [`TreeFull`] when no end may be given up for it.
    pub fn insert_sparing(
        &mut self,
        entry: TreeHeader,
        promised_work: ChainWork,
        is_needed: impl Fn(&BlockHash) -> bool,
    ) -> Result<(), TreeFull> {
        let block_hash = entry.header.block_hash();
        let is_new = !self.entries.contains_key(&block_hash);
        while is_new && self.is_full() {
            let given_up = self
                .end_to_give_up_for(&entry, promised_work, &is_needed)
                .ok_or(TreeFull)?;
            self.detach(&given_up);
        }
        self.attach(block_hash, entry);
        Ok(())
    }

    /// The end a full tree gives up for `entry`: the least of the peer that fills it most, when
    /// that is far more than `entry`'s own peer does.
    fn end_to_give_up_for(
        &self,
        entry: &TreeHeader,
        promised_work: ChainWork,
        is_needed: impl Fn(&BlockHash) -> bool,
    ) -> Option<BlockHash> {
        let parent_hash = entry.header.previous_block_hash;
        let first_spare = |ends: &BTreeSet<BranchEnd>| {
            ends.iter()
                .find(|(_, end)| *end != parent_hash && !is_needed(end))
                .copied()
        };
        let own_count = self.shares.count_of(entry.announced_by);
        let fair_count = own_count.saturating_mul(FILLING_FACTOR).saturating_add(1);
        if let Some((_, fullest)) = self.shares.fullest()
            && fullest.headers.len() > fair_count
            && let Some((_, end)) = first_spare(&fullest.ends)
        {
            return Some(end);
        }
        let (least_work, end) = first_spare(&self.shares.ends)?;
        (least_work < promised_work).then_some(end)
    }

    /// Counts together, as nobody's, the headers of the peers that are not `is_connected`.
    pub fn release_absent_peers(&mut self, is_connected: impl Fn(PeerId) -> bool) {
        for peer in self.shares.peers() {
            if is_connected(peer) {
                continue;
            }
            for block_hash in self.shares.release(peer) {
                if let Some(held) = self.entries.get_mut(&block_hash) {
                    held.entry.announced_by = None;
                }
            }
        }
    }

    /// Whether a header held follows `block_hash`.
    fn has_children(&self, block_hash: &BlockHash) -> bool {
        self.children_of(block_hash).next().is_some()
    }

    fn children_of(&self, parent_hash: &BlockHash) -> impl Iterator<Item = BlockHash> {
        let parent_hash = *parent_hash;
        let first = (parent_hash, BlockHash::from_hash(Hash256::ZERO));
        self.children
            .range(first..)
            .take_while(move |(parent, _)| *parent == parent_hash)
            .map(|(_, child)| *child)
    }

    /// Adds `entry`, whose hash is `block_hash`, to the tree and its indexes, in place of the one of the same hash.
    fn attach(&mut self, block_hash: BlockHash, entry: TreeHeader) {
        let parent_hash = entry.header.previous_block_hash;
        self.detach(&block_hash);
        if let Some(parent) = self.entries.get(&parent_hash).map(|held| &held.entry) {
            self.shares
                .remove_end(parent.announced_by, &(led_to_work(parent), parent_hash));
        }
        self.children.insert((parent_hash, block_hash));
        if !self.proven.contains(&block_hash) {
            self.shares.add_header(entry.announced_by, block_hash);
            self.note_end(&entry, block_hash);
        }
        if entry.status == TreeStatus::Valid {
            self.valid_by_work.insert((entry.chain_work, block_hash));
        }
        let jump = self.jump_of(&entry);
        self.entries.insert(block_hash, HeldHeader { entry, jump });
        self.change_count = self.change_count.wrapping_add(1);
    }

    /// Where `entry` leads back to in one step, among the headers held; its parent when the tree does not hold the way further.
    fn jump_of(&self, entry: &TreeHeader) -> Jump {
        let parent = Jump {
            block_hash: entry.header.previous_block_hash,
            height: entry.height.saturating_sub(1),
        };
        let height = jump_height(entry.height);
        let ancestor = self.held_ancestor_at(&parent.block_hash, height);
        ancestor.map_or(parent, |block_hash| Jump { block_hash, height })
    }

    /// The ancestor at `height` of `block_hash`, itself at its own height, when the tree holds the whole way to it.
    fn held_ancestor_at(&self, block_hash: &BlockHash, height: u32) -> Option<BlockHash> {
        let mut current_hash = *block_hash;
        loop {
            let held = self.entries.get(&current_hash)?;
            if held.entry.height <= height {
                return (held.entry.height == height).then_some(current_hash);
            }
            current_hash = held.step_back_to(height);
        }
    }

    /// Gives their jumps to the headers from `block_hash` back to the fork. A chain taken back comes into the tree from its tip
    /// on, each header before its parent: none of them knew the way further than that parent.
    pub fn restore_jumps_from(&mut self, block_hash: &BlockHash) {
        let mut way_back = Vec::new();
        let mut current_hash = *block_hash;
        while let Some(held) = self.entries.get(&current_hash) {
            way_back.push(held.entry);
            current_hash = held.entry.header.previous_block_hash;
        }
        for entry in way_back.iter().rev() {
            let jump = self.jump_of(entry);
            if let Some(held) = self.entries.get_mut(&entry.header.block_hash()) {
                held.jump = jump;
            }
        }
    }

    /// Takes `block_hash` out of the tree and its indexes; its parent may become an end.
    fn detach(&mut self, block_hash: &BlockHash) {
        let Some(HeldHeader { entry, .. }) = self.entries.remove(block_hash) else {
            return;
        };
        self.shares
            .remove_end(entry.announced_by, &(led_to_work(&entry), *block_hash));
        self.shares.remove_header(entry.announced_by, block_hash);
        self.valid_by_work.remove(&(entry.chain_work, *block_hash));
        let parent_hash = entry.header.previous_block_hash;
        self.children.remove(&(parent_hash, *block_hash));
        if let Some(parent) = self.get(&parent_hash).copied() {
            self.note_end(&parent, parent_hash);
        }
        self.change_count = self.change_count.wrapping_add(1);
    }

    /// Notes that `entry`, whose hash is `block_hash`, may be given up when it ends a branch.
    fn note_end(&mut self, entry: &TreeHeader, block_hash: BlockHash) {
        if self.has_children(&block_hash) || self.proven.contains(&block_hash) {
            return;
        }
        let end = (led_to_work(entry), block_hash);
        self.shares.add_end(entry.announced_by, end);
    }

    /// Keeps a header of a branch whose work was proven, past [`MAX_TREE_HEADERS`] if need be.
    pub fn insert_proven(&mut self, entry: TreeHeader) {
        let block_hash = entry.header.block_hash();
        // Out of the shares first, if it was in them.
        self.detach(&block_hash);
        self.proven.insert(block_hash);
        self.attach(block_hash, entry);
    }

    /// Keeps the header of a block the node has or was given by its operator, even past
    /// [`MAX_TREE_HEADERS`].
    pub fn insert_past_the_bound(&mut self, entry: TreeHeader) {
        self.attach(entry.header.block_hash(), entry);
    }

    /// Forgets `block_hash`: its block joined the active chain.
    pub fn remove(&mut self, block_hash: &BlockHash) {
        self.detach(block_hash);
        self.proven.remove(block_hash);
    }

    /// Marks `block_hash` and every header that descends from it invalid.
    pub fn mark_invalid_with_descendants(&mut self, block_hash: &BlockHash) {
        let mut to_mark = vec![*block_hash];
        while let Some(marked_hash) = to_mark.pop() {
            to_mark.extend(self.children_of(&marked_hash));
            let is_end = !self.has_children(&marked_hash);
            let Some(HeldHeader { entry, .. }) = self.entries.get_mut(&marked_hash) else {
                continue;
            };
            let end_before = (led_to_work(entry), marked_hash);
            entry.status = TreeStatus::Invalid;
            self.valid_by_work.remove(&(entry.chain_work, marked_hash));
            let holder = entry.announced_by;
            if self.proven.remove(&marked_hash) {
                // Its work leads nowhere any more: it can be given up like the others.
                self.shares.add_header(holder, marked_hash);
            }
            if is_end {
                let end_after = (led_to_work(entry), marked_hash);
                self.shares.remove_end(holder, &end_before);
                self.shares.add_end(holder, end_after);
            }
        }
        self.change_count = self.change_count.wrapping_add(1);
    }

    /// Nothing is held against the header `block_hash` any more: it may lead to a better chain. Those
    /// that descend from it are to be told one by one.
    pub fn mark_valid(&mut self, block_hash: &BlockHash) {
        let Some(mut entry) = self.get(block_hash).copied() else {
            return;
        };
        self.detach(block_hash);
        entry.status = TreeStatus::Valid;
        self.attach(*block_hash, entry);
    }

    /// `block_hash` and every header that descends from it, each after its parent.
    #[must_use]
    pub fn with_descendants(&self, block_hash: &BlockHash) -> Vec<BlockHash> {
        let mut found = vec![*block_hash];
        let mut next = 0;
        while let Some(parent_hash) = found.get(next).copied() {
            found.extend(self.children_of(&parent_hash));
            next += 1;
        }
        found
    }

    /// The branch that ends at `block_hash`, walked back through the tree to the active chain;
    /// `None` when the walk meets a header neither holds.
    #[must_use]
    pub fn branch_to(&self, block_hash: &BlockHash, active: &ActiveChain) -> Option<Branch> {
        let mut blocks = Vec::new();
        let mut current_hash = *block_hash;
        while let Some(entry) = self.get(&current_hash) {
            blocks.push((current_hash, entry.header));
            current_hash = entry.header.previous_block_hash;
        }
        let fork_height = active.height_of(&current_hash)?;
        blocks.reverse();
        Some(Branch {
            fork_height,
            blocks,
        })
    }

    /// The height of the last block that the chain of `block_hash` shares with the active chain,
    /// its own when it is on it; `None` when the walk back meets a header neither holds.
    #[must_use]
    pub fn fork_height_of(&self, block_hash: &BlockHash, active: &ActiveChain) -> Option<u32> {
        let mut current_hash = *block_hash;
        while let Some(held) = self.entries.get(&current_hash) {
            // A jump that leaves the tree may go past the fork.
            let jump_hash = held.jump.block_hash;
            current_hash = if self.entries.contains_key(&jump_hash) {
                jump_hash
            } else {
                held.entry.header.previous_block_hash
            };
        }
        active.height_of(&current_hash)
    }

    /// On the way back from `block_hash`, itself included, down to the height `lowest`: the first block that `is_met` accepts. It
    /// accepts every block of the way from that one down to `lowest`, or none.
    #[must_use]
    pub fn first_met_from(
        &self,
        block_hash: &BlockHash,
        lowest: u32,
        is_met: impl Fn(&BlockHash) -> bool,
    ) -> Option<BlockHash> {
        let mut current_hash = *block_hash;
        while !is_met(&current_hash) {
            let held = self.entries.get(&current_hash)?;
            if held.entry.height <= lowest {
                return None;
            }
            let jump_hash = held.step_back_to(lowest);
            current_hash = if is_met(&jump_hash) {
                held.entry.header.previous_block_hash
            } else {
                jump_hash
            };
        }
        Some(current_hash)
    }

    /// The ancestor at `height` of `block_hash`, itself at its own height: along the tree as far
    /// as it holds the headers, then `active`; `None` for a block neither holds, or one below
    /// `height`.
    #[must_use]
    pub fn ancestor_at(
        &self,
        block_hash: &BlockHash,
        height: u32,
        active: &ActiveChain,
    ) -> Option<BlockHash> {
        self.ancestor_along(
            block_hash,
            height,
            |asked| active.height_of(asked),
            |asked_height| active.hash_at(asked_height),
        )
    }

    /// [`Self::ancestor_at`], the active chain read through `active_height_of` and
    /// `active_hash_at`. The tree is asked first: the active chain hashes a header to answer, and
    /// a branch of thousands of headers would pay that at each of its steps.
    fn ancestor_along(
        &self,
        block_hash: &BlockHash,
        height: u32,
        active_height_of: impl Fn(&BlockHash) -> Option<u32>,
        active_hash_at: impl Fn(u32) -> Option<BlockHash>,
    ) -> Option<BlockHash> {
        let mut current_hash = *block_hash;
        while let Some(held) = self.entries.get(&current_hash) {
            if held.entry.height <= height {
                return (held.entry.height == height).then_some(current_hash);
            }
            current_hash = held.step_back_to(height);
        }
        if height > active_height_of(&current_hash)? {
            return None;
        }
        active_hash_at(height)
    }

    /// The valid header of most work that `is_wanted` accepts, one of them among equals; `None`
    /// when none is accepted.
    pub fn most_work_where(
        &self,
        mut is_wanted: impl FnMut(&BlockHash, &TreeHeader) -> bool,
    ) -> Option<BlockHash> {
        self.valid_by_work.iter().rev().find_map(|(_, block_hash)| {
            let entry = self.get(block_hash)?;
            is_wanted(block_hash, entry).then_some(*block_hash)
        })
    }

    /// The valid header of most work, if it has more than `work`.
    #[must_use]
    pub fn most_work_above(&self, work: ChainWork) -> Option<BlockHash> {
        let (best_work, block_hash) = self.valid_by_work.last()?;
        (*best_work > work).then_some(*block_hash)
    }

    /// The valid header of most work, if it has `work` at least.
    #[must_use]
    pub fn most_work_from(&self, work: ChainWork) -> Option<BlockHash> {
        let (best_work, block_hash) = self.valid_by_work.last()?;
        (*best_work >= work).then_some(*block_hash)
    }
}

#[cfg(test)]
thread_local! {
    /// What the tests count in place of the time: how often this thread went through a whole tree.
    pub(crate) static WALKS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The work `entry` may lead the node to, as the end of its branch.
fn led_to_work(entry: &TreeHeader) -> ChainWork {
    match entry.status {
        TreeStatus::Valid => entry.chain_work,
        TreeStatus::Invalid => ChainWork::ZERO,
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{BlockHash, BlockHeader, Hash256, MerkleRoot};

    use super::{HeaderTree, MAX_TREE_HEADERS, TreeFull, TreeHeader, TreeStatus};
    use crate::active_chain::ActiveChain;
    use crate::chain_work::ChainWork;
    use crate::peer_pool::PeerId;

    fn header_on(parent: BlockHash, nonce: u32) -> BlockHeader {
        BlockHeader {
            version: 0x2000_0000,
            previous_block_hash: parent,
            merkle_root: MerkleRoot::from_hash(Hash256::ZERO),
            time: 1_296_688_602,
            bits: 0x207f_ffff,
            nonce,
        }
    }

    fn entry(header: BlockHeader, height: u32, work: u128) -> TreeHeader {
        TreeHeader {
            header,
            height,
            chain_work: ChainWork::from_u128(work),
            status: TreeStatus::Valid,
            announced_by: None,
        }
    }

    /// An active chain of a genesis block and one block, and a tree branch of two headers on the
    /// genesis block.
    fn chain_and_branch() -> (ActiveChain, HeaderTree, [BlockHeader; 2]) {
        let genesis = header_on(BlockHash::from_hash(Hash256::ZERO), 0);
        let mut active = ActiveChain::default();
        active.push(genesis);
        active.push(header_on(genesis.block_hash(), 1));
        let first = header_on(genesis.block_hash(), 2);
        let second = header_on(first.block_hash(), 3);
        let mut tree = HeaderTree::new();
        tree.insert(entry(first, 1, 2)).unwrap();
        tree.insert(entry(second, 2, 3)).unwrap();
        (active, tree, [first, second])
    }

    #[test]
    fn passing_a_branch_is_walked_back_to_its_fork_with_the_active_chain() {
        let (active, tree, [first, second]) = chain_and_branch();

        let branch = tree.branch_to(&second.block_hash(), &active).unwrap();

        assert_eq!(branch.fork_height, 0);
        assert_eq!(
            branch.blocks,
            [(first.block_hash(), first), (second.block_hash(), second)]
        );
    }

    /// The headers of a branch after `parent`, of one more unit of work each.
    fn branch_after(parent: BlockHeader, count: usize) -> Vec<TreeHeader> {
        let mut parent_hash = parent.block_hash();
        let mut branch = Vec::with_capacity(count);
        for height in 1..=u32::try_from(count).unwrap() {
            let header = header_on(parent_hash, height);
            parent_hash = header.block_hash();
            branch.push(TreeHeader {
                announced_by: Some(PeerId::for_tests(1)),
                ..entry(header, height, u128::from(height))
            });
        }
        branch
    }

    /// Its work was proven: the branch is held whole, and takes the place of nobody.
    #[test]
    fn passing_a_proven_branch_is_held_past_the_bound_beside_the_others() {
        let genesis = header_on(BlockHash::from_hash(Hash256::ZERO), 0);
        let mut tree = HeaderTree::new();
        let branch = branch_after(genesis, MAX_TREE_HEADERS + 10);
        for header in &branch {
            tree.insert_proven(*header);
        }
        assert!(!tree.is_full());

        let other = header_on(genesis.block_hash(), u32::MAX);
        tree.insert(entry(other, 1, 1)).unwrap();

        assert!(tree.get(&other.block_hash()).is_some());
        let end = branch.last().unwrap().header.block_hash();
        assert_eq!(tree.most_work_above(ChainWork::ZERO), Some(end));
        assert_eq!(tree.entries().count(), branch.len() + 1);
    }

    /// One of its blocks breaks a rule: its work leads nowhere, and it gives way as any other branch.
    #[test]
    fn breaking_a_proven_branch_found_invalid_gives_way() {
        let genesis = header_on(BlockHash::from_hash(Hash256::ZERO), 0);
        let mut tree = HeaderTree::new();
        let branch = branch_after(genesis, MAX_TREE_HEADERS + 10);
        for header in &branch {
            tree.insert_proven(*header);
        }

        tree.mark_invalid_with_descendants(&branch[0].header.block_hash());
        assert!(tree.is_full());
        let other = header_on(genesis.block_hash(), u32::MAX);
        tree.insert(entry(other, 1, 1)).unwrap();

        assert!(tree.get(&other.block_hash()).is_some());
        assert_eq!(tree.entries().count(), MAX_TREE_HEADERS);
    }

    #[test]
    fn passing_the_ancestor_of_a_header_off_the_chain_is_found_along_its_branch() {
        let (active, tree, [first, second]) = chain_and_branch();

        let ancestor = tree.ancestor_at(&second.block_hash(), 1, &active);

        assert_eq!(ancestor, Some(first.block_hash()));
    }

    #[test]
    fn breaking_a_block_has_no_ancestor_above_itself_nor_an_unknown_one_any() {
        let (active, tree, [_, second]) = chain_and_branch();
        let tip = active.tip().unwrap().block_hash;
        let unknown = BlockHash::from_hash(Hash256::from_bytes([9; 32]));

        assert_eq!(tree.ancestor_at(&second.block_hash(), 3, &active), None);
        assert_eq!(tree.ancestor_at(&tip, 2, &active), None);
        assert_eq!(tree.ancestor_at(&unknown, 0, &active), None);
    }

    #[test]
    fn neutral_a_block_is_its_own_ancestor_at_its_height() {
        let (active, tree, [_, second]) = chain_and_branch();
        let tip = active.tip().unwrap().block_hash;

        assert_eq!(
            tree.ancestor_at(&second.block_hash(), 2, &active),
            Some(second.block_hash())
        );
        assert_eq!(tree.ancestor_at(&tip, 1, &active), Some(tip));
    }

    /// Below the fork the branch and the active chain are the same blocks.
    #[test]
    fn inverse_the_ancestor_below_the_fork_is_the_block_of_the_active_chain() {
        let (active, tree, [_, second]) = chain_and_branch();
        let tip = active.tip().unwrap().block_hash;

        assert_eq!(
            tree.ancestor_at(&second.block_hash(), 0, &active),
            active.hash_at(0)
        );
        assert_eq!(tree.ancestor_at(&tip, 0, &active), active.hash_at(0));
    }

    /// The active chain hashes a header to tell whether it holds a block: a walk that asked it at
    /// each header of a long branch would pay for the branch at every look.
    #[test]
    fn derived_a_walk_along_a_branch_asks_the_active_chain_once() {
        let (active, mut tree, [_, second]) = chain_and_branch();
        let mut end = second;
        for height in 3..=50 {
            end = header_on(end.block_hash(), height);
            let work = u128::from(height).saturating_add(1);
            tree.insert(entry(end, height, work)).unwrap();
        }
        let questions = std::cell::Cell::new(0_usize);
        let counted_height_of = |asked: &BlockHash| {
            questions.set(questions.get().saturating_add(1));
            active.height_of(asked)
        };

        let ancestor = tree.ancestor_along(&end.block_hash(), 0, counted_height_of, |height| {
            active.hash_at(height)
        });

        assert_eq!(ancestor, active.hash_at(0));
        assert_eq!(questions.get(), 1);
    }

    /// A peer that has a block off the active chain has that chain up to the fork.
    #[test]
    fn derived_the_fork_of_a_block_is_the_last_it_shares_with_the_active_chain() {
        let (active, tree, [_, second]) = chain_and_branch();
        let tip = active.tip().unwrap().block_hash;
        let unknown = BlockHash::from_hash(Hash256::from_bytes([9; 32]));

        assert_eq!(tree.fork_height_of(&second.block_hash(), &active), Some(0));
        assert_eq!(tree.fork_height_of(&tip, &active), Some(1));
        assert_eq!(tree.fork_height_of(&unknown, &active), None);
    }

    /// The blocks of `branch` join the active chain, one after the other, then leave it from the last on, as when the node goes
    /// over to another branch.
    fn connect_then_take_back(
        tree: &mut HeaderTree,
        active: &mut ActiveChain,
        branch: &[TreeHeader],
    ) {
        for held in branch {
            active.push(held.header);
            tree.remove(&held.header.block_hash());
        }
        for held in branch.iter().rev() {
            active.pop_tip().unwrap();
            tree.insert_past_the_bound(*held);
        }
    }

    /// A chain taken back comes into the tree from its tip on: each header is given its way back once all are there.
    #[test]
    fn inverse_a_chain_taken_back_is_gone_through_by_jumps_again() {
        let genesis = header_on(BlockHash::from_hash(Hash256::ZERO), 0);
        let mut active = ActiveChain::default();
        active.push(genesis);
        let branch = branch_after(genesis, 1_000);
        let mut tree = HeaderTree::new();
        for held in &branch {
            tree.insert_past_the_bound(*held);
        }
        let end = branch[999].header.block_hash();
        let jumps_of = |held_in: &HeaderTree| -> Vec<_> {
            let hashes = branch.iter().map(|held| held.header.block_hash());
            hashes.map(|hash| held_in.entries[&hash].jump).collect()
        };
        let jumps_before = jumps_of(&tree);

        connect_then_take_back(&mut tree, &mut active, &branch);
        assert_ne!(jumps_of(&tree), jumps_before);
        tree.restore_jumps_from(&end);

        assert_eq!(jumps_of(&tree), jumps_before);
        assert_eq!(
            tree.ancestor_at(&end, 5, &active),
            Some(branch[4].header.block_hash())
        );
    }

    /// The first blocks of a branch join the active chain while the others wait: the jumps that led to them lead to the active
    /// chain, and every answer is the one that a walk from parent to parent gives.
    #[test]
    fn neutral_a_branch_half_connected_answers_as_a_walk_by_its_parents() {
        let genesis = header_on(BlockHash::from_hash(Hash256::ZERO), 0);
        let mut active = ActiveChain::default();
        active.push(genesis);
        let branch = branch_after(genesis, 300);
        let mut tree = HeaderTree::new();
        for held in &branch {
            tree.insert_past_the_bound(*held);
        }
        for held in &branch[..100] {
            active.push(held.header);
            tree.remove(&held.header.block_hash());
        }
        let end = branch[299].header.block_hash();

        for height in 1..=300_u32 {
            let expected = branch[usize::try_from(height).unwrap() - 1]
                .header
                .block_hash();
            assert_eq!(tree.ancestor_at(&end, height, &active), Some(expected));
        }
        assert_eq!(tree.fork_height_of(&end, &active), Some(100));
        assert_eq!(tree.branch_to(&end, &active).unwrap().blocks.len(), 200);
    }

    /// Where a branch of the tree leaves another one: the block both share, or none when the lowest height asked is above it.
    #[test]
    fn passing_the_first_block_met_on_the_way_back_is_the_last_that_two_branches_share() {
        let genesis = header_on(BlockHash::from_hash(Hash256::ZERO), 0);
        let mut tree = HeaderTree::new();
        let trunk = branch_after(genesis, 500);
        for held in &trunk {
            tree.insert_past_the_bound(*held);
        }
        let mut other_end = trunk[299].header.block_hash();
        for height in 301..=600 {
            let header = header_on(other_end, 1_000_000 + height);
            other_end = header.block_hash();
            tree.insert_past_the_bound(entry(header, height, u128::from(height)));
        }
        let on_the_trunk: std::collections::HashSet<BlockHash> =
            trunk.iter().map(|held| held.header.block_hash()).collect();
        let looks = std::cell::Cell::new(0_usize);
        let is_met = |asked: &BlockHash| {
            looks.set(looks.get() + 1);
            on_the_trunk.contains(asked)
        };

        let met = tree.first_met_from(&other_end, 1, is_met);

        assert_eq!(met, Some(trunk[299].header.block_hash()));
        assert!(looks.get() <= 60, "{} looks", looks.get());
        assert_eq!(tree.first_met_from(&other_end, 301, is_met), None);
    }

    #[test]
    fn breaking_a_full_tree_keeps_no_new_header() {
        let mut tree = HeaderTree::new();
        for nonce in 0..u32::try_from(MAX_TREE_HEADERS).unwrap() {
            let header = header_on(BlockHash::from_hash(Hash256::ZERO), nonce);
            tree.insert(entry(header, 1, 1)).unwrap();
        }
        let one_more = header_on(BlockHash::from_hash(Hash256::ZERO), u32::MAX);

        assert_eq!(tree.insert(entry(one_more, 1, 1)), Err(TreeFull));
    }

    /// A full tree still takes back the header of a block the active chain disconnected, the way
    /// back to that branch.
    #[test]
    fn breaking_a_full_tree_keeps_the_disconnected_blocks_headers() {
        let mut tree = HeaderTree::new();
        for nonce in 0..u32::try_from(MAX_TREE_HEADERS).unwrap() {
            let header = header_on(BlockHash::from_hash(Hash256::ZERO), nonce);
            tree.insert(entry(header, 1, 1)).unwrap();
        }
        let disconnected = header_on(BlockHash::from_hash(Hash256::ZERO), u32::MAX);

        tree.insert_past_the_bound(entry(disconnected, 1, 1));

        assert!(tree.get(&disconnected.block_hash()).is_some());
    }

    /// Marking a block invalid marks its descendants, and leaves other branches.
    #[test]
    fn neutral_marking_a_branch_invalid_leaves_its_ancestors_valid() {
        let (_, mut tree, [first, second]) = chain_and_branch();

        tree.mark_invalid_with_descendants(&second.block_hash());

        assert_eq!(
            tree.get(&first.block_hash()).unwrap().status,
            TreeStatus::Valid
        );
        assert_eq!(
            tree.get(&second.block_hash()).unwrap().status,
            TreeStatus::Invalid
        );
    }

    /// The other direction: marking the first block of the branch reaches the second.
    #[test]
    fn inverse_marking_the_branchs_first_block_invalid_marks_its_descendant() {
        let (_, mut tree, [first, second]) = chain_and_branch();

        tree.mark_invalid_with_descendants(&first.block_hash());

        assert_eq!(
            tree.get(&second.block_hash()).unwrap().status,
            TreeStatus::Invalid
        );
        assert_eq!(tree.most_work_where(|_, _| true), None);
    }

    #[test]
    fn derived_the_most_work_wins() {
        let (_, tree, [_, second]) = chain_and_branch();

        assert_eq!(tree.most_work_where(|_, _| true), Some(second.block_hash()));
        assert_eq!(tree.most_work_above(work(2)), Some(second.block_hash()));
        assert_eq!(tree.most_work_above(work(3)), None);
    }

    /// The branches of [`full_tree_of_branches`], and their length.
    const FLOOD_BRANCHES: u32 = 160;
    const FLOOD_BRANCH_LENGTH: u32 = 100;
    /// The work of the block every branch leaves.
    const FORK_WORK: u32 = 1_000;

    fn work(value: u32) -> ChainWork {
        ChainWork::from_u128(u128::from(value))
    }

    /// `length` headers one after the other on `parent`, whose work is `parent_work`.
    fn branch_on(parent: BlockHash, parent_work: u32, length: u32, seed: u32) -> Vec<TreeHeader> {
        let mut parent_hash = parent;
        let mut branch = Vec::new();
        for depth in 1..=length {
            let header = header_on(parent_hash, seed * 1_000 + depth);
            parent_hash = header.block_hash();
            branch.push(entry(header, depth, u128::from(parent_work + depth)));
        }
        branch
    }

    /// A tree one peer filled with branches from the same block.
    fn full_tree_of_branches() -> (HeaderTree, BlockHash) {
        let fork = header_on(BlockHash::from_hash(Hash256::ZERO), 0).block_hash();
        let mut tree = HeaderTree::new();
        for number in 1..=FLOOD_BRANCHES {
            for header in branch_on(fork, FORK_WORK, FLOOD_BRANCH_LENGTH, number) {
                tree.insert(header).unwrap();
            }
        }
        assert_eq!(tree.len(), MAX_TREE_HEADERS);
        (tree, fork)
    }

    /// Whether each header off the fork still has its parent.
    fn has_every_parent(tree: &HeaderTree, fork: BlockHash) -> bool {
        tree.entries().all(|(_, held)| {
            let parent_hash = held.header.previous_block_hash;
            parent_hash == fork || tree.get(&parent_hash).is_some()
        })
    }

    /// A full tree makes room for the header that leads to more work, whoever filled it, and leaves
    /// no header without its parent.
    #[test]
    fn passing_a_full_tree_makes_room_for_more_work() {
        let (mut tree, fork) = full_tree_of_branches();
        let better = branch_on(fork, FORK_WORK + FLOOD_BRANCH_LENGTH, 1, 900);

        for header in &better {
            tree.insert(*header).unwrap();
        }

        let best_hash = better[0].header.block_hash();
        assert_eq!(tree.most_work_where(|_, _| true), Some(best_hash));
        assert_eq!(tree.len(), MAX_TREE_HEADERS);
        assert!(has_every_parent(&tree, fork));
    }

    /// A long branch from far below enters whole: each header counts for the work of the last one
    /// of its message, not for its own, less than every branch held.
    #[test]
    fn inverse_a_longer_branch_from_the_same_block_enters_whole() {
        let (mut tree, fork) = full_tree_of_branches();
        let longer = branch_on(fork, FORK_WORK, FLOOD_BRANCH_LENGTH + 1, 901);
        let promised_work = work(FORK_WORK + FLOOD_BRANCH_LENGTH + 1);

        for header in &longer {
            tree.insert_on_the_way_to(*header, promised_work).unwrap();
        }

        assert!(
            longer
                .iter()
                .all(|header| tree.get(&header.header.block_hash()).is_some())
        );
        assert!(has_every_parent(&tree, fork));
    }

    /// The branch of most work is never the one forgotten, however many headers come.
    #[test]
    fn neutral_the_branch_of_most_work_survives_a_flood() {
        let fork = header_on(BlockHash::from_hash(Hash256::ZERO), 0).block_hash();
        let best = branch_on(fork, FORK_WORK, FLOOD_BRANCH_LENGTH * 2, 902);
        let mut tree = HeaderTree::new();
        for header in &best {
            tree.insert(*header).unwrap();
        }

        for number in 1..=2 * FLOOD_BRANCHES {
            for header in branch_on(fork, FORK_WORK, FLOOD_BRANCH_LENGTH, number) {
                // Refused or kept, whatever the tree makes of it.
                tree.insert(header).ok();
            }
        }

        assert!(tree.len() <= MAX_TREE_HEADERS);
        assert!(
            best.iter()
                .all(|header| tree.get(&header.header.block_hash()).is_some())
        );
    }

    /// Whoever keeps a copy of the tree learns of a change that leaves as many headers.
    #[test]
    fn derived_a_tree_that_forgets_as_many_headers_as_it_takes_is_seen_to_change() {
        let (mut tree, fork) = full_tree_of_branches();
        let (length_before, change_before) = (tree.len(), tree.change_count());
        let better = branch_on(
            fork,
            FORK_WORK + FLOOD_BRANCH_LENGTH,
            FLOOD_BRANCH_LENGTH,
            905,
        );

        for header in &better {
            tree.insert(*header).unwrap();
        }

        assert_eq!(tree.len(), length_before);
        assert_ne!(tree.change_count(), change_before);
    }

    /// Whoever keeps what it read in the tree asks this count whether it still holds: each gesture
    /// that changes a header, its place or what is held against it changes the count.
    #[test]
    fn derived_every_gesture_that_changes_the_tree_changes_its_count() {
        let (_, mut tree, [first, second]) = chain_and_branch();
        let third = header_on(second.block_hash(), 4);
        let fourth = header_on(third.block_hash(), 5);
        let mut counts = vec![tree.change_count()];

        tree.insert(entry(third, 3, 4)).unwrap();
        counts.push(tree.change_count());
        tree.insert_proven(entry(fourth, 4, 5));
        counts.push(tree.change_count());
        tree.insert_past_the_bound(entry(header_on(fourth.block_hash(), 6), 5, 6));
        counts.push(tree.change_count());
        tree.mark_invalid_with_descendants(&second.block_hash());
        counts.push(tree.change_count());
        tree.mark_valid(&second.block_hash());
        counts.push(tree.change_count());
        tree.remove(&first.block_hash());
        counts.push(tree.change_count());

        for pair in counts.windows(2) {
            assert_ne!(pair[0], pair[1], "{counts:?}");
        }
    }

    /// Headers found invalid lead nowhere: they go first, even for a header of less work than every
    /// other branch.
    #[test]
    fn derived_an_invalid_branch_is_the_first_given_up() {
        let (mut tree, fork) = full_tree_of_branches();
        let invalid = branch_on(fork, FORK_WORK, FLOOD_BRANCH_LENGTH, 1);
        tree.mark_invalid_with_descendants(&invalid[0].header.block_hash());
        let low_work = branch_on(fork, FORK_WORK - 500, FLOOD_BRANCH_LENGTH, 903);

        for header in &low_work {
            tree.insert(*header).unwrap();
        }

        let is_held = |header: &TreeHeader| tree.get(&header.header.block_hash()).is_some();
        assert!(!invalid.iter().any(is_held));
        assert!(low_work.iter().all(is_held));
        assert_eq!(tree.len(), MAX_TREE_HEADERS);
    }

    fn announced_by(peer_number: u64, headers: Vec<TreeHeader>) -> Vec<TreeHeader> {
        let with_peer = |header: TreeHeader| TreeHeader {
            announced_by: Some(PeerId::for_tests(peer_number)),
            ..header
        };
        headers.into_iter().map(with_peer).collect()
    }

    /// A tree one peer filled with branches of more work than the honest header takes it all the
    /// same, at that peer's expense; and the one that fills it may not do as much to the others.
    #[test]
    fn passing_the_peer_that_fills_the_tree_makes_room_for_another() {
        let fork = header_on(BlockHash::from_hash(Hash256::ZERO), 0).block_hash();
        let mut tree = HeaderTree::new();
        let filling_length = u32::try_from(MAX_TREE_HEADERS).unwrap();
        for header in announced_by(1, branch_on(fork, FORK_WORK, filling_length, 1)) {
            tree.insert(header).unwrap();
        }
        let honest = announced_by(2, branch_on(fork, FORK_WORK, 2, 100))[0];
        let from_the_filler = announced_by(1, branch_on(fork, FORK_WORK, 1, 200))[0];

        assert_eq!(tree.insert(honest), Ok(()));
        assert_eq!(tree.insert(from_the_filler), Err(TreeFull));

        assert_eq!(tree.len(), MAX_TREE_HEADERS);
        assert!(tree.get(&honest.header.block_hash()).is_some());
        assert!(has_every_parent(&tree, fork));
    }

    /// A tree full of headers that lead to as much work as the honest one, each from a peer of its
    /// own.
    fn full_tree_of_strangers() -> (HeaderTree, BlockHash) {
        let fork = header_on(BlockHash::from_hash(Hash256::ZERO), 0).block_hash();
        let mut tree = HeaderTree::new();
        for number in 1..=u32::try_from(MAX_TREE_HEADERS).unwrap() {
            let header = entry(header_on(fork, number), 1, u128::from(FORK_WORK + 1));
            let from_a_stranger = announced_by(u64::from(number), vec![header]);
            tree.insert(from_a_stranger[0]).unwrap();
        }
        (tree, fork)
    }

    /// The tree filled one header at a time by peers that left: together they fill it, and give way
    /// to the peer that is there.
    #[test]
    fn passing_headers_left_by_strangers_make_room_for_a_peer_that_is_there() {
        let (mut tree, fork) = full_tree_of_strangers();
        let honest_peer = PeerId::for_tests(1_000_000);
        let honest = announced_by(1_000_000, branch_on(fork, FORK_WORK, 1, 100))[0];
        assert_eq!(tree.insert(honest), Err(TreeFull));

        tree.release_absent_peers(|peer| peer == honest_peer);

        assert_eq!(tree.insert(honest), Ok(()));
        assert_eq!(tree.len(), MAX_TREE_HEADERS);
        assert_eq!(tree.shares.peers(), [honest_peer]);
    }

    /// Peers that are still there keep their shares, all alike: none gives way.
    #[test]
    fn neutral_releasing_absent_peers_leaves_the_others_as_they_were() {
        let (mut tree, _) = full_tree_of_strangers();
        let shares_before = tree.shares.clone();

        tree.release_absent_peers(|_| true);

        assert_eq!(tree.shares, shares_before);
    }

    /// The header of a block asked for or at hand is passed over, however little work it leads to;
    /// when nothing else is left, the newcomer is refused.
    #[test]
    fn breaking_a_header_whose_block_is_needed_is_never_given_up() {
        let (mut tree, fork) = full_tree_of_branches();
        let least = tree.shares.ends.first().unwrap().1;
        let better = branch_on(fork, FORK_WORK + FLOOD_BRANCH_LENGTH, 2, 906);
        let promised_work = better[1].chain_work;

        let kept = tree.insert_sparing(better[0], promised_work, |end| *end == least);
        let refused = tree.insert_sparing(better[1], promised_work, |_| true);

        assert_eq!((kept, refused), (Ok(()), Err(TreeFull)));
        assert!(tree.get(&least).is_some());
        assert_eq!(tree.len(), MAX_TREE_HEADERS);
    }

    /// The indexes stay those of the headers held, whatever came and went.
    #[test]
    fn derived_the_indexes_are_those_a_new_tree_would_make() {
        let fork = header_on(BlockHash::from_hash(Hash256::ZERO), 0).block_hash();
        let mut tree = HeaderTree::new();
        let first = announced_by(1, branch_on(fork, FORK_WORK, 30, 1));
        let on_its_middle = first[14].header.block_hash();
        let second = announced_by(2, branch_on(on_its_middle, FORK_WORK + 15, 5, 2));
        for header in first.iter().chain(&second) {
            tree.insert(*header).unwrap();
        }
        tree.remove(&first[0].header.block_hash());
        tree.mark_invalid_with_descendants(&second[2].header.block_hash());
        tree.insert_past_the_bound(first[0]);
        tree.remove(&first[29].header.block_hash());

        let mut made_anew = HeaderTree::new();
        for (block_hash, held) in tree.entries() {
            made_anew.attach(*block_hash, *held);
        }

        assert_eq!(tree.shares, made_anew.shares);
        assert_eq!(tree.children, made_anew.children);
        assert_eq!(tree.valid_by_work, made_anew.valid_by_work);
        let ends: Vec<BlockHash> = tree.shares.ends.iter().map(|(_, end)| *end).collect();
        assert_eq!(
            ends,
            vec![second[4].header.block_hash(), first[28].header.block_hash()]
        );
    }
}
