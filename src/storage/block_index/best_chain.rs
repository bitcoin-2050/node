//! The chain of headers of most work the index holds through one of its blocks: what a start goes
//! on from. And the last block of the chain of most work that was connected whole: where the coins
//! of a node stood.

use std::collections::HashMap;

use bitcoin2050_primitives::BlockHash;
use bitcoin2050_validation::chain::ChainTip;

use crate::chain_work::ChainWork;
use crate::storage::block_index::{BlockIndex, BlockValidity};

/// An entry above the block asked for, by height then by place: a parent stands before its
/// children.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct EntryAbove {
    height: u32,
    place: usize,
}

/// The blocks that a chain is followed through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BlocksFollowed {
    /// Every block not found invalid, known by its header alone or by more.
    NotFoundInvalid,
    /// The blocks that were connected.
    Connected,
}

impl BlocksFollowed {
    fn takes(self, validity: BlockValidity) -> bool {
        match self {
            BlocksFollowed::NotFoundInvalid => validity != BlockValidity::Failed,
            BlocksFollowed::Connected => validity == BlockValidity::Scripts,
        }
    }
}

impl BlockIndex {
    /// The places of the chain of most work that holds the block `block_hash`, no block of it above
    /// that one found invalid, from the genesis block up.
    #[must_use]
    pub fn best_chain_places_through(&self, block_hash: &BlockHash) -> Option<Vec<u32>> {
        let best_place =
            self.last_place_of_most_work(block_hash, BlocksFollowed::NotFoundInvalid)?;
        let best_hash = self.headers.get(best_place)?.block_hash();
        self.chain_places_to(&best_hash)
    }

    /// The last block of the chain of most work whose blocks above `block_hash` were all connected;
    /// `None` when none was, or when the index does not hold that block. A block connected once and
    /// left since is not taken for it: it stands after a block found invalid, or on a chain of less
    /// work.
    #[must_use]
    pub fn last_connected_above(&self, block_hash: &BlockHash) -> Option<ChainTip> {
        let start_place = self.place_of(block_hash)?;
        let last_place = self.last_place_of_most_work(block_hash, BlocksFollowed::Connected)?;
        if last_place == start_place {
            return None;
        }
        Some(ChainTip {
            height: self.records.get(last_place)?.height,
            block_hash: self.headers.get(last_place)?.block_hash(),
        })
    }

    /// The place of the last block of the chain of most work through the block `block_hash`, made
    /// above it of the blocks that `followed` takes; the place of that block when none follows it.
    fn last_place_of_most_work(
        &self,
        block_hash: &BlockHash,
        followed: BlocksFollowed,
    ) -> Option<usize> {
        let start_place = self.place_of(block_hash)?;
        let start_height = self.records.get(start_place)?.height;
        let mut work_by_place = HashMap::from([(start_place, ChainWork::ZERO)]);
        let mut best_place = start_place;
        let mut best_work = ChainWork::ZERO;
        for entry in self.entries_above(start_height, followed) {
            let Some(work) = self.work_after(entry, &work_by_place) else {
                continue;
            };
            work_by_place.insert(entry.place, work);
            if work > best_work {
                best_work = work;
                best_place = entry.place;
            }
        }
        Some(best_place)
    }

    /// The entries above `height` that `followed` takes, each after its parent.
    fn entries_above(&self, height: u32, followed: BlocksFollowed) -> Vec<EntryAbove> {
        let mut entries = Vec::new();
        for place in 0..self.records.len() {
            let Some(record) = self.records.get(place) else {
                continue;
            };
            if record.height > height && followed.takes(record.status.validity) {
                entries.push(EntryAbove {
                    height: record.height,
                    place,
                });
            }
        }
        entries.sort_unstable();
        entries
    }

    /// The work of `entry`'s chain after the block asked for, from that of its parent in
    /// `work_by_place`; `None` when its parent is not on a chain through that block.
    fn work_after(
        &self,
        entry: EntryAbove,
        work_by_place: &HashMap<usize, ChainWork>,
    ) -> Option<ChainWork> {
        let header = self.headers.get(entry.place)?;
        let parent_place = self.place_of(&header.previous_block_hash)?;
        let parent_height = self.records.get(parent_place)?.height;
        if parent_height.checked_add(1) != Some(entry.height) {
            return None;
        }
        let parent_work = work_by_place.get(&parent_place)?;
        Some(parent_work.saturating_add(ChainWork::of_bits(header.bits)))
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{BlockHash, BlockHeader, Hash256, MerkleRoot};

    use crate::storage::block_index::{BlockIndex, BlockValidity};

    /// Regtest's proof of work: the least there is.
    const EASY_BITS: u32 = 0x207f_ffff;
    /// Two hundred and fifty-six times the work of [`EASY_BITS`], about.
    const HARD_BITS: u32 = 0x1f7f_ffff;

    fn header(previous_block_hash: BlockHash, nonce: u32, bits: u32) -> BlockHeader {
        BlockHeader {
            version: 1,
            previous_block_hash,
            merkle_root: MerkleRoot::from_hash(Hash256::ZERO),
            time: 0,
            bits,
            nonce,
        }
    }

    /// Adds `count` headers of `bits` after `parent` at `parent_height`; their hashes.
    fn add_branch(
        index: &mut BlockIndex,
        (parent, parent_height): (BlockHash, u32),
        count: u32,
        bits: u32,
    ) -> Vec<BlockHash> {
        let mut hashes = Vec::new();
        let mut previous = parent;
        for step in 1..=count {
            let next = header(previous, bits.wrapping_add(step), bits);
            previous = next.block_hash();
            index.add_header(parent_height + step, next);
            hashes.push(previous);
        }
        hashes
    }

    /// An index with its genesis block alone, and that block's hash.
    fn genesis_index() -> (BlockIndex, BlockHash) {
        let mut index = BlockIndex::default();
        let genesis = header(BlockHash::from_hash(Hash256::ZERO), 0, EASY_BITS);
        let genesis_hash = genesis.block_hash();
        index.add_header(0, genesis);
        (index, genesis_hash)
    }

    fn tip_of(index: &BlockIndex, places: &[u32]) -> BlockHash {
        let last_place = places.last().copied().unwrap();
        index.header_at_place(last_place).unwrap().block_hash()
    }

    #[test]
    fn passing_the_chain_goes_on_past_the_block_to_the_last_header() {
        let (mut index, genesis_hash) = genesis_index();
        let chain = add_branch(&mut index, (genesis_hash, 0), 5, EASY_BITS);

        let places = index.best_chain_places_through(&chain[1]).unwrap();

        assert_eq!(places.len(), 6);
        assert_eq!(tip_of(&index, &places), chain[4]);
    }

    #[test]
    fn breaking_a_branch_after_an_invalid_block_is_not_followed() {
        let (mut index, genesis_hash) = genesis_index();
        let chain = add_branch(&mut index, (genesis_hash, 0), 5, EASY_BITS);
        index.update(&chain[2], |status| status.validity = BlockValidity::Failed);

        let places = index.best_chain_places_through(&genesis_hash).unwrap();

        assert_eq!(tip_of(&index, &places), chain[1]);
    }

    #[test]
    fn neutral_a_chain_that_leaves_below_the_block_changes_nothing() {
        let (mut index, genesis_hash) = genesis_index();
        let chain = add_branch(&mut index, (genesis_hash, 0), 3, EASY_BITS);
        add_branch(&mut index, (chain[0], 1), 9, HARD_BITS);

        let places = index.best_chain_places_through(&chain[2]).unwrap();

        assert_eq!(tip_of(&index, &places), chain[2]);
    }

    #[test]
    fn inverse_without_a_header_after_it_the_chain_ends_at_the_block() {
        let (mut index, genesis_hash) = genesis_index();
        let chain = add_branch(&mut index, (genesis_hash, 0), 2, EASY_BITS);
        let unknown = header(chain[1], 77, EASY_BITS).block_hash();

        let through_the_tip = index.best_chain_places_through(&chain[1]);

        assert_eq!(through_the_tip, index.chain_places_to(&chain[1]));
        assert_eq!(index.best_chain_places_through(&unknown), None);
    }

    fn connect(index: &mut BlockIndex, block_hashes: &[BlockHash]) {
        for block_hash in block_hashes {
            index.update(block_hash, |status| {
                status.validity = BlockValidity::Scripts;
            });
        }
    }

    #[test]
    fn passing_the_last_connected_block_ends_the_chain_that_was_connected() {
        let (mut index, genesis_hash) = genesis_index();
        let chain = add_branch(&mut index, (genesis_hash, 0), 5, EASY_BITS);
        connect(&mut index, &chain);

        let last = index.last_connected_above(&genesis_hash).unwrap();

        assert_eq!((last.height, last.block_hash), (5, chain[4]));
    }

    /// The operator refused the fourth block: the fifth was connected once, and is not the last.
    #[test]
    fn breaking_a_block_connected_after_a_refused_one_is_not_the_last() {
        let (mut index, genesis_hash) = genesis_index();
        let chain = add_branch(&mut index, (genesis_hash, 0), 5, EASY_BITS);
        connect(&mut index, &chain);
        index.update(&chain[3], |status| status.validity = BlockValidity::Failed);

        let last = index.last_connected_above(&genesis_hash).unwrap();

        assert_eq!((last.height, last.block_hash), (3, chain[2]));
    }

    #[test]
    fn neutral_headers_above_the_connected_blocks_change_nothing() {
        let (mut index, genesis_hash) = genesis_index();
        let chain = add_branch(&mut index, (genesis_hash, 0), 5, EASY_BITS);
        connect(&mut index, &chain[..2]);
        add_branch(&mut index, (genesis_hash, 0), 3, HARD_BITS);

        let last = index.last_connected_above(&genesis_hash).unwrap();

        assert_eq!((last.height, last.block_hash), (2, chain[1]));
    }

    #[test]
    fn inverse_without_a_connected_block_or_without_the_block_there_is_none() {
        let (mut index, genesis_hash) = genesis_index();
        let chain = add_branch(&mut index, (genesis_hash, 0), 2, EASY_BITS);
        let unknown = header(chain[1], 77, EASY_BITS).block_hash();

        assert_eq!(index.last_connected_above(&genesis_hash), None);
        assert_eq!(index.last_connected_above(&unknown), None);
    }

    /// A branch connected once and left for one of more work is higher, and is not the last.
    #[test]
    fn derived_of_two_connected_branches_the_one_of_most_work_holds_the_last() {
        let (mut index, genesis_hash) = genesis_index();
        let long = add_branch(&mut index, (genesis_hash, 0), 10, EASY_BITS);
        let hard = add_branch(&mut index, (genesis_hash, 0), 2, HARD_BITS);
        connect(&mut index, &long);
        connect(&mut index, &hard);

        let last = index.last_connected_above(&genesis_hash).unwrap();

        assert_eq!((last.height, last.block_hash), (2, hard[1]));
    }

    /// Of two connected branches of the same work, the one the index knew first, whichever was connected last.
    #[test]
    fn derived_of_two_connected_branches_of_the_same_work_the_first_known_holds_the_last() {
        let (mut index, genesis_hash) = genesis_index();
        let first = add_branch(&mut index, (genesis_hash, 0), 3, EASY_BITS);
        let second = add_branch(&mut index, (first[1], 2), 1, EASY_BITS);
        connect(&mut index, &second);
        connect(&mut index, &first);

        let last = index.last_connected_above(&genesis_hash).unwrap();

        assert_eq!((last.height, last.block_hash), (3, first[2]));
    }

    /// Work decides, not the number of blocks: two hard blocks weigh more than ten easy ones.
    #[test]
    fn derived_the_branch_of_most_work_is_taken_not_the_longest() {
        let (mut index, genesis_hash) = genesis_index();
        let long = add_branch(&mut index, (genesis_hash, 0), 10, EASY_BITS);
        let hard = add_branch(&mut index, (genesis_hash, 0), 2, HARD_BITS);

        let places = index.best_chain_places_through(&genesis_hash).unwrap();

        assert_eq!(tip_of(&index, &places), hard[1]);
        assert_ne!(tip_of(&index, &places), long[9]);
    }
}
