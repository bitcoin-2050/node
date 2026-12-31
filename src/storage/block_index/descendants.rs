//! The blocks the index holds after one of its blocks, and those of its branches.

use std::collections::{HashMap, HashSet};

use bitcoin2050_primitives::BlockHash;

use crate::storage::block_index::{BlockIndex, BlockIndexEntry};

impl BlockIndex {
    /// The blocks that may stand off a chain whose tip is at `tip_height`, the lowest first: those
    /// above it, and those of a height that several blocks share. No hash is computed, so that a
    /// start looks at the whole index in a moment.
    #[must_use]
    pub fn entries_of_shared_heights(&self, tip_height: u32) -> Vec<BlockIndexEntry> {
        let mut blocks_at: HashMap<u32, u32> = HashMap::with_capacity(self.records.len());
        for height in self.heights() {
            *blocks_at.entry(height).or_default() += 1;
        }
        let mut entries = Vec::new();
        for (place, height) in self.heights().enumerate() {
            if height > tip_height || blocks_at.get(&height) != Some(&1) {
                entries.extend(self.entry_at(place));
            }
        }
        entries.sort_by_key(|entry| entry.height);
        entries
    }

    /// `block_hash` and every block after it, each after its parent; nothing for a block it does not
    /// hold.
    #[must_use]
    pub fn with_descendants(&self, block_hash: &BlockHash) -> Vec<BlockHash> {
        let start = self
            .place_of(block_hash)
            .and_then(|place| self.records.get(place));
        let Some(start) = start else {
            return Vec::new();
        };
        let mut found = vec![*block_hash];
        let mut held: HashSet<BlockHash> = HashSet::from([*block_hash]);
        for place in self.places_above(start.height) {
            let Some(header) = self.headers.get(place) else {
                continue;
            };
            if held.contains(&header.previous_block_hash) {
                let descendant = header.block_hash();
                held.insert(descendant);
                found.push(descendant);
            }
        }
        found
    }

    /// The height of each block, by its place.
    fn heights(&self) -> impl Iterator<Item = u32> + '_ {
        (0..self.records.len())
            .filter_map(|place| self.records.get(place))
            .map(|record| record.height)
    }

    /// The places of the blocks above `height`, the lowest first.
    fn places_above(&self, height: u32) -> Vec<usize> {
        let mut by_height = Vec::new();
        for place in 0..self.records.len() {
            let record = self.records.get(place);
            if let Some(record) = record.filter(|record| record.height > height) {
                by_height.push((record.height, place));
            }
        }
        by_height.sort_unstable();
        by_height.into_iter().map(|(_, place)| place).collect()
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{BlockHash, BlockHeader, Hash256, MerkleRoot};

    use crate::storage::block_index::{BlockIndex, BlockIndexEntry};

    const EASY_BITS: u32 = 0x207f_ffff;

    /// Adds a block after `parent` at `height`, told apart by `nonce`; its hash.
    fn add(index: &mut BlockIndex, parent: BlockHash, height: u32, nonce: u32) -> BlockHash {
        let header = BlockHeader {
            version: 1,
            previous_block_hash: parent,
            merkle_root: MerkleRoot::from_hash(Hash256::ZERO),
            time: 0,
            bits: EASY_BITS,
            nonce,
        };
        index.add_header(height, header);
        header.block_hash()
    }

    /// Two branches after the same block, the second known before the end of the first.
    #[test]
    fn passing_every_branch_after_a_block_is_found_parents_first() {
        let mut index = BlockIndex::default();
        let root = add(&mut index, BlockHash::from_hash(Hash256::ZERO), 0, 0);
        let first = add(&mut index, root, 1, 1);
        let second = add(&mut index, root, 1, 2);
        let after_second = add(&mut index, second, 2, 3);
        let after_first = add(&mut index, first, 2, 4);

        assert_eq!(
            index.with_descendants(&root),
            [root, first, second, after_second, after_first]
        );
        assert_eq!(index.with_descendants(&first), [first, after_first]);
    }

    /// One chain of three blocks, a second block at its second height, and a header above its tip.
    #[test]
    fn passing_the_blocks_off_a_chain_are_among_those_of_shared_heights() {
        let mut index = BlockIndex::default();
        let root = add(&mut index, BlockHash::from_hash(Hash256::ZERO), 0, 0);
        let first = add(&mut index, root, 1, 1);
        let tip = add(&mut index, first, 2, 2);
        let above = add(&mut index, tip, 3, 3);
        let beside = add(&mut index, root, 1, 4);

        let found: Vec<_> = index
            .entries_of_shared_heights(2)
            .iter()
            .map(BlockIndexEntry::block_hash)
            .collect();
        assert_eq!(found, [first, beside, above]);
    }

    #[test]
    fn neutral_a_chain_alone_shares_no_height() {
        let mut index = BlockIndex::default();
        let root = add(&mut index, BlockHash::from_hash(Hash256::ZERO), 0, 0);
        add(&mut index, root, 1, 1);

        assert_eq!(index.entries_of_shared_heights(1), []);
    }

    #[test]
    fn neutral_a_block_with_nothing_after_it_is_alone() {
        let mut index = BlockIndex::default();
        let root = add(&mut index, BlockHash::from_hash(Hash256::ZERO), 0, 0);
        let last = add(&mut index, root, 1, 1);

        assert_eq!(index.with_descendants(&last), [last]);
    }

    #[test]
    fn breaking_an_unknown_block_has_no_descendant() {
        let index = BlockIndex::default();
        let unknown = BlockHash::from_hash(Hash256::from_bytes([7; 32]));

        assert_eq!(index.with_descendants(&unknown), []);
    }
}
