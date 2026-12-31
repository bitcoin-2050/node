//! The blocks that a node had, and has to connect once more. It starts behind where it was when the disk of its coins is not there, or when it is asked for
//! another form of them. Nothing was undone: whoever follows the chain waits for it, since the blocks to read again may be gone.

use bitcoin2050_primitives::BlockHash;

use super::chain_view::{ChainEntry, ChainPlace, OffChainStatus, PublishedChain};

impl PublishedChain {
    /// The block `block_hash`, when the chain goes to it from its tip. `None` for a block of the chain, of another branch, refused, or unknown.
    #[must_use]
    pub fn block_to_come(&self, block_hash: &BlockHash) -> Option<ChainEntry> {
        // Read first: a chain that grows meanwhile is met higher, never lower.
        let tip = self.tip()?;
        let block = self.entry_of(block_hash)?;
        if block.height <= tip.height {
            return None;
        }
        if !self.are_branches_known() {
            // The headers above the tip are then those of its own chain alone, hundreds of thousands during a first sync: they are not walked.
            return Some(block);
        }
        let met_at = self.first_active_under(&block)?;
        (met_at.height >= tip.height).then_some(block)
    }

    /// The first block of the chain under `block`; `None` when a block on the way is refused or unknown.
    fn first_active_under(&self, block: &ChainEntry) -> Option<ChainEntry> {
        let lowest = self.way_down_from(block).last()?;
        (lowest.place == ChainPlace::Active).then_some(lowest)
    }

    /// `block` and the blocks before it, down to the first of the chain, or to the last before one that is refused or unknown.
    fn way_down_from(&self, block: &ChainEntry) -> impl Iterator<Item = ChainEntry> {
        let not_refused =
            |entry: &ChainEntry| entry.place != ChainPlace::OffChain(OffChainStatus::Invalid);
        let first = Some(*block).filter(not_refused);
        std::iter::successors(first, move |entry| {
            if entry.place == ChainPlace::Active {
                return None;
            }
            let parent = self.entry_of(&entry.header.previous_block_hash)?;
            let is_under = parent.height < entry.height;
            is_under.then_some(parent).filter(not_refused)
        })
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{BlockHash, BlockHeader, Hash256};

    use super::super::chain_view::{ChainEntry, ChainPlace, OffChainStatus, PublishedChain};
    use crate::chain::ChainName;
    use crate::chain_work::ChainWork;
    use crate::test_blocks::{genesis_header, mined_regtest_branch, mined_regtest_headers};

    /// The node is at this height, and was at the last of its blocks before.
    const TIP_HEIGHT: u32 = 2;
    const BLOCKS_BEFORE: usize = 6;
    const ON_THE_CHAIN: ChainPlace = ChainPlace::Active;
    const CONNECTED_ONCE: ChainPlace = ChainPlace::OffChain(OffChainStatus::ValidFork);
    const REFUSED: ChainPlace = ChainPlace::OffChain(OffChainStatus::Invalid);

    fn entry_at(height: u32, header: BlockHeader, place: ChainPlace) -> ChainEntry {
        ChainEntry {
            block_hash: header.block_hash(),
            header,
            height,
            chain_work: ChainWork::from_u128(u128::from(height) + 1),
            transaction_count: 1,
            block_position: None,
            undo_position: None,
            place,
        }
    }

    /// The blocks of a node that comes back at `TIP_HEIGHT`, those above being `place_above`.
    fn blocks_with(place_above: ChainPlace) -> Vec<ChainEntry> {
        let mut headers = vec![genesis_header()];
        headers.extend(mined_regtest_headers(BLOCKS_BEFORE, 1));
        let place_at = |height| {
            if height <= TIP_HEIGHT {
                ON_THE_CHAIN
            } else {
                place_above
            }
        };
        (0..)
            .zip(headers)
            .map(|(height, header)| entry_at(height, header, place_at(height)))
            .collect()
    }

    fn published(entries: &[ChainEntry]) -> PublishedChain {
        let (active, off_chain): (Vec<ChainEntry>, Vec<ChainEntry>) = entries
            .iter()
            .partition(|entry| entry.place == ON_THE_CHAIN);
        let chain = PublishedChain::new(ChainName::Regtest, None);
        chain.publish_all(&active, off_chain);
        chain.publish_branches_known();
        chain
    }

    #[test]
    fn passing_a_node_behind_where_it_was_goes_to_the_block_it_had() {
        for status in [
            OffChainStatus::HeadersOnly,
            OffChainStatus::ValidHeaders,
            OffChainStatus::ValidFork,
        ] {
            let blocks = blocks_with(ChainPlace::OffChain(status));
            let last = blocks.last().unwrap();

            let following = published(&blocks);
            let first_sync = PublishedChain::new(ChainName::Regtest, None);
            first_sync.publish_all(&blocks[..=2], blocks[3..].to_vec());

            for chain in [following, first_sync] {
                assert_eq!(
                    chain.block_to_come(&last.block_hash),
                    Some(*last),
                    "{status:?}"
                );
            }
        }
    }

    /// The operator, or the rules, refused a block under it: the chain goes elsewhere.
    #[test]
    fn breaking_a_block_after_a_refused_one_does_not_come() {
        for refused_height in TIP_HEIGHT + 1..=6 {
            let mut blocks = blocks_with(CONNECTED_ONCE);
            for block in &mut blocks {
                if block.height == refused_height {
                    block.place = REFUSED;
                }
            }
            let last_hash = blocks.last().unwrap().block_hash;

            let to_come = published(&blocks).block_to_come(&last_hash);

            assert_eq!(to_come, None, "refused at height {refused_height}");
        }
    }

    /// A branch that was left is no more to come than a block of the chain, or one that nobody knows.
    #[test]
    fn neutral_a_block_of_the_chain_of_another_branch_or_unknown_does_not_come() {
        let mut blocks = blocks_with(CONNECTED_ONCE);
        let forked_from = blocks[1].header;
        let branch = mined_regtest_branch(&forked_from, 1, 3, 2);
        let left: Vec<ChainEntry> = (2..)
            .zip(branch)
            .map(|(height, header)| entry_at(height, header, CONNECTED_ONCE))
            .collect();
        let tip_hash = blocks[2].block_hash;
        let end_of_the_branch = left.last().unwrap();
        assert!(end_of_the_branch.height > TIP_HEIGHT);
        blocks.extend(&left);
        let unknown = BlockHash::from_hash(Hash256::from_bytes([0x5a; 32]));
        let chain = published(&blocks);

        for block_hash in [tip_hash, end_of_the_branch.block_hash, unknown] {
            assert_eq!(chain.block_to_come(&block_hash), None, "{block_hash}");
        }
        let nothing_published = PublishedChain::new(ChainName::Regtest, None);
        assert_eq!(nothing_published.block_to_come(&tip_hash), None);
    }

    /// The node connects its blocks again: the block is waited for until it is there, and no longer.
    #[test]
    fn inverse_a_block_connected_again_does_not_come_any_more() {
        let blocks = blocks_with(CONNECTED_ONCE);
        let last_hash = blocks.last().unwrap().block_hash;
        let chain = published(&blocks);
        let mut awaited = Vec::new();

        for block in &blocks[3..] {
            awaited.push(chain.block_to_come(&last_hash).is_some());
            chain.push_active(ChainEntry {
                place: ON_THE_CHAIN,
                ..*block
            });
        }

        assert_eq!(awaited, [true; 4]);
        assert_eq!(chain.block_to_come(&last_hash), None);
    }
}
