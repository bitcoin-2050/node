//! The active chain while the node follows the tip: the headers of every block connected to the
//! UTXO set, from the genesis block to the tip, each with the work of the chain up to it.

use bitcoin2050_consensus::{AncestorHeader, BlockHeight, HeaderAncestry};
use bitcoin2050_p2p::chunked_headers::ChunkedHeaders;
use bitcoin2050_p2p::constants::MAX_LOCATOR_HASHES;
use bitcoin2050_p2p::header_chain::HeaderChain;
use bitcoin2050_p2p::message::{BlockLocator, MessageError};
use bitcoin2050_p2p::shared_block_heights::SharedBlockHeights;
use bitcoin2050_primitives::{BlockHash, BlockHeader};
use bitcoin2050_validation::block_times::BlockTimes;
use bitcoin2050_validation::chain::ChainTip;

use crate::chain_work::ChainWork;
use crate::chunked_list::ChunkedList;
use crate::linked_headers;

/// The entries of a locator one block apart before they spread and double.
const DENSE_LOCATOR_ENTRIES: usize = 10;

/// One block of the active chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActiveBlock {
    /// Its hash.
    pub block_hash: BlockHash,
    pub header: BlockHeader,
    /// The work of the chain from the genesis block to it, included.
    pub chain_work: ChainWork,
}

/// The blocks connected, by height. It is never copied: its works are one for each block of the chain. Whoever reads the
/// headers beside the follower takes [`ActiveChain::headers`], whose copy shares them.
///
/// ```compile_fail,E0599
/// let chain = bitcoin2050::active_chain::ActiveChain::default();
/// let copied_for_each_block = chain.clone();
/// ```
#[derive(Debug, Default)]
pub struct ActiveChain {
    /// The headers, shared with the chains they were copied from.
    headers: ChunkedHeaders,
    chain_works: ChunkedList<ChainWork>,
    /// The height of each block, by its hash, checked against the hash of the header at that
    /// height.
    heights: SharedBlockHeights,
    /// The hash of the tip, asked at every turn; that of each other block is in the header of the next one.
    tip_hash: Option<BlockHash>,
}

impl ActiveChain {
    /// The blocks of `header_chain` from the genesis block to `tip_height`: the chain the initial
    /// sync connected, its header chunks and its index of heights shared.
    #[must_use]
    pub fn from_header_chain(header_chain: HeaderChain, tip_height: u32) -> ActiveChain {
        let wanted_count = usize::try_from(tip_height)
            .unwrap_or(usize::MAX)
            .saturating_add(1);
        let block_count = wanted_count.min(header_chain.stored_header_count());
        let mut headers = header_chain.headers().clone();
        headers.truncate(block_count);
        // The header chain recorded each of these headers in its index, shared here.
        let mut active = ActiveChain {
            headers,
            chain_works: ChunkedList::new(),
            heights: header_chain.block_heights().clone(),
            tip_hash: None,
        };
        let mut chain_work = ChainWork::ZERO;
        for index in 0..block_count {
            let Some(header) = active.headers.get(index) else {
                break;
            };
            chain_work = chain_work.saturating_add(ChainWork::of_bits(header.bits));
            active.chain_works.push(chain_work);
        }
        active.headers.truncate(active.chain_works.len());
        active.tip_hash = linked_headers::hash_at(&active.headers, active.tip_height());
        drop(header_chain);
        active
    }

    /// Connects `header`, whose parent must be the tip; returns its height.
    pub fn push(&mut self, header: BlockHeader) -> u32 {
        let block_hash = header.block_hash();
        let parent_work = self.tip_work();
        let chain_work = parent_work.saturating_add(ChainWork::of_bits(header.bits));
        let height = u32::try_from(self.chain_works.len()).unwrap_or(u32::MAX);
        self.headers.push(header);
        self.chain_works.push(chain_work);
        self.heights.record(&block_hash, height);
        self.tip_hash = Some(block_hash);
        height
    }

    /// Disconnects the tip, never the genesis block; returns it with its height.
    pub fn pop_tip(&mut self) -> Option<(u32, ActiveBlock)> {
        if self.chain_works.len() <= 1 {
            return None;
        }
        let tip_height = self.tip_height();
        let tip = self.block_at(tip_height)?;
        // Its height stays in the shared index: the hash is checked against the header now at that
        // height, which is no longer this one.
        self.headers.pop();
        self.chain_works.pop();
        self.tip_hash = Some(tip.header.previous_block_hash);
        Some((tip_height, tip))
    }

    /// The height of the tip.
    #[must_use]
    pub fn tip_height(&self) -> u32 {
        u32::try_from(self.chain_works.len().saturating_sub(1)).unwrap_or(u32::MAX)
    }

    #[must_use]
    pub fn tip(&self) -> Option<ActiveBlock> {
        if self.chain_works.is_empty() {
            return None;
        }
        self.block_at(self.tip_height())
    }

    /// The tip, as the sync names it.
    #[must_use]
    pub fn tip_as_chain_tip(&self) -> Option<ChainTip> {
        let tip_height = self.tip_height();
        let tip_hash = self.hash_at(tip_height)?;
        Some(ChainTip {
            height: tip_height,
            block_hash: tip_hash,
        })
    }

    /// The work of the chain up to the tip.
    #[must_use]
    pub fn tip_work(&self) -> ChainWork {
        self.chain_works.last().copied().unwrap_or(ChainWork::ZERO)
    }

    /// The block at `height`.
    #[must_use]
    pub fn block_at(&self, height: u32) -> Option<ActiveBlock> {
        let position = usize::try_from(height).ok()?;
        let header = *self.headers.get(position)?;
        Some(ActiveBlock {
            block_hash: self.hash_at(height)?,
            header,
            chain_work: *self.chain_works.get(position)?,
        })
    }

    /// Which block is at `height`.
    #[must_use]
    pub fn hash_at(&self, height: u32) -> Option<BlockHash> {
        if self.chain_works.is_empty() || height > self.tip_height() {
            return None;
        }
        if height == self.tip_height() {
            return self.tip_hash;
        }
        linked_headers::hash_at(&self.headers, height)
    }

    /// The header of the block at `height`.
    #[must_use]
    pub fn header_at(&self, height: u32) -> Option<&BlockHeader> {
        self.headers.get(usize::try_from(height).ok()?)
    }

    /// The height of `block_hash`, when it is on the chain.
    #[must_use]
    pub fn height_of(&self, block_hash: &BlockHash) -> Option<u32> {
        self.heights.height_of(block_hash, |height| {
            self.hash_at(height) == Some(*block_hash)
        })
    }

    /// The index of heights it reads, shared with the chains its headers came from: what a chain
    /// published from it shares too.
    #[must_use]
    pub fn block_heights(&self) -> &SharedBlockHeights {
        &self.heights
    }

    /// The headers, from the genesis block, in the chunks it shares.
    #[must_use]
    pub fn headers(&self) -> &ChunkedHeaders {
        &self.headers
    }

    /// The bytes of its own: the chain works, a chunk at a time.
    #[must_use]
    pub fn heap_bytes(&self) -> usize {
        self.chain_works.heap_bytes()
    }

    /// The times of every block, from the genesis block to the tip: what BIP68 reads of the blocks
    /// before the next one.
    #[must_use]
    pub fn block_times(&self) -> BlockTimes {
        let mut times = Vec::with_capacity(self.headers.len());
        for index in 0..self.headers.len() {
            let Some(header) = self.headers.get(index) else {
                break;
            };
            times.push(header.time);
        }
        BlockTimes::new(0, times)
    }

    /// The locator of the tip: the last ten blocks one by one, then steps doubling down to the
    /// genesis block.
    ///
    /// # Errors
    ///
    /// [`MessageError`] when the locator would exceed its bound, which a chain of heights in 32
    /// bits never reaches.
    pub fn locator(&self) -> Result<BlockLocator, MessageError> {
        self.locator_from(self.tip_height())
    }

    /// The locator of the active block at `height`, as [`ActiveChain::locator`].
    ///
    /// # Errors
    ///
    /// Those of [`ActiveChain::locator`].
    pub fn locator_from(&self, height: u32) -> Result<BlockLocator, MessageError> {
        let mut hashes = Vec::new();
        let mut height = height.min(self.tip_height());
        let mut step: u32 = 1;
        while let Some(block_hash) = self.hash_at(height) {
            hashes.push(block_hash);
            if height == 0 || hashes.len() >= MAX_LOCATOR_HASHES {
                break;
            }
            height = height.saturating_sub(step);
            if hashes.len() > DENSE_LOCATOR_ENTRIES {
                step = step.saturating_mul(2);
            }
        }
        BlockLocator::new(hashes)
    }
}

/// The active chain itself, by height.
impl HeaderAncestry for ActiveChain {
    fn header_at(&self, height: BlockHeight) -> Option<AncestorHeader> {
        let header = ActiveChain::header_at(self, height.value())?;
        Some(AncestorHeader::from_header(header))
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{BlockHash, BlockHeader, Hash256, MerkleRoot};

    use bitcoin2050_consensus::{AncestorHeader, BlockHeight, HeaderAncestry};

    use super::ActiveChain;
    use crate::chain_work::ChainWork;

    const REGTEST_BITS: u32 = 0x207f_ffff;

    /// Headers linked by their parent hashes, without proof of work: the active chain does not
    /// check it, the header rules do before.
    fn linked_headers(count: u32) -> Vec<BlockHeader> {
        let mut headers = Vec::new();
        let mut previous_block_hash = BlockHash::from_hash(Hash256::ZERO);
        for nonce in 0..count {
            let header = BlockHeader {
                version: 0x2000_0000,
                previous_block_hash,
                merkle_root: MerkleRoot::from_hash(Hash256::ZERO),
                time: 1_296_688_602 + nonce,
                bits: REGTEST_BITS,
                nonce,
            };
            previous_block_hash = header.block_hash();
            headers.push(header);
        }
        headers
    }

    fn chain_of(headers: &[BlockHeader]) -> ActiveChain {
        let mut chain = ActiveChain::default();
        for header in headers {
            chain.push(*header);
        }
        chain
    }

    #[test]
    fn passing_pushed_blocks_are_found_by_height_and_hash_with_their_work() {
        let headers = linked_headers(5);
        let chain = chain_of(&headers);

        assert_eq!(chain.tip_height(), 4);
        assert_eq!(chain.height_of(&headers[3].block_hash()), Some(3));
        let one_block_work = ChainWork::of_bits(REGTEST_BITS).as_u128();
        assert_eq!(chain.tip_work().as_u128(), 5 * one_block_work);
    }

    #[test]
    fn breaking_the_genesis_block_is_never_disconnected() {
        let mut chain = chain_of(&linked_headers(1));

        assert_eq!(chain.pop_tip(), None);
        assert_eq!(chain.tip_height(), 0);
    }

    /// The locator of a short chain names every block, the tip first.
    #[test]
    fn neutral_a_short_chains_locator_names_every_block_from_the_tip() {
        let headers = linked_headers(4);
        let chain = chain_of(&headers);

        let locator = chain.locator().unwrap();

        let expected: Vec<BlockHash> = headers.iter().rev().map(BlockHeader::block_hash).collect();
        assert_eq!(locator.hashes(), expected.as_slice());
    }

    /// Disconnecting the tip then connecting it again gives the same chain.
    #[test]
    fn inverse_a_tip_popped_then_pushed_again_leaves_the_chain_as_it_was() {
        let headers = linked_headers(6);
        let mut chain = chain_of(&headers);
        let work_before = chain.tip_work();

        let (height, tip) = chain.pop_tip().unwrap();
        assert_eq!(height, 5);
        assert_eq!(chain.height_of(&tip.block_hash), None);
        chain.push(tip.header);

        assert_eq!(chain.tip_work(), work_before);
        assert_eq!(chain.height_of(&tip.block_hash), Some(5));
    }

    /// What the header rules read of the active chain is its headers' time and bits.
    #[test]
    fn derived_the_active_chain_is_an_ancestry_by_height() {
        let headers = linked_headers(4);
        let chain = chain_of(&headers);

        assert_eq!(
            HeaderAncestry::header_at(&chain, BlockHeight::new(2)),
            Some(AncestorHeader::from_header(&headers[2]))
        );
        assert_eq!(HeaderAncestry::header_at(&chain, BlockHeight::new(4)), None);
    }

    /// A header chain of more than one chunk of headers, mined, and its tip's height.
    fn mined_header_chain() -> (bitcoin2050_p2p::header_chain::HeaderChain, u32) {
        let header_count = bitcoin2050_p2p::chunked_headers::HEADER_CHUNK_LEN + 20;
        let mut header_chain = bitcoin2050_p2p::header_chain::HeaderChain::new(
            bitcoin2050_p2p::network::Network::Regtest,
        );
        header_chain
            .append(&crate::test_blocks::mined_regtest_headers(header_count, 3))
            .unwrap();
        let tip_height = header_chain.tip_height();
        (header_chain, tip_height)
    }

    /// Built from the sync's header chain, the active chain shares its header chunks, which the
    /// served chain holds too, and reads the same blocks.
    #[test]
    fn derived_the_active_chain_shares_the_chunks_of_the_header_chain() {
        let (header_chain, tip_height) = mined_header_chain();
        let served_headers = header_chain.headers().clone();
        let tip_hash = header_chain.tip_hash();

        let active = ActiveChain::from_header_chain(header_chain, tip_height);

        assert!(active.headers.shared_chunk_count(&served_headers) >= 1);
        assert_eq!(active.tip_height(), tip_height);
        assert_eq!(active.height_of(&tip_hash), Some(tip_height));
        assert_eq!(active.header_at(5), served_headers.get(5));
    }

    /// The other side of the sharing: blocks connected then disconnected on the active chain leave
    /// the served chain's headers as they were (the shared chunk copied on the first write).
    #[test]
    fn inverse_blocks_pushed_and_popped_leave_the_shared_headers_unchanged() {
        let (header_chain, tip_height) = mined_header_chain();
        let served_headers = header_chain.headers().clone();
        let served_tip = served_headers.last().copied();
        let mut active = ActiveChain::from_header_chain(header_chain, tip_height - 3);
        let next_header = *served_headers
            .get(usize::try_from(tip_height - 2).unwrap())
            .unwrap();

        active.push(next_header);
        let popped = active
            .pop_tip()
            .map(|(height, block)| (height, block.block_hash));

        assert_eq!(served_headers.last().copied(), served_tip);
        assert_eq!(
            served_headers.len(),
            usize::try_from(tip_height).unwrap() + 1
        );
        assert_eq!(popped, Some((tip_height - 2, next_header.block_hash())));
        assert_eq!(active.tip_height(), tip_height - 3);
    }

    /// The hashes come from the headers, the chain keeping no list of them: each height's hash is
    /// its header's, nothing past the tip, and a lookup by hash finds its height.
    #[test]
    fn derived_each_hash_is_its_headers_and_none_past_the_tip() {
        let headers = linked_headers(7);
        let mut chain = chain_of(&headers);

        for (height, header) in (0_u32..).zip(&headers) {
            assert_eq!(chain.hash_at(height), Some(header.block_hash()));
            assert_eq!(chain.height_of(&header.block_hash()), Some(height));
        }
        assert_eq!(chain.hash_at(7), None);
        assert_eq!(
            chain.tip_as_chain_tip().map(|tip| tip.block_hash),
            Some(headers[6].block_hash())
        );
        let (_, popped) = chain.pop_tip().unwrap();
        assert_eq!(chain.height_of(&popped.block_hash), None);
        assert_eq!(chain.hash_at(6), None);
    }
}

/// The follower's chain reading its heights in the header chain's index, which the node's chains
/// share.
#[cfg(test)]
mod shared_heights_tests {
    use bitcoin2050_p2p::header_chain::HeaderChain;
    use bitcoin2050_p2p::network::Network;

    use super::ActiveChain;
    use crate::test_blocks::mined_regtest_headers;

    /// A header chain of 30 mined headers after the genesis block.
    fn header_chain() -> HeaderChain {
        let mut chain = HeaderChain::new(Network::Regtest);
        chain.append(&mined_regtest_headers(30, 1)).unwrap();
        chain
    }

    #[test]
    fn passing_the_chain_built_from_the_header_chain_finds_every_block() {
        let headers = header_chain();
        let hashes: Vec<_> = (0..=30)
            .map(|height| headers.hash_at(height).unwrap())
            .collect();

        let active = ActiveChain::from_header_chain(headers, 30);

        for (height, block_hash) in (0_u32..).zip(&hashes) {
            assert_eq!(active.height_of(block_hash), Some(height));
        }
    }

    /// Blocks the header chain holds beyond the tip connected stay in the index, and the active
    /// chain does not take them for its own.
    #[test]
    fn breaking_a_header_beyond_the_tip_connected_is_not_an_active_block() {
        let headers = header_chain();
        let beyond = headers.hash_at(25).unwrap();

        let active = ActiveChain::from_header_chain(headers, 20);

        assert_eq!(active.tip_height(), 20);
        assert_eq!(active.height_of(&beyond), None);
        assert_eq!(active.block_heights().len(), 31);
    }

    /// Building the chain records nothing: the header chain recorded every header.
    #[test]
    fn neutral_building_from_the_header_chain_records_nothing() {
        let headers = header_chain();
        let heights = headers.block_heights().clone();
        let bytes_before = heights.heap_bytes();

        let active = ActiveChain::from_header_chain(headers, 30);

        assert!(active.block_heights().is_shared_with(&heights));
        assert_eq!(heights.len(), 31);
        assert_eq!(heights.heap_bytes(), bytes_before);
    }

    /// A tip popped then pushed again is found again, the index unchanged.
    #[test]
    fn inverse_a_tip_popped_then_pushed_again_reads_the_same_index() {
        let headers = header_chain();
        let mut active = ActiveChain::from_header_chain(headers, 30);

        let (_, tip) = active.pop_tip().unwrap();
        let while_popped = active.height_of(&tip.block_hash);
        active.push(tip.header);

        assert_eq!(while_popped, None);
        assert_eq!(active.height_of(&tip.block_hash), Some(30));
        assert_eq!(active.block_heights().len(), 31);
    }

    /// Its own bytes are the chain works alone: 16 bytes a block, under the headers' 80.
    #[test]
    fn derived_its_own_bytes_are_the_chain_works_alone() {
        let active = ActiveChain::from_header_chain(header_chain(), 30);

        assert!(active.heap_bytes() > 0);
        assert!(active.heap_bytes() < active.headers().heap_bytes());
    }
}
