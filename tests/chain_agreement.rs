//! The node keeps three structures of every header beside its header chain: the block index, the
//! chain published to the interfaces and the chain served to the peers.

mod support;

use bitcoin2050::chain::ChainName;
use bitcoin2050::chain_work::ChainWork;
use bitcoin2050::served_chain::{ActiveChainView, HeadersAnswer, ServedChain};
use bitcoin2050::services::chain_view::{ChainEntry, ChainPlace, OffChainStatus, PublishedChain};
use bitcoin2050::storage::block_index::BlockIndex;
use bitcoin2050_p2p::constants::PROTOCOL_VERSION;
use bitcoin2050_p2p::message::{BlockLocator, GetHeadersMessage};
use bitcoin2050_primitives::{BlockHash, BlockHeader, ByteReader, Hash256};
use support::RegtestChain;

/// Blocks both branches share, after the genesis block.
const COMMON_BLOCKS: u32 = 10;
/// Blocks of the old branch past the fork, and of the new one (one more: it wins).
const OLD_BRANCH_BLOCKS: u32 = 3;
const NEW_BRANCH_BLOCKS: u32 = 4;
/// A block time no other block of the test chain has, so that the new branch's first block differs
/// from the old one's.
const NEW_BRANCH_TIME: u32 = 1_700_000_000;

/// The headers of `chain`, from the genesis block.
fn headers_of(chain: &RegtestChain) -> Vec<BlockHeader> {
    chain
        .block_bytes()
        .iter()
        .map(|bytes| BlockHeader::decode(&mut ByteReader::new(bytes)).unwrap())
        .collect()
}

/// The old branch's headers, the new branch's, and the height of their last common block.
fn branches() -> (Vec<BlockHeader>, Vec<BlockHeader>, u32) {
    let mut common = RegtestChain::new();
    common.mine_empty_blocks(COMMON_BLOCKS);
    let mut old_branch = common.clone();
    old_branch.mine_empty_blocks(OLD_BRANCH_BLOCKS);
    let mut new_branch = common.clone();
    new_branch.mine_at_time(NEW_BRANCH_TIME);
    new_branch.mine_empty_blocks(NEW_BRANCH_BLOCKS - 1);
    (
        headers_of(&old_branch),
        headers_of(&new_branch),
        common.tip_height(),
    )
}

/// The published entry of `header` at `height`, active.
fn active_entry(header: BlockHeader, height: u32) -> ChainEntry {
    ChainEntry {
        block_hash: header.block_hash(),
        header,
        height,
        chain_work: ChainWork::from_u128(u128::from(height) + 1),
        transaction_count: 1,
        block_position: None,
        undo_position: None,
        place: ChainPlace::Active,
    }
}

/// What the served chain answers a peer asking for headers from the genesis block.
fn served_headers(served: &ServedChain, genesis: BlockHash) -> Vec<BlockHash> {
    let request = GetHeadersMessage {
        locator_version: PROTOCOL_VERSION,
        locator: BlockLocator::new(vec![genesis]).unwrap(),
        stop_hash: BlockHash::from_hash(Hash256::ZERO),
    };
    let HeadersAnswer::Headers { headers, .. } = served.answer_getheaders(&request) else {
        panic!("the served chain ignored a request from the genesis block");
    };
    headers.iter().map(BlockHeader::block_hash).collect()
}

/// After a reorganisation from the old branch to the new one, the published chain, the served chain
/// and the block index agree with the new branch at every height.
#[test]
fn derived_published_served_and_indexed_chains_agree_after_a_reorganisation() {
    let (old_headers, new_headers, fork_height) = branches();
    let branch_start = usize::try_from(fork_height + 1).unwrap();
    let mut index = BlockIndex::default();
    for (height, header) in (0_u32..).zip(&old_headers) {
        index.add_header(height, *header);
    }
    for (height, header) in (fork_height + 1..).zip(&new_headers[branch_start..]) {
        index.add_header(height, *header);
    }
    let published = PublishedChain::new(ChainName::Regtest, None);
    let old_entries: Vec<ChainEntry> = (0_u32..)
        .zip(&old_headers)
        .map(|(height, header)| active_entry(*header, height))
        .collect();
    published.publish_all(&old_entries, Vec::new());
    let served = ServedChain::new(ChainWork::ZERO, None);
    served.publish(ActiveChainView {
        heights: bitcoin2050_p2p::shared_block_heights::SharedBlockHeights::recording(
            &old_headers.clone().into(),
        ),
        headers: old_headers.clone().into(),
        positions: vec![None; old_headers.len()],
        active_tip_work: ChainWork::from_u128(1),
    });

    for _ in 0..OLD_BRANCH_BLOCKS {
        published.pop_active(OffChainStatus::ValidFork);
        served.pop_active_block(ChainWork::from_u128(1));
    }
    for (height, header) in (fork_height + 1..).zip(&new_headers[branch_start..]) {
        published.push_active(active_entry(*header, height));
        served.push_active_block(*header, None, ChainWork::from_u128(2));
    }

    let new_hashes: Vec<BlockHash> = new_headers.iter().map(BlockHeader::block_hash).collect();
    for (height, block_hash) in (0_u32..).zip(&new_hashes) {
        assert_eq!(published.active_at(height).unwrap().block_hash, *block_hash);
        let entry = published.entry_of(block_hash).unwrap();
        assert_eq!((entry.height, entry.place), (height, ChainPlace::Active));
        assert_eq!(index.entry(block_hash).unwrap().height, height);
    }
    assert_eq!(
        served_headers(&served, new_hashes[0]),
        new_hashes[1..].to_vec()
    );
    for (height, header) in (fork_height + 1..).zip(&old_headers[branch_start..]) {
        let block_hash = header.block_hash();
        let entry = published.entry_of(&block_hash).unwrap();
        assert_eq!(entry.place, ChainPlace::OffChain(OffChainStatus::ValidFork));
        assert_eq!(index.entry(&block_hash).unwrap().height, height);
    }
}
