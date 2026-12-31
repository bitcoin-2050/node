//! Tests of the hashes that the block index reads in the header of the next entry, in the five families.

use bitcoin2050_primitives::{BlockHash, BlockHeader, Hash256, MerkleRoot};

use super::BlockIndex;

/// `count` headers on `parent_hash`, those of the branch `seed`.
fn branch_on(parent_hash: BlockHash, count: u32, seed: u32) -> Vec<BlockHeader> {
    let mut headers = Vec::new();
    let mut previous_block_hash = parent_hash;
    for number in 0..count {
        let header = BlockHeader {
            version: 4,
            previous_block_hash,
            merkle_root: MerkleRoot::from_hash(Hash256::ZERO),
            time: 1_700_000_000 + number,
            bits: 0x207f_ffff,
            nonce: seed * 1_000 + number,
        };
        previous_block_hash = header.block_hash();
        headers.push(header);
    }
    headers
}

/// An index of `headers` as they come, each one block higher than the one before.
fn index_of(headers: &[BlockHeader]) -> BlockIndex {
    let mut index = BlockIndex::default();
    for (height, header) in (0_u32..).zip(headers) {
        index.add_header(height, *header);
    }
    index
}

/// Two branches of ten blocks on one block, their headers one of each in turn.
fn two_branches_in_turn() -> Vec<BlockHeader> {
    let trunk = branch_on(BlockHash::default(), 3, 1);
    let fork = trunk[2].block_hash();
    let mut headers = trunk;
    for (one, other) in branch_on(fork, 10, 2)
        .into_iter()
        .zip(branch_on(fork, 10, 3))
    {
        headers.extend([one, other]);
    }
    headers
}

fn assert_each_hash_is_that_of_its_header(index: &BlockIndex, headers: &[BlockHeader]) {
    for (place, header) in headers.iter().enumerate() {
        assert_eq!(index.hash_at(place), Some(header.block_hash()), "{place}");
        assert_eq!(index.entry(&header.block_hash()).unwrap().header, *header);
    }
    assert_eq!(index.hash_at(headers.len()), None);
}

#[test]
fn passing_the_blocks_of_a_chain_are_known_by_the_header_of_the_next_one() {
    let headers = branch_on(BlockHash::default(), 40, 1);
    let index = index_of(&headers);

    assert_each_hash_is_that_of_its_header(&index, &headers);
    assert_eq!(index.children_of_the_entry_before.len(), 39);
}

/// The entry after another is often that of a cousin, whose header holds another hash.
#[test]
fn breaking_the_header_of_another_branch_says_nothing_of_the_entry_before() {
    let headers = two_branches_in_turn();
    let index = index_of(&headers);

    assert_each_hash_is_that_of_its_header(&index, &headers);
    // The two others of the trunk, and the first block of the first branch.
    assert_eq!(index.children_of_the_entry_before.len(), 3);
}

#[test]
fn neutral_a_header_given_again_changes_no_hash() {
    let headers = two_branches_in_turn();
    let mut index = index_of(&headers);

    index.add_header(2, headers[2]);
    index.load_entry(index.entry(&headers[5].block_hash()).unwrap());

    assert_each_hash_is_that_of_its_header(&index, &headers);
}

/// From the last block to the first, as a branch is read back from its end.
#[test]
fn inverse_an_index_placed_again_knows_each_block_at_its_new_place() {
    let headers = branch_on(BlockHash::default(), 30, 1);
    let mut upside_down = BlockIndex::default();
    for (height, header) in (0_u32..30).zip(&headers).rev() {
        upside_down.add_header(height, *header);
    }
    assert_eq!(upside_down.children_of_the_entry_before.len(), 0);

    let placed = upside_down.placed_by_height();

    assert_each_hash_is_that_of_its_header(&placed, &headers);
    assert_eq!(placed.children_of_the_entry_before.len(), 29);
}

#[test]
fn derived_the_marks_are_counted_in_the_memory_of_the_index() {
    let headers = branch_on(BlockHash::default(), 200, 1);
    let index = index_of(&headers);
    let mut without_marks = index_of(&headers);
    without_marks.children_of_the_entry_before = super::MarkedPlaces::default();

    let marks_bytes = index.children_of_the_entry_before.heap_bytes();

    assert!(marks_bytes >= headers.len() / 8);
    assert_eq!(index.heap_bytes(), without_marks.heap_bytes() + marks_bytes);
    assert_each_hash_is_that_of_its_header(&without_marks, &headers);
}
