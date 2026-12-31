//! The hashes of the blocks of one chain, read from its headers: each header holds the hash of the block before it, so that
//! the last one alone is hashed.

use bitcoin2050_p2p::chunked_headers::ChunkedHeaders;
use bitcoin2050_primitives::BlockHash;

/// The hash of the block at `height` of the chain whose `headers`, from the genesis block, follow one another.
#[must_use]
pub(crate) fn hash_at(headers: &ChunkedHeaders, height: u32) -> Option<BlockHash> {
    let position = usize::try_from(height).ok()?;
    let header = headers.get(position)?;
    let next = headers.get(position.saturating_add(1));
    Some(next.map_or_else(|| header.block_hash(), |next| next.previous_block_hash))
}

/// Whether the block at `height` of that chain is `block_hash`.
#[must_use]
pub(crate) fn is_block_at(headers: &ChunkedHeaders, height: u32, block_hash: &BlockHash) -> bool {
    hash_at(headers, height).is_some_and(|found| found == *block_hash)
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{BlockHeader, Hash256, MerkleRoot};

    use super::*;

    const CHAIN_LENGTH: u32 = 12;

    fn chain() -> ChunkedHeaders {
        let mut headers = ChunkedHeaders::default();
        let mut previous_block_hash = BlockHash::from_hash(Hash256::ZERO);
        for nonce in 0..CHAIN_LENGTH {
            let header = BlockHeader {
                version: 4,
                previous_block_hash,
                merkle_root: MerkleRoot::from_hash(Hash256::ZERO),
                time: 1_700_000_000,
                bits: 0x207f_ffff,
                nonce,
            };
            previous_block_hash = header.block_hash();
            headers.push(header);
        }
        headers
    }

    fn hashed_at(headers: &ChunkedHeaders, height: u32) -> BlockHash {
        headers
            .get(height.try_into().unwrap())
            .unwrap()
            .block_hash()
    }

    #[test]
    fn passing_each_block_has_the_hash_of_its_header() {
        let headers = chain();

        for height in 0..CHAIN_LENGTH {
            let hash = hashed_at(&headers, height);

            assert_eq!(hash_at(&headers, height), Some(hash));
            assert!(is_block_at(&headers, height, &hash));
        }
    }

    #[test]
    fn breaking_no_block_stands_past_the_last_one() {
        let headers = chain();
        let last_hash = hashed_at(&headers, CHAIN_LENGTH - 1);

        assert_eq!(hash_at(&headers, CHAIN_LENGTH), None);
        assert!(!is_block_at(&headers, CHAIN_LENGTH, &last_hash));
        assert_eq!(hash_at(&ChunkedHeaders::default(), 0), None);
    }

    #[test]
    fn neutral_a_block_is_at_no_other_height() {
        let headers = chain();
        let hash = hashed_at(&headers, 5);

        for height in (0..CHAIN_LENGTH).filter(|height| *height != 5) {
            assert!(!is_block_at(&headers, height, &hash));
        }
    }

    /// The block that becomes the last one has no header after it any more.
    #[test]
    fn inverse_a_chain_cut_short_keeps_the_hashes_of_what_is_left() {
        let mut headers = chain();
        let hash = hashed_at(&headers, 7);

        headers.truncate(8);

        assert_eq!(hash_at(&headers, 7), Some(hash));
        assert_eq!(hash_at(&headers, 8), None);
    }

    #[test]
    fn derived_another_branch_after_a_block_leaves_its_hash() {
        let mut headers = chain();
        let hash = hashed_at(&headers, 7);
        let first_of_the_branch = BlockHeader {
            previous_block_hash: hash,
            nonce: 1_000,
            ..*headers.get(8).unwrap()
        };

        headers.truncate(8);
        headers.push(first_of_the_branch);

        assert_eq!(hash_at(&headers, 7), Some(hash));
        assert_eq!(hash_at(&headers, 8), Some(first_of_the_branch.block_hash()));
    }
}
