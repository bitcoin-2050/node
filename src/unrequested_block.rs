//! A block that nobody asked for, during the first synchronization. The node asks for each block it needs, so this one is not
//! taken; its sender stays, and only a block after one that the node does not know is a fault.

use bitcoin2050_p2p::constants::V1_HEADER_SIZE_BYTES;
use bitcoin2050_primitives::{BlockHash, BlockHeader, ByteReader};

use crate::block_download::DownloadError;
use crate::misbehaviour::DropCause;

/// Why the sender of the block in `payload` is left: its header does not read, or neither the block nor its parent is one
/// that `is_known`. `None` when it is no fault.
pub(crate) fn fault_of_unrequested_block(
    payload: &[u8],
    is_known: impl Fn(&BlockHash) -> bool,
) -> Option<DropCause> {
    let header = BlockHeader::decode(&mut ByteReader::new(payload)).ok();
    let received = header.map(|header| header.block_hash());
    let is_block_known = received.is_some_and(|block_hash| is_known(&block_hash));
    let is_parent_known = header.is_some_and(|header| is_known(&header.previous_block_hash));
    if is_block_known || is_parent_known {
        return None;
    }
    let unrequested = DownloadError::UnrequestedBlock { received };
    Some(DropCause::Download(unrequested))
}

/// The bytes that a message of `payload` took on the line, or three more on an encrypted one.
pub(crate) fn line_bytes_of(payload: &[u8]) -> u64 {
    let line_bytes = payload.len().saturating_add(V1_HEADER_SIZE_BYTES);
    u64::try_from(line_bytes).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{BlockHash, BlockHeader, ByteReader};

    use super::fault_of_unrequested_block;
    use crate::block_download::DownloadError;
    use crate::chain::ChainName;
    use crate::genesis::genesis_block_bytes;
    use crate::misbehaviour::DropCause;

    fn header_of(payload: &[u8]) -> BlockHeader {
        BlockHeader::decode(&mut ByteReader::new(payload)).unwrap()
    }

    fn left_for(received: Option<BlockHash>) -> DropCause {
        DropCause::Download(DownloadError::UnrequestedBlock { received })
    }

    #[test]
    fn passing_a_block_after_a_known_one_is_no_fault() {
        let block = genesis_block_bytes(ChainName::Regtest);
        let parent = header_of(&block).previous_block_hash;

        let fault = fault_of_unrequested_block(&block, |hash| *hash == parent);

        assert_eq!(fault, None);
    }

    #[test]
    fn neutral_a_block_already_known_is_no_fault() {
        let block = genesis_block_bytes(ChainName::Regtest);
        let block_hash = header_of(&block).block_hash();

        let fault = fault_of_unrequested_block(&block, |hash| *hash == block_hash);

        assert_eq!(fault, None);
    }

    #[test]
    fn breaking_a_block_after_one_that_nobody_knows_is_a_fault() {
        let block = genesis_block_bytes(ChainName::Regtest);
        let block_hash = header_of(&block).block_hash();

        let fault = fault_of_unrequested_block(&block, |_| false);

        assert_eq!(fault, Some(left_for(Some(block_hash))));
    }

    #[test]
    fn breaking_bytes_too_few_for_a_header_are_a_fault() {
        let fault = fault_of_unrequested_block(&[0; 79], |_| true);

        assert_eq!(fault, Some(left_for(None)));
    }
}
