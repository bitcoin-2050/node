//! The bytes a peer sends as a `block`, taken as the node takes them:
//! `receipt_check::check_copy_on_receipt`, which took over and decodes the copy once.

#![no_main]

use bitcoin2050::block_download::DownloadError;
use bitcoin2050::receipt_check::{CopyRefusal, ExpectedBlock, check_copy_on_receipt};
use bitcoin2050_consensus::Network;
use bitcoin2050_primitives::{Block, BlockHash, BlockHeader, BlockView, ByteReader, Hash256};
use libfuzzer_sys::fuzz_target;

/// The height given to the check: it only appears in the errors, and chooses no rule.
const ANY_HEIGHT: u32 = 7;

fuzz_target!(|input: &[u8]| {
    let Some((selector, payload)) = input.split_first() else {
        return;
    };
    let own_header_hash = BlockHeader::decode(&mut ByteReader::new(payload))
        .ok()
        .map(|header| header.block_hash());
    let fixed_hash = BlockHash::from_hash(Hash256::from_bytes([*selector; 32]));
    let expected_hash = match own_header_hash {
        Some(block_hash) if selector % 2 == 0 => block_hash,
        Some(_) | None => fixed_hash,
    };
    let expected = ExpectedBlock {
        chain: Network::Regtest,
        height: ANY_HEIGHT,
        block_hash: expected_hash,
        contextual: None,
    };
    let copy = match check_copy_on_receipt(payload.to_vec(), &expected) {
        Ok(copy) => copy,
        Err(CopyRefusal::NotTheBlock(DownloadError::UnexpectedBlock { received, .. })) => {
            assert_ne!(
                received, expected_hash,
                "a refused header is another block's"
            );
            return;
        }
        Err(_) => return,
    };
    let block_bytes = &copy.bytes;
    assert!(
        payload.starts_with(block_bytes),
        "the kept bytes are the payload's start"
    );
    let mut reader = ByteReader::new(block_bytes);
    let decoded = BlockView::decode(&mut reader);
    assert!(decoded.is_ok(), "the kept bytes decode as a block");
    assert_eq!(
        reader.unread_byte_count(),
        0,
        "the kept bytes are the block, no more"
    );
    let header = BlockHeader::decode(&mut ByteReader::new(block_bytes));
    assert_eq!(
        header
            .map(|decoded_header| decoded_header.block_hash())
            .ok(),
        Some(expected_hash)
    );
    let owned = Block::decode_exact_with_identifiers(block_bytes);
    assert_eq!(
        owned.ok().as_ref(),
        Some(&copy.decoded),
        "one decoding, the owned one's block"
    );
});
