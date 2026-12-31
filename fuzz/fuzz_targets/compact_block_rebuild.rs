//! The node's compact-block path (BIP152) on any input, as a peer can drive it.

#![no_main]

use bitcoin2050::block_reconstruction::{MempoolCandidates, PartialBlock, RebuildContext};
use bitcoin2050::compact_block::{BlockTransactions, HeaderAndShortIds};
use bitcoin2050_consensus::Network;
use bitcoin2050_primitives::{Block, ByteReader};
use libfuzzer_sys::fuzz_target;

/// The bytes of the length of the `cmpctblock` payload.
const LENGTH_BYTES: usize = 2;

fuzz_target!(|input: &[u8]| {
    let Some((length_bytes, rest)) = input.split_first_chunk::<LENGTH_BYTES>() else {
        return;
    };
    let compact_length = usize::from(u16::from_le_bytes(*length_bytes)).min(rest.len());
    let (compact_bytes, answer_bytes) = rest.split_at(compact_length);
    let Ok(compact) = HeaderAndShortIds::decode(&mut ByteReader::new(compact_bytes)) else {
        return;
    };
    let Ok(partial) = PartialBlock::from_compact_block(&compact, &MempoolCandidates::empty())
    else {
        return;
    };
    let missing = partial.missing_indexes();
    assert!(
        missing.len() <= compact.transaction_count(),
        "within the block"
    );
    for pair in missing.windows(2) {
        if let [first, second] = pair {
            assert!(first < second, "increasing indexes");
        }
    }
    let received = BlockTransactions::decode(&mut ByteReader::new(answer_bytes))
        .map(|answer| answer.transactions)
        .unwrap_or_default();
    let context = RebuildContext {
        chain: Network::Regtest,
        height: 1,
    };
    if let Ok(block_bytes) = partial.fill(received, context) {
        let decoded = Block::decode_exact(&block_bytes);
        assert!(decoded.is_ok(), "a rebuilt block decodes whole");
        if let Ok(block) = decoded {
            assert_eq!(
                block.header, compact.header,
                "under the compact block's header"
            );
        }
    }
});
