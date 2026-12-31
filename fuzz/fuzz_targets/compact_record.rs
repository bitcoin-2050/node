//! `storage::block_encoding`, the compact records of the node's block and undo files, on any bytes.

#![no_main]

use bitcoin2050::storage::block_encoding::{RecordCompressor, decode_block_data, decode_undo_data};
use libfuzzer_sys::fuzz_target;

/// The largest block consensus allows, in bytes (BIP141: a block's size never exceeds its weight).
const MAX_BLOCK_SIZE_BYTES: usize = 4_000_000;

fuzz_target!(|input: &[u8]| {
    let Some((choice, bytes)) = input.split_first() else {
        return;
    };
    if choice % 2 == 0 {
        if let Ok(block) = decode_block_data(bytes) {
            assert!(
                block.len() <= MAX_BLOCK_SIZE_BYTES,
                "a block past the consensus bound"
            );
        }
        // Any verdict is acceptable for undo data: only the absence of a panic is checked.
        let _verdict_only = decode_undo_data(bytes);
        return;
    }
    let mut compressor = RecordCompressor::new();
    let block_data = compressor.block_data(bytes);
    assert_eq!(
        decode_block_data(&block_data).as_deref(),
        Ok(bytes),
        "block record"
    );
    let undo_data = compressor.undo_data(bytes);
    assert_eq!(
        decode_undo_data(&undo_data).as_deref(),
        Ok(bytes),
        "undo record"
    );
});
