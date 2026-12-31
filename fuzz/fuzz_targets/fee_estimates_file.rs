//! `fee_estimation::file`'s two decoders on any bytes a `fees/` file could hold.

#![no_main]

use bitcoin2050::fee_estimation::file::{
    decode_block_policy_file, decode_mempool_estimator_file, encode_block_policy_file,
    encode_mempool_estimator_file,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    if let Ok(parts) = decode_block_policy_file(input) {
        let written = encode_block_policy_file(&parts);
        let read_back = decode_block_policy_file(&written).expect("a written file reads back");
        assert_eq!(encode_block_policy_file(&read_back), written, "same bytes");
    }
    if let Ok((blocks, tip)) = decode_mempool_estimator_file(input) {
        let written = encode_mempool_estimator_file(&blocks, &tip);
        assert_eq!(
            decode_mempool_estimator_file(&written),
            Ok((blocks, tip)),
            "written again, read back alike"
        );
    }
});
