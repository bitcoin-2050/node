//! `mempool::persistence::decode_mempool_file` on any bytes a `mempool.dat` could hold.

#![no_main]

use bitcoin2050::mempool::persistence::{decode_mempool_file, encode_mempool_file};
use bitcoin2050::storage::obfuscation::ObfuscationKey;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    let Ok(stored) = decode_mempool_file(input.to_vec()) else {
        return;
    };
    let key = ObfuscationKey::from_bytes([0x5a, 1, 2, 3, 4, 5, 6, 7]);
    let written = encode_mempool_file(&stored, key);
    assert_eq!(
        decode_mempool_file(written),
        Ok(stored),
        "written again, read back alike"
    );
});
