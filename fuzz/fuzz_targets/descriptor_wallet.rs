//! The reader of the wallet file (`bitcoin2050::tools::wallet_tool::descriptor_wallet`) on any bytes a
//! `wallet.dat` could hold.

#![no_main]

use bitcoin2050::tools::wallet_tool::descriptor_wallet::read_descriptor_wallet;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    let Ok(wallet) = read_descriptor_wallet(input) else {
        return;
    };
    let mut record_bytes = 0_usize;
    for (key, value) in &wallet.records {
        record_bytes = record_bytes
            .saturating_add(key.len())
            .saturating_add(value.len());
    }
    assert!(
        record_bytes <= input.len().saturating_mul(8),
        "bounded by the file"
    );
    assert_eq!(
        read_descriptor_wallet(input),
        Ok(wallet),
        "the same records twice"
    );
});
