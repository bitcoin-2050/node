//! The legacy wallet file as `bitcoin2050-wallet dump` reads it, in read-only mode
//! (`bitcoin2050::tools::wallet_tool::legacy_wallet::read_wallet_records`) on any bytes a `wallet.dat`
//! could hold.

#![no_main]

use bitcoin2050::tools::wallet_tool::legacy_wallet::read_wallet_records;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    let Ok(records) = read_wallet_records(input) else {
        return;
    };
    for pair in records.windows(2) {
        if let [earlier, later] = pair {
            assert!(
                earlier.0 < later.0,
                "records come in strictly increasing key order"
            );
        }
    }
    let mut record_bytes: usize = 0;
    for (key, value) in &records {
        record_bytes = record_bytes
            .saturating_add(key.len())
            .saturating_add(value.len());
    }
    assert!(
        record_bytes <= input.len(),
        "the records hold {record_bytes} bytes, more than the file's {}",
        input.len()
    );
    assert_eq!(
        read_wallet_records(input).ok(),
        Some(records),
        "a second reading gives the same records"
    );
});
