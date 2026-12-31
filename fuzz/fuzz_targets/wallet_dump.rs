//! The wallet dump format as `bitcoin2050-wallet createfromdump` reads it
//! (`bitcoin2050::wallet::storage::dump::DumpReader`) on any bytes a dump file could hold: it never
//! panics.

#![no_main]

use bitcoin2050::wallet::storage::dump::{DumpFormat, DumpReader, write_dump_in_order};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    let mut reader = DumpReader::new(input);
    if reader.read_header().is_err() {
        return;
    }
    let Ok(records) = reader.read_records() else {
        return;
    };
    let rewritten = write_dump_in_order(
        DumpFormat::Descriptor,
        records
            .iter()
            .map(|(key, value)| (key.as_slice(), value.as_slice())),
    );
    let mut again = DumpReader::new(rewritten.as_bytes());
    assert!(again.read_header().is_ok(), "the header writes back");
    assert_eq!(
        again.read_records().ok(),
        Some(records),
        "the records write back"
    );
});
