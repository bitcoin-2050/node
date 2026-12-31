//! `storage::undo::BlockUndo::decode` on any bytes the disk could hold where an undo record's data
//! stands.

#![no_main]

use bitcoin2050::storage::undo::BlockUndo;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    let Ok(undo) = BlockUndo::decode(input) else {
        return;
    };
    assert_eq!(
        undo.encode(),
        input,
        "an accepted record encodes back to its bytes"
    );
});
