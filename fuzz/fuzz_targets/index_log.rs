//! `storage::index_log::decode_log` on any bytes the block index's file could hold: it never
//! panics.

#![no_main]

use bitcoin2050::storage::index_log::decode_log;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    let Ok(contents) = decode_log(input) else {
        return;
    };
    let covered_bytes = contents
        .valid_length_bytes
        .saturating_add(contents.torn_tail_bytes);
    let input_length = u64::try_from(input.len()).unwrap_or(u64::MAX);
    assert_eq!(
        covered_bytes, input_length,
        "every byte is a batch or the torn tail"
    );
    let whole_length = usize::try_from(contents.valid_length_bytes).unwrap_or(input.len());
    let whole_bytes = input.get(..whole_length).unwrap_or(input);
    let whole_batches = decode_log(whole_bytes).map(|replayed| {
        (
            replayed.entries,
            replayed.file_infos,
            replayed.torn_tail_bytes,
        )
    });
    assert_eq!(
        whole_batches,
        Ok((contents.entries, contents.file_infos, 0)),
        "the whole batches alone replay to the same index"
    );
});
