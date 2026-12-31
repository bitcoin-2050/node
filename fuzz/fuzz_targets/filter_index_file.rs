//! The basic block filter index's file as the node reads it back at the start
//! (`bitcoin2050::block_filter_index::read_index_file`) on any bytes the file could hold: it never
//! panics, and what it keeps is what the index writes.

#![no_main]

use std::io::Cursor;

use bitcoin2050::block_filter_index::{
    IndexFileReading, IndexRecord, encode_index_record, read_index_file,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    let Ok(reading) = read_index_file(Cursor::new(input)) else {
        return;
    };
    let kept = usize::try_from(reading.valid_length)
        .ok()
        .and_then(|valid_length| input.get(..valid_length));
    assert!(kept.is_some(), "the whole records lie inside the file");
    let kept = kept.unwrap_or_default();
    assert_eq!(
        written_again(&reading, input),
        kept,
        "the records encode back to the bytes they were read from"
    );
    let read_again = read_index_file(Cursor::new(kept)).ok();
    assert_eq!(
        read_again.map(|again| again.places),
        Some(reading.places),
        "the whole records alone read the same"
    );
});

/// The file the index writes for the records read in `input`.
fn written_again(reading: &IndexFileReading, input: &[u8]) -> Vec<u8> {
    let mut written = Vec::new();
    for (block_hash, place) in &reading.places {
        let filter = usize::try_from(place.filter_offset)
            .ok()
            .and_then(|offset| input.get(offset..)?.get(..place.filter_length));
        assert!(filter.is_some(), "a filter lies inside the file");
        written.extend_from_slice(&encode_index_record(&IndexRecord {
            block_hash: *block_hash,
            height: place.height,
            header: place.header,
            filter: filter.unwrap_or_default().to_vec(),
        }));
    }
    written
}
