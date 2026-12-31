//! Our wallet file (`bitcoin2050::wallet::storage::log_file`) on any bytes it could hold: its
//! reading never panics.

#![no_main]

use std::collections::BTreeMap;

use bitcoin2050::wallet::storage::log_file::{decode_journal, encode_journal};
use bitcoin2050_block_files::NetworkMagic;
use libfuzzer_sys::fuzz_target;

/// How many bytes of the input choose the damage: a place, and what is done there.
const DAMAGE_CHOICE_BYTES: usize = 5;

fuzz_target!(|input: &[u8]| {
    if let Ok(records) = decode_journal(input, NetworkMagic::REGTEST) {
        let rewritten = encode_journal(NetworkMagic::REGTEST, &records);
        let read_again = decode_journal(&rewritten, NetworkMagic::REGTEST);
        assert_eq!(read_again.ok(), Some(records), "the records write back");
    }
    check_damaged_journal(input);
});

/// A journal of one record made of `input`, damaged as `input` says.
fn check_damaged_journal(input: &[u8]) {
    let Some((choice, value)) = input.split_first_chunk::<DAMAGE_CHOICE_BYTES>() else {
        return;
    };
    let [place_0, place_1, place_2, place_3, change] = *choice;
    let records = BTreeMap::from([(b"key".to_vec(), value.to_vec())]);
    let mut contents = encode_journal(NetworkMagic::REGTEST, &records);
    let place = u32::from_le_bytes([place_0, place_1, place_2, place_3]);
    let position = usize::try_from(place).unwrap_or(0) % contents.len();
    if change == 0 {
        contents.truncate(position);
    } else if let Some(byte) = contents.get_mut(position) {
        *byte ^= change;
    }
    if let Ok(found) = decode_journal(&contents, NetworkMagic::REGTEST) {
        // One of the two places of the header's mark may be damaged: the records are then as they were.
        let is_as_written = found.is_empty() || found == records;
        assert!(is_as_written, "a damaged record was read");
    }
}
