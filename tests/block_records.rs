//! The compact records of the block files: a compressor kept for long writes what a new one writes.

use bitcoin2050::storage::block_encoding::{
    CompactRecordError, RecordCompressor, decode_block_data, decode_undo_data,
};

const RECORDS_PER_SEED: u32 = 120;
/// Around the sizes where zstd changes what it does: a block of 128 KiB, a window of 2 MiB, and the
/// largest block.
const NOTABLE_SIZES: [usize; 9] = [
    0, 1, 255, 65_791, 131_071, 131_072, 131_073, 2_097_153, 4_000_000,
];

/// `xorshift64`: the same run for the same seed.
struct Draw(u64);

impl Draw {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, bound: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(bound).unwrap()).unwrap()
    }
}

/// A content of `length` bytes: noise, runs, or pieces of what came before, near and far, as the
/// scripts and keys of a block repeat.
fn content(draw: &mut Draw, length: usize) -> Vec<u8> {
    let mut bytes: Vec<u8> = Vec::with_capacity(length);
    while bytes.len() < length {
        let piece_bytes = 1 + draw.below(600);
        match draw.below(4) {
            0 => bytes.extend((0..piece_bytes).map(|_| draw.next().to_le_bytes()[0])),
            1 => bytes.resize(bytes.len() + piece_bytes, draw.next().to_le_bytes()[0]),
            _ if bytes.is_empty() => bytes.push(0),
            _ => {
                let start = draw.below(bytes.len());
                let end = (start + piece_bytes).min(bytes.len());
                bytes.extend_from_within(start..end);
            }
        }
    }
    bytes.truncate(length);
    bytes
}

fn length_of_record(draw: &mut Draw) -> usize {
    match draw.below(3) {
        0 => *NOTABLE_SIZES.get(draw.below(NOTABLE_SIZES.len())).unwrap(),
        1 => draw.below(300_000),
        _ => draw.below(3_000),
    }
}

#[test]
fn inverse_every_record_of_a_kept_compressor_gives_its_bytes_back() {
    for seed in 1..=3 {
        let mut draw = Draw(seed);
        let mut kept = RecordCompressor::new();
        for number in 0..RECORDS_PER_SEED {
            let length = length_of_record(&mut draw);
            let bytes = content(&mut draw, length);
            let place = format!("seed {seed}, record {number} of {length} bytes");

            let as_block = kept.block_data(&bytes);
            let as_undo = kept.undo_data(&bytes);

            assert_eq!(decode_block_data(&as_block).as_ref(), Ok(&bytes), "{place}");
            assert_eq!(decode_undo_data(&as_undo).as_ref(), Ok(&bytes), "{place}");
        }
    }
}

/// The masks a damaged byte is flipped by: one low bit, one high bit, every bit.
const DAMAGE_MASKS: [u8; 3] = [0x01, 0x80, 0xff];

/// How a read-back of a damaged record may end: refused, or the original bytes; never other bytes.
/// `decode` is [`decode_block_data`] or [`decode_undo_data`].
fn assert_damage_is_refused_or_identical(
    record: &[u8],
    original: &[u8],
    decode: fn(&[u8]) -> Result<Vec<u8>, CompactRecordError>,
    place: &str,
) {
    assert_eq!(
        decode(record).as_deref(),
        Ok(original),
        "{place}: undamaged"
    );
    let mut refused_count = 0_u64;
    for position in 0..record.len() {
        for mask in DAMAGE_MASKS {
            let mut damaged = record.to_vec();
            if let Some(byte) = damaged.get_mut(position) {
                *byte ^= mask;
            }
            match decode(&damaged) {
                Ok(bytes) => assert_eq!(
                    bytes, original,
                    "{place}: byte {position} flipped by {mask:#04x} gave other bytes"
                ),
                Err(_refused) => refused_count += 1,
            }
        }
    }
    // The checksum bytes alone, flipped, are always refused: a record whose every damage passed
    // would mean nothing was checked.
    let damage_count = record.len().saturating_mul(DAMAGE_MASKS.len());
    assert!(
        refused_count >= u64::try_from(DAMAGE_MASKS.len()).unwrap(),
        "{place}: {refused_count} damages refused of {damage_count}"
    );
}

/// Every byte of a stored record, damaged in turn, body included: the read-back is refused or gives
/// the block back, never another block.
#[test]
fn breaking_each_damaged_byte_of_a_record_is_refused_or_gives_the_block_back() {
    let mut draw = Draw(7);
    let mut kept = RecordCompressor::new();
    let lengths = [0_usize, 1, 32, 500, 2_000, 9_000];
    for length in lengths {
        let bytes = content(&mut draw, length);
        let place = format!("{length} bytes");

        let as_block = kept.block_data(&bytes);
        let as_undo = kept.undo_data(&bytes);

        assert_damage_is_refused_or_identical(&as_block, &bytes, decode_block_data, &place);
        assert_damage_is_refused_or_identical(&as_undo, &bytes, decode_undo_data, &place);
    }
}

#[test]
fn derived_a_kept_compressor_writes_the_record_of_a_new_one() {
    let mut draw = Draw(11);
    let mut kept = RecordCompressor::new();
    for number in 0..RECORDS_PER_SEED {
        let length = length_of_record(&mut draw);
        let bytes = content(&mut draw, length);

        let written = kept.block_data(&bytes);

        let alone = RecordCompressor::new().block_data(&bytes);
        assert!(written == alone, "record {number} of {length} bytes");
    }
}
