//! The compact records of the blocks of a batch, made on a few threads at once before the storage
//! writes them one after the other, in order.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use crate::storage::block_encoding::{CompactBlockData, RecordCompressor};
use crate::storage::record_preparation::PreparedBlockRecord;

/// The threads that make the records of a batch: the validation keeps the others.
const RECORD_THREADS: usize = 4;
/// The bytes of blocks under which one thread does it sooner than several start: a batch of the
/// first years.
const LEAST_SHARED_BYTES: usize = 1 << 20;
/// The threads' name, as the system shows it.
const RECORD_THREAD_NAME: &str = "b2050-records";

/// What makes the records of a batch, its compressors kept from batch to batch.
#[derive(Default)]
pub(crate) struct BatchRecords {
    compressors: Vec<RecordCompressor>,
}

impl BatchRecords {
    /// The record of each block of `blocks`, in their order.
    pub(crate) fn make(&mut self, blocks: &[Vec<u8>]) -> Vec<Option<PreparedBlockRecord>> {
        let mut records: Vec<Option<PreparedBlockRecord>> = Vec::with_capacity(blocks.len());
        records.resize_with(blocks.len(), || None);
        let batch_bytes: usize = blocks.iter().map(Vec::len).sum();
        if blocks.len() < 2 || batch_bytes < LEAST_SHARED_BYTES {
            return records;
        }
        self.compressors
            .resize_with(RECORD_THREADS, RecordCompressor::new);
        for (position, compact) in made_by_all(&mut self.compressors, blocks) {
            if let Some(record) = records.get_mut(position) {
                *record = Some(PreparedBlockRecord::made(compact));
            }
        }
        records
    }
}

/// The record of each block of `blocks`, not compressed, in their order: little more than a copy, which
/// one thread makes.
pub(crate) fn uncompressed_records(blocks: &[Vec<u8>]) -> Vec<Option<PreparedBlockRecord>> {
    let mut records = Vec::with_capacity(blocks.len());
    for block_bytes in blocks {
        records.push(CompactBlockData::uncompressed(block_bytes).map(PreparedBlockRecord::made));
    }
    records
}

/// The records of `blocks`, each with its position, one thread for each of `compressors`.
fn made_by_all(
    compressors: &mut [RecordCompressor],
    blocks: &[Vec<u8>],
) -> Vec<(usize, CompactBlockData)> {
    let next_position = AtomicUsize::new(0);
    let mut all_made = Vec::with_capacity(blocks.len());
    thread::scope(|scope| {
        let mut workers = Vec::with_capacity(compressors.len());
        for compressor in compressors {
            let position = &next_position;
            let started = thread::Builder::new()
                .name(RECORD_THREAD_NAME.to_owned())
                .spawn_scoped(scope, move || made_by_one(compressor, blocks, position));
            match started {
                Ok(worker) => workers.push(worker),
                Err(error) => {
                    crate::log_warning!("the thread {RECORD_THREAD_NAME} could not start: {error}");
                }
            }
        }
        for worker in workers {
            match worker.join() {
                Ok(made) => all_made.extend(made),
                Err(_panic) => {
                    crate::log_warning!("the thread {RECORD_THREAD_NAME} ended in a panic");
                }
            }
        }
    });
    all_made
}

/// The records of the blocks one thread took, the next one each time.
fn made_by_one(
    compressor: &mut RecordCompressor,
    blocks: &[Vec<u8>],
    next_position: &AtomicUsize,
) -> Vec<(usize, CompactBlockData)> {
    let mut made = Vec::new();
    loop {
        let position = next_position.fetch_add(1, Ordering::Relaxed);
        let Some(block_bytes) = blocks.get(position) else {
            return made;
        };
        made.push((position, compressor.compact_block(block_bytes)));
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    reason = "a failure is the test failure, with its location"
)]
mod tests {
    use bitcoin2050_block_codec::{RecordError, StoredBlockError};

    use super::{BatchRecords, LEAST_SHARED_BYTES, uncompressed_records};
    use crate::storage::block_encoding::{CompactRecordError, RecordCompressor, decode_block_data};

    /// `count` blocks of as many bytes together as are shared at least, each one its own.
    fn blocks_worth_sharing(count: u8) -> Vec<Vec<u8>> {
        let block_bytes = LEAST_SHARED_BYTES / usize::from(count) + 1;
        let mut blocks = Vec::new();
        for number in 0..count {
            let mut block = vec![number; block_bytes];
            for (position, byte) in block.iter_mut().enumerate().step_by(7) {
                *byte = byte.wrapping_add(position.to_le_bytes()[0]);
            }
            blocks.push(block);
        }
        blocks
    }

    /// Each block has its record, in the blocks' order, whichever thread made it: the bytes one
    /// compressor makes of them one after the other.
    #[test]
    fn passing_the_records_are_those_one_thread_makes_in_order() {
        let blocks = blocks_worth_sharing(23);
        let mut alone = RecordCompressor::new();

        let records = BatchRecords::default().make(&blocks);

        assert_eq!(records.len(), blocks.len());
        for (block, record) in blocks.iter().zip(records) {
            assert_eq!(record.unwrap().wait(), Some(alone.compact_block(block)));
        }
    }

    /// A batch of nearly empty blocks, one block, or none: left to the storage.
    #[test]
    fn neutral_a_batch_too_small_to_share_is_left_to_the_storage() {
        let small = vec![vec![1_u8; 216]; 250];
        let one_large = vec![vec![1_u8; LEAST_SHARED_BYTES]];
        let mut maker = BatchRecords::default();

        assert!(maker.make(&small).iter().all(Option::is_none));
        assert!(maker.make(&one_large).iter().all(Option::is_none));
        assert!(maker.make(&[]).is_empty());
        assert!(maker.compressors.is_empty());
    }

    /// Read back, each record gives its block; and a second batch, made with the compressors of the
    /// first, is the same as made alone.
    #[test]
    fn inverse_each_record_reads_back_to_its_block() {
        let blocks = blocks_worth_sharing(5);
        let mut maker = BatchRecords::default();

        let _first_batch = maker.make(&blocks);
        for (block, record) in blocks.iter().zip(maker.make(&blocks)) {
            let compact = record.unwrap().wait().unwrap();
            assert!(compact.is_made_from(block));
            assert_eq!(decode_block_data(&compact.into_data()).unwrap(), *block);
        }
    }

    /// A block soon deleted is stored as it is, and read back like any other, the smallest included.
    #[test]
    fn inverse_an_uncompressed_record_reads_back_to_its_block() {
        let mut blocks = blocks_worth_sharing(3);
        blocks.push(vec![0x11; 81]);

        for (block, record) in blocks.iter().zip(uncompressed_records(&blocks)) {
            let compact = record.unwrap().wait().unwrap();
            assert!(compact.is_made_from(block));
            let data = compact.into_data();
            assert!(data.len() > block.len());
            assert_eq!(decode_block_data(&data).unwrap(), *block);
        }
    }

    /// One bit changed on the disk is found, as in a compressed record.
    #[test]
    fn breaking_a_damaged_uncompressed_record_is_refused() {
        let blocks = blocks_worth_sharing(2);
        let record = uncompressed_records(&blocks).swap_remove(1).unwrap();
        let mut data = record.wait().unwrap().into_data();
        let middle = data.len() / 2;
        data[middle] ^= 1;

        let refusal = decode_block_data(&data);
        assert!(
            matches!(
                refusal,
                Err(CompactRecordError::Stored(StoredBlockError::Record(
                    RecordError::ChecksumMismatch { .. }
                )))
            ),
            "{refusal:?}"
        );
    }
}
