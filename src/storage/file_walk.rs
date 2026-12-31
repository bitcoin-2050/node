//! A block file gone through from its start to its end, without the index: each record that begins with the magic of the chain and holds a block
//! whose work is real. What is damaged is passed over, up to the next record that reads.

use bitcoin2050_obfuscation::ObfuscationKey;
use bitcoin2050_p2p::hashed_header::HashedHeader;
use bitcoin2050_p2p::proof_of_work::check_proof_of_work_of_hashed;
use bitcoin2050_primitives::constants::BLOCK_HEADER_SIZE_BYTES;
use bitcoin2050_primitives::{BlockHeader, ByteReader};

use crate::chain::ChainName;
use crate::storage::block_encoding::{
    BlockEncoding, MAX_COMPACT_BLOCK_DATA_BYTES, decode_block_data,
};
use crate::storage::block_files::RECORD_HEADER_SIZE_BYTES;
use crate::storage::flat_files::{FileError, FlatFileReader};

/// Enough of a block for its header and the number of its transactions.
const START_OF_A_BLOCK_BYTES: u32 = 80 + 9;
/// The bytes read at once where a record is looked for.
const SEARCH_BYTES: u32 = 1 << 20;

/// How the records of the files are read.
#[derive(Debug, Clone, Copy)]
pub(super) struct RecordsRead {
    pub(super) chain: ChainName,
    pub(super) key: ObfuscationKey,
}

/// A block of a file.
#[derive(Debug, Clone, Copy)]
pub(super) struct FoundBlock {
    pub(super) hashed: HashedHeader,
    pub(super) data_offset_bytes: u64,
    pub(super) data_length_bytes: u32,
    pub(super) transaction_count: u32,
}

/// What a file holds.
#[derive(Debug)]
pub(super) struct FileWalk {
    /// In the order of the file.
    pub(super) blocks: Vec<FoundBlock>,
    /// Up to the end of the last record.
    pub(super) size_bytes: u64,
    /// Whether its first block is written as it is, and not compressed.
    pub(super) is_plain_bytes: bool,
}

/// Goes through `file`, whose records are written in `encoding`, or tell it themselves.
///
/// # Errors
///
/// [`FileError`]: the disk does not give what it holds.
pub(super) fn walk_file(
    file: &FlatFileReader,
    encoding: Option<BlockEncoding>,
    records: RecordsRead,
) -> Result<FileWalk, FileError> {
    let file = RecordsOfAFile {
        file,
        encoding,
        records,
    };
    let mut walk = FileWalk {
        blocks: Vec::new(),
        size_bytes: 0,
        is_plain_bytes: false,
    };
    let mut offset_bytes = 0;
    while let Some(record) = file.next_record(offset_bytes)? {
        let Some((block, written_in)) = file.block_of(record)? else {
            offset_bytes = record.start_bytes.saturating_add(1);
            continue;
        };
        if walk.blocks.is_empty() {
            walk.is_plain_bytes = written_in == BlockEncoding::Raw;
        }
        walk.blocks.push(block);
        walk.size_bytes = record.end_bytes();
        // A length that is damaged may go over the records after this one: they are then looked for inside it.
        offset_bytes = if file.has_a_good_end(record)? {
            record.end_bytes()
        } else {
            record.data_offset_bytes()
        };
    }
    Ok(walk)
}

/// Where a record is, as its first bytes say.
#[derive(Debug, Clone, Copy)]
struct Record {
    start_bytes: u64,
    length_bytes: u32,
}

impl Record {
    fn data_offset_bytes(self) -> u64 {
        self.start_bytes
            .saturating_add(u64::from(RECORD_HEADER_SIZE_BYTES))
    }

    fn end_bytes(self) -> u64 {
        self.data_offset_bytes()
            .saturating_add(u64::from(self.length_bytes))
    }
}

struct RecordsOfAFile<'file> {
    file: &'file FlatFileReader,
    encoding: Option<BlockEncoding>,
    records: RecordsRead,
}

impl RecordsOfAFile<'_> {
    /// The first record from `offset_bytes` on whose length fits in the file; `None` past the last one.
    fn next_record(&self, offset_bytes: u64) -> Result<Option<Record>, FileError> {
        let mut from_bytes = offset_bytes;
        while let Some(start_bytes) = self.next_magic(from_bytes)? {
            if let Some(record) = self.record_at(start_bytes)? {
                return Ok(Some(record));
            }
            from_bytes = start_bytes.saturating_add(1);
        }
        Ok(None)
    }

    /// The record that starts at `start_bytes`, its magic known; `None` when it would end past the file, or is longer than any block.
    fn record_at(&self, start_bytes: u64) -> Result<Option<Record>, FileError> {
        let Some(bytes) = self.read(start_bytes, RECORD_HEADER_SIZE_BYTES)? else {
            return Ok(None);
        };
        let mut reader = ByteReader::new(&bytes);
        let length = reader
            .read_array::<4>()
            .and_then(|_magic| reader.read_u32_le());
        let Ok(length_bytes) = length else {
            return Ok(None);
        };
        let record = Record {
            start_bytes,
            length_bytes,
        };
        let is_possible = u64::from(length_bytes) <= MAX_COMPACT_BLOCK_DATA_BYTES
            && record.end_bytes() <= self.file.length_bytes();
        Ok(is_possible.then_some(record))
    }

    /// Whether `record` is followed by another one, by what was never written, or by nothing.
    fn has_a_good_end(&self, record: Record) -> Result<bool, FileError> {
        let end_bytes = record.end_bytes();
        let Some(bytes) = self.read(end_bytes, RECORD_HEADER_SIZE_BYTES)? else {
            return Ok(true);
        };
        let magic = self.records.chain.block_file_magic();
        let mut as_written = bytes.clone();
        self.records.key.apply(&mut as_written, end_bytes);
        let is_blank = as_written.iter().all(|byte| *byte == 0);
        Ok(is_blank || bytes.starts_with(magic.as_bytes()))
    }

    /// The block of `record`, and how it is written; `None` when it holds none.
    fn block_of(&self, record: Record) -> Result<Option<(FoundBlock, BlockEncoding)>, FileError> {
        if self.encoding != Some(BlockEncoding::Compact) {
            let start_length = record.length_bytes.min(START_OF_A_BLOCK_BYTES);
            let start = self.read(record.data_offset_bytes(), start_length)?;
            let plain = start.and_then(|start| self.block_starting_with(&start, record));
            if let Some(block) = plain {
                return Ok(Some((block, BlockEncoding::Raw)));
            }
        }
        if self.encoding == Some(BlockEncoding::Raw) {
            return Ok(None);
        }
        let data = self.read(record.data_offset_bytes(), record.length_bytes)?;
        let block_bytes = data.and_then(|data| decode_block_data(&data).ok());
        let block = block_bytes.and_then(|bytes| self.block_starting_with(&bytes, record));
        Ok(block.map(|block| (block, BlockEncoding::Compact)))
    }

    fn block_starting_with(&self, block_bytes: &[u8], record: Record) -> Option<FoundBlock> {
        let (header_bytes, after_it) = block_bytes.split_at_checked(BLOCK_HEADER_SIZE_BYTES)?;
        let header = BlockHeader::decode(&mut ByteReader::new(header_bytes)).ok()?;
        let hashed = HashedHeader::new(header);
        let network = self.records.chain.p2p_network();
        check_proof_of_work_of_hashed(&hashed, network).ok()?;
        let transaction_count = ByteReader::new(after_it).read_compact_size().ok()?;
        Some(FoundBlock {
            hashed,
            data_offset_bytes: record.data_offset_bytes(),
            data_length_bytes: record.length_bytes,
            transaction_count: u32::try_from(transaction_count).ok()?,
        })
    }

    /// Where the magic of the chain is next, from `offset_bytes` on.
    fn next_magic(&self, offset_bytes: u64) -> Result<Option<u64>, FileError> {
        let magic = self.records.chain.block_file_magic();
        let magic = magic.as_bytes();
        let mut from_bytes = offset_bytes;
        // Most often, the next record starts where the last one ended.
        let mut searched_bytes = RECORD_HEADER_SIZE_BYTES;
        while let Some(bytes) = self.read(from_bytes, searched_bytes)? {
            let found = bytes.windows(magic.len()).position(|bytes| bytes == magic);
            if let Some(place) = found.and_then(|place| u64::try_from(place).ok()) {
                return Ok(from_bytes.checked_add(place));
            }
            // A magic may be cut by the end of what was read.
            let last_bytes = magic.len().saturating_sub(1);
            let Ok(gone_through) = u64::try_from(bytes.len().saturating_sub(last_bytes)) else {
                return Ok(None);
            };
            from_bytes = from_bytes.saturating_add(gone_through);
            searched_bytes = SEARCH_BYTES;
        }
        Ok(None)
    }

    /// The bytes from `offset_bytes`, unmasked: `length_bytes` of them, or what is left of the file; `None` when that is less than a record.
    fn read(&self, offset_bytes: u64, length_bytes: u32) -> Result<Option<Vec<u8>>, FileError> {
        let left_bytes = self.file.length_bytes().saturating_sub(offset_bytes);
        if left_bytes < u64::from(RECORD_HEADER_SIZE_BYTES) {
            return Ok(None);
        }
        let read_bytes =
            u32::try_from(left_bytes).map_or(length_bytes, |left| left.min(length_bytes));
        let mut bytes = self.file.read_at(offset_bytes, read_bytes)?;
        self.records.key.apply(&mut bytes, offset_bytes);
        Ok(Some(bytes))
    }
}
