//! The basic block filter index (`-blockfilterindex`).

mod headers_check;

use std::collections::HashMap;
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;

use bitcoin2050_primitives::{BlockHash, Hash256, compact_size_length_bytes, write_compact_size};

use bitcoin2050_utxo_store::held_files;

use crate::block_filter::BasicFilter;
use crate::index_end::{EndsAnIndex, IndexFault, UnreadBlock, run_to_its_end};
pub use crate::index_progress::IndexSummary;
use crate::index_progress::{ChainWait, IndexProgress, TIP_POLL, TipReach, wait_for_the_chain};
use crate::index_walk::{BlockNotRead, blocks_after, read_with_spent_coins};
use crate::services::chain_view::{ChainEntry, ChainPlace, PruneLockHolder, PublishedChain};
use crate::system_files::{PositionedBytes, naming, sync_name_of, write_all_at};
use crate::unwritten_end::{is_rest_never_written, may_have_stopped_between};

use headers_check::{CHECKED_FILE_NAME, HeadersToCheck};

/// The index's name, as `getindexinfo` lists it.
pub const BASIC_FILTER_INDEX_NAME: &str = "basic block filter index";
/// The directory of the index, beside the node's state.
pub const INDEX_DIRECTORY: &str = "indexes/blockfilter/basic";
/// The index file.
pub(crate) const INDEX_FILE_NAME: &str = "filters.dat";
/// The start of every record: "bfi2", the node's own record format, version 2.
const RECORD_MAGIC: [u8; 4] = *b"bfi2";
/// The start of the records of version 1, which had no checksum.
const FORMER_RECORD_MAGIC: [u8; 4] = *b"bfi1";
/// The largest filter a record may hold: a block of 4 MWU has fewer than 4,000,000 / 4 distinct
/// scripts of at least four bytes with their spends, each at most a few bytes of Golomb-Rice code.
const MAX_FILTER_BYTES: u64 = 4_000_000;
/// The blocks indexed at most before they are brought to the disk, far from the tip: so many are indexed again after a power cut.
const BLOCKS_BETWEEN_SYNCS: u32 = 2_048;
/// The node keeps this many blocks below an index's best block from pruning.
pub const PRUNE_LOCK_BUFFER: u32 = 10;
/// The filter hashes kept for the peers that ask again: fifty of the longest requests, 8 MB.
const MOST_FILTER_HASHES: usize = 100_000;
const HASH_BYTES: usize = 32;
/// The previous header of the genesis block's filter: all zeros.
const GENESIS_PREVIOUS_HEADER: Hash256 = Hash256::ZERO;

/// One block's entry in the index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexRecord {
    /// The block's hash.
    pub block_hash: BlockHash,
    pub height: u32,
    /// Its filter's header.
    pub header: Hash256,
    /// Its encoded filter.
    pub filter: Vec<u8>,
}

/// Why the index file does not read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IndexFileError {
    /// A record does not start with the magic.
    BadMagic {
        /// Where the record starts.
        offset_bytes: usize,
    },
    /// A record announces a filter larger than any block's.
    FilterTooLarge {
        /// The size announced.
        size_bytes: u64,
    },
    /// A filter's size is written longer than it has to be: the index never writes it so.
    SizeNotMinimal {
        /// The size announced.
        size_bytes: u64,
    },
    /// What a record says of its filter is not what was written: the disk changed it.
    Damaged {
        /// Where the record starts.
        offset_bytes: usize,
    },
}

impl fmt::Display for IndexFileError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IndexFileError::BadMagic { offset_bytes } => {
                write!(
                    formatter,
                    "the record at byte {offset_bytes} does not start as one"
                )
            }
            IndexFileError::FilterTooLarge { size_bytes } => {
                write!(
                    formatter,
                    "a filter of {size_bytes} bytes, more than any block's"
                )
            }
            IndexFileError::SizeNotMinimal { size_bytes } => {
                write!(
                    formatter,
                    "the size {size_bytes} of a filter is not written in its shortest form"
                )
            }
            IndexFileError::Damaged { offset_bytes } => {
                write!(formatter, "the record at byte {offset_bytes} is damaged")
            }
        }
    }
}

impl std::error::Error for IndexFileError {}

/// The bytes of a record before the size of its filter: the magic, the block's hash, its height, its filter's
/// header, its filter's hash.
const RECORD_FIXED_BYTES: usize = 4 + 32 + 4 + 32 + 32;
/// After the size: the start of the double SHA-256 of all that comes before it. Opening reads no filter, and knows by it that the rest is as it
/// was written; the filter's hash answers for the filter, once it is read.
const CHECKSUM_BYTES: usize = 4;
/// The longest `CompactSize`.
const MOST_SIZE_BYTES: usize = 9;
const MOST_BYTES_BEFORE_A_FILTER: usize = RECORD_FIXED_BYTES + MOST_SIZE_BYTES + CHECKSUM_BYTES;
/// A record whose filter is empty.
const SHORTEST_RECORD_BYTES: usize = RECORD_FIXED_BYTES + 1 + CHECKSUM_BYTES;

/// What an index file holds, its filters left where they are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexFileReading {
    /// Each whole record's block and place, in the file's order.
    pub places: Vec<(BlockHash, RecordPlace)>,
    /// The bytes the whole records take. The rest is a record cut by a crash.
    pub valid_length: u64,
    /// The bytes of the file.
    pub file_length: u64,
}

/// Reads an index file a record at a time, the filters skipped but for the last one, so that opening holds none of
/// them: a record cut at the end, whether the file ends with it or goes on with zeros, is left out, for the caller to cut from the file.
///
/// # Errors
///
/// [`IndexError`]: the file does not read, or holds a record that is not cut but wrong.
pub fn read_index_file(file: impl BufRead + Seek) -> Result<IndexFileReading, IndexError> {
    match read_whole_records(file)? {
        (_, Some(damage)) => Err(IndexError::File(damage)),
        (reading, None) => Ok(reading),
    }
}

/// The whole records of the file up to the first that is damaged, and what is wrong with that one.
fn read_whole_records(
    mut file: impl BufRead + Seek,
) -> Result<(IndexFileReading, Option<IndexFileError>), IndexError> {
    let file_length = file.seek(SeekFrom::End(0)).map_err(IndexError::Disk)?;
    file.rewind().map_err(IndexError::Disk)?;
    let mut places = Vec::new();
    let mut valid_length = 0;
    let mut last_record_start = 0;
    let mut damage = None;
    loop {
        match read_place(&mut file, valid_length, file_length) {
            Ok(Some((block_hash, place))) => {
                last_record_start = valid_length;
                valid_length = place.end_offset();
                places.push((block_hash, place));
            }
            Ok(None) => break,
            Err(IndexError::File(found)) => {
                let is_cut =
                    is_cut_short(&mut file, valid_length, file_length).map_err(IndexError::Disk)?;
                damage = (!is_cut).then_some(found);
                break;
            }
            Err(error) => return Err(error),
        }
    }
    // What a power cut left out may start in the filter of the last record, which nothing else reads here.
    if let Some((_block_hash, last)) = places.last()
        && !is_filter_as_written(&mut file, last).map_err(IndexError::Disk)?
    {
        places.pop();
        valid_length = last_record_start;
    }
    let reading = IndexFileReading {
        places,
        valid_length,
        file_length,
    };
    Ok((reading, damage))
}

/// Whether a power cut explains why the record at `record_start` does not read: nothing of it was written, or a start that stops with a
/// sector of the disk before its filter, and nothing after it ([`crate::unwritten_end`]).
fn is_cut_short(
    file: &mut (impl Read + Seek),
    record_start: u64,
    file_length: u64,
) -> std::io::Result<bool> {
    file.seek(SeekFrom::Start(record_start))?;
    let mut start = [0_u8; MOST_BYTES_BEFORE_A_FILTER];
    let read_bytes = read_up_to(file, &mut start)?;
    let last_written = start.iter().rposition(|byte| *byte != 0);
    let written_bytes = last_written.map_or(0, |place| place.saturating_add(1));
    let starts_as_a_record = start
        .iter()
        .take(written_bytes)
        .zip(RECORD_MAGIC)
        .all(|(written, magic)| *written == magic);
    let size_start = start.get(RECORD_FIXED_BYTES).copied().unwrap_or(0);
    let bytes_before_the_filter = RECORD_FIXED_BYTES
        .saturating_add(1)
        .saturating_add(size_bytes_after(size_start))
        .saturating_add(CHECKSUM_BYTES);
    let has_room_for_a_record = file_length >= length_of(SHORTEST_RECORD_BYTES);
    let may_be_cut = if written_bytes == 0 {
        // No write leaves less than a record in a file that has none.
        record_start > 0 || has_room_for_a_record
    } else {
        starts_as_a_record
            && may_have_stopped_between(
                record_start.saturating_add(length_of(written_bytes)),
                record_start.saturating_add(length_of(bytes_before_the_filter)),
            )
    };
    if !may_be_cut {
        return Ok(false);
    }
    let read_up_to_offset = record_start.saturating_add(length_of(read_bytes));
    is_rest_never_written(file, file_length.saturating_sub(read_up_to_offset))
}

/// Whether the filter at `place` has the hash written before it.
fn is_filter_as_written(
    file: &mut (impl Read + Seek),
    place: &RecordPlace,
) -> std::io::Result<bool> {
    let bytes_before_the_filter = HASH_BYTES.saturating_add(place.bytes_after_the_hash());
    file.seek(SeekFrom::Start(place.hash_offset()))?;
    let mut bytes = vec![0_u8; bytes_before_the_filter.saturating_add(place.filter_length)];
    file.read_exact(&mut bytes)?;
    let filter = bytes.split_off(bytes_before_the_filter);
    Ok(Hash256::double_sha256(&filter) == hash_of(&bytes))
}

/// The place of the record at `record_start`, its filter skipped; `None` when the file ends inside
/// it. The end is compared with the file's length: skipping past the end of a file succeeds.
fn read_place(
    file: &mut (impl BufRead + Seek),
    record_start: u64,
    file_length: u64,
) -> Result<Option<(BlockHash, RecordPlace)>, IndexError> {
    let mut fixed = [0_u8; RECORD_FIXED_BYTES];
    let read_bytes = read_up_to(file, &mut fixed).map_err(IndexError::Disk)?;
    let starts_as_a_record = fixed
        .iter()
        .take(read_bytes)
        .zip(RECORD_MAGIC)
        .all(|(read, magic)| *read == magic);
    if !starts_as_a_record {
        return Err(IndexError::File(IndexFileError::BadMagic {
            offset_bytes: usize::try_from(record_start).unwrap_or(usize::MAX),
        }));
    }
    if read_bytes < RECORD_FIXED_BYTES {
        return Ok(None);
    }
    let record = parse_fixed_part(&fixed);
    let Some((filter_length, size_bytes)) = read_compact_size_from(file)? else {
        return Ok(None);
    };
    if filter_length > MAX_FILTER_BYTES {
        return Err(IndexError::File(IndexFileError::FilterTooLarge {
            size_bytes: filter_length,
        }));
    }
    let mut checksum = [0_u8; CHECKSUM_BYTES];
    if read_up_to(file, &mut checksum).map_err(IndexError::Disk)? < CHECKSUM_BYTES {
        return Ok(None);
    }
    if checksum != checksum_of(&fixed, filter_length) {
        return Err(IndexError::File(IndexFileError::Damaged {
            offset_bytes: usize::try_from(record_start).unwrap_or(usize::MAX),
        }));
    }
    let place = RecordPlace {
        height: record.height,
        header: record.header,
        filter_offset: record_start
            .saturating_add(length_of(RECORD_FIXED_BYTES))
            .saturating_add(size_bytes)
            .saturating_add(length_of(CHECKSUM_BYTES)),
        filter_length: usize::try_from(filter_length).unwrap_or(usize::MAX),
    };
    if place.end_offset() > file_length {
        return Ok(None);
    }
    file.seek_relative(i64::try_from(filter_length).unwrap_or(i64::MAX))
        .map_err(IndexError::Disk)?;
    Ok(Some((record.block_hash, place)))
}

/// Whether the file starts with a record of version 1: all the others are then of that version too.
fn is_of_the_former_version(mut file: &File) -> std::io::Result<bool> {
    let mut start = [0_u8; FORMER_RECORD_MAGIC.len()];
    let read_bytes = read_up_to(&mut file, &mut start)?;
    Ok(read_bytes == start.len() && start == FORMER_RECORD_MAGIC)
}

fn length_of(byte_count: usize) -> u64 {
    u64::try_from(byte_count).unwrap_or(u64::MAX)
}

fn checksum_of(fixed: &[u8], filter_length: u64) -> [u8; CHECKSUM_BYTES] {
    let mut covered = fixed.to_vec();
    write_compact_size(&mut covered, filter_length);
    let digest = Hash256::double_sha256(&covered);
    let mut checksum = [0; CHECKSUM_BYTES];
    checksum.copy_from_slice(
        digest
            .as_bytes()
            .get(..CHECKSUM_BYTES)
            .unwrap_or(&[0; CHECKSUM_BYTES]),
    );
    checksum
}

/// What the fixed part of a record holds that the index keeps in memory.
struct FixedPart {
    block_hash: BlockHash,
    height: u32,
    header: Hash256,
}

/// What follows the magic.
fn parse_fixed_part(fixed: &[u8; RECORD_FIXED_BYTES]) -> FixedPart {
    // Its filter's hash stays in the file: thirty-two bytes a block would be held for nothing.
    let hash_bytes = fixed.get(4..36).unwrap_or(&[]);
    let height_bytes: [u8; 4] = fixed
        .get(36..40)
        .and_then(|bytes| bytes.try_into().ok())
        .unwrap_or([0; 4]);
    let header_bytes = fixed.get(40..72).unwrap_or(&[]);
    FixedPart {
        block_hash: BlockHash::from_hash(hash_of(hash_bytes)),
        height: u32::from_le_bytes(height_bytes),
        header: hash_of(header_bytes),
    }
}

/// Fills `buffer` as far as the stream goes; how many bytes it got.
fn read_up_to(reader: &mut impl Read, buffer: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0;
    while filled < buffer.len() {
        let Some(rest) = buffer.get_mut(filled..) else {
            break;
        };
        let read = reader.read(rest)?;
        if read == 0 {
            break;
        }
        filled = filled.saturating_add(read);
    }
    Ok(filled)
}

/// The bytes that follow the first one of a `CompactSize`.
fn size_bytes_after(first_byte: u8) -> usize {
    match first_byte {
        0xfd => 2,
        0xfe => 4,
        0xff => 8,
        _ => 0,
    }
}

/// A `CompactSize` from the stream and the bytes it took, `None` when the stream ends in it.
fn read_compact_size_from(reader: &mut impl Read) -> Result<Option<(u64, u64)>, IndexError> {
    let mut first = [0_u8; 1];
    if read_up_to(reader, &mut first).map_err(IndexError::Disk)? < 1 {
        return Ok(None);
    }
    let extra_bytes = size_bytes_after(first[0]);
    if extra_bytes == 0 {
        return Ok(Some((u64::from(first[0]), 1)));
    }
    let mut rest = [0_u8; 8];
    let Some(rest_slice) = rest.get_mut(..extra_bytes) else {
        return Ok(None);
    };
    if read_up_to(reader, rest_slice).map_err(IndexError::Disk)? < extra_bytes {
        return Ok(None);
    }
    let value = u64::from_le_bytes(rest);
    let size_bytes = extra_bytes.saturating_add(1);
    if compact_size_length_bytes(value) != size_bytes {
        return Err(IndexError::File(IndexFileError::SizeNotMinimal {
            size_bytes: value,
        }));
    }
    Ok(Some((value, u64::try_from(size_bytes).unwrap_or(u64::MAX))))
}

fn hash_of(bytes: &[u8]) -> Hash256 {
    let mut array = [0_u8; 32];
    array.copy_from_slice(bytes.get(..32).unwrap_or(&[0; 32]));
    Hash256::from_bytes(array)
}

/// A record's bytes.
#[must_use]
pub fn encode_index_record(record: &IndexRecord) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(record.filter.len().saturating_add(120));
    bytes.extend_from_slice(&RECORD_MAGIC);
    bytes.extend_from_slice(record.block_hash.as_hash().as_bytes());
    bytes.extend_from_slice(&record.height.to_le_bytes());
    bytes.extend_from_slice(record.header.as_bytes());
    bytes.extend_from_slice(Hash256::double_sha256(&record.filter).as_bytes());
    let filter_length = length_of(record.filter.len());
    let checksum = checksum_of(&bytes, filter_length);
    write_compact_size(&mut bytes, filter_length);
    bytes.extend_from_slice(&checksum);
    bytes.extend_from_slice(&record.filter);
    bytes
}

/// What opening does of a record that the disk changed, and of those after it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DamagedRecords {
    Refused,
    /// They leave the file, and the thread of the index makes them again.
    MadeAgain,
}

/// Why the index could not open or write.
#[derive(Debug)]
pub enum IndexError {
    /// The file could not be created, read or written.
    Disk(std::io::Error),
    /// The file does not read.
    File(IndexFileError),
    /// The next block to index is not here and never will be: the node prunes.
    BlockNotHeld { height: u32 },
    /// The next block to index cannot be read, and the node prunes.
    BlockUnread(UnreadBlock),
}

impl EndsAnIndex for IndexError {
    fn fault(&self) -> IndexFault {
        match self {
            IndexError::Disk(_) => IndexFault::RefusedBySystem,
            IndexError::File(_) => IndexFault::IndexDamaged,
            IndexError::BlockNotHeld { .. } => IndexFault::BlockLost,
            IndexError::BlockUnread(unread) => unread.fault,
        }
    }
}

impl fmt::Display for IndexError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IndexError::Disk(error) => write!(formatter, "block filter index: {error}"),
            IndexError::File(error) => write!(
                formatter,
                "block filter index file: {error}. Delete {INDEX_DIRECTORY} in the data directory: the node makes the index again"
            ),
            IndexError::BlockNotHeld { height } => write!(
                formatter,
                "block filter index: it needs every block, and this pruned node does not hold block {height}. Remove -blockfilterindex, or start with -prune=0 and without -snapshot in an empty data directory"
            ),
            IndexError::BlockUnread(unread) => {
                write!(formatter, "block filter index: {}", unread.reason)
            }
        }
    }
}

impl std::error::Error for IndexError {}

/// Where one block's filter lies in the index file, with what the interfaces read without it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordPlace {
    /// The block's height.
    pub height: u32,
    /// Its filter's header.
    pub header: Hash256,
    /// Where its encoded filter starts.
    pub filter_offset: u64,
    /// The bytes of its encoded filter.
    pub filter_length: usize,
}

impl RecordPlace {
    /// Where the record ends: its filter comes last.
    fn end_offset(&self) -> u64 {
        let filter_length = u64::try_from(self.filter_length).unwrap_or(u64::MAX);
        self.filter_offset.saturating_add(filter_length)
    }

    /// The bytes between the filter's hash and the filter: its size, and the checksum.
    fn bytes_after_the_hash(&self) -> usize {
        compact_size_length_bytes(length_of(self.filter_length)).saturating_add(CHECKSUM_BYTES)
    }
}

/// The filter hashes asked for last: each filter is read once for its own, however many times it is
/// asked for, and a peer that asks for them all does not fill the memory.
#[derive(Debug)]
struct FilterHashes {
    by_block: HashMap<BlockHash, Hash256>,
    most: usize,
}

impl FilterHashes {
    fn at_most(most: usize) -> FilterHashes {
        FilterHashes {
            by_block: HashMap::new(),
            most,
        }
    }

    fn get(&self, block_hash: &BlockHash) -> Option<Hash256> {
        self.by_block.get(block_hash).copied()
    }

    /// Keeps `filter_hash`; full, all the others go: the next requests read theirs again.
    fn keep(&mut self, block_hash: BlockHash, filter_hash: Hash256) {
        if self.by_block.len() >= self.most {
            self.by_block.clear();
        }
        self.by_block.insert(block_hash, filter_hash);
    }
}

/// What the index holds in memory: each record's place, by block hash.
#[derive(Debug)]
struct IndexContents {
    by_hash: HashMap<BlockHash, RecordPlace>,
    /// The records that are not in `by_hash` yet ([`headers_check`]).
    to_check: HeadersToCheck,
    filter_hashes: FilterHashes,
    /// The file's length: where the next record starts.
    file_length: u64,
    /// How much of the file is on the disk for sure.
    synced_length: u64,
}

/// The basic block filter index, shared by its thread and the interfaces.
#[derive(Debug)]
pub struct BlockFilterIndex {
    contents: Mutex<IndexContents>,
    progress: IndexProgress,
    file: Mutex<File>,
    /// Marks an index whose headers are all right ([`headers_check`]).
    checked_file: PathBuf,
}

impl BlockFilterIndex {
    /// Opens the index in `directory`, its file read back and a cut last record dropped.
    ///
    /// # Errors
    ///
    /// [`IndexError`].
    pub fn open(directory: &Path) -> Result<BlockFilterIndex, IndexError> {
        BlockFilterIndex::open_with(directory, DamagedRecords::Refused)
    }

    fn open_with(
        directory: &Path,
        damaged_records: DamagedRecords,
    ) -> Result<BlockFilterIndex, IndexError> {
        let of_the_folder = |error| IndexError::Disk(naming(directory)(error));
        std::fs::create_dir_all(directory).map_err(of_the_folder)?;
        let path = directory.join(INDEX_FILE_NAME);
        let of_the_file = |error| IndexError::Disk(naming(&path)(error));
        // Not in append mode: Windows then refuses to cut the file.
        let file = held_files::open_with(
            OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(false),
            &path,
        )
        .map_err(of_the_file)?;
        // The file may have just been made: its name is not on the disk with its bytes.
        sync_name_of(&path).map_err(of_the_file)?;
        if is_of_the_former_version(&file).map_err(of_the_file)? {
            crate::log_warning!(
                "block filter index: {} was written by an earlier version of the node, without what tells a filter damaged: the index is made again from the first block",
                path.display()
            );
            file.set_len(0).map_err(IndexError::Disk)?;
        }
        let (reading, damage) = read_whole_records(BufReader::new(&file))?;
        match (damage, damaged_records) {
            (None, _) => {}
            (Some(damage), DamagedRecords::Refused) => return Err(IndexError::File(damage)),
            (Some(damage), DamagedRecords::MadeAgain) => crate::log_warning!(
                "block filter index: {}: {damage}. The {} filters before it are kept, and the others are made again from the blocks",
                path.display(),
                reading.places.len()
            ),
        }
        if reading.valid_length < reading.file_length {
            file.set_len(reading.valid_length)
                .map_err(IndexError::Disk)?;
        }
        let contents = IndexContents {
            file_length: reading.valid_length,
            synced_length: 0,
            by_hash: reading.places.into_iter().collect(),
            to_check: HeadersToCheck::default(),
            filter_hashes: FilterHashes::at_most(MOST_FILTER_HASHES),
        };
        Ok(BlockFilterIndex {
            contents: Mutex::new(contents),
            progress: IndexProgress::default(),
            file: Mutex::new(file),
            checked_file: directory.join(CHECKED_FILE_NAME),
        })
    }

    /// The filter and header of `block_hash`, if indexed: the filter read from the disk. One that the disk does not give back as it was written
    /// is reported as not indexed: whoever trusted it would miss a payment.
    #[must_use]
    pub fn lookup(&self, block_hash: &BlockHash) -> Option<(BasicFilter, Hash256)> {
        let place = *self.lock_contents().by_hash.get(block_hash)?;
        match self.read_filter(block_hash, &place) {
            Ok(Some(filter)) => Some((filter, place.header)),
            Ok(None) => {
                crate::log_warning!(
                    "block filter index: the filter of block {block_hash} is damaged on the disk. Stop the node and delete {INDEX_DIRECTORY} in the data directory: it makes the index again"
                );
                None
            }
            Err(error) => {
                crate::log_warning!(
                    "block filter index: the filter of block {block_hash}: {error}"
                );
                None
            }
        }
    }

    /// The filter at `place`; `None` when it is not the one that was written.
    fn read_filter(
        &self,
        block_hash: &BlockHash,
        place: &RecordPlace,
    ) -> std::io::Result<Option<BasicFilter>> {
        let bytes_before_the_filter = HASH_BYTES.saturating_add(place.bytes_after_the_hash());
        let mut bytes = vec![0_u8; bytes_before_the_filter.saturating_add(place.filter_length)];
        let file = self.lock_file();
        file.read_exact_at(&mut bytes, place.hash_offset())?;
        drop(file);
        let encoded = bytes.split_off(bytes_before_the_filter);
        let written_hash = hash_of(&bytes);
        let is_as_written = Hash256::double_sha256(&encoded) == written_hash;
        let filter = is_as_written.then(|| BasicFilter::from_encoded(block_hash, encoded));
        Ok(filter.and_then(Result::ok))
    }

    /// The hash of `block_hash`'s filter, if indexed: read from the disk the first time only, since a
    /// request of a few bytes asks for two thousand.
    #[must_use]
    pub fn filter_hash_of(&self, block_hash: &BlockHash) -> Option<Hash256> {
        let known = self.lock_contents().filter_hashes.get(block_hash);
        if known.is_some() {
            return known;
        }
        let (filter, _header) = self.lookup(block_hash)?;
        let filter_hash = filter.filter_hash();
        let mut contents = self.lock_contents();
        contents.filter_hashes.keep(*block_hash, filter_hash);
        Some(filter_hash)
    }

    /// The index's progress.
    #[must_use]
    pub fn summary(&self) -> IndexSummary {
        self.progress.summary()
    }

    /// Why the index does not go on ([`IndexProgress::why_it_stays`]).
    #[must_use]
    pub fn why_it_stays(&self) -> Option<String> {
        self.progress.why_it_stays()
    }

    /// Waits for the index to reach the tip ([`IndexProgress::wait_until_synced_to`]).
    #[must_use]
    pub fn wait_until_synced_to(&self, tip: &ChainEntry) -> bool {
        self.progress.wait_until_synced_to(tip)
    }

    /// Whether `block_hash` is indexed.
    fn contains(&self, block_hash: &BlockHash) -> bool {
        self.lock_contents().by_hash.contains_key(block_hash)
    }

    /// The header of `block_hash`'s filter, if indexed: held in memory.
    #[must_use]
    pub fn header_of(&self, block_hash: &BlockHash) -> Option<Hash256> {
        self.lock_contents()
            .by_hash
            .get(block_hash)
            .map(|place| place.header)
    }

    /// Appends `record` to the file, then makes it the best block, its filter left on the disk.
    fn append(&self, record: &IndexRecord) -> Result<(), IndexError> {
        let bytes = encode_index_record(record);
        // One thread alone appends: the length does not move meanwhile.
        let record_start = self.lock_contents().file_length;
        let file = self.lock_file();
        write_all_at(&file, &bytes, record_start).map_err(IndexError::Disk)?;
        drop(file);
        let mut contents = self.lock_contents();
        let record_length = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        let filter_length = record.filter.len();
        let filter_offset = record_start
            .saturating_add(record_length)
            .saturating_sub(u64::try_from(filter_length).unwrap_or(u64::MAX));
        contents.file_length = record_start.saturating_add(record_length);
        contents.by_hash.insert(
            record.block_hash,
            RecordPlace {
                height: record.height,
                header: record.header,
                filter_offset,
                filter_length,
            },
        );
        let places_bytes = contents
            .by_hash
            .capacity()
            .saturating_mul(size_of::<(BlockHash, RecordPlace)>().saturating_add(1));
        drop(contents);
        crate::memory_owners::record_usize(
            crate::memory_owners::MemoryOwner::BlockFilterIndex,
            places_bytes,
        );
        self.progress.advance_to((record.block_hash, record.height));
        Ok(())
    }

    /// Records the best block on the active chain, and whether the index reached the tip.
    fn set_best(&self, best: Option<(BlockHash, u32)>, reach: TipReach) {
        self.progress.set_best(best, reach);
    }

    /// Brings to the disk the records appended since the last time.
    fn sync_file(&self) -> Result<(), IndexError> {
        let file_length = {
            let contents = self.lock_contents();
            if contents.synced_length == contents.file_length {
                return Ok(());
            }
            contents.file_length
        };
        let file = self.lock_file();
        // Its length with its bytes.
        file.sync_all().map_err(IndexError::Disk)?;
        drop(file);
        self.lock_contents().synced_length = file_length;
        Ok(())
    }

    fn lock_file(&self) -> std::sync::MutexGuard<'_, File> {
        // A thread that panicked leaves the file as the disk has it.
        self.file.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn lock_contents(&self) -> std::sync::MutexGuard<'_, IndexContents> {
        // A thread that panicked leaves whole entries: each is inserted at once.
        self.contents.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The index's thread, following the published chain until stopped.
#[derive(Debug)]
pub struct RunningIndex {
    /// The index the interfaces read.
    pub index: Arc<BlockFilterIndex>,
    stop_requested: Arc<AtomicBool>,
    thread: Option<JoinHandle<Result<(), IndexError>>>,
}

impl RunningIndex {
    /// Opens the index in `directory` and starts its thread on `chain`.
    ///
    /// # Errors
    ///
    /// [`IndexError`]: the index could not open, or its thread not start.
    pub fn start(directory: &Path, chain: PublishedChain) -> Result<RunningIndex, IndexError> {
        // A node that prunes no longer has the blocks they come from.
        let damaged_records = match chain.prune_mode() {
            Some(_) => DamagedRecords::Refused,
            None => DamagedRecords::MadeAgain,
        };
        let index = BlockFilterIndex::open_with(directory, damaged_records)?;
        index.keep_apart_what_was_not_checked();
        chain.start_to_read_for(PruneLockHolder::FilterIndex);
        let index = Arc::new(index);
        let stop_requested = Arc::new(AtomicBool::new(false));
        let thread_index = Arc::clone(&index);
        let thread_stop = Arc::clone(&stop_requested);
        let thread = std::thread::Builder::new()
            .name("blockfilterindex".to_owned())
            .spawn(move || follow_chain(&thread_index, &chain, &thread_stop))
            .map_err(IndexError::Disk)?;
        Ok(RunningIndex {
            index,
            stop_requested,
            thread: Some(thread),
        })
    }

    /// Stops the thread, its file written.
    ///
    /// # Errors
    ///
    /// [`IndexError`]: what stopped the thread before, if anything.
    pub fn stop(mut self) -> Result<(), IndexError> {
        self.stop_requested.store(true, Ordering::Release);
        let Some(thread) = self.thread.take() else {
            return Ok(());
        };
        let outcome = thread.join().unwrap_or(Ok(()));
        self.index.sync_file()?;
        outcome
    }
}

/// The directory of the index for a node whose state file is `state_file`.
#[must_use]
pub fn index_directory_beside(state_file: &Path) -> PathBuf {
    let state_directory = state_file.parent().unwrap_or_else(|| Path::new("."));
    state_directory.join(INDEX_DIRECTORY)
}

/// The thread, to its end.
fn follow_chain(
    index: &BlockFilterIndex,
    chain: &PublishedChain,
    stop_requested: &AtomicBool,
) -> Result<(), IndexError> {
    run_to_its_end(chain, PruneLockHolder::FilterIndex, || {
        follow_every_tip(index, chain, stop_requested)
    })
}

/// Each block of the active chain after the index's best one indexed, then a wait for
/// the next tip; the prune lock published as it goes.
fn follow_every_tip(
    index: &BlockFilterIndex,
    chain: &PublishedChain,
    stop_requested: &AtomicBool,
) -> Result<(), IndexError> {
    let mut last_best = None;
    while !stop_requested.load(Ordering::Acquire) {
        let Some(tip) = chain.tip() else {
            match wait_for_the_chain(chain) {
                ChainWait::LookAgain => continue,
                ChainWait::ShuttingDown => break,
            }
        };
        index.check_headers(chain)?;
        let reached = catch_up(index, chain, &tip, last_best, stop_requested)?;
        // Before the pruning is let go further: a power cut takes back what is not on the disk, and its blocks are read again.
        index.sync_file()?;
        if let Some(height) = reached.not_held
            && chain.prune_mode().is_some()
        {
            return Err(IndexError::BlockNotHeld { height });
        }
        let best = reached.best;
        last_best = best;
        let reach = if best.map(|(hash, _)| hash) == Some(tip.block_hash) {
            TipReach::Reached
        } else {
            TipReach::Behind
        };
        index.set_best(best, reach);
        if let Some((_, height)) = best {
            chain.publish_prune_lock(PruneLockHolder::FilterIndex, Some(height));
        }
        let next_tip = chain.wait_tip_changed(&tip.block_hash, Some(TIP_POLL));
        if next_tip.is_none() {
            // The node shuts down: no other block comes.
            break;
        }
    }
    Ok(())
}

/// How far a pass of the index went.
struct IndexReach {
    /// The best block indexed on the active chain.
    best: Option<(BlockHash, u32)>,
    /// The first block whose data is not held, where the pass stopped.
    not_held: Option<u32>,
}

/// Indexes the active blocks after the last one indexed, up to `tip` or the first block whose data
/// is not held; `last_best` is where the pass before ended.
fn catch_up(
    index: &BlockFilterIndex,
    chain: &PublishedChain,
    tip: &ChainEntry,
    last_best: Option<(BlockHash, u32)>,
    stop_requested: &AtomicBool,
) -> Result<IndexReach, IndexError> {
    let mut best = match last_best {
        Some(known) if is_active_under(chain, tip, known) => Some(known),
        _ => last_indexed_active(index, chain, tip),
    };
    let mut not_held = None;
    for entry in blocks_after(chain, tip, best) {
        if stop_requested.load(Ordering::Acquire) {
            break;
        }
        let previous_header = match best {
            Some((hash, _)) => index.header_of(&hash).unwrap_or(GENESIS_PREVIOUS_HEADER),
            None => GENESIS_PREVIOUS_HEADER,
        };
        let record = match record_of(chain, &entry, &previous_header) {
            Ok(record) => record,
            Err(BlockNotRead::NotThere) => {
                not_held = Some(entry.height);
                break;
            }
            Err(BlockNotRead::StillToCome) => break,
            Err(BlockNotRead::Unreadable(unread)) => {
                index
                    .progress
                    .stay_or_end_under(BASIC_FILTER_INDEX_NAME, chain, &entry, &unread)
                    .map_err(IndexError::BlockUnread)?;
                break;
            }
        };
        index.append(&record)?;
        best = Some((entry.block_hash, entry.height));
        if entry.height.is_multiple_of(BLOCKS_BETWEEN_SYNCS) {
            index.sync_file()?;
            // A pass over a history lasts as long as its validation: what is read meanwhile may go.
            chain.publish_prune_lock(PruneLockHolder::FilterIndex, Some(entry.height));
        }
    }
    Ok(IndexReach { best, not_held })
}

/// Whether the block `known` is still on the chain that ends at `tip`.
fn is_active_under(chain: &PublishedChain, tip: &ChainEntry, known: (BlockHash, u32)) -> bool {
    let (block_hash, height) = known;
    let entry = chain.ancestor_at(tip, height);
    entry.is_some_and(|active| active.block_hash == block_hash)
}

/// The highest active block at or below `tip` already indexed: the fork point after a
/// reorganisation, the tip of the last run otherwise.
fn last_indexed_active(
    index: &BlockFilterIndex,
    chain: &PublishedChain,
    tip: &ChainEntry,
) -> Option<(BlockHash, u32)> {
    if index.lock_contents().by_hash.is_empty() {
        return None;
    }
    let mut current = Some(*tip);
    while let Some(entry) = current {
        if entry.place == ChainPlace::Active && index.contains(&entry.block_hash) {
            return Some((entry.block_hash, entry.height));
        }
        current = entry
            .height
            .checked_sub(1)
            .and_then(|height| chain.ancestor_at(&entry, height));
    }
    None
}

/// The record of `entry`'s block, from its stored bytes and undo data.
fn record_of(
    chain: &PublishedChain,
    entry: &ChainEntry,
    previous_header: &Hash256,
) -> Result<IndexRecord, BlockNotRead> {
    let (block, spent_coins) = read_with_spent_coins(chain, entry)?;
    let filter = BasicFilter::for_block(&entry.block_hash, &block, &spent_coins);
    let header = filter.header(previous_header);
    Ok(IndexRecord {
        block_hash: entry.block_hash,
        height: entry.height,
        header,
        filter: filter.encoded().to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicU64;

    use super::*;
    use crate::chain::ChainName;
    use crate::services::chain_view::PruneMode;
    use crate::test_blocks::{chain_without_data, genesis_hash};
    use crate::test_branches::{Branch, ForkedChain};

    /// A fresh directory for one test, under the system's temporary directory.
    fn scratch_directory(name: &str) -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let number = COUNTER.fetch_add(1, Ordering::Relaxed);
        let directory = crate::test_folders::own_folder().join(format!(
            "bitcoin2050-filter-index-{name}-{}-{number}",
            std::process::id()
        ));
        drop(std::fs::remove_dir_all(&directory));
        directory
    }

    fn record(byte: u8, height: u32) -> IndexRecord {
        IndexRecord {
            block_hash: BlockHash::from_hash(Hash256::from_bytes([byte; 32])),
            height,
            header: Hash256::from_bytes([byte.wrapping_add(100); 32]),
            filter: vec![0x01, byte, byte, byte],
        }
    }

    /// An index that holds the genesis block of `chain` alone.
    fn index_of_genesis(directory: &Path) -> BlockFilterIndex {
        let index = BlockFilterIndex::open(directory).unwrap();
        let genesis = IndexRecord {
            block_hash: genesis_hash(),
            ..record(1, 0)
        };
        index.append(&genesis).unwrap();
        index
    }

    /// Started from a snapshot, a pruned node never has the first blocks: the index says so, and the
    /// pruning goes on without it.
    /// A node that prunes writes few blocks far from the tip: it must write them all for its index.
    #[test]
    fn derived_an_index_that_starts_wants_every_block() {
        let directory = crate::test_folders::own_folder()
            .join(format!("node-index-wants-{}", std::process::id()));
        let chain = PublishedChain::new(ChainName::Regtest, None);
        let running = RunningIndex::start(&directory, chain.clone()).unwrap();
        assert!(chain.blocks_wanted().is_time_reached());
        chain.announce_shutdown();
        running.stop().unwrap();
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn breaking_an_index_that_cannot_go_on_does_not_hold_the_pruning() {
        let directory = scratch_directory("cannot-go-on");
        let index = index_of_genesis(&directory);
        let chain = chain_without_data(3);
        chain.publish_prune_mode(Some(PruneMode::Manual));

        let ended = follow_chain(&index, &chain, &AtomicBool::new(false));

        assert!(matches!(ended, Err(IndexError::BlockNotHeld { height: 1 })));
        assert_eq!(chain.prune_lock(), None);
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// The disk refuses the index, which is whole there and goes on at the next start: the node keeps the blocks that it has still to read, and stops rather than delete
    /// them.
    #[test]
    fn breaking_an_index_refused_by_the_disk_keeps_its_blocks_and_stops_the_node() {
        let forked = ForkedChain::new("filters-refused", 3, 2);
        let chain = forked.published.clone();
        chain.publish_prune_mode(Some(PruneMode::Manual));
        let directory = scratch_directory("refused");
        let index = BlockFilterIndex::open(&directory).unwrap();
        chain.start_to_read_for(PruneLockHolder::FilterIndex);
        // Opened to be read alone, it refuses every write.
        *index.lock_file() = File::open(directory.join(INDEX_FILE_NAME)).unwrap();

        let ended = follow_chain(&index, &chain, &AtomicBool::new(false));

        assert!(matches!(ended, Err(IndexError::Disk(_))));
        assert_eq!(chain.prune_lock(), Some(0));
        let reason = chain.why_the_node_stops().unwrap();
        assert!(reason.contains("leave -blockfilterindex out"), "{reason}");
    }

    /// A block that the disk changed never comes back to a node that prunes: the index ends there, and holds nothing.
    #[test]
    fn inverse_a_damaged_block_ends_the_index_and_not_the_node() {
        let forked = ForkedChain::new("filters-damaged-block", 3, 2);
        let chain = forked.published.clone();
        chain.publish_prune_mode(Some(PruneMode::Manual));
        let mut blocks = forked.blocks_up_to(Branch::First);
        // Its place holds another block.
        blocks[2].block_position = blocks[1].block_position;
        chain.publish_all(&blocks, Vec::new());
        let index = BlockFilterIndex::open(&scratch_directory("damaged-block")).unwrap();
        chain.start_to_read_for(PruneLockHolder::FilterIndex);

        let ended = follow_chain(&index, &chain, &AtomicBool::new(false));

        assert!(matches!(ended, Err(IndexError::BlockUnread(_))));
        assert_eq!(chain.prune_lock(), None);
        assert_eq!(chain.why_the_node_stops(), None);
        let told = index.why_it_stays().unwrap();
        assert!(told.starts_with("block 2 cannot be read: "), "{told}");
    }

    /// The system refuses the file of a block, which is whole there: the index has it once the system gives it again.
    #[cfg(unix)]
    #[test]
    fn derived_a_block_refused_by_the_system_is_not_lost() {
        const REFUSED_FILE: u32 = 7;
        let forked = ForkedChain::new("filters-refused-block", 3, 2);
        let chain = forked.published.clone();
        chain.publish_prune_mode(Some(PruneMode::Manual));
        let blocks = forked.blocks_up_to(Branch::First);
        let mut refused = blocks.clone();
        let place = refused[2].block_position.as_mut().unwrap();
        place.file_number = REFUSED_FILE;
        // A link that leads to itself is there, which the system refuses to open.
        let path = forked.directory().join("blocks/blocks-00007.dat");
        std::os::unix::fs::symlink(&path, &path).unwrap();
        chain.publish_all(&refused, Vec::new());
        let index = BlockFilterIndex::open(&scratch_directory("refused-block")).unwrap();
        chain.start_to_read_for(PruneLockHolder::FilterIndex);

        let ended = follow_chain(&index, &chain, &AtomicBool::new(false));

        assert!(matches!(ended, Err(IndexError::BlockUnread(_))));
        assert_eq!(chain.prune_lock(), Some(0));
        assert!(chain.why_the_node_stops().is_some());
        chain.publish_all(&blocks, Vec::new());
        let tip = chain.tip().unwrap();
        let never_stopped = AtomicBool::new(false);
        let reached = catch_up(&index, &chain, &tip, None, &never_stopped).unwrap();
        assert_eq!(reached.best, Some((tip.block_hash, tip.height)));
    }

    /// Without pruning, the blocks under a snapshot come later: the index waits for them.
    #[test]
    fn neutral_an_index_whose_blocks_are_still_to_come_waits_for_them() {
        let directory = scratch_directory("waits");
        let index = index_of_genesis(&directory);
        let chain = chain_without_data(3);
        chain.announce_shutdown();

        let ended = follow_chain(&index, &chain, &AtomicBool::new(false));

        assert!(ended.is_ok());
        assert_eq!(chain.prune_lock(), Some(0));
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn breaking_the_filter_hashes_kept_for_peers_are_bounded() {
        const MOST: usize = 3;
        let mut hashes = FilterHashes::at_most(MOST);
        for byte in 0..10 {
            let block_hash = record(byte, 0).block_hash;

            hashes.keep(block_hash, record(byte, 0).header);

            assert!(hashes.by_block.len() <= MOST);
            assert_eq!(hashes.get(&block_hash), Some(record(byte, 0).header));
        }
    }

    /// A record appended is read back: its header, and its filter from the disk.
    #[test]
    fn passing_an_appended_record_reads_back_from_the_disk() {
        let directory = scratch_directory("append");
        let index = BlockFilterIndex::open(&directory).unwrap();

        index.append(&record(7, 3)).unwrap();

        let block_hash = record(7, 3).block_hash;
        assert_eq!(index.header_of(&block_hash), Some(record(7, 3).header));
        let place = *index.lock_contents().by_hash.get(&block_hash).unwrap();
        let mut stored = vec![0_u8; place.filter_length];
        index
            .file
            .lock()
            .unwrap()
            .read_exact_at(&mut stored, place.filter_offset)
            .unwrap();
        assert_eq!(stored, record(7, 3).filter);
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// The records of version 1 had no checksum: the file is emptied, for the blocks to be indexed again, and takes records as a new one.
    #[test]
    fn breaking_a_file_of_the_former_version_is_made_again() {
        let directory = scratch_directory("former");
        std::fs::create_dir_all(&directory).unwrap();
        let mut former = b"bfi1".to_vec();
        former.extend([7; 32]);
        former.extend(3_u32.to_le_bytes());
        former.extend([8; 32]);
        former.extend([4, 1, 7, 7, 7]);
        std::fs::write(directory.join(INDEX_FILE_NAME), former.repeat(2)).unwrap();

        let index = BlockFilterIndex::open(&directory).unwrap();

        assert!(!index.contains(&BlockHash::from_hash(Hash256::from_bytes([7; 32]))));
        index.append(&record(1, 0)).unwrap();
        drop(index);
        let reopened = BlockFilterIndex::open(&directory).unwrap();
        assert!(reopened.contains(&record(1, 0).block_hash));
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// A file whose first record lacks the magic is refused, never read as records.
    #[test]
    fn breaking_a_record_without_the_magic_is_refused() {
        let directory = scratch_directory("magic");
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join(INDEX_FILE_NAME), [0_u8; 80]).unwrap();

        let refused = BlockFilterIndex::open(&directory);

        assert!(matches!(
            refused,
            Err(IndexError::File(IndexFileError::BadMagic {
                offset_bytes: 0
            }))
        ));
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// A record cut by a crash is dropped at the next opening, the whole ones kept, and the file
    /// cut back to them.
    #[test]
    fn neutral_a_cut_last_record_is_dropped_at_the_next_opening() {
        let directory = scratch_directory("cut");
        let index = BlockFilterIndex::open(&directory).unwrap();
        index.append(&record(1, 0)).unwrap();
        drop(index);
        let whole_length = std::fs::metadata(directory.join(INDEX_FILE_NAME))
            .unwrap()
            .len();
        let mut file = OpenOptions::new()
            .append(true)
            .open(directory.join(INDEX_FILE_NAME))
            .unwrap();
        std::io::Write::write_all(&mut file, &encode_index_record(&record(2, 1))[..20]).unwrap();
        drop(file);

        let reopened = BlockFilterIndex::open(&directory).unwrap();

        assert!(reopened.contains(&record(1, 0).block_hash));
        assert!(!reopened.contains(&record(2, 1).block_hash));
        let length = std::fs::metadata(directory.join(INDEX_FILE_NAME))
            .unwrap()
            .len();
        assert_eq!(length, whole_length);
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// A record cut anywhere, its filter included, is dropped at the next opening, and the records
    /// written after it read back at the opening that follows.
    #[test]
    fn breaking_a_record_cut_anywhere_never_spoils_the_ones_written_after_it() {
        let directory = scratch_directory("cut-anywhere");
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join(INDEX_FILE_NAME);
        let whole = encode_index_record(&record(1, 0));
        let cut = encode_index_record(&record(2, 1));
        for kept_bytes in 0..cut.len() {
            let file = [whole.as_slice(), &cut[..kept_bytes]].concat();
            std::fs::write(&path, file).unwrap();

            let reopened = BlockFilterIndex::open(&directory).unwrap();
            assert!(
                !reopened.contains(&record(2, 1).block_hash),
                "{kept_bytes} bytes"
            );
            reopened.append(&record(3, 1)).unwrap();
            drop(reopened);

            let expected = [whole.as_slice(), &encode_index_record(&record(3, 1))].concat();
            assert_eq!(
                std::fs::read(&path).unwrap(),
                expected,
                "{kept_bytes} bytes"
            );
        }
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// A filter's size too large, or written longer than it has to be, is refused by name.
    #[test]
    fn breaking_a_filter_size_no_index_writes_is_refused() {
        let whole = encode_index_record(&record(1, 0));
        let with_size = |size: &[u8]| {
            let bytes = [&whole[..RECORD_FIXED_BYTES], size, &[0; 300]].concat();
            read_index_file(std::io::Cursor::new(bytes)).unwrap_err()
        };

        let too_large = with_size(&[0xfe, 0x01, 0x09, 0x3d, 0x00]);
        let too_long = with_size(&[0xfd, 0x05, 0x00]);

        assert_eq!(
            too_large.to_string(),
            "block filter index file: a filter of 4000001 bytes, more than any block's. Delete indexes/blockfilter/basic in the data directory: the node makes the index again"
        );
        assert_eq!(
            too_long.to_string(),
            "block filter index file: the size 5 of a filter is not written in its shortest form. Delete indexes/blockfilter/basic in the data directory: the node makes the index again"
        );
    }

    /// One bit of the file changed, whichever it is: the opening says so, or the filter is not given. Nothing that was not written is ever
    /// answered.
    #[test]
    fn breaking_a_bit_changed_by_the_disk_is_never_answered() {
        let directory = scratch_directory("one-bit");
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join(INDEX_FILE_NAME);
        let records = [record(1, 0), record(2, 1), record(3, 2)];
        let whole: Vec<u8> = records.iter().flat_map(encode_index_record).collect();
        for bit in 0..whole.len() * 8 {
            let mut damaged = whole.clone();
            damaged[bit / 8] ^= 1 << (bit % 8);
            std::fs::write(&path, &damaged).unwrap();

            let Ok(index) = BlockFilterIndex::open(&directory) else {
                continue;
            };

            let answers = records
                .each_ref()
                .map(|record| index.lookup(&record.block_hash));
            let given = answers.iter().flatten().count();
            assert_eq!(given, records.len() - 1, "bit {bit}");
            for (record, answer) in records.iter().zip(answers) {
                let Some((filter, header)) = answer else {
                    continue;
                };
                assert_eq!(filter.encoded(), record.filter, "bit {bit}");
                assert_eq!(header, record.header, "bit {bit}");
            }
        }
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// The power went while the last record was written: the disk has its length, and its bytes up to the end of a sector, wherever that
    /// one falls in the record; then zeros, to the end of a block of the disk or not. The record is left out, those before it are whole,
    /// and the next one takes its place.
    #[test]
    fn breaking_an_end_that_a_power_cut_left_unwritten_is_cut_from_the_file() {
        const SECTOR_END: usize = 2_048;
        let directory = scratch_directory("power-cut");
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join(INDEX_FILE_NAME);
        let cut = IndexRecord {
            // Its size takes three bytes, as that of most filters.
            filter: vec![0xab; 300],
            ..record(2, 1)
        };
        let last = encode_index_record(&cut);
        let size_bytes = encode_index_record(&IndexRecord {
            filter: vec![0xcd; 300],
            ..record(1, 0)
        })
        .len()
            - 300;
        for written_bytes in 0..last.len() {
            let kept = IndexRecord {
                filter: vec![0xcd; SECTOR_END - written_bytes - size_bytes],
                ..record(1, 0)
            };
            let before = encode_index_record(&kept);
            for zeros_after in [0, 787] {
                let mut bytes = before.clone();
                bytes.extend(&last[..written_bytes]);
                assert_eq!(bytes.len(), SECTOR_END);
                bytes.resize(before.len() + last.len() + zeros_after, 0);
                std::fs::write(&path, &bytes).unwrap();

                let index = BlockFilterIndex::open(&directory)
                    .unwrap_or_else(|error| panic!("{written_bytes} bytes written: {error}"));

                assert!(index.contains(&kept.block_hash));
                assert!(!index.contains(&cut.block_hash), "{written_bytes}");
                index.append(&cut).unwrap();
                let expected = [before.as_slice(), &last].concat();
                assert_eq!(std::fs::read(&path).unwrap(), expected);
            }
        }
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// The power went before the first record was on the disk: the file has its length, and zeros alone.
    #[test]
    fn inverse_a_file_whose_first_record_was_never_written_is_a_new_one() {
        let first = encode_index_record(&record(1, 0));

        for length in [first.len(), 4_096] {
            let reading = read_index_file(std::io::Cursor::new(vec![0; length])).unwrap();

            assert_eq!(reading.places, []);
            assert_eq!(reading.valid_length, 0);
        }
    }

    /// Zeros in the middle of the file, with anything after them, are no power cut: the file is damaged, and said so.
    #[test]
    fn neutral_zeros_that_other_bytes_follow_are_a_damage() {
        let first = encode_index_record(&record(1, 0));
        let second = encode_index_record(&record(2, 1));
        let mut in_the_middle = first.clone();
        in_the_middle.extend(vec![0; second.len()]);
        in_the_middle.extend(&second);
        let mut before_one_byte = first.clone();
        before_one_byte.extend([0; 5_000]);
        before_one_byte.push(1);

        for bytes in [in_the_middle, before_one_byte] {
            let refused = read_index_file(std::io::Cursor::new(bytes));

            assert!(matches!(
                refused,
                Err(IndexError::File(IndexFileError::BadMagic { offset_bytes })) if offset_bytes == first.len()
            ));
        }
    }

    /// Whichever byte is damaged, the records before it stay, and the file takes the others again after them.
    #[test]
    fn inverse_the_records_before_a_damage_are_kept_and_the_others_written_again() {
        let directory = scratch_directory("made-again");
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join(INDEX_FILE_NAME);
        let records = [record(1, 0), record(2, 1), record(3, 2)];
        let whole: Vec<u8> = records.iter().flat_map(encode_index_record).collect();
        let second_start = encode_index_record(&records[0]).len();
        for place in second_start..second_start + RECORD_FIXED_BYTES {
            let mut damaged = whole.clone();
            damaged[place] ^= 1;
            std::fs::write(&path, &damaged).unwrap();

            let index = BlockFilterIndex::open_with(&directory, DamagedRecords::MadeAgain).unwrap();

            assert_eq!(std::fs::read(&path).unwrap(), whole[..second_start]);
            assert!(index.contains(&records[0].block_hash));
            for again in &records[1..] {
                assert!(!index.contains(&again.block_hash), "byte {place}");
                index.append(again).unwrap();
            }
            drop(index);
            assert_eq!(std::fs::read(&path).unwrap(), whole, "byte {place}");
        }
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// The pruning goes as far as the index says that it read: what it says is on the disk first.
    #[test]
    fn derived_the_records_are_on_the_disk_before_the_pruning_goes_further() {
        let directory = scratch_directory("synced");
        let index = index_of_genesis(&directory);
        let chain = chain_without_data(0);
        chain.announce_shutdown();
        assert_eq!(index.lock_contents().synced_length, 0);

        follow_chain(&index, &chain, &AtomicBool::new(false)).unwrap();

        let contents = index.lock_contents();
        assert!(contents.file_length > 0);
        assert_eq!(contents.synced_length, contents.file_length);
        assert_eq!(chain.prune_lock(), Some(0));
        drop(contents);
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// Writing then reading again: a reopened index holds every record appended, with the same
    /// places.
    #[test]
    fn inverse_a_reopened_index_holds_every_record_appended() {
        let directory = scratch_directory("reopen");
        let index = BlockFilterIndex::open(&directory).unwrap();
        for (byte, height) in [(1, 0), (2, 1), (3, 2)] {
            index.append(&record(byte, height)).unwrap();
        }
        let places_before = index.lock_contents().by_hash.clone();
        drop(index);

        let reopened = BlockFilterIndex::open(&directory).unwrap();

        assert_eq!(reopened.lock_contents().by_hash, places_before);
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// Each record's filter lies right after the record before it, past the fixed part and the
    /// size: the places held in memory follow the file's format byte for byte.
    #[test]
    fn derived_each_filter_place_follows_the_file_format() {
        let directory = scratch_directory("places");
        let index = BlockFilterIndex::open(&directory).unwrap();
        let first = record(4, 0);
        let mut second = record(5, 1);
        second.filter = vec![0xab; 300];

        index.append(&first).unwrap();
        index.append(&second).unwrap();

        let contents = index.lock_contents();
        let second_place = contents.by_hash.get(&second.block_hash).unwrap();
        let first_length = u64::try_from(encode_index_record(&first).len()).unwrap();
        let size_bytes_of_300 = 3;
        let before_the_size = length_of(RECORD_FIXED_BYTES);
        let expected_offset =
            first_length + before_the_size + size_bytes_of_300 + length_of(CHECKSUM_BYTES);
        assert_eq!(second_place.filter_offset, expected_offset);
        assert_eq!(second_place.filter_length, 300);
        drop(contents);
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// Whether each filter header of `blocks` that the index has comes from the one of the block before.
    fn assert_every_header_follows(index: &BlockFilterIndex, blocks: &[ChainEntry]) {
        let mut previous = GENESIS_PREVIOUS_HEADER;
        for block in blocks {
            let Some((filter, header)) = index.lookup(&block.block_hash) else {
                return;
            };
            assert_eq!(header, filter.header(&previous), "height {}", block.height);
            previous = header;
        }
    }

    /// The thread knows the tip of a branch, and the chain turns while it goes there: a filter header computed over a block of the other branch would make
    /// false each one after it, for good.
    #[test]
    fn breaking_a_chain_that_turns_under_a_pass_leaves_no_false_header() {
        let forked = ForkedChain::new("filters-turned", 1, 3);
        let index = BlockFilterIndex::open(&forked.directory().join("filters")).unwrap();
        let never_stopped = AtomicBool::new(false);
        let pass = |tip: &ChainEntry, last_best| {
            let reached = catch_up(&index, &forked.published, tip, last_best, &never_stopped);
            reached.unwrap().best
        };
        let first = forked.after_the_fork(Branch::First);
        let best = pass(&first[1], None);

        forked.turn_to(Branch::Second);
        let best = pass(&first[2], best);
        let best = pass(forked.tip_of(Branch::Second), best);

        assert_eq!(best.unwrap().0, forked.tip_of(Branch::Second).block_hash);
        forked.turn_to(Branch::First);
        pass(&first[2], best);
        for branch in [Branch::First, Branch::Second] {
            let blocks = forked.blocks_up_to(branch);
            assert!(index.contains(&forked.tip_of(branch).block_hash));
            assert_every_header_follows(&index, &blocks);
        }
    }
}
