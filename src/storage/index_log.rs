//! The block index on the disk: an append-only log of batches, each written whole and synced: the
//! dirty block entries, the information of the dirty block files, and the number of the last block
//! file.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom};
use std::ops::Range;
use std::path::{Path, PathBuf};

use bitcoin2050_primitives::constants::BLOCK_HEADER_SIZE_BYTES;
use bitcoin2050_primitives::{BlockHash, BlockHeader, ByteReader, Hash256};
use bitcoin2050_utxo_store::held_files;

use crate::clock::Instant;
use crate::disk_writes::{self, WritePurpose};
use crate::storage::block_index::{
    BlockFileInfo, BlockIndex, BlockIndexEntry, BlockPosition, BlockValidity, UndoPosition,
};
use crate::storage::flat_files::{FileError, FileOperation, file_error, sync_directory};
use crate::system_files::{PositionedBytes, write_all_at};
use crate::unwritten_end::is_never_written;

/// The first bytes of every batch.
pub const BATCH_MAGIC: [u8; 4] = *b"b2ix";
/// Bytes before a batch's payload: its magic and its length.
const BATCH_HEADER_SIZE_BYTES: usize = 8;
/// Bytes of a batch's checksum.
const CHECKSUM_SIZE_BYTES: usize = 32;
/// Bytes of a payload before its records: the last file and the record count.
const PAYLOAD_HEADER_SIZE_BYTES: usize = 8;
/// The tag of a block record.
const BLOCK_RECORD_TAG: u8 = 1;
/// The tag of a block file record.
const FILE_RECORD_TAG: u8 = 2;
/// The tag of a block record whose undo offset takes 64 bits.
const WIDE_BLOCK_RECORD_TAG: u8 = 3;
/// The tag of a block file record whose undo size takes 64 bits.
const WIDE_FILE_RECORD_TAG: u8 = 4;
/// Bytes of a block record, its tag included.
const BLOCK_RECORD_SIZE_BYTES: usize = 1 + 4 + 1 + 4 + 1 + 4 + 4 + 4 + BLOCK_HEADER_SIZE_BYTES;
/// Bytes of a file record, its tag included.
const FILE_RECORD_SIZE_BYTES: usize = 1 + 4 + 7 * 4;
/// The smallest record.
const MIN_RECORD_SIZE_BYTES: usize = FILE_RECORD_SIZE_BYTES;

/// One record of a batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IndexRecord {
    /// A block's entry.
    Block(BlockIndexEntry),
    /// A block file's information.
    File {
        /// The file.
        file_number: u32,
        /// What it holds.
        info: BlockFileInfo,
    },
}

/// What one flush writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexBatch {
    /// The number of the last block file written to.
    pub last_file_number: u32,
    /// The entries and file information changed since the previous batch.
    pub records: Vec<IndexRecord>,
}

/// Why the log was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CorruptionReason {
    /// A batch does not start with [`BATCH_MAGIC`].
    WrongMagic {
        /// The four bytes found.
        found: [u8; 4],
    },
    /// A batch's checksum does not match its bytes, and other batches follow.
    ChecksumMismatch,
    /// A batch says it goes past the end of the log, and a whole one follows it: a write cut short is
    /// always the last.
    LengthPastAWholeBatch,
    /// A record of an unknown kind.
    UnknownRecordTag {
        /// The tag found.
        tag: u8,
    },
    /// A validity level the node never writes.
    UnknownValidity {
        /// The value found.
        value: u8,
    },
    /// A held-data marker the node never writes.
    UnknownHeldData {
        /// The value found.
        value: u8,
    },
    /// The record count does not match the payload's length.
    RecordsDoNotFillPayload,
    /// A header that does not decode.
    UndecodableHeader,
}

impl fmt::Display for CorruptionReason {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CorruptionReason::WrongMagic { found } => {
                write!(formatter, "a batch starts with {found:02x?}")
            }
            CorruptionReason::ChecksumMismatch => formatter.write_str("a batch fails its checksum"),
            CorruptionReason::LengthPastAWholeBatch => {
                formatter.write_str("the length of a batch goes past the one that follows it")
            }
            CorruptionReason::UnknownRecordTag { tag } => {
                write!(formatter, "the kind {tag} of a record is unknown")
            }
            CorruptionReason::UnknownValidity { value } => {
                write!(formatter, "the validity {value} of a block is unknown")
            }
            CorruptionReason::UnknownHeldData { value } => {
                write!(formatter, "the marker {value} of the data held is unknown")
            }
            CorruptionReason::RecordsDoNotFillPayload => {
                formatter.write_str("the count of records is not that of the batch")
            }
            CorruptionReason::UndecodableHeader => {
                formatter.write_str("a block header does not decode")
            }
        }
    }
}

/// Why the log could not be read or written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IndexLogError {
    /// The file system refused.
    File(FileError),
    /// The log is damaged at `offset_bytes`.
    Corrupted {
        /// The offset of the batch at fault.
        offset_bytes: u64,
        /// What is wrong.
        reason: CorruptionReason,
    },
    /// A batch too large for its length field: a fault of the node.
    BatchTooLarge { record_count: usize },
}

impl fmt::Display for IndexLogError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IndexLogError::File(file_error) => write!(formatter, "block index: {file_error}"),
            IndexLogError::Corrupted {
                offset_bytes,
                reason,
            } => write!(
                formatter,
                "block index damaged at offset {offset_bytes}: {reason}"
            ),
            IndexLogError::BatchTooLarge { record_count } => write!(
                formatter,
                "a batch of {record_count} records does not fit the format"
            ),
        }
    }
}

impl std::error::Error for IndexLogError {}

/// What the log holds once replayed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IndexLogContents {
    /// Every block's last entry.
    pub entries: HashMap<BlockHash, BlockIndexEntry>,
    /// Every block file's last information.
    pub file_infos: BTreeMap<u32, BlockFileInfo>,
    /// The last block file written to, if any batch was written.
    pub last_file_number: Option<u32>,
    /// Bytes of whole batches.
    pub valid_length_bytes: u64,
    /// Bytes of a torn last batch, dropped.
    pub torn_tail_bytes: u64,
}

/// The bytes of `batch`.
///
/// # Errors
///
/// [`IndexLogError::BatchTooLarge`] past four gigabytes of records.
pub fn encode_batch(batch: &IndexBatch) -> Result<Vec<u8>, IndexLogError> {
    let too_large = IndexLogError::BatchTooLarge {
        record_count: batch.records.len(),
    };
    let record_count = u32::try_from(batch.records.len()).map_err(|_| too_large.clone())?;
    // A little more in the rare batch that holds wide records.
    let mut payload = Vec::with_capacity(batch.records.len() * BLOCK_RECORD_SIZE_BYTES);
    payload.extend_from_slice(&batch.last_file_number.to_le_bytes());
    payload.extend_from_slice(&record_count.to_le_bytes());
    for record in &batch.records {
        encode_record(&mut payload, record);
    }
    let payload_length = u32::try_from(payload.len()).map_err(|_| too_large)?;
    let mut bytes =
        Vec::with_capacity(payload.len() + BATCH_HEADER_SIZE_BYTES + CHECKSUM_SIZE_BYTES);
    bytes.extend_from_slice(&BATCH_MAGIC);
    bytes.extend_from_slice(&payload_length.to_le_bytes());
    bytes.extend_from_slice(&payload);
    let checksum = Hash256::double_sha256(&bytes);
    bytes.extend_from_slice(checksum.as_bytes());
    Ok(bytes)
}

fn encode_record(payload: &mut Vec<u8>, record: &IndexRecord) {
    match record {
        IndexRecord::Block(entry) => encode_block_record(payload, entry),
        IndexRecord::File { file_number, info } => {
            encode_file_record(payload, *file_number, info);
        }
    }
}

fn encode_file_record(payload: &mut Vec<u8>, file_number: u32, info: &BlockFileInfo) {
    let undo_size = WrittenOffset::shortest(info.undo_size_bytes);
    payload.push(match undo_size {
        WrittenOffset::Short(_) => FILE_RECORD_TAG,
        WrittenOffset::Wide(_) => WIDE_FILE_RECORD_TAG,
    });
    for value in [file_number, info.block_count, info.size_bytes] {
        payload.extend_from_slice(&value.to_le_bytes());
    }
    undo_size.encode(payload);
    for value in [
        info.lowest_height,
        info.highest_height,
        info.earliest_time,
        info.latest_time,
    ] {
        payload.extend_from_slice(&value.to_le_bytes());
    }
}

/// An offset in an undo file, or its size, as a record holds it: on four bytes where it fits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WrittenOffset {
    Short(u32),
    Wide(u64),
}

impl WrittenOffset {
    fn shortest(offset_bytes: u64) -> WrittenOffset {
        u32::try_from(offset_bytes).map_or(WrittenOffset::Wide(offset_bytes), WrittenOffset::Short)
    }

    fn encode(self, payload: &mut Vec<u8>) {
        match self {
            WrittenOffset::Short(offset_bytes) => {
                payload.extend_from_slice(&offset_bytes.to_le_bytes());
            }
            WrittenOffset::Wide(offset_bytes) => {
                payload.extend_from_slice(&offset_bytes.to_le_bytes());
            }
        }
    }
}

/// How a record holds its undo offset or size: what its tag says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OffsetWidth {
    Short,
    Wide,
}

impl OffsetWidth {
    fn read(self, reader: &mut ByteReader<'_>) -> Result<u64, CorruptionReason> {
        match self {
            OffsetWidth::Short => read_u32(reader).map(u64::from),
            OffsetWidth::Wide => reader
                .read_u64_le()
                .map_err(|_| CorruptionReason::RecordsDoNotFillPayload),
        }
    }
}

fn encode_block_record(payload: &mut Vec<u8>, entry: &BlockIndexEntry) {
    let held_data = match (entry.block_position, entry.undo_position) {
        (None, _) => HeldData::Nothing,
        (Some(_), None) => HeldData::Data,
        (Some(_), Some(_)) => HeldData::DataAndUndo,
    };
    let file_number = entry
        .block_position
        .map_or(0, |position| position.file_number);
    let data_offset = entry
        .block_position
        .map_or(0, |position| position.data_offset_bytes);
    let undo_offset = WrittenOffset::shortest(
        entry
            .undo_position
            .map_or(0, |position| position.data_offset_bytes),
    );
    payload.push(match undo_offset {
        WrittenOffset::Short(_) => BLOCK_RECORD_TAG,
        WrittenOffset::Wide(_) => WIDE_BLOCK_RECORD_TAG,
    });
    payload.extend_from_slice(&entry.height.to_le_bytes());
    payload.push(validity_code(entry.validity));
    payload.extend_from_slice(&entry.transaction_count.to_le_bytes());
    payload.push(held_data.code());
    payload.extend_from_slice(&file_number.to_le_bytes());
    payload.extend_from_slice(&data_offset.to_le_bytes());
    undo_offset.encode(payload);
    payload.extend_from_slice(&entry.header.encode());
}

/// Which of a block's data the node holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeldData {
    Nothing,
    Data,
    DataAndUndo,
}

impl HeldData {
    const fn code(self) -> u8 {
        match self {
            HeldData::Nothing => 0,
            HeldData::Data => 1,
            HeldData::DataAndUndo => 2,
        }
    }

    fn of_code(code: u8) -> Result<HeldData, CorruptionReason> {
        match code {
            0 => Ok(HeldData::Nothing),
            1 => Ok(HeldData::Data),
            2 => Ok(HeldData::DataAndUndo),
            value => Err(CorruptionReason::UnknownHeldData { value }),
        }
    }
}

const fn validity_code(validity: BlockValidity) -> u8 {
    match validity {
        BlockValidity::Header => 0,
        BlockValidity::Transactions => 1,
        BlockValidity::Scripts => 2,
        BlockValidity::Failed => 3,
    }
}

fn validity_of_code(code: u8) -> Result<BlockValidity, CorruptionReason> {
    match code {
        0 => Ok(BlockValidity::Header),
        1 => Ok(BlockValidity::Transactions),
        2 => Ok(BlockValidity::Scripts),
        3 => Ok(BlockValidity::Failed),
        value => Err(CorruptionReason::UnknownValidity { value }),
    }
}

/// Replays every batch of `log_bytes`.
///
/// # Errors
///
/// [`IndexLogError::Corrupted`] for a damaged batch that is not a torn tail.
pub fn decode_log(log_bytes: &[u8]) -> Result<IndexLogContents, IndexLogError> {
    let mut contents = IndexLogContents::default();
    let mut source = log_bytes;
    let log_length_bytes = u64::try_from(log_bytes.len()).unwrap_or(u64::MAX);
    let replayed =
        replay_log(&mut source, log_length_bytes, &mut contents).map_err(
            |failure| match failure {
                ReplayFailure::Corrupted(refusal) => refusal,
                // A slice holds the bytes it announces: the replay never asks it for more, so
                // reading it never fails.
                ReplayFailure::Source(_) => IndexLogError::Corrupted {
                    offset_bytes: log_length_bytes,
                    reason: CorruptionReason::RecordsDoNotFillPayload,
                },
            },
        )?;
    contents.valid_length_bytes = replayed.valid_length_bytes;
    contents.torn_tail_bytes = replayed.torn_tail_bytes;
    Ok(contents)
}

/// What a replay of the log hands its records to: the contents of a log read whole
/// ([`IndexLogContents`]), or the block index the node opens with ([`LoadedIndexLog`]).
trait ReplaySink {
    /// A block's entry, replacing an earlier one of the same block.
    fn take_block(&mut self, entry: BlockIndexEntry);
    /// A block file's information, replacing an earlier one of the same file.
    fn take_file(&mut self, file_number: u32, info: BlockFileInfo);
    /// The last block file written to, as a batch says.
    fn take_last_file_number(&mut self, last_file_number: u32);
}

impl ReplaySink for IndexLogContents {
    fn take_block(&mut self, entry: BlockIndexEntry) {
        self.entries.insert(entry.block_hash(), entry);
    }

    fn take_file(&mut self, file_number: u32, info: BlockFileInfo) {
        self.file_infos.insert(file_number, info);
    }

    fn take_last_file_number(&mut self, last_file_number: u32) {
        self.last_file_number = Some(last_file_number);
    }
}

/// The block index read back from the log at the node's start, each entry put straight into the
/// index: no table of entries by hash beside it, and one batch of the file in memory at a time.
#[derive(Debug, Default)]
pub struct LoadedIndexLog {
    /// Every block's last entry.
    pub index: BlockIndex,
    /// Every block file's last information.
    pub file_infos: BTreeMap<u32, BlockFileInfo>,
    /// The last block file written to, if any batch was written.
    pub last_file_number: Option<u32>,
    /// Bytes of whole batches.
    pub valid_length_bytes: u64,
    /// Bytes of a torn last batch, dropped.
    pub torn_tail_bytes: u64,
}

impl ReplaySink for LoadedIndexLog {
    fn take_block(&mut self, entry: BlockIndexEntry) {
        self.index.load_entry(entry);
    }

    fn take_file(&mut self, file_number: u32, info: BlockFileInfo) {
        self.file_infos.insert(file_number, info);
    }

    fn take_last_file_number(&mut self, last_file_number: u32) {
        self.last_file_number = Some(last_file_number);
    }
}

/// The transactions of the blocks of one chain, by height.
struct CountsByHeight {
    by_height: Vec<u32>,
}

impl ReplaySink for CountsByHeight {
    fn take_block(&mut self, entry: BlockIndexEntry) {
        if entry.transaction_count == 0 || entry.validity == BlockValidity::Failed {
            return;
        }
        let index = usize::try_from(entry.height).unwrap_or(usize::MAX);
        if let Some(count) = self.by_height.get_mut(index) {
            *count = entry.transaction_count;
        }
    }

    fn take_file(&mut self, _file_number: u32, _info: BlockFileInfo) {}

    fn take_last_file_number(&mut self, _last_file_number: u32) {}
}

/// The transactions of each block up to `last_height`, from the genesis block, as the log at `path`
/// counts them: 0 for a block it does not. The log is of one chain: that of a history validated from
/// its first block, one after the other.
///
/// # Errors
///
/// [`IndexLogError`]: the file system refusing, or a damaged log.
pub fn transaction_counts_in(path: &Path, last_height: u32) -> Result<Vec<u32>, IndexLogError> {
    let as_index_error =
        |operation, error: io::Error| IndexLogError::File(file_error(path, operation, &error));
    let mut file =
        held_files::open(path).map_err(|error| as_index_error(FileOperation::Open, error))?;
    let log_length_bytes = file
        .metadata()
        .map_err(|error| as_index_error(FileOperation::Measure, error))?
        .len();
    let block_count = usize::try_from(last_height)
        .unwrap_or(usize::MAX)
        .saturating_add(1);
    let mut counts = CountsByHeight {
        by_height: vec![0; block_count],
    };
    replay_log(&mut file, log_length_bytes, &mut counts).map_err(|failure| match failure {
        ReplayFailure::Corrupted(refusal) => refusal,
        ReplayFailure::Source(error) => as_index_error(FileOperation::Read, error),
    })?;
    Ok(counts.by_height)
}

/// Where a replay stopped: the bytes of whole batches, and those of a torn tail dropped.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct ReplayedLength {
    valid_length_bytes: u64,
    torn_tail_bytes: u64,
}

/// Why a replay stopped short.
#[derive(Debug)]
enum ReplayFailure {
    /// The log is damaged.
    Corrupted(IndexLogError),
    /// The source failed.
    Source(io::Error),
}

/// Replays the log of `log_length_bytes` read from `source`, a batch at a time.
fn replay_log<Source: Read>(
    source: &mut Source,
    log_length_bytes: u64,
    sink: &mut impl ReplaySink,
) -> Result<ReplayedLength, ReplayFailure> {
    let mut batch_bytes = Vec::new();
    let mut offset_bytes = 0_u64;
    while offset_bytes < log_length_bytes {
        let remaining_bytes = log_length_bytes - offset_bytes;
        let corrupted = |reason| {
            ReplayFailure::Corrupted(IndexLogError::Corrupted {
                offset_bytes,
                reason,
            })
        };
        let length_bytes = match read_next_batch(source, remaining_bytes, &mut batch_bytes)
            .map_err(ReplayFailure::Source)?
        {
            NextBatch::Whole { length_bytes } => length_bytes,
            NextBatch::TornTail => {
                return Ok(ReplayedLength {
                    valid_length_bytes: offset_bytes,
                    torn_tail_bytes: remaining_bytes,
                });
            }
            NextBatch::Corrupted(reason) => return Err(corrupted(reason)),
        };
        let payload = payload_of(&batch_bytes);
        visit_payload(payload, |_| {}).map_err(corrupted)?;
        let last_file_number =
            visit_payload(payload, |record| hand_record(sink, record)).map_err(corrupted)?;
        sink.take_last_file_number(last_file_number);
        offset_bytes = offset_bytes.saturating_add(length_bytes);
    }
    Ok(ReplayedLength {
        valid_length_bytes: offset_bytes,
        torn_tail_bytes: 0,
    })
}

/// Hands one record to `sink`.
fn hand_record(sink: &mut impl ReplaySink, record: IndexRecord) {
    match record {
        IndexRecord::Block(entry) => sink.take_block(entry),
        IndexRecord::File { file_number, info } => sink.take_file(file_number, info),
    }
}

/// The payload of a batch read whole: after its header, before its checksum.
fn payload_of(batch_bytes: &[u8]) -> &[u8] {
    let payload_end = batch_bytes.len().saturating_sub(CHECKSUM_SIZE_BYTES);
    batch_bytes
        .get(BATCH_HEADER_SIZE_BYTES..payload_end)
        .unwrap_or_default()
}

/// The next batch of the log, read from its source.
enum NextBatch {
    /// A whole batch whose checksum holds, now in the buffer; its length on the disk.
    Whole { length_bytes: u64 },
    /// The log ends before the batch does, or with it while its checksum fails.
    TornTail,
    /// The batch is damaged and is not the last.
    Corrupted(CorruptionReason),
}

/// The least that a disk leaves of a batch cut short: half a sector, since the bytes at the ends of one may be zeros. Fewer are no part of a write.
const LEAST_WRITTEN_BYTES: u64 = 256;
/// Bytes read at a time in search of a magic.
const SEARCH_CHUNK_BYTES: usize = 64 * 1024;

/// Reads the next batch into `batch_bytes`, the log holding `remaining_bytes` more.
fn read_next_batch<Source: Read>(
    source: &mut Source,
    remaining_bytes: u64,
    batch_bytes: &mut Vec<u8>,
) -> io::Result<NextBatch> {
    let header_bytes = u64::try_from(BATCH_HEADER_SIZE_BYTES).unwrap_or(u64::MAX);
    if remaining_bytes < header_bytes {
        return Ok(NextBatch::TornTail);
    }
    let mut header = [0_u8; BATCH_HEADER_SIZE_BYTES];
    source.read_exact(&mut header)?;
    let (magic, length_bytes) = header.split_at(BATCH_MAGIC.len());
    if magic != BATCH_MAGIC {
        let rest_bytes = remaining_bytes - header_bytes;
        if is_never_written(&header) && is_a_cut_batch(source, rest_bytes)? {
            return Ok(NextBatch::TornTail);
        }
        let found = <[u8; 4]>::try_from(magic).unwrap_or_default();
        return Ok(NextBatch::Corrupted(CorruptionReason::WrongMagic { found }));
    }
    let payload_length = <[u8; 4]>::try_from(length_bytes).map_or(u32::MAX, u32::from_le_bytes);
    let batch_length_bytes = header_bytes
        .saturating_add(u64::from(payload_length))
        .saturating_add(u64::try_from(CHECKSUM_SIZE_BYTES).unwrap_or(u64::MAX));
    if batch_length_bytes > remaining_bytes {
        return Ok(NextBatch::TornTail);
    }
    let batch_length = usize::try_from(batch_length_bytes).unwrap_or(usize::MAX);
    batch_bytes.clear();
    batch_bytes.resize(batch_length, 0);
    let (header_part, after_header) = batch_bytes.split_at_mut(BATCH_HEADER_SIZE_BYTES);
    header_part.copy_from_slice(&header);
    source.read_exact(after_header)?;
    let checked_length = batch_length.saturating_sub(CHECKSUM_SIZE_BYTES);
    let (checked_bytes, checksum) = batch_bytes.split_at(checked_length);
    let expected = Hash256::double_sha256(checked_bytes);
    if checksum == expected.as_bytes() {
        return Ok(NextBatch::Whole {
            length_bytes: batch_length_bytes,
        });
    }
    if batch_length_bytes == remaining_bytes {
        return Ok(NextBatch::TornTail);
    }
    Ok(NextBatch::Corrupted(CorruptionReason::ChecksumMismatch))
}

/// Whether the next `rest_bytes` of `source`, the last ones of the log, are those of one batch whose start never came to the disk, when a power cut stopped its
/// write: zeros to the end, the end of a batch, or a part of it that no damage leaves, with nothing that starts another. A disk takes the pages of a write in
/// any order.
///
/// A batch that was whole, and that the disk lost the start of since, is let go of too: the coins, written after it, tell then that their last block is not in
/// the index.
fn is_a_cut_batch(source: &mut impl Read, rest_bytes: u64) -> io::Result<bool> {
    let Some(written) = span_written_without_a_magic(source, rest_bytes)? else {
        return Ok(false);
    };
    let checksum_bytes = u64::try_from(CHECKSUM_SIZE_BYTES).unwrap_or(u64::MAX);
    let has_its_end = written.end > rest_bytes.saturating_sub(checksum_bytes);
    let written_bytes = written.end.saturating_sub(written.start);
    Ok(written.is_empty() || has_its_end || written_bytes >= LEAST_WRITTEN_BYTES)
}

/// From the first to the last of the next `rest_bytes` of `source` that are not zeros, empty when all are; `None` when one of them starts a batch.
fn span_written_without_a_magic(
    source: &mut impl Read,
    rest_bytes: u64,
) -> io::Result<Option<Range<u64>>> {
    let is_written = |byte: &u8| *byte != 0;
    let mut first_written = None;
    let mut written_end = 0;
    let mut chunk = Vec::with_capacity(BATCH_MAGIC.len() + SEARCH_CHUNK_BYTES);
    let mut read_bytes: u64 = 0;
    while read_bytes < rest_bytes {
        // The last bytes of the chunk before stay in front of the next one: a magic may start there.
        let kept_from = chunk.len().saturating_sub(BATCH_MAGIC.len() - 1);
        chunk.drain(..kept_from);
        let new_from = chunk.len();
        let new_bytes = usize::try_from(rest_bytes - read_bytes)
            .unwrap_or(usize::MAX)
            .min(SEARCH_CHUNK_BYTES);
        chunk.resize(new_from + new_bytes, 0);
        let new_part = chunk.get_mut(new_from..).unwrap_or_default();
        source.read_exact(new_part)?;
        let offset_of = |place: usize| read_bytes + u64::try_from(place).unwrap_or(u64::MAX);
        if let Some(first) = new_part.iter().position(is_written) {
            first_written = first_written.or(Some(offset_of(first)));
        }
        if let Some(last) = new_part.iter().rposition(is_written) {
            written_end = offset_of(last) + 1;
        }
        let mut places = chunk.windows(BATCH_MAGIC.len());
        if places.any(|bytes| bytes == BATCH_MAGIC) {
            return Ok(None);
        }
        read_bytes = offset_of(new_bytes);
    }
    Ok(Some(first_written.unwrap_or(written_end)..written_end))
}

/// Where [`BATCH_MAGIC`] is found in `file` from `start_bytes` to `end_bytes`, read a chunk at a
/// time.
fn offsets_of_magic(file: &File, start_bytes: u64, end_bytes: u64) -> io::Result<Vec<u64>> {
    let mut offsets = Vec::new();
    let mut chunk = vec![0_u8; SEARCH_CHUNK_BYTES];
    // A magic cut by the end of a chunk is found whole in the next one.
    let overlap_bytes = BATCH_MAGIC.len() - 1;
    let step_bytes = u64::try_from(SEARCH_CHUNK_BYTES - overlap_bytes).unwrap_or(1);
    let mut chunk_start = start_bytes;
    while chunk_start < end_bytes {
        let left_bytes = usize::try_from(end_bytes - chunk_start).unwrap_or(usize::MAX);
        let chunk_length = left_bytes.min(SEARCH_CHUNK_BYTES);
        let read_part = chunk.get_mut(..chunk_length).unwrap_or_default();
        file.read_exact_at(read_part, chunk_start)?;
        for (place, candidate) in (0_u64..).zip(read_part.windows(BATCH_MAGIC.len())) {
            if candidate == BATCH_MAGIC {
                offsets.push(chunk_start.saturating_add(place));
            }
        }
        chunk_start = chunk_start.saturating_add(step_bytes);
    }
    Ok(offsets)
}

/// Decodes every record of `payload` and gives each to `visit`; returns the payload's last block
/// file.
fn visit_payload(
    payload: &[u8],
    mut visit: impl FnMut(IndexRecord),
) -> Result<u32, CorruptionReason> {
    let mut reader = ByteReader::new(payload);
    let last_file_number = read_u32(&mut reader)?;
    let record_count = read_u32(&mut reader)?;
    let records_length = payload.len().saturating_sub(PAYLOAD_HEADER_SIZE_BYTES);
    let most_records = records_length / MIN_RECORD_SIZE_BYTES;
    let record_count = usize::try_from(record_count)
        .ok()
        .filter(|count| *count <= most_records)
        .ok_or(CorruptionReason::RecordsDoNotFillPayload)?;
    for _ in 0..record_count {
        visit(decode_record(&mut reader)?);
    }
    if reader.unread_byte_count() > 0 {
        return Err(CorruptionReason::RecordsDoNotFillPayload);
    }
    Ok(last_file_number)
}

fn read_u32(reader: &mut ByteReader<'_>) -> Result<u32, CorruptionReason> {
    reader
        .read_u32_le()
        .map_err(|_| CorruptionReason::RecordsDoNotFillPayload)
}

fn read_u8(reader: &mut ByteReader<'_>) -> Result<u8, CorruptionReason> {
    reader
        .read_u8()
        .map_err(|_| CorruptionReason::RecordsDoNotFillPayload)
}

fn decode_record(reader: &mut ByteReader<'_>) -> Result<IndexRecord, CorruptionReason> {
    match read_u8(reader)? {
        BLOCK_RECORD_TAG => decode_block_record(reader, OffsetWidth::Short).map(IndexRecord::Block),
        WIDE_BLOCK_RECORD_TAG => {
            decode_block_record(reader, OffsetWidth::Wide).map(IndexRecord::Block)
        }
        FILE_RECORD_TAG => decode_file_record(reader, OffsetWidth::Short),
        WIDE_FILE_RECORD_TAG => decode_file_record(reader, OffsetWidth::Wide),
        tag => Err(CorruptionReason::UnknownRecordTag { tag }),
    }
}

fn decode_block_record(
    reader: &mut ByteReader<'_>,
    undo_offset_width: OffsetWidth,
) -> Result<BlockIndexEntry, CorruptionReason> {
    let height = read_u32(reader)?;
    let validity = validity_of_code(read_u8(reader)?)?;
    let transaction_count = read_u32(reader)?;
    let held_data = HeldData::of_code(read_u8(reader)?)?;
    let file_number = read_u32(reader)?;
    let data_offset_bytes = read_u32(reader)?;
    let undo_offset_bytes = undo_offset_width.read(reader)?;
    let header = BlockHeader::decode(reader).map_err(|_| CorruptionReason::UndecodableHeader)?;
    let block_position = BlockPosition {
        file_number,
        data_offset_bytes,
    };
    let undo_position = UndoPosition {
        file_number,
        data_offset_bytes: undo_offset_bytes,
    };
    let (block_position, undo_position) = match held_data {
        HeldData::Nothing => (None, None),
        HeldData::Data => (Some(block_position), None),
        HeldData::DataAndUndo => (Some(block_position), Some(undo_position)),
    };
    Ok(BlockIndexEntry {
        height,
        header,
        validity,
        transaction_count,
        block_position,
        undo_position,
    })
}

fn decode_file_record(
    reader: &mut ByteReader<'_>,
    undo_size_width: OffsetWidth,
) -> Result<IndexRecord, CorruptionReason> {
    let file_number = read_u32(reader)?;
    let info = BlockFileInfo {
        block_count: read_u32(reader)?,
        size_bytes: read_u32(reader)?,
        undo_size_bytes: undo_size_width.read(reader)?,
        lowest_height: read_u32(reader)?,
        highest_height: read_u32(reader)?,
        earliest_time: read_u32(reader)?,
        latest_time: read_u32(reader)?,
    };
    Ok(IndexRecord::File { file_number, info })
}

/// The log file, open for appending.
#[derive(Debug)]
pub struct IndexLog {
    path: PathBuf,
    file: File,
    length_bytes: u64,
}

impl IndexLog {
    /// Opens the log at `path`, creating it when absent, replays it, and cuts off a torn last batch
    /// (synced), so that the next batch follows the last whole one.
    ///
    /// # Errors
    ///
    /// [`IndexLogError`]: the file system refusing, or a damaged log.
    pub fn open(path: &Path) -> Result<(IndexLog, IndexLogContents), IndexLogError> {
        let mut contents = IndexLogContents::default();
        let (log, replayed) = IndexLog::open_replaying(path, &mut contents)?;
        contents.valid_length_bytes = replayed.valid_length_bytes;
        contents.torn_tail_bytes = replayed.torn_tail_bytes;
        Ok((log, contents))
    }

    /// Opens the log at `path` as [`IndexLog::open`] does, its entries put straight into a block
    /// index, one batch of the file in memory at a time: what the node opens its storage with.
    ///
    /// # Errors
    ///
    /// [`IndexLogError`]: the file system refusing, or a damaged log.
    pub fn open_loading(path: &Path) -> Result<(IndexLog, LoadedIndexLog), IndexLogError> {
        let mut loaded = LoadedIndexLog::default();
        let (log, replayed) = IndexLog::open_replaying(path, &mut loaded)?;
        loaded.valid_length_bytes = replayed.valid_length_bytes;
        loaded.torn_tail_bytes = replayed.torn_tail_bytes;
        if !loaded.index.is_in_height_order() {
            let placing_start = Instant::now();
            loaded.index = std::mem::take(&mut loaded.index).placed_by_height();
            crate::log_info!(
                "block index: {} entries read back in another order, placed by height in {:.1} s",
                loaded.index.len(),
                placing_start.elapsed().as_secs_f64()
            );
        }
        Ok((log, loaded))
    }

    /// Opens the log at `path`, creating it when absent, replays it into `sink`, and cuts off a
    /// torn last batch (synced), so that the next batch follows the last whole one.
    fn open_replaying(
        path: &Path,
        sink: &mut impl ReplaySink,
    ) -> Result<(IndexLog, ReplayedLength), IndexLogError> {
        let as_index_error =
            |operation, error: io::Error| IndexLogError::File(file_error(path, operation, &error));
        let file = held_files::open_with(
            OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false),
            path,
        )
        .map_err(|error| as_index_error(FileOperation::Open, error))?;
        let log_length_bytes = file
            .metadata()
            .map_err(|error| as_index_error(FileOperation::Read, error))?
            .len();
        let mut source = &file;
        let replayed =
            replay_log(&mut source, log_length_bytes, sink).map_err(|failure| match failure {
                ReplayFailure::Corrupted(refusal) => refusal,
                ReplayFailure::Source(error) => as_index_error(FileOperation::Read, error),
            })?;
        let log = IndexLog {
            path: path.to_path_buf(),
            file,
            length_bytes: replayed.valid_length_bytes,
        };
        if replayed.torn_tail_bytes > 0 {
            log.refuse_a_whole_batch_in_the_tail(log_length_bytes)?;
            log.cut_torn_tail()?;
        }
        Ok((log, replayed))
    }

    /// The log at `path`, whose every write the system refuses: a full disk, for the tests.
    #[cfg(test)]
    pub(super) fn open_read_only(path: &Path) -> IndexLog {
        IndexLog {
            path: path.to_path_buf(),
            file: held_files::open(path).unwrap(),
            length_bytes: std::fs::metadata(path).unwrap().len(),
        }
    }

    /// Refuses a log whose tail, from its last whole batch to `log_length_bytes`, holds another
    /// whole one: a damaged length made the batch before it look like a write cut short, and cutting
    /// there would lose every batch after it.
    fn refuse_a_whole_batch_in_the_tail(&self, log_length_bytes: u64) -> Result<(), IndexLogError> {
        let as_index_error = |error: io::Error| {
            IndexLogError::File(file_error(&self.path, FileOperation::Read, &error))
        };
        let tail_start = self.length_bytes.saturating_add(1);
        for offset_bytes in
            offsets_of_magic(&self.file, tail_start, log_length_bytes).map_err(as_index_error)?
        {
            let mut source = &self.file;
            source
                .seek(SeekFrom::Start(offset_bytes))
                .map_err(as_index_error)?;
            let remaining_bytes = log_length_bytes.saturating_sub(offset_bytes);
            let batch = read_next_batch(&mut source, remaining_bytes, &mut Vec::new())
                .map_err(as_index_error)?;
            if matches!(batch, NextBatch::Whole { .. }) {
                return Err(IndexLogError::Corrupted {
                    offset_bytes: self.length_bytes,
                    reason: CorruptionReason::LengthPastAWholeBatch,
                });
            }
        }
        Ok(())
    }

    fn cut_torn_tail(&self) -> Result<(), IndexLogError> {
        let as_index_error = |operation, error: io::Error| {
            IndexLogError::File(file_error(&self.path, operation, &error))
        };
        self.file
            .set_len(self.length_bytes)
            .map_err(|error| as_index_error(FileOperation::Truncate, error))?;
        self.file
            .sync_all()
            .map_err(|error| as_index_error(FileOperation::Sync, error))
    }

    /// Appends `batch` and syncs the log: once this returns, the batch survives a crash. Returns
    /// the bytes written.
    ///
    /// # Errors
    ///
    /// [`IndexLogError`]: the file system refusing, or a batch too large.
    pub fn append_synced(&mut self, batch: &IndexBatch) -> Result<u64, IndexLogError> {
        let bytes = encode_batch(batch)?;
        let as_index_error = |operation, error: io::Error| {
            IndexLogError::File(file_error(&self.path, operation, &error))
        };
        write_all_at(&self.file, &bytes, self.length_bytes)
            .map_err(|error| as_index_error(FileOperation::Write, error))?;
        let written_bytes = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        disk_writes::count(WritePurpose::BlockIndex, written_bytes);
        let end_bytes = self.length_bytes.saturating_add(written_bytes);
        // What a longer write cut short may have left behind this one would read as a batch.
        self.file
            .set_len(end_bytes)
            .map_err(|error| as_index_error(FileOperation::Truncate, error))?;
        self.file
            .sync_all()
            .map_err(|error| as_index_error(FileOperation::Sync, error))?;
        if self.length_bytes == 0 {
            let directory = self.path.parent().unwrap_or(Path::new("."));
            sync_directory(directory).map_err(IndexLogError::File)?;
        }
        self.length_bytes = end_bytes;
        Ok(written_bytes)
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{BlockHash, BlockHeader, Hash256, MerkleRoot};

    use super::{
        BATCH_HEADER_SIZE_BYTES, BLOCK_RECORD_SIZE_BYTES, BLOCK_RECORD_TAG, CHECKSUM_SIZE_BYTES,
        CorruptionReason, FILE_RECORD_SIZE_BYTES, FILE_RECORD_TAG, IndexBatch, IndexLog,
        IndexLogError, IndexRecord, PAYLOAD_HEADER_SIZE_BYTES, decode_log, encode_batch,
    };
    use crate::storage::block_index::{
        BlockFileInfo, BlockIndexEntry, BlockPosition, BlockValidity, UndoPosition,
    };

    fn entry(nonce: u32, held: u8) -> BlockIndexEntry {
        let header = BlockHeader {
            version: 0x2000_0000,
            previous_block_hash: BlockHash::from_hash(Hash256::from_bytes(
                [u8::try_from(nonce % 256).unwrap(); 32],
            )),
            merkle_root: MerkleRoot::from_hash(Hash256::ZERO),
            time: 1_714_777_860 + nonce,
            bits: 0x1d00_ffff,
            nonce,
        };
        let block_position = BlockPosition {
            file_number: 2,
            data_offset_bytes: 8 + nonce,
        };
        let undo_position = UndoPosition {
            file_number: 2,
            data_offset_bytes: 8,
        };
        BlockIndexEntry {
            height: nonce,
            header,
            validity: BlockValidity::Scripts,
            transaction_count: 3,
            block_position: (held > 0).then_some(block_position),
            undo_position: (held > 1).then_some(undo_position),
        }
    }

    fn batch(first_nonce: u32) -> IndexBatch {
        IndexBatch {
            last_file_number: 2,
            records: vec![
                IndexRecord::Block(entry(first_nonce, 0)),
                IndexRecord::Block(entry(first_nonce + 1, 1)),
                IndexRecord::Block(entry(first_nonce + 2, 2)),
                IndexRecord::File {
                    file_number: 2,
                    info: BlockFileInfo {
                        block_count: 3,
                        size_bytes: 900,
                        undo_size_bytes: 120,
                        lowest_height: first_nonce,
                        highest_height: first_nonce + 2,
                        earliest_time: 10,
                        latest_time: 20,
                    },
                },
            ],
        }
    }

    fn log_of(batches: &[IndexBatch]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for each_batch in batches {
            bytes.extend_from_slice(&encode_batch(each_batch).unwrap());
        }
        bytes
    }

    #[test]
    fn passing_every_record_of_a_batch_is_replayed() {
        let contents = decode_log(&log_of(&[batch(10)])).unwrap();

        assert_eq!(contents.entries.len(), 3);
        assert_eq!(contents.entries[&entry(12, 2).block_hash()], entry(12, 2));
        assert_eq!(contents.file_infos[&2].block_count, 3);
        assert_eq!(contents.last_file_number, Some(2));
        assert_eq!(contents.torn_tail_bytes, 0);
    }

    /// An undo offset and an undo size past four gibibytes come back as written.
    #[test]
    fn inverse_undo_places_past_four_gibibytes_are_read_back() {
        const PAST_FOUR_GIBIBYTES: u64 = (1 << 32) + 8;
        let mut wide = batch(10);
        for record in &mut wide.records {
            match record {
                IndexRecord::Block(written) => {
                    if let Some(undo) = written.undo_position.as_mut() {
                        undo.data_offset_bytes = PAST_FOUR_GIBIBYTES;
                    }
                }
                IndexRecord::File { info, .. } => info.undo_size_bytes = PAST_FOUR_GIBIBYTES,
            }
        }

        let contents = decode_log(&log_of(&[wide])).unwrap();

        let read = contents.entries[&entry(12, 2).block_hash()];
        let undo_offset = read.undo_position.unwrap().data_offset_bytes;
        assert_eq!(undo_offset, PAST_FOUR_GIBIBYTES);
        assert_eq!(contents.file_infos[&2].undo_size_bytes, PAST_FOUR_GIBIBYTES);
        assert_eq!(contents.file_infos[&2].lowest_height, 10);
    }

    /// Records whose places fit in four bytes are written so: older logs still read.
    #[test]
    fn neutral_the_records_of_ordinary_files_keep_their_tags_and_sizes() {
        let bytes = encode_batch(&batch(10)).unwrap();

        let records_start = BATCH_HEADER_SIZE_BYTES + PAYLOAD_HEADER_SIZE_BYTES;
        let records_size = 3 * BLOCK_RECORD_SIZE_BYTES + FILE_RECORD_SIZE_BYTES;
        assert_eq!(
            bytes.len(),
            records_start + records_size + CHECKSUM_SIZE_BYTES
        );
        assert_eq!(bytes[records_start], BLOCK_RECORD_TAG);
        let file_record = records_start + 3 * BLOCK_RECORD_SIZE_BYTES;
        assert_eq!(bytes[file_record], FILE_RECORD_TAG);
    }

    #[test]
    fn inverse_a_later_record_replaces_an_earlier_one_of_the_same_block() {
        let mut later = entry(10, 2);
        later.validity = BlockValidity::Failed;
        let second = IndexBatch {
            last_file_number: 3,
            records: vec![IndexRecord::Block(later)],
        };

        let contents = decode_log(&log_of(&[batch(10), second])).unwrap();

        assert_eq!(contents.entries[&later.block_hash()], later);
        assert_eq!(contents.last_file_number, Some(3));
    }

    #[test]
    fn neutral_a_torn_last_batch_is_dropped_and_the_whole_ones_kept() {
        let whole = log_of(&[batch(10)]);
        let mut torn = whole.clone();
        let next_batch = log_of(&[batch(20)]);
        torn.extend_from_slice(&next_batch[..next_batch.len() - 5]);

        let contents = decode_log(&torn).unwrap();

        assert_eq!(
            contents,
            decode_log(&whole)
                .map(|mut expected| {
                    expected.torn_tail_bytes = u64::try_from(next_batch.len() - 5).unwrap();
                    expected
                })
                .unwrap()
        );
    }

    #[test]
    fn breaking_a_damaged_batch_followed_by_another_is_refused_with_its_offset() {
        let mut log = log_of(&[batch(10), batch(20)]);
        log[20] ^= 0x01;

        let refusal = decode_log(&log).unwrap_err();

        assert_eq!(
            refusal,
            IndexLogError::Corrupted {
                offset_bytes: 0,
                reason: CorruptionReason::ChecksumMismatch
            }
        );
    }

    #[test]
    fn breaking_a_batch_with_another_magic_is_refused() {
        let mut log = log_of(&[batch(10)]);
        log[0] = b'X';

        let refusal = decode_log(&log).unwrap_err();

        assert_eq!(
            refusal,
            IndexLogError::Corrupted {
                offset_bytes: 0,
                reason: CorruptionReason::WrongMagic { found: *b"X2ix" }
            }
        );
    }

    /// A torn batch written by a crash is cut off the file when the log is opened, so that the next
    /// batch follows the last whole one and the log reads back whole.
    #[test]
    fn derived_opening_cuts_a_torn_tail_and_the_next_batch_follows_the_whole_ones() {
        let directory = crate::test_folders::own_folder().join(format!(
            "node-index-log-{}-{}",
            std::process::id(),
            line!()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("block-index.log");
        let mut bytes = log_of(&[batch(10)]);
        bytes.extend_from_slice(b"b2ix\xff");
        std::fs::write(&path, &bytes).unwrap();

        let (mut log, contents) = IndexLog::open(&path).unwrap();
        log.append_synced(&batch(20)).unwrap();
        let (_, reopened) = IndexLog::open(&path).unwrap();

        assert_eq!(contents.torn_tail_bytes, 5);
        assert_eq!(reopened.entries.len(), 6);
        assert_eq!(reopened.torn_tail_bytes, 0);
        std::fs::remove_dir_all(&directory).unwrap();
    }
}

/// The log replayed a batch at a time into the block index.
#[cfg(test)]
mod loading_tests {
    use std::fs::OpenOptions;
    use std::io::Write;
    use std::path::{Path, PathBuf};

    use bitcoin2050_primitives::{BlockHash, BlockHeader, Hash256, MerkleRoot};

    use super::{
        CorruptionReason, IndexBatch, IndexLog, IndexLogError, IndexRecord, SEARCH_CHUNK_BYTES,
        decode_log, encode_batch,
    };
    use crate::storage::block_index::{BlockFileInfo, BlockIndexEntry, BlockValidity};

    fn entry(nonce: u32, validity: BlockValidity) -> BlockIndexEntry {
        BlockIndexEntry {
            height: nonce,
            header: BlockHeader {
                version: 4,
                previous_block_hash: BlockHash::default(),
                merkle_root: MerkleRoot::from_hash(Hash256::ZERO),
                time: 1_700_000_000,
                bits: 0x1d00_ffff,
                nonce,
            },
            validity,
            transaction_count: 2,
            block_position: None,
            undo_position: None,
        }
    }

    /// Two batches: three blocks and a file, then a later entry of the first block.
    fn two_batches() -> Vec<u8> {
        let first = IndexBatch {
            last_file_number: 4,
            records: vec![
                IndexRecord::Block(entry(1, BlockValidity::Header)),
                IndexRecord::Block(entry(2, BlockValidity::Header)),
                IndexRecord::Block(entry(3, BlockValidity::Header)),
                IndexRecord::File {
                    file_number: 4,
                    info: BlockFileInfo::default(),
                },
            ],
        };
        let second = IndexBatch {
            last_file_number: 5,
            records: vec![IndexRecord::Block(entry(1, BlockValidity::Scripts))],
        };
        let mut bytes = encode_batch(&first).unwrap();
        bytes.extend_from_slice(&encode_batch(&second).unwrap());
        bytes
    }

    fn scratch_log(name: &str, bytes: &[u8]) -> PathBuf {
        let directory = crate::test_folders::own_folder()
            .join(format!("node-index-loading-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("block-index.log");
        std::fs::write(&path, bytes).unwrap();
        path
    }

    fn remove_log(path: &Path) {
        if let Some(directory) = path.parent() {
            std::fs::remove_dir_all(directory).ok();
        }
    }

    #[test]
    fn passing_the_loading_open_gives_the_index_every_blocks_last_entry() {
        let path = scratch_log("passing", &two_batches());

        let (_, loaded) = IndexLog::open_loading(&path).unwrap();

        assert_eq!(loaded.index.len(), 3);
        let first = loaded
            .index
            .entry(&entry(1, BlockValidity::Header).block_hash());
        assert_eq!(first.unwrap().validity, BlockValidity::Scripts);
        assert_eq!(loaded.last_file_number, Some(5));
        assert_eq!(loaded.file_infos.len(), 1);
        assert_eq!(loaded.index.dirty_count(), 0);
        remove_log(&path);
    }

    /// A damaged batch followed by another is refused by the loading open as by the reading of the
    /// whole log: with its offset and its reason, nothing loaded.
    #[test]
    fn breaking_a_damaged_batch_is_refused_by_the_loading_open_too() {
        let mut bytes = two_batches();
        bytes[20] ^= 0x01;
        let path = scratch_log("damaged", &bytes);

        let refusal = IndexLog::open_loading(&path).unwrap_err();

        let expected = IndexLogError::Corrupted {
            offset_bytes: 0,
            reason: CorruptionReason::ChecksumMismatch,
        };
        assert_eq!(refusal, expected);
        assert_eq!(decode_log(&bytes).unwrap_err(), expected);
        remove_log(&path);
    }

    /// The loading open and the reading of the whole log agree on every entry, every file and both
    /// lengths, a torn tail included.
    /// One bit of the first batch's length makes it look like a write cut short. The node stops, and
    /// the log, which can be repaired, stays whole.
    #[test]
    fn breaking_a_damaged_length_before_a_whole_batch_is_refused_and_nothing_is_cut() {
        const TOP_BYTE_OF_THE_LENGTH: usize = 7;
        let mut bytes = two_batches();
        bytes[TOP_BYTE_OF_THE_LENGTH] ^= 0x01;
        let path = scratch_log("damaged-length", &bytes);

        let refusal = IndexLog::open(&path).unwrap_err();

        let expected = IndexLogError::Corrupted {
            offset_bytes: 0,
            reason: CorruptionReason::LengthPastAWholeBatch,
        };
        assert_eq!(refusal, expected);
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        remove_log(&path);
    }

    /// A write that a full disk cut short leaves its bytes behind the last batch.
    #[test]
    fn breaking_what_a_cut_write_left_does_not_follow_the_next_batch() {
        let path = scratch_log("left-behind", &two_batches());
        let (mut log, _) = IndexLog::open(&path).unwrap();
        let mut left_behind = OpenOptions::new().append(true).open(&path).unwrap();
        left_behind.write_all(&[0x5a; 5_000]).unwrap();
        let next_batch = IndexBatch {
            last_file_number: 0,
            records: vec![IndexRecord::Block(entry(9, BlockValidity::Header))],
        };

        log.append_synced(&next_batch).unwrap();
        drop(log);

        let (_, contents) = IndexLog::open(&path).unwrap();
        assert_eq!(contents.torn_tail_bytes, 0);
        remove_log(&path);
    }

    #[test]
    fn neutral_the_loading_open_and_the_whole_reading_agree() {
        let mut bytes = two_batches();
        bytes.extend_from_slice(b"b2ix\x05");
        let whole = decode_log(&bytes).unwrap();
        let path = scratch_log("agree", &bytes);

        let (_, loaded) = IndexLog::open_loading(&path).unwrap();

        assert_eq!(loaded.index.len(), whole.entries.len());
        for (block_hash, whole_entry) in &whole.entries {
            assert_eq!(loaded.index.entry(block_hash), Some(*whole_entry));
        }
        assert_eq!(loaded.file_infos, whole.file_infos);
        assert_eq!(loaded.last_file_number, whole.last_file_number);
        assert_eq!(loaded.valid_length_bytes, whole.valid_length_bytes);
        assert_eq!(loaded.torn_tail_bytes, whole.torn_tail_bytes);
        remove_log(&path);
    }

    /// A log whose batches put the blocks in the order of their hashes is loaded with its entries
    /// placed by height.
    #[test]
    fn passing_a_log_written_out_of_height_order_is_loaded_by_height() {
        let batch = IndexBatch {
            last_file_number: 0,
            records: vec![
                IndexRecord::Block(entry(3, BlockValidity::Header)),
                IndexRecord::Block(entry(1, BlockValidity::Header)),
                IndexRecord::Block(entry(2, BlockValidity::Header)),
            ],
        };
        let path = scratch_log("hash-order", &encode_batch(&batch).unwrap());

        let (_, loaded) = IndexLog::open_loading(&path).unwrap();

        assert!(loaded.index.is_in_height_order());
        let heights: Vec<u32> = loaded
            .index
            .entries()
            .map(|loaded_entry| loaded_entry.height)
            .collect();
        assert_eq!(heights, vec![1, 2, 3]);
        assert_eq!(loaded.index.dirty_count(), 0);
        remove_log(&path);
    }

    /// A batch appended after a loading open is loaded at the next one: the torn tail was cut, and
    /// the new batch follows the whole ones.
    #[test]
    fn inverse_a_batch_appended_after_loading_is_loaded_at_the_next_opening() {
        let mut bytes = two_batches();
        bytes.extend_from_slice(b"b2ix\x05");
        let path = scratch_log("appended", &bytes);
        let later = IndexBatch {
            last_file_number: 6,
            records: vec![IndexRecord::Block(entry(8, BlockValidity::Header))],
        };

        let (mut log, first_opening) = IndexLog::open_loading(&path).unwrap();
        log.append_synced(&later).unwrap();
        let (_, second_opening) = IndexLog::open_loading(&path).unwrap();

        assert_eq!(first_opening.torn_tail_bytes, 5);
        assert_eq!(second_opening.torn_tail_bytes, 0);
        assert_eq!(second_opening.index.len(), 4);
        assert_eq!(second_opening.last_file_number, Some(6));
        remove_log(&path);
    }

    /// The power went while a batch of several pages was written, and the disk had taken its end before its start: it is the last one, and nothing whole
    /// comes after it. The same batch without any other of its pages, without two of them, or of which the last bytes alone came, is torn too.
    #[test]
    fn derived_a_last_batch_is_torn_whichever_of_its_pages_are_missing() {
        const PAGE_BYTES: usize = 4_096;
        let records =
            (1..200).map(|nonce| IndexRecord::Block(entry(nonce, BlockValidity::Scripts)));
        let last = encode_batch(&IndexBatch {
            last_file_number: 6,
            records: records.collect(),
        })
        .unwrap();
        let page_at = |start: usize| start..last.len().min(start + PAGE_BYTES);
        let mut missing_parts = vec![vec![0..last.len() - 4]];
        for start in (0..last.len()).step_by(PAGE_BYTES) {
            missing_parts.push(vec![page_at(start)]);
            missing_parts.push(vec![page_at(0), page_at(start)]);
        }
        for missing in missing_parts {
            let mut torn = last.clone();
            for part in &missing {
                torn[part.clone()].fill(0);
            }

            let contents = decode_log(&[&two_batches()[..], &torn].concat()).unwrap();

            let torn_bytes = u64::try_from(last.len()).unwrap();
            assert_eq!(contents.torn_tail_bytes, torn_bytes, "without {missing:?}");
        }
    }

    /// A tail of zeros longer than one chunk of the check is a torn write, dropped; one byte that
    /// is not zero, past the first chunk, makes it corruption.
    #[test]
    fn derived_a_long_zero_tail_is_torn_and_one_stray_byte_makes_it_corrupt() {
        let whole_length = two_batches().len();
        let mut zero_tail = two_batches();
        zero_tail.resize(whole_length + 3 * SEARCH_CHUNK_BYTES, 0);
        let mut stray_byte = zero_tail.clone();
        stray_byte[whole_length + 2 * SEARCH_CHUNK_BYTES + 1] = 1;

        let torn = decode_log(&zero_tail).unwrap();
        let corrupt = decode_log(&stray_byte).unwrap_err();

        assert_eq!(
            torn.torn_tail_bytes,
            u64::try_from(3 * SEARCH_CHUNK_BYTES).unwrap()
        );
        assert_eq!(
            corrupt,
            IndexLogError::Corrupted {
                offset_bytes: u64::try_from(whole_length).unwrap(),
                reason: CorruptionReason::WrongMagic { found: [0; 4] }
            }
        );
    }
}
