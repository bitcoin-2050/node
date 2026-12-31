//! How a storage directory writes the data of its block and undo records.

use std::fmt;
use std::io::{ErrorKind, Write};
use std::path::Path;

use bitcoin2050_block_codec::{
    BlockCompression, BlockDecodeError, BlockLayout, StoredBlockError, decode_block,
    read_stored_block, store_block,
};
use bitcoin2050_primitives::constants::{
    BLOCK_HEADER_SIZE_BYTES, MAX_BLOCK_BASE_SIZE_BYTES, MAX_BLOCK_WEIGHT_UNITS,
    MAX_SCRIPT_SIZE_BYTES, MIN_INPUT_SIZE_BYTES,
};
use bitcoin2050_primitives::{Hash256, Sha256};
use bitcoin2050_utxo_store::held_files;
use bitcoin2050_zstd::{
    ChecksumOption, CompressionLevel, Compressor, DecodeError, DecoderLimits, EncoderOptions,
    decompress,
};

use crate::storage::flat_files::{FileError, FileOperation, file_error, sync_directory};

/// The file of a storage directory that names its encoding.
pub const BLOCK_ENCODING_FILE_NAME: &str = "block-encoding";
/// The file's text for plain bytes as they are.
const RAW_ENCODING_TEXT: &str = "raw\n";
/// What the file's text for compact records begins with, before their version.
const COMPACT_ENCODING_NAME: &str = "compact-";
/// The version of the compact records of this module.
const COMPACT_ENCODING_NUMBER: u32 = 1;
/// The file's text for the compact records of this module, version 1.
const COMPACT_ENCODING_TEXT: &str = "compact-1\n";
/// The start of the file's text for a directory that switched: plain bytes before the file numbered
/// after it, compact records from that file on (then a newline).
const SWITCHED_ENCODING_PREFIX: &str = "raw, then compact-1 from file ";
/// The file written first, then renamed over the encoding file: a crash leaves the old text or the
/// new one, never a part of either.
const BLOCK_ENCODING_NEW_FILE_NAME: &str = "block-encoding.new";

/// The level of compression: on these blocks, 3 gives the smallest records of the fast levels.
const RECORD_COMPRESSION_LEVEL: i32 = 3;

/// The largest serialized block, in bytes: a block's size never exceeds its weight (BIP141).
const MAX_BLOCK_SIZE_BYTES: u64 = MAX_BLOCK_WEIGHT_UNITS;
/// The largest window a record's frame may announce: the smallest power of two holding the largest
/// block (a frame of a content of known size takes a window no larger than it).
const MAX_FRAME_WINDOW_BYTES: u64 = MAX_BLOCK_SIZE_BYTES.next_power_of_two();
/// What an undo coin holds beside its script, at most.
const MAX_UNDO_COIN_FIELDS_BYTES: usize = 32;
/// The most inputs a block holds: each takes at least `MIN_INPUT_SIZE_BYTES` of the block's base
/// size, every such byte weighing four units (BIP141).
const MAX_BLOCK_INPUTS: usize = MAX_BLOCK_BASE_SIZE_BYTES / MIN_INPUT_SIZE_BYTES;
/// The largest undo data, in bytes: the undo of a block holds one coin per input, a coin at most a
/// script of `MAX_SCRIPT_SIZE` with its fields, all derived from the consensus constants.
// The `as` widens a `usize` into a `u64`, which never truncates.
pub const MAX_UNDO_SIZE_BYTES: u64 =
    (MAX_BLOCK_INPUTS * (MAX_SCRIPT_SIZE_BYTES + MAX_UNDO_COIN_FIELDS_BYTES)) as u64;

/// The tag of a compact block record whose frame holds the first packed format of the `block-codec`
/// crate. Read, and no longer written: [`STORED_BLOCK_TAG`] is read back three times as fast.
const SPECIALISED_BLOCK_TAG: u8 = 1;
/// The tag of a compact block record whose frame holds the serialized block.
const SERIALIZED_BLOCK_TAG: u8 = 2;
/// The tag of a compact undo record whose undo bytes stand as they are: pruning deletes it before long.
const UNCOMPRESSED_UNDO_TAG: u8 = 5;
/// The tag of a compact undo record.
const UNDO_TAG: u8 = 3;
/// The tag of a compact block record that is a stored block of the `block-codec` crate, which has its own
/// frames and its own checksum.
const STORED_BLOCK_TAG: u8 = 4;

/// Under this, a block is packed and not compressed: a frame would take ten times longer to make, for some twenty bytes less.
const COMPRESSED_FROM_BYTES: usize = 1_024;
/// The undo bytes of a block that spends nothing, two counts of none: a frame of them would be ten times longer.
const UNDO_BYTES_OF_NO_SPENDING: [u8; 2] = [0, 0];

/// How a storage directory writes its records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockEncoding {
    /// Plain bytes as they are (`blk*.dat`, `rev*.dat`).
    Raw,
    /// The specialised format and our zstd.
    Compact,
}

/// How the files of a storage directory are written, file by file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectoryEncoding {
    /// Every file holds plain bytes.
    Raw,
    /// Every file holds compact records.
    Compact,
    /// The files before `first_compact_file` hold plain bytes, written before the directory
    /// switched; that file and those after it hold compact records.
    RawThenCompact {
        /// The first file of compact records.
        first_compact_file: u32,
    },
}

impl DirectoryEncoding {
    /// How the records of file `file_number` are written.
    #[must_use]
    pub fn of_file(self, file_number: u32) -> BlockEncoding {
        match self {
            DirectoryEncoding::Raw => BlockEncoding::Raw,
            DirectoryEncoding::Compact => BlockEncoding::Compact,
            DirectoryEncoding::RawThenCompact { first_compact_file } => {
                if file_number < first_compact_file {
                    BlockEncoding::Raw
                } else {
                    BlockEncoding::Compact
                }
            }
        }
    }

    /// How the records of the files to come are written: compact once switched.
    #[must_use]
    pub fn of_new_files(self) -> BlockEncoding {
        match self {
            DirectoryEncoding::Raw => BlockEncoding::Raw,
            DirectoryEncoding::Compact | DirectoryEncoding::RawThenCompact { .. } => {
                BlockEncoding::Compact
            }
        }
    }
}

impl From<BlockEncoding> for DirectoryEncoding {
    fn from(encoding: BlockEncoding) -> DirectoryEncoding {
        match encoding {
            BlockEncoding::Raw => DirectoryEncoding::Raw,
            BlockEncoding::Compact => DirectoryEncoding::Compact,
        }
    }
}

/// Why a directory's encoding file could not be read or written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EncodingFileError {
    /// The file system refused.
    File(FileError),
    /// The file names no encoding this node knows.
    Unknown {
        /// Its text, up to its first 32 bytes.
        found: String,
    },
}

impl fmt::Display for EncodingFileError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EncodingFileError::File(file_error) => write!(formatter, "{file_error}"),
            EncodingFileError::Unknown { found } if is_of_a_later_version(found) => write!(
                formatter,
                "{BLOCK_ENCODING_FILE_NAME} names an encoding that this version does not read: {found:?}. If a later version of the node wrote these blocks, start that version again. If none did, remove this file alone, and start again: the node finds in its blocks how they are written"
            ),
            EncodingFileError::Unknown { found } => write!(
                formatter,
                "{BLOCK_ENCODING_FILE_NAME} names no known encoding: {found:?}. Remove this file alone, and start again: the node finds in its blocks how they are written"
            ),
        }
    }
}

impl std::error::Error for EncodingFileError {}

/// Whether `text` names compact records numbered past those that this version writes: a byte changed in the file may give one too.
fn is_of_a_later_version(text: &str) -> bool {
    let number = text.trim_end().strip_prefix(COMPACT_ENCODING_NAME);
    number.is_some_and(|number| {
        number
            .parse::<u32>()
            .is_ok_and(|number| number > COMPACT_ENCODING_NUMBER)
    })
}

/// Longest text of an unknown encoding kept in its error.
const UNKNOWN_TEXT_SHOWN_BYTES: usize = 32;

/// The encoding of the blocks the storage `directory` holds: the one its file names.
///
/// # Errors
///
/// [`EncodingFileError`]: the file system refused, or the file names an unknown encoding.
pub fn read_or_create_encoding(
    directory: &Path,
    wanted: BlockEncoding,
    holds_blocks: bool,
) -> Result<BlockEncoding, EncodingFileError> {
    if let Some(text) = read_encoding_text(&directory.join(BLOCK_ENCODING_FILE_NAME))? {
        return encoding_of_text(&text);
    }
    let encoding = if holds_blocks {
        BlockEncoding::Raw
    } else {
        wanted
    };
    write_encoding(directory, encoding.into())?;
    Ok(encoding)
}

/// Writes the file that says how the storage `directory` writes its records.
pub(super) fn write_encoding(
    directory: &Path,
    encoding: DirectoryEncoding,
) -> Result<(), EncodingFileError> {
    let path = directory.join(BLOCK_ENCODING_FILE_NAME);
    let text = match encoding {
        DirectoryEncoding::Raw => RAW_ENCODING_TEXT.to_owned(),
        DirectoryEncoding::Compact => COMPACT_ENCODING_TEXT.to_owned(),
        DirectoryEncoding::RawThenCompact { first_compact_file } => {
            format!("{SWITCHED_ENCODING_PREFIX}{first_compact_file}\n")
        }
    };
    write_synced(directory, &path, &text).map_err(EncodingFileError::File)
}

/// The encoding of the storage `directory`, file by file, for a node that wants `wanted`: a
/// switched directory's, as its file names it.
///
/// # Errors
///
/// [`EncodingFileError`]: the file system refused, or the file names an unknown encoding.
pub fn read_or_switch_encoding(
    directory: &Path,
    wanted: BlockEncoding,
    holds_blocks: bool,
    last_file_number: Option<u32>,
) -> Result<DirectoryEncoding, EncodingFileError> {
    let path = directory.join(BLOCK_ENCODING_FILE_NAME);
    if let Some(first_compact_file) = read_first_compact_file(&path)? {
        return Ok(DirectoryEncoding::RawThenCompact { first_compact_file });
    }
    let held = read_or_create_encoding(directory, wanted, holds_blocks)?;
    match (held, wanted) {
        (BlockEncoding::Compact, _) => Ok(DirectoryEncoding::Compact),
        (BlockEncoding::Raw, BlockEncoding::Raw) => Ok(DirectoryEncoding::Raw),
        (BlockEncoding::Raw, BlockEncoding::Compact) => {
            switch_to_compact(directory, last_file_number)
        }
    }
}

/// The first compact file a switched directory's encoding file at `path` names; `None` when there
/// is no file, or when it names another encoding.
fn read_first_compact_file(path: &Path) -> Result<Option<u32>, EncodingFileError> {
    let text = read_encoding_text(path)?;
    Ok(text.and_then(|text| first_compact_file_of_text(&text)))
}

/// The text of the encoding file at `path`; `None` when there is no file. Bytes that are no text are shown as one: they name no encoding either.
fn read_encoding_text(path: &Path) -> Result<Option<String>, EncodingFileError> {
    match held_files::read(path) {
        Ok(bytes) => Ok(Some(String::from_utf8_lossy(&bytes).into_owned())),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(EncodingFileError::File(file_error(
            path,
            FileOperation::Read,
            &error,
        ))),
    }
}

/// The file number of a switched directory's text: the prefix, decimal digits only, then a newline;
/// `None` for any other text.
fn first_compact_file_of_text(text: &str) -> Option<u32> {
    let number_text = text
        .strip_prefix(SWITCHED_ENCODING_PREFIX)?
        .strip_suffix('\n')?;
    let is_decimal =
        !number_text.is_empty() && number_text.bytes().all(|byte| byte.is_ascii_digit());
    if !is_decimal {
        return None;
    }
    number_text.parse().ok()
}

/// Switches the storage `directory`, of plain bytes, to compact records from the file after
/// `last_file_number`, its file written before any compact record.
fn switch_to_compact(
    directory: &Path,
    last_file_number: Option<u32>,
) -> Result<DirectoryEncoding, EncodingFileError> {
    let Some(last_file_number) = last_file_number else {
        write_encoding(directory, DirectoryEncoding::Compact)?;
        return Ok(DirectoryEncoding::Compact);
    };
    // No file number left after the last one: the directory keeps plain bytes.
    let Some(first_compact_file) = last_file_number.checked_add(1) else {
        return Ok(DirectoryEncoding::Raw);
    };
    let switched = DirectoryEncoding::RawThenCompact { first_compact_file };
    write_encoding(directory, switched)?;
    crate::log_info!(
        "Block storage: compact records from file {first_compact_file} on; the files before stay as they are"
    );
    Ok(switched)
}

/// Writes `text` to `path` through a new file renamed over it, the new file synced first and the
/// directory after.
fn write_synced(directory: &Path, path: &Path, text: &str) -> Result<(), FileError> {
    let new_path = directory.join(BLOCK_ENCODING_NEW_FILE_NAME);
    let mut file = held_files::create(&new_path)
        .map_err(|error| file_error(&new_path, FileOperation::Open, &error))?;
    file.write_all(text.as_bytes())
        .map_err(|error| file_error(&new_path, FileOperation::Write, &error))?;
    file.sync_all()
        .map_err(|error| file_error(&new_path, FileOperation::Sync, &error))?;
    held_files::rename(&new_path, path)
        .map_err(|error| file_error(path, FileOperation::Rename, &error))?;
    sync_directory(directory)
}

fn encoding_of_text(text: &str) -> Result<BlockEncoding, EncodingFileError> {
    match text {
        RAW_ENCODING_TEXT => Ok(BlockEncoding::Raw),
        COMPACT_ENCODING_TEXT => Ok(BlockEncoding::Compact),
        _ => {
            let shown: String = text.chars().take(UNKNOWN_TEXT_SHOWN_BYTES).collect();
            Err(EncodingFileError::Unknown { found: shown })
        }
    }
}

/// Why a compact record's data could not be read back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompactRecordError {
    /// The data holds no tag.
    Empty,
    /// The tag is not one of a block record, or not the undo one.
    UnexpectedTag {
        /// The tag found.
        found: u8,
    },
    /// The frame is refused: damaged (its checksum), truncated, or larger than its kind allows.
    Frame(DecodeError),
    /// The specialised block does not decode.
    Specialised(BlockDecodeError),
    /// The stored block is refused: damaged (its checksum), truncated, or not one.
    Stored(StoredBlockError),
}

impl fmt::Display for CompactRecordError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CompactRecordError::Empty => formatter.write_str("a compact record without tag"),
            CompactRecordError::UnexpectedTag { found } => {
                write!(formatter, "a compact record of unexpected tag {found}")
            }
            CompactRecordError::Frame(decode_error) => {
                write!(formatter, "the record's zstd frame: {decode_error}")
            }
            CompactRecordError::Specialised(decode_error) => {
                write!(formatter, "the specialised block: {decode_error}")
            }
            CompactRecordError::Stored(stored_error) => write!(formatter, "{stored_error}"),
        }
    }
}

impl std::error::Error for CompactRecordError {}

/// How a compact undo record holds its undo bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UndoForm {
    Compressed,
    /// As they are: for a block that pruning deletes before long.
    AsEncoded,
}

/// The undo bytes of a block, and how a compact record holds them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UndoPayload {
    pub undo_bytes: Vec<u8>,
    pub form: UndoForm,
}

/// The compressor of a writer's compact records, its tables kept from one record to the next.
#[derive(Debug)]
pub struct RecordCompressor {
    level: CompressionLevel,
    compressor: Compressor,
    frame: Vec<u8>,
}

impl Default for RecordCompressor {
    fn default() -> Self {
        RecordCompressor::new()
    }
}

impl RecordCompressor {
    /// A compressor at the records' level, writing content checksums.
    #[must_use]
    pub fn new() -> RecordCompressor {
        let level =
            CompressionLevel::new(RECORD_COMPRESSION_LEVEL).unwrap_or(CompressionLevel::DEFAULT);
        RecordCompressor {
            level,
            compressor: Compressor::new(EncoderOptions {
                level,
                checksum: ChecksumOption::Included,
            }),
            frame: Vec::new(),
        }
    }

    /// The compact data of the serialized block `block_bytes`.
    pub fn block_data(&mut self, block_bytes: &[u8]) -> Vec<u8> {
        // Packed when that makes it smaller, serialized otherwise: every block consensus accepts is
        // stored one way or the other.
        let compression = if block_bytes.len() < COMPRESSED_FROM_BYTES {
            BlockCompression::None
        } else {
            BlockCompression::Zstd(self.level)
        };
        match store_block(block_bytes, BlockLayout::PackedWhenSmaller, compression) {
            Ok(stored) => tagged(STORED_BLOCK_TAG, &stored.record),
            // More bytes than any block has.
            Err(_) => self.tagged_frame(SERIALIZED_BLOCK_TAG, block_bytes),
        }
    }

    /// The compact data of the serialized block `block_bytes`, bound to it: what a record made
    /// ahead of its write carries ([`CompactBlockData`]).
    pub fn compact_block(&mut self, block_bytes: &[u8]) -> CompactBlockData {
        CompactBlockData {
            data: self.block_data(block_bytes),
            source: BlockFingerprint::of_block(block_bytes),
            undo_form: UndoForm::Compressed,
        }
    }

    /// The compact data of `payload`, in the form it asks for.
    pub fn undo_payload_data(&mut self, payload: &UndoPayload) -> Vec<u8> {
        match payload.form {
            UndoForm::Compressed => self.undo_data(&payload.undo_bytes),
            UndoForm::AsEncoded => tagged(UNCOMPRESSED_UNDO_TAG, &payload.undo_bytes),
        }
    }

    /// The compact data of the undo bytes `undo_bytes`.
    pub fn undo_data(&mut self, undo_bytes: &[u8]) -> Vec<u8> {
        if undo_bytes == UNDO_BYTES_OF_NO_SPENDING {
            // Without the checksum of a frame: their record has its own.
            return tagged(UNCOMPRESSED_UNDO_TAG, undo_bytes);
        }
        self.tagged_frame(UNDO_TAG, undo_bytes)
    }

    fn tagged_frame(&mut self, tag: u8, content: &[u8]) -> Vec<u8> {
        self.compressor.compress_into(content, &mut self.frame);
        tagged(tag, &self.frame)
    }
}

/// The tag, then the bytes.
fn tagged(tag: u8, bytes: &[u8]) -> Vec<u8> {
    let mut data = Vec::with_capacity(bytes.len() + 1);
    data.push(tag);
    data.extend_from_slice(bytes);
    data
}

/// A block's compact record data made ahead of its write, on another thread
/// ([`crate::storage::record_preparation`]), with what binds it to the block it was made from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactBlockData {
    data: Vec<u8>,
    source: BlockFingerprint,
    undo_form: UndoForm,
}

impl CompactBlockData {
    /// The record of the serialized block `block_bytes`, not compressed: for a block that pruning deletes
    /// before long. `None` for more bytes than any block has.
    #[must_use]
    pub fn uncompressed(block_bytes: &[u8]) -> Option<CompactBlockData> {
        let stored = store_block(block_bytes, BlockLayout::Serialized, BlockCompression::None);
        let record = stored.ok()?.record;
        Some(CompactBlockData {
            data: tagged(STORED_BLOCK_TAG, &record),
            source: BlockFingerprint::of_block(block_bytes),
            undo_form: UndoForm::AsEncoded,
        })
    }

    /// How to write the undo bytes of the block: as its record is.
    #[must_use]
    pub fn undo_form(&self) -> UndoForm {
        self.undo_form
    }

    /// Whether it was made from the block `block_bytes`.
    #[must_use]
    pub fn is_made_from(&self, block_bytes: &[u8]) -> bool {
        self.source == BlockFingerprint::of_block(block_bytes)
    }

    /// The length of the record's data.
    #[must_use]
    pub fn data_bytes(&self) -> usize {
        self.data.len()
    }

    /// The record's data.
    #[must_use]
    pub fn into_data(self) -> Vec<u8> {
        self.data
    }
}

/// What tells one block from another without reading it whole: its length, and the double SHA-256
/// of its first [`BLOCK_HEADER_SIZE_BYTES`] bytes, its hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BlockFingerprint {
    length_bytes: usize,
    header_hash: Hash256,
}

impl BlockFingerprint {
    fn of_block(block_bytes: &[u8]) -> BlockFingerprint {
        let header_bytes = block_bytes
            .get(..BLOCK_HEADER_SIZE_BYTES)
            .unwrap_or(block_bytes);
        let mut first_pass = Sha256::new();
        first_pass.update(header_bytes);
        BlockFingerprint {
            length_bytes: block_bytes.len(),
            header_hash: Hash256::from_first_sha256_pass(first_pass),
        }
    }
}

/// The serialized block of a compact block record's data.
///
/// # Errors
///
/// [`CompactRecordError`]: no tag or the undo one, a refused frame, a specialised block that does
/// not decode.
pub fn decode_block_data(data: &[u8]) -> Result<Vec<u8>, CompactRecordError> {
    let (&tag, frame) = data.split_first().ok_or(CompactRecordError::Empty)?;
    let limits = DecoderLimits::new(MAX_FRAME_WINDOW_BYTES, MAX_BLOCK_SIZE_BYTES);
    match tag {
        SPECIALISED_BLOCK_TAG => {
            let specialised =
                decompress(frame, &limits, None).map_err(CompactRecordError::Frame)?;
            decode_block(&specialised).map_err(CompactRecordError::Specialised)
        }
        SERIALIZED_BLOCK_TAG => decompress(frame, &limits, None).map_err(CompactRecordError::Frame),
        STORED_BLOCK_TAG => read_stored_block(frame).map_err(CompactRecordError::Stored),
        found => Err(CompactRecordError::UnexpectedTag { found }),
    }
}

/// The undo bytes of a compact undo record's data.
///
/// # Errors
///
/// [`CompactRecordError`]: no tag or a block one, a refused frame.
pub fn decode_undo_data(data: &[u8]) -> Result<Vec<u8>, CompactRecordError> {
    let (&tag, frame) = data.split_first().ok_or(CompactRecordError::Empty)?;
    if tag == UNCOMPRESSED_UNDO_TAG {
        return Ok(frame.to_vec());
    }
    if tag != UNDO_TAG {
        return Err(CompactRecordError::UnexpectedTag { found: tag });
    }
    // The writer's level never takes a window past 2 MiB, under the block bound's.
    let limits = DecoderLimits::new(MAX_FRAME_WINDOW_BYTES, MAX_UNDO_SIZE_BYTES);
    decompress(frame, &limits, None).map_err(CompactRecordError::Frame)
}

/// The largest data of a compact block record: a frame of the largest block written in raw zstd
/// blocks. A record announcing more is refused before it is read.
pub const MAX_COMPACT_BLOCK_DATA_BYTES: u64 = compact_record_bound_bytes(MAX_BLOCK_SIZE_BYTES);
/// The largest data of a compact undo record, by the same rule.
pub const MAX_COMPACT_UNDO_DATA_BYTES: u64 = compact_record_bound_bytes(MAX_UNDO_SIZE_BYTES);
/// The tag a compact record starts with.
const RECORD_TAG_BYTES: u64 = 1;

/// The largest compact record of a content of at most `content_bytes`: the largest frame of it, by
/// zstd's own bound, its frame header and checksum, and the tag.
const fn compact_record_bound_bytes(content_bytes: u64) -> u64 {
    content_bytes
        + content_bytes / FRAME_OVERHEAD_DIVISOR
        + ZSTD_FRAME_HEADER_AND_CHECKSUM_BYTES
        + RECORD_TAG_BYTES
}
/// The part of its content a frame may add.
const FRAME_OVERHEAD_DIVISOR: u64 = 256;
/// A frame header takes at most 18 bytes (magic 4, descriptor 1, window 1, dictionary 4, content
/// size 8; RFC 8878, 3.1.1.1) and its checksum 4.
const ZSTD_FRAME_HEADER_AND_CHECKSUM_BYTES: u64 = 18 + 4;

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "a failure is the test failure, with its location"
)]
mod tests {
    use super::{
        BLOCK_ENCODING_FILE_NAME, BlockCompression, BlockEncoding, BlockLayout,
        COMPRESSED_FROM_BYTES, CompactBlockData, CompactRecordError, EncodingFileError,
        MAX_BLOCK_SIZE_BYTES, MAX_COMPACT_BLOCK_DATA_BYTES, RecordCompressor, SERIALIZED_BLOCK_TAG,
        SPECIALISED_BLOCK_TAG, STORED_BLOCK_TAG, UNCOMPRESSED_UNDO_TAG, UNDO_BYTES_OF_NO_SPENDING,
        UNDO_TAG, UndoForm, UndoPayload, decode_block_data, decode_undo_data,
        read_or_create_encoding, store_block,
    };
    use crate::storage::undo::BlockUndo;
    use bitcoin2050_block_codec::{RecordError, StoredBlockError, encode_block};
    use bitcoin2050_zstd::DecodeError;

    /// Mainnet block 413,567 (976 KiB, before segregated witness).
    const MAINNET_BLOCK_413567: &[u8] = include_bytes!("../../tests/data/blocks/413567.raw");
    /// Signet blocks 269 206 (witness transactions) and 269 221 (a coinbase only).
    const SIGNET_BLOCK_269206_HEX: &str = include_str!("../../tests/data/signet/block-269206.hex");
    const SIGNET_BLOCK_269221_HEX: &str = include_str!("../../tests/data/signet/block-269221.hex");

    fn signet_blocks() -> [Vec<u8>; 2] {
        [
            crate::rpc::json::decode_hex(SIGNET_BLOCK_269206_HEX.trim()).unwrap(),
            crate::rpc::json::decode_hex(SIGNET_BLOCK_269221_HEX.trim()).unwrap(),
        ]
    }

    fn scratch_directory(name: &str) -> std::path::PathBuf {
        let directory = crate::test_folders::own_folder()
            .join(format!("node-block-encoding-{name}-{}", std::process::id()));
        std::fs::remove_dir_all(&directory).ok();
        std::fs::create_dir_all(&directory).unwrap();
        directory
    }

    #[test]
    fn passing_every_fixed_block_reads_back_byte_for_byte() {
        let mut compressor = RecordCompressor::new();
        let mut blocks = vec![MAINNET_BLOCK_413567.to_vec()];
        blocks.extend(signet_blocks());
        for block in blocks {
            let data = compressor.block_data(&block);
            assert_eq!(decode_block_data(&data).unwrap(), block);
        }
    }

    /// What a node wrote before [`STORED_BLOCK_TAG`]: the first packed format, or the serialized block, in
    /// one frame.
    fn records_of_the_first_format(block: &[u8]) -> [Vec<u8>; 2] {
        let mut compressor = RecordCompressor::new();
        let packed = encode_block(block).unwrap();
        [
            compressor.tagged_frame(SPECIALISED_BLOCK_TAG, &packed),
            compressor.tagged_frame(SERIALIZED_BLOCK_TAG, block),
        ]
    }

    /// A node that stored blocks before keeps them: nothing is written again.
    #[test]
    fn passing_records_of_the_first_format_still_read_back() {
        let mut blocks = vec![MAINNET_BLOCK_413567.to_vec()];
        blocks.extend(signet_blocks());
        for block in blocks {
            for record in records_of_the_first_format(&block) {
                assert_eq!(decode_block_data(&record).unwrap(), block);
            }
        }
    }

    /// One bit, anywhere in the record: its own checksum tells, before any block is given.
    #[test]
    fn breaking_a_damaged_stored_block_is_refused_by_its_checksum() {
        let mut compressor = RecordCompressor::new();
        let sound = compressor.block_data(MAINNET_BLOCK_413567);
        for position in [2, sound.len() / 2, sound.len() - 1] {
            let mut damaged = sound.clone();
            damaged[position] ^= 0x01;
            let refusal = decode_block_data(&damaged);
            assert!(
                matches!(
                    refusal,
                    Err(CompactRecordError::Stored(StoredBlockError::Record(
                        RecordError::ChecksumMismatch { .. }
                    )))
                ),
                "byte {position}: {refusal:?}"
            );
        }
    }

    /// A damaged frame is refused by its content checksum, before any block is given.
    #[test]
    fn breaking_a_damaged_frame_is_refused_by_its_checksum() {
        let [mut data, _] = records_of_the_first_format(MAINNET_BLOCK_413567);
        let last = data.len() - 1;
        data[last] ^= 0x01;
        let refusal = decode_block_data(&data);
        assert!(
            matches!(
                refusal,
                Err(CompactRecordError::Frame(
                    DecodeError::ChecksumMismatch { .. }
                ))
            ),
            "{refusal:?}"
        );
    }

    /// Undo data read as a block, and a block read as undo data, are refused by their tag; empty
    /// data has none.
    #[test]
    fn breaking_a_record_of_the_other_kind_is_refused_by_its_tag() {
        let mut compressor = RecordCompressor::new();
        let undo = compressor.undo_data(&[1, 2, 3, 4]);
        assert_eq!(
            decode_block_data(&undo),
            Err(CompactRecordError::UnexpectedTag { found: UNDO_TAG })
        );
        let block = compressor.block_data(MAINNET_BLOCK_413567);
        assert!(matches!(
            decode_undo_data(&block),
            Err(CompactRecordError::UnexpectedTag { found }) if found == block[0]
        ));
        assert_eq!(decode_block_data(&[]), Err(CompactRecordError::Empty));
    }

    /// A directory whose blocks were written before the encoding file existed keeps plain bytes
    /// whatever is wanted; a directory keeps the encoding it was created with.
    #[test]
    fn neutral_a_directory_keeps_its_encoding() {
        let older = scratch_directory("older");
        assert_eq!(
            read_or_create_encoding(&older, BlockEncoding::Compact, true),
            Ok(BlockEncoding::Raw)
        );
        assert_eq!(
            read_or_create_encoding(&older, BlockEncoding::Compact, false),
            Ok(BlockEncoding::Raw)
        );
        let fresh = scratch_directory("fresh");
        assert_eq!(
            read_or_create_encoding(&fresh, BlockEncoding::Compact, false),
            Ok(BlockEncoding::Compact)
        );
        assert_eq!(
            read_or_create_encoding(&fresh, BlockEncoding::Raw, true),
            Ok(BlockEncoding::Compact)
        );
        std::fs::remove_dir_all(&older).ok();
        std::fs::remove_dir_all(&fresh).ok();
    }

    #[test]
    fn inverse_undo_bytes_read_back_byte_for_byte() {
        let mut compressor = RecordCompressor::new();
        for undo_bytes in [
            Vec::new(),
            vec![0; 1],
            (0..=255).collect::<Vec<u8>>(),
            vec![7; 100_000],
        ] {
            let data = compressor.undo_data(&undo_bytes);
            assert_eq!(data[0], UNDO_TAG);
            assert_eq!(decode_undo_data(&data).unwrap(), undo_bytes);
        }
    }

    /// Undo bytes written as they are read back too, and never as a block.
    #[test]
    fn inverse_undo_bytes_written_as_they_are_read_back_byte_for_byte() {
        let mut compressor = RecordCompressor::new();
        for undo_bytes in [Vec::new(), vec![0; 1], vec![7; 100_000]] {
            let data = compressor.undo_payload_data(&UndoPayload {
                undo_bytes: undo_bytes.clone(),
                form: UndoForm::AsEncoded,
            });

            assert_eq!(data.len(), undo_bytes.len() + 1);
            assert_eq!(decode_undo_data(&data).unwrap(), undo_bytes);
            assert_eq!(
                decode_block_data(&data),
                Err(CompactRecordError::UnexpectedTag {
                    found: UNCOMPRESSED_UNDO_TAG
                })
            );
        }
    }

    /// The undo data of a block are compressed when its record is, and only then: pruning deletes both
    /// together.
    #[test]
    fn derived_undo_data_take_the_form_of_their_blocks_record() {
        let uncompressed = CompactBlockData::uncompressed(MAINNET_BLOCK_413567).unwrap();
        let compressed = RecordCompressor::new().compact_block(MAINNET_BLOCK_413567);

        assert_eq!(uncompressed.undo_form(), UndoForm::AsEncoded);
        assert_eq!(compressed.undo_form(), UndoForm::Compressed);
    }

    /// The mainnet block is stored packed: smaller than its bytes, within the record bound, and within
    /// a hundredth of what the first format took.
    #[test]
    fn derived_a_stored_block_is_smaller_than_its_bytes() {
        let mut compressor = RecordCompressor::new();
        let data = compressor.block_data(MAINNET_BLOCK_413567);
        assert_eq!(data[0], STORED_BLOCK_TAG);
        assert!(data.len() < MAINNET_BLOCK_413567.len());
        assert!(u64::try_from(data.len()).unwrap() <= MAX_COMPACT_BLOCK_DATA_BYTES);
        let [first_format, _] = records_of_the_first_format(MAINNET_BLOCK_413567);
        assert!(data.len() <= first_format.len() + first_format.len() / 100);
    }

    /// A block of a coinbase alone is packed as it is, one of a few payments is compressed: both read back, and the first takes
    /// at most a tenth more than a frame of it would.
    #[test]
    fn derived_a_tiny_block_is_packed_and_not_compressed() {
        let mut compressor = RecordCompressor::new();
        let [with_payments, coinbase_only] = signet_blocks();
        assert!(coinbase_only.len() < COMPRESSED_FROM_BYTES);
        assert!(with_payments.len() >= COMPRESSED_FROM_BYTES);
        let level = BlockCompression::Zstd(compressor.level);

        for block_bytes in [&with_payments, &coinbase_only] {
            let is_compressed = block_bytes.len() >= COMPRESSED_FROM_BYTES;
            let expected = if is_compressed {
                level
            } else {
                BlockCompression::None
            };
            let as_expected =
                store_block(block_bytes, BlockLayout::PackedWhenSmaller, expected).unwrap();
            let compressed =
                store_block(block_bytes, BlockLayout::PackedWhenSmaller, level).unwrap();

            let data = compressor.block_data(block_bytes);

            assert_eq!(data[1..], as_expected.record);
            assert_eq!(decode_block_data(&data).unwrap(), *block_bytes);
            assert!(data.len() <= compressed.record.len() * 11 / 10);
        }
    }

    /// The undo bytes of a block that spends nothing are two counts of none, written as they are; any other are in a frame,
    /// which has a checksum.
    #[test]
    fn neutral_only_the_undo_bytes_of_a_block_that_spends_nothing_have_no_frame() {
        let mut compressor = RecordCompressor::new();
        let nothing_spent = BlockUndo::default().encode();

        let data = compressor.undo_data(&nothing_spent);

        assert_eq!(nothing_spent, UNDO_BYTES_OF_NO_SPENDING);
        assert_eq!(data, [UNCOMPRESSED_UNDO_TAG, 0, 0]);
        assert_eq!(decode_undo_data(&data).unwrap(), nothing_spent);
        for undo_bytes in [&[][..], &[0], &[0, 1], &[1, 0], &[0, 0, 0]] {
            assert_eq!(compressor.undo_data(undo_bytes)[0], UNDO_TAG);
        }
    }

    /// Bytes that do not pack are kept as they are, up to the largest block, incompressible, within the
    /// record bound.
    #[test]
    fn derived_bytes_that_do_not_pack_are_stored_within_the_bound() {
        let mut compressor = RecordCompressor::new();
        let mut state = 1_u32;
        let mut draw_byte = || {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            state.to_be_bytes()[0]
        };
        let largest = usize::try_from(MAX_BLOCK_SIZE_BYTES).unwrap();
        for size_bytes in [0, 300, largest] {
            let bytes: Vec<u8> = (0..size_bytes).map(|_| draw_byte()).collect();
            let data = compressor.block_data(&bytes);
            assert_eq!(data[0], STORED_BLOCK_TAG);
            assert!(u64::try_from(data.len()).unwrap() <= MAX_COMPACT_BLOCK_DATA_BYTES);
            assert_eq!(decode_block_data(&data).unwrap(), bytes);
        }
    }

    /// An encoding file of unknown text is refused with its text.
    #[test]
    fn derived_an_unknown_encoding_file_is_refused_with_its_text() {
        let directory = scratch_directory("unknown");
        std::fs::write(directory.join(BLOCK_ENCODING_FILE_NAME), "zstd-9\n").unwrap();
        assert_eq!(
            read_or_create_encoding(&directory, BlockEncoding::Compact, false),
            Err(EncodingFileError::Unknown {
                found: "zstd-9\n".to_owned()
            })
        );
        std::fs::remove_dir_all(&directory).ok();
    }

    /// A node put back to its former version: to remove the file would have it look for its own encoding in blocks that it does not read.
    #[test]
    fn breaking_an_encoding_of_a_later_version_sends_back_to_it_first() {
        let told = |found: &str| {
            let found = found.to_owned();
            EncodingFileError::Unknown { found }.to_string()
        };
        let later = "If a later version of the node wrote these blocks, start that version again";

        assert!(told("compact-2\n").contains(later));
        for damaged in ["compact-\n", "compact-0\n", "compbct-2\n", "zstd-9\n"] {
            assert!(!told(damaged).contains(later), "{damaged:?}");
        }
        let of_this_version = format!(
            "{}{}\n",
            super::COMPACT_ENCODING_NAME,
            super::COMPACT_ENCODING_NUMBER
        );
        assert_eq!(of_this_version, super::COMPACT_ENCODING_TEXT);
    }

    /// The undo bound derived from the consensus constants is the value written by hand before,
    /// `(4,000,000 / 4 / 41) * (10,000 + 32)`.
    #[test]
    fn derived_the_undo_bound_is_the_consensus_constants_product() {
        assert_eq!(super::MAX_UNDO_SIZE_BYTES, 24_390 * 10_032);
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    reason = "a failure is the test failure, with its location"
)]
mod switch_tests {
    use super::{
        BLOCK_ENCODING_FILE_NAME, BlockEncoding, DirectoryEncoding, EncodingFileError,
        UNKNOWN_TEXT_SHOWN_BYTES, read_or_switch_encoding,
    };

    fn scratch_directory(name: &str) -> std::path::PathBuf {
        let directory = crate::test_folders::own_folder().join(format!(
            "node-encoding-switch-{name}-{}",
            std::process::id()
        ));
        std::fs::remove_dir_all(&directory).ok();
        std::fs::create_dir_all(&directory).unwrap();
        directory
    }

    fn encoding_text(directory: &std::path::Path) -> String {
        std::fs::read_to_string(directory.join(BLOCK_ENCODING_FILE_NAME)).unwrap()
    }

    /// A directory of plain bytes whose last file is 3, wanting compact records, switches at file
    /// 4, and its file says so.
    #[test]
    fn passing_plain_bytes_wanting_compact_switch_after_the_last_file() {
        let directory = scratch_directory("passing");
        std::fs::write(directory.join(BLOCK_ENCODING_FILE_NAME), "raw\n").unwrap();

        let encoding =
            read_or_switch_encoding(&directory, BlockEncoding::Compact, true, Some(3)).unwrap();

        assert_eq!(
            encoding,
            DirectoryEncoding::RawThenCompact {
                first_compact_file: 4
            }
        );
        assert_eq!(
            encoding_text(&directory),
            "raw, then compact-1 from file 4\n"
        );
        assert!(!directory.join("block-encoding.new").exists());
        std::fs::remove_dir_all(&directory).ok();
    }

    /// A switch out of the form the node writes is refused with its text: no number, a sign, a
    /// letter, no newline, a number past 32 bits.
    #[test]
    fn breaking_a_switch_out_of_form_is_refused_with_its_text() {
        let directory = scratch_directory("breaking");
        for text in [
            "raw, then compact-1 from file \n",
            "raw, then compact-1 from file +4\n",
            "raw, then compact-1 from file 4x\n",
            "raw, then compact-1 from file 4",
            "raw, then compact-1 from file 4294967296\n",
        ] {
            std::fs::write(directory.join(BLOCK_ENCODING_FILE_NAME), text).unwrap();

            let refusal =
                read_or_switch_encoding(&directory, BlockEncoding::Compact, true, Some(3));

            let shown: String = text.chars().take(UNKNOWN_TEXT_SHOWN_BYTES).collect();
            assert_eq!(
                refusal,
                Err(EncodingFileError::Unknown { found: shown }),
                "{text:?}"
            );
        }
        std::fs::remove_dir_all(&directory).ok();
    }

    /// Plain bytes wanted keep plain bytes, and a compact directory stays compact whatever is
    /// wanted.
    #[test]
    fn neutral_plain_bytes_wanted_or_a_compact_directory_never_switch() {
        let raw = scratch_directory("neutral-raw");
        std::fs::write(raw.join(BLOCK_ENCODING_FILE_NAME), "raw\n").unwrap();
        let compact = scratch_directory("neutral-compact");
        std::fs::write(compact.join(BLOCK_ENCODING_FILE_NAME), "compact-1\n").unwrap();

        let kept_raw = read_or_switch_encoding(&raw, BlockEncoding::Raw, true, Some(3));
        let kept_compact = read_or_switch_encoding(&compact, BlockEncoding::Raw, true, Some(3));

        assert_eq!(kept_raw, Ok(DirectoryEncoding::Raw));
        assert_eq!(kept_compact, Ok(DirectoryEncoding::Compact));
        assert_eq!(encoding_text(&raw), "raw\n");
        assert_eq!(encoding_text(&compact), "compact-1\n");
        std::fs::remove_dir_all(&raw).ok();
        std::fs::remove_dir_all(&compact).ok();
    }

    /// A switched directory keeps its first compact file, whatever its last file is now and
    /// whatever is wanted: the switch never moves and never goes back.
    #[test]
    fn inverse_a_switched_directory_keeps_its_first_compact_file() {
        let directory = scratch_directory("inverse");
        std::fs::write(directory.join(BLOCK_ENCODING_FILE_NAME), "raw\n").unwrap();
        read_or_switch_encoding(&directory, BlockEncoding::Compact, true, Some(3)).unwrap();

        let reopened_later =
            read_or_switch_encoding(&directory, BlockEncoding::Compact, true, Some(9));
        let wanting_raw = read_or_switch_encoding(&directory, BlockEncoding::Raw, true, Some(9));

        let switched = DirectoryEncoding::RawThenCompact {
            first_compact_file: 4,
        };
        assert_eq!(reopened_later, Ok(switched));
        assert_eq!(wanting_raw, Ok(switched));
        std::fs::remove_dir_all(&directory).ok();
    }

    /// Each file takes the encoding of its side of the switch.
    #[test]
    fn derived_each_file_takes_the_encoding_of_its_side() {
        let switched = DirectoryEncoding::RawThenCompact {
            first_compact_file: 4,
        };
        let empty = scratch_directory("derived-empty");
        std::fs::write(empty.join(BLOCK_ENCODING_FILE_NAME), "raw\n").unwrap();
        let older = scratch_directory("derived-older");

        let emptied = read_or_switch_encoding(&empty, BlockEncoding::Compact, false, None);
        let migrated = read_or_switch_encoding(&older, BlockEncoding::Compact, true, Some(0));

        assert_eq!(switched.of_file(3), BlockEncoding::Raw);
        assert_eq!(switched.of_file(4), BlockEncoding::Compact);
        assert_eq!(switched.of_new_files(), BlockEncoding::Compact);
        assert_eq!(DirectoryEncoding::Raw.of_new_files(), BlockEncoding::Raw);
        assert_eq!(emptied, Ok(DirectoryEncoding::Compact));
        assert_eq!(encoding_text(&empty), "compact-1\n");
        assert_eq!(
            migrated,
            Ok(DirectoryEncoding::RawThenCompact {
                first_compact_file: 1
            })
        );
        std::fs::remove_dir_all(&empty).ok();
        std::fs::remove_dir_all(&older).ok();
    }
}
