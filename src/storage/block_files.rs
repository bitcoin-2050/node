//! The block files and their undo files: where each block is written as it is stored, and its undo
//! data once it is connected, with the file layout and flush points.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::num::NonZeroU32;
use std::path::Path;

use bitcoin2050_block_files::NetworkMagic;
use bitcoin2050_primitives::constants::{BLOCK_HEADER_SIZE_BYTES, MAX_BLOCK_WEIGHT_UNITS};
use bitcoin2050_primitives::{BlockHash, BlockHeader, ByteReader, Hash256, Sha256};

use crate::storage::block_encoding::{
    BlockEncoding, CompactBlockData, CompactRecordError, DirectoryEncoding,
    MAX_COMPACT_BLOCK_DATA_BYTES, MAX_COMPACT_UNDO_DATA_BYTES, MAX_UNDO_SIZE_BYTES,
    RecordCompressor, UndoForm, UndoPayload, decode_block_data, decode_undo_data,
};
use crate::storage::block_index::{BlockFileInfo, BlockPosition, UndoPosition};
use crate::storage::flat_files::{
    FileError, FileKind, FlatFileReader, FlatFiles, FlushMode, WriteTime,
};
use crate::storage::obfuscation::ObfuscationKey;
use crate::storage::undo::{BlockUndo, UndoDecodeError};

/// Bytes in a mebibyte.
const BYTES_PER_MEBIBYTE: u32 = 1024 * 1024;
/// A block file never reaches this size.
pub const MAX_BLOCK_FILE_SIZE_BYTES: u32 = 128 * BYTES_PER_MEBIBYTE;
/// Bytes before a record's data: the chain's magic and the data's length.
pub const RECORD_HEADER_SIZE_BYTES: u32 = 8;
/// Bytes after an undo record's data: its checksum.
pub const UNDO_CHECKSUM_SIZE_BYTES: u32 = 32;
/// The largest block consensus allows, in bytes: a block's size never exceeds its weight (BIP141).
pub const MAX_BLOCK_SIZE_BYTES: u64 = MAX_BLOCK_WEIGHT_UNITS;

/// The first block file.
const FIRST_FILE_NUMBER: u32 = 0;

/// Which record of which file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordPlace {
    /// Block or undo file.
    pub kind: FileKind,
    /// The file.
    pub file_number: u32,
    /// The offset of the record's data.
    pub data_offset_bytes: u64,
}

impl fmt::Display for RecordPlace {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let RecordPlace {
            kind,
            file_number,
            data_offset_bytes,
        } = self;
        let name = kind.file_name(*file_number);
        write!(
            formatter,
            "the record at byte {data_offset_bytes} of {name}"
        )
    }
}

/// Why a block or its undo data could not be written or read back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockFilesError {
    /// The file system refused.
    File(FileError),
    /// A position names no data after a record header.
    PositionBeforeRecordHeader(RecordPlace),
    /// The record does not start with the chain's magic.
    WrongMagic {
        /// The record.
        place: RecordPlace,
        /// The four bytes found.
        found: [u8; 4],
    },
    /// A block longer than consensus allows, to write or read back.
    BlockTooLarge { length_bytes: u64 },
    /// An undo record announcing more bytes than any block's undo data takes: refused before it is
    /// read.
    UndoTooLarge {
        /// The length announced.
        length_bytes: u64,
        /// The most an undo record of this storage holds.
        largest_bytes: u64,
    },
    /// The undo data of a block file no longer fits 32-bit offsets.
    UndoFileFull {
        /// The file.
        file_number: u32,
    },
    /// Undo data for a block file no block was written to.
    UnknownBlockFile {
        /// The file.
        file_number: u32,
    },
    /// The block read back is not the block expected.
    BlockHashMismatch {
        /// The block expected.
        expected: BlockHash,
        /// The hash of the bytes read.
        found: BlockHash,
    },
    /// The block read back is too short for a header.
    UndecodableBlockHeader(RecordPlace),
    /// The undo data read back does not match its checksum, or is another block's.
    UndoChecksumMismatch(RecordPlace),
    /// The undo data read back does not decode.
    Undo(UndoDecodeError),
    /// More block files than 32-bit numbers.
    FileNumberOverflow,
    /// A compact record's data does not read back: its frame is damaged or refused, or its
    /// specialised block does not decode.
    CompactRecord {
        /// The record.
        place: RecordPlace,
        /// Why.
        reason: CompactRecordError,
    },
}

impl fmt::Display for BlockFilesError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BlockFilesError::File(file_error) => write!(formatter, "{file_error}"),
            BlockFilesError::PositionBeforeRecordHeader(place) => {
                write!(formatter, "{place} stands before any record")
            }
            BlockFilesError::WrongMagic { place, found } => {
                write!(
                    formatter,
                    "{place} starts with {found:02x?}, not the magic of the chain"
                )
            }
            BlockFilesError::BlockTooLarge { length_bytes } => write!(
                formatter,
                "a block of {length_bytes} bytes, above {MAX_BLOCK_SIZE_BYTES}"
            ),
            BlockFilesError::UndoTooLarge {
                length_bytes,
                largest_bytes,
            } => write!(
                formatter,
                "an undo record of {length_bytes} bytes, above {largest_bytes}"
            ),
            BlockFilesError::UndoFileFull { file_number } => {
                write!(formatter, "undo file {file_number} is full")
            }
            BlockFilesError::UnknownBlockFile { file_number } => {
                write!(
                    formatter,
                    "no block was written to block file {file_number}"
                )
            }
            BlockFilesError::BlockHashMismatch { expected, found } => {
                write!(formatter, "read block {found}, expected {expected}")
            }
            BlockFilesError::UndecodableBlockHeader(place) => {
                write!(formatter, "{place} holds no block header")
            }
            BlockFilesError::UndoChecksumMismatch(place) => {
                write!(formatter, "{place} fails its checksum")
            }
            BlockFilesError::Undo(undo_error) => write!(formatter, "undo data: {undo_error}"),
            BlockFilesError::FileNumberOverflow => formatter.write_str("no block file number left"),
            BlockFilesError::CompactRecord { place, reason } => {
                write!(formatter, "{place}: {reason}")
            }
        }
    }
}

impl std::error::Error for BlockFilesError {}

impl BlockFilesError {
    /// Whether what was read is not what was written there. Otherwise nothing tells that the files are not whole.
    #[must_use]
    pub fn is_damage(&self) -> bool {
        match self {
            BlockFilesError::File(file_error) => file_error.is_damage(),
            BlockFilesError::PositionBeforeRecordHeader(_)
            | BlockFilesError::WrongMagic { .. }
            | BlockFilesError::BlockTooLarge { .. }
            | BlockFilesError::UndoTooLarge { .. }
            | BlockFilesError::BlockHashMismatch { .. }
            | BlockFilesError::UndecodableBlockHeader(_)
            | BlockFilesError::UndoChecksumMismatch(_)
            | BlockFilesError::Undo(_)
            | BlockFilesError::CompactRecord { .. } => true,
            BlockFilesError::UndoFileFull { .. }
            | BlockFilesError::UnknownBlockFile { .. }
            | BlockFilesError::FileNumberOverflow => false,
        }
    }
}

impl From<FileError> for BlockFilesError {
    fn from(file_error: FileError) -> BlockFilesError {
        BlockFilesError::File(file_error)
    }
}

/// The data of a block record, made by [`BlockFiles::block_record_data`] in the files' encoding,
/// ready to be written by [`BlockFiles::write_block_record`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockRecordData<'block> {
    data: Cow<'block, [u8]>,
    encoding: BlockEncoding,
    origin: BlockRecordOrigin,
}

impl BlockRecordData<'_> {
    /// How the data was made.
    #[must_use]
    pub fn origin(&self) -> BlockRecordOrigin {
        self.origin
    }
}

/// How a block record's data was made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockRecordOrigin {
    /// Plain bytes, as they are.
    PlainBytes,
    /// Compressed when the block was stored.
    CompressedWhenStored,
    /// Compressed ahead, off the connection path, then handed to the storage.
    PreparedAhead,
}

/// How the records of a storage directory are written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordFormat {
    /// The chain's magic, which starts every record.
    pub magic: NetworkMagic,
    /// The key every byte is masked with.
    pub key: ObfuscationKey,
    /// A block file never reaches this size: [`MAX_BLOCK_FILE_SIZE_BYTES`], or less for the tests,
    /// as `-fastprune` uses 64 KiB files.
    pub max_block_file_size_bytes: u32,
    /// How each file's records are written: plain bytes, or compact.
    pub encoding: DirectoryEncoding,
}

/// The block and undo files of one storage directory, and what each holds.
#[derive(Debug)]
pub struct BlockFiles {
    blocks: FlatFiles,
    undo: FlatFiles,
    magic: NetworkMagic,
    key: ObfuscationKey,
    max_block_file_size_bytes: u32,
    encoding: DirectoryEncoding,
    /// The compressor of compact records, its tables kept from block to block.
    compressor: RecordCompressor,
    /// The last record written, masked, its memory kept from block to block.
    masked_record: Vec<u8>,
    file_infos: BTreeMap<u32, BlockFileInfo>,
    current_file_number: u32,
    /// The highest height whose undo data was written to the current file's undo file.
    current_undo_height: Option<u32>,
    dirty_files: BTreeSet<u32>,
    /// The undo files, before the current one, written to since the last sync.
    unsynced_undo_files: BTreeSet<u32>,
    /// The blocks of an archive unit, when a partial archive keeps some units.
    unit_cut_blocks: Option<NonZeroU32>,
}

impl BlockFiles {
    /// The files in `directory`, records written in `format`, which hold what `file_infos` says,
    /// the next block going to `last_file_number`.
    #[must_use]
    pub fn new(
        directory: &Path,
        format: RecordFormat,
        file_infos: BTreeMap<u32, BlockFileInfo>,
        last_file_number: Option<u32>,
    ) -> BlockFiles {
        BlockFiles {
            blocks: FlatFiles::new(directory, FileKind::Blocks),
            undo: FlatFiles::new(directory, FileKind::Undo),
            magic: format.magic,
            key: format.key,
            max_block_file_size_bytes: format.max_block_file_size_bytes,
            encoding: format.encoding,
            compressor: RecordCompressor::new(),
            masked_record: Vec::new(),
            file_infos,
            current_file_number: last_file_number.unwrap_or(FIRST_FILE_NUMBER),
            current_undo_height: None,
            dirty_files: BTreeSet::new(),
            unsynced_undo_files: BTreeSet::new(),
            unit_cut_blocks: None,
        }
    }

    /// Starts a new file at every boundary of an archive unit of `unit_blocks` blocks from now on:
    /// what a partial archive asks of the directories it keeps units in.
    pub fn cut_files_at_units(&mut self, unit_blocks: NonZeroU32) {
        self.unit_cut_blocks = Some(unit_blocks);
    }

    /// Another reader of the same files, for another thread.
    #[must_use]
    pub fn reading_copy(&self) -> BlockFiles {
        BlockFiles {
            blocks: self.blocks.reading_copy(),
            undo: self.undo.reading_copy(),
            magic: self.magic,
            key: self.key,
            max_block_file_size_bytes: self.max_block_file_size_bytes,
            encoding: self.encoding,
            compressor: RecordCompressor::new(),
            masked_record: Vec::new(),
            file_infos: BTreeMap::new(),
            current_file_number: FIRST_FILE_NUMBER,
            current_undo_height: None,
            dirty_files: BTreeSet::new(),
            unsynced_undo_files: BTreeSet::new(),
            unit_cut_blocks: None,
        }
    }

    /// How the records of the file the next block goes to are written.
    #[must_use]
    pub fn encoding(&self) -> BlockEncoding {
        self.encoding.of_file(self.current_file_number)
    }

    /// How each file's records are written.
    #[must_use]
    pub fn directory_encoding(&self) -> DirectoryEncoding {
        self.encoding
    }

    /// The block file the next block goes to.
    #[must_use]
    pub fn current_file_number(&self) -> u32 {
        self.current_file_number
    }

    /// What block file `file_number` holds, if a block was written to it.
    #[must_use]
    pub fn file_info(&self, file_number: u32) -> Option<&BlockFileInfo> {
        self.file_infos.get(&file_number)
    }

    /// Every file a block was written to, with what it holds, in file order.
    pub fn file_infos(&self) -> impl Iterator<Item = (u32, &BlockFileInfo)> + '_ {
        self.file_infos
            .iter()
            .map(|(file_number, info)| (*file_number, info))
    }

    /// Says when the records given from now on are written ([`WriteTime`]).
    pub fn set_write_time(&mut self, write_time: WriteTime) {
        self.blocks.set_write_time(write_time);
        self.undo.set_write_time(write_time);
    }

    /// Writes the records put off, the blocks before their undo data: how many there were.
    ///
    /// # Errors
    ///
    /// [`BlockFilesError::File`] when the file system refuses.
    pub fn write_what_was_put_off(&mut self) -> Result<usize, BlockFilesError> {
        let block_count = self.blocks.write_what_was_put_off()?;
        let undo_count = self.undo.write_what_was_put_off()?;
        Ok(block_count.saturating_add(undo_count))
    }

    /// Counts the block of `height` and header `time`, that file `file_number` was found to hold.
    pub(super) fn count_found_block(&mut self, file_number: u32, height: u32, time: u32) {
        if let Some(info) = self.file_infos.get_mut(&file_number) {
            info.add_block(height, time);
            self.dirty_files.insert(file_number);
        }
    }

    /// Records file `file_number` as pruned: it holds nothing any more. Its files are deleted by
    /// [`BlockFiles::remove_pruned_files`], once the index no longer names them.
    pub fn mark_pruned(&mut self, file_number: u32) {
        self.unsynced_undo_files.remove(&file_number);
        self.file_infos
            .insert(file_number, BlockFileInfo::default());
        self.dirty_files.insert(file_number);
    }

    /// Deletes the block file and the undo file `file_number`.
    ///
    /// # Errors
    ///
    /// [`BlockFilesError::File`] when the file system refuses.
    pub fn remove_pruned_files(&mut self, file_number: u32) -> Result<(), BlockFilesError> {
        let blocks_removed = self.blocks.remove(file_number);
        let undo_removed = self.undo.remove(file_number);
        blocks_removed
            .and(undo_removed)
            .map_err(BlockFilesError::File)
    }

    /// The information of the files changed since the last call, and the files clean.
    pub fn take_dirty_file_infos(&mut self) -> Vec<(u32, BlockFileInfo)> {
        let dirty_numbers = std::mem::take(&mut self.dirty_files);
        let mut dirty_infos = Vec::with_capacity(dirty_numbers.len());
        for file_number in dirty_numbers {
            if let Some(info) = self.file_infos.get(&file_number) {
                dirty_infos.push((file_number, *info));
            }
        }
        dirty_infos
    }

    /// Appends the block `block_bytes`, at `height`, with header time `header_time`, and returns
    /// where its bytes stand.
    ///
    /// # Errors
    ///
    /// [`BlockFilesError`]: a block larger than consensus allows, or the file system refusing.
    pub fn write_block(
        &mut self,
        height: u32,
        header_time: u32,
        block_bytes: &[u8],
    ) -> Result<BlockPosition, BlockFilesError> {
        let data = self.block_record_data(height, block_bytes)?;
        self.write_block_record(height, header_time, &data)
    }

    /// The data of the record of the block `block_bytes`, at `height`, in the encoding of the file
    /// it goes to: plain bytes as they are, or the compact data, compressed now.
    ///
    /// # Errors
    ///
    /// [`BlockFilesError::BlockTooLarge`] for a block larger than consensus allows, refused before
    /// any work.
    pub fn block_record_data<'block>(
        &mut self,
        height: u32,
        block_bytes: &'block [u8],
    ) -> Result<BlockRecordData<'block>, BlockFilesError> {
        self.block_record_data_with(height, block_bytes, None)
    }

    /// The data of the record of the block `block_bytes`, as [`BlockFiles::block_record_data`]
    /// makes it, taking the compact data `prepared` when it was made from these bytes
    /// ([`crate::storage::record_preparation`]).
    ///
    /// # Errors
    ///
    /// [`BlockFilesError::BlockTooLarge`] for a block larger than consensus allows, refused before
    /// any work.
    pub fn block_record_data_with<'block>(
        &mut self,
        height: u32,
        block_bytes: &'block [u8],
        prepared: Option<CompactBlockData>,
    ) -> Result<BlockRecordData<'block>, BlockFilesError> {
        let length_bytes = u64::try_from(block_bytes.len()).unwrap_or(u64::MAX);
        if length_bytes > MAX_BLOCK_SIZE_BYTES {
            return Err(BlockFilesError::BlockTooLarge { length_bytes });
        }
        let made_from_these_bytes = prepared.filter(|compact| compact.is_made_from(block_bytes));
        let encoding = self.encoding_of_next_record(height, block_bytes.len());
        let record = match (encoding, made_from_these_bytes) {
            (BlockEncoding::Raw, _) => BlockRecordData {
                data: Cow::Borrowed(block_bytes),
                encoding,
                origin: BlockRecordOrigin::PlainBytes,
            },
            (BlockEncoding::Compact, Some(compact)) => BlockRecordData {
                data: Cow::Owned(compact.into_data()),
                encoding,
                origin: BlockRecordOrigin::PreparedAhead,
            },
            (BlockEncoding::Compact, None) => BlockRecordData {
                data: Cow::Owned(self.compressor.block_data(block_bytes)),
                encoding,
                origin: BlockRecordOrigin::CompressedWhenStored,
            },
        };
        Ok(record)
    }

    /// The encoding of the record of the next block, at `height` and `block_length_bytes` long: the
    /// current file's.
    fn encoding_of_next_record(&self, height: u32, block_length_bytes: usize) -> BlockEncoding {
        let current_encoding = self.encoding.of_file(self.current_file_number);
        if current_encoding == self.encoding.of_new_files() {
            return current_encoding;
        }
        let raw_record_size = u32::try_from(block_length_bytes)
            .unwrap_or(u32::MAX)
            .saturating_add(RECORD_HEADER_SIZE_BYTES);
        let current_file = self.current_file_number;
        if self.takes_block_in_file(current_file, raw_record_size, height, BlockEncoding::Raw) {
            BlockEncoding::Raw
        } else {
            BlockEncoding::Compact
        }
    }

    /// Whether file `file_number` takes the record of `record_size` bytes in `encoding` of the
    /// block at `height`.
    fn takes_block_in_file(
        &self,
        file_number: u32,
        record_size: u32,
        height: u32,
        encoding: BlockEncoding,
    ) -> bool {
        let is_file_of_encoding = self.encoding.of_file(file_number) == encoding;
        let info = self
            .file_infos
            .get(&file_number)
            .copied()
            .unwrap_or_default();
        let is_other_unit = self.holds_another_unit(&info, height);
        is_file_of_encoding && !is_other_unit && self.fits_in_file(file_number, record_size)
    }

    /// Whether a record of `record_size` bytes fits after the records of file `file_number`. A
    /// record larger than a whole file fits an empty one.
    fn fits_in_file(&self, file_number: u32, record_size: u32) -> bool {
        let file_limit_bytes = self
            .max_block_file_size_bytes
            .max(record_size.saturating_add(1));
        let used_bytes = self
            .file_infos
            .get(&file_number)
            .map_or(0, |info| info.size_bytes);
        let end_bytes = u64::from(used_bytes).saturating_add(u64::from(record_size));
        end_bytes < u64::from(file_limit_bytes)
    }

    /// Appends the block record of `data`, at `height`, with header time `header_time`, and returns
    /// where the block stands.
    ///
    /// # Errors
    ///
    /// [`BlockFilesError`]: a record past 32-bit lengths, or the file system refusing.
    pub fn write_block_record(
        &mut self,
        height: u32,
        header_time: u32,
        data: &BlockRecordData<'_>,
    ) -> Result<BlockPosition, BlockFilesError> {
        let encoding = data.encoding;
        let data = &data.data;
        let length_bytes = u64::try_from(data.len()).unwrap_or(u64::MAX);
        let too_large = BlockFilesError::BlockTooLarge { length_bytes };
        let data_length = u32::try_from(data.len()).map_err(|_| too_large.clone())?;
        let record_size = data_length
            .checked_add(RECORD_HEADER_SIZE_BYTES)
            .ok_or(too_large)?;
        let file_number = self.file_for_next_block(record_size, height, encoding)?;
        let info = self.file_infos.entry(file_number).or_default();
        let record_offset = info.size_bytes;
        info.add_block(height, header_time);
        info.size_bytes = record_offset.saturating_add(record_size);
        self.dirty_files.insert(file_number);
        self.mask_record(u64::from(record_offset), data, None);
        self.blocks.preallocate(
            file_number,
            u64::from(record_offset),
            u64::from(record_size),
        )?;
        self.blocks
            .write_at(file_number, u64::from(record_offset), &self.masked_record)?;
        Ok(BlockPosition {
            file_number,
            data_offset_bytes: record_offset.saturating_add(RECORD_HEADER_SIZE_BYTES),
        })
    }

    /// The file a record of `record_size` bytes in `encoding`, for the block at `height`, goes to:
    /// the first from the current one where it fits, among the files of that encoding.
    fn file_for_next_block(
        &mut self,
        record_size: u32,
        height: u32,
        encoding: BlockEncoding,
    ) -> Result<u32, BlockFilesError> {
        let mut file_number = self.current_file_number;
        let mut is_undo_caught_up = false;
        loop {
            if self.takes_block_in_file(file_number, record_size, height, encoding) {
                break;
            }
            let highest_height = self
                .file_infos
                .get(&file_number)
                .map_or(0, |info| info.highest_height);
            is_undo_caught_up = Some(highest_height) == self.current_undo_height;
            file_number = file_number
                .checked_add(1)
                .ok_or(BlockFilesError::FileNumberOverflow)?;
        }
        if file_number != self.current_file_number {
            self.finalize_current_file(is_undo_caught_up)?;
            self.current_file_number = file_number;
            self.current_undo_height = None;
        }
        Ok(file_number)
    }

    /// Whether a file holding what `info` says holds blocks of another archive unit than the block
    /// at `height`, when files are cut at units.
    fn holds_another_unit(&self, info: &BlockFileInfo, height: u32) -> bool {
        let Some(unit_blocks) = self.unit_cut_blocks else {
            return false;
        };
        let holds_blocks = info.block_count > 0;
        let file_unit = info.lowest_height / unit_blocks;
        let block_unit = height / unit_blocks;
        holds_blocks && file_unit != block_unit
    }

    fn finalize_current_file(&mut self, is_undo_caught_up: bool) -> Result<(), BlockFilesError> {
        let file_number = self.current_file_number;
        let info = self
            .file_infos
            .get(&file_number)
            .copied()
            .unwrap_or_default();
        self.blocks
            .flush(file_number, u64::from(info.size_bytes), FlushMode::Finalize)?;
        if is_undo_caught_up {
            self.undo
                .flush(file_number, info.undo_size_bytes, FlushMode::Finalize)?;
        }
        Ok(())
    }

    /// Appends the undo data of the block at `height` whose bytes stand at `block_position`, bound
    /// to its parent `previous_block_hash` by its checksum, and returns where it stands.
    ///
    /// # Errors
    ///
    /// [`BlockFilesError`]: a block file no block was written to, an undo file whose offsets
    /// overflow, or the file system refusing.
    pub fn write_undo(
        &mut self,
        block_position: BlockPosition,
        height: u32,
        previous_block_hash: &BlockHash,
        undo: &BlockUndo,
    ) -> Result<UndoPosition, BlockFilesError> {
        let payload = UndoPayload {
            undo_bytes: undo.encode(),
            form: UndoForm::Compressed,
        };
        self.write_undo_payload(block_position, height, previous_block_hash, payload)
    }

    /// The same with the undo data encoded already.
    ///
    /// # Errors
    ///
    /// Those of [`BlockFiles::write_undo`].
    pub fn write_undo_payload(
        &mut self,
        block_position: BlockPosition,
        height: u32,
        previous_block_hash: &BlockHash,
        payload: UndoPayload,
    ) -> Result<UndoPosition, BlockFilesError> {
        let file_number = block_position.file_number;
        // The checksum binds the undo bytes, whatever the data written.
        let checksum = undo_checksum(previous_block_hash, &payload.undo_bytes);
        let data = match self.encoding.of_file(file_number) {
            BlockEncoding::Raw => payload.undo_bytes,
            BlockEncoding::Compact => self.compressor.undo_payload_data(&payload),
        };
        let full = BlockFilesError::UndoFileFull { file_number };
        let data_length = u32::try_from(data.len()).map_err(|_| full.clone())?;
        let record_size = data_length
            .checked_add(RECORD_HEADER_SIZE_BYTES + UNDO_CHECKSUM_SIZE_BYTES)
            .ok_or(full.clone())?;
        let info = self
            .file_infos
            .get_mut(&file_number)
            .ok_or(BlockFilesError::UnknownBlockFile { file_number })?;
        let record_offset = info.undo_size_bytes;
        info.undo_size_bytes = record_offset
            .checked_add(u64::from(record_size))
            .ok_or(full)?;
        let undo_size_bytes = info.undo_size_bytes;
        let highest_height = info.highest_height;
        self.dirty_files.insert(file_number);
        self.mask_record(record_offset, &data, Some(&checksum));
        self.undo
            .preallocate(file_number, record_offset, u64::from(record_size))?;
        self.undo
            .write_at(file_number, record_offset, &self.masked_record)?;
        if file_number < self.current_file_number && height == highest_height {
            self.undo
                .flush(file_number, undo_size_bytes, FlushMode::Finalize)?;
            self.unsynced_undo_files.remove(&file_number);
        } else if file_number == self.current_file_number {
            self.current_undo_height = self.current_undo_height.max(Some(height));
        } else {
            self.unsynced_undo_files.insert(file_number);
        }
        Ok(UndoPosition {
            file_number,
            data_offset_bytes: record_offset.saturating_add(u64::from(RECORD_HEADER_SIZE_BYTES)),
        })
    }

    /// Makes the record `magic | length | data | trailer`, masked as it stands at `record_offset` in
    /// its file.
    fn mask_record(&mut self, record_offset: u64, data: &[u8], trailer: Option<&Hash256>) {
        let data_length = u32::try_from(data.len()).unwrap_or(u32::MAX);
        let record = &mut self.masked_record;
        record.clear();
        record.extend_from_slice(self.magic.as_bytes());
        record.extend_from_slice(&data_length.to_le_bytes());
        record.extend_from_slice(data);
        if let Some(checksum) = trailer {
            record.extend_from_slice(checksum.as_bytes());
        }
        self.key.apply(record, record_offset);
    }

    /// Syncs the current block file and its undo file, keeping them open, and the undo files of the
    /// blocks connected since the last call that lie in files left before.
    ///
    /// # Errors
    ///
    /// [`BlockFilesError::File`] when a sync fails.
    pub fn flush_current_files(&mut self) -> Result<(), BlockFilesError> {
        while let Some(file_number) = self.unsynced_undo_files.first().copied() {
            if let Some(info) = self.file_infos.get(&file_number) {
                let undo_size_bytes = info.undo_size_bytes;
                self.undo
                    .flush(file_number, undo_size_bytes, FlushMode::KeepPreallocation)?;
            }
            self.unsynced_undo_files.remove(&file_number);
        }
        let file_number = self.current_file_number;
        let Some(info) = self.file_infos.get(&file_number).copied() else {
            return Ok(());
        };
        self.blocks.flush(
            file_number,
            u64::from(info.size_bytes),
            FlushMode::KeepPreallocation,
        )?;
        self.undo.flush(
            file_number,
            info.undo_size_bytes,
            FlushMode::KeepPreallocation,
        )?;
        Ok(())
    }

    /// The block at `position`, checked to be `expected`.
    ///
    /// # Errors
    ///
    /// [`BlockFilesError`]: a missing or short file, another chain's record, a length above the
    /// largest block, or another block.
    pub fn read_block(
        &self,
        position: BlockPosition,
        expected: &BlockHash,
    ) -> Result<Vec<u8>, BlockFilesError> {
        let place = RecordPlace {
            kind: FileKind::Blocks,
            file_number: position.file_number,
            data_offset_bytes: u64::from(position.data_offset_bytes),
        };
        let file = self.blocks.reader_of(place.file_number)?;
        let length_bytes = self.read_record_length(&file, place)?;
        let file_encoding = self.encoding.of_file(place.file_number);
        let largest_data_bytes = match file_encoding {
            BlockEncoding::Raw => MAX_BLOCK_SIZE_BYTES,
            BlockEncoding::Compact => MAX_COMPACT_BLOCK_DATA_BYTES,
        };
        if u64::from(length_bytes) > largest_data_bytes {
            return Err(BlockFilesError::BlockTooLarge {
                length_bytes: u64::from(length_bytes),
            });
        }
        let data_offset = place.data_offset_bytes;
        let mut data = file.read_at(data_offset, length_bytes)?;
        self.key.apply(&mut data, data_offset);
        let block_bytes = match file_encoding {
            BlockEncoding::Raw => data,
            BlockEncoding::Compact => decode_block_data(&data)
                .map_err(|reason| BlockFilesError::CompactRecord { place, reason })?,
        };
        let header_bytes = block_bytes
            .get(..BLOCK_HEADER_SIZE_BYTES)
            .unwrap_or_default();
        let header = BlockHeader::decode(&mut ByteReader::new(header_bytes))
            .map_err(|_| BlockFilesError::UndecodableBlockHeader(place))?;
        let found = header.block_hash();
        if found != *expected {
            return Err(BlockFilesError::BlockHashMismatch {
                expected: *expected,
                found,
            });
        }
        Ok(block_bytes)
    }

    /// The undo data at `position`, checked to belong to the child of `previous_block_hash`.
    ///
    /// # Errors
    ///
    /// [`BlockFilesError`]: a missing or short file, another chain's record, a checksum that fails,
    /// or undo bytes that do not decode.
    pub fn read_undo(
        &self,
        position: UndoPosition,
        previous_block_hash: &BlockHash,
    ) -> Result<BlockUndo, BlockFilesError> {
        let place = RecordPlace {
            kind: FileKind::Undo,
            file_number: position.file_number,
            data_offset_bytes: position.data_offset_bytes,
        };
        let file = self.undo.reader_of(place.file_number)?;
        let length_bytes = self.read_record_length(&file, place)?;
        let file_encoding = self.encoding.of_file(place.file_number);
        let largest_bytes = match file_encoding {
            BlockEncoding::Raw => MAX_UNDO_SIZE_BYTES,
            BlockEncoding::Compact => MAX_COMPACT_UNDO_DATA_BYTES,
        };
        if u64::from(length_bytes) > largest_bytes {
            return Err(BlockFilesError::UndoTooLarge {
                length_bytes: u64::from(length_bytes),
                largest_bytes,
            });
        }
        let with_checksum = length_bytes
            .checked_add(UNDO_CHECKSUM_SIZE_BYTES)
            .ok_or(BlockFilesError::UndoChecksumMismatch(place))?;
        let data_offset = place.data_offset_bytes;
        let mut bytes = file.read_at(data_offset, with_checksum)?;
        self.key.apply(&mut bytes, data_offset);
        let payload_length = usize::try_from(length_bytes)
            .map_err(|_| BlockFilesError::UndoChecksumMismatch(place))?;
        let (data, stored_checksum) = bytes
            .split_at_checked(payload_length)
            .ok_or(BlockFilesError::UndoChecksumMismatch(place))?;
        let payload = match file_encoding {
            BlockEncoding::Raw => Cow::Borrowed(data),
            BlockEncoding::Compact => Cow::Owned(
                decode_undo_data(data)
                    .map_err(|reason| BlockFilesError::CompactRecord { place, reason })?,
            ),
        };
        let expected_checksum = undo_checksum(previous_block_hash, &payload);
        if stored_checksum != expected_checksum.as_bytes() {
            return Err(BlockFilesError::UndoChecksumMismatch(place));
        }
        BlockUndo::decode(&payload).map_err(BlockFilesError::Undo)
    }

    /// The data length of the record whose data stands at `place`, its magic checked.
    fn read_record_length(
        &self,
        file: &FlatFileReader,
        place: RecordPlace,
    ) -> Result<u32, BlockFilesError> {
        let header_offset = place
            .data_offset_bytes
            .checked_sub(u64::from(RECORD_HEADER_SIZE_BYTES))
            .ok_or(BlockFilesError::PositionBeforeRecordHeader(place))?;
        let mut header = file.read_at(header_offset, RECORD_HEADER_SIZE_BYTES)?;
        self.key.apply(&mut header, header_offset);
        let mut reader = ByteReader::new(&header);
        let magic_and_length = reader
            .read_array::<4>()
            .and_then(|found| reader.read_u32_le().map(|length| (found, length)));
        let Ok((found, length_bytes)) = magic_and_length else {
            return Err(BlockFilesError::PositionBeforeRecordHeader(place));
        };
        if found != *self.magic.as_bytes() {
            return Err(BlockFilesError::WrongMagic { place, found });
        }
        Ok(length_bytes)
    }
}

/// The checksum of undo data: the double SHA-256 of the previous block's hash, then the undo bytes.
fn undo_checksum(previous_block_hash: &BlockHash, payload: &[u8]) -> Hash256 {
    let mut first_pass = Sha256::new();
    first_pass.update(previous_block_hash.as_hash().as_bytes());
    first_pass.update(payload);
    Hash256::from_first_sha256_pass(first_pass)
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    reason = "a failure is the test failure, with its location"
)]
mod switch_tests {
    use std::collections::BTreeMap;

    use bitcoin2050_block_files::NetworkMagic;
    use bitcoin2050_primitives::{BlockHeader, ByteReader};

    use std::num::NonZeroU32;

    use super::{BlockFiles, BlockRecordOrigin, RECORD_HEADER_SIZE_BYTES, RecordFormat};
    use crate::storage::block_encoding::{DirectoryEncoding, RecordCompressor};
    use crate::storage::obfuscation::ObfuscationKey;

    /// Mainnet block 413,567 (976 KiB).
    const MAINNET_BLOCK_413567: &[u8] = include_bytes!("../../tests/data/blocks/413567.raw");
    /// Signet block 269 221, a coinbase only.
    const SIGNET_BLOCK_269221_HEX: &str = include_str!("../../tests/data/signet/block-269221.hex");
    /// Blocks of an archive unit in the test of the unit cut, as the archive's units: the retarget
    /// interval of 2,016 blocks.
    const UNIT_BLOCKS: u32 = 2_016;

    fn record_size(data_length: usize) -> u32 {
        u32::try_from(data_length).unwrap() + RECORD_HEADER_SIZE_BYTES
    }

    /// The block that opens the first compact file goes there, even when its compact record would
    /// fit the room left in the last file of plain bytes, where its raw record does not.
    #[test]
    fn derived_a_block_opening_the_first_compact_file_never_lands_among_plain_bytes() {
        let directory = crate::test_folders::own_folder()
            .join(format!("node-block-files-switch-{}", std::process::id()));
        std::fs::remove_dir_all(&directory).ok();
        std::fs::create_dir_all(&directory).unwrap();
        let small_block = crate::rpc::json::decode_hex(SIGNET_BLOCK_269221_HEX.trim()).unwrap();
        let compact_length = RecordCompressor::new()
            .block_data(MAINNET_BLOCK_413567)
            .len();
        let small_record = record_size(small_block.len());
        let compact_record = record_size(compact_length);
        let raw_record = record_size(MAINNET_BLOCK_413567.len());
        assert!(compact_record < raw_record);
        // Room left after the small block: the compact record fits, the raw one does not.
        let room_left = u32::midpoint(compact_record, raw_record);
        let format = RecordFormat {
            magic: NetworkMagic::MAINNET,
            key: ObfuscationKey::NONE,
            max_block_file_size_bytes: small_record + room_left,
            encoding: DirectoryEncoding::RawThenCompact {
                first_compact_file: 1,
            },
        };
        let mut files = BlockFiles::new(&directory, format, BTreeMap::new(), None);

        let small_position = files.write_block(0, 0, &small_block).unwrap();
        let large_position = files.write_block(1, 0, MAINNET_BLOCK_413567).unwrap();

        assert_eq!(small_position.file_number, 0);
        assert_eq!(large_position.file_number, 1);
        let header = BlockHeader::decode(&mut ByteReader::new(MAINNET_BLOCK_413567)).unwrap();
        let read_back = files
            .read_block(large_position, &header.block_hash())
            .unwrap();
        assert_eq!(read_back, MAINNET_BLOCK_413567);
        std::fs::remove_dir_all(&directory).ok();
    }

    /// With files cut at archive units, the first block of a new unit leaves the last file of plain
    /// bytes though its raw record would fit there.
    #[test]
    fn derived_a_new_archive_unit_opens_the_first_compact_file_compact() {
        let directory = crate::test_folders::own_folder().join(format!(
            "node-block-files-switch-units-{}",
            std::process::id()
        ));
        std::fs::remove_dir_all(&directory).ok();
        std::fs::create_dir_all(&directory).unwrap();
        let small_block = crate::rpc::json::decode_hex(SIGNET_BLOCK_269221_HEX.trim()).unwrap();
        let format = RecordFormat {
            magic: NetworkMagic::MAINNET,
            key: ObfuscationKey::NONE,
            max_block_file_size_bytes: super::MAX_BLOCK_FILE_SIZE_BYTES,
            encoding: DirectoryEncoding::RawThenCompact {
                first_compact_file: 1,
            },
        };
        let mut files = BlockFiles::new(&directory, format, BTreeMap::new(), None);
        files.cut_files_at_units(NonZeroU32::new(UNIT_BLOCKS).unwrap());

        let last_of_unit = files.write_block(UNIT_BLOCKS - 1, 0, &small_block).unwrap();
        let data = files.block_record_data(UNIT_BLOCKS, &small_block).unwrap();
        let first_of_next_unit = files.write_block_record(UNIT_BLOCKS, 0, &data).unwrap();

        assert_eq!(last_of_unit.file_number, 0);
        assert_eq!(first_of_next_unit.file_number, 1);
        assert_eq!(data.origin(), BlockRecordOrigin::CompressedWhenStored);
        let header = BlockHeader::decode(&mut ByteReader::new(&small_block)).unwrap();
        let read_back = files
            .read_block(first_of_next_unit, &header.block_hash())
            .unwrap();
        assert_eq!(read_back, small_block);
        std::fs::remove_dir_all(&directory).ok();
    }
}
