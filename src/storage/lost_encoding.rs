//! How the blocks of a storage are written, found again in the blocks themselves when the file that says it is lost. Taken for plain bytes, compact
//! records would all look damaged, and their owner would download them again for a file of ten bytes.

use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::path::Path;

use bitcoin2050_primitives::BlockHash;
use bitcoin2050_utxo_store::held_files;

use crate::storage::block_encoding::{
    BLOCK_ENCODING_FILE_NAME, BlockEncoding, DirectoryEncoding, EncodingFileError,
    read_or_switch_encoding, write_encoding,
};
use crate::storage::block_files::{BlockFiles, RecordFormat};
use crate::storage::block_index::{BlockFileInfo, BlockIndex, BlockPosition};
use crate::storage::flat_files::{FileOperation, file_error};

/// What the blocks of one storage are read with.
pub(super) struct BlocksAsIndexed<'storage> {
    pub(super) index: &'storage BlockIndex,
    pub(super) file_infos: &'storage BTreeMap<u32, BlockFileInfo>,
    /// That of the storage, whatever encoding it names.
    pub(super) format: RecordFormat,
}

/// Writes again the file that says how the blocks of `directory` are written, when it is not there or holds nothing.
///
/// # Errors
///
/// [`EncodingFileError::File`]: the file system refused.
pub(super) fn write_again_if_lost(
    directory: &Path,
    blocks: &BlocksAsIndexed<'_>,
) -> Result<(), EncodingFileError> {
    if blocks.file_infos.is_empty() || !is_lost(directory)? {
        return Ok(());
    }
    let found = encoding_found_in(directory, blocks);
    crate::log_warning!(
        "{BLOCK_ENCODING_FILE_NAME} is missing from {}, and the blocks there tell how they are written: the file is made again",
        directory.display()
    );
    write_encoding(directory, found)
}

/// How the files of `directory` are written, as the file made for it says; `None` when it is not there or holds nothing.
///
/// # Errors
///
/// [`EncodingFileError`]: the file system refused, or the file names an encoding that is not known.
pub(super) fn encoding_told(
    directory: &Path,
) -> Result<Option<DirectoryEncoding>, EncodingFileError> {
    if is_lost(directory)? {
        return Ok(None);
    }
    let holds_blocks = true;
    read_or_switch_encoding(directory, BlockEncoding::Raw, holds_blocks, None).map(Some)
}

/// A disk gives zeros, or nothing, for what it never had.
fn is_lost(directory: &Path) -> Result<bool, EncodingFileError> {
    let path = directory.join(BLOCK_ENCODING_FILE_NAME);
    match held_files::read(&path) {
        Ok(bytes) => Ok(bytes.iter().all(|byte| *byte == 0)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(true),
        Err(error) => Err(EncodingFileError::File(file_error(
            &path,
            FileOperation::Read,
            &error,
        ))),
    }
}

/// How the files of `directory` are written. A storage only ever goes from plain bytes to compact records, at the start of a file: the last file of plain
/// bytes tells of all the others, whatever is damaged in them.
fn encoding_found_in(directory: &Path, blocks: &BlocksAsIndexed<'_>) -> DirectoryEncoding {
    let format = RecordFormat {
        encoding: DirectoryEncoding::Raw,
        ..blocks.format
    };
    let read_as_plain_bytes = BlockFiles::new(directory, format, blocks.file_infos.clone(), None);
    let first_blocks = first_block_of_each_file(blocks.index);
    let mut last_plain_file = None;
    for (file_number, (position, block_hash)) in &first_blocks {
        if read_as_plain_bytes
            .read_block(*position, block_hash)
            .is_ok()
        {
            last_plain_file = Some(*file_number);
        }
    }
    let last_file = first_blocks.keys().next_back().copied();
    match last_plain_file {
        None => DirectoryEncoding::Compact,
        Some(last_plain_file) if Some(last_plain_file) == last_file => DirectoryEncoding::Raw,
        Some(last_plain_file) => DirectoryEncoding::RawThenCompact {
            first_compact_file: last_plain_file.saturating_add(1),
        },
    }
}

fn first_block_of_each_file(index: &BlockIndex) -> BTreeMap<u32, (BlockPosition, BlockHash)> {
    let mut first_blocks: BTreeMap<u32, (BlockPosition, BlockHash)> = BTreeMap::new();
    for entry in index.entries() {
        let Some(position) = entry.block_position else {
            continue;
        };
        let known = first_blocks.get(&position.file_number);
        let is_before =
            known.is_none_or(|(first, _)| position.data_offset_bytes < first.data_offset_bytes);
        if is_before {
            first_blocks.insert(position.file_number, (position, entry.block_hash()));
        }
    }
    first_blocks
}
