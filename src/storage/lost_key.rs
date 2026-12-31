//! The key of a storage, found again in its blocks when its file is lost or damaged. Every record starts with the magic of the chain, which is known: what
//! is read there tells four bytes of the key. Without the right one nothing reads any more, every block looks corrupted, and a new key would take the
//! place of the lost one for good.

use std::collections::BTreeMap;
use std::io;
use std::path::Path;

use bitcoin2050_block_files::NetworkMagic;
use bitcoin2050_obfuscation::{KeyFileError, OBFUSCATION_KEY_SIZE_BYTES, read_key_file};

use crate::archive::small_files::write_replacing;
use crate::storage::StorageError;
use crate::storage::block_files::RECORD_HEADER_SIZE_BYTES;
use crate::storage::block_index::{BlockIndex, BlockPosition};
use crate::storage::flat_files::{FileKind, FlatFiles};
use crate::storage::obfuscation::{OBFUSCATION_KEY_FILE_NAME, ObfuscationKey, read_or_create_key};

/// The bytes of the magic, at the start of a record.
const MAGIC_SIZE_BYTES: u32 = 4;
/// The records that a lost key is looked for in: their places in the files differ enough for each byte of the key to be told several times.
const MOST_RECORDS_READ: usize = 64;
/// The records that must tell the same byte of the key.
const FEWEST_RECORDS_AGREED: usize = 2;

/// The key of the storage `directory`, whose blocks are in `index`: the one of its file when the blocks read with it, else the one that they tell, which
/// is then written again. A directory without a block gets a new key.
///
/// # Errors
///
/// [`StorageError::Key`], or [`StorageError::KeyLost`] when nothing gives the key back.
pub(super) fn key_of_the_blocks(
    directory: &Path,
    magic: NetworkMagic,
    index: &BlockIndex,
) -> Result<ObfuscationKey, StorageError> {
    let stored = index.entries().filter_map(|entry| entry.block_position);
    let positions: Vec<BlockPosition> = stored.take(MOST_RECORDS_READ).collect();
    if positions.is_empty() {
        return read_or_create_key(directory).map_err(StorageError::Key);
    }
    let path = directory.join(OBFUSCATION_KEY_FILE_NAME);
    let kept = match read_key_file(&path) {
        Ok(kept) => kept,
        Err(KeyFileError::WrongLength { .. }) => None,
        Err(refusal) => return Err(StorageError::Key(refusal)),
    };
    let files = FlatFiles::new(directory, FileKind::Blocks);
    let mut starts = Vec::new();
    for position in positions {
        starts.extend(MaskedMagic::read(&files, position));
    }
    if let Some(key) = kept
        && starts.iter().all(|start| start.is_of(key, magic))
    {
        return Ok(key);
    }
    match (key_told_by(&starts, magic), kept) {
        (Some(told), Some(key)) if told == key => Ok(key),
        (Some(told), Some(key)) if !is_told_in_part(key, told) => {
            crate::log_warning!(
                "{} is the key of other blocks: these do not read with it. If it was put there by mistake, remove this file alone, and start again: the node finds theirs in them",
                path.display()
            );
            Ok(key)
        }
        (Some(told), _) => {
            crate::log_warning!(
                "{} is lost or damaged, and the blocks tell what it held: it is written again",
                path.display()
            );
            write_replacing(&path, told.as_bytes())
                .map_err(|error| StorageError::Key(refused_writing(&path, &error)))?;
            Ok(told)
        }
        // What is wrong is told by the first block that does not read.
        (None, Some(key)) => Ok(key),
        (None, None) => Err(StorageError::KeyLost { path }),
    }
}

/// Whether `kept` is what a disk leaves of `told`: some of its bytes, or zeros for what was never written. The key of another node has none.
fn is_told_in_part(kept: ObfuscationKey, told: ObfuscationKey) -> bool {
    let pairs = kept.as_bytes().iter().zip(told.as_bytes());
    let common_bytes = pairs.filter(|(kept_byte, told_byte)| kept_byte == told_byte);
    common_bytes.count() >= OBFUSCATION_KEY_SIZE_BYTES / 2 || kept == ObfuscationKey::default()
}

fn refused_writing(path: &Path, error: &io::Error) -> KeyFileError {
    KeyFileError::FileSystem {
        path: path.to_path_buf(),
        kind: error.kind(),
        system_code: error.raw_os_error(),
    }
}

/// The first bytes of a record, as they are in its file.
struct MaskedMagic {
    offset_bytes: u64,
    bytes: Vec<u8>,
}

impl MaskedMagic {
    /// Those of the record of the block at `position`; `None` when its file does not read.
    fn read(files: &FlatFiles, position: BlockPosition) -> Option<MaskedMagic> {
        let offset = position
            .data_offset_bytes
            .checked_sub(RECORD_HEADER_SIZE_BYTES)?;
        let offset_bytes = u64::from(offset);
        // A file that does not read is told by whoever reads its blocks.
        let bytes = files
            .read_at(position.file_number, offset_bytes, MAGIC_SIZE_BYTES)
            .ok()?;
        Some(MaskedMagic {
            offset_bytes,
            bytes,
        })
    }

    fn is_of(&self, key: ObfuscationKey, magic: NetworkMagic) -> bool {
        let mut bytes = self.bytes.clone();
        key.apply(&mut bytes, self.offset_bytes);
        bytes == magic.as_bytes()
    }
}

/// The key under which `starts` are the magic of the chain; `None` when they do not tell each of its bytes, or do not agree.
fn key_told_by(starts: &[MaskedMagic], magic: NetworkMagic) -> Option<ObfuscationKey> {
    let mut told: [BTreeMap<u8, usize>; OBFUSCATION_KEY_SIZE_BYTES] = Default::default();
    for start in starts {
        let places = start.offset_bytes..;
        for (place, (masked, clear)) in places.zip(start.bytes.iter().zip(magic.as_bytes())) {
            let byte_of_the_key = usize::try_from(place % told.len() as u64).ok()?;
            let counts = told.get_mut(byte_of_the_key)?;
            *counts.entry(masked ^ clear).or_default() += 1;
        }
    }
    let mut key_bytes = [0; OBFUSCATION_KEY_SIZE_BYTES];
    for (key_byte, counts) in key_bytes.iter_mut().zip(&told) {
        let (value, agreed) = counts.iter().max_by_key(|(_value, count)| **count)?;
        if *agreed < FEWEST_RECORDS_AGREED {
            return None;
        }
        *key_byte = *value;
    }
    let key = ObfuscationKey::from_bytes(key_bytes);
    let read_count = starts
        .iter()
        .filter(|start| start.is_of(key, magic))
        .count();
    (read_count > starts.len() / 2).then_some(key)
}
