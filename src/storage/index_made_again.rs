//! The block index made again from the block files alone (`-reindex`): when it is damaged or lost, or when nobody trusts it any more. Each file is
//! gone through from its start, each block found is put under its parent, and the new index takes the place of the old one once it is whole on
//! the disk. No block is said to be connected: the node then validates them all again, and downloads none.

use std::num::NonZeroUsize;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};
use std::{io, thread};

use bitcoin2050_obfuscation::{ObfuscationKey, read_key_file};
use bitcoin2050_p2p::hashed_header::HashedHeader;
use bitcoin2050_p2p::proof_of_work::check_proof_of_work_of_hashed;
use bitcoin2050_utxo_store::held_files;

use crate::chain::ChainName;
use crate::storage::block_encoding::{DirectoryEncoding, write_encoding};
use crate::storage::block_index::{BlockFileInfo, BlockIndexEntry, BlockPosition, BlockValidity};
use crate::storage::file_walk::{FileWalk, RecordsRead, walk_file};
use crate::storage::flat_files::{
    FileKind, FileOperation, FlatFiles, file_error, numbers_of_files, sync_directory,
};
use crate::storage::found_blocks::keep_found_blocks;
use crate::storage::header_tree::{HeaderTree, TreeNode};
use crate::storage::index_log::{IndexBatch, IndexLog, IndexRecord};
use crate::storage::lost_encoding::encoding_told;
use crate::storage::obfuscation::OBFUSCATION_KEY_FILE_NAME;
use crate::storage::{INDEX_LOG_FILE_NAME, NodeStorage, StorageError};

/// The new index until it is whole.
const NEW_LOG_FILE_NAME: &str = "block-index.log.new";
/// The entries written at once.
const ENTRIES_PER_BATCH: usize = 100_000;
const MOST_READING_THREADS: usize = 8;

/// What the files held.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FoundInTheFiles {
    pub file_count: usize,
    /// Blocks that lead to the first one of the chain.
    pub block_count: usize,
    /// Blocks whose chain is not whole: they are not in the index yet.
    pub blocks_without_a_parent: usize,
}

/// A new index, in memory until it takes the place of the old one.
pub struct IndexMadeAgain {
    new_index: NewIndex,
    /// The encoding of the files, when they had to tell it themselves.
    encoding_found: Option<DirectoryEncoding>,
    found: FoundInTheFiles,
    /// The blocks that nothing leads to.
    waiting: Vec<BlockIndexEntry>,
}

impl IndexMadeAgain {
    /// Reads the block files of `directory`, and changes nothing there.
    ///
    /// # Errors
    ///
    /// [`StorageError`]: the key of the files is lost, or a file does not open.
    pub fn from_the_files_of(
        directory: &Path,
        chain: ChainName,
    ) -> Result<IndexMadeAgain, StorageError> {
        let file_numbers =
            numbers_of_files(directory, FileKind::Blocks).map_err(StorageError::Directory)?;
        if file_numbers.is_empty() {
            return Ok(IndexMadeAgain {
                new_index: NewIndex::of_files(&[]),
                encoding_found: None,
                found: FoundInTheFiles::default(),
                waiting: Vec::new(),
            });
        }
        let known_headers = headers_of_the_old_index(directory, chain);
        let key = key_of(directory)?;
        let encoding = encoding_told(directory).map_err(StorageError::Encoding)?;
        let own_files = OwnFiles {
            files: FlatFiles::new(directory, FileKind::Blocks),
            encoding,
            records: RecordsRead { chain, key },
        };
        let walks = own_files.walk_each(&file_numbers)?;
        let encoding_found = encoding.is_none().then(|| encoding_of(&walks));
        let mut tree = HeaderTree::new();
        for own in &walks {
            add_blocks(&mut tree, own);
        }
        for hashed in known_headers {
            tree.add(hashed, None);
        }
        let first_block = (0, chain.p2p_network().genesis_block_hash());
        let mut new_index = NewIndex::of_files(&walks);
        let block_count = new_index.take_nodes(tree.take_those_after(vec![first_block]));
        let waiting: Vec<BlockIndexEntry> = tree.left().filter_map(waiting_entry).collect();
        Ok(IndexMadeAgain {
            new_index,
            encoding_found,
            found: FoundInTheFiles {
                file_count: file_numbers.len(),
                block_count,
                blocks_without_a_parent: waiting.len(),
            },
            waiting,
        })
    }

    /// Writes the index in `directory`, over the one of before; what the files held.
    ///
    /// # Errors
    ///
    /// [`StorageError`]: the file system refused.
    pub fn take_the_place_of_the_old_one(
        self,
        directory: &Path,
    ) -> Result<FoundInTheFiles, StorageError> {
        if self.found.file_count == 0 {
            remove_if_there(&directory.join(INDEX_LOG_FILE_NAME))?;
            return Ok(self.found);
        }
        if let Some(encoding) = self.encoding_found {
            write_encoding(directory, encoding).map_err(StorageError::Encoding)?;
        }
        keep_found_blocks(directory, self.waiting)?;
        self.new_index.write(directory)?;
        remove_undo_files(directory)?;
        Ok(self.found)
    }
}

/// Every header that the index of before knows, when it still reads. They link the blocks that come after one that no file holds any more.
/// Opening it also finds again the key and the encoding of the files when they are lost.
fn headers_of_the_old_index(directory: &Path, chain: ChainName) -> Vec<HashedHeader> {
    if !directory.join(INDEX_LOG_FILE_NAME).is_file() {
        return Vec::new();
    }
    match NodeStorage::open(directory, chain.block_file_magic()) {
        Ok(storage) => {
            let entries = storage.index().entries();
            let headers = entries.map(|entry| HashedHeader::new(entry.header));
            // A new block says its work itself: these come from a file that may be damaged.
            let has_work = |hashed: &HashedHeader| {
                check_proof_of_work_of_hashed(hashed, chain.p2p_network()).is_ok()
            };
            headers.filter(has_work).collect()
        }
        Err(refusal) => {
            crate::log_warning!(
                "{refusal}. -reindex goes on without it, with the block files alone."
            );
            Vec::new()
        }
    }
}

fn key_of(directory: &Path) -> Result<ObfuscationKey, StorageError> {
    let path = directory.join(OBFUSCATION_KEY_FILE_NAME);
    let kept = read_key_file(&path).map_err(StorageError::Key)?;
    kept.ok_or(StorageError::KeyLost { path })
}

/// A file of the node, gone through.
struct OwnWalk {
    file_number: u32,
    walk: FileWalk,
}

struct OwnFiles {
    files: FlatFiles,
    /// `None` when nothing says it any more.
    encoding: Option<DirectoryEncoding>,
    records: RecordsRead,
}

impl OwnFiles {
    fn walk(&self, file_number: u32) -> Result<OwnWalk, StorageError> {
        let file = self.files.reader_of(file_number);
        let encoding = self.encoding.map(|encoding| encoding.of_file(file_number));
        let walk = file.and_then(|file| walk_file(&file, encoding, self.records));
        Ok(OwnWalk {
            file_number,
            walk: walk.map_err(StorageError::Directory)?,
        })
    }

    /// Goes through each file, several at once, and gives them in their order.
    fn walk_each(&self, file_numbers: &[u32]) -> Result<Vec<OwnWalk>, StorageError> {
        let next = AtomicUsize::new(0);
        let walked = Mutex::new(Vec::with_capacity(file_numbers.len()));
        let walk_the_next_ones = || {
            loop {
                let place = next.fetch_add(1, Ordering::Relaxed);
                let Some(file_number) = file_numbers.get(place) else {
                    return;
                };
                crate::log_info!(
                    "Reindexing block file {} ({} of {})...",
                    FileKind::Blocks.file_name(*file_number),
                    place.saturating_add(1),
                    file_numbers.len()
                );
                let walk = self.walk(*file_number);
                let mut walks = walked.lock().unwrap_or_else(PoisonError::into_inner);
                walks.push(walk);
            }
        };
        let thread_count = thread::available_parallelism().map_or(1, NonZeroUsize::get);
        thread::scope(|scope| {
            for _ in 1..thread_count.min(MOST_READING_THREADS) {
                scope.spawn(walk_the_next_ones);
            }
            walk_the_next_ones();
        });
        let walks = walked.into_inner().unwrap_or_else(PoisonError::into_inner);
        let mut walks = walks.into_iter().collect::<Result<Vec<OwnWalk>, _>>()?;
        walks.sort_unstable_by_key(|own| own.file_number);
        Ok(walks)
    }
}

/// How the files are written, as their blocks tell it: a storage only ever goes from plain bytes to compact records.
fn encoding_of(walks: &[OwnWalk]) -> DirectoryEncoding {
    let is_plain = |own: &&OwnWalk| own.walk.is_plain_bytes;
    let last_plain_file = walks.iter().rfind(is_plain).map(|own| own.file_number);
    let last_file = walks.last().map(|own| own.file_number);
    match last_plain_file {
        None => DirectoryEncoding::Compact,
        plain if plain == last_file => DirectoryEncoding::Raw,
        Some(last_plain_file) => DirectoryEncoding::RawThenCompact {
            first_compact_file: last_plain_file.saturating_add(1),
        },
    }
}

/// A block that a file holds.
#[derive(Debug, Clone, Copy)]
struct HeldBlock {
    position: BlockPosition,
    transaction_count: u32,
}

fn add_blocks(tree: &mut HeaderTree<Option<HeldBlock>>, own: &OwnWalk) {
    for block in &own.walk.blocks {
        // No file of the node is that long.
        let Ok(data_offset_bytes) = u32::try_from(block.data_offset_bytes) else {
            return;
        };
        let position = BlockPosition {
            file_number: own.file_number,
            data_offset_bytes,
        };
        let held = HeldBlock {
            position,
            transaction_count: block.transaction_count,
        };
        tree.add(block.hashed, Some(held));
    }
}

/// What is kept of the block of `node`, if a file holds it, when its height is not known.
fn waiting_entry(node: &TreeNode<Option<HeldBlock>>) -> Option<BlockIndexEntry> {
    let held = node.held?;
    Some(BlockIndexEntry {
        height: 0,
        header: *node.hashed.header(),
        validity: BlockValidity::Transactions,
        transaction_count: held.transaction_count,
        block_position: Some(held.position),
        undo_position: None,
    })
}

/// What the new index is written with.
struct NewIndex {
    files: Vec<(u32, BlockFileInfo)>,
    entries: Vec<BlockIndexEntry>,
}

impl NewIndex {
    /// Each file with the bytes of its records: the next block goes after them.
    fn of_files(walks: &[OwnWalk]) -> NewIndex {
        let files = walks.iter().map(|own| {
            let info = BlockFileInfo {
                size_bytes: u32::try_from(own.walk.size_bytes).unwrap_or(u32::MAX),
                ..BlockFileInfo::default()
            };
            (own.file_number, info)
        });
        NewIndex {
            files: files.collect(),
            entries: Vec::new(),
        }
    }

    /// Takes the headers `ordered`, each after its parent, and their blocks; how many blocks.
    fn take_nodes(&mut self, ordered: Vec<(u32, TreeNode<Option<HeldBlock>>)>) -> usize {
        let mut block_count = 0_usize;
        for (height, node) in ordered {
            let header = *node.hashed.header();
            if let Some(held) = node.held {
                block_count = block_count.saturating_add(1);
                self.count_in_its_file(held.position.file_number, height, header.time);
            }
            self.entries.push(BlockIndexEntry {
                height,
                header,
                validity: if node.held.is_some() {
                    BlockValidity::Transactions
                } else {
                    BlockValidity::Header
                },
                transaction_count: node.held.map_or(0, |held| held.transaction_count),
                block_position: node.held.map(|held| held.position),
                undo_position: None,
            });
        }
        block_count
    }

    fn count_in_its_file(&mut self, file_number: u32, height: u32, time: u32) {
        let found = self
            .files
            .binary_search_by_key(&file_number, |(number, _)| *number);
        if let Some((_, info)) = found.ok().and_then(|place| self.files.get_mut(place)) {
            info.add_block(height, time);
        }
    }

    /// Writes the index beside the old one, then puts it in its place.
    fn write(self, directory: &Path) -> Result<(), StorageError> {
        let new_path = directory.join(NEW_LOG_FILE_NAME);
        remove_if_there(&new_path)?;
        let last_file_number = self.files.last().map_or(0, |(file_number, _)| *file_number);
        let (mut log, _nothing_yet) = IndexLog::open(&new_path).map_err(StorageError::Index)?;
        let file_records = self
            .files
            .into_iter()
            .map(|(file_number, info)| IndexRecord::File { file_number, info });
        let mut append = |records: Vec<IndexRecord>| {
            log.append_synced(&IndexBatch {
                last_file_number,
                records,
            })
            .map_err(StorageError::Index)
        };
        append(file_records.collect())?;
        for entries in self.entries.chunks(ENTRIES_PER_BATCH) {
            append(entries.iter().copied().map(IndexRecord::Block).collect())?;
        }
        drop(log);
        let path = directory.join(INDEX_LOG_FILE_NAME);
        held_files::rename(&new_path, &path).map_err(|error| {
            StorageError::Directory(file_error(&path, FileOperation::Rename, &error))
        })?;
        sync_directory(directory).map_err(StorageError::Directory)
    }
}

/// The coins that each block spent are written again as it is connected.
fn remove_undo_files(directory: &Path) -> Result<(), StorageError> {
    for file_number in
        numbers_of_files(directory, FileKind::Undo).map_err(StorageError::Directory)?
    {
        remove_if_there(&directory.join(FileKind::Undo.file_name(file_number)))?;
    }
    Ok(())
}

pub(super) fn remove_if_there(path: &Path) -> Result<(), StorageError> {
    match held_files::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(StorageError::Directory(file_error(
            path,
            FileOperation::Remove,
            &error,
        ))),
    }
}

#[cfg(test)]
#[path = "index_made_again_tests.rs"]
#[allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "a failure is the test failure, with its location"
)]
mod tests;
