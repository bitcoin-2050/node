//! The node's storage of the chain.

pub mod archive_keeping;
pub(crate) mod batch_records;
pub mod block_encoding;
pub mod block_files;
pub mod block_index;
mod damaged_blocks;
pub mod every_block;
mod file_walk;
pub mod flat_files;
mod found_blocks;
mod header_tree;
pub mod imported_blocks;
pub mod index_log;
pub mod index_made_again;
mod lost_encoding;
mod lost_key;
pub mod obfuscation;
pub mod prune;
pub mod record_preparation;
pub mod spent_logs;
pub mod tip_log;
pub mod undo;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use std::{fmt, fs};

use bitcoin2050_block_files::NetworkMagic;
use bitcoin2050_consensus::Network;
use bitcoin2050_p2p::chunked_headers::ChunkedHeaders;
use bitcoin2050_p2p::hashed_header::HashedHeader;
use bitcoin2050_primitives::{BlockHash, BlockHeader, ByteReader, IdentifiedBlock};
use bitcoin2050_utxo_store::{ApplyError, SpentCoins, UtxoStore};
use bitcoin2050_validation::chain::ChainTip;
use bitcoin2050_validation::check::{BlockPlace, CheckError, HeaderCheck, check_block_at};

use crate::address_index::AddressIndex;
use crate::archive::ledger::ArchiveLedger;
use crate::clock::Instant;
use crate::settings::data_directory::STATE_FILE_NAME;
use crate::starting_over::WHERE_THE_FOLDERS_OF_BLOCKS_ARE;
use crate::storage::block_encoding::{
    BlockEncoding, EncodingFileError, UndoForm, UndoPayload, read_or_switch_encoding,
};
use crate::storage::block_files::{
    BlockFiles, BlockFilesError, BlockRecordOrigin, MAX_BLOCK_FILE_SIZE_BYTES, RecordFormat,
};
use crate::storage::block_index::{
    BlockIndex, BlockIndexEntry, BlockPosition, BlockValidity, UndoPosition,
};
use crate::storage::every_block::keeps_every_block;
use crate::storage::flat_files::{FileError, FileOperation, WriteTime, file_error};
use crate::storage::found_blocks::{FoundBlocks, found_blocks_of};
use crate::storage::index_log::{IndexBatch, IndexLog, IndexLogError, IndexRecord};
use crate::storage::lost_encoding::{BlocksAsIndexed, write_again_if_lost};
use crate::storage::lost_key::key_of_the_blocks;
use crate::storage::obfuscation::KeyFileError;
use crate::storage::record_preparation::PreparedBlockRecord;
use crate::storage::spent_logs::{SpentLogs, SpentLogsError};
use crate::storage::tip_log::TipLog;
use crate::storage::undo::{BlockUndo, UndoMismatch};
use crate::sync::{CHAINSTATE_DIRECTORY_NAME, STORAGE_DIRECTORY_NAME};

/// The block index's file, in the storage directory.
pub const INDEX_LOG_FILE_NAME: &str = "block-index.log";

/// Why the storage could not do what was asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StorageError {
    /// The storage directory could not be created.
    Directory(FileError),
    /// The obfuscation key could not be read or created.
    Key(KeyFileError),
    /// The key of blocks that are there is lost, and they do not tell it.
    KeyLost {
        /// Its file.
        path: PathBuf,
    },
    /// The directory's encoding file could not be read or written.
    Encoding(EncodingFileError),
    /// A block or undo file failed.
    Files(BlockFilesError),
    /// The block index could not be read or written.
    Index(IndexLogError),
    /// The block index is not what was written.
    IndexDamaged {
        damage: IndexLogError,
        /// Whether the node was asked to keep every block: it can then make the index again from them.
        keeps_every_block: bool,
    },
    /// The block is not in the index: its header was never added.
    UnknownBlock {
        /// The block.
        block_hash: BlockHash,
    },
    /// The block's bytes were never stored.
    BlockNotStored {
        /// The block.
        block_hash: BlockHash,
    },
    /// The block's undo data was never stored.
    UndoNotStored {
        /// The block.
        block_hash: BlockHash,
    },
    /// The bytes given for a block do not start with a header.
    UnreadableHeader {
        /// The height the block was given at.
        height: u32,
    },
    /// The coins spent by the blocks left out could not be kept or taken away.
    SpentCoins(FileError),
    /// They do not read.
    SpentCoinsUnread(SpentLogsError),
    /// The address index did not take a block, or could not be written: why.
    AddressIndex(String),
}

/// What the owner of a node that keeps every block does when their index is lost.
pub(crate) const HOW_THE_INDEX_COMES_BACK: &str = "If it is a copy made while its node ran, stop that node and copy its directory again. Otherwise start once with -reindex: the node finds its blocks again in their files, validates them all, and asks its peers only for those that no longer read.";

impl fmt::Display for StorageError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StorageError::Directory(file_error) => write!(formatter, "storage: {file_error}"),
            StorageError::Key(key_error) => write!(formatter, "storage: {key_error}"),
            StorageError::KeyLost { path } => write!(
                formatter,
                "storage: {} is missing: nothing in this folder reads without this key, and no other one is made in its place. Put the file back from a copy",
                path.display()
            ),
            StorageError::Encoding(encoding_error) => {
                write!(formatter, "storage: {encoding_error}")
            }
            StorageError::Files(files_error) => write!(formatter, "storage: {files_error}"),
            StorageError::IndexDamaged {
                damage,
                keeps_every_block: true,
            } => write!(
                formatter,
                "storage: {damage}.\n{INDEX_LOG_FILE_NAME} tells where each block is. {HOW_THE_INDEX_COMES_BACK}"
            ),
            StorageError::IndexDamaged {
                damage,
                keeps_every_block: false,
            } => write!(
                formatter,
                "storage: {damage}.\n{INDEX_LOG_FILE_NAME} tells where each block is, and nothing else does. If it is a copy made while its node ran, stop that node and copy its directory again. Otherwise remove the folders {STORAGE_DIRECTORY_NAME} and {CHAINSTATE_DIRECTORY_NAME} (or {STATE_FILE_NAME}), leave the wallets, and start again: the node downloads and validates the chain anew. {WHERE_THE_FOLDERS_OF_BLOCKS_ARE}"
            ),
            StorageError::Index(index_error) => write!(formatter, "storage: {index_error}"),
            StorageError::UnknownBlock { block_hash } => {
                write!(formatter, "storage: block {block_hash} is not in the index")
            }
            StorageError::BlockNotStored { block_hash } => {
                write!(formatter, "storage: block {block_hash} was never stored")
            }
            StorageError::UndoNotStored { block_hash } => {
                write!(
                    formatter,
                    "storage: the undo data of {block_hash} was never stored"
                )
            }
            StorageError::UnreadableHeader { height } => {
                write!(
                    formatter,
                    "storage: the block given at height {height} does not start with a header"
                )
            }
            StorageError::SpentCoins(file_error) => {
                write!(formatter, "storage: the coins spent: {file_error}")
            }
            StorageError::SpentCoinsUnread(logs_error) => {
                write!(formatter, "storage: {logs_error}")
            }
            StorageError::AddressIndex(reason) => formatter.write_str(reason),
        }
    }
}

impl std::error::Error for StorageError {}

impl StorageError {
    /// Whether something is missing or is not what was written, so that only a copy or the network brings it back.
    /// Otherwise the system refused, and nothing tells that the files are not whole.
    #[must_use]
    pub fn is_damage(&self) -> bool {
        match self {
            StorageError::Files(files_error) => files_error.is_damage(),
            StorageError::SpentCoins(file_error) => file_error.is_damage(),
            StorageError::SpentCoinsUnread(SpentLogsError::File(file_error)) => {
                file_error.is_damage()
            }
            StorageError::KeyLost { .. }
            | StorageError::UnknownBlock { .. }
            | StorageError::BlockNotStored { .. }
            | StorageError::UndoNotStored { .. }
            | StorageError::UnreadableHeader { .. }
            | StorageError::SpentCoinsUnread(SpentLogsError::Damaged { .. }) => true,
            StorageError::Directory(_)
            | StorageError::Key(_)
            | StorageError::Encoding(_)
            | StorageError::Index(_)
            | StorageError::IndexDamaged { .. }
            | StorageError::AddressIndex(_) => false,
        }
    }
}

/// The refusal of the block index of `directory`, with what its owner may do.
fn index_refused(directory: &Path, refusal: IndexLogError) -> StorageError {
    match refusal {
        damage @ IndexLogError::Corrupted { .. } => StorageError::IndexDamaged {
            damage,
            keeps_every_block: keeps_every_block(directory),
        },
        refusal => StorageError::Index(refusal),
    }
}

/// Why a block could not be disconnected from a UTXO set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DisconnectError {
    /// The block or its undo data could not be read back.
    Storage(StorageError),
    /// The block read back fails the check stage: the storage holds another block than the one
    /// validated.
    StoredBlockRefused(CheckError),
    /// The undo data does not match the block's inputs.
    Undo(UndoMismatch),
    /// The set does not hold what the block left (the `utxo-store` crate's contract): it is
    /// unchanged.
    Set(ApplyError),
}

impl fmt::Display for DisconnectError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DisconnectError::Storage(storage_error) => write!(formatter, "{storage_error}"),
            DisconnectError::StoredBlockRefused(check_error) => {
                write!(
                    formatter,
                    "the stored block fails its checks: {check_error}"
                )
            }
            DisconnectError::Undo(mismatch) => write!(formatter, "{mismatch}"),
            DisconnectError::Set(apply_error) => write!(formatter, "{apply_error}"),
        }
    }
}

impl std::error::Error for DisconnectError {}

/// What a flush wrote.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FlushReport {
    /// Block entries written to the index.
    pub entries_written: usize,
    /// Block file records written to the index.
    pub file_infos_written: usize,
    /// Bytes appended to the index.
    pub index_bytes_written: u64,
}

/// What storing one block took, part by part, for the `bench` lines
/// ([`crate::tip_timeline::StoreTimes`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BlockStoreTimes {
    /// Making the record's data: nothing for plain bytes, the compression for compact records.
    pub record: Duration,
    /// Writing the record to its file.
    pub write: Duration,
}

/// A block stored: where it stands, and what storing it took.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoredBlock {
    /// Where its record's data stands.
    pub position: BlockPosition,
    /// What each part took; nothing for a block stored before.
    pub times: BlockStoreTimes,
    /// How its record's data was made; `None` for a block stored before.
    pub record_origin: Option<BlockRecordOrigin>,
}

/// A reader of the blocks of one storage directory, for another thread than the one that writes
/// them.
#[derive(Debug)]
pub struct StoredBlockReader {
    files: BlockFiles,
}

impl StoredBlockReader {
    /// The bytes of the block `block_hash`, stored at `position`.
    ///
    /// # Errors
    ///
    /// [`StorageError::Files`]: a missing or short file, another chain's record, or another block.
    pub fn read_block(
        &self,
        position: BlockPosition,
        block_hash: &BlockHash,
    ) -> Result<Vec<u8>, StorageError> {
        self.files
            .read_block(position, block_hash)
            .map_err(StorageError::Files)
    }

    /// The undo data stored at `position` for the block whose parent is `previous_block_hash`,
    /// checked against its checksum.
    ///
    /// # Errors
    ///
    /// [`StorageError::Files`]: a missing or short file, or a checksum that does not match.
    pub fn read_undo(
        &self,
        position: UndoPosition,
        previous_block_hash: &BlockHash,
    ) -> Result<BlockUndo, StorageError> {
        self.files
            .read_undo(position, previous_block_hash)
            .map_err(StorageError::Files)
    }
}

/// The storage of one chain in one directory.
#[derive(Debug)]
pub struct NodeStorage {
    directory: PathBuf,
    files: BlockFiles,
    index: BlockIndex,
    index_log: IndexLog,
    tip_log: TipLog,
    /// The partial archive whose units this directory keeps out of pruning, if any
    /// ([`archive_keeping`]).
    archive: Option<ArchiveLedger>,
    /// What becomes of the index's entries of pruned blocks.
    pruned_entries: PrunedEntries,
    /// The coins spent by the blocks left out, for the state to go back under them.
    spent_logs: SpentLogs,
    /// The blocks of the files that nothing the node knows leads to.
    found_blocks: FoundBlocks,
    /// The pruned files that another program held when they were to go.
    held_pruned_files: Vec<u32>,
    /// The address index, if the node keeps one: it takes each block connected, stored or not.
    address_index: Option<Arc<AddressIndex>>,
    /// Why the index was refused, once it was: the entries of that write are lost to the memory, and
    /// a later one must not succeed without them.
    write_refusal: Option<StorageError>,
}

/// What a storage's index does with the entries of blocks connected then pruned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrunedEntries {
    /// Kept: the active chainstate's index, which the interfaces and the reorganisations read.
    Kept,
    /// Forgotten from memory once they are written and published
    /// ([`NodeStorage::forget_pruned_entries`]): the background chainstate's, whose headers the
    /// active chainstate's index holds.
    Released,
}

impl NodeStorage {
    /// Opens the storage of the chain of `magic` in `directory`, creating it when absent, with the
    /// 128 MiB block files.
    ///
    /// # Errors
    ///
    /// [`StorageError`]: the directory, its key or its index refused.
    pub fn open(directory: &Path, magic: NetworkMagic) -> Result<NodeStorage, StorageError> {
        NodeStorage::open_with_file_size(directory, magic, MAX_BLOCK_FILE_SIZE_BYTES)
    }

    /// Opens the storage with block files kept under `max_block_file_size_bytes`: the size for the
    /// node, smaller ones for the tests.
    ///
    /// # Errors
    ///
    /// [`StorageError`]: the directory, its key or its index refused.
    pub fn open_with_file_size(
        directory: &Path,
        magic: NetworkMagic,
        max_block_file_size_bytes: u32,
    ) -> Result<NodeStorage, StorageError> {
        NodeStorage::open_with_encoding(
            directory,
            magic,
            max_block_file_size_bytes,
            BlockEncoding::Raw,
        )
    }

    /// Opens the storage with block files kept under `max_block_file_size_bytes`, a new directory
    /// writing its records with `wanted_encoding`.
    ///
    /// # Errors
    ///
    /// [`StorageError`]: the directory, its key, its encoding file or its index refused.
    pub fn open_with_encoding(
        directory: &Path,
        magic: NetworkMagic,
        max_block_file_size_bytes: u32,
        wanted_encoding: BlockEncoding,
    ) -> Result<NodeStorage, StorageError> {
        fs::create_dir_all(directory).map_err(|error| {
            StorageError::Directory(file_error(
                directory,
                FileOperation::CreateDirectory,
                &error,
            ))
        })?;
        let log_path = directory.join(INDEX_LOG_FILE_NAME);
        let (index_log, loaded) = IndexLog::open_loading(&log_path)
            .map_err(|refusal| index_refused(directory, refusal))?;
        let key = key_of_the_blocks(directory, magic, &loaded.index)?;
        let mut format = RecordFormat {
            magic,
            key,
            max_block_file_size_bytes,
            encoding: wanted_encoding.into(),
        };
        let blocks = BlocksAsIndexed {
            index: &loaded.index,
            file_infos: &loaded.file_infos,
            format,
        };
        write_again_if_lost(directory, &blocks).map_err(StorageError::Encoding)?;
        let holds_blocks = !loaded.file_infos.is_empty();
        format.encoding = read_or_switch_encoding(
            directory,
            wanted_encoding,
            holds_blocks,
            loaded.last_file_number,
        )
        .map_err(StorageError::Encoding)?;
        let files = BlockFiles::new(
            directory,
            format,
            loaded.file_infos,
            loaded.last_file_number,
        );
        let spent_logs =
            SpentLogs::in_directory(directory, key).map_err(StorageError::SpentCoins)?;
        let mut storage = NodeStorage {
            directory: directory.to_path_buf(),
            files,
            index: loaded.index,
            index_log,
            tip_log: TipLog::in_directory(directory),
            archive: None,
            pruned_entries: PrunedEntries::Kept,
            spent_logs,
            found_blocks: found_blocks_of(directory),
            held_pruned_files: Vec::new(),
            address_index: None,
            write_refusal: None,
        };
        if let Err(refusal) = storage.remove_files_left_by_a_prune() {
            crate::log_warning!("a pruned file is still there, and takes its place: {refusal}");
        }
        Ok(storage)
    }

    /// Notes that the block `block_hash` failed validation, when the index knows it and it was never
    /// connected.
    pub fn note_invalid(&mut self, block_hash: &BlockHash) {
        let entry = self.index.entry(block_hash);
        if entry.is_some_and(|known| known.validity != BlockValidity::Scripts) {
            self.index
                .update(block_hash, |status| status.validity = BlockValidity::Failed);
        }
    }

    /// Notes that the operator refuses the block `block_hash`, connected before or not.
    pub fn note_refused(&mut self, block_hash: &BlockHash) {
        self.index
            .update(block_hash, |status| status.validity = BlockValidity::Failed);
    }

    /// Whether the block `block_hash` broke a rule, or is refused by order.
    pub(crate) fn is_known_invalid(&self, block_hash: &BlockHash) -> bool {
        let entry = self.index.entry(block_hash);
        entry.is_some_and(|known| known.validity == BlockValidity::Failed)
    }

    /// Notes that nothing is held against the block `block_hash` any more: one that has undo data
    /// was connected, and is as good as it was then.
    pub fn note_no_longer_refused(&mut self, block_hash: &BlockHash) {
        let entry = self.index.entry(block_hash);
        let Some(known) = entry.filter(|known| known.validity == BlockValidity::Failed) else {
            return;
        };
        let validity = match known.undo_position {
            Some(_) => BlockValidity::Scripts,
            None => BlockValidity::Header,
        };
        self.index
            .update(block_hash, |status| status.validity = validity);
    }

    /// Whether the block `block_hash` can be taken back out of the coins: its bytes and its undo
    /// data are both in the files.
    #[must_use]
    pub fn can_disconnect(&self, block_hash: &BlockHash) -> bool {
        self.index
            .entry(block_hash)
            .is_some_and(|entry| entry.block_position.is_some() && entry.undo_position.is_some())
    }

    /// Whether a write was refused, and every later one with it ([`Self::flush`]).
    #[must_use]
    pub fn is_refusing_writes(&self) -> bool {
        self.write_refusal.is_some()
    }

    /// Forgets from memory the entries of blocks connected and pruned, now and each time
    /// [`Self::forget_pruned_entries`] is called; how many were forgotten now.
    pub fn release_pruned_entries(&mut self) -> usize {
        self.pruned_entries = PrunedEntries::Released;
        self.forget_pruned_entries()
    }

    /// Forgets from memory the entries of blocks connected and pruned, when this storage lets them
    /// go ([`PrunedEntries`]); how many. To call once they are published: a chain published after
    /// would miss their transaction counts. An entry not written yet stays.
    pub fn forget_pruned_entries(&mut self) -> usize {
        match self.pruned_entries {
            PrunedEntries::Kept => 0,
            PrunedEntries::Released => self.index.release_pruned_chunks(),
        }
    }

    /// Gives each block connected from now on to `address_index`, which has all those before.
    pub(crate) fn feed_address_index(&mut self, address_index: Arc<AddressIndex>) {
        self.address_index = Some(address_index);
    }

    /// The address index, if there is one: it takes each block connected, stored or not.
    pub(crate) fn address_index(&self) -> Option<Arc<AddressIndex>> {
        self.address_index.clone()
    }

    /// The node has reached the tip: the address index, if there is one, may put its files together.
    pub(crate) fn note_tip_reached(&self) {
        if let Some(address_index) = &self.address_index {
            address_index.tidy_at_the_tip();
        }
    }

    /// The coins spent by the blocks left out.
    pub(crate) fn spent_logs(&self) -> &SpentLogs {
        &self.spent_logs
    }

    /// The same, to note or to take away.
    pub(crate) fn spent_logs_mut(&mut self) -> &mut SpentLogs {
        &mut self.spent_logs
    }

    /// Whether the block `block_hash` can be taken back out of the state: its bytes and its undo data are stored.
    pub(crate) fn holds_block_and_undo(&self, block_hash: &BlockHash) -> bool {
        self.index
            .entry(block_hash)
            .is_some_and(|entry| entry.block_position.is_some() && entry.undo_position.is_some())
    }

    /// Whether each block from `tip` down to the one after `ancestor` can be taken back out of the state.
    pub(crate) fn holds_blocks_down_to(&self, tip: ChainTip, ancestor: ChainTip) -> bool {
        let mut current = tip;
        while current.height > ancestor.height && self.holds_block_and_undo(&current.block_hash) {
            match self.parent_of(current) {
                Some(parent) => current = parent,
                None => return false,
            }
        }
        current == ancestor
    }

    /// Leaves the coins spent as they stood after `tip`, the last block of a state just read
    /// ([`SpentLogs::settle_at`]).
    ///
    /// # Errors
    ///
    /// [`StorageError::SpentCoins`]: a file refused.
    pub(crate) fn settle_spent_logs_at(&mut self, tip: ChainTip) -> Result<(), StorageError> {
        let is_linked = match self.spent_logs.end_up_to(tip.height) {
            Some(end) => self.holds_blocks_down_to(tip, end),
            None => false,
        };
        self.spent_logs
            .settle_at(tip, is_linked)
            .map_err(StorageError::SpentCoins)
    }

    /// The block before `tip` on its chain, as the index knows it.
    pub(crate) fn parent_of(&self, tip: ChainTip) -> Option<ChainTip> {
        let entry = self.index.entry(&tip.block_hash)?;
        Some(ChainTip {
            height: tip.height.checked_sub(1)?,
            block_hash: entry.header.previous_block_hash,
        })
    }

    /// The storage directory.
    #[must_use]
    pub fn directory(&self) -> &Path {
        &self.directory
    }

    /// The block index.
    #[must_use]
    pub fn index(&self) -> &BlockIndex {
        &self.index
    }

    /// The block and undo files.
    #[must_use]
    pub fn files(&self) -> &BlockFiles {
        &self.files
    }

    /// The tip log, opened at its first line and kept open ([`tip_log`]).
    pub fn tip_log_mut(&mut self) -> &mut TipLog {
        &mut self.tip_log
    }

    /// A reader of the stored blocks for another thread, the one that serves peers
    /// ([`crate::served_chain`]).
    #[must_use]
    pub fn block_reader(&self) -> StoredBlockReader {
        StoredBlockReader {
            files: self.files.reading_copy(),
        }
    }

    /// Makes room in the block index for a chain of `header_count` headers in all.
    pub fn reserve_headers(&mut self, header_count: usize) {
        self.index.reserve_for(header_count);
    }

    /// Adds the header of the block at `height` to the index, if it is new.
    pub fn add_header(&mut self, height: u32, header: BlockHeader) {
        self.index.add_header(height, header);
    }

    /// The same, of a header whose hash is known.
    pub fn add_hashed_header(&mut self, height: u32, hashed: &HashedHeader) {
        self.index.add_hashed_header(height, hashed);
    }

    /// Has the block index take the chunks of `headers` (the header chain's) that hold the same
    /// headers at the same places as its own ([`BlockIndex::share_header_chunks_of`]); how many it
    /// took.
    pub fn share_header_chunks_of(&mut self, headers: &ChunkedHeaders) -> usize {
        self.index.share_header_chunks_of(headers)
    }

    /// Takes from `other` every header, with what is held against some and how many transactions the blocks connected have: none of its blocks.
    pub fn take_headers_of(&mut self, other: &NodeStorage) {
        self.reserve_headers(other.index.len());
        for entry in other.index.entries() {
            self.index.add_header(entry.height, entry.header);
            let block_hash = entry.block_hash();
            match entry.validity {
                BlockValidity::Failed => self.note_refused(&block_hash),
                BlockValidity::Scripts => {
                    self.index.update(&block_hash, |status| {
                        status.transaction_count = entry.transaction_count;
                    });
                }
                BlockValidity::Header | BlockValidity::Transactions => {}
            }
        }
    }

    /// Adds the header that `block_bytes` start with, the block at `height`, to the index, if it is
    /// new.
    ///
    /// # Errors
    ///
    /// [`StorageError::UnreadableHeader`] when the bytes do not start with a header.
    pub fn add_header_of_block(
        &mut self,
        height: u32,
        block_bytes: &[u8],
    ) -> Result<(), StorageError> {
        let mut reader = ByteReader::new(block_bytes);
        let header = BlockHeader::decode(&mut reader)
            .map_err(|_undecodable| StorageError::UnreadableHeader { height })?;
        self.index.add_header(height, header);
        Ok(())
    }

    /// Stores the block `block_bytes` of `transaction_count` transactions, whose header is in the
    /// index, and raises it to [`BlockValidity::Transactions`].
    ///
    /// # Errors
    ///
    /// [`StorageError`]: an unknown block, or a file refusing.
    pub fn store_block(
        &mut self,
        block_hash: &BlockHash,
        block_bytes: &[u8],
        transaction_count: u32,
    ) -> Result<BlockPosition, StorageError> {
        let stored = self.store_block_timed(block_hash, block_bytes, transaction_count, None)?;
        Ok(stored.position)
    }

    /// Whether the blocks to come go to files of compact records, whose bytes may be made ahead.
    pub(crate) fn writes_compact_records(&self) -> bool {
        match self.files.directory_encoding().of_new_files() {
            BlockEncoding::Raw => false,
            BlockEncoding::Compact => true,
        }
    }

    /// Stores the block as [`NodeStorage::store_block`] does, writing the record `prepared` made
    /// ahead when there is one ([`record_preparation`]).
    ///
    /// # Errors
    ///
    /// [`StorageError`]: an unknown block, or a file refusing.
    pub fn store_block_timed(
        &mut self,
        block_hash: &BlockHash,
        block_bytes: &[u8],
        transaction_count: u32,
        prepared: Option<PreparedBlockRecord>,
    ) -> Result<StoredBlock, StorageError> {
        let entry = self.known_entry(block_hash)?;
        if let Some(position) = entry.block_position {
            return Ok(StoredBlock {
                position,
                times: BlockStoreTimes::default(),
                record_origin: None,
            });
        }
        let (height, header_time) = (entry.height, entry.header.time);
        let record_start = Instant::now();
        let compact = prepared.and_then(PreparedBlockRecord::wait);
        let data = self
            .files
            .block_record_data_with(height, block_bytes, compact)
            .map_err(StorageError::Files)?;
        let record = record_start.elapsed();
        let write_start = Instant::now();
        let position = self
            .files
            .write_block_record(height, header_time, &data)
            .map_err(StorageError::Files)?;
        let write = write_start.elapsed();
        self.index.update(block_hash, |stored| {
            stored.block_position = Some(position);
            stored.transaction_count = transaction_count;
            stored.validity = stored.validity.max(BlockValidity::Transactions);
        });
        Ok(StoredBlock {
            position,
            times: BlockStoreTimes { record, write },
            record_origin: Some(data.origin()),
        })
    }

    /// Stores the undo data of a connected block and raises it to [`BlockValidity::Scripts`]. Undo
    /// data already stored is not written again.
    ///
    /// # Errors
    ///
    /// [`StorageError`]: an unknown block, a block not stored, or a file refusing.
    pub fn store_undo(
        &mut self,
        block_hash: &BlockHash,
        undo: &BlockUndo,
    ) -> Result<UndoPosition, StorageError> {
        self.store_undo_bytes(block_hash, || undo.encode(), UndoForm::Compressed)
    }

    /// The same from the coins `spent` themselves, which are not copied, in the form asked.
    ///
    /// # Errors
    ///
    /// Those of [`NodeStorage::store_undo`].
    pub fn store_spent_coins(
        &mut self,
        block_hash: &BlockHash,
        spent: &SpentCoins,
        form: UndoForm,
    ) -> Result<UndoPosition, StorageError> {
        self.store_undo_bytes(block_hash, || BlockUndo::encode_spent_coins(spent), form)
    }

    fn store_undo_bytes(
        &mut self,
        block_hash: &BlockHash,
        encode: impl FnOnce() -> Vec<u8>,
        form: UndoForm,
    ) -> Result<UndoPosition, StorageError> {
        let entry = self.known_entry(block_hash)?;
        if let Some(position) = entry.undo_position {
            return Ok(position);
        }
        let block_position = entry.block_position.ok_or(StorageError::BlockNotStored {
            block_hash: *block_hash,
        })?;
        let height = entry.height;
        let previous_block_hash = entry.header.previous_block_hash;
        let payload = UndoPayload {
            undo_bytes: encode(),
            form,
        };
        let position = self
            .files
            .write_undo_payload(block_position, height, &previous_block_hash, payload)
            .map_err(StorageError::Files)?;
        self.index.update(block_hash, |stored| {
            stored.undo_position = Some(position);
            stored.validity = BlockValidity::Scripts;
        });
        Ok(position)
    }

    /// Notes that the block `block_hash` of the index, of `transaction_count` transactions, was
    /// connected and is not written: its entry becomes that of a block connected, then pruned.
    ///
    /// # Errors
    ///
    /// [`StorageError::UnknownBlock`].
    pub(crate) fn note_connected_unwritten(
        &mut self,
        block_hash: &BlockHash,
        transaction_count: u32,
    ) -> Result<(), StorageError> {
        self.known_entry(block_hash)?;
        self.index.update(block_hash, |stored| {
            stored.transaction_count = transaction_count;
            stored.validity = BlockValidity::Scripts;
        });
        Ok(())
    }

    /// Says when the blocks and the undo data stored from now on go to their files. Later, they are read meanwhile as if they
    /// were there, and nothing on the disk says that they are: a node cut then starts again from what it last made durable,
    /// as it does when it is cut just after a write.
    pub fn set_write_time(&mut self, write_time: WriteTime) {
        self.files.set_write_time(write_time);
    }

    /// Writes the blocks and the undo data put off: how many records there were.
    ///
    /// # Errors
    ///
    /// [`StorageError::Files`] when the file system refuses.
    pub fn write_what_was_put_off(&mut self) -> Result<usize, StorageError> {
        self.files
            .write_what_was_put_off()
            .map_err(StorageError::Files)
    }

    /// Makes everything stored so far durable: the blocks before the index that points to them.
    ///
    /// # Errors
    ///
    /// [`StorageError`]: a sync or the index write failed. Every later call then gives the same
    /// error, until the storage is opened again: the changes not written are no longer marked.
    pub fn flush(&mut self) -> Result<FlushReport, StorageError> {
        if let Some(first_refusal) = &self.write_refusal {
            return Err(first_refusal.clone());
        }
        self.write_files_and_index()
            .inspect_err(|refusal| self.write_refusal = Some(refusal.clone()))
    }

    fn write_files_and_index(&mut self) -> Result<FlushReport, StorageError> {
        self.spent_logs.sync().map_err(StorageError::SpentCoins)?;
        if let Some(address_index) = &self.address_index {
            address_index
                .flush()
                .map_err(|error| StorageError::AddressIndex(error.to_string()))?;
        }
        self.files
            .flush_current_files()
            .map_err(StorageError::Files)?;
        let entries = self.index.take_dirty_entries();
        let file_infos = self.files.take_dirty_file_infos();
        let entries_written = entries.len();
        let file_infos_written = file_infos.len();
        let mut records = Vec::with_capacity(entries_written + file_infos_written);
        for (file_number, info) in file_infos {
            records.push(IndexRecord::File { file_number, info });
        }
        for entry in entries {
            records.push(IndexRecord::Block(entry));
        }
        let batch = IndexBatch {
            last_file_number: self.files.current_file_number(),
            records,
        };
        let index_bytes_written = self
            .index_log
            .append_synced(&batch)
            .map_err(StorageError::Index)?;
        Ok(FlushReport {
            entries_written,
            file_infos_written,
            index_bytes_written,
        })
    }

    /// The bytes of the stored block `block_hash`, checked against its hash.
    ///
    /// # Errors
    ///
    /// [`StorageError`]: an unknown block, a block not stored, or a damaged file.
    pub fn read_block(&self, block_hash: &BlockHash) -> Result<Vec<u8>, StorageError> {
        let entry = self.known_entry(block_hash)?;
        let position = entry.block_position.ok_or(StorageError::BlockNotStored {
            block_hash: *block_hash,
        })?;
        self.files
            .read_block(position, block_hash)
            .map_err(StorageError::Files)
    }

    /// The undo data of the connected block `block_hash`, checked against its checksum.
    ///
    /// # Errors
    ///
    /// [`StorageError`]: an unknown block, undo data never stored, or a damaged file.
    pub fn read_undo(&self, block_hash: &BlockHash) -> Result<BlockUndo, StorageError> {
        let entry = self.known_entry(block_hash)?;
        let position = entry.undo_position.ok_or(StorageError::UndoNotStored {
            block_hash: *block_hash,
        })?;
        self.files
            .read_undo(position, &entry.header.previous_block_hash)
            .map_err(StorageError::Files)
    }

    /// Takes the block `block_hash`, the last one connected to `set`, back out of it, from the
    /// block and the undo data read back from the disk: its creations removed, the coins it spent
    /// put back.
    ///
    /// # Errors
    ///
    /// [`DisconnectError`]: the block or its undo data unreadable or not matching, or a set that
    /// does not hold what the block left (the set is then unchanged).
    pub fn disconnect_block(
        &self,
        block_hash: &BlockHash,
        chain: Network,
        set: &mut dyn UtxoStore,
    ) -> Result<Arc<IdentifiedBlock>, DisconnectError> {
        let height = self
            .known_entry(block_hash)
            .map_err(DisconnectError::Storage)?
            .height;
        let block_bytes = self
            .read_block(block_hash)
            .map_err(DisconnectError::Storage)?;
        let undo = self
            .read_undo(block_hash)
            .map_err(DisconnectError::Storage)?;
        let place = BlockPlace {
            network: chain,
            height,
            header_check: HeaderCheck::AlreadyValidated,
        };
        let checked = check_block_at(place, &block_bytes, None)
            .map_err(DisconnectError::StoredBlockRefused)?;
        let spent_coins = undo
            .into_spent_coins(checked.changes())
            .map_err(DisconnectError::Undo)?;
        set.undo_block(checked.changes(), &spent_coins)
            .map_err(DisconnectError::Set)?;
        Ok(Arc::clone(checked.identified_block()))
    }

    fn known_entry(&self, block_hash: &BlockHash) -> Result<BlockIndexEntry, StorageError> {
        self.index
            .entry(block_hash)
            .ok_or(StorageError::UnknownBlock {
                block_hash: *block_hash,
            })
    }
}

#[cfg(test)]
mod unwritten_blocks_tests;
