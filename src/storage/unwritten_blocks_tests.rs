//! The blocks of a history that a node connects and never writes: what its index keeps of them.

use std::path::PathBuf;

use bitcoin2050_block_files::NetworkMagic;
use bitcoin2050_primitives::BlockHeader;

use super::index_log::IndexLog;
use super::{INDEX_LOG_FILE_NAME, NodeStorage, StorageError};
use crate::blocks_to_store::BlocksToStore;
use crate::chunked_list::ENTRIES_PER_CHUNK;
use crate::storage::block_index::BlockValidity;
use crate::storage::flat_files::WriteTime;
use crate::storage::prune::{PruneError, last_prunable_height};
use crate::test_blocks::mined_regtest_headers;

/// Two whole chunks of the index, and the start of a third, which always stays.
const BLOCKS_CONNECTED: usize = 2 * ENTRIES_PER_CHUNK + 10;
const TRANSACTIONS: u32 = 3;
/// Blocks between two writes of the state: each writes the block before it.
const BLOCKS_BETWEEN_WRITES: u32 = 500;
/// Block files of one block or two.
const SMALL_FILE_SIZE_BYTES: u32 = 200;

struct HistoryStorage {
    directory: PathBuf,
    headers: Vec<BlockHeader>,
}

impl HistoryStorage {
    fn new(name: &str) -> HistoryStorage {
        HistoryStorage::with_blocks(name, BLOCKS_CONNECTED)
    }

    fn with_blocks(name: &str, block_count: usize) -> HistoryStorage {
        let directory = crate::test_folders::own_folder()
            .join(format!("node-unwritten-{}-{name}", std::process::id()));
        std::fs::remove_dir_all(&directory).ok();
        HistoryStorage {
            directory,
            headers: mined_regtest_headers(block_count, 1),
        }
    }

    fn open(&self) -> NodeStorage {
        NodeStorage::open(&self.directory, NetworkMagic::REGTEST).unwrap()
    }

    fn open_with_small_files(&self) -> NodeStorage {
        let magic = NetworkMagic::REGTEST;
        NodeStorage::open_with_file_size(&self.directory, magic, SMALL_FILE_SIZE_BYTES).unwrap()
    }

    /// Connects every block without writing one, then writes the index.
    fn connect_every_block(&self, storage: &mut NodeStorage) {
        for (height, header) in (1..).zip(&self.headers) {
            storage
                .add_header_of_block(height, &header.encode())
                .unwrap();
            storage
                .note_connected_unwritten(&header.block_hash(), TRANSACTIONS)
                .unwrap();
        }
        storage.flush().unwrap();
    }
}

impl Drop for HistoryStorage {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.directory).ok();
    }
}

/// Nearly a million blocks go by: their entries leave the memory once they are written and
/// published.
#[test]
fn derived_blocks_connected_and_never_written_leave_the_memory() {
    let history = HistoryStorage::new("released");
    let mut storage = history.open();
    storage.release_pruned_entries();
    history.connect_every_block(&mut storage);

    storage.forget_pruned_entries();

    let first_hash = history.headers[0].block_hash();
    let last_hash = history.headers[BLOCKS_CONNECTED - 1].block_hash();
    assert_eq!(storage.index().entry(&first_hash), None);
    assert!(storage.index().entry(&last_hash).is_some());
}

/// One block written in each stretch of the history held the entries of the whole stretch: they leave
/// too, once the file of that block is pruned.
#[test]
fn derived_the_blocks_written_before_each_write_of_the_state_hold_no_entry_in_memory() {
    let history = HistoryStorage::with_blocks("written-now-and-then", 4 * ENTRIES_PER_CHUNK);
    let mut storage = history.open_with_small_files();
    storage.release_pruned_entries();
    let stored = BlocksToStore::StillRead {
        before_each_write: 1,
        every_from_height: u32::MAX,
    };

    for (height, header) in (1..).zip(&history.headers) {
        let block_hash = header.block_hash();
        let block_bytes = header.encode();
        storage.add_header_of_block(height, &block_bytes).unwrap();
        let is_before_a_write = height.is_multiple_of(BLOCKS_BETWEEN_WRITES);
        if is_before_a_write {
            storage
                .store_block(&block_hash, &block_bytes, TRANSACTIONS)
                .unwrap();
        }
        storage
            .note_connected_unwritten(&block_hash, TRANSACTIONS)
            .unwrap();
        if is_before_a_write {
            storage.flush().unwrap();
            let last_height = last_prunable_height(height).unwrap();
            storage
                .prune(stored.prune_target_bytes(u64::MAX), last_height)
                .unwrap();
            storage.forget_pruned_entries();
        }
    }

    // The last chunk alone: the blocks of the last write and those after it.
    let entries_left = storage.index().entries().count();
    assert_eq!(entries_left, ENTRIES_PER_CHUNK);
}

/// The other chainstate takes it off its part of the target.
#[test]
fn derived_a_prune_says_what_the_files_still_take() {
    let history = HistoryStorage::with_blocks("usage-after", 10);
    let mut storage = history.open_with_small_files();
    for (height, header) in (1..).zip(&history.headers) {
        let block_bytes = header.encode();
        storage.add_header_of_block(height, &block_bytes).unwrap();
        storage
            .store_block(&header.block_hash(), &block_bytes, TRANSACTIONS)
            .unwrap();
    }
    let usage_before_bytes = storage.current_usage_bytes();

    let report = storage.prune(0, 5).unwrap();

    assert!(report.pruned_bytes > 0);
    let usage_after_bytes = usage_before_bytes - report.pruned_bytes;
    assert_eq!(report.usage_after_bytes, usage_after_bytes);
}

#[test]
fn neutral_the_index_of_the_active_chain_keeps_every_entry() {
    let history = HistoryStorage::new("kept");
    let mut storage = history.open();

    history.connect_every_block(&mut storage);
    storage.forget_pruned_entries();

    let first_hash = history.headers[0].block_hash();
    assert!(storage.index().entry(&first_hash).is_some());
}

/// The chain is published after the index is written: until then, its entries are read.
#[test]
fn breaking_the_write_of_the_index_forgets_no_entry() {
    let history = HistoryStorage::new("written-not-published");
    let mut storage = history.open();
    storage.release_pruned_entries();

    history.connect_every_block(&mut storage);

    let first_hash = history.headers[0].block_hash();
    let entry = storage.index().entry(&first_hash).unwrap();
    assert_eq!(entry.transaction_count, TRANSACTIONS);
}

#[test]
fn inverse_the_index_read_back_says_they_were_connected_and_are_not_held() {
    let history = HistoryStorage::new("read-back");
    let mut storage = history.open();
    storage.release_pruned_entries();
    history.connect_every_block(&mut storage);
    drop(storage);

    let read_back = history.open();
    let first_hash = history.headers[0].block_hash();
    let entry = read_back.index().entry(&first_hash).unwrap();
    assert_eq!(entry.validity, BlockValidity::Scripts);
    assert_eq!(entry.transaction_count, TRANSACTIONS);
    assert_eq!((entry.block_position, entry.undo_position), (None, None));
}

/// Its entries are gone from the memory: a later write that went well would leave them out of the
/// index for good.
#[test]
fn breaking_a_storage_whose_index_was_refused_writes_no_more() {
    let history = HistoryStorage::new("refused");
    let mut storage = history.open();
    storage
        .add_header_of_block(1, &history.headers[0].encode())
        .unwrap();
    let log_path = history.directory.join(INDEX_LOG_FILE_NAME);
    let writable = std::mem::replace(&mut storage.index_log, IndexLog::open_read_only(&log_path));

    let refusal = storage.flush().unwrap_err();
    storage.index_log = writable;

    assert!(matches!(refusal, StorageError::Index(_)));
    assert_eq!(storage.flush(), Err(refusal));
    assert!(storage.is_refusing_writes());
}

/// Ten blocks in small files, not written to the disk yet.
fn ten_blocks_in_small_files(history: &HistoryStorage) -> NodeStorage {
    let mut storage = history.open_with_small_files();
    for (height, header) in (1..).zip(&history.headers) {
        let block_bytes = header.encode();
        storage.add_header_of_block(height, &block_bytes).unwrap();
        storage
            .store_block(&header.block_hash(), &block_bytes, TRANSACTIONS)
            .unwrap();
    }
    storage
}

/// Deleted first, a power cut would leave an index that names blocks that are nowhere, and a node that does not start.
#[test]
fn breaking_no_file_is_deleted_while_the_index_still_names_its_blocks() {
    let history = HistoryStorage::with_blocks("pruned-before-the-index", 10);
    let mut storage = ten_blocks_in_small_files(&history);
    storage.flush().unwrap();
    let first_file = history.directory.join("blocks-00000.dat");
    let log_path = history.directory.join(INDEX_LOG_FILE_NAME);
    storage.index_log = IndexLog::open_read_only(&log_path);

    let refusal = storage.prune(0, 5).unwrap_err();

    assert!(matches!(refusal, PruneError::Index(_)), "{refusal:?}");
    assert!(first_file.exists());
    let first_hash = history.headers[0].block_hash();
    assert!(history.open().read_block(&first_hash).is_ok());
}

/// Written first, the index would name blocks that a power cut takes.
#[test]
fn breaking_the_index_names_no_block_that_its_file_did_not_take() {
    let history = HistoryStorage::with_blocks("index-before-the-files", 1);
    let block_bytes = history.headers[0].encode();
    let block_hash = history.headers[0].block_hash();
    let mut storage = history.open();
    storage.set_write_time(WriteTime::Later);
    storage.add_header_of_block(1, &block_bytes).unwrap();
    storage
        .store_block(&block_hash, &block_bytes, TRANSACTIONS)
        .unwrap();
    let in_the_way = history.directory.join("blocks-00000.dat");
    std::fs::create_dir(&in_the_way).unwrap();

    let refusal = storage.flush().unwrap_err();

    assert!(matches!(refusal, StorageError::Files(_)), "{refusal:?}");
    drop(storage);
    std::fs::remove_dir(in_the_way).unwrap();
    assert_eq!(history.open().index().entry(&block_hash), None);
}

#[test]
fn breaking_a_block_the_index_does_not_know_is_refused() {
    let history = HistoryStorage::new("unknown");
    let mut storage = history.open();
    let block_hash = history.headers[0].block_hash();
    assert_eq!(
        storage.note_connected_unwritten(&block_hash, TRANSACTIONS),
        Err(StorageError::UnknownBlock { block_hash })
    );
}

/// The power goes between the tip told and the block on the disk: the node starts again from what it last made durable, and
/// takes the block again.
#[test]
fn breaking_a_node_cut_before_the_block_is_written_starts_from_what_was_durable() {
    let history = HistoryStorage::with_blocks("cut-before-the-write", 2);
    let headers = &history.headers;
    let blocks = [headers[0].encode(), headers[1].encode()];
    let hashes = [headers[0].block_hash(), headers[1].block_hash()];
    let mut storage = history.open();
    storage.add_header_of_block(1, &blocks[0]).unwrap();
    storage
        .store_block(&hashes[0], &blocks[0], TRANSACTIONS)
        .unwrap();
    storage.flush().unwrap();
    storage.set_write_time(WriteTime::Later);
    storage.add_header_of_block(2, &blocks[1]).unwrap();
    storage
        .store_block(&hashes[1], &blocks[1], TRANSACTIONS)
        .unwrap();
    let read_while_put_off = storage.read_block(&hashes[1]).unwrap();

    drop(storage);
    let mut started_again = history.open();

    assert_eq!(read_while_put_off, blocks[1]);
    assert_eq!(started_again.read_block(&hashes[0]).unwrap(), blocks[0]);
    assert_eq!(started_again.index().entry(&hashes[1]), None);
    started_again.add_header_of_block(2, &blocks[1]).unwrap();
    started_again
        .store_block(&hashes[1], &blocks[1], TRANSACTIONS)
        .unwrap();
    started_again.flush().unwrap();
    drop(started_again);
    assert_eq!(history.open().read_block(&hashes[1]).unwrap(), blocks[1]);
}
