//! A storage of plain bytes switching to compact records at a file boundary: an existing node,
//! which wants compact records, keeps its files as they are and writes the files after them
//! compact.

mod support;

use std::path::Path;

use bitcoin2050::storage::block_encoding::{
    BLOCK_ENCODING_FILE_NAME, BlockEncoding, DirectoryEncoding, EncodingFileError,
};
use bitcoin2050::storage::undo::BlockUndo;
use bitcoin2050::storage::{NodeStorage, StorageError};
use bitcoin2050_block_files::NetworkMagic;
use bitcoin2050_consensus::Network;
use bitcoin2050_primitives::{BlockHash, BlockHeader, ByteReader};
use bitcoin2050_utxo_store::UtxoStore;
use bitcoin2050_validation::check::{BlockPlace, HeaderCheck, check_block_at};
use bitcoin2050_validation::prepared_set::PreparedSet;
use support::{RegtestChain, TestDirectory};

/// Block files of 4 KiB: the test chain spread over several files.
const SMALL_BLOCK_FILE_SIZE_BYTES: u32 = 4096;
/// The longest text of an unknown encoding its error keeps (`block_encoding.rs`).
const UNKNOWN_TEXT_SHOWN_CHARS: usize = 32;
/// The blocks stored: heights 0 to 59, five files.
const BLOCKS_BEFORE_THE_SWITCH: usize = 60;

/// One block of the test chain.
struct ChainBlock {
    height: u32,
    header: BlockHeader,
    bytes: Vec<u8>,
    transaction_count: u32,
}

impl ChainBlock {
    fn hash(&self) -> BlockHash {
        self.header.block_hash()
    }
}

fn chain_blocks() -> Vec<ChainBlock> {
    let chain = RegtestChain::with_spends();
    let mut blocks = Vec::new();
    for (height, (bytes, block)) in (0..).zip(chain.block_bytes().into_iter().zip(&chain.blocks)) {
        let header = BlockHeader::decode(&mut ByteReader::new(&bytes)).unwrap();
        let transaction_count = u32::try_from(block.txdata.len()).unwrap();
        blocks.push(ChainBlock {
            height,
            header,
            bytes,
            transaction_count,
        });
    }
    blocks
}

/// The storage in `directory`, `wanted` asked for, every header of `blocks` known.
fn opened(directory: &Path, wanted: BlockEncoding, blocks: &[ChainBlock]) -> NodeStorage {
    let mut storage = NodeStorage::open_with_encoding(
        directory,
        NetworkMagic::REGTEST,
        SMALL_BLOCK_FILE_SIZE_BYTES,
        wanted,
    )
    .unwrap();
    for block in blocks {
        storage.add_header(block.height, block.header);
    }
    storage
}

/// Connects `block` to `set` as the validation does, and returns its undo data.
fn connect(set: &mut PreparedSet, block: &ChainBlock) -> BlockUndo {
    let place = BlockPlace {
        network: Network::Regtest,
        height: block.height,
        header_check: HeaderCheck::AlreadyValidated,
    };
    let checked = check_block_at(place, &block.bytes, None).unwrap();
    let spent = set.apply_block(checked.changes()).unwrap();
    BlockUndo::from_spent_coins(&spent)
}

/// Stores each block of `blocks` with its undo data, as a sync stores them, `set` the coins
/// connected so far.
fn store_connected(storage: &mut NodeStorage, set: &mut PreparedSet, blocks: &[ChainBlock]) {
    for block in blocks {
        storage
            .store_block(&block.hash(), &block.bytes, block.transaction_count)
            .unwrap();
        if block.height == 0 {
            continue;
        }
        let undo = connect(set, block);
        storage.store_undo(&block.hash(), &undo).unwrap();
    }
}

/// The set of the coins of `blocks` connected one after the other, the genesis aside.
fn set_connected_through(blocks: &[ChainBlock]) -> PreparedSet {
    let mut set = PreparedSet::new();
    for block in blocks.iter().skip(1) {
        connect(&mut set, block);
    }
    set
}

/// The chain's first blocks stored: an existing node's storage.
fn plain_bytes_directory(directory: &Path, blocks: &[ChainBlock]) -> PreparedSet {
    let mut storage = opened(directory, BlockEncoding::Raw, blocks);
    let mut set = PreparedSet::new();
    store_connected(&mut storage, &mut set, &blocks[..BLOCKS_BEFORE_THE_SWITCH]);
    storage.flush().unwrap();
    set
}

/// The file number of the block `block` in `storage`.
fn file_of(storage: &NodeStorage, block: &ChainBlock) -> u32 {
    storage
        .index()
        .entry(&block.hash())
        .unwrap()
        .block_position
        .unwrap()
        .file_number
}

/// The bytes of block file `file_number` of `directory`.
fn block_file(directory: &Path, file_number: u32) -> Vec<u8> {
    std::fs::read(directory.join(format!("blocks-{file_number:05}.dat"))).unwrap()
}

fn encoding_text(directory: &Path) -> String {
    std::fs::read_to_string(directory.join(BLOCK_ENCODING_FILE_NAME)).unwrap()
}

/// An existing storage of plain bytes, reopened by a node that wants compact records, writes the
/// files after its last one compact.
#[test]
fn passing_plain_bytes_then_compact_files_read_back_after_a_reopen() {
    let directory = TestDirectory::new("switch-read-back");
    let blocks = chain_blocks();
    let mut set = plain_bytes_directory(&directory.path, &blocks);
    let last_raw_file = {
        let raw = opened(&directory.path, BlockEncoding::Raw, &blocks);
        raw.files().current_file_number()
    };

    let mut switched = opened(&directory.path, BlockEncoding::Compact, &blocks);
    store_connected(&mut switched, &mut set, &blocks[BLOCKS_BEFORE_THE_SWITCH..]);
    switched.flush().unwrap();
    drop(switched);

    let first_compact_file = last_raw_file + 1;
    let reopened = opened(&directory.path, BlockEncoding::Compact, &blocks);
    assert_eq!(
        reopened.files().directory_encoding(),
        DirectoryEncoding::RawThenCompact { first_compact_file }
    );
    assert!(file_of(&reopened, blocks.last().unwrap()) >= first_compact_file);
    let mut replayed = PreparedSet::new();
    for block in &blocks {
        assert_eq!(reopened.read_block(&block.hash()).unwrap(), block.bytes);
        if block.height > 0 {
            let undo = connect(&mut replayed, block);
            assert_eq!(reopened.read_undo(&block.hash()).unwrap(), undo);
        }
    }
}

/// An encoding file naming a switch in a form the node never writes is refused at the opening with
/// its text, before any block is read or written.
#[test]
fn breaking_a_switch_out_of_form_refuses_the_storage_with_its_text() {
    let directory = TestDirectory::new("switch-out-of-form");
    let blocks = chain_blocks();
    plain_bytes_directory(&directory.path, &blocks);
    let damaged_text = "raw, then compact-1 from file 4x\n";
    std::fs::write(directory.path.join(BLOCK_ENCODING_FILE_NAME), damaged_text).unwrap();

    let refusal = NodeStorage::open_with_encoding(
        &directory.path,
        NetworkMagic::REGTEST,
        SMALL_BLOCK_FILE_SIZE_BYTES,
        BlockEncoding::Compact,
    )
    .err();

    let shown: String = damaged_text
        .chars()
        .take(UNKNOWN_TEXT_SHOWN_CHARS)
        .collect();
    assert_eq!(
        refusal,
        Some(StorageError::Encoding(EncodingFileError::Unknown {
            found: shown
        }))
    );
}

/// One bit of the file has changed, and it is no text any more: the refusal says what to do, and doing it is enough.
#[test]
fn inverse_a_damaged_encoding_file_removed_as_the_refusal_says_is_made_again() {
    let directory = TestDirectory::new("encoding-no-text");
    let blocks = chain_blocks();
    let mut storage = opened(&directory.path, BlockEncoding::Compact, &blocks);
    store_connected(&mut storage, &mut PreparedSet::new(), &blocks);
    storage.flush().unwrap();
    drop(storage);
    let file = directory.path.join(BLOCK_ENCODING_FILE_NAME);
    let mut bytes = std::fs::read(&file).unwrap();
    bytes[7] ^= 0x80;
    std::fs::write(&file, &bytes).unwrap();

    let refusal = NodeStorage::open_with_encoding(
        &directory.path,
        NetworkMagic::REGTEST,
        SMALL_BLOCK_FILE_SIZE_BYTES,
        BlockEncoding::Compact,
    )
    .unwrap_err();

    assert!(
        refusal
            .to_string()
            .contains("Remove this file alone, and start again"),
        "{refusal}"
    );
    std::fs::remove_file(&file).unwrap();
    let reopened = opened(&directory.path, BlockEncoding::Compact, &blocks);
    let last = blocks.last().unwrap();
    assert_eq!(reopened.read_block(&last.hash()).unwrap(), last.bytes);
}

/// A copy left out the file that says how the blocks are written, or a disk gave zeros for it: the blocks tell it, every one reads back, and the file is
/// as it was. Compact records taken for plain bytes would all look damaged.
#[test]
fn breaking_a_lost_encoding_file_is_made_again_from_the_blocks() {
    let blocks = chain_blocks();
    let switched = TestDirectory::new("encoding-lost-switched");
    let mut set = plain_bytes_directory(&switched.path, &blocks);
    let mut switched_storage = opened(&switched.path, BlockEncoding::Compact, &blocks);
    store_connected(
        &mut switched_storage,
        &mut set,
        &blocks[BLOCKS_BEFORE_THE_SWITCH..],
    );
    switched_storage.flush().unwrap();
    drop(switched_storage);
    let compact = TestDirectory::new("encoding-lost-compact");
    let mut compact_storage = opened(&compact.path, BlockEncoding::Compact, &blocks);
    store_connected(&mut compact_storage, &mut PreparedSet::new(), &blocks);
    compact_storage.flush().unwrap();
    drop(compact_storage);

    for directory in [&switched.path, &compact.path] {
        let file = directory.join(BLOCK_ENCODING_FILE_NAME);
        let written = encoding_text(directory);
        for left in [None, Some(vec![]), Some(vec![0; written.len()])] {
            match &left {
                Some(bytes) => std::fs::write(&file, bytes).unwrap(),
                None => std::fs::remove_file(&file).unwrap(),
            }

            let reopened = opened(directory, BlockEncoding::Compact, &blocks);

            assert_eq!(encoding_text(directory), written, "{left:?}");
            for block in &blocks {
                assert_eq!(reopened.read_block(&block.hash()).unwrap(), block.bytes);
            }
        }
    }
}

/// The files of plain bytes stay as they were: every whole file written before the switch is
/// unchanged byte for byte, and the last one keeps its records as they were.
#[test]
fn neutral_the_files_of_plain_bytes_stay_as_they_were() {
    let directory = TestDirectory::new("switch-files-kept");
    let blocks = chain_blocks();
    let mut set = plain_bytes_directory(&directory.path, &blocks);
    let (last_raw_file, last_raw_used_bytes) = {
        let raw = opened(&directory.path, BlockEncoding::Raw, &blocks);
        let last_file = raw.files().current_file_number();
        let used_bytes = raw.files().file_info(last_file).unwrap().size_bytes;
        (last_file, usize::try_from(used_bytes).unwrap())
    };
    assert_eq!(encoding_text(&directory.path), "raw\n");
    let files_before: Vec<Vec<u8>> = (0..=last_raw_file)
        .map(|file_number| block_file(&directory.path, file_number))
        .collect();

    let mut switched = opened(&directory.path, BlockEncoding::Compact, &blocks);
    store_connected(&mut switched, &mut set, &blocks[BLOCKS_BEFORE_THE_SWITCH..]);
    switched.flush().unwrap();

    for (file_number, before) in (0..last_raw_file).zip(&files_before) {
        assert_eq!(&block_file(&directory.path, file_number), before);
    }
    let last_raw_after = block_file(&directory.path, last_raw_file);
    let last_raw_before = files_before.last().unwrap();
    assert_eq!(
        last_raw_after[..last_raw_used_bytes],
        last_raw_before[..last_raw_used_bytes]
    );
}

/// Disconnecting the chain's tip blocks back across the boundary, from compact undo records into
/// plain ones, gives back the set of the height reached.
#[test]
fn inverse_disconnecting_across_the_boundary_gives_the_earlier_set_back() {
    let directory = TestDirectory::new("switch-disconnect");
    let blocks = chain_blocks();
    let mut set = plain_bytes_directory(&directory.path, &blocks);
    let mut switched = opened(&directory.path, BlockEncoding::Compact, &blocks);
    store_connected(&mut switched, &mut set, &blocks[BLOCKS_BEFORE_THE_SWITCH..]);
    let target_height = 50;

    for block in blocks
        .iter()
        .rev()
        .take_while(|block| block.height > target_height)
    {
        switched
            .disconnect_block(&block.hash(), Network::Regtest, &mut set)
            .unwrap();
    }

    let target_index = usize::try_from(target_height).unwrap();
    let set_at_target = set_connected_through(&blocks[..=target_index]);
    assert!(set.holds_the_same_coins_as(&set_at_target).unwrap());
}

/// A restart in the middle of the switch.
#[test]
fn derived_a_restart_in_the_middle_of_the_switch_keeps_its_boundary() {
    let directory = TestDirectory::new("switch-restart");
    let blocks = chain_blocks();
    let mut set = plain_bytes_directory(&directory.path, &blocks);
    let mut switched = opened(&directory.path, BlockEncoding::Compact, &blocks);
    let boundary = switched.files().directory_encoding();
    let mut lost_set = set_connected_through(&blocks[..BLOCKS_BEFORE_THE_SWITCH]);
    store_connected(
        &mut switched,
        &mut lost_set,
        &blocks[BLOCKS_BEFORE_THE_SWITCH..],
    );
    drop(switched);

    let mut restarted = opened(&directory.path, BlockEncoding::Compact, &blocks);
    assert_eq!(restarted.files().directory_encoding(), boundary);
    store_connected(
        &mut restarted,
        &mut set,
        &blocks[BLOCKS_BEFORE_THE_SWITCH..],
    );
    restarted.flush().unwrap();
    drop(restarted);

    let wanting_plain_bytes = opened(&directory.path, BlockEncoding::Raw, &blocks);
    assert_eq!(wanting_plain_bytes.files().directory_encoding(), boundary);
    for block in &blocks {
        assert_eq!(
            wanting_plain_bytes.read_block(&block.hash()).unwrap(),
            block.bytes
        );
    }
}

/// The files after the switch hold compact records: they take less room than the same blocks.
#[test]
fn derived_the_files_after_the_switch_are_compact() {
    let switching = TestDirectory::new("switch-compact-room");
    let staying = TestDirectory::new("switch-raw-room");
    let blocks = chain_blocks();
    let mut switch_set = plain_bytes_directory(&switching.path, &blocks);
    let mut stay_set = plain_bytes_directory(&staying.path, &blocks);
    let mut switched = opened(&switching.path, BlockEncoding::Compact, &blocks);
    let mut kept_raw = opened(&staying.path, BlockEncoding::Raw, &blocks);
    let first_compact_file = kept_raw.files().current_file_number() + 1;

    store_connected(
        &mut switched,
        &mut switch_set,
        &blocks[BLOCKS_BEFORE_THE_SWITCH..],
    );
    store_connected(
        &mut kept_raw,
        &mut stay_set,
        &blocks[BLOCKS_BEFORE_THE_SWITCH..],
    );
    switched.flush().unwrap();
    kept_raw.flush().unwrap();

    assert_eq!(
        switched.files().directory_encoding(),
        DirectoryEncoding::RawThenCompact { first_compact_file }
    );
    assert_eq!(
        kept_raw.files().directory_encoding(),
        DirectoryEncoding::Raw
    );
    let compact_bytes = bytes_from_file(&switched, first_compact_file);
    let raw_bytes = bytes_from_file(&kept_raw, first_compact_file);
    assert!(compact_bytes > 0);
    assert!(compact_bytes < raw_bytes, "{compact_bytes} >= {raw_bytes}");
}

/// The record bytes `storage` holds in its block files from `first_file` on.
fn bytes_from_file(storage: &NodeStorage, first_file: u32) -> u64 {
    storage
        .files()
        .file_infos()
        .filter(|(file_number, _)| *file_number >= first_file)
        .map(|(_, info)| u64::from(info.size_bytes))
        .sum()
}
