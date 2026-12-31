//! The node's storage of the chain on real regtest blocks.

mod support;

use std::path::Path;

use bitcoin2050::chain::ChainName;
use bitcoin2050::genesis::{genesis_block_bytes, load_genesis_block};
use bitcoin2050::storage::block_encoding::MAX_UNDO_SIZE_BYTES;
use bitcoin2050::storage::block_files::{BlockFilesError, RECORD_HEADER_SIZE_BYTES, RecordPlace};
use bitcoin2050::storage::block_index::BlockValidity;
use bitcoin2050::storage::flat_files::FileKind;
use bitcoin2050::storage::obfuscation::OBFUSCATION_KEY_FILE_NAME;
use bitcoin2050::storage::undo::BlockUndo;
use bitcoin2050::storage::{DisconnectError, NodeStorage, StorageError};
use bitcoin2050_block_files::NetworkMagic;
use bitcoin2050_consensus::Network;
use bitcoin2050_primitives::{BlockHash, BlockHeader, ByteReader};
use bitcoin2050_utxo_store::UtxoStore;
use bitcoin2050_validation::check::{BlockPlace, HeaderCheck, check_block_at};
use bitcoin2050_validation::prepared_set::PreparedSet;
use support::{RegtestChain, TestDirectory};

/// Block files of 4 KiB: the 104 blocks of the test chain spread over several files.
const SMALL_BLOCK_FILE_SIZE_BYTES: u32 = 4096;

/// One block of the chain, as the sync hands it to the storage.
struct ChainBlock {
    height: u32,
    header: BlockHeader,
    bytes: Vec<u8>,
    transaction_count: u32,
}

fn chain_blocks(chain: &RegtestChain) -> Vec<ChainBlock> {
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

fn hash_of(block: &ChainBlock) -> BlockHash {
    block.header.block_hash()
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

/// Stores every block of `blocks` as a sync does: headers first, then each block, and the undo data
/// of each block after the genesis block once it is connected to `set`.
fn store_chain(storage: &mut NodeStorage, blocks: &[ChainBlock], set: &mut PreparedSet) {
    for block in blocks {
        storage.add_header(block.height, block.header);
    }
    for block in blocks {
        storage
            .store_block(&hash_of(block), &block.bytes, block.transaction_count)
            .unwrap();
        if block.height == 0 {
            continue;
        }
        let undo = connect(set, block);
        storage.store_undo(&hash_of(block), &undo).unwrap();
    }
}

/// The set after the blocks up to `last_height`, the genesis coinbase left out.
fn set_up_to(blocks: &[ChainBlock], last_height: u32) -> PreparedSet {
    let mut set = PreparedSet::new();
    for block in blocks
        .iter()
        .skip(1)
        .take_while(|block| block.height <= last_height)
    {
        connect(&mut set, block);
    }
    set
}

fn stored_chain(
    directory: &Path,
    file_size_bytes: u32,
) -> (NodeStorage, Vec<ChainBlock>, PreparedSet) {
    let blocks = chain_blocks(&RegtestChain::with_spends());
    let mut storage =
        NodeStorage::open_with_file_size(directory, NetworkMagic::REGTEST, file_size_bytes)
            .unwrap();
    let mut set = PreparedSet::new();
    store_chain(&mut storage, &blocks, &mut set);
    (storage, blocks, set)
}

fn flip_byte(path: &Path, offset_bytes: u64) {
    let mut bytes = std::fs::read(path).unwrap();
    let offset = usize::try_from(offset_bytes).unwrap();
    *bytes.get_mut(offset).unwrap() ^= 0x01;
    std::fs::write(path, bytes).unwrap();
}

#[test]
fn passing_every_block_and_its_undo_data_read_back_after_a_reopen() {
    let directory = TestDirectory::new("storage-read-back");
    let (mut storage, blocks, _) = stored_chain(&directory.path, SMALL_BLOCK_FILE_SIZE_BYTES);
    storage.flush().unwrap();
    drop(storage);

    let reopened = NodeStorage::open(&directory.path, NetworkMagic::REGTEST).unwrap();

    let mut set = PreparedSet::new();
    for block in &blocks {
        assert_eq!(reopened.read_block(&hash_of(block)).unwrap(), block.bytes);
        if block.height > 0 {
            let undo = connect(&mut set, block);
            assert_eq!(reopened.read_undo(&hash_of(block)).unwrap(), undo);
        }
    }
}

/// A copy left out the key of the blocks, or the disk changed it: each record starts with bytes that are known, and they tell the key. Every block and its
/// undo data read back, and the file is as it was. A new key in its place would lose them all.
#[test]
fn breaking_a_lost_key_is_found_again_in_the_blocks() {
    let directory = TestDirectory::new("storage-lost-key");
    let (mut storage, blocks, _) = stored_chain(&directory.path, SMALL_BLOCK_FILE_SIZE_BYTES);
    storage.flush().unwrap();
    drop(storage);
    let file = directory.path.join(OBFUSCATION_KEY_FILE_NAME);
    let key = std::fs::read(&file).unwrap();
    let mut one_bit_changed = key.clone();
    one_bit_changed[5] ^= 0x20;

    for left in [None, Some(vec![]), Some(vec![0; 8]), Some(one_bit_changed)] {
        match &left {
            Some(bytes) => std::fs::write(&file, bytes).unwrap(),
            None => std::fs::remove_file(&file).unwrap(),
        }

        let reopened = NodeStorage::open(&directory.path, NetworkMagic::REGTEST).unwrap();

        assert_eq!(std::fs::read(&file).unwrap(), key, "{left:?}");
        for block in &blocks {
            assert_eq!(reopened.read_block(&hash_of(block)).unwrap(), block.bytes);
            if block.height > 0 {
                reopened.read_undo(&hash_of(block)).unwrap();
            }
        }
    }
}

/// The key of another node, put there with its blocks elsewhere: the node leaves it, and once it is removed finds the right one.
#[test]
fn neutral_the_key_of_other_blocks_is_left_where_it_is() {
    let directory = TestDirectory::new("storage-other-key");
    let (mut storage, blocks, _) = stored_chain(&directory.path, SMALL_BLOCK_FILE_SIZE_BYTES);
    storage.flush().unwrap();
    drop(storage);
    let file = directory.path.join(OBFUSCATION_KEY_FILE_NAME);
    let key = std::fs::read(&file).unwrap();
    let another: Vec<u8> = key.iter().map(|byte| byte ^ 0x5a).collect();
    std::fs::write(&file, &another).unwrap();
    let first = hash_of(&blocks[0]);

    let with_it = NodeStorage::open(&directory.path, NetworkMagic::REGTEST).unwrap();
    with_it.read_block(&first).unwrap_err();
    drop(with_it);
    assert_eq!(std::fs::read(&file).unwrap(), another);

    std::fs::remove_file(&file).unwrap();
    let without_it = NodeStorage::open(&directory.path, NetworkMagic::REGTEST).unwrap();
    assert_eq!(without_it.read_block(&first).unwrap(), blocks[0].bytes);
    assert_eq!(std::fs::read(&file).unwrap(), key);
}

/// Too few blocks to tell the key: it is named, and nothing takes its place.
#[test]
fn breaking_a_lost_key_that_nothing_tells_is_refused_and_not_replaced() {
    let directory = TestDirectory::new("storage-key-untold");
    let blocks = chain_blocks(&RegtestChain::with_spends());
    let mut storage = NodeStorage::open(&directory.path, NetworkMagic::REGTEST).unwrap();
    store_chain(&mut storage, &blocks[..1], &mut PreparedSet::new());
    storage.flush().unwrap();
    drop(storage);
    let path = directory.path.join(OBFUSCATION_KEY_FILE_NAME);
    std::fs::remove_file(&path).unwrap();

    let refusal = NodeStorage::open(&directory.path, NetworkMagic::REGTEST).unwrap_err();

    assert!(!path.exists());
    assert_eq!(refusal, StorageError::KeyLost { path });
}

/// A record damaged where the key is looked at first is no reason to doubt the key.
#[test]
fn neutral_a_damaged_record_leaves_the_key_as_it_is() {
    let directory = TestDirectory::new("storage-key-kept");
    let (mut storage, blocks, _) = stored_chain(&directory.path, SMALL_BLOCK_FILE_SIZE_BYTES);
    storage.flush().unwrap();
    drop(storage);
    let file = directory.path.join(OBFUSCATION_KEY_FILE_NAME);
    let key = std::fs::read(&file).unwrap();
    flip_byte(&directory.path.join("blocks-00000.dat"), 0);

    let reopened = NodeStorage::open(&directory.path, NetworkMagic::REGTEST).unwrap();

    assert_eq!(std::fs::read(&file).unwrap(), key);
    let last = blocks.last().unwrap();
    assert_eq!(reopened.read_block(&hash_of(last)).unwrap(), last.bytes);
}

/// The tip disconnected with the undo data read back from the disk leaves exactly the set of the
/// block before it.
#[test]
fn inverse_disconnecting_the_tip_with_its_undo_data_gives_the_previous_set_back() {
    let directory = TestDirectory::new("storage-disconnect-tip");
    let (storage, blocks, mut set) = stored_chain(&directory.path, SMALL_BLOCK_FILE_SIZE_BYTES);
    let tip = blocks.last().unwrap();
    let set_before_tip = set_up_to(&blocks, tip.height - 1);

    storage
        .disconnect_block(&hash_of(tip), Network::Regtest, &mut set)
        .unwrap();

    assert!(set.holds_the_same_coins_as(&set_before_tip).unwrap());
}

/// Disconnecting block after block, newest first, walks the set back through every earlier state,
/// spends and creations alike, down to the empty set after the genesis.
#[test]
fn inverse_disconnecting_every_block_newest_first_walks_back_to_the_empty_set() {
    let directory = TestDirectory::new("storage-disconnect-all");
    let (storage, blocks, mut set) = stored_chain(&directory.path, SMALL_BLOCK_FILE_SIZE_BYTES);

    for block in blocks.iter().skip(1).rev() {
        storage
            .disconnect_block(&hash_of(block), Network::Regtest, &mut set)
            .unwrap();
        let expected = set_up_to(&blocks, block.height - 1);
        assert!(set.holds_the_same_coins_as(&expected).unwrap());
    }
    assert_eq!(set.coin_count(), 0);
}

#[test]
fn breaking_disconnecting_a_block_that_is_not_the_last_connected_leaves_the_set_unchanged() {
    let directory = TestDirectory::new("storage-disconnect-out-of-order");
    let (storage, blocks, mut set) = stored_chain(&directory.path, SMALL_BLOCK_FILE_SIZE_BYTES);
    let spending_block = &blocks[blocks.len() - 2];
    let coins_before = set.coin_count();

    let refusal = storage
        .disconnect_block(&hash_of(spending_block), Network::Regtest, &mut set)
        .unwrap_err();

    assert!(matches!(refusal, DisconnectError::Set(_)), "{refusal:?}");
    assert_eq!(set.coin_count(), coins_before);
}

#[test]
fn breaking_a_damaged_block_is_refused_by_its_hash() {
    let directory = TestDirectory::new("storage-damaged-block");
    let (storage, blocks, _) = stored_chain(&directory.path, SMALL_BLOCK_FILE_SIZE_BYTES);
    let block = &blocks[50];
    let position = storage
        .index()
        .entry(&hash_of(block))
        .unwrap()
        .block_position
        .unwrap();
    let path = directory
        .path
        .join(format!("blocks-{:05}.dat", position.file_number));
    flip_byte(&path, u64::from(position.data_offset_bytes) + 4);

    let refusal = storage.read_block(&hash_of(block)).unwrap_err();

    assert!(
        matches!(
            refusal,
            StorageError::Files(BlockFilesError::BlockHashMismatch { expected, .. })
                if expected == hash_of(block)
        ),
        "{refusal:?}"
    );
}

#[test]
fn breaking_damaged_undo_data_is_refused_by_its_checksum() {
    let directory = TestDirectory::new("storage-damaged-undo");
    let (storage, blocks, _) = stored_chain(&directory.path, SMALL_BLOCK_FILE_SIZE_BYTES);
    let block = &blocks[blocks.len() - 1];
    let position = storage
        .index()
        .entry(&hash_of(block))
        .unwrap()
        .undo_position
        .unwrap();
    let path = directory
        .path
        .join(format!("undo-{:05}.dat", position.file_number));
    flip_byte(&path, position.data_offset_bytes + 1);

    let refusal = storage.read_undo(&hash_of(block)).unwrap_err();

    assert_eq!(
        refusal,
        StorageError::Files(BlockFilesError::UndoChecksumMismatch(RecordPlace {
            kind: FileKind::Undo,
            file_number: position.file_number,
            data_offset_bytes: position.data_offset_bytes,
        }))
    );
}

/// Refused on the length alone, before that many bytes are read.
#[test]
fn breaking_undo_data_longer_than_any_block_makes_is_refused_by_its_length() {
    const HIGHEST_LENGTH_BIT: u8 = 0x80;
    let directory = TestDirectory::new("storage-long-undo");
    let (storage, blocks, _) = stored_chain(&directory.path, SMALL_BLOCK_FILE_SIZE_BYTES);
    let block = &blocks[blocks.len() - 1];
    let position = storage
        .index()
        .entry(&hash_of(block))
        .unwrap()
        .undo_position
        .unwrap();
    let path = directory
        .path
        .join(format!("undo-{:05}.dat", position.file_number));
    let mut file_bytes = std::fs::read(&path).unwrap();
    // The length stands right before the data, its highest byte last.
    let data_offset = usize::try_from(position.data_offset_bytes).unwrap();
    file_bytes[data_offset - 1] ^= HIGHEST_LENGTH_BIT;
    std::fs::write(&path, file_bytes).unwrap();

    let refusal = storage.read_undo(&hash_of(block)).unwrap_err();

    assert!(
        matches!(
            refusal,
            StorageError::Files(BlockFilesError::UndoTooLarge { largest_bytes, .. })
                if largest_bytes == MAX_UNDO_SIZE_BYTES
        ),
        "{refusal:?}"
    );
}

#[test]
fn breaking_a_record_of_another_chain_is_refused_by_its_magic() {
    let directory = TestDirectory::new("storage-other-chain");
    let (mut storage, blocks, _) = stored_chain(&directory.path, SMALL_BLOCK_FILE_SIZE_BYTES);
    storage.flush().unwrap();
    drop(storage);
    let as_testnet4 =
        NodeStorage::open_with_file_size(&directory.path, NetworkMagic::TESTNET4, 4096).unwrap();

    let refusal = as_testnet4.read_block(&hash_of(&blocks[3])).unwrap_err();

    assert!(
        matches!(
            refusal,
            StorageError::Files(BlockFilesError::WrongMagic { found, .. })
                if found == *NetworkMagic::REGTEST.as_bytes()
        ),
        "{refusal:?}"
    );
}

#[test]
fn breaking_undo_data_of_a_block_not_stored_is_refused() {
    let directory = TestDirectory::new("storage-undo-without-block");
    let blocks = chain_blocks(&RegtestChain::with_spends());
    let mut storage = NodeStorage::open(&directory.path, NetworkMagic::REGTEST).unwrap();
    storage.add_header(1, blocks[1].header);

    let refusal = storage
        .store_undo(&hash_of(&blocks[1]), &BlockUndo::default())
        .unwrap_err();

    assert_eq!(
        refusal,
        StorageError::BlockNotStored {
            block_hash: hash_of(&blocks[1])
        }
    );
}

/// A block already stored is not written again.
#[test]
fn neutral_storing_a_block_twice_writes_nothing_more() {
    let directory = TestDirectory::new("storage-store-twice");
    let (mut storage, blocks, _) = stored_chain(&directory.path, SMALL_BLOCK_FILE_SIZE_BYTES);
    let block = &blocks[10];
    let first_position = storage
        .index()
        .entry(&hash_of(block))
        .unwrap()
        .block_position;
    let current_file = storage.files().current_file_number();
    let size_before = storage.files().file_info(current_file).unwrap().size_bytes;

    let second_position = storage
        .store_block(&hash_of(block), &block.bytes, block.transaction_count)
        .unwrap();

    assert_eq!(Some(second_position), first_position);
    assert_eq!(
        storage.files().file_info(current_file).unwrap().size_bytes,
        size_before
    );
}

/// Blocks spill over several files; every file left behind is cut back to exactly its records, and
/// the index says each block's validity: connected with undo data, the genesis block only stored.
#[test]
fn derived_blocks_spill_over_files_each_finalized_to_its_records() {
    let directory = TestDirectory::new("storage-spill");
    let (mut storage, blocks, _) = stored_chain(&directory.path, SMALL_BLOCK_FILE_SIZE_BYTES);
    storage.flush().unwrap();
    let last_file = storage.files().current_file_number();

    assert!(last_file >= 2, "the chain should spread over several files");
    for file_number in 0..last_file {
        let info = storage.files().file_info(file_number).unwrap();
        let blocks_path = directory.path.join(format!("blocks-{file_number:05}.dat"));
        let undo_path = directory.path.join(format!("undo-{file_number:05}.dat"));
        assert_eq!(
            std::fs::metadata(&blocks_path).unwrap().len(),
            u64::from(info.size_bytes)
        );
        assert_eq!(
            std::fs::metadata(&undo_path).unwrap().len(),
            info.undo_size_bytes
        );
    }
    let genesis = storage.index().entry(&hash_of(&blocks[0])).unwrap();
    assert_eq!(genesis.validity, BlockValidity::Transactions);
    assert_eq!(genesis.undo_position, None);
    let tip = storage
        .index()
        .entry(&hash_of(blocks.last().unwrap()))
        .unwrap();
    assert_eq!(tip.validity, BlockValidity::Scripts);
}

/// A crash before a flush loses the blocks stored since the last one.
#[test]
fn derived_after_a_crash_the_index_names_only_flushed_blocks_and_writing_resumes_after_them() {
    let directory = TestDirectory::new("storage-crash");
    let blocks = chain_blocks(&RegtestChain::with_spends());
    let (flushed, lost) = blocks.split_at(60);
    let mut storage = NodeStorage::open(&directory.path, NetworkMagic::REGTEST).unwrap();
    let mut set = PreparedSet::new();
    store_chain(&mut storage, flushed, &mut set);
    storage.flush().unwrap();
    store_chain(&mut storage, lost, &mut set);
    drop(storage);

    let mut reopened = NodeStorage::open(&directory.path, NetworkMagic::REGTEST).unwrap();
    let first_lost = &lost[0];
    let entry = reopened.index().entry(&hash_of(first_lost));
    reopened.add_header(first_lost.height, first_lost.header);
    let position = reopened
        .store_block(
            &hash_of(first_lost),
            &first_lost.bytes,
            first_lost.transaction_count,
        )
        .unwrap();

    assert_eq!(entry, None);
    let last_flushed = reopened.index().entry(&hash_of(&flushed[59])).unwrap();
    let last_flushed_end = last_flushed.block_position.unwrap().data_offset_bytes
        + u32::try_from(flushed[59].bytes.len()).unwrap();
    assert_eq!(
        position.data_offset_bytes,
        last_flushed_end + RECORD_HEADER_SIZE_BYTES
    );
    assert_eq!(
        reopened.read_block(&hash_of(first_lost)).unwrap(),
        first_lost.bytes
    );
}

/// The genesis block written when the storage opens is the one the peers serve: the test chain's,
/// built by another library, byte for byte.
#[test]
fn derived_the_genesis_block_written_at_start_is_the_one_the_peers_serve() {
    let directory = TestDirectory::new("storage-genesis-at-start");
    let served_genesis = chain_blocks(&RegtestChain::new()).remove(0);
    let mut storage = NodeStorage::open(&directory.path, NetworkMagic::REGTEST).unwrap();

    load_genesis_block(&mut storage, ChainName::Regtest).unwrap();

    let genesis_hash = hash_of(&served_genesis);
    let entry = storage.index().entry(&genesis_hash).unwrap();
    assert_eq!(
        storage.read_block(&genesis_hash).unwrap(),
        served_genesis.bytes
    );
    assert_eq!(entry.transaction_count, 1);
    assert_eq!(
        genesis_block_bytes(ChainName::Regtest),
        served_genesis.bytes
    );
}

/// A storage whose index knows the genesis block, at a restart, does not write it again.
#[test]
fn neutral_the_genesis_block_is_written_once_however_often_the_storage_opens() {
    let directory = TestDirectory::new("storage-genesis-once");
    let mut storage = NodeStorage::open(&directory.path, NetworkMagic::REGTEST).unwrap();
    load_genesis_block(&mut storage, ChainName::Regtest).unwrap();
    storage.flush().unwrap();
    let usage_after_first_open = storage.current_usage_bytes();
    drop(storage);

    let mut reopened = NodeStorage::open(&directory.path, NetworkMagic::REGTEST).unwrap();
    load_genesis_block(&mut reopened, ChainName::Regtest).unwrap();

    assert_eq!(reopened.current_usage_bytes(), usage_after_first_open);
}

/// A block whose header the index lacks is indexed from its own bytes, then stored.
#[test]
fn passing_a_block_is_indexed_from_its_bytes_then_stored() {
    let directory = TestDirectory::new("storage-header-of-block");
    let blocks = chain_blocks(&RegtestChain::with_spends());
    let block = &blocks[1];
    let mut storage = NodeStorage::open(&directory.path, NetworkMagic::REGTEST).unwrap();

    storage
        .add_header_of_block(block.height, &block.bytes)
        .unwrap();
    storage
        .store_block(&hash_of(block), &block.bytes, block.transaction_count)
        .unwrap();

    let entry = storage.index().entry(&hash_of(block)).unwrap();
    assert_eq!(entry.height, block.height);
    assert_eq!(entry.header, block.header);
    assert_eq!(entry.validity, BlockValidity::Transactions);
}

/// Bytes too short for a header are refused with the height they were given at, and nothing enters
/// the index.
#[test]
fn breaking_bytes_without_a_header_are_refused_with_their_height() {
    let directory = TestDirectory::new("storage-header-of-short-block");
    let mut storage = NodeStorage::open(&directory.path, NetworkMagic::REGTEST).unwrap();
    let blocks = chain_blocks(&RegtestChain::with_spends());
    let truncated = &blocks[1].bytes[..40];

    let refused = storage.add_header_of_block(1, truncated);

    assert_eq!(refused, Err(StorageError::UnreadableHeader { height: 1 }));
    assert_eq!(storage.index().entry(&hash_of(&blocks[1])), None);
}

/// A block whose header the index holds already leaves its entry as it was: indexing a stored
/// block's header again changes nothing.
#[test]
fn neutral_a_header_indexed_again_leaves_its_entry() {
    let directory = TestDirectory::new("storage-header-of-known-block");
    let blocks = chain_blocks(&RegtestChain::with_spends());
    let block = &blocks[1];
    let mut storage = NodeStorage::open(&directory.path, NetworkMagic::REGTEST).unwrap();
    storage.add_header(block.height, block.header);
    storage
        .store_block(&hash_of(block), &block.bytes, block.transaction_count)
        .unwrap();
    let entry_before = storage.index().entry(&hash_of(block)).unwrap();

    storage
        .add_header_of_block(block.height, &block.bytes)
        .unwrap();

    assert_eq!(storage.index().entry(&hash_of(block)), Some(entry_before));
}
