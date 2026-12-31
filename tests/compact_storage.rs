//! The node's storage written compact, on real regtest blocks: every block and its undo data read
//! back after a reopen, and the files smaller than plain bytes.

mod support;

use std::path::Path;

use bitcoin2050::storage::block_encoding::{BlockEncoding, CompactRecordError};
use bitcoin2050::storage::block_files::{BlockFilesError, RecordPlace};
use bitcoin2050::storage::flat_files::FileKind;
use bitcoin2050::storage::undo::BlockUndo;
use bitcoin2050::storage::{NodeStorage, StorageError};
use bitcoin2050_block_codec::{RecordError, StoredBlockError};
use bitcoin2050_block_files::NetworkMagic;
use bitcoin2050_consensus::Network;
use bitcoin2050_primitives::{BlockHash, BlockHeader, ByteReader};
use bitcoin2050_utxo_store::UtxoStore;
use bitcoin2050_validation::check::{BlockPlace, HeaderCheck, check_block_at};
use bitcoin2050_validation::prepared_set::PreparedSet;
use support::{RegtestChain, TestDirectory};

/// Block files of 4 KiB: the test chain spread over several files.
const SMALL_BLOCK_FILE_SIZE_BYTES: u32 = 4096;

/// One block of the chain, as the sync hands it to the storage.
struct ChainBlock {
    height: u32,
    header: BlockHeader,
    bytes: Vec<u8>,
    transaction_count: u32,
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

/// The chain stored in `directory` with `encoding` wanted, as a sync stores it.
fn stored_chain(
    directory: &Path,
    encoding: BlockEncoding,
) -> (NodeStorage, Vec<ChainBlock>, PreparedSet) {
    let blocks = chain_blocks();
    let mut storage = NodeStorage::open_with_encoding(
        directory,
        NetworkMagic::REGTEST,
        SMALL_BLOCK_FILE_SIZE_BYTES,
        encoding,
    )
    .unwrap();
    for block in &blocks {
        storage.add_header(block.height, block.header);
    }
    let mut set = PreparedSet::new();
    for block in &blocks {
        storage
            .store_block(&hash_of(block), &block.bytes, block.transaction_count)
            .unwrap();
        if block.height == 0 {
            continue;
        }
        let undo = connect(&mut set, block);
        storage.store_undo(&hash_of(block), &undo).unwrap();
    }
    (storage, blocks, set)
}

/// The bytes of every block and undo file of `directory`.
fn record_file_bytes(directory: &Path) -> u64 {
    let mut total_bytes = 0;
    for entry in std::fs::read_dir(directory).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().into_string().unwrap();
        if name.starts_with("blocks-") || name.starts_with("undo-") {
            total_bytes += entry.metadata().unwrap().len();
        }
    }
    total_bytes
}

#[test]
fn passing_every_block_and_its_undo_data_read_back_after_a_reopen() {
    let directory = TestDirectory::new("compact-read-back");
    let (mut storage, blocks, _) = stored_chain(&directory.path, BlockEncoding::Compact);
    storage.flush().unwrap();
    drop(storage);

    let reopened = NodeStorage::open(&directory.path, NetworkMagic::REGTEST).unwrap();

    assert_eq!(reopened.files().encoding(), BlockEncoding::Compact);
    let mut set = PreparedSet::new();
    for block in &blocks {
        assert_eq!(reopened.read_block(&hash_of(block)).unwrap(), block.bytes);
        if block.height > 0 {
            let undo = connect(&mut set, block);
            assert_eq!(reopened.read_undo(&hash_of(block)).unwrap(), undo);
        }
    }
}

/// A flipped byte inside a compact block record is refused by its checksum, with the record's place.
#[test]
fn breaking_a_damaged_compact_block_is_refused_by_its_checksum() {
    let directory = TestDirectory::new("compact-damaged-block");
    let (storage, blocks, _) = stored_chain(&directory.path, BlockEncoding::Compact);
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
    flip_last_data_byte(&directory.path, &path, position.data_offset_bytes);

    let refusal = storage.read_block(&hash_of(block)).unwrap_err();

    let expected_place = RecordPlace {
        kind: FileKind::Blocks,
        file_number: position.file_number,
        data_offset_bytes: u64::from(position.data_offset_bytes),
    };
    assert!(
        matches!(
            &refusal,
            StorageError::Files(BlockFilesError::CompactRecord {
                place,
                reason: CompactRecordError::Stored(StoredBlockError::Record(
                    RecordError::ChecksumMismatch { .. }
                )),
            }) if *place == expected_place
        ),
        "{refusal:?}"
    );
}

/// Flips the last data byte of the record whose data stands at `data_offset_bytes` in `path`: a byte of
/// its checksum, past every header the decoder would refuse first.
fn flip_last_data_byte(directory: &Path, path: &Path, data_offset_bytes: u32) {
    const LENGTH_FIELD_BYTES: usize = 4;
    let mut file = std::fs::read(path).unwrap();
    let key = std::fs::read(directory.join("obfuscation.key")).unwrap();
    let data_offset = usize::try_from(data_offset_bytes).unwrap();
    let length_offset = data_offset - LENGTH_FIELD_BYTES;
    let mut length_field = [0_u8; LENGTH_FIELD_BYTES];
    for (index, byte) in length_field.iter_mut().enumerate() {
        let offset = length_offset + index;
        *byte = file[offset] ^ key[offset % key.len()];
    }
    let data_length = usize::try_from(u32::from_le_bytes(length_field)).unwrap();
    file[data_offset + data_length - 1] ^= 0x01;
    std::fs::write(path, file).unwrap();
}

/// A directory of plain bytes stays one when the node, which wants compact records, reopens it: its
/// blocks read back, and new blocks are written.
#[test]
fn neutral_a_directory_of_plain_bytes_keeps_them_when_compact_is_wanted() {
    let directory = TestDirectory::new("compact-raw-kept");
    let (mut storage, blocks, _) = stored_chain(&directory.path, BlockEncoding::Raw);
    storage.flush().unwrap();
    drop(storage);

    let reopened = NodeStorage::open_with_encoding(
        &directory.path,
        NetworkMagic::REGTEST,
        SMALL_BLOCK_FILE_SIZE_BYTES,
        BlockEncoding::Compact,
    )
    .unwrap();

    assert_eq!(reopened.files().encoding(), BlockEncoding::Raw);
    for block in &blocks {
        assert_eq!(reopened.read_block(&hash_of(block)).unwrap(), block.bytes);
    }
}

/// The tip disconnected with compact undo data read back gives the set before it.
#[test]
fn inverse_disconnecting_the_tip_with_compact_undo_data_gives_the_previous_set_back() {
    let directory = TestDirectory::new("compact-disconnect-tip");
    let (storage, blocks, mut set) = stored_chain(&directory.path, BlockEncoding::Compact);
    let tip = blocks.last().unwrap();
    let mut set_before_tip = PreparedSet::new();
    for block in blocks
        .iter()
        .skip(1)
        .take_while(|block| block.height < tip.height)
    {
        connect(&mut set_before_tip, block);
    }

    storage
        .disconnect_block(&hash_of(tip), Network::Regtest, &mut set)
        .unwrap();

    assert!(set.holds_the_same_coins_as(&set_before_tip).unwrap());
}

/// The same chain takes fewer bytes compact than as plain bytes (records and undo data together),
/// the blocks read back being the same bytes.
#[test]
fn derived_the_compact_files_are_smaller_than_plain_bytes() {
    let raw_directory = TestDirectory::new("compact-size-raw");
    let compact_directory = TestDirectory::new("compact-size-compact");
    let (mut raw, blocks, _) = stored_chain(&raw_directory.path, BlockEncoding::Raw);
    let (mut compact, _, _) = stored_chain(&compact_directory.path, BlockEncoding::Compact);
    raw.flush().unwrap();
    compact.flush().unwrap();
    let raw_records: u64 = raw
        .files()
        .file_infos()
        .map(|(_, info)| u64::from(info.size_bytes) + info.undo_size_bytes)
        .sum();
    let compact_records: u64 = compact
        .files()
        .file_infos()
        .map(|(_, info)| u64::from(info.size_bytes) + info.undo_size_bytes)
        .sum();

    assert!(
        compact_records < raw_records,
        "{compact_records} >= {raw_records}"
    );
    assert!(record_file_bytes(&compact_directory.path) <= record_file_bytes(&raw_directory.path));
    for block in &blocks {
        assert_eq!(
            compact.read_block(&hash_of(block)).unwrap(),
            raw.read_block(&hash_of(block)).unwrap()
        );
    }
}

/// The blocks 1 to 3 of a regtest chain, one coinbase each, in the files of a node that compressed even the undo data of a block
/// that spends nothing.
const BLOCKS_WRITTEN_BEFORE: [&str; 3] = [
    "479d8f1823979a131d438d7aa3244e97b43f1656f14f8f10f9281ff57d6b0551",
    "15b8ec4bc93cb1588d40fc61cb0527e2337d3d8592abf5762b159b48e1b8c712",
    "3b3d645250d731e740d0a7040e73394b454ec4a400e86601057bf0a3ff91bf56",
];

/// The next one, that this node adds to those files.
const NEXT_BLOCK_HEX: &str = include_str!("data/blocks-written-before/next-block.hex");

/// The block `block_hash` of a coinbase alone, read back from `storage` with its undo data; its header.
fn read_a_block_that_spends_nothing(storage: &NodeStorage, block_hash: &BlockHash) -> BlockHeader {
    let bytes = storage.read_block(block_hash).unwrap();
    let header = BlockHeader::decode(&mut ByteReader::new(&bytes)).unwrap();
    assert_eq!(header.block_hash(), *block_hash);
    assert_eq!(storage.read_undo(block_hash).unwrap(), BlockUndo::default());
    header
}

/// The files of a node that wrote every record compressed are read by this one, which adds to them records that are not.
#[test]
fn inverse_the_files_of_a_node_that_compressed_the_smallest_records_are_read_and_go_on() {
    let written_before =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/blocks-written-before");
    let directory = TestDirectory::new("written-before");
    for file in std::fs::read_dir(&written_before).unwrap() {
        let file = file.unwrap();
        std::fs::copy(file.path(), directory.path.join(file.file_name())).unwrap();
    }
    let mut storage = NodeStorage::open(&directory.path, NetworkMagic::REGTEST).unwrap();
    assert_eq!(storage.files().encoding(), BlockEncoding::Compact);
    let mut hashes: Vec<BlockHash> = Vec::new();
    for hash_text in BLOCKS_WRITTEN_BEFORE {
        hashes.push(hash_text.parse().unwrap());
    }

    let mut parent_hash = None;
    for block_hash in &hashes {
        let header = read_a_block_that_spends_nothing(&storage, block_hash);
        assert!(parent_hash.is_none_or(|parent| header.previous_block_hash == parent));
        parent_hash = Some(*block_hash);
    }
    let next_block: Vec<u8> = bitcoin::hex::FromHex::from_hex(NEXT_BLOCK_HEX.trim()).unwrap();
    let next_header = BlockHeader::decode(&mut ByteReader::new(&next_block)).unwrap();
    assert_eq!(Some(next_header.previous_block_hash), parent_hash);
    storage.add_header(4, next_header);
    let next_hash = next_header.block_hash();
    storage.store_block(&next_hash, &next_block, 1).unwrap();
    storage
        .store_undo(&next_hash, &BlockUndo::default())
        .unwrap();
    storage.flush().unwrap();
    drop(storage);

    let reopened = NodeStorage::open(&directory.path, NetworkMagic::REGTEST).unwrap();
    hashes.push(next_hash);
    for block_hash in &hashes {
        read_a_block_that_spends_nothing(&reopened, block_hash);
    }
}
