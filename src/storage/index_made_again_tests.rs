use std::path::PathBuf;

use bitcoin2050_primitives::{BlockHeader, TransactionEncoding};

use super::{FoundInTheFiles, IndexMadeAgain};
use crate::chain::ChainName;
use crate::storage::block_encoding::{BLOCK_ENCODING_FILE_NAME, BlockEncoding};
use crate::storage::block_index::{BlockIndexEntry, BlockValidity};
use crate::storage::undo::BlockUndo;
use crate::storage::{INDEX_LOG_FILE_NAME, NodeStorage};
use crate::test_blocks::{genesis_bytes, genesis_header, mined_block, spend_of_seed};

const BLOCK_COUNT: u8 = 6;
const FIRST_FILE: &str = "blocks-00000.dat";
/// Small files, for the blocks to be in several.
const FILE_BYTES: u32 = 1_000;
const CHAIN: ChainName = ChainName::Regtest;

/// The blocks of a chain, the first one of the network included, each with a payment of its own.
fn chain_of_blocks() -> Vec<(BlockHeader, Vec<u8>)> {
    let mut blocks = vec![(genesis_header(), genesis_bytes())];
    for number in 1..=BLOCK_COUNT {
        let (parent, _) = blocks.last().unwrap();
        let block = mined_block(parent, vec![spend_of_seed(number)]);
        blocks.push((block.header, block.encode(TransactionEncoding::WithWitness)));
    }
    blocks
}

/// A storage that holds the blocks of a chain, written in the order of `places`, each one connected.
struct Scene {
    directory: PathBuf,
    blocks: Vec<(BlockHeader, Vec<u8>)>,
}

impl Scene {
    fn new(name: &str, encoding: BlockEncoding, places: &[usize]) -> Scene {
        let directory = crate::test_folders::own_folder().join(name);
        let scene = Scene {
            directory,
            blocks: chain_of_blocks(),
        };
        let mut storage = scene.open(encoding);
        for (height, (header, _)) in (0..).zip(&scene.blocks) {
            storage.add_header(height, *header);
        }
        for place in places {
            scene.store(&mut storage, *place);
        }
        storage.flush().unwrap();
        scene
    }

    fn in_order(name: &str, encoding: BlockEncoding) -> Scene {
        let places: Vec<usize> = (0..=usize::from(BLOCK_COUNT)).collect();
        Scene::new(name, encoding, &places)
    }

    fn open(&self, encoding: BlockEncoding) -> NodeStorage {
        let magic = CHAIN.block_file_magic();
        NodeStorage::open_with_encoding(&self.directory, magic, FILE_BYTES, encoding).unwrap()
    }

    fn store(&self, storage: &mut NodeStorage, place: usize) {
        let (header, block_bytes) = &self.blocks[place];
        let block_hash = header.block_hash();
        storage.store_block(&block_hash, block_bytes, 1).unwrap();
        storage
            .store_undo(&block_hash, &BlockUndo::default())
            .unwrap();
    }

    fn make_again(&self) -> FoundInTheFiles {
        let made_again = IndexMadeAgain::from_the_files_of(&self.directory, CHAIN).unwrap();
        made_again
            .take_the_place_of_the_old_one(&self.directory)
            .unwrap()
    }

    fn entries(&self, encoding: BlockEncoding) -> Vec<BlockIndexEntry> {
        self.open(encoding).index().entries().collect()
    }

    fn path_of(&self, file_name: &str) -> PathBuf {
        self.directory.join(file_name)
    }
}

impl Drop for Scene {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.directory).ok();
    }
}

fn as_found_again(mut entry: BlockIndexEntry) -> BlockIndexEntry {
    entry.validity = BlockValidity::Transactions;
    entry.undo_position = None;
    entry
}

#[test]
fn passing_the_new_index_says_where_each_block_is() {
    for encoding in [BlockEncoding::Raw, BlockEncoding::Compact] {
        let scene = Scene::in_order("same", encoding);
        let before = scene.entries(encoding);

        let found = scene.make_again();

        assert_eq!(found.block_count, usize::from(BLOCK_COUNT) + 1);
        let expected: Vec<_> = before.into_iter().map(as_found_again).collect();
        assert_eq!(scene.entries(encoding), expected);
        let storage = scene.open(encoding);
        for (header, block_bytes) in &scene.blocks {
            let read = storage.read_block(&header.block_hash()).unwrap();
            assert_eq!(&read, block_bytes);
        }
    }
}

/// Peers give the blocks in any order.
#[test]
fn neutral_the_order_of_the_blocks_in_the_files_changes_nothing() {
    let scene = Scene::new("order", BlockEncoding::Raw, &[0, 5, 2, 6, 1, 4, 3]);
    std::fs::remove_file(scene.path_of(INDEX_LOG_FILE_NAME)).unwrap();

    scene.make_again();

    let entries = scene.entries(BlockEncoding::Raw);
    let found: Vec<_> = entries
        .iter()
        .map(|entry| (entry.height, entry.header))
        .collect();
    let headers = scene.blocks.iter().map(|(header, _)| *header);
    let expected: Vec<_> = (0..).zip(headers).collect();
    assert_eq!(found, expected);
}

/// The length of a record is wrong, and goes over those that follow it: they are found all the same. A block whose header is damaged is not, and
/// those above it wait for it.
#[test]
fn breaking_a_damaged_record_hides_no_other() {
    let scene = Scene::in_order("damaged", BlockEncoding::Raw);
    let path = scene.path_of(FIRST_FILE);
    let whole = std::fs::read(&path).unwrap();
    std::fs::remove_file(scene.path_of(INDEX_LOG_FILE_NAME)).unwrap();

    // After the magic, the lowest byte of the length of the first record: 64 bytes more.
    let mut too_long = whole.clone();
    too_long[4] ^= 0x40;
    std::fs::write(&path, &too_long).unwrap();
    assert_eq!(scene.make_again().block_count, usize::from(BLOCK_COUNT) + 1);

    std::fs::remove_file(scene.path_of(INDEX_LOG_FILE_NAME)).unwrap();
    // The highest byte of the target, in the header of the second block: easier than the network allows.
    let mut another_header = whole.clone();
    let second_record = 8 + genesis_bytes().len();
    another_header[second_record + 8 + 75] ^= 1;
    std::fs::write(&path, &another_header).unwrap();
    let found = scene.make_again();
    assert_eq!(found.block_count, 1);
    assert_eq!(found.blocks_without_a_parent, usize::from(BLOCK_COUNT) - 1);
}

/// The next block goes after the others, and nothing is written over.
#[test]
fn inverse_the_storage_goes_on_after_the_blocks_found() {
    let places: Vec<usize> = (0..usize::from(BLOCK_COUNT)).collect();
    let scene = Scene::new("goes-on", BlockEncoding::Raw, &places);
    scene.make_again();
    let mut going_on = scene.open(BlockEncoding::Raw);

    scene.store(&mut going_on, usize::from(BLOCK_COUNT));
    going_on.flush().unwrap();

    drop(going_on);
    let storage = scene.open(BlockEncoding::Raw);
    for (header, block_bytes) in &scene.blocks {
        let read = storage.read_block(&header.block_hash()).unwrap();
        assert_eq!(&read, block_bytes);
    }
}

/// Without the file that says how they are written, the blocks tell it.
#[test]
fn derived_the_blocks_tell_how_they_are_written() {
    for encoding in [BlockEncoding::Raw, BlockEncoding::Compact] {
        let scene = Scene::in_order("encoding", encoding);
        let encoding_file = scene.path_of(BLOCK_ENCODING_FILE_NAME);
        let told = std::fs::read(&encoding_file).unwrap();
        std::fs::remove_file(&encoding_file).unwrap();
        std::fs::remove_file(scene.path_of(INDEX_LOG_FILE_NAME)).unwrap();

        scene.make_again();

        assert_eq!(std::fs::read(&encoding_file).unwrap(), told);
    }
}

/// The blocks above a damaged one wait for the headers before them, through a new start, and are then where they were.
#[test]
fn derived_the_blocks_that_nothing_leads_to_wait_for_their_headers() {
    let scene = Scene::in_order("waiting", BlockEncoding::Raw);
    let before = scene.entries(BlockEncoding::Raw);
    let path = scene.path_of(FIRST_FILE);
    let mut damaged = std::fs::read(&path).unwrap();
    let second_record = 8 + genesis_bytes().len();
    damaged[second_record + 8 + 75] ^= 1;
    std::fs::write(&path, &damaged).unwrap();
    std::fs::remove_file(scene.path_of(INDEX_LOG_FILE_NAME)).unwrap();
    scene.make_again();
    let mut storage = scene.open(BlockEncoding::Raw);
    assert_eq!(storage.index().len(), 1);

    for (height, (header, _)) in (0..).zip(&scene.blocks) {
        storage.add_header(height, *header);
    }
    storage.place_found_blocks().unwrap();
    storage.flush().unwrap();

    drop(storage);
    let mut expected: Vec<_> = before.into_iter().map(as_found_again).collect();
    // The damaged one.
    expected[1].validity = BlockValidity::Header;
    expected[1].transaction_count = 0;
    expected[1].block_position = None;
    assert_eq!(scene.entries(BlockEncoding::Raw), expected);
    assert!(!scene.path_of("blocks-found.log").exists());
}
