//! Compact block records made ahead of their store, off the connection path
//! (`node/src/storage/record_preparation.rs`).

mod support;

use std::num::NonZeroUsize;
use std::path::Path;
use std::time::Duration;

use bitcoin2050::follow::{FollowOptions, FollowUntil, sync_and_follow};
use bitcoin2050::storage::NodeStorage;
use bitcoin2050::storage::block_encoding::BlockEncoding;
use bitcoin2050::storage::block_files::BlockRecordOrigin;
use bitcoin2050::storage::record_preparation::RecordPreparer;
use bitcoin2050::sync::{PeerSource, Persistence, SyncRequest, SyncTarget};
use bitcoin2050_block_files::NetworkMagic;
use bitcoin2050_primitives::{BlockHash, BlockHeader, ByteReader};
use bitcoin2050_validation::ScriptVerifier;
use support::{RegtestChain, TestDirectory, serve_switching, test_options};

/// Block files of 4 KiB: the test chain spread over several files.
const SMALL_BLOCK_FILE_SIZE_BYTES: u32 = 4096;
/// The directory's key, copied so that two storages mask their bytes alike.
const KEY_FILE_NAME: &str = "obfuscation.key";
/// How long a follow test waits for its tip: far more than a loaded machine needs.
const FOLLOW_WITHIN: Duration = Duration::from_secs(120);
/// The state is written at shutdown only in the follow tests.
const NO_PERIODIC_STATE_WRITE: Duration = Duration::from_secs(3_600);
/// How long a test waits for the worker to skip a record no longer wanted: far more than a loaded
/// machine needs to compress one block.
const SETTLE_WITHIN: Duration = Duration::from_secs(60);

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

/// A storage in `directory` written with `encoding`, every header of `blocks` known.
fn opened_with_headers(
    directory: &Path,
    encoding: BlockEncoding,
    blocks: &[ChainBlock],
) -> NodeStorage {
    let mut storage = NodeStorage::open_with_encoding(
        directory,
        NetworkMagic::REGTEST,
        SMALL_BLOCK_FILE_SIZE_BYTES,
        encoding,
    )
    .unwrap();
    for block in blocks {
        storage.add_header(block.height, block.header);
    }
    storage
}

/// Two storages of `encoding` masked by the same key: blocks written alike give the same files.
fn twin_storages(
    first: &TestDirectory,
    second: &TestDirectory,
    encoding: BlockEncoding,
    blocks: &[ChainBlock],
) -> (NodeStorage, NodeStorage) {
    let first_storage = opened_with_headers(&first.path, encoding, blocks);
    std::fs::create_dir_all(&second.path).unwrap();
    std::fs::copy(
        first.path.join(KEY_FILE_NAME),
        second.path.join(KEY_FILE_NAME),
    )
    .unwrap();
    let second_storage = opened_with_headers(&second.path, encoding, blocks);
    (first_storage, second_storage)
}

/// Stores every block of `blocks`, each with a record made ahead by `preparer`; returns how each
/// record was made.
fn store_with_records_made_ahead(
    storage: &mut NodeStorage,
    preparer: &RecordPreparer,
    blocks: &[ChainBlock],
) -> Vec<Option<BlockRecordOrigin>> {
    let mut origins = Vec::new();
    for block in blocks {
        let record = preparer.prepare(&block.bytes).unwrap();
        let stored = storage
            .store_block_timed(
                &block.hash(),
                &block.bytes,
                block.transaction_count,
                Some(record),
            )
            .unwrap();
        origins.push(stored.record_origin);
    }
    origins
}

fn store_compressing_each(storage: &mut NodeStorage, blocks: &[ChainBlock]) {
    for block in blocks {
        storage
            .store_block(&block.hash(), &block.bytes, block.transaction_count)
            .unwrap();
    }
}

/// The bytes of every block file of `directory`, by name.
fn block_files_of(directory: &Path) -> Vec<(String, Vec<u8>)> {
    let mut files = Vec::new();
    for entry in std::fs::read_dir(directory).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().into_string().unwrap();
        if name.starts_with("blocks-") {
            files.push((name, std::fs::read(entry.path()).unwrap()));
        }
    }
    files.sort();
    files
}

/// Each block stored from its record made ahead reads back, after a reopen, as the block's own
/// bytes.
#[test]
fn passing_blocks_stored_from_records_made_ahead_read_back_after_a_reopen() {
    let directory = TestDirectory::new("prepared-read-back");
    let blocks = chain_blocks();
    let preparer = RecordPreparer::start().unwrap();
    let mut storage = opened_with_headers(&directory.path, BlockEncoding::Compact, &blocks);

    let origins = store_with_records_made_ahead(&mut storage, &preparer, &blocks);
    storage.flush().unwrap();
    drop(storage);

    assert!(
        origins
            .iter()
            .all(|origin| *origin == Some(BlockRecordOrigin::PreparedAhead))
    );
    let reopened = NodeStorage::open(&directory.path, NetworkMagic::REGTEST).unwrap();
    for block in &blocks {
        assert_eq!(reopened.read_block(&block.hash()).unwrap(), block.bytes);
    }
}

/// A record made from another block is never written: the block handed with it is compressed when
/// stored, and reads back as itself.
#[test]
fn breaking_a_record_made_from_another_block_is_not_written() {
    let directory = TestDirectory::new("prepared-other-block");
    let blocks = chain_blocks();
    let preparer = RecordPreparer::start().unwrap();
    let mut storage = opened_with_headers(&directory.path, BlockEncoding::Compact, &blocks);
    let (stored_block, other_block) = (&blocks[11], &blocks[10]);

    let record_of_other = preparer.prepare(&other_block.bytes).unwrap();
    let stored = storage
        .store_block_timed(
            &stored_block.hash(),
            &stored_block.bytes,
            stored_block.transaction_count,
            Some(record_of_other),
        )
        .unwrap();

    assert_eq!(
        stored.record_origin,
        Some(BlockRecordOrigin::CompressedWhenStored)
    );
    assert_eq!(
        storage.read_block(&stored_block.hash()).unwrap(),
        stored_block.bytes
    );
}

/// A directory of plain bytes writes them whatever record it is handed: its files are those written
/// without any record.
#[test]
fn neutral_a_directory_of_plain_bytes_ignores_records_made_ahead() {
    let without_records = TestDirectory::new("prepared-raw-without");
    let with_records = TestDirectory::new("prepared-raw-with");
    let blocks = chain_blocks();
    let preparer = RecordPreparer::start().unwrap();
    let (mut plain, mut handed_records) =
        twin_storages(&without_records, &with_records, BlockEncoding::Raw, &blocks);

    store_compressing_each(&mut plain, &blocks);
    let origins = store_with_records_made_ahead(&mut handed_records, &preparer, &blocks);
    plain.flush().unwrap();
    handed_records.flush().unwrap();

    assert!(
        origins
            .iter()
            .all(|origin| *origin == Some(BlockRecordOrigin::PlainBytes))
    );
    assert_eq!(
        block_files_of(&without_records.path),
        block_files_of(&with_records.path)
    );
}

/// A block stored before is not written again: its record is dropped unread, its place among the
/// worker's given back once the worker skips its job, and the file does not grow.
#[test]
fn inverse_a_block_stored_before_drops_its_record_unwritten() {
    let directory = TestDirectory::new("prepared-stored-before");
    let blocks = chain_blocks();
    let preparer = RecordPreparer::start().unwrap();
    let mut storage = opened_with_headers(&directory.path, BlockEncoding::Compact, &blocks);
    let block = &blocks[5];
    let first_position = storage
        .store_block(&block.hash(), &block.bytes, block.transaction_count)
        .unwrap();
    let files_before = block_files_of(&directory.path);

    let record = preparer.prepare(&block.bytes).unwrap();
    let stored_again = storage
        .store_block_timed(
            &block.hash(),
            &block.bytes,
            block.transaction_count,
            Some(record),
        )
        .unwrap();

    assert_eq!(stored_again.position, first_position);
    assert_eq!(stored_again.record_origin, None);
    assert_eq!(block_files_of(&directory.path), files_before);
    // The record's job may still wait in the worker's queue: its place comes back once the worker
    // skips it (the place is held by the record and its job, 4af2ff73).
    wait_until_no_record_is_held(&preparer);
}

/// Waits until `preparer` holds no record, at most [`SETTLE_WITHIN`], then checks it.
fn wait_until_no_record_is_held(preparer: &RecordPreparer) {
    let start = std::time::Instant::now();
    while preparer.held_count() != 0 && start.elapsed() < SETTLE_WITHIN {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(preparer.held_count(), 0);
}

/// Records made ahead are the bytes the storage writes itself.
#[test]
fn derived_records_made_ahead_give_the_files_the_storage_writes_itself() {
    let compressing = TestDirectory::new("prepared-compact-inline");
    let preparing = TestDirectory::new("prepared-compact-ahead");
    let blocks = chain_blocks();
    let preparer = RecordPreparer::start().unwrap();
    let (mut inline, mut ahead) =
        twin_storages(&compressing, &preparing, BlockEncoding::Compact, &blocks);

    store_compressing_each(&mut inline, &blocks);
    store_with_records_made_ahead(&mut ahead, &preparer, &blocks);
    inline.flush().unwrap();
    ahead.flush().unwrap();

    let inline_files = block_files_of(&compressing.path);
    assert!(inline_files.len() > 1);
    assert_eq!(inline_files, block_files_of(&preparing.path));
}

/// Follows a peer serving `chain`, then `extended` once asked from `chain`'s tip, until the node's
/// tip is `extended`'s, the storage written with `encoding`.
fn records_made_ahead_while_following(
    directory: &TestDirectory,
    chain: &RegtestChain,
    extended: &RegtestChain,
    encoding: BlockEncoding,
) -> usize {
    let (address, peer) = serve_switching(chain, extended);
    let request = SyncRequest {
        chain: bitcoin2050::chain::ChainName::Regtest,
        peers: PeerSource::Operator(vec![address.into()]),
        target: SyncTarget::BestChain,
    };
    let persistence = Persistence {
        blocks_root: None,
        state_file: directory.path.join("utxo-set.bin"),
        checkpoint_interval_blocks: NonZeroUsize::new(40).unwrap(),
        checkpoint_heavy_bytes: 0,
    };
    let follow = FollowOptions {
        until: FollowUntil::TipReached {
            tip: extended.tip(),
            refused_at_least: 0,
            within: FOLLOW_WITHIN,
        },
        state_write_interval: NO_PERIODIC_STATE_WRITE,
    };
    let mut options = test_options(2);
    options.block_encoding = encoding;
    let verifier = ScriptVerifier::new();
    let report = sync_and_follow(&request, &persistence, &verifier, options, follow).unwrap();
    peer.join();
    assert_eq!(report.tip, extended.tip());
    assert_eq!(report.connected_block_count, 1);
    report.block_records_prepared_ahead
}

/// The block that extends the follower's tip is stored from the record its worker made while the
/// block was validated.
#[test]
fn derived_a_block_extending_the_tip_is_stored_from_its_record_made_ahead() {
    let directory = TestDirectory::new("prepared-follow-compact");
    let chain = RegtestChain::with_spends();
    let mut extended = chain.clone();
    extended.mine_empty_blocks(1);

    let made_ahead =
        records_made_ahead_while_following(&directory, &chain, &extended, BlockEncoding::Compact);

    assert_eq!(made_ahead, 1);
}

/// A follower whose storage writes plain bytes makes no record ahead: it has no worker.
#[test]
fn neutral_a_follower_writing_plain_bytes_makes_no_record_ahead() {
    let directory = TestDirectory::new("prepared-follow-raw");
    let chain = RegtestChain::with_spends();
    let mut extended = chain.clone();
    extended.mine_empty_blocks(1);

    let made_ahead =
        records_made_ahead_while_following(&directory, &chain, &extended, BlockEncoding::Raw);

    assert_eq!(made_ahead, 0);
}
