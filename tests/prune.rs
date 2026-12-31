//! Pruning: the oldest block and undo files deleted past a target.

mod support;

use bitcoin2050::arguments::PruneTarget;
use bitcoin2050::storage::every_block::{
    keeps_every_block, last_target_mebibytes, remember_what_was_asked, was_kept_whole,
};
use bitcoin2050::storage::flat_files::FileKind;
use bitcoin2050::storage::prune::{MIN_BLOCKS_TO_KEEP, last_prunable_height};
use bitcoin2050::storage::undo::BlockUndo;
use bitcoin2050::storage::{NodeStorage, StorageError};
use bitcoin2050_block_files::NetworkMagic;
use bitcoin2050_consensus::Network;
use bitcoin2050_primitives::{BlockHash, ByteReader};
use bitcoin2050_utxo_store::UtxoStore;
use bitcoin2050_validation::check::{BlockPlace, HeaderCheck, check_block_at};
use bitcoin2050_validation::prepared_set::PreparedSet;
use support::{RegtestChain, TestDirectory};

/// Block files of 4 KiB: the test chain spreads over many of them.
const SMALL_BLOCK_FILE_SIZE_BYTES: u32 = 4096;
/// A target no storage meets: every file the rule allows goes.
const PRUNE_EVERYTHING_ALLOWED: u64 = 1;
/// The highest height the tests let a pruned file hold.
const LAST_PRUNABLE_HEIGHT: u32 = 50;

/// The chain's blocks stored with their undo data, flushed, and their hashes in height order.
fn stored_chain(directory: &std::path::Path) -> (NodeStorage, Vec<BlockHash>, Vec<Vec<u8>>) {
    let chain = RegtestChain::with_spends();
    let mut storage = NodeStorage::open_with_file_size(
        directory,
        NetworkMagic::REGTEST,
        SMALL_BLOCK_FILE_SIZE_BYTES,
    )
    .unwrap();
    let mut set = PreparedSet::new();
    let mut hashes = Vec::new();
    let all_bytes = chain.block_bytes();
    for (height, bytes) in (0..).zip(&all_bytes) {
        let header =
            bitcoin2050_primitives::BlockHeader::decode(&mut ByteReader::new(bytes)).unwrap();
        storage.add_header(height, header);
        hashes.push(header.block_hash());
    }
    for (height, bytes) in (0..).zip(&all_bytes) {
        let block_hash = hashes[usize::try_from(height).unwrap()];
        let place = BlockPlace {
            network: Network::Regtest,
            height,
            header_check: HeaderCheck::AlreadyValidated,
        };
        let checked = check_block_at(place, bytes, None).unwrap();
        let transaction_count = u32::try_from(checked.block().transactions.len()).unwrap();
        storage
            .store_block(&block_hash, bytes, transaction_count)
            .unwrap();
        if height > 0 {
            let spent = set.apply_block(checked.changes()).unwrap();
            let undo = BlockUndo::from_spent_coins(&spent);
            storage.store_undo(&block_hash, &undo).unwrap();
        }
    }
    storage.flush().unwrap();
    (storage, hashes, all_bytes)
}

fn file_exists(storage: &NodeStorage, kind: FileKind, file_number: u32) -> bool {
    storage
        .directory()
        .join(format!("{}-{file_number:05}.dat", kind.prefix()))
        .exists()
}

#[test]
fn passing_the_oldest_files_go_and_their_blocks_are_no_longer_held() {
    let directory = TestDirectory::new("prune-oldest");
    let (mut storage, hashes, _) = stored_chain(&directory.path);

    let report = storage
        .prune(PRUNE_EVERYTHING_ALLOWED, LAST_PRUNABLE_HEIGHT)
        .unwrap();

    assert_ne!(report.pruned_files, Vec::<u32>::new());
    for file_number in &report.pruned_files {
        assert!(!file_exists(&storage, FileKind::Blocks, *file_number));
        assert!(!file_exists(&storage, FileKind::Undo, *file_number));
    }
    assert!(report.highest_pruned_height.unwrap() <= LAST_PRUNABLE_HEIGHT);
    assert_eq!(
        storage.read_block(&hashes[1]),
        Err(StorageError::BlockNotStored {
            block_hash: hashes[1]
        })
    );
}

/// A file holding a block above the last prunable height stays, whatever the target: the recent
/// blocks are always kept.
#[test]
fn breaking_no_file_holding_a_recent_block_is_pruned() {
    let directory = TestDirectory::new("prune-recent-kept");
    let (mut storage, hashes, all_bytes) = stored_chain(&directory.path);

    storage
        .prune(PRUNE_EVERYTHING_ALLOWED, LAST_PRUNABLE_HEIGHT)
        .unwrap();

    for (height, bytes) in (0..).zip(&all_bytes).skip(51) {
        let block_hash = hashes[usize::try_from(height).unwrap()];
        assert_eq!(storage.read_block(&block_hash).unwrap(), *bytes, "{height}");
        assert!(storage.read_undo(&block_hash).is_ok(), "{height}");
    }
}

/// Below its target, with the buffer of one chunk of each file (17 MiB) under it, the storage
/// prunes nothing.
#[test]
fn neutral_a_storage_under_its_target_keeps_every_file() {
    let directory = TestDirectory::new("prune-under-target");
    let (mut storage, hashes, all_bytes) = stored_chain(&directory.path);
    let usage_bytes = storage.current_usage_bytes();

    let above_usage_and_buffer = usage_bytes + 32 * 1024 * 1024;

    let report = storage
        .prune(above_usage_and_buffer, LAST_PRUNABLE_HEIGHT)
        .unwrap();

    assert_eq!(report.pruned_files, Vec::<u32>::new());
    assert_eq!(storage.current_usage_bytes(), usage_bytes);
    assert_eq!(storage.read_block(&hashes[1]).unwrap(), all_bytes[1]);
}

/// The blocks to come need room too: what they will take goes now, and the storage does not prune again for each of them.
#[test]
fn passing_a_pruning_leaves_room_for_the_blocks_to_come() {
    const BLOCKS_TO_COME: u32 = 40;
    /// A chunk of each kind of file, which a pruning always leaves free.
    const ROOM_FOR_CHUNKS_BYTES: u64 = 17 * 1024 * 1024;
    let directory = TestDirectory::new("prune-ahead");
    let (mut storage, hashes, _all_bytes) = stored_chain(&directory.path);
    let target_bytes = storage.current_usage_bytes() + ROOM_FOR_CHUNKS_BYTES + 1;
    let nothing_to_come = storage.prune(target_bytes, LAST_PRUNABLE_HEIGHT).unwrap();
    assert_eq!(nothing_to_come.pruned_files, Vec::<u32>::new());

    let report = storage
        .prune_before(target_bytes, LAST_PRUNABLE_HEIGHT, BLOCKS_TO_COME)
        .unwrap();

    let block_count = u64::try_from(hashes.len()).unwrap();
    let mean_bytes = (report.pruned_bytes + report.usage_after_bytes) / block_count;
    let bytes_to_come = u64::from(BLOCKS_TO_COME) * mean_bytes;
    let is_near = |bytes: u64| bytes.abs_diff(bytes_to_come) <= bytes_to_come / 2;
    assert!(
        is_near(report.pruned_bytes),
        "{report:?}, {bytes_to_come} to come"
    );
    assert!(report.highest_pruned_height.unwrap() <= LAST_PRUNABLE_HEIGHT);
}

/// The pruning is in the index on the disk: reopened, the storage still lacks the pruned blocks and
/// holds the others.
#[test]
fn inverse_a_reopened_storage_remembers_what_was_pruned() {
    let directory = TestDirectory::new("prune-reopen");
    let (mut storage, hashes, all_bytes) = stored_chain(&directory.path);
    let report = storage
        .prune(PRUNE_EVERYTHING_ALLOWED, LAST_PRUNABLE_HEIGHT)
        .unwrap();
    drop(storage);

    let reopened = NodeStorage::open_with_file_size(
        &directory.path,
        NetworkMagic::REGTEST,
        SMALL_BLOCK_FILE_SIZE_BYTES,
    )
    .unwrap();

    assert!(
        reopened
            .index()
            .entry(&hashes[1])
            .unwrap()
            .block_position
            .is_none()
    );
    let tip = all_bytes.len() - 1;
    assert_eq!(reopened.read_block(&hashes[tip]).unwrap(), all_bytes[tip]);
    for file_number in &report.pruned_files {
        assert_eq!(
            reopened.files().file_info(*file_number).unwrap().size_bytes,
            0
        );
    }
}

/// The usage falls by what the pruned files held; the last prunable height keeps the 288 blocks.
/// The node was killed between the write of its index and the removal of the files.
#[test]
fn breaking_a_pruned_file_left_by_a_kill_goes_at_the_next_opening() {
    let directory = TestDirectory::new("prune-left-behind");
    let (mut storage, _, _) = stored_chain(&directory.path);
    let report = storage
        .prune(PRUNE_EVERYTHING_ALLOWED, LAST_PRUNABLE_HEIGHT)
        .unwrap();
    let pruned = report.pruned_files[0];
    let first_kept = report.pruned_files.last().unwrap() + 1;
    drop(storage);
    for name in [
        format!("blocks-{pruned:05}.dat"),
        format!("undo-{pruned:05}.dat"),
    ] {
        std::fs::write(directory.path.join(name), [0; 4096]).unwrap();
    }

    let reopened = NodeStorage::open_with_file_size(
        &directory.path,
        NetworkMagic::REGTEST,
        SMALL_BLOCK_FILE_SIZE_BYTES,
    )
    .unwrap();

    for kind in [FileKind::Blocks, FileKind::Undo] {
        assert!(!file_exists(&reopened, kind, pruned));
        assert!(file_exists(&reopened, kind, first_kept));
    }
}

/// A backup copies a block file while the pruning takes it: the node goes on, and the file goes later.
#[cfg(windows)]
#[test]
fn breaking_a_pruned_file_that_a_backup_is_copying_goes_at_the_next_pruning() {
    use std::os::windows::fs::OpenOptionsExt;

    /// `FILE_SHARE_READ`: the others may read it, and nothing else.
    const SHARED_FOR_READING: u32 = 1;
    let directory = TestDirectory::new("prune-copied");
    let (mut storage, _, _) = stored_chain(&directory.path);
    let copy = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(SHARED_FOR_READING)
        .open(storage.directory().join(FileKind::Blocks.file_name(0)))
        .unwrap();

    let report = storage
        .prune(PRUNE_EVERYTHING_ALLOWED, LAST_PRUNABLE_HEIGHT)
        .unwrap();
    assert!(report.pruned_files.contains(&0) && report.pruned_files.contains(&1));
    assert!(file_exists(&storage, FileKind::Blocks, 0));
    assert!(!file_exists(&storage, FileKind::Blocks, 1));
    drop(copy);
    storage
        .prune(PRUNE_EVERYTHING_ALLOWED, LAST_PRUNABLE_HEIGHT)
        .unwrap();

    assert!(!file_exists(&storage, FileKind::Blocks, 0));
}

#[test]
fn derived_the_usage_falls_by_the_bytes_pruned_and_288_blocks_stay() {
    let directory = TestDirectory::new("prune-usage");
    let (mut storage, _, _) = stored_chain(&directory.path);
    let usage_before = storage.current_usage_bytes();

    let report = storage
        .prune(PRUNE_EVERYTHING_ALLOWED, LAST_PRUNABLE_HEIGHT)
        .unwrap();

    assert_eq!(
        storage.current_usage_bytes(),
        usage_before - report.pruned_bytes
    );
    assert_eq!(MIN_BLOCKS_TO_KEEP, 288);
    assert_eq!(last_prunable_height(287), None);
    assert_eq!(last_prunable_height(288), Some(0));
    assert_eq!(last_prunable_height(980_470), Some(980_182));
}

/// Manual pruning: every file whose blocks all lie at or below the height goes, whatever the usage.
#[test]
fn passing_manual_pruning_removes_every_file_at_or_below_the_height() {
    let directory = TestDirectory::new("prune-manual");
    let (mut storage, hashes, _) = stored_chain(&directory.path);

    let report = storage.prune_up_to(LAST_PRUNABLE_HEIGHT).unwrap();

    assert_ne!(report.pruned_files, Vec::<u32>::new());
    assert!(report.highest_pruned_height.unwrap() <= LAST_PRUNABLE_HEIGHT);
    for file_number in &report.pruned_files {
        assert!(!file_exists(&storage, FileKind::Blocks, *file_number));
    }
    assert_eq!(
        storage.read_block(&hashes[1]),
        Err(StorageError::BlockNotStored {
            block_hash: hashes[1]
        })
    );
}

/// A file holding a block above the height asked stays, with all its blocks.
#[test]
fn breaking_manual_pruning_keeps_a_file_reaching_above_the_height() {
    let directory = TestDirectory::new("prune-manual-kept");
    let (mut storage, hashes, all_bytes) = stored_chain(&directory.path);

    let report = storage.prune_up_to(LAST_PRUNABLE_HEIGHT).unwrap();

    let highest_pruned_height = report.highest_pruned_height.unwrap();
    for (height, bytes) in (0..).zip(&all_bytes).skip(51) {
        let block_hash = hashes[usize::try_from(height).unwrap()];
        assert!(height > highest_pruned_height);
        assert_eq!(storage.read_block(&block_hash).unwrap(), *bytes, "{height}");
    }
}

/// Below the highest height of the first file, manual pruning prunes nothing.
#[test]
fn neutral_manual_pruning_below_the_first_file_keeps_every_block() {
    let directory = TestDirectory::new("prune-manual-nothing");
    let (mut storage, hashes, all_bytes) = stored_chain(&directory.path);
    let usage_before = storage.current_usage_bytes();

    let report = storage.prune_up_to(0).unwrap();

    assert_eq!(report.pruned_files, Vec::<u32>::new());
    assert_eq!(storage.current_usage_bytes(), usage_before);
    for (height, bytes) in (0..).zip(&all_bytes) {
        let block_hash = hashes[usize::try_from(height).unwrap()];
        assert_eq!(storage.read_block(&block_hash).unwrap(), *bytes, "{height}");
    }
}

/// Pruning again at the same height prunes nothing more, and the storage reopened remembers the
/// blocks gone.
#[test]
fn inverse_manual_pruning_twice_prunes_once_and_survives_a_reopening() {
    let directory = TestDirectory::new("prune-manual-twice");
    let (mut storage, hashes, _) = stored_chain(&directory.path);

    let first = storage.prune_up_to(LAST_PRUNABLE_HEIGHT).unwrap();
    let second = storage.prune_up_to(LAST_PRUNABLE_HEIGHT).unwrap();
    drop(storage);
    let reopened = NodeStorage::open_with_file_size(
        &directory.path,
        NetworkMagic::REGTEST,
        SMALL_BLOCK_FILE_SIZE_BYTES,
    )
    .unwrap();

    assert_ne!(first.pruned_files, Vec::<u32>::new());
    assert_eq!(second.pruned_files, Vec::<u32>::new());
    assert_eq!(
        reopened.index().entry(&hashes[1]).unwrap().block_position,
        None
    );
}

/// The usage falls by exactly the bytes manual pruning reports.
#[test]
fn derived_manual_pruning_lowers_the_usage_by_the_bytes_it_reports() {
    let directory = TestDirectory::new("prune-manual-usage");
    let (mut storage, _, _) = stored_chain(&directory.path);
    let usage_before = storage.current_usage_bytes();

    let report = storage.prune_up_to(LAST_PRUNABLE_HEIGHT).unwrap();

    assert_eq!(
        storage.current_usage_bytes(),
        usage_before - report.pruned_bytes
    );
}

/// Files that take more than pruning leaves, and every block in them: nobody but its owner made it so, and nothing is deleted.
#[test]
fn passing_a_storage_larger_than_pruning_leaves_was_kept_whole() {
    let directory = TestDirectory::new("prune-kept-whole");
    let (storage, ..) = stored_chain(&directory.path);
    let usage_bytes = storage.current_usage_bytes();
    drop(storage);

    let is_whole = |most_bytes| was_kept_whole(&directory.path, NetworkMagic::REGTEST, most_bytes);

    assert!(is_whole(usage_bytes - 1));
    assert!(!is_whole(usage_bytes));
}

/// A target larger than the default one leaves as much: the blocks that it deleted tell it.
#[test]
fn breaking_a_large_storage_that_pruned_was_not_kept_whole() {
    let directory = TestDirectory::new("prune-large-pruned");
    let (mut storage, ..) = stored_chain(&directory.path);
    storage
        .prune(PRUNE_EVERYTHING_ALLOWED, LAST_PRUNABLE_HEIGHT)
        .unwrap();
    let less_than_is_left = storage.current_usage_bytes() - 1;
    drop(storage);

    let is_whole = was_kept_whole(&directory.path, NetworkMagic::REGTEST, less_than_is_left);

    assert!(!is_whole);
}

/// Nothing is deleted on a guess.
#[test]
fn breaking_a_large_storage_that_does_not_open_is_taken_for_whole() {
    let directory = TestDirectory::new("prune-large-unreadable");
    let (storage, ..) = stored_chain(&directory.path);
    let less_than_it_takes = storage.current_usage_bytes() - 1;
    drop(storage);
    let index = directory.path.join("block-index.log");
    let mut bytes = std::fs::read(&index).unwrap();
    bytes[0] ^= 1;
    std::fs::write(&index, bytes).unwrap();

    let is_whole = was_kept_whole(&directory.path, NetworkMagic::REGTEST, less_than_it_takes);

    assert!(is_whole);
}

/// What a directory whose blocks are all there, more than pruning leaves, says at a start where nobody gives `-prune`.
struct WholeChain {
    directory: TestDirectory,
    /// Less than its files take.
    most_bytes_when_pruned: u64,
}

impl WholeChain {
    fn stored(name: &str) -> WholeChain {
        let directory = TestDirectory::new(name);
        let (storage, ..) = stored_chain(&directory.path);
        let most_bytes_when_pruned = storage.current_usage_bytes() - 1;
        drop(storage);
        WholeChain {
            directory,
            most_bytes_when_pruned,
        }
    }

    /// The node is started once with `-prune=<mebibytes>`, zero being every block.
    fn asked(&self, mebibytes: u64) -> &WholeChain {
        let prune = PruneTarget::new(mebibytes).ok();
        remember_what_was_asked(&self.directory.path, prune).unwrap();
        self
    }

    /// Whether the node keeps every block when nobody says anything.
    fn stays_whole(&self) -> bool {
        let directory = &self.directory.path;
        let was_whole = was_kept_whole(
            directory,
            NetworkMagic::REGTEST,
            self.most_bytes_when_pruned,
        );
        keeps_every_block(directory) || was_whole
    }
}

/// Its chain is not as long as what it may keep: that nothing was deleted yet is not a wish to keep everything.
#[test]
fn breaking_a_target_not_reached_yet_is_not_taken_for_every_block() {
    let chain = WholeChain::stored("prune-target-not-reached");

    chain.asked(50_000);

    assert!(!chain.stays_whole());
    assert_eq!(last_target_mebibytes(&chain.directory.path), Some(50_000));
}

#[test]
fn passing_whoever_asked_for_every_block_keeps_them_when_nobody_says_it_again() {
    let chain = WholeChain::stored("prune-every-block-asked");

    chain.asked(50_000).asked(0);

    assert!(chain.stays_whole());
    assert_eq!(last_target_mebibytes(&chain.directory.path), None);
}

/// Nobody can tell what it was asked, and what is deleted does not come back.
#[test]
fn neutral_a_directory_where_nothing_was_ever_written_stays_whole() {
    let chain = WholeChain::stored("prune-nothing-written");

    assert_eq!(last_target_mebibytes(&chain.directory.path), None);
    assert!(chain.stays_whole());
}

#[test]
fn inverse_a_target_smaller_than_what_is_kept_ends_it() {
    let chain = WholeChain::stored("prune-smaller-target");

    chain.asked(0).asked(600);

    assert!(!chain.stays_whole());
    assert_eq!(last_target_mebibytes(&chain.directory.path), Some(600));
}

/// By hand, blocks go one order at a time: a start without the option is not such an order.
#[test]
fn derived_pruning_by_hand_alone_is_no_target() {
    let chain = WholeChain::stored("prune-by-hand");
    chain.asked(50_000);

    remember_what_was_asked(&chain.directory.path, Some(PruneTarget::manual())).unwrap();

    assert!(chain.stays_whole());
    assert_eq!(last_target_mebibytes(&chain.directory.path), None);
}
