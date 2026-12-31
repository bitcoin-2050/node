//! The archive's storage: a partial archive keeps the units of its classes out of pruning, within
//! its budget, on the 104 regtest blocks of the test chain cut into units of 10 blocks and spread
//! over 4 KiB files.

mod support;

use std::collections::BTreeSet;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};

use bitcoin2050::archive::ledger::ArchiveLedger;
use bitcoin2050::archive::plan::PartialArchivePlan;
use bitcoin2050::storage::block_files::BlockFilesError;
use bitcoin2050::storage::flat_files::FileKind;
use bitcoin2050::storage::undo::BlockUndo;
use bitcoin2050::storage::{NodeStorage, StorageError};
use bitcoin2050_block_files::NetworkMagic;
use bitcoin2050_consensus::Network;
use bitcoin2050_partial_archives::{ArchiveClasses, ArchiveUnit, UnitSize};
use bitcoin2050_primitives::{BlockHash, BlockHeader, ByteReader};
use bitcoin2050_utxo_store::UtxoStore;
use bitcoin2050_validation::check::{BlockPlace, HeaderCheck, check_block_at};
use bitcoin2050_validation::prepared_set::PreparedSet;
use support::{RegtestChain, TestDirectory};

/// Block files of 4 KiB: the test chain spreads over many of them.
const SMALL_BLOCK_FILE_SIZE_BYTES: u32 = 4096;
/// A target no storage meets: every file the rule allows goes.
const PRUNE_EVERYTHING_ALLOWED: u64 = 1;
/// The highest height the tests let a pruned file hold: the units 1 and 5 lie below it.
const LAST_PRUNABLE_HEIGHT: u32 = 80;
/// The tests' units: 10 blocks.
const UNIT_BLOCKS: u32 = 10;
/// A budget no test chain reaches.
const LARGE_BUDGET_BYTES: u64 = 1 << 40;
/// The heights the plan `4:1` keeps below the last prunable height.
const KEPT_BELOW_LAST_PRUNABLE: [std::ops::RangeInclusive<u32>; 2] = [10..=19, 50..=59];

fn plan(budget_bytes: u64) -> PartialArchivePlan {
    PartialArchivePlan {
        classes: ArchiveClasses::parse("4:1").unwrap(),
        unit_size: UnitSize::of_blocks(NonZeroU32::new(UNIT_BLOCKS).unwrap()),
        budget_bytes,
    }
}

fn limit_file(directory: &TestDirectory) -> PathBuf {
    directory.path.join("archive.limit")
}

fn open_storage(directory: &Path) -> NodeStorage {
    NodeStorage::open_with_file_size(
        &directory.join("blocks"),
        NetworkMagic::REGTEST,
        SMALL_BLOCK_FILE_SIZE_BYTES,
    )
    .unwrap()
}

/// The chain's blocks at `heights`, stored with their undo data in `storage`, whose index knows
/// every header, not flushed; `set` follows them.
fn store_blocks_unflushed(
    storage: &mut NodeStorage,
    set: &mut PreparedSet,
    chain: &ChainBlocks,
    heights: std::ops::RangeInclusive<u32>,
) {
    for height in heights {
        let index = usize::try_from(height).unwrap();
        let bytes = &chain.bytes[index];
        let block_hash = chain.hashes[index];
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
            storage
                .store_undo(&block_hash, &BlockUndo::from_spent_coins(&spent))
                .unwrap();
        }
    }
}

/// [`store_blocks_unflushed`], then the storage flushed.
fn store_blocks(
    storage: &mut NodeStorage,
    set: &mut PreparedSet,
    chain: &ChainBlocks,
    heights: std::ops::RangeInclusive<u32>,
) {
    store_blocks_unflushed(storage, set, chain, heights);
    storage.flush().unwrap();
}

/// The test chain's bytes and hashes, in height order.
struct ChainBlocks {
    bytes: Vec<Vec<u8>>,
    hashes: Vec<BlockHash>,
}

fn chain_blocks() -> ChainBlocks {
    let bytes = RegtestChain::with_spends().block_bytes();
    let mut hashes = Vec::new();
    for block_bytes in &bytes {
        let header = BlockHeader::decode(&mut ByteReader::new(block_bytes)).unwrap();
        hashes.push(header.block_hash());
    }
    ChainBlocks { bytes, hashes }
}

fn add_headers(storage: &mut NodeStorage, chain: &ChainBlocks) {
    for (height, block_bytes) in (0..).zip(&chain.bytes) {
        let header = BlockHeader::decode(&mut ByteReader::new(block_bytes)).unwrap();
        storage.add_header(height, header);
    }
}

/// The whole chain stored by a storage keeping the archive of `ledger`, if any.
fn stored_chain(
    directory: &TestDirectory,
    ledger: Option<ArchiveLedger>,
) -> (NodeStorage, ChainBlocks) {
    let chain = chain_blocks();
    let mut storage = open_storage(&directory.path);
    if let Some(ledger) = ledger {
        storage.keep_archive_units(ledger);
    }
    add_headers(&mut storage, &chain);
    let last_height = u32::try_from(chain.bytes.len() - 1).unwrap();
    store_blocks(
        &mut storage,
        &mut PreparedSet::new(),
        &chain,
        0..=last_height,
    );
    (storage, chain)
}

fn is_kept_below_last_prunable(height: u32) -> bool {
    KEPT_BELOW_LAST_PRUNABLE
        .iter()
        .any(|kept| kept.contains(&height))
}

/// The kept units survive a prune that takes everything else the rule allows: their blocks and undo
/// data read back; the blocks between them are gone.
#[test]
fn passing_the_kept_units_stay_through_a_prune_and_the_rest_goes() {
    let directory = TestDirectory::new("archive-kept");
    let ledger = ArchiveLedger::open(&limit_file(&directory), plan(LARGE_BUDGET_BYTES)).unwrap();
    let (mut storage, chain) = stored_chain(&directory, Some(ledger));

    let report = storage
        .prune(PRUNE_EVERYTHING_ALLOWED, LAST_PRUNABLE_HEIGHT)
        .unwrap();

    assert_ne!(report.pruned_files, Vec::<u32>::new());
    for height in 1..LAST_PRUNABLE_HEIGHT {
        let index = usize::try_from(height).unwrap();
        let block_hash = chain.hashes[index];
        if is_kept_below_last_prunable(height) {
            assert_eq!(
                storage.read_block(&block_hash).unwrap(),
                chain.bytes[index],
                "{height}"
            );
            assert!(storage.read_undo(&block_hash).is_ok(), "{height}");
        } else {
            assert_eq!(
                storage.read_block(&block_hash),
                Err(StorageError::BlockNotStored { block_hash }),
                "{height}"
            );
        }
    }
}

/// A kept block whose bytes changed on the disk is refused with the exact error: the hash of the
/// header read back is not the block's.
#[test]
fn breaking_a_corrupted_kept_block_is_refused_with_the_exact_error() {
    let directory = TestDirectory::new("archive-corrupted");
    let ledger = ArchiveLedger::open(&limit_file(&directory), plan(LARGE_BUDGET_BYTES)).unwrap();
    let (mut storage, chain) = stored_chain(&directory, Some(ledger));
    storage
        .prune(PRUNE_EVERYTHING_ALLOWED, LAST_PRUNABLE_HEIGHT)
        .unwrap();
    let corrupted_height = 15_usize;
    let block_hash = chain.hashes[corrupted_height];
    let position = storage
        .index()
        .entry(&block_hash)
        .unwrap()
        .block_position
        .unwrap();
    let flipped_offset = 4_usize;
    let path = storage.directory().join(format!(
        "{}-{:05}.dat",
        FileKind::Blocks.prefix(),
        position.file_number
    ));
    let mut file_bytes = std::fs::read(&path).unwrap();
    file_bytes[usize::try_from(position.data_offset_bytes).unwrap() + flipped_offset] ^= 0x01;
    std::fs::write(&path, file_bytes).unwrap();
    let mut changed_block = chain.bytes[corrupted_height].clone();
    changed_block[flipped_offset] ^= 0x01;
    let changed_hash = BlockHeader::decode(&mut ByteReader::new(&changed_block))
        .unwrap()
        .block_hash();

    let refused = storage.read_block(&block_hash);

    assert_eq!(
        refused,
        Err(StorageError::Files(BlockFilesError::BlockHashMismatch {
            expected: block_hash,
            found: changed_hash,
        }))
    );
}

/// A budget the kept units pass: the first unit in height order at which they pass it is dropped
/// with every later one, its files pruned, and the limit written.
#[test]
fn breaking_units_past_the_budget_are_dropped_from_the_first_over_it() {
    let directory = TestDirectory::new("archive-budget");
    let (unbounded, _) = {
        let unbounded_directory = TestDirectory::new("archive-budget-measure");
        let ledger =
            ArchiveLedger::open(&limit_file(&unbounded_directory), plan(LARGE_BUDGET_BYTES))
                .unwrap();
        let (storage, chain) = stored_chain(&unbounded_directory, Some(ledger));
        (storage.archive_unit_usage(&plan(LARGE_BUDGET_BYTES)), chain)
    };
    let first_unit_bytes = unbounded[&ArchiveUnit::new(1)];
    let ledger = ArchiveLedger::open(&limit_file(&directory), plan(first_unit_bytes)).unwrap();
    let (mut storage, chain) = stored_chain(&directory, Some(ledger.clone()));

    storage
        .prune(PRUNE_EVERYTHING_ALLOWED, LAST_PRUNABLE_HEIGHT)
        .unwrap();

    assert_eq!(ledger.limit(), Some(ArchiveUnit::new(5)));
    assert!(limit_file(&directory).exists());
    assert_eq!(
        storage.read_block(&chain.hashes[15]).unwrap(),
        chain.bytes[15]
    );
    assert_eq!(
        storage.read_block(&chain.hashes[55]),
        Err(StorageError::BlockNotStored {
            block_hash: chain.hashes[55]
        })
    );
}

/// Without an archive, pruning works as before: no file is kept, and a file holds blocks of any
/// unit.
#[test]
fn neutral_without_an_archive_pruning_keeps_nothing_more() {
    let directory = TestDirectory::new("archive-none");
    let (mut storage, chain) = stored_chain(&directory, None);

    storage
        .prune(PRUNE_EVERYTHING_ALLOWED, LAST_PRUNABLE_HEIGHT)
        .unwrap();

    for height in KEPT_BELOW_LAST_PRUNABLE.iter().flat_map(Clone::clone) {
        let block_hash = chain.hashes[usize::try_from(height).unwrap()];
        assert_eq!(
            storage.read_block(&block_hash),
            Err(StorageError::BlockNotStored { block_hash }),
            "{height}"
        );
    }
    let spans_units = storage.files().file_infos().any(|(_, info)| {
        info.block_count > 0
            && info.lowest_height / UNIT_BLOCKS != info.highest_height / UNIT_BLOCKS
    });
    assert!(spans_units, "the files are not cut at units");
}

/// A restart in the middle of keeping.
#[test]
fn inverse_a_restart_in_the_middle_of_keeping_loses_nothing() {
    let directory = TestDirectory::new("archive-restart");
    let chain = chain_blocks();
    let mut set = PreparedSet::new();
    let middle_height = 54_u32;
    let mut first = open_storage(&directory.path);
    first.keep_archive_units(
        ArchiveLedger::open(&limit_file(&directory), plan(LARGE_BUDGET_BYTES)).unwrap(),
    );
    add_headers(&mut first, &chain);
    store_blocks(&mut first, &mut set, &chain, 0..=middle_height);
    first.prune(PRUNE_EVERYTHING_ALLOWED, 40).unwrap();
    let mut set_after_kill = set.clone();
    store_blocks_unflushed(
        &mut first,
        &mut set_after_kill,
        &chain,
        middle_height + 1..=middle_height + 3,
    );
    drop(first);

    let mut reopened = open_storage(&directory.path);
    reopened.keep_archive_units(
        ArchiveLedger::open(&limit_file(&directory), plan(LARGE_BUDGET_BYTES)).unwrap(),
    );
    let last_height = u32::try_from(chain.bytes.len() - 1).unwrap();
    store_blocks(
        &mut reopened,
        &mut set,
        &chain,
        middle_height + 1..=last_height,
    );
    reopened
        .prune(PRUNE_EVERYTHING_ALLOWED, LAST_PRUNABLE_HEIGHT)
        .unwrap();

    for height in KEPT_BELOW_LAST_PRUNABLE.iter().flat_map(Clone::clone) {
        let index = usize::try_from(height).unwrap();
        assert_eq!(
            reopened.read_block(&chain.hashes[index]).unwrap(),
            chain.bytes[index],
            "{height}"
        );
    }
    assert_eq!(
        reopened.read_block(&chain.hashes[30]),
        Err(StorageError::BlockNotStored {
            block_hash: chain.hashes[30]
        })
    );
}

/// Each file of a storage keeping units holds one unit; the usage the prune target bounds and the
/// kept units' bytes add up to the whole usage.
#[test]
fn derived_each_kept_file_holds_one_unit_and_the_usages_add_up() {
    let directory = TestDirectory::new("archive-files");
    let ledger = ArchiveLedger::open(&limit_file(&directory), plan(LARGE_BUDGET_BYTES)).unwrap();
    let (mut storage, _) = stored_chain(&directory, Some(ledger.clone()));
    storage
        .prune(PRUNE_EVERYTHING_ALLOWED, LAST_PRUNABLE_HEIGHT)
        .unwrap();

    let mut units_seen = BTreeSet::new();
    for (_, info) in storage.files().file_infos() {
        if info.block_count == 0 {
            continue;
        }
        let lowest_unit = info.lowest_height / UNIT_BLOCKS;
        assert_eq!(lowest_unit, info.highest_height / UNIT_BLOCKS, "{info:?}");
        units_seen.insert(lowest_unit);
    }
    assert!(units_seen.contains(&1) && units_seen.contains(&5));
    let kept_bytes = ledger.kept_bytes();
    assert_eq!(
        storage.usage_outside_archive_bytes() + kept_bytes,
        storage.current_usage_bytes()
    );
}
