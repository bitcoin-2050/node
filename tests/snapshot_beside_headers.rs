//! A snapshot of a first start loading on its own thread while the session connects and syncs its
//! headers.

mod support;

use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};

use bitcoin2050::background_validation::{
    ChainstatesStart, HistoryBlocksOnValidation, StartingChainstates, open_chainstates_keeping,
    open_chainstates_overlapping,
};
use bitcoin2050::chain::ChainName;
use bitcoin2050::paged_state::PagedUtxoState;
use bitcoin2050::pending_state::PendingStateLoad;
use bitcoin2050::state::{Checkpoint, UtxoState};
use bitcoin2050::sync::Persistence;
use bitcoin2050_primitives::{BlockHash, Hash256};
use bitcoin2050_snapshot::{Network, SnapshotAnchor, UtxoSetHash};
use support::TestDirectory;

/// The height of the regtest snapshot loaded.
const SNAPSHOT_HEIGHT: u32 = 114;
/// The height of the other regtest snapshot, whose set's hash makes a wrong anchor.
const OTHER_SNAPSHOT_HEIGHT: u32 = 119;

/// The snapshots of a small regtest chain.
fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/snapshots")
}

/// The base block hash and `txoutset_hash` for its snapshot at `height`.
fn known_answer(height: u32) -> (BlockHash, UtxoSetHash) {
    let text = std::fs::read_to_string(fixtures().join(format!("regtest-{height}.json"))).unwrap();
    let answer: serde_json::Value = serde_json::from_str(&text).unwrap();
    let base_hex = answer["base_hash"].as_str().unwrap();
    let mut base_bytes = [0_u8; 32];
    for (byte, pair) in base_bytes
        .iter_mut()
        .zip(base_hex.as_bytes().chunks(2).rev())
    {
        *byte = u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap();
    }
    let hash = UtxoSetHash::from_display_hex(answer["txoutset_hash"].as_str().unwrap()).unwrap();
    (BlockHash::from_hash(Hash256::from_bytes(base_bytes)), hash)
}

fn anchor() -> SnapshotAnchor {
    let (base_hash, hash) = known_answer(SNAPSHOT_HEIGHT);
    SnapshotAnchor::from_trusted_values(Network::Regtest, SNAPSHOT_HEIGHT, base_hash, hash)
}

/// The anchor of the snapshot's base block with the other set's hash: a file that is not the
/// anchored set.
fn wrong_anchor() -> SnapshotAnchor {
    let (base_hash, _) = known_answer(SNAPSHOT_HEIGHT);
    let (_, other_hash) = known_answer(OTHER_SNAPSHOT_HEIGHT);
    SnapshotAnchor::from_trusted_values(Network::Regtest, SNAPSHOT_HEIGHT, base_hash, other_hash)
}

fn persistence_in(directory: &TestDirectory) -> Persistence {
    Persistence {
        blocks_root: None,
        state_file: directory.path.join("utxo-set.bin"),
        checkpoint_interval_blocks: NonZeroUsize::new(100).unwrap(),
        checkpoint_heavy_bytes: 0,
    }
}

fn snapshot() -> PathBuf {
    fixtures().join(format!("regtest-{SNAPSHOT_HEIGHT}.dat"))
}

fn start_of<'start>(
    persistence: &'start Persistence,
    snapshot: Option<&'start Path>,
    anchor: &'start SnapshotAnchor,
) -> ChainstatesStart<'start> {
    ChainstatesStart {
        persistence,
        chain: ChainName::Regtest,
        snapshot,
        regtest_anchor: Some(anchor),
        is_reindex: false,
    }
}

/// The chainstates and the load the overlapping start gives.
fn overlapping(start: &ChainstatesStart<'_>) -> (StartingChainstates, Option<PendingStateLoad>) {
    open_chainstates_overlapping::<PagedUtxoState>(start, HistoryBlocksOnValidation::Removed)
        .unwrap()
}

/// The base block and the height the background resumes from, of an unvalidated snapshot's
/// chainstates.
fn target_of(starting: &StartingChainstates) -> Option<(BlockHash, u32, u32)> {
    match starting {
        StartingChainstates::Single => None,
        StartingChainstates::UnvalidatedSnapshot {
            target,
            resumed_height,
            ..
        } => Some((target.base.block_hash, target.base.height, *resumed_height)),
    }
}

#[test]
fn passing_the_snapshot_loads_beside_and_the_state_stands_at_its_base() {
    let directory = TestDirectory::new("snapshot-beside-passing");
    let persistence = persistence_in(&directory);
    let anchor = anchor();
    let snapshot = snapshot();

    let (starting, pending) = overlapping(&start_of(&persistence, Some(&snapshot), &anchor));
    let pending = pending.unwrap();
    let loaded = pending.wait();

    assert_eq!(loaded, Ok(()));
    assert_eq!(
        target_of(&starting),
        Some((anchor.base_block_hash(), SNAPSHOT_HEIGHT, 0))
    );
    let handed_over = pending.take_loaded_state().unwrap();
    let checkpoint = handed_over
        .downcast::<Checkpoint<PagedUtxoState>>()
        .unwrap();
    assert_eq!(checkpoint.tip, pending.base());
}

/// A file that is not the anchored set fails on the load's thread, with the message the load before
/// the sync gives, and nothing is left written.
#[test]
fn breaking_a_snapshot_of_another_set_fails_with_the_start_message() {
    let beside_directory = TestDirectory::new("snapshot-beside-breaking");
    let before_directory = TestDirectory::new("snapshot-before-breaking");
    let beside = persistence_in(&beside_directory);
    let before = persistence_in(&before_directory);
    let wrong = wrong_anchor();
    let snapshot = snapshot();

    let (_, pending) = overlapping(&start_of(&beside, Some(&snapshot), &wrong));
    let failed = pending.unwrap().wait();
    let refused = open_chainstates_keeping::<PagedUtxoState>(
        &start_of(&before, Some(&snapshot), &wrong),
        HistoryBlocksOnValidation::Removed,
    );

    let expected_message = refused.unwrap_err().to_string();
    assert_eq!(failed, Err(expected_message));
    assert!(!beside.chainstate_directory().exists());
}

/// Without a snapshot nothing loads: the chainstates are those of the start before.
#[test]
fn neutral_without_a_snapshot_nothing_loads() {
    let directory = TestDirectory::new("snapshot-beside-neutral");
    let persistence = persistence_in(&directory);
    let anchor = anchor();

    let (starting, pending) = overlapping(&start_of(&persistence, None, &anchor));

    assert!(pending.is_none());
    assert_eq!(starting, StartingChainstates::Single);
}

/// The start after the load finds the state on disk: nothing loads again, and the chainstates are
/// the same.
#[test]
fn inverse_the_next_start_finds_the_state_and_loads_nothing() {
    let directory = TestDirectory::new("snapshot-beside-inverse");
    let persistence = persistence_in(&directory);
    let anchor = anchor();
    let snapshot = snapshot();
    let (first, pending) = overlapping(&start_of(&persistence, Some(&snapshot), &anchor));
    let pending = pending.unwrap();
    pending.wait().unwrap();
    // The first start's state closed, as the node closes it at its stop.
    drop(pending.take_loaded_state());

    let (next, pending_again) = overlapping(&start_of(&persistence, Some(&snapshot), &anchor));

    assert!(pending_again.is_none());
    assert_eq!(target_of(&next), target_of(&first));
}

/// The chainstates known at once are those the load before the sync leaves, and the two states hash
/// alike.
#[test]
fn derived_the_chainstates_known_at_once_are_those_of_the_load_before_the_sync() {
    let beside_directory = TestDirectory::new("snapshot-beside-derived");
    let before_directory = TestDirectory::new("snapshot-before-derived");
    let beside = persistence_in(&beside_directory);
    let before = persistence_in(&before_directory);
    let anchor = anchor();
    let snapshot = snapshot();

    let (beside_starting, pending) = overlapping(&start_of(&beside, Some(&snapshot), &anchor));
    let pending = pending.unwrap();
    pending.wait().unwrap();
    let before_starting = open_chainstates_keeping::<PagedUtxoState>(
        &start_of(&before, Some(&snapshot), &anchor),
        HistoryBlocksOnValidation::Removed,
    )
    .unwrap();

    assert_eq!(target_of(&beside_starting), target_of(&before_starting));
    let beside_set = pending
        .take_loaded_state()
        .unwrap()
        .downcast::<Checkpoint<PagedUtxoState>>()
        .unwrap()
        .set;
    let before_set = PagedUtxoState::read_checkpoint(&before, ChainName::Regtest)
        .unwrap()
        .unwrap()
        .set;
    let beside_hash = bitcoin2050::snapshot_load::utxo_state_hash(&beside_set).unwrap();
    let before_hash = bitcoin2050::snapshot_load::utxo_state_hash(&before_set).unwrap();
    assert_eq!(beside_hash, before_hash);
}
