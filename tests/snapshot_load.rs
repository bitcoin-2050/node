//! A snapshot of the unspent coins loaded into the state on disk.

mod support;

use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};

use bitcoin2050::chain::ChainName;
use bitcoin2050::paged_state::PagedUtxoState;
use bitcoin2050::snapshot_load::{
    SnapshotLoadError, load_pinned_snapshot, load_snapshot_anchored, stored_set_hash,
    utxo_state_hash_until_stop,
};
use bitcoin2050::sync::Persistence;
use bitcoin2050_consensus::Network;
use bitcoin2050_primitives::{BlockHash, Hash256};
use bitcoin2050_snapshot::{SnapshotAnchor, UtxoSetHash, VerifyError};
use bitcoin2050_utxo_store::UtxoStore;
use bitcoin2050_validation::chain::ChainTip;
use bitcoin2050_validation::check::{BlockPlace, HeaderCheck, check_block_at};
use support::TestDirectory;

/// The snapshots of a small regtest chain.
fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/snapshots")
}

/// What is known of the snapshot at `height`: base hash, coin count, `txoutset_hash`.
fn known_answer(height: u32) -> (BlockHash, u64, UtxoSetHash) {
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
    (
        BlockHash::from_hash(Hash256::from_bytes(base_bytes)),
        answer["coins_written"].as_u64().unwrap(),
        hash,
    )
}

fn regtest_anchor(height: u32) -> SnapshotAnchor {
    let (base_hash, _, hash) = known_answer(height);
    SnapshotAnchor::from_trusted_values(Network::Regtest, height, base_hash, hash)
}

fn persistence_in(directory: &TestDirectory) -> Persistence {
    Persistence {
        blocks_root: None,
        state_file: directory.path.join("utxo-set.bin"),
        checkpoint_interval_blocks: NonZeroUsize::new(100).unwrap(),
        checkpoint_heavy_bytes: 0,
    }
}

fn snapshot_at(height: u32) -> PathBuf {
    fixtures().join(format!("regtest-{height}.dat"))
}

#[test]
fn passing_a_snapshot_loads_with_its_hash_and_count() {
    let directory = TestDirectory::new("snapshot-114");
    let persistence = persistence_in(&directory);
    let (base_hash, coins_written, hash) = known_answer(114);

    let loaded = load_snapshot_anchored(
        &snapshot_at(114),
        &persistence,
        ChainName::Regtest,
        &regtest_anchor(114),
    )
    .unwrap();

    assert_eq!(loaded.coin_count, coins_written);
    assert_eq!(loaded.hash_serialized, hash);
    let state = PagedUtxoState::open(&persistence.chainstate_directory())
        .unwrap()
        .unwrap();
    assert_eq!(
        state.written_tip(),
        ChainTip {
            height: 114,
            block_hash: base_hash
        }
    );
    assert_eq!(state.coin_count(), usize::try_from(coins_written).unwrap());
}

/// A file that is not the pinned set is refused before anything is written.
#[test]
fn breaking_a_snapshot_of_another_set_is_refused_without_a_byte_written() {
    let directory = TestDirectory::new("snapshot-wrong-hash");
    let persistence = persistence_in(&directory);
    let (base_hash, _, _) = known_answer(114);
    let (_, _, other_hash) = known_answer(119);
    let wrong_anchor =
        SnapshotAnchor::from_trusted_values(Network::Regtest, 114, base_hash, other_hash);

    let refused = load_snapshot_anchored(
        &snapshot_at(114),
        &persistence,
        ChainName::Regtest,
        &wrong_anchor,
    );

    assert!(
        matches!(
            refused,
            Err(SnapshotLoadError::Refused(VerifyError::HashMismatch { .. }))
        ),
        "{refused:?}"
    );
    assert!(!persistence.chainstate_directory().exists());
}

/// The node loads only the snapshots the node pins: none on the signet, and the regtest file of
/// height 114 names no base block the node pins. Nothing is written.
#[test]
fn breaking_only_pinned_snapshots_are_loaded() {
    let directory = TestDirectory::new("snapshot-not-pinned");
    let persistence = persistence_in(&directory);
    let (base_hash, _, _) = known_answer(114);

    let on_signet = load_pinned_snapshot(&snapshot_at(114), &persistence, ChainName::Signet);
    let not_pinned = load_pinned_snapshot(&snapshot_at(114), &persistence, ChainName::Regtest);

    assert_eq!(
        on_signet.unwrap_err(),
        SnapshotLoadError::NoPinnedSnapshotOn {
            chain: ChainName::Signet
        }
    );
    assert_eq!(
        not_pinned.unwrap_err(),
        SnapshotLoadError::NotPinned {
            base_block_hash: base_hash.as_hash().to_display_hex()
        }
    );
    assert!(!persistence.chainstate_directory().exists());
}

/// A second load over a state is refused, and the state is left as it was.
#[test]
fn neutral_a_second_load_leaves_the_first_state_untouched() {
    let directory = TestDirectory::new("snapshot-twice");
    let persistence = persistence_in(&directory);
    let anchor = regtest_anchor(114);
    load_snapshot_anchored(&snapshot_at(114), &persistence, ChainName::Regtest, &anchor).unwrap();

    let second = load_snapshot_anchored(
        &snapshot_at(119),
        &persistence,
        ChainName::Regtest,
        &regtest_anchor(119),
    );

    assert_eq!(second.unwrap_err(), SnapshotLoadError::StateExists);
    let state = PagedUtxoState::open(&persistence.chainstate_directory())
        .unwrap()
        .unwrap();
    assert_eq!(state.written_tip().height, 114);
    assert_eq!(
        stored_set_hash(state.engine()).unwrap().0,
        anchor.hash_serialized()
    );
}

/// Connects the blocks 115 to 119 on `state`, not written: the last one's hash.
fn connect_the_blocks_to_119(state: &mut PagedUtxoState) -> BlockHash {
    let blocks_hex =
        std::fs::read_to_string(fixtures().join("regtest-blocks-115-119.hex")).unwrap();

    let mut last_hash = BlockHash::default();
    for (height, line) in (115..).zip(blocks_hex.lines()) {
        let bytes: Vec<u8> = line
            .trim()
            .as_bytes()
            .chunks(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect();
        let place = BlockPlace {
            network: Network::Regtest,
            height,
            header_check: HeaderCheck::AlreadyValidated,
        };
        let checked = check_block_at(place, &bytes, None).unwrap();
        state.apply_block(checked.changes()).unwrap();
        last_hash = checked.block().header.block_hash();
    }
    last_hash
}

/// The blocks 115 to 119, connected on the state loaded at 114, give the set of the snapshot at
/// 119.
#[test]
fn inverse_the_next_blocks_bring_the_loaded_set_to_the_next_snapshot() {
    let directory = TestDirectory::new("snapshot-then-blocks");
    let persistence = persistence_in(&directory);
    load_snapshot_anchored(
        &snapshot_at(114),
        &persistence,
        ChainName::Regtest,
        &regtest_anchor(114),
    )
    .unwrap();
    let mut state = PagedUtxoState::open(&persistence.chainstate_directory())
        .unwrap()
        .unwrap();
    let last_hash = connect_the_blocks_to_119(&mut state);
    state
        .write_at(ChainTip {
            height: 119,
            block_hash: last_hash,
        })
        .unwrap();

    let (base_hash, coins_written, hash) = known_answer(119);
    assert_eq!(last_hash, base_hash);
    assert_eq!(
        stored_set_hash(state.engine()).unwrap(),
        (hash, coins_written)
    );
}

/// The hash of the engine's walk is the one the load checked: the at 114.
#[test]
fn derived_the_stored_set_has_the_known_hash() {
    let directory = TestDirectory::new("snapshot-stored-hash");
    let persistence = persistence_in(&directory);
    let (_, coins_written, hash) = known_answer(114);
    load_snapshot_anchored(
        &snapshot_at(114),
        &persistence,
        ChainName::Regtest,
        &regtest_anchor(114),
    )
    .unwrap();

    let state = PagedUtxoState::open(&persistence.chainstate_directory())
        .unwrap()
        .unwrap();

    assert_eq!(
        stored_set_hash(state.engine()).unwrap(),
        (hash, coins_written)
    );
}

/// The census of the snapshot's scripts spills its keys beside the chainstate and leaves nothing
/// there once the load is done.
#[test]
fn derived_the_snapshot_census_leaves_no_file_behind() {
    let directory = TestDirectory::new("snapshot-census-cleanup");
    let persistence = persistence_in(&directory);

    load_snapshot_anchored(
        &snapshot_at(114),
        &persistence,
        ChainName::Regtest,
        &regtest_anchor(114),
    )
    .unwrap();

    let chainstate = persistence.chainstate_directory();
    let census_directory = chainstate.parent().unwrap().join("snapshot-census");
    assert!(!census_directory.exists(), "{}", census_directory.display());
}

/// A loaded snapshot keeps none of its coins in the engine's memory: every coin goes to the pages.
#[test]
fn derived_a_loaded_snapshot_keeps_none_of_its_coins_in_memory() {
    let directory = TestDirectory::new("snapshot-no-young-coins");
    let persistence = persistence_in(&directory);
    let (_, known_coin_count, _) = known_answer(114);

    load_snapshot_anchored(
        &snapshot_at(114),
        &persistence,
        ChainName::Regtest,
        &regtest_anchor(114),
    )
    .unwrap();

    let state = PagedUtxoState::open(&persistence.chainstate_directory())
        .unwrap()
        .unwrap();
    let layers = state.engine().layer_counts();
    let (_, stored_coin_count) = stored_set_hash(state.engine()).unwrap();
    assert_eq!((layers.young_coins, layers.tombstones), (0, 0));
    assert_eq!(stored_coin_count, known_coin_count);
}

/// What the last blocks changed is in memory until it is written: the hash of the state counts it.
#[test]
fn neutral_the_hash_of_a_state_counts_what_is_not_written_yet() {
    let directory = TestDirectory::new("hash-before-the-write");
    let persistence = persistence_in(&directory);
    load_snapshot_anchored(
        &snapshot_at(114),
        &persistence,
        ChainName::Regtest,
        &regtest_anchor(114),
    )
    .unwrap();
    let mut state = PagedUtxoState::open(&persistence.chainstate_directory())
        .unwrap()
        .unwrap();
    let hash_of = |hashed: &PagedUtxoState| utxo_state_hash_until_stop(hashed, &|| false).unwrap();
    assert_eq!(hash_of(&state), Some(known_answer(114).2));

    let block_hash = connect_the_blocks_to_119(&mut state);
    assert_eq!(hash_of(&state), Some(known_answer(119).2));

    let tip = ChainTip {
        height: 119,
        block_hash,
    };
    state.write_at(tip).unwrap();
    assert_eq!(hash_of(&state), Some(known_answer(119).2));
}

#[test]
fn derived_a_node_that_stops_ends_the_hash_of_a_written_state() {
    let directory = TestDirectory::new("hash-ended-by-a-stop");
    let persistence = persistence_in(&directory);
    load_snapshot_anchored(
        &snapshot_at(114),
        &persistence,
        ChainName::Regtest,
        &regtest_anchor(114),
    )
    .unwrap();
    let state = PagedUtxoState::open(&persistence.chainstate_directory())
        .unwrap()
        .unwrap();
    assert_eq!(utxo_state_hash_until_stop(&state, &|| true).unwrap(), None);
}
