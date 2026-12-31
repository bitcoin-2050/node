//! What the node does of a file that the system refuses to look at, before it moves, removes or writes over anything: it stops, or leaves everything as it is.
//! `exists` says no then, as for a file that is gone. A link that leads to itself stands for all that refuses: a disk that gives errors, a folder closed to the
//! node.

use std::fs;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};

use bitcoin2050_primitives::{BlockHash, Hash256};
use bitcoin2050_snapshot::{Network, SnapshotAnchor, UtxoSetHash};

use crate::archive::layout::{ArchiveLayoutError, archive_directory, preserve_history_blocks};
use crate::arguments::UtxoStateForm;
use crate::chain::ChainName;
use crate::snapshot_chainstates::{
    ChainstatesError, NotExchanged, background_directory, background_persistence,
    exchange_chainstates, finish_exchange, inspect_chainstates, loading_persistence,
    promote_background_chainstate, read_snapshot_marker, write_snapshot_marker,
};
use crate::snapshot_load::{SnapshotLoadError, load_snapshot_anchored};
use crate::state_form::{FormChoice, starting_form_in};
use crate::swiftsync::history::{promote_final_set, swiftsync_directory, swiftsync_persistence};
use crate::sync::Persistence;
use crate::system_files::{is_a_directory, is_there, may_be_there};
use crate::test_folders::own_folder;

/// Something at `path` that the system refuses to look at, to whoever asks.
pub(crate) fn make_what_no_one_can_look_at(path: &Path) {
    std::os::unix::fs::symlink(path, path).unwrap();
}

fn persistence_in(name: &str) -> Persistence {
    let directory = own_folder().join(name);
    fs::create_dir_all(&directory).unwrap();
    Persistence {
        blocks_root: None,
        state_file: directory.join("utxo-set.bin"),
        checkpoint_interval_blocks: NonZeroUsize::MIN,
        checkpoint_heavy_bytes: 0,
    }
}

/// Coins and blocks at the places of `persistence`.
fn fill(persistence: &Persistence) {
    for directory in [
        persistence.chainstate_directory(),
        persistence.storage_directory(),
    ] {
        fs::create_dir_all(&directory).unwrap();
        fs::write(directory.join("file"), "kept").unwrap();
    }
}

fn is_kept(directory: &Path) -> bool {
    fs::read(directory.join("file")).is_ok_and(|content| content == b"kept")
}

/// The folder `directory`, set aside, and in its place what no one can look at.
fn hide(directory: &Path) -> PathBuf {
    let aside = directory.with_extension("aside");
    fs::rename(directory, &aside).unwrap();
    make_what_no_one_can_look_at(directory);
    aside
}

fn base_block() -> BlockHash {
    BlockHash::from_hash(Hash256::from_bytes([7; 32]))
}

#[test]
fn passing_what_is_there_is_told_from_what_is_not() {
    let folder = own_folder();
    let file = folder.join("file");
    fs::write(&file, "").unwrap();

    for (path, is_expected, is_folder) in [
        (&folder, true, true),
        (&file, true, false),
        (&folder.join("absent"), false, false),
        // Nothing is under a file.
        (&file.join("under"), false, false),
    ] {
        assert_eq!(is_there(path).unwrap(), is_expected, "{}", path.display());
        assert_eq!(may_be_there(path), is_expected);
        assert_eq!(is_a_directory(path).unwrap(), is_folder);
    }
}

#[test]
fn breaking_what_no_one_can_look_at_is_not_said_to_be_absent() {
    let hidden = own_folder().join("hidden");
    make_what_no_one_can_look_at(&hidden);

    assert!(!hidden.exists(), "what the node asked before");
    let refusal = is_there(&hidden).unwrap_err().to_string();
    assert!(
        refusal.starts_with(&hidden.display().to_string()),
        "{refusal}"
    );
    assert!(is_a_directory(&hidden).is_err());
    assert!(may_be_there(&hidden));
}

/// The coins of a snapshot were half way when the node stopped, and the disk does not say how far: they are in the folder of the loading, which goes at a start that
/// finds no change cut.
#[test]
fn breaking_a_change_of_places_that_cannot_be_read_keeps_the_coins_half_way() {
    let persistence = persistence_in("change");
    let loaded = loading_persistence(&persistence);
    fill(&loaded);
    let directory = persistence.state_file.parent().unwrap();
    make_what_no_one_can_look_at(&directory.join("snapshot-exchange-onward-3"));

    let finished = finish_exchange(&persistence);

    assert!(matches!(
        finished,
        Err(ChainstatesError::MarkerUnreadable { .. })
    ));
    assert!(is_kept(&loaded.chainstate_directory()));
}

/// A file that is not seen would be counted as moved, and what comes with the snapshot put over it.
#[test]
fn breaking_a_step_whose_file_cannot_be_seen_is_not_counted_as_made() {
    let persistence = persistence_in("step");
    fill(&persistence);
    let loaded = loading_persistence(&persistence);
    fill(&loaded);
    fs::write(loaded.chain_marker_file(), "of the snapshot").unwrap();
    let hidden = persistence.chain_marker_file();
    make_what_no_one_can_look_at(&hidden);

    let exchanged = exchange_chainstates(&persistence, base_block());

    let is_as_before = matches!(exchanged, Err(NotExchanged::AsBefore(_)));
    assert!(is_as_before, "{exchanged:?}");
    assert!(hidden.is_symlink());
    assert!(is_kept(&persistence.chainstate_directory()));
    assert_eq!(read_snapshot_marker(&persistence), Ok(None));
}

/// After an invalid snapshot, the coins validated behind it are all that the node has: they go with their folder once their blocks are gone from there.
#[test]
fn breaking_a_validated_chainstate_whose_blocks_cannot_be_seen_is_not_removed() {
    let persistence = persistence_in("promoted");
    let background = background_persistence(&persistence);
    fill(&background);
    hide(&background.storage_directory());

    let promoted = promote_background_chainstate(&persistence);

    assert!(promoted.is_err());
    assert!(is_kept(&background.chainstate_directory()));
}

/// The coins of a snapshot that cannot be listed: without the file that says that their history is not validated, they would be taken for validated.
#[test]
fn breaking_coins_that_cannot_be_listed_keep_what_tells_of_their_snapshot() {
    let persistence = persistence_in("inspected");
    fill(&persistence);
    write_snapshot_marker(&persistence, &base_block()).unwrap();
    hide(&persistence.chainstate_directory());

    assert!(inspect_chainstates(&persistence).is_err());

    assert_eq!(read_snapshot_marker(&persistence), Ok(Some(base_block())));
}

/// An archive keeps the whole history: taken for absent, it would go with the coins that validated it.
#[test]
fn breaking_a_history_that_cannot_be_seen_stops_the_node_that_keeps_it() {
    let persistence = persistence_in("history");
    let background = background_persistence(&persistence);
    fill(&background);
    hide(&background.storage_directory());

    let preserved = preserve_history_blocks(&persistence);

    assert!(matches!(
        preserved,
        Err(ArchiveLayoutError::MoveFailed { .. })
    ));
    assert!(background_directory(&persistence).exists());
    assert!(!archive_directory(&persistence).exists());
}

/// The set of a whole history takes its place after the blocks that it was made from: when they cannot be seen, it stays with them.
#[test]
fn breaking_blocks_that_cannot_be_seen_keep_the_coins_made_from_them_waiting() {
    let background = persistence_in("attempt");
    let attempt = swiftsync_persistence(&background);
    fill(&attempt);
    hide(&attempt.storage_directory());

    assert!(promote_final_set(&background).is_err());

    assert!(swiftsync_directory(&background).exists());
    assert!(is_kept(&attempt.chainstate_directory()));
    assert!(!background.chainstate_directory().exists());
}

/// A snapshot that is refused is removed with all that is in the folder of the coins: it is not loaded over what cannot be seen.
#[test]
fn breaking_no_snapshot_is_loaded_over_coins_that_cannot_be_listed() {
    let persistence = persistence_in("loaded");
    let coins = persistence.chainstate_directory();
    make_what_no_one_can_look_at(&coins);
    let any_hash = UtxoSetHash::from_display_hex(&"7b".repeat(32)).unwrap();
    let anchor = SnapshotAnchor::from_trusted_values(Network::Regtest, 1, base_block(), any_hash);

    let absent = Path::new("absent.dat");
    let loaded = load_snapshot_anchored(absent, &persistence, ChainName::Regtest, &anchor);

    let refused =
        matches!(&loaded, Err(SnapshotLoadError::Unreadable { path, .. }) if *path == coins);
    assert!(refused, "{loaded:?}");
}

/// The coins of a node are in one file, which the disk refuses to show: the node opens them, and says why it cannot, rather than start its chain again in the
/// other form.
#[test]
fn neutral_a_node_keeps_the_form_of_coins_that_cannot_be_seen() {
    let persistence = persistence_in("form");
    make_what_no_one_can_look_at(&persistence.state_file);

    let starting =
        starting_form_in(&persistence, UtxoStateForm::Disk, FormChoice::Default).unwrap();

    assert_eq!(starting.form, UtxoStateForm::Memory);
}

/// Once the disk shows them again, everything goes on from where it was.
#[test]
fn inverse_what_was_kept_is_put_in_place_once_it_can_be_seen() {
    let persistence = persistence_in("seen-again");
    let background = background_persistence(&persistence);
    fill(&background);
    let aside = hide(&background.storage_directory());
    promote_background_chainstate(&persistence).unwrap_err();
    fs::remove_file(background.storage_directory()).unwrap();
    fs::rename(aside, background.storage_directory()).unwrap();

    promote_background_chainstate(&persistence).unwrap();

    assert!(is_kept(&persistence.chainstate_directory()));
    assert!(is_kept(&persistence.storage_directory()));
    assert!(!background_directory(&persistence).exists());
}

/// The owner of the node is told which file to look at.
#[test]
fn derived_the_refusal_names_what_cannot_be_seen() {
    let persistence = persistence_in("named");
    let hidden = background_persistence(&persistence).storage_directory();
    fs::create_dir_all(hidden.parent().unwrap()).unwrap();
    make_what_no_one_can_look_at(&hidden);

    let refusal = promote_background_chainstate(&persistence).unwrap_err();

    let told = refusal.to_string();
    assert!(told.contains(&hidden.display().to_string()), "{told}");
}
