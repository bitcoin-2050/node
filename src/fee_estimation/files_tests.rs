//! The estimators' files at the start: moved, too old, damaged, or of another chain, each with the
//! line the node writes in its journal.

use std::fs;

use bitcoin2050_primitives::{BlockHash, Hash256};

use super::block_policy::BlockPolicyEstimator;
use super::tests_support::estimator_after_three_blocks;
use super::*;
use crate::chain::ChainName;
use crate::mempool::Mempool;
use crate::mempool::options::MempoolOptions;

/// An empty data directory, and the names of the files under it.
struct DataDirectory {
    path: PathBuf,
}

impl DataDirectory {
    fn new(name: &str) -> DataDirectory {
        let path = crate::test_folders::own_folder().join(format!(
            "bitcoin2050-fee-files-{name}-{}",
            std::process::id()
        ));
        fs::remove_dir_all(&path).ok();
        fs::create_dir_all(&path).unwrap();
        DataDirectory { path }
    }

    fn legacy(&self) -> PathBuf {
        self.path.join(LEGACY_FILE_NAME)
    }

    fn fees(&self) -> PathBuf {
        self.path.join(FEES_DIRECTORY_NAME)
    }

    fn block_policy(&self) -> PathBuf {
        self.fees().join(BLOCK_POLICY_FILE_NAME)
    }

    /// The files of an estimator that saw three blocks.
    fn write_files(&self) {
        let estimator = estimator_after_three_blocks();
        estimator.lock().directory = Some(self.fees());
        estimator.flush().unwrap();
    }

    fn open(&self, accept_stale: StaleEstimates) -> (SharedFeeEstimator, Vec<String>) {
        let sources = EstimatorSources {
            mempool: SharedMempool::new(Mempool::new(MempoolOptions::default())),
            chain: PublishedChain::new(ChainName::Regtest, None),
        };
        SharedFeeEstimator::open(&self.path, accept_stale, sources)
    }
}

impl Drop for DataDirectory {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.path).ok();
    }
}

fn best_seen_height(estimator: &SharedFeeEstimator) -> u32 {
    estimator.lock().block_policy.best_seen_height
}

/// The hash the test's block at `height` has.
fn hash_at(height: u8) -> BlockHash {
    BlockHash::from_hash(Hash256::from_bytes([height; 32]))
}

/// The file of an earlier version is moved to its new place, and read.
#[test]
fn passing_a_file_at_the_old_place_is_moved_and_read() {
    let data = DataDirectory::new("moved");
    data.write_files();
    fs::rename(data.block_policy(), data.legacy()).unwrap();

    let (estimator, notes) = data.open(StaleEstimates::Refused);

    let expected = format!(
        "The estimates of fees go from {} to {}.",
        data.legacy().display(),
        data.block_policy().display()
    );
    assert_eq!(notes, [expected]);
    assert_eq!(best_seen_height(&estimator), 3);
    assert!(!data.legacy().exists());
}

/// A file at both places: the new one is read, the old one goes.
#[test]
fn neutral_a_file_already_at_its_place_is_not_replaced_by_the_old_one() {
    let data = DataDirectory::new("both");
    data.write_files();
    fs::write(data.legacy(), b"another").unwrap();

    let (estimator, notes) = data.open(StaleEstimates::Refused);

    let expected = format!(
        "The old file of the estimates of fees, {}, is removed.",
        data.legacy().display()
    );
    assert_eq!(notes, [expected]);
    assert_eq!(best_seen_height(&estimator), 3);
    assert!(!data.legacy().exists());
}

/// An old file that cannot be moved, or removed, is told, and the node goes on.
#[test]
fn breaking_an_old_file_that_cannot_be_moved_or_removed_is_told() {
    let blocked = DataDirectory::new("blocked");
    fs::write(blocked.legacy(), b"any").unwrap();
    fs::write(blocked.fees(), b"a file where the directory goes").unwrap();
    let stuck = DataDirectory::new("stuck");
    stuck.write_files();
    fs::create_dir(stuck.legacy()).unwrap();

    let (fresh, blocked_notes) = blocked.open(StaleEstimates::Refused);
    let (read, stuck_notes) = stuck.open(StaleEstimates::Refused);

    let start = format!(
        "The estimates of fees do not go from {} to {}: ",
        blocked.legacy().display(),
        blocked.block_policy().display()
    );
    assert!(blocked_notes[0].starts_with(&start), "{blocked_notes:?}");
    assert!(blocked_notes[0].ends_with(". They start again from nothing."));
    assert_eq!(best_seen_height(&fresh), 0);
    let stuck_start = format!(
        "The old file of the estimates of fees, {}, stays there: ",
        stuck.legacy().display()
    );
    assert!(stuck_notes[0].starts_with(&stuck_start), "{stuck_notes:?}");
    assert_eq!(best_seen_height(&read), 3);
}

/// A file of more than sixty hours is not read, unless the option asks for it.
#[test]
fn breaking_a_file_too_old_is_read_only_when_asked() {
    let data = DataDirectory::new("old");
    data.write_files();
    let written = SystemTime::now() - Duration::from_hours(61);
    let file = fs::File::options()
        .write(true)
        .open(data.block_policy())
        .unwrap();
    file.set_modified(written).unwrap();

    let (refused, refused_notes) = data.open(StaleEstimates::Refused);
    let (accepted, accepted_notes) = data.open(StaleEstimates::Accepted);

    let expected = format!(
        "Fee estimation file {} too old (age=61 > 60 hours) and will not be used to avoid serving stale estimates.",
        data.block_policy().display()
    );
    assert_eq!(refused_notes, [expected]);
    assert_eq!(best_seen_height(&refused), 0);
    assert_eq!(accepted_notes, Vec::<String>::new());
    assert_eq!(best_seen_height(&accepted), 3);
}

/// No file, then a damaged one: the node starts with fresh estimates and says why.
#[test]
fn breaking_a_missing_or_damaged_file_gives_fresh_estimates() {
    let data = DataDirectory::new("damaged");
    let (_, missing_notes) = data.open(StaleEstimates::Refused);
    fs::create_dir_all(data.fees()).unwrap();
    fs::write(data.block_policy(), b"damaged").unwrap();

    let (estimator, damaged_notes) = data.open(StaleEstimates::Refused);

    let path = data.block_policy();
    assert_eq!(
        missing_notes,
        [format!("{} is not found. Continue anyway.", path.display())]
    );
    assert!(damaged_notes[0].ends_with(&format!(
        ": the estimates of fees of {} are left aside, and start again from nothing.",
        path.display()
    )));
    assert_eq!(
        estimator.lock().block_policy,
        BlockPolicyEstimator::default()
    );
}

/// The mempool estimator's file counts only when it ends at the node's tip.
#[test]
fn breaking_a_window_that_ends_at_another_block_is_ignored() {
    let data = DataDirectory::new("window");
    data.write_files();
    let (estimator, _) = data.open(StaleEstimates::Refused);
    let ignored = |height: u32, hash: BlockHash| {
        format!(
            "mempool_policy: the file stops at the block 3 {}, and the chain is at {height} {hash}: it is left aside",
            hash_at(3)
        )
    };

    for (height, hash) in [(4, hash_at(3)), (3, hash_at(9))] {
        assert_eq!(
            estimator.mempool_estimator_file_checked(height, &hash),
            Some(ignored(height, hash))
        );
        assert_eq!(estimator.mined_blocks(), Vec::new());
    }
    assert_eq!(
        estimator.mempool_estimator_file_checked(3, &hash_at(3)),
        None
    );
    assert_eq!(estimator.mined_blocks().len(), 3);
}

/// A damaged window is told and ignored; no window is nothing to tell.
#[test]
fn breaking_a_damaged_window_is_told() {
    let data = DataDirectory::new("damaged-window");
    fs::create_dir_all(data.fees()).unwrap();
    let (estimator, _) = data.open(StaleEstimates::Refused);
    let checked = || estimator.mempool_estimator_file_checked(3, &hash_at(3));

    assert_eq!(checked(), None);
    fs::write(data.fees().join(MEMPOOL_ESTIMATOR_FILE_NAME), b"damaged").unwrap();
    let note = checked().unwrap();

    assert!(note.starts_with("mempool_policy: "), "{note}");
    assert!(note.ends_with("; ignoring file"), "{note}");
}

/// Estimators without a directory write nothing and have no file to check.
#[test]
fn neutral_estimators_in_memory_write_no_file() {
    let estimator = estimator_after_three_blocks();

    estimator.flush().unwrap();
    estimator.shutdown_flush().unwrap();

    assert_eq!(
        estimator.mempool_estimator_file_checked(3, &hash_at(3)),
        None
    );
}

/// What is written every hour reads back to the same estimates.
#[test]
fn inverse_the_files_written_read_back_to_the_same_estimates() {
    let data = DataDirectory::new("again");
    data.write_files();
    let first_write = fs::read(data.block_policy()).unwrap();

    let (estimator, notes) = data.open(StaleEstimates::Refused);
    estimator.flush().unwrap();

    assert_eq!(notes, Vec::<String>::new());
    assert_eq!(fs::read(data.block_policy()).unwrap(), first_write);
}

/// Each estimator's name gives it back, in any case.
#[test]
fn derived_each_estimator_is_found_by_its_name() {
    for kind in [
        FeeRateEstimatorKind::Auto,
        FeeRateEstimatorKind::BlockPolicy,
        FeeRateEstimatorKind::MempoolPolicy,
    ] {
        let capitals = kind.name().to_uppercase();
        assert_eq!(FeeRateEstimatorKind::from_name(&capitals), Some(kind));
    }
    assert_eq!(FeeRateEstimatorKind::from_name("policy"), None);
}

/// The estimates of today are there, and the disk refuses to look at them: those of an earlier version do not take their place, and are not removed for them.
#[cfg(unix)]
#[test]
fn breaking_estimates_that_cannot_be_seen_are_not_replaced_by_the_old_ones() {
    let data = DataDirectory::new("unseen");
    fs::write(data.legacy(), b"another").unwrap();
    fs::create_dir_all(data.fees()).unwrap();
    crate::refused_looks_tests::make_what_no_one_can_look_at(&data.block_policy());

    let (_estimator, _notes) = data.open(StaleEstimates::Refused);

    assert!(data.legacy().exists());
    assert!(data.block_policy().is_symlink());
}
