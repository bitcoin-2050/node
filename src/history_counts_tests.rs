use std::path::PathBuf;

use bitcoin2050_primitives::{BlockHash, Hash256};
use bitcoin2050_validation::chain::ChainTip;

use super::{HistoryCounts, HistoryCountsError};

fn scratch_file(name: &str) -> PathBuf {
    let directory = crate::test_folders::own_folder()
        .join(format!("node-history-counts-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    directory.join("history-counts")
}

fn remove(file: &std::path::Path) {
    std::fs::remove_dir_all(file.parent().unwrap()).unwrap();
}

/// A chain of four blocks, whose second is not counted.
fn four_blocks() -> HistoryCounts {
    HistoryCounts {
        last: ChainTip {
            height: 3,
            block_hash: BlockHash::from_hash(Hash256::from_bytes([7; 32])),
        },
        by_height: vec![1, 0, 2_500, 70_000],
    }
}

#[test]
fn passing_the_counts_written_are_read_back() {
    let file = scratch_file("written");
    let counts = four_blocks();

    counts.write(&file).unwrap();
    let read = HistoryCounts::read(&file).unwrap();

    assert_eq!(read, Some(counts));
    remove(&file);
}

/// A bit changed anywhere, bytes missing or added: the file is refused, never read otherwise.
#[test]
fn breaking_a_damaged_file_is_refused() {
    let file = scratch_file("damaged");
    let bytes = four_blocks().encode();
    let mut damaged = vec![Vec::new(), bytes[..bytes.len() - 1].to_vec()];
    damaged.push([&bytes[..], &[0]].concat());
    for position in 0..bytes.len() {
        let mut changed = bytes.clone();
        changed[position] ^= 1;
        damaged.push(changed);
    }

    for wrong in damaged {
        std::fs::write(&file, wrong).unwrap();
        let refused = HistoryCounts::read(&file).unwrap_err();
        assert_eq!(refused, HistoryCountsError::Damaged { path: file.clone() });
    }
    remove(&file);
}

/// A node that never had the file: nothing is wrong.
#[test]
fn neutral_no_file_is_no_error() {
    let file = scratch_file("none");

    assert_eq!(HistoryCounts::read(&file), Ok(None));
    remove(&file);
}

/// A block whose transactions are not counted is not said to have none.
#[test]
fn inverse_only_the_blocks_counted_are_given() {
    let counts = four_blocks();

    let given: Vec<(u32, u32)> = counts.counted_blocks().collect();

    assert_eq!(given, [(0, 1), (2, 2_500), (3, 70_000)]);
}

/// Four bytes a block, and 72 around them: under four megabytes for a million blocks.
#[test]
fn derived_the_file_takes_four_bytes_a_block() {
    let counts = four_blocks();

    assert_eq!(counts.encode().len(), 4 * 4 + 72);
}
