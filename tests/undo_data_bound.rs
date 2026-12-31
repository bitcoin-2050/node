//! Undo data larger than four gibibytes.
#![allow(
    clippy::unwrap_used,
    reason = "test helpers: a failing unwrap is the test failure, with its location"
)]

#[path = "../src/test_folders.rs"]
mod test_folders;

use std::collections::BTreeMap;
use std::path::PathBuf;

use bitcoin2050::storage::block_encoding::DirectoryEncoding;
use bitcoin2050::storage::block_files::{BlockFiles, MAX_BLOCK_FILE_SIZE_BYTES, RecordFormat};
use bitcoin2050::storage::block_index::{BlockFileInfo, BlockPosition};
use bitcoin2050::storage::undo::BlockUndo;
use bitcoin2050_block_files::NetworkMagic;
use bitcoin2050_primitives::{BlockHash, Hash256};
use bitcoin2050_utxo_store::Coin;

const HEIGHT: u32 = 101;
/// What the undo file already holds: a few bytes under four gibibytes.
const NEAR_FOUR_GIBIBYTES: u64 = (1 << 32) - 21;

fn scratch_directory(name: &str) -> PathBuf {
    let directory =
        test_folders::own_folder().join(format!("node-known-{name}-{}", std::process::id()));
    std::fs::remove_dir_all(&directory).ok();
    std::fs::create_dir_all(&directory).unwrap();
    directory
}

/// Block files whose first undo file holds `undo_size_bytes`, as the index says after a restart; no
/// byte of them is on the disk.
fn files_with_undo(directory: &std::path::Path, undo_size_bytes: u64) -> BlockFiles {
    let info = BlockFileInfo {
        block_count: 1,
        size_bytes: 1_000,
        undo_size_bytes,
        lowest_height: HEIGHT,
        highest_height: HEIGHT,
        earliest_time: 1,
        latest_time: 1,
    };
    let format = RecordFormat {
        magic: NetworkMagic::REGTEST,
        key: bitcoin2050::storage::obfuscation::ObfuscationKey::NONE,
        max_block_file_size_bytes: MAX_BLOCK_FILE_SIZE_BYTES,
        encoding: DirectoryEncoding::Raw,
    };
    BlockFiles::new(directory, format, BTreeMap::from([(0, info)]), Some(0))
}

fn write_then_read_undo(name: &str, undo_size_bytes: u64) -> Result<BlockUndo, String> {
    let directory = scratch_directory(name);
    let mut files = files_with_undo(&directory, undo_size_bytes);
    let position = BlockPosition {
        file_number: 0,
        data_offset_bytes: 8,
    };
    let parent = BlockHash::from_hash(Hash256::from_bytes([3; 32]));
    let undo = one_coin();
    let written = files
        .write_undo(position, HEIGHT, &parent, &undo)
        .map_err(|error| error.to_string());
    let read = written.and_then(|place| {
        files
            .read_undo(place, &parent)
            .map_err(|error| error.to_string())
    });
    std::fs::remove_dir_all(&directory).ok();
    read
}

fn one_coin() -> BlockUndo {
    BlockUndo {
        spent_coins: vec![Coin {
            amount_sats: 5_000,
            script_pubkey: vec![0x51; 40].into(),
            height: 7,
            is_coinbase: false,
        }],
        replaced_coins: Vec::new(),
    }
}

/// Undo data in the middle of a file reads back: the control of the test below.
#[test]
fn neutral_undo_data_far_from_the_bound_reads_back() {
    assert_eq!(write_then_read_undo("middle", 4_096), Ok(one_coin()));
}

/// CVE-2026-117346: a valid block whose undo data ends past four gibibytes of its undo file is
/// stored and read back.
#[test]
fn breaking_undo_data_past_four_gibibytes_is_written_and_read_back() {
    assert_eq!(
        write_then_read_undo("past-the-bound", NEAR_FOUR_GIBIBYTES),
        Ok(one_coin())
    );
}
