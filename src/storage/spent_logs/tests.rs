//! What the logs of spent coins hold, across blocks, writes of the state and cuts.

use std::path::PathBuf;

use bitcoin2050_primitives::{BlockHash, Hash256};
use bitcoin2050_utxo_store::{Coin, OutPoint, SpentCoins};
use bitcoin2050_validation::chain::ChainTip;

use super::{BLOCKS_OF_A_LOG, LEAST_BLOCKS_BACK, SpentLogs, file_name_of};
use crate::storage::obfuscation::ObfuscationKey;

const KEY: ObfuscationKey = ObfuscationKey::from_bytes([7; 8]);

struct Logs {
    directory: PathBuf,
}

impl Logs {
    fn new(name: &str) -> Logs {
        let directory = crate::test_folders::own_folder()
            .join(format!("node-spent-logs-{}-{name}", std::process::id()));
        std::fs::remove_dir_all(&directory).ok();
        std::fs::create_dir_all(&directory).unwrap();
        Logs { directory }
    }

    fn open(&self) -> SpentLogs {
        SpentLogs::in_directory(&self.directory, KEY).unwrap()
    }

    fn file_count(&self) -> usize {
        std::fs::read_dir(&self.directory).unwrap().count()
    }
}

impl Drop for Logs {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.directory).ok();
    }
}

/// The block at `height` of a chain whose blocks are named by `branch`.
fn block_of(branch: u8, height: u32) -> ChainTip {
    let mut hash_bytes = [branch; 32];
    hash_bytes[..4].copy_from_slice(&height.to_le_bytes());
    ChainTip {
        height,
        block_hash: BlockHash::from_hash(Hash256::from_bytes(hash_bytes)),
    }
}

fn block(height: u32) -> ChainTip {
    block_of(1, height)
}

/// The coin created at `height`, one a block.
fn coin(height: u32) -> (OutPoint, Coin) {
    let mut txid = [3; 32];
    txid[..4].copy_from_slice(&height.to_le_bytes());
    let outpoint = OutPoint {
        txid,
        output_index: height,
    };
    let created = Coin {
        height,
        is_coinbase: true,
        amount_sats: u64::from(height),
        script_pubkey: vec![0x51].into(),
    };
    (outpoint, created)
}

fn spending(heights: &[u32]) -> SpentCoins {
    SpentCoins {
        spent: heights.iter().map(|height| coin(*height)).collect(),
        replaced: Vec::new(),
    }
}

/// Notes the blocks after `base` up to `end`, each spending the coin of the block ten under it.
fn note_blocks(logs: &mut SpentLogs, base: u32, end: u32) {
    for height in base + 1..=end {
        let spent = spending(&[height - 10]);
        logs.note_block(block(height - 1), block(height), &spent)
            .unwrap();
    }
}

#[test]
fn passing_the_coins_of_the_base_come_back_and_no_other() {
    let files = Logs::new("coins-of-the-base");
    let mut logs = files.open();
    note_blocks(&mut logs, 100, 120);
    logs.sync().unwrap();

    // The coins of blocks 101 to 110 were not there at block 100.
    let expected: Vec<(OutPoint, Coin)> = (91..=100).map(coin).collect();
    assert_eq!(logs.last_base(), Some(block(100)));
    assert_eq!(logs.coins_spent_since_last_base().unwrap(), expected);
}

/// The coin that a creation replaced comes back as one spent.
#[test]
fn inverse_the_logs_read_back_as_they_were_written() {
    let files = Logs::new("read-back");
    let mut logs = files.open();
    let spent = SpentCoins {
        spent: vec![coin(5)],
        replaced: vec![coin(7)],
    };
    logs.note_block(block(20), block(21), &spent).unwrap();
    logs.sync().unwrap();
    drop(logs);

    let mut reopened = files.open();
    reopened.settle_at(block(21), false).unwrap();
    assert_eq!(reopened.end(), Some(block(21)));
    assert_eq!(
        reopened.coins_spent_since_last_base().unwrap(),
        [coin(5), coin(7)]
    );
    // It goes on where it was.
    reopened
        .note_block(block(21), block(22), &spending(&[6]))
        .unwrap();
    assert_eq!(reopened.last_base(), Some(block(20)));
}

/// A cut between the logs and the state leaves blocks past the state, the last one in part.
#[test]
fn breaking_what_a_cut_left_past_the_state_goes() {
    let files = Logs::new("cut");
    let mut logs = files.open();
    note_blocks(&mut logs, 100, 130);
    logs.sync().unwrap();
    drop(logs);
    let path = files.directory.join(file_name_of(100));
    let whole = std::fs::read(&path).unwrap();
    std::fs::write(&path, &whole[..whole.len() - 3]).unwrap();

    let mut reopened = files.open();
    assert_eq!(reopened.end(), Some(block(129)));
    reopened.settle_at(block(125), false).unwrap();
    assert_eq!(reopened.end(), Some(block(125)));
    assert!(reopened.knows(block(125)));
    assert!(!reopened.knows(block(126)));
}

/// The power went before the bytes of a write were on the disk, which has its length: the zeros after the last block are no block, masked
/// or not, and the next block takes their place.
#[test]
fn breaking_zeros_that_a_power_cut_left_after_the_last_block_are_no_block() {
    for (name, key) in [("masked", KEY), ("unmasked", ObfuscationKey::NONE)] {
        let files = Logs::new(name);
        let open = || SpentLogs::in_directory(&files.directory, key).unwrap();
        let mut logs = open();
        note_blocks(&mut logs, 100, 110);
        logs.sync().unwrap();
        drop(logs);
        let path = files.directory.join(file_name_of(100));
        let mut bytes = std::fs::read(&path).unwrap();
        bytes.resize(bytes.len().next_multiple_of(4_096), 0);
        std::fs::write(&path, bytes).unwrap();

        let mut reopened = open();

        assert_eq!(reopened.end(), Some(block(110)), "{name}");
        note_blocks(&mut reopened, 110, 112);
        reopened.sync().unwrap();
        drop(reopened);
        assert_eq!(open().end(), Some(block(112)), "{name}");
    }
}

/// Logs that hold another chain than the state, or that end before it with blocks missing between, say nothing of it.
#[test]
fn breaking_the_logs_of_another_state_go() {
    let files = Logs::new("another-state");
    for (tip, is_linked, is_kept) in [
        (block_of(2, 130), false, false),
        (block(140), false, false),
        (block(140), true, true),
    ] {
        let mut logs = files.open();
        note_blocks(&mut logs, 100, 130);
        logs.settle_at(tip, is_linked).unwrap();
        assert_eq!(logs.end().is_some(), is_kept, "{tip:?}");
        logs.remove_all().unwrap();
    }
    assert_eq!(files.file_count(), 0);
}

#[test]
fn neutral_the_other_files_of_the_directory_are_left() {
    let files = Logs::new("other-files");
    std::fs::write(files.directory.join("blocks-00000.dat"), b"blocks").unwrap();
    std::fs::write(files.directory.join(file_name_of(9)), b"no log").unwrap();

    let logs = files.open();
    assert_eq!(logs.end(), None);
    assert_eq!(files.file_count(), 1);
}

/// However far apart the states are written, a cut goes back to the last one: a week of blocks under it is always kept,
/// and what is older goes at the state after.
#[test]
fn derived_a_week_under_the_last_state_is_kept_and_no_more_than_needed() {
    let files = Logs::new("a-week");
    let mut logs = files.open();
    let first_state = 100 + BLOCKS_OF_A_LOG + 10;
    note_blocks(&mut logs, 100, first_state);
    logs.sync().unwrap();
    assert_eq!(logs.last_base(), Some(block(100 + BLOCKS_OF_A_LOG)));
    assert_eq!(logs.first_base(), Some(block(100)));

    // Three logs further: the state of before still stands while this one is written.
    let second_state = first_state + 3 * BLOCKS_OF_A_LOG;
    note_blocks(&mut logs, first_state, second_state);
    logs.sync().unwrap();
    let lowest_under_the_first = logs.first_base().unwrap().height;
    assert!(lowest_under_the_first <= first_state - LEAST_BLOCKS_BACK);
    assert_eq!(files.file_count(), 5);

    note_blocks(&mut logs, second_state, second_state + 1);
    logs.sync().unwrap();
    let lowest_height = logs.first_base().unwrap().height;
    assert!(lowest_height <= second_state - LEAST_BLOCKS_BACK);
    assert!(lowest_height > second_state - LEAST_BLOCKS_BACK - BLOCKS_OF_A_LOG);
}
