#![allow(
    clippy::unwrap_used,
    reason = "tests: a failure is the test failure, with its location"
)]

use std::path::PathBuf;
use std::{fs, io};

use bitcoin2050_primitives::{Hash256, TransactionIdentifiers, Txid, Wtxid};

use super::{BlockSpill, SPILL_SEGMENT_BYTES, SpillError, SpillPeaks, segment_file_name};

/// A directory of its own for one test, emptied first and removed at the end.
struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new(name: &str) -> TestDirectory {
        let path = crate::test_folders::own_folder()
            .join(format!("node-block-spill-{}-{name}", std::process::id()));
        // A directory left by an earlier run of the same process number, if any.
        let _was_left = fs::remove_dir_all(&path).is_ok();
        fs::create_dir_all(&path).unwrap();
        TestDirectory(path)
    }

    /// The path of the spill's first segment.
    fn spill_path(&self) -> PathBuf {
        self.0.join(segment_file_name(0))
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _removed = fs::remove_dir_all(&self.0).is_ok();
    }
}

fn block_of(seed: u8, length: usize) -> Vec<u8> {
    (0..length)
        .map(|index| seed.wrapping_add(u8::try_from(index % 251).unwrap()))
        .collect()
}

#[test]
fn passing_a_spilled_block_comes_back_with_its_bytes() {
    let directory = TestDirectory::new("passing");
    let mut spill = BlockSpill::in_directory(&directory.0).unwrap();
    let block = block_of(3, 1_000);

    let spilled = spill.write(&block).unwrap();

    assert_eq!(spill.read(spilled).unwrap(), block);
}

/// Spilled in one order, read back in the order of their turn: each block comes back identical,
/// whatever the order.
#[test]
fn inverse_blocks_spilled_then_read_back_are_identical_in_any_order() {
    let directory = TestDirectory::new("inverse");
    let mut spill = BlockSpill::in_directory(&directory.0).unwrap();
    let blocks: Vec<Vec<u8>> = (0..5)
        .map(|seed| block_of(seed, 300 + usize::from(seed) * 7))
        .collect();
    let mut spilled = Vec::new();
    for block in &blocks {
        spilled.push(spill.write(block).unwrap());
    }

    let mut read_back = Vec::new();
    for index in [2, 0, 4, 1, 3] {
        read_back.push((index, spill.read(spilled[index]).unwrap()));
    }

    for (index, bytes) in read_back {
        assert_eq!(bytes, blocks[index], "block {index}");
    }
}

/// The files of the node are masked: the bytes of a block are nowhere in the segment, and two
/// downloads mask the same block differently.
#[test]
fn derived_a_segment_never_holds_the_bytes_of_its_block_as_they_are() {
    let block = block_of(11, 2_000);
    let mut written = Vec::new();
    for name in ["masked-one", "masked-two"] {
        let directory = TestDirectory::new(name);
        let mut spill = BlockSpill::in_directory(&directory.0).unwrap();
        let _spilled = spill.write(&block).unwrap();
        written.push(fs::read(directory.spill_path()).unwrap());
    }

    let is_block_visible = written
        .iter()
        .any(|segment| segment.windows(16).any(|window| window == &block[..16]));

    assert!(!is_block_visible);
    assert_ne!(written[0], written[1]);
}

/// A block let go of is no longer counted, its segment goes with its last block, and the other
/// blocks still read back.
#[test]
fn inverse_a_block_let_go_of_frees_its_place_and_leaves_the_others() {
    let directory = TestDirectory::new("forget");
    let mut spill = BlockSpill::in_directory(&directory.0).unwrap();
    let kept_block = block_of(4, 700);
    let let_go = spill.write(&block_of(3, 500)).unwrap();
    let kept = spill.write(&kept_block).unwrap();

    spill.forget(let_go).unwrap();

    assert!(directory.spill_path().exists());
    assert_eq!(spill.read(kept).unwrap(), kept_block);
    assert!(!directory.spill_path().exists());
}

/// A leftover that cannot be removed, here a directory of that name, is said, and does not keep the
/// others on the disk.
#[test]
fn breaking_a_leftover_that_stays_does_not_keep_the_others() {
    let directory = TestDirectory::new("stubborn");
    let stubborn = directory.0.join(segment_file_name(20));
    fs::create_dir(&stubborn).unwrap();
    for number in [3, 41] {
        fs::write(directory.0.join(segment_file_name(number)), b"left").unwrap();
    }

    let refused = BlockSpill::in_directory(&directory.0).unwrap_err();

    assert_eq!(
        (refused.path, refused.operation),
        (stubborn, "removing a leftover")
    );
    assert!(!directory.0.join(segment_file_name(3)).exists());
    assert!(!directory.0.join(segment_file_name(41)).exists());
}

/// A spill told to leave room refuses a block that would not, writes nothing, and says why; told
/// nothing, it takes the block, as the active download needs.
#[test]
#[cfg(unix)]
fn breaking_a_block_that_would_leave_too_little_room_is_refused() {
    let directory = TestDirectory::new("free-room");
    let mut spill = BlockSpill::in_directory(&directory.0)
        .unwrap()
        .leaving_free(u64::MAX);

    let refused = spill.write(&block_of(1, 100));

    assert_eq!(
        refused,
        Err(SpillError {
            path: directory.0.clone(),
            operation: "leaving room on the disk",
            kind: io::ErrorKind::StorageFull,
        })
    );
    assert!(!directory.spill_path().exists());
    let mut unbound = spill.leaving_free(0);
    let spilled = unbound.write(&block_of(1, 100)).unwrap();
    assert_eq!(unbound.read(spilled).unwrap(), block_of(1, 100));
}

/// Nothing is written while no block is spilled: a download under the budget leaves the disk alone.
#[test]
fn neutral_no_file_exists_before_a_first_block_is_spilled() {
    let directory = TestDirectory::new("neutral");

    let spill = BlockSpill::in_directory(&directory.0).unwrap();

    assert!(!directory.spill_path().exists());
    assert_eq!(spill.peaks(), SpillPeaks::default());
}

/// Segments left by a crash are never trusted: every one is removed before anything is spilled, and
/// the directory's other files are left alone.
#[test]
fn breaking_leftover_spill_segments_are_removed_never_read() {
    let directory = TestDirectory::new("leftover");
    fs::write(directory.spill_path(), b"blocks of a crashed run").unwrap();
    fs::write(directory.0.join(segment_file_name(41)), b"more of them").unwrap();
    fs::write(directory.0.join("utxo-set.bin"), b"not a segment").unwrap();

    let mut spill = BlockSpill::in_directory(&directory.0).unwrap();

    assert!(!directory.spill_path().exists());
    assert!(!directory.0.join(segment_file_name(41)).exists());
    assert!(directory.0.join("utxo-set.bin").exists());
    let block = block_of(9, 64);
    let spilled = spill.write(&block).unwrap();
    assert_eq!(spill.read(spilled).unwrap(), block);
}

/// A spill file cut short is a fault of the local storage, said as such.
#[test]
fn breaking_a_truncated_spill_file_fails_its_read_as_a_storage_fault() {
    let directory = TestDirectory::new("truncated");
    let mut spill = BlockSpill::in_directory(&directory.0).unwrap();
    let spilled = spill.write(&block_of(5, 500)).unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(directory.spill_path())
        .unwrap()
        .set_len(100)
        .unwrap();

    let refused = spill.read(spilled);

    assert_eq!(
        refused,
        Err(SpillError {
            path: directory.spill_path(),
            operation: "reading a block",
            kind: io::ErrorKind::UnexpectedEof,
        })
    );
}

/// A byte changed in the spill file: the block read back is refused as a fault of the local
/// storage, never handed on.
#[test]
fn breaking_a_damaged_spill_file_is_refused_at_its_read() {
    let directory = TestDirectory::new("damaged");
    let mut spill = BlockSpill::in_directory(&directory.0).unwrap();
    let spilled = spill.write(&block_of(7, 500)).unwrap();
    let mut file_bytes = fs::read(directory.spill_path()).unwrap();
    file_bytes[123] ^= 0x01;
    fs::write(directory.spill_path(), &file_bytes).unwrap();

    let refused = spill.read(spilled);

    assert_eq!(
        refused,
        Err(SpillError {
            path: directory.spill_path(),
            operation: "checking a block read back",
            kind: io::ErrorKind::InvalidData,
        })
    );
}

/// A segment goes as soon as no block waits in it, and the peaks say the most the spill held at
/// once.
#[test]
fn derived_a_segment_goes_once_no_block_waits_and_the_peaks_stay() {
    let directory = TestDirectory::new("derived");
    let mut spill = BlockSpill::in_directory(&directory.0).unwrap();
    let first = spill.write(&block_of(1, 400)).unwrap();
    let second = spill.write(&block_of(2, 600)).unwrap();
    spill.read(first).unwrap();
    let third = spill.write(&block_of(3, 100)).unwrap();

    spill.read(second).unwrap();
    spill.read(third).unwrap();

    assert!(!directory.spill_path().exists());
    assert_eq!(
        spill.peaks(),
        SpillPeaks {
            bytes: 1_000,
            blocks: 2,
            disk_bytes: 1_100,
        }
    );
}

/// Bytes of every file of `directory`.
fn directory_bytes(directory: &std::path::Path) -> u64 {
    let mut total_bytes = 0;
    for entry in fs::read_dir(directory).unwrap() {
        total_bytes += entry.unwrap().metadata().unwrap().len();
    }
    total_bytes
}

/// Blocks written and read back in a rolling way, as when the validation is the slower side and the
/// window stays full.
#[test]
fn derived_a_rolling_spill_takes_no_more_disk_than_its_waiting_blocks_and_one_segment() {
    let directory = TestDirectory::new("rolling");
    let mut spill = BlockSpill::in_directory(&directory.0).unwrap();
    let block_bytes = 256 * 1024;
    let waiting_at_once = 10;
    let mut waiting = std::collections::VecDeque::new();
    let mut worst_excess_bytes = 0_i128;

    for seed in 0..400_u32 {
        let block = block_of(u8::try_from(seed % 251).unwrap(), block_bytes);
        waiting.push_back(spill.write(&block).unwrap());
        if waiting.len() > waiting_at_once {
            spill.read(waiting.pop_front().unwrap()).unwrap();
        }
        let waiting_bytes = i128::try_from(waiting.len() * block_bytes).unwrap();
        let on_disk = i128::from(directory_bytes(&directory.0));
        worst_excess_bytes = worst_excess_bytes.max(on_disk - waiting_bytes);
    }

    assert!(
        worst_excess_bytes <= i128::from(SPILL_SEGMENT_BYTES),
        "the spill held {worst_excess_bytes} bytes more than its waiting blocks"
    );
}

/// Identifiers that no block's bytes would give: what comes back was written, not hashed again.
fn made_up_identifiers(count: u8) -> Vec<TransactionIdentifiers> {
    let mut identifiers = Vec::new();
    for number in 0..count {
        identifiers.push(TransactionIdentifiers {
            txid: Txid::from_hash(Hash256::from_bytes([number; 32])),
            wtxid: Wtxid::from_hash(Hash256::from_bytes([number.wrapping_add(100); 32])),
        });
    }
    identifiers
}

#[test]
fn passing_a_block_comes_back_with_the_identifiers_written_with_it() {
    let directory = TestDirectory::new("identifiers");
    let mut spill = BlockSpill::in_directory(&directory.0).unwrap();
    let identifiers = made_up_identifiers(7);
    let before = spill.write(&block_of(1, 90)).unwrap();
    let identified = spill
        .write_identified(&block_of(2, 500), &identifiers)
        .unwrap();
    let after = spill.write(&block_of(3, 70)).unwrap();

    let content = spill.read_content(identified).unwrap();

    assert_eq!(content.block_bytes, block_of(2, 500));
    assert_eq!(content.identifiers, Some(identifiers));
    assert_eq!(spill.read(before).unwrap(), block_of(1, 90));
    assert_eq!(spill.read(after).unwrap(), block_of(3, 70));
}

/// A wrong identifier would name another coin: it is refused as a wrong byte of the block is.
#[test]
fn breaking_an_identifier_damaged_on_the_disk_is_refused() {
    let directory = TestDirectory::new("identifiers-damaged");
    let mut spill = BlockSpill::in_directory(&directory.0).unwrap();
    let block = block_of(4, 300);
    let spilled = spill
        .write_identified(&block, &made_up_identifiers(2))
        .unwrap();
    let mut on_disk = fs::read(directory.spill_path()).unwrap();
    on_disk[block.len()] ^= 0x01;
    fs::write(directory.spill_path(), &on_disk).unwrap();

    let refused = spill.read_content(spilled).unwrap_err();

    assert_eq!(
        refused,
        SpillError {
            path: directory.spill_path(),
            operation: "checking a block read back",
            kind: io::ErrorKind::InvalidData,
        }
    );
}

#[test]
fn neutral_a_block_written_without_identifiers_comes_back_without() {
    let directory = TestDirectory::new("no-identifiers");
    let mut spill = BlockSpill::in_directory(&directory.0).unwrap();
    let spilled = spill.write(&block_of(5, 200)).unwrap();

    assert_eq!(spill.read_content(spilled).unwrap().identifiers, None);
}

/// The room taken counts the identifiers, and is given back whole.
#[test]
fn derived_the_identifiers_count_in_the_room_taken() {
    let directory = TestDirectory::new("identifiers-room");
    let mut spill = BlockSpill::in_directory(&directory.0).unwrap();

    let spilled = spill
        .write_identified(&block_of(6, 100), &made_up_identifiers(3))
        .unwrap();

    let room_bytes = 100 + 3 * 64;
    assert_eq!(spill.peaks().bytes, room_bytes);
    spill.read_content(spilled).unwrap();
    assert_eq!(spill.waiting_bytes, 0);
    assert!(!directory.spill_path().exists());
}
