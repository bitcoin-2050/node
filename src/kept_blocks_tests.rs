use std::fs;
use std::path::PathBuf;

use super::{
    FILE_MAGIC, KEPT_BLOCKS_FILE_NAME, Keeping, KeptBlocks, KeptTotals, TEMPORARY_FILE_NAME,
};

/// A directory of its own for the test `name`.
fn scratch(name: &str) -> PathBuf {
    let directory = crate::test_folders::own_folder()
        .join(format!("node-kept-blocks-{name}-{}", std::process::id()));
    fs::remove_dir_all(&directory).ok();
    fs::create_dir_all(&directory).unwrap();
    directory
}

/// Three blocks of different lengths, whose bytes are easily found in a file.
fn blocks() -> Vec<Vec<u8>> {
    vec![vec![0x11; 100], vec![0x22; 1], vec![0x33; 5_000]]
}

fn keep(kept: &KeptBlocks, blocks: &[Vec<u8>]) -> KeptTotals {
    let mut writer = kept.start().unwrap();
    for block_bytes in blocks {
        assert_eq!(writer.add(block_bytes).unwrap(), Keeping::Kept);
    }
    writer.finish().unwrap()
}

/// Every block the file gives before its end.
fn read_all(kept: &KeptBlocks) -> Vec<Vec<u8>> {
    let mut reader = kept.take().unwrap().unwrap();
    let mut read = Vec::new();
    while let Some(block_bytes) = reader.next_block().unwrap() {
        read.push(block_bytes);
    }
    read
}

#[test]
fn passing_the_blocks_kept_are_read_back_in_order() {
    let directory = scratch("round-trip");
    let kept = KeptBlocks::in_directory(&directory);

    let totals = keep(&kept, &blocks());

    assert_eq!(
        totals,
        KeptTotals {
            block_count: 3,
            bytes: 5_101
        }
    );
    assert_eq!(read_all(&kept), blocks());
    fs::remove_dir_all(&directory).unwrap();
}

#[test]
fn breaking_a_cut_file_gives_the_blocks_before_the_cut() {
    let directory = scratch("cut");
    let kept = KeptBlocks::in_directory(&directory);
    keep(&kept, &blocks());
    let whole = fs::read(kept.path()).unwrap();

    fs::write(kept.path(), &whole[..whole.len() - 1]).unwrap();

    assert_eq!(read_all(&kept), blocks()[..2]);
    fs::remove_dir_all(&directory).unwrap();
}

/// A length no block has ends the reading before anything is allocated for it.
#[test]
fn breaking_a_length_beyond_any_block_ends_the_reading() {
    let directory = scratch("length");
    let kept = KeptBlocks::in_directory(&directory);
    let mut contents = FILE_MAGIC.to_vec();
    contents.extend_from_slice(&[0; 8]);
    contents.extend_from_slice(&u32::MAX.to_le_bytes());

    fs::write(kept.path(), contents).unwrap();

    assert_eq!(read_all(&kept), Vec::<Vec<u8>>::new());
    fs::remove_dir_all(&directory).unwrap();
}

#[test]
fn neutral_a_file_of_another_kind_or_none_is_no_file() {
    let directory = scratch("other");
    let kept = KeptBlocks::in_directory(&directory);
    assert!(kept.take().unwrap().is_none());

    fs::write(kept.path(), b"another file, long enough to hold a header").unwrap();
    assert!(kept.take().unwrap().is_none());
    fs::write(kept.path(), b"short").unwrap();
    assert!(kept.take().unwrap().is_none());
    fs::remove_dir_all(&directory).unwrap();
}

/// What was written goes once read, and without a block nothing is written.
#[test]
fn inverse_the_file_goes_once_taken_and_none_is_left_without_a_block() {
    let directory = scratch("taken");
    let kept = KeptBlocks::in_directory(&directory);
    keep(&kept, &blocks());

    let reader = kept.take().unwrap();

    assert!(reader.is_some());
    assert!(!directory.join(KEPT_BLOCKS_FILE_NAME).exists());
    assert_eq!(keep(&kept, &[]), KeptTotals::default());
    assert_eq!(fs::read_dir(&directory).unwrap().count(), 0);
    fs::remove_dir_all(&directory).unwrap();
}

#[test]
fn derived_the_file_is_masked_and_bounded() {
    let directory = scratch("masked");
    let kept = KeptBlocks::in_directory(&directory).with_most_bytes(150);
    let mut writer = kept.start().unwrap();

    let mut outcomes = Vec::new();
    for block_bytes in blocks() {
        outcomes.push(writer.add(&block_bytes).unwrap());
    }

    assert_eq!(outcomes, [Keeping::Kept, Keeping::Kept, Keeping::Full]);
    assert_eq!(writer.finish().unwrap().block_count, 2);
    let written = fs::read(kept.path()).unwrap();
    let is_in_clear = written.windows(16).any(|window| window == [0x11; 16]);
    assert!(!is_in_clear);
    fs::remove_dir_all(&directory).unwrap();
}

/// A node killed while it writes leaves a file under its temporary name, a writing given up none:
/// either way, nothing stays after the next start.
#[test]
fn breaking_a_writing_cut_short_leaves_nothing() {
    let directory = scratch("cut-writing");
    let kept = KeptBlocks::in_directory(&directory);
    let temporary_path = directory.join(TEMPORARY_FILE_NAME);

    let mut given_up = kept.start().unwrap();
    given_up.add(&[0x11; 100]).unwrap();
    assert!(temporary_path.exists());
    drop(given_up);
    assert!(!temporary_path.exists());

    fs::write(&temporary_path, [0x11; 100]).unwrap();
    assert!(kept.take().unwrap().is_none());
    assert_eq!(fs::read_dir(&directory).unwrap().count(), 0);
    fs::remove_dir_all(&directory).unwrap();
}

/// A place where the file cannot be written, read or replaced: the error says what was being done,
/// and to which file.
#[test]
fn breaking_a_place_that_takes_no_file_is_named() {
    let directory = scratch("no-place");
    let nowhere = KeptBlocks::in_directory(&directory.join("nowhere"));
    let in_the_way = KeptBlocks::in_directory(&directory);
    fs::create_dir_all(in_the_way.path().join("something")).unwrap();
    let mut writer = in_the_way.start().unwrap();
    writer.add(&[1; 10]).unwrap();
    let name_of = |kept: &KeptBlocks, name: &str| kept.directory.join(name).display().to_string();

    let not_created = nowhere.start().unwrap_err();
    let not_renamed = writer.finish().unwrap_err();
    let not_taken = in_the_way.take().unwrap_err();

    let creating = format!(
        "blocks kept for the next start, creating {}: entity not found",
        name_of(&nowhere, TEMPORARY_FILE_NAME)
    );
    assert_eq!(not_created.to_string(), creating);
    assert_eq!(not_renamed.operation, "renaming");
    assert_eq!(not_renamed.path, directory.join(TEMPORARY_FILE_NAME));
    assert_eq!(not_taken.path, in_the_way.path());
    assert!(!directory.join(TEMPORARY_FILE_NAME).exists());
    fs::remove_dir_all(&directory).unwrap();
}
