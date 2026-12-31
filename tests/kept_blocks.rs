//! The file that keeps, from a stop to the next start, the blocks received ahead of their turn:
//! cut, damaged or replaced.

#[path = "../src/test_folders.rs"]
mod test_folders;

use std::fs;
use std::path::PathBuf;

use bitcoin2050::kept_blocks::{KEPT_BLOCKS_FILE_NAME, KeptBlocks};

/// Three blocks of unlike lengths: what they hold is judged by the download, not here.
const BLOCKS: [&[u8]; 3] = [&[1; 81], &[2; 200], &[3; 1_000]];
const CHANGED_BITS: u8 = 0xff;
const NO_BLOCK: [Vec<u8>; 0] = [];

/// A directory of the test's own, removed with it.
struct TestDirectory {
    path: PathBuf,
}

impl TestDirectory {
    fn new(name: &str) -> TestDirectory {
        let path = test_folders::own_folder().join(format!("kept-{}-{name}", std::process::id()));
        fs::create_dir_all(&path).unwrap();
        TestDirectory { path }
    }

    fn kept_blocks(&self) -> KeptBlocks {
        KeptBlocks::in_directory(&self.path)
    }

    fn file_names(&self) -> Vec<String> {
        let entries = fs::read_dir(&self.path).unwrap();
        entries
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect()
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        // Left behind when it fails: a directory of the system's temporary ones.
        fs::remove_dir_all(&self.path).ok();
    }
}

fn keep(kept_blocks: &KeptBlocks, blocks: &[&[u8]]) {
    let mut writer = kept_blocks.start().unwrap();
    for block in blocks {
        writer.add(block).unwrap();
    }
    writer.finish().unwrap();
}

fn taken(kept_blocks: &KeptBlocks) -> Vec<Vec<u8>> {
    let mut blocks = Vec::new();
    let Some(mut reader) = kept_blocks.take().unwrap() else {
        return blocks;
    };
    while let Some(block) = reader.next_block().unwrap() {
        blocks.push(block);
    }
    blocks
}

/// The blocks read from `contents` in place of the file.
fn taken_from(directory: &TestDirectory, contents: &[u8]) -> Vec<Vec<u8>> {
    fs::write(directory.path.join(KEPT_BLOCKS_FILE_NAME), contents).unwrap();
    taken(&directory.kept_blocks())
}

#[test]
fn passing_the_blocks_kept_come_back_once() {
    let directory = TestDirectory::new("once");
    let kept_blocks = directory.kept_blocks();
    keep(&kept_blocks, &BLOCKS);

    assert_eq!(taken(&kept_blocks), BLOCKS);
    assert_eq!(taken(&kept_blocks), NO_BLOCK);
}

/// A disk that fills up, or a `kill -9` during the stop, ends the writing half-way: up to 512 MiB,
/// on a disk that has no place left.
#[test]
fn breaking_a_writing_cut_short_leaves_nothing_after_the_next_start() {
    let directory = TestDirectory::new("cut-short");
    let kept_blocks = directory.kept_blocks();
    let mut writer = kept_blocks.start().unwrap();
    writer.add(BLOCKS[0]).unwrap();
    drop(writer);

    assert_eq!(taken(&kept_blocks), NO_BLOCK);

    assert_eq!(directory.file_names(), Vec::<String>::new());
}

/// Cut anywhere, the file gives the blocks that are whole, and no other.
#[test]
fn breaking_a_file_cut_anywhere_gives_its_first_blocks_alone() {
    let directory = TestDirectory::new("cut");
    keep(&directory.kept_blocks(), &BLOCKS);
    let contents = fs::read(directory.path.join(KEPT_BLOCKS_FILE_NAME)).unwrap();

    for length in 0..contents.len() {
        let blocks = taken_from(&directory, &contents[..length]);

        assert!(blocks.len() < BLOCKS.len(), "cut at {length}");
        assert_eq!(blocks, BLOCKS[..blocks.len()], "cut at {length}");
    }
}

/// Whatever byte is changed, the reading ends, and gives no block longer than the largest.
#[test]
fn breaking_any_byte_changed_never_stops_the_node() {
    let directory = TestDirectory::new("changed");
    keep(&directory.kept_blocks(), &BLOCKS);
    let contents = fs::read(directory.path.join(KEPT_BLOCKS_FILE_NAME)).unwrap();

    for position in 0..contents.len() {
        let mut changed = contents.clone();
        changed[position] ^= CHANGED_BITS;

        let blocks = taken_from(&directory, &changed);

        assert!(blocks.iter().map(Vec::len).sum::<usize>() < changed.len());
    }
}

#[test]
fn neutral_a_file_that_is_something_else_gives_no_block() {
    let directory = TestDirectory::new("other");

    assert_eq!(taken_from(&directory, b""), NO_BLOCK);
    assert_eq!(taken_from(&directory, &[0xff; 4_096]), NO_BLOCK);
}

/// A second stop keeps what it holds, not what the first one held.
#[test]
fn inverse_a_second_stop_replaces_what_the_first_one_kept() {
    let directory = TestDirectory::new("twice");
    let kept_blocks = directory.kept_blocks();

    keep(&kept_blocks, &BLOCKS);
    keep(&kept_blocks, &BLOCKS[1..]);

    assert_eq!(taken(&kept_blocks), BLOCKS[1..]);
}

/// The blocks are masked on the disk, as every file the node writes.
#[test]
fn derived_no_block_is_readable_in_the_file() {
    let directory = TestDirectory::new("masked");
    keep(&directory.kept_blocks(), &BLOCKS);
    let contents = fs::read(directory.path.join(KEPT_BLOCKS_FILE_NAME)).unwrap();

    for block in BLOCKS {
        let is_readable = contents.windows(block.len()).any(|part| part == block);
        assert!(!is_readable);
    }
}
