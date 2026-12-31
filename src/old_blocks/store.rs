//! The old blocks brought back, one file each, the longest unread deleted first.

use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::SystemTime;

use bitcoin2050_block_codec::{
    BlockCompression, BlockLayout, CompressionLevel, MAX_RECORD_SIZE_BYTES, RecordError,
    read_stored_block, store_block,
};
use bitcoin2050_primitives::{BlockHash, BlockHeader, ByteReader, Hash256};
use bitcoin2050_utxo_store::held_files;

use crate::archive::small_files::read_bounded_bytes;
use crate::system_files::naming;

/// The directory of the old blocks, beside the node's state.
const DIRECTORY: &str = "old-blocks";
/// The name of a block's file: its hash as it is shown, then this.
const FILE_EXTENSION: &str = "block";
/// The same while it is written.
const PARTIAL_EXTENSION: &str = "partial";
/// Fast rather than small: a block stays here a while only.
const COMPRESSION_LEVEL: i32 = 1;

/// Why a block could not be kept.
#[derive(Debug)]
pub enum KeepError {
    /// The disk refused.
    Disk { path: PathBuf, source: io::Error },
    /// The bytes are more than a block can be.
    Record(RecordError),
    /// The block alone takes more than the place given to all of them.
    LargerThanTheSpace { record_bytes: u64, space_bytes: u64 },
}

impl fmt::Display for KeepError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeepError::Disk { path, source } => write!(formatter, "{}: {source}", path.display()),
            KeepError::Record(error) => write!(formatter, "{error}"),
            KeepError::LargerThanTheSpace {
                record_bytes,
                space_bytes,
            } => write!(
                formatter,
                "the block takes {record_bytes} bytes, and the old blocks have {space_bytes} (-oldblockspace)"
            ),
        }
    }
}

impl std::error::Error for KeepError {}

/// A block kept.
#[derive(Debug, Clone, Copy)]
struct KeptBlock {
    file_bytes: u64,
    /// When it was last read or written, in the order of the reads: the lowest goes first.
    last_use: u64,
}

#[derive(Debug, Default)]
struct KeptBlocks {
    blocks: HashMap<BlockHash, KeptBlock>,
    total_bytes: u64,
    next_use: u64,
}

impl KeptBlocks {
    fn note_use(&mut self) -> u64 {
        self.next_use = self.next_use.saturating_add(1);
        self.next_use
    }

    fn insert(&mut self, block_hash: BlockHash, file_bytes: u64) {
        self.remove(&block_hash);
        let last_use = self.note_use();
        let kept = KeptBlock {
            file_bytes,
            last_use,
        };
        self.blocks.insert(block_hash, kept);
        self.total_bytes = self.total_bytes.saturating_add(file_bytes);
    }

    fn remove(&mut self, block_hash: &BlockHash) {
        if let Some(removed) = self.blocks.remove(block_hash) {
            self.total_bytes = self.total_bytes.saturating_sub(removed.file_bytes);
        }
    }

    fn longest_unused(&self) -> Option<BlockHash> {
        let oldest = self
            .blocks
            .iter()
            .min_by_key(|(_block_hash, kept)| kept.last_use);
        oldest.map(|(block_hash, _kept)| *block_hash)
    }
}

/// The old blocks kept on the disk, within a bound. Nothing is created before the first one.
#[derive(Debug)]
pub struct OldBlockStore {
    directory: PathBuf,
    space_bytes: u64,
    kept: Mutex<KeptBlocks>,
}

impl OldBlockStore {
    /// The blocks kept beside `state_file` by an earlier run, brought within `space_bytes`.
    ///
    /// # Errors
    ///
    /// The disk's, for a directory that is there and does not read.
    pub fn open(state_file: &Path, space_bytes: u64) -> io::Result<OldBlockStore> {
        let state_directory = state_file.parent().unwrap_or_else(|| Path::new("."));
        let store = OldBlockStore {
            directory: state_directory.join(DIRECTORY),
            space_bytes,
            kept: Mutex::new(KeptBlocks::default()),
        };
        for (_written_at, block_hash, file_bytes) in store.files_by_age()? {
            store.lock().insert(block_hash, file_bytes);
        }
        store.make_room();
        Ok(store)
    }

    /// The files an earlier run left, the oldest first; those it did not finish are deleted.
    fn files_by_age(&self) -> io::Result<Vec<(SystemTime, BlockHash, u64)>> {
        let entries = match fs::read_dir(&self.directory) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(naming(&self.directory)(error)),
        };
        let mut found = Vec::new();
        for entry in entries {
            let entry = entry?;
            let path = entry.path();
            if path
                .extension()
                .is_some_and(|extension| extension == PARTIAL_EXTENSION)
            {
                delete(&path);
                continue;
            }
            let Some(block_hash) = block_hash_of(&path) else {
                continue;
            };
            let metadata = entry.metadata()?;
            let written_at = metadata.modified().unwrap_or(SystemTime::UNIX_EPOCH);
            found.push((written_at, block_hash, metadata.len()));
        }
        found.sort_by_key(|(written_at, _block_hash, _file_bytes)| *written_at);
        Ok(found)
    }

    /// Whether the block `block_hash` is kept.
    #[must_use]
    pub fn contains(&self, block_hash: &BlockHash) -> bool {
        self.lock().blocks.contains_key(block_hash)
    }

    /// The bytes the files take.
    #[must_use]
    pub fn used_bytes(&self) -> u64 {
        self.lock().total_bytes
    }

    /// Keeps `block_bytes`, the block `block_hash`, those unread for the longest deleted to make
    /// room.
    ///
    /// # Errors
    ///
    /// [`KeepError`].
    pub fn keep(&self, block_hash: &BlockHash, block_bytes: &[u8]) -> Result<(), KeepError> {
        let compression = CompressionLevel::new(COMPRESSION_LEVEL)
            .map_or(BlockCompression::None, BlockCompression::Zstd);
        let record = store_block(block_bytes, BlockLayout::Serialized, compression)
            .map_err(KeepError::Record)?
            .record;
        let record_bytes = u64::try_from(record.len()).unwrap_or(u64::MAX);
        if record_bytes > self.space_bytes {
            return Err(KeepError::LargerThanTheSpace {
                record_bytes,
                space_bytes: self.space_bytes,
            });
        }
        self.write(block_hash, &record)?;
        self.lock().insert(*block_hash, record_bytes);
        self.make_room();
        Ok(())
    }

    /// Writes the file of a block whole. It is not brought to the disk at once: one that a power cut
    /// damages is found by its checksum, and asked for again.
    fn write(&self, block_hash: &BlockHash, record: &[u8]) -> Result<(), KeepError> {
        let refused = |path: &Path| {
            let path = path.to_path_buf();
            move |source| KeepError::Disk { path, source }
        };
        fs::create_dir_all(&self.directory).map_err(refused(&self.directory))?;
        let path = self.path_of(block_hash);
        let partial = path.with_extension(PARTIAL_EXTENSION);
        held_files::write(&partial, record).map_err(refused(&partial))?;
        held_files::rename(&partial, &path).map_err(refused(&path))
    }

    /// The bytes of the block `block_hash`, if it is kept; a file that does not hold it any more is
    /// deleted.
    #[must_use]
    pub fn read(&self, block_hash: &BlockHash) -> Option<Vec<u8>> {
        if !self.contains(block_hash) {
            return None;
        }
        let path = self.path_of(block_hash);
        match read_block_file(&path, block_hash) {
            Ok(block_bytes) => {
                let mut kept = self.lock();
                let last_use = kept.note_use();
                if let Some(block) = kept.blocks.get_mut(block_hash) {
                    block.last_use = last_use;
                }
                Some(block_bytes)
            }
            Err(reason) => {
                crate::log_warning!("old block {}: {reason}; deleted", path.display());
                self.lock().remove(block_hash);
                delete(&path);
                None
            }
        }
    }

    /// Deletes the blocks unread for the longest, until the others are within the bound.
    fn make_room(&self) {
        loop {
            let mut kept = self.lock();
            if kept.total_bytes <= self.space_bytes {
                return;
            }
            let Some(block_hash) = kept.longest_unused() else {
                return;
            };
            kept.remove(&block_hash);
            drop(kept);
            delete(&self.path_of(&block_hash));
        }
    }

    fn path_of(&self, block_hash: &BlockHash) -> PathBuf {
        let name = block_hash.as_hash().to_display_hex();
        self.directory.join(name).with_extension(FILE_EXTENSION)
    }

    fn lock(&self) -> MutexGuard<'_, KeptBlocks> {
        // The blocks and their total change together, without a call that may panic between them.
        self.kept.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The block a file is named after.
fn block_hash_of(path: &Path) -> Option<BlockHash> {
    if path.extension()? != FILE_EXTENSION {
        return None;
    }
    let shown = path.file_stem()?.to_str()?;
    let internal = crate::rpc::params::parse_hash(shown, "block").ok()?;
    Some(BlockHash::from_hash(Hash256::from_bytes(internal)))
}

/// The block in the file at `path`: its record sound, its header the one of `block_hash`. Its
/// transactions were checked before it was written, and the record's checksum covers them.
fn read_block_file(path: &Path, block_hash: &BlockHash) -> Result<Vec<u8>, String> {
    let most_bytes = u64::try_from(MAX_RECORD_SIZE_BYTES).unwrap_or(u64::MAX);
    let record = read_bounded_bytes(path, most_bytes).map_err(|error| error.to_string())?;
    let block_bytes = read_stored_block(&record).map_err(|error| error.to_string())?;
    let header = BlockHeader::decode(&mut ByteReader::new(&block_bytes))
        .map_err(|error| error.to_string())?;
    if header.block_hash() != *block_hash {
        return Err("it holds another block".to_owned());
    }
    Ok(block_bytes)
}

/// Deletes a file; one that stays is counted at the next start.
fn delete(path: &Path) {
    if let Err(error) = held_files::remove_file(path) {
        crate::log_warning!("old block {} not deleted: {error}", path.display());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::ChainName;

    /// A block of `transaction_bytes` that do not compress, after a header of its own: the store looks
    /// at the header only.
    fn block_of(number: u32, transaction_bytes: usize) -> (BlockHash, Vec<u8>) {
        let mut header = ChainName::Regtest.p2p_network().genesis_header();
        header.nonce = number;
        let mut block_bytes = header.encode();
        let mut state = u64::from(number).wrapping_add(1);
        for _ in 0..transaction_bytes {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            block_bytes.push(state.to_be_bytes()[0]);
        }
        (header.block_hash(), block_bytes)
    }

    struct Scratch {
        directory: PathBuf,
    }

    impl Scratch {
        fn new(name: &str) -> Scratch {
            let directory = crate::test_folders::own_folder()
                .join(format!("node-old-blocks-{name}-{}", std::process::id()));
            fs::remove_dir_all(&directory).ok();
            fs::create_dir_all(&directory).unwrap();
            Scratch { directory }
        }

        fn open(&self, space_bytes: u64) -> OldBlockStore {
            OldBlockStore::open(&self.directory.join("state"), space_bytes).unwrap()
        }

        fn files(&self) -> usize {
            fs::read_dir(self.directory.join(DIRECTORY)).map_or(0, Iterator::count)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.directory).ok();
        }
    }

    #[test]
    fn passing_a_block_kept_is_read_back() {
        let scratch = Scratch::new("kept");
        let store = scratch.open(1 << 20);
        let (block_hash, block_bytes) = block_of(1, 5_000);

        store.keep(&block_hash, &block_bytes).unwrap();

        assert!(store.contains(&block_hash));
        assert_eq!(store.read(&block_hash), Some(block_bytes));
    }

    /// A file damaged, or put in the place of another, is deleted: the block is asked for again.
    #[test]
    fn breaking_a_file_that_does_not_hold_its_block_is_deleted() {
        let scratch = Scratch::new("damaged");
        let store = scratch.open(1 << 20);
        let (damaged_hash, damaged_bytes) = block_of(1, 5_000);
        let (replaced_hash, replaced_bytes) = block_of(2, 5_000);
        store.keep(&damaged_hash, &damaged_bytes).unwrap();
        store.keep(&replaced_hash, &replaced_bytes).unwrap();
        fs::copy(store.path_of(&damaged_hash), store.path_of(&replaced_hash)).unwrap();
        let mut record = fs::read(store.path_of(&damaged_hash)).unwrap();
        let middle = record.len() / 2;
        record[middle] ^= 1;
        fs::write(store.path_of(&damaged_hash), record).unwrap();

        assert_eq!(store.read(&damaged_hash), None);
        assert_eq!(store.read(&replaced_hash), None);

        assert!(!store.contains(&damaged_hash));
        assert_eq!(store.used_bytes(), 0);
        assert_eq!(scratch.files(), 0);
    }

    #[test]
    fn breaking_a_block_larger_than_the_space_is_refused() {
        let scratch = Scratch::new("too-large");
        let store = scratch.open(1_000);
        let (block_hash, block_bytes) = block_of(1, 5_000);

        let refusal = store.keep(&block_hash, &block_bytes).unwrap_err();

        assert!(matches!(
            refusal,
            KeepError::LargerThanTheSpace {
                space_bytes: 1_000,
                ..
            }
        ));
        assert_eq!(scratch.files(), 0);
    }

    #[test]
    fn neutral_a_store_opened_and_never_used_writes_nothing() {
        let scratch = Scratch::new("unused");
        let store = scratch.open(1 << 20);
        let (block_hash, _block_bytes) = block_of(1, 10);

        assert_eq!(store.read(&block_hash), None);

        assert!(!scratch.directory.join(DIRECTORY).exists());
    }

    /// The blocks of an earlier run are there again, and what it left unfinished is not.
    #[test]
    fn inverse_a_store_opened_again_has_the_same_blocks() {
        let scratch = Scratch::new("again");
        let (block_hash, block_bytes) = block_of(1, 5_000);
        let used_bytes = {
            let store = scratch.open(1 << 20);
            store.keep(&block_hash, &block_bytes).unwrap();
            store.used_bytes()
        };
        let unfinished = scratch.directory.join(DIRECTORY).join("ab.partial");
        fs::write(&unfinished, b"half").unwrap();

        let store = scratch.open(1 << 20);

        assert_eq!(store.used_bytes(), used_bytes);
        assert_eq!(store.read(&block_hash), Some(block_bytes));
        assert!(!unfinished.exists());
    }

    /// The bound holds whatever comes, and the block just read stays rather than the one left alone.
    #[test]
    fn derived_the_longest_unread_goes_first_and_the_bound_holds() {
        let scratch = Scratch::new("bound");
        let space_bytes = 18_000;
        let store = scratch.open(space_bytes);
        let blocks: Vec<(BlockHash, Vec<u8>)> =
            (1..=3).map(|number| block_of(number, 5_000)).collect();
        for (block_hash, block_bytes) in &blocks {
            store.keep(block_hash, block_bytes).unwrap();
        }
        assert!(store.read(&blocks[0].0).is_some());

        let (fourth_hash, fourth_bytes) = block_of(4, 5_000);
        store.keep(&fourth_hash, &fourth_bytes).unwrap();

        assert!(store.used_bytes() <= space_bytes);
        assert!(store.contains(&blocks[0].0));
        assert!(!store.contains(&blocks[1].0));
        assert!(store.contains(&fourth_hash));
        assert_eq!(scratch.files(), 3);
    }
}
