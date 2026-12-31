//! The files of the index.
//!
//! - `heights.dat`: the record of each block of the chain, at the place of its height.
//! - `gone.dat`: the records of the blocks that left the chain, one after the other.
//! - `best.dat`: the last block whose record is on the disk for sure, and the set of coins after it. The set is too
//!   long to be in every record. Then, in the same form, the blocks after which the state of the node was written last: a
//!   node that is killed starts again from one of them, under the last block of the index.
//!
//! A node killed at any time starts again from `best.dat`: the records above it are written again, the same.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{self, ErrorKind, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use bitcoin2050_primitives::BlockHash;
use bitcoin2050_utxo_store::held_files;

use super::record::{BlockRecord, CHECK_BYTES, RECORD_BYTES, check_of};
use super::{COIN_STATS_INDEX_NAME, INDEX_DIRECTORY};
use crate::rpc::coin_stats::{MUHASH_NUMBER_BYTES, MuHash};
use crate::services::chain_view::{ChainEntry, ChainPlace};
use crate::system_files::{PositionedBytes, naming, replace_file, write_all_at};
use crate::unwritten_end::{is_never_written, is_rest_never_written};

const HEIGHTS_FILE_NAME: &str = "heights.dat";
const GONE_FILE_NAME: &str = "gone.dat";
pub(super) const BEST_FILE_NAME: &str = "best.dat";
/// The bytes of a block in `best.dat`: its record, the set after it, and what tells both whole.
const BEST_BLOCK_BYTES: usize = RECORD_BYTES + MUHASH_NUMBER_BYTES + CHECK_BYTES;
/// The blocks kept beside the last one: the write of the state after the newer one may not have ended.
const RESTART_BLOCKS_KEPT: usize = 2;

/// The last block of the index, and the set of coins after it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct BestBlock {
    pub(super) record: BlockRecord,
    pub(super) set: MuHash,
}

/// What stands where the record of a block is looked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kept {
    /// Its record.
    Record(BlockRecord),
    /// No record of it.
    Nothing,
    /// Bytes that are not a record, where its own may have been: the disk changed them, or they were never written
    /// whole.
    Unreadable,
}

#[derive(Debug)]
pub(super) struct IndexFiles {
    heights: File,
    gone: File,
    gone_length_bytes: u64,
    /// Reorganizations are rare and short: these stay in memory.
    gone_records: HashMap<BlockHash, BlockRecord>,
    /// The records of `gone.dat` that did not read at the opening.
    unreadable_gone_records: u64,
    best_path: PathBuf,
    /// The blocks that the node may start again from, the older first.
    restart_blocks: Vec<BestBlock>,
}

impl IndexFiles {
    /// Opens the files in `directory`, made if they are not there.
    pub(super) fn open(directory: &Path) -> io::Result<IndexFiles> {
        std::fs::create_dir_all(directory).map_err(naming(directory))?;
        let mut files = IndexFiles {
            heights: open_file(&directory.join(HEIGHTS_FILE_NAME))?,
            gone: open_file(&directory.join(GONE_FILE_NAME))?,
            gone_length_bytes: 0,
            gone_records: HashMap::new(),
            unreadable_gone_records: 0,
            best_path: directory.join(BEST_FILE_NAME),
            restart_blocks: Vec::new(),
        };
        files.read_gone_records()?;
        files.restart_blocks = files.read_restart_blocks()?;
        if files.is_unread()? {
            crate::log_warning!(
                "{COIN_STATS_INDEX_NAME}: {} does not read, or a later version of the node wrote it: the index is made again",
                files.best_path.display()
            );
        }
        if files.unreadable_gone_records > 0 {
            crate::log_warning!(
                "{COIN_STATS_INDEX_NAME}: {} records of {GONE_FILE_NAME}, of blocks that left the chain, do not read. Stop the node and delete {INDEX_DIRECTORY} in the data directory: it makes the index again",
                files.unreadable_gone_records
            );
        }
        Ok(files)
    }

    fn read_gone_records(&mut self) -> io::Result<()> {
        while let Some(bytes) = read_record_at(&self.gone, self.gone_length_bytes)? {
            match BlockRecord::of_bytes(&bytes) {
                Some(record) => {
                    self.gone_records.insert(record.block_hash, record);
                }
                // The next record takes its place.
                None if self.is_cut_short(&bytes)? => return Ok(()),
                None => {
                    self.unreadable_gone_records = self.unreadable_gone_records.saturating_add(1);
                }
            }
            self.gone_length_bytes = self.gone_length_bytes.saturating_add(record_length());
        }
        Ok(())
    }

    /// Whether a power cut explains why the record `bytes`, the next one of `gone.dat`, does not read: its end was never written, nor
    /// anything after it ([`crate::unwritten_end`]).
    fn is_cut_short(&self, bytes: &[u8; RECORD_BYTES]) -> io::Result<bool> {
        let (_content, check) = bytes.split_at(RECORD_BYTES - CHECK_BYTES);
        if !is_never_written(check) {
            return Ok(false);
        }
        let next_offset_bytes = self.gone_length_bytes.saturating_add(record_length());
        let rest_bytes = self
            .gone
            .metadata()?
            .len()
            .saturating_sub(next_offset_bytes);
        let mut rest = &self.gone;
        rest.seek(SeekFrom::Start(next_offset_bytes))?;
        is_rest_never_written(&mut rest, rest_bytes)
    }

    /// The last block written for sure; `None` for a new index, and for one whose files do not agree.
    pub(super) fn best(&self) -> io::Result<Option<BestBlock>> {
        let bytes = self.read_best_file()?;
        self.whole_block_of(bytes.get(..BEST_BLOCK_BYTES).unwrap_or(&[]))
    }

    /// Whether `best.dat` is there, and no block that it names reads.
    fn is_unread(&self) -> io::Result<bool> {
        let names_a_block = !self.restart_blocks.is_empty() || self.best()?.is_some();
        Ok(!names_a_block && !self.read_best_file()?.is_empty())
    }

    fn read_restart_blocks(&self) -> io::Result<Vec<BestBlock>> {
        let bytes = self.read_best_file()?;
        let mut blocks = Vec::new();
        let (whole_blocks, _rest) = bytes.as_chunks::<BEST_BLOCK_BYTES>();
        for block_bytes in whole_blocks.iter().skip(1) {
            blocks.extend(self.whole_block_of(block_bytes)?);
        }
        Ok(blocks)
    }

    /// The bytes of `best.dat`, none when it is not there.
    fn read_best_file(&self) -> io::Result<Vec<u8>> {
        match held_files::read(&self.best_path) {
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(Vec::new()),
            read => read.map_err(naming(&self.best_path)),
        }
    }

    /// The block written as `block_bytes`, if its record is in the files too.
    fn whole_block_of(&self, block_bytes: &[u8]) -> io::Result<Option<BestBlock>> {
        let Some((record, set)) = best_of_bytes(block_bytes) else {
            return Ok(None);
        };
        let written = self.record_of(&record.block_hash, record.height)?;
        Ok((written == Some(record)).then_some(BestBlock { record, set }))
    }

    /// The blocks that the node may start again from, the older first.
    pub(super) fn restart_blocks(&self) -> &[BestBlock] {
        &self.restart_blocks
    }

    /// Keeps `block`, after which the state of the node is written: the next commit brings it to the disk.
    pub(super) fn keep_for_a_restart(&mut self, block: &BestBlock) {
        self.restart_blocks.push(block.clone());
        let too_many = self
            .restart_blocks
            .len()
            .saturating_sub(RESTART_BLOCKS_KEPT);
        self.restart_blocks.drain(..too_many);
    }

    /// The record of the block `block_hash` of height `height`, whether it is on the chain or gone from it.
    pub(super) fn record_of(
        &self,
        block_hash: &BlockHash,
        height: u32,
    ) -> io::Result<Option<BlockRecord>> {
        let at_height = self.record_at(height)?;
        let is_its_own = |record: &BlockRecord| record.block_hash == *block_hash;
        Ok(at_height
            .filter(is_its_own)
            .or_else(|| self.gone_records.get(block_hash).copied()))
    }

    /// The record of the block of the chain at `height`.
    pub(super) fn record_at(&self, height: u32) -> io::Result<Option<BlockRecord>> {
        let bytes = read_record_at(&self.heights, offset_of(height))?;
        Ok(bytes.and_then(|bytes| BlockRecord::of_bytes(&bytes)))
    }

    /// What is kept of `entry`, on the chain or gone from it.
    pub(super) fn kept_of(&self, entry: &ChainEntry) -> io::Result<Kept> {
        let bytes_at_height = read_record_at(&self.heights, offset_of(entry.height))?;
        let at_height = bytes_at_height.map(|bytes| BlockRecord::of_bytes(&bytes));
        if let Some(Some(record)) = at_height
            && record.block_hash == entry.block_hash
        {
            return Ok(Kept::Record(record));
        }
        if let Some(record) = self.gone_records.get(&entry.block_hash) {
            return Ok(Kept::Record(*record));
        }
        let is_unreadable = match entry.place {
            ChainPlace::Active => at_height == Some(None),
            ChainPlace::OffChain(_) => self.unreadable_gone_records > 0,
        };
        if is_unreadable {
            Ok(Kept::Unreadable)
        } else {
            Ok(Kept::Nothing)
        }
    }

    pub(super) fn write(&self, record: &BlockRecord) -> io::Result<()> {
        write_all_at(&self.heights, &record.to_bytes(), offset_of(record.height))
    }

    /// Keeps `record`, whose block left the chain, before another takes its height.
    pub(super) fn keep_gone(&mut self, record: &BlockRecord) -> io::Result<()> {
        write_all_at(&self.gone, &record.to_bytes(), self.gone_length_bytes)?;
        self.gone_length_bytes = self.gone_length_bytes.saturating_add(record_length());
        self.gone_records.insert(record.block_hash, *record);
        Ok(())
    }

    /// Brings every record to the disk, then says that the index is good up to `best`.
    pub(super) fn commit(&self, best: &BestBlock) -> io::Result<()> {
        self.gone.sync_data()?;
        self.heights.sync_data()?;
        let mut bytes = best_to_bytes(best);
        for block in &self.restart_blocks {
            bytes.extend_from_slice(&best_to_bytes(block));
        }
        replace_file(&self.best_path, &bytes)
    }

    /// The index starts again from the first block: what is written is not trusted any more.
    pub(super) fn forget_best(&mut self) -> io::Result<()> {
        self.restart_blocks.clear();
        match held_files::remove_file(&self.best_path) {
            Err(error) if error.kind() != ErrorKind::NotFound => Err(error),
            Ok(()) | Err(_) => Ok(()),
        }
    }
}

fn open_file(path: &Path) -> io::Result<File> {
    held_files::open_with(
        OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false),
        path,
    )
    .map_err(naming(path))
}

/// The bytes of a record at `offset_bytes`; `None` when the file ends before its last one.
fn read_record_at(file: &File, offset_bytes: u64) -> io::Result<Option<[u8; RECORD_BYTES]>> {
    let mut bytes = [0_u8; RECORD_BYTES];
    match file.read_exact_at(&mut bytes, offset_bytes) {
        Ok(()) => Ok(Some(bytes)),
        Err(error) if error.kind() == ErrorKind::UnexpectedEof => Ok(None),
        Err(error) => Err(error),
    }
}

fn offset_of(height: u32) -> u64 {
    u64::from(height).saturating_mul(record_length())
}

const fn record_length() -> u64 {
    RECORD_BYTES as u64
}

/// The record of the last block, the set, then what tells a file written whole.
fn best_to_bytes(best: &BestBlock) -> Vec<u8> {
    let mut bytes = best.record.to_bytes();
    bytes.extend_from_slice(&best.set.to_bytes());
    let check = check_of(&bytes);
    bytes.extend_from_slice(&check);
    bytes
}

fn best_of_bytes(bytes: &[u8]) -> Option<(BlockRecord, MuHash)> {
    let (record_bytes, rest) = bytes.split_first_chunk::<RECORD_BYTES>()?;
    let (product_bytes, check) = rest.split_first_chunk::<MUHASH_NUMBER_BYTES>()?;
    let content = bytes.get(..RECORD_BYTES + MUHASH_NUMBER_BYTES)?;
    if check != check_of(content) {
        return None;
    }
    let record = BlockRecord::of_bytes(record_bytes)?;
    let set = MuHash::of_bytes(product_bytes);
    (set.finalize() == record.digest).then_some((record, set))
}
