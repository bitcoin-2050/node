//! Received blocks waiting for their turn, kept on disk once they take too much memory.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::hash::{DefaultHasher, Hasher};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::{fmt, io};

use bitcoin2050_obfuscation::ObfuscationKey;
use bitcoin2050_primitives::{Hash256, TransactionIdentifiers, Txid, Wtxid};
use bitcoin2050_utxo_store::held_files;

use crate::disk_writes::{self, WritePurpose};
use crate::system_files::{PositionedBytes, Refusal, free_bytes_around, write_all_at};

/// The start of a segment's file name, in the state's directory.
pub const SPILL_FILE_PREFIX: &str = "blocks-ahead-";
/// The extension of a segment's file name.
pub const SPILL_FILE_EXTENSION: &str = "spill";
/// Digits of a segment's number in its file name.
const SEGMENT_NUMBER_DIGITS: usize = 6;

/// Memory of the received blocks kept waiting for the blocks before them, their bytes and their
/// decoded form counted together ([`crate::block_memory`]).
pub const SPILL_MEMORY_BUDGET_BYTES: usize = 32 * 1024 * 1024;

/// Bytes of one segment file before the next block opens a new one.
pub const SPILL_SEGMENT_BYTES: u64 = 64 * 1024 * 1024;

/// The bytes of a hash.
const HASH_BYTES: usize = 32;
/// The bytes the identifiers of a transaction take in a segment: its txid, then its wtxid.
const IDENTIFIERS_BYTES: usize = 2 * HASH_BYTES;

/// Where a spilled block lies, and the checksum of its bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpilledBlock {
    segment: u64,
    offset_bytes: u64,
    length_bytes: usize,
    /// How many transactions have their identifiers after the block's bytes: all of them, or none.
    identifier_count: usize,
    /// Kept in memory: a block read back with other bytes is refused.
    checksum: u64,
}

impl SpilledBlock {
    /// Its bytes.
    #[must_use]
    pub fn length_bytes(&self) -> usize {
        self.length_bytes
    }

    fn identifiers_bytes(&self) -> usize {
        self.identifier_count.saturating_mul(IDENTIFIERS_BYTES)
    }

    /// What it takes in its segment.
    fn stored_bytes(&self) -> u64 {
        byte_count_as_offset(self.length_bytes.saturating_add(self.identifiers_bytes()))
    }
}

/// What a segment gives back of a block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpilledContent {
    /// The block's bytes.
    pub block_bytes: Vec<u8>,
    /// The identifiers of its transactions, in block order, if they were written with it.
    pub identifiers: Option<Vec<TransactionIdentifiers>>,
}

/// The most the spill held at once, over its life.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SpillPeaks {
    /// Bytes of blocks waiting.
    pub bytes: u64,
    /// Blocks waiting.
    pub blocks: usize,
    /// Bytes of the segment files on disk: the waiting blocks and the space of the blocks already
    /// read back from segments still waited on.
    pub disk_bytes: u64,
}

/// A failure of the spill's files: a fault of the local storage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpillError {
    /// The segment file, or the directory.
    pub path: PathBuf,
    /// What was being done.
    pub operation: &'static str,
    /// What the operating system reported.
    pub kind: io::ErrorKind,
}

impl fmt::Display for SpillError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "block spill {}: {} failed: {}",
            self.path.display(),
            self.operation,
            Refusal(self.kind)
        )
    }
}

impl std::error::Error for SpillError {}

/// One segment file, and the blocks still waiting in it.
#[derive(Debug)]
struct SpillSegment {
    path: PathBuf,
    /// Shared with who reads a block back on a thread of its own ([`SpilledBytes`]).
    file: Arc<File>,
    end_bytes: u64,
    waiting_blocks: usize,
}

/// The bytes of a spilled block, to be read on another thread than the spill's. The block waits in
/// its segment until [`BlockSpill::forget`].
#[derive(Debug, Clone)]
pub struct SpilledBytes {
    path: PathBuf,
    file: Arc<File>,
    key: ObfuscationKey,
    spilled: SpilledBlock,
}

impl SpilledBytes {
    /// Reads them, checked against their checksum.
    ///
    /// # Errors
    ///
    /// [`SpillError`] when the segment cannot be read, or holds other bytes than the ones written.
    pub fn read(&self) -> Result<SpilledContent, SpillError> {
        let block_length = self.spilled.length_bytes;
        let block_offset = self.spilled.offset_bytes;
        let block_bytes = self.read_part(block_offset, block_length)?;
        // Apart, so that the block's bytes hold no more memory than they need.
        let identifiers_offset = block_offset.saturating_add(byte_count_as_offset(block_length));
        let identifiers_bytes =
            self.read_part(identifiers_offset, self.spilled.identifiers_bytes())?;
        if checksum_of(&block_bytes, &identifiers_bytes) != self.spilled.checksum {
            return Err(SpillError {
                path: self.path.clone(),
                operation: "checking a block read back",
                kind: io::ErrorKind::InvalidData,
            });
        }
        let has_identifiers = self.spilled.identifier_count > 0;
        Ok(SpilledContent {
            block_bytes,
            identifiers: has_identifiers.then(|| identifiers_of(&identifiers_bytes)),
        })
    }

    fn read_part(&self, offset_bytes: u64, length_bytes: usize) -> Result<Vec<u8>, SpillError> {
        let mut part = vec![0_u8; length_bytes];
        self.file
            .read_exact_at(&mut part, offset_bytes)
            .map_err(|error| spill_error(&self.path, "reading a block", &error))?;
        self.key.apply(&mut part, offset_bytes);
        Ok(part)
    }
}

/// The spill of one download.
#[derive(Debug)]
pub struct BlockSpill {
    directory: PathBuf,
    /// The segments some block still waits in, by number.
    segments: BTreeMap<u64, SpillSegment>,
    /// The segment new blocks go to, if it is still open for writing.
    writing_segment: Option<u64>,
    next_segment_number: u64,
    waiting_blocks: usize,
    waiting_bytes: u64,
    disk_bytes: u64,
    peaks: SpillPeaks,
    /// Bytes of received blocks the download keeps in memory before it spills.
    memory_budget_bytes: usize,
    /// Masks the segments, for this download alone.
    key: ObfuscationKey,
    /// The last block written, masked: its memory serves the next one, where a buffer taken for
    /// each block would be given back to the system each time.
    masked_bytes: Vec<u8>,
    /// The bytes a write leaves free on the disk at least.
    least_free_bytes: u64,
}

impl BlockSpill {
    /// The spill of a download in `directory`; every segment an earlier run left there is removed,
    /// never read.
    ///
    /// # Errors
    ///
    /// [`SpillError`] when the directory cannot be listed, a leftover removed, or the key of the
    /// segments drawn.
    pub fn in_directory(directory: &Path) -> Result<BlockSpill, SpillError> {
        remove_leftover_segments(directory)?;
        let key = ObfuscationKey::random().map_err(|_random_source_failed| SpillError {
            path: directory.to_path_buf(),
            operation: "drawing the key of the segments",
            kind: io::ErrorKind::Other,
        })?;
        Ok(BlockSpill {
            directory: directory.to_path_buf(),
            segments: BTreeMap::new(),
            writing_segment: None,
            next_segment_number: 0,
            waiting_blocks: 0,
            waiting_bytes: 0,
            disk_bytes: 0,
            peaks: SpillPeaks::default(),
            memory_budget_bytes: SPILL_MEMORY_BUDGET_BYTES,
            key,
            masked_bytes: Vec::new(),
            least_free_bytes: 0,
        })
    }

    /// The same spill, the download keeping `budget_bytes` of received blocks in memory before it
    /// spills, in place of [`SPILL_MEMORY_BUDGET_BYTES`]: the tests spill from the first block.
    #[must_use]
    pub fn with_memory_budget_bytes(mut self, budget_bytes: usize) -> BlockSpill {
        self.memory_budget_bytes = budget_bytes;
        self
    }

    /// The same spill, which refuses a block rather than leave less than `least_free_bytes` free on
    /// its disk: for a download that can do without it.
    #[must_use]
    pub fn leaving_free(mut self, least_free_bytes: u64) -> BlockSpill {
        self.least_free_bytes = least_free_bytes;
        self
    }

    /// Bytes of received blocks the download keeps in memory before it spills.
    #[must_use]
    pub fn memory_budget_bytes(&self) -> usize {
        self.memory_budget_bytes
    }

    /// Writes the bytes of a block at the end of the segment being written, or of a new one when it
    /// would pass [`SPILL_SEGMENT_BYTES`]; read back with [`BlockSpill::read`].
    ///
    /// # Errors
    ///
    /// [`SpillError`] when a segment cannot be created or written, or when the disk has too little
    /// room left ([`BlockSpill::leaving_free`]).
    pub fn write(&mut self, block_bytes: &[u8]) -> Result<SpilledBlock, SpillError> {
        self.write_identified(block_bytes, &[])
    }

    /// [`BlockSpill::write`], with the `identifiers` of the block's transactions after its bytes: they
    /// come back with it, where hashing them again costs more than the rest of the reading.
    ///
    /// # Errors
    ///
    /// As [`BlockSpill::write`].
    pub fn write_identified(
        &mut self,
        block_bytes: &[u8],
        identifiers: &[TransactionIdentifiers],
    ) -> Result<SpilledBlock, SpillError> {
        let identifiers_bytes = bytes_of_identifiers(identifiers);
        let stored_length = block_bytes.len().saturating_add(identifiers_bytes.len());
        let length_bytes = byte_count_as_offset(stored_length);
        self.check_free_room(length_bytes)?;
        let segment_number = self.segment_with_room_for(length_bytes)?;
        let key = self.key;
        let mut masked_bytes = std::mem::take(&mut self.masked_bytes);
        let segment = self.segment_mut(segment_number, "writing a block")?;
        let offset_bytes = segment.end_bytes;
        masked_bytes.clear();
        masked_bytes.extend_from_slice(block_bytes);
        masked_bytes.extend_from_slice(&identifiers_bytes);
        key.apply(&mut masked_bytes, offset_bytes);
        write_all_at(&segment.file, &masked_bytes, offset_bytes)
            .map_err(|error| spill_error(&segment.path, "writing a block", &error))?;
        disk_writes::count(WritePurpose::BlocksAhead, length_bytes);
        segment.end_bytes = offset_bytes.saturating_add(length_bytes);
        segment.waiting_blocks = segment.waiting_blocks.saturating_add(1);
        self.masked_bytes = masked_bytes;
        self.waiting_blocks = self.waiting_blocks.saturating_add(1);
        self.waiting_bytes = self.waiting_bytes.saturating_add(length_bytes);
        self.disk_bytes = self.disk_bytes.saturating_add(length_bytes);
        self.note_peaks();
        Ok(SpilledBlock {
            segment: segment_number,
            offset_bytes,
            length_bytes: block_bytes.len(),
            identifier_count: identifiers.len(),
            checksum: checksum_of(block_bytes, &identifiers_bytes),
        })
    }

    /// Reads back the bytes of `spilled`, checked against their checksum, and lets go of it.
    ///
    /// # Errors
    ///
    /// [`SpillError`] when the segment is gone, cannot be read or removed, or holds other bytes
    /// than the ones written.
    pub fn read(&mut self, spilled: SpilledBlock) -> Result<Vec<u8>, SpillError> {
        self.read_content(spilled)
            .map(|content| content.block_bytes)
    }

    /// [`BlockSpill::read`], with the identifiers written after the block's bytes.
    ///
    /// # Errors
    ///
    /// As [`BlockSpill::read`].
    pub fn read_content(&mut self, spilled: SpilledBlock) -> Result<SpilledContent, SpillError> {
        let content = self.bytes_of(spilled)?.read()?;
        self.forget(spilled)?;
        Ok(content)
    }

    /// The bytes of `spilled`, for another thread to read; the block still waits here.
    ///
    /// # Errors
    ///
    /// [`SpillError`] when the segment is gone.
    pub fn bytes_of(&mut self, spilled: SpilledBlock) -> Result<SpilledBytes, SpillError> {
        let key = self.key;
        let segment = self.segment_mut(spilled.segment, "reading a block")?;
        Ok(SpilledBytes {
            path: segment.path.clone(),
            file: Arc::clone(&segment.file),
            key,
            spilled,
        })
    }

    /// Lets go of `spilled`, no longer waited for: its segment goes from the disk as soon as no
    /// block waits in it any more.
    ///
    /// # Errors
    ///
    /// [`SpillError`] when the segment is gone or cannot be removed.
    pub fn forget(&mut self, spilled: SpilledBlock) -> Result<(), SpillError> {
        let segment = self.segment_mut(spilled.segment, "letting go of a block")?;
        segment.waiting_blocks = segment.waiting_blocks.saturating_sub(1);
        let is_segment_done = segment.waiting_blocks == 0;
        self.waiting_blocks = self.waiting_blocks.saturating_sub(1);
        self.waiting_bytes = self.waiting_bytes.saturating_sub(spilled.stored_bytes());
        if is_segment_done {
            self.remove_segment(spilled.segment)?;
        }
        Ok(())
    }

    /// The most the spill held at once.
    #[must_use]
    pub fn peaks(&self) -> SpillPeaks {
        self.peaks
    }

    /// The path of segment `number` in the spill's directory.
    #[must_use]
    pub fn segment_path(&self, number: u64) -> PathBuf {
        self.directory.join(segment_file_name(number))
    }

    /// Checks that a write of `length_bytes` leaves the disk the room it was told to.
    fn check_free_room(&self, length_bytes: u64) -> Result<(), SpillError> {
        if self.least_free_bytes == 0 {
            return Ok(());
        }
        let free_bytes = free_bytes_around(&self.directory).map_err(|error| {
            spill_error(&self.directory, "reading the room left on the disk", &error)
        })?;
        let room_needed_bytes = self.least_free_bytes.saturating_add(length_bytes);
        if free_bytes.is_some_and(|free_bytes| free_bytes < room_needed_bytes) {
            return Err(SpillError {
                path: self.directory.clone(),
                operation: "leaving room on the disk",
                kind: io::ErrorKind::StorageFull,
            });
        }
        Ok(())
    }

    /// The number of the segment open for writing with room for `length_bytes`, opening a new one
    /// when the current one would pass [`SPILL_SEGMENT_BYTES`].
    fn segment_with_room_for(&mut self, length_bytes: u64) -> Result<u64, SpillError> {
        if let Some(number) = self.writing_segment
            && let Some(segment) = self.segments.get(&number)
        {
            let would_end_bytes = segment.end_bytes.saturating_add(length_bytes);
            if segment.end_bytes == 0 || would_end_bytes <= SPILL_SEGMENT_BYTES {
                return Ok(number);
            }
        }
        let number = self.next_segment_number;
        self.next_segment_number = self.next_segment_number.saturating_add(1);
        let path = self.segment_path(number);
        let file = held_files::open_with(
            OpenOptions::new().read(true).write(true).create_new(true),
            &path,
        )
        .map_err(|error| spill_error(&path, "creating a segment", &error))?;
        let segment = SpillSegment {
            path,
            file: Arc::new(file),
            end_bytes: 0,
            waiting_blocks: 0,
        };
        self.segments.insert(number, segment);
        self.writing_segment = Some(number);
        Ok(number)
    }

    fn segment_mut(
        &mut self,
        number: u64,
        operation: &'static str,
    ) -> Result<&mut SpillSegment, SpillError> {
        let path = self.segment_path(number);
        self.segments.get_mut(&number).ok_or(SpillError {
            path,
            operation,
            kind: io::ErrorKind::NotFound,
        })
    }

    /// Deletes segment `number`, no block waiting in it any more.
    fn remove_segment(&mut self, number: u64) -> Result<(), SpillError> {
        let Some(segment) = self.segments.remove(&number) else {
            return Ok(());
        };
        if self.writing_segment == Some(number) {
            self.writing_segment = None;
        }
        self.disk_bytes = self.disk_bytes.saturating_sub(segment.end_bytes);
        let SpillSegment { path, file, .. } = segment;
        drop(file);
        held_files::remove_file(&path)
            .map_err(|error| spill_error(&path, "removing a segment", &error))
    }

    fn note_peaks(&mut self) {
        self.peaks.blocks = self.peaks.blocks.max(self.waiting_blocks);
        self.peaks.bytes = self.peaks.bytes.max(self.waiting_bytes);
        self.peaks.disk_bytes = self.peaks.disk_bytes.max(self.disk_bytes);
    }
}

impl Drop for BlockSpill {
    /// The segments go with the download, the peaks said in the log.
    fn drop(&mut self) {
        if self.peaks.blocks > 0 {
            crate::log_info!(
                "block spill: at most {} bytes in {} blocks waited on disk, in {} bytes of segments, during the download",
                self.peaks.bytes,
                self.peaks.blocks,
                self.peaks.disk_bytes
            );
        }
        let numbers: Vec<u64> = self.segments.keys().copied().collect();
        for number in numbers {
            if let Err(spill_error) = self.remove_segment(number) {
                crate::log_warning!("{spill_error} at the end of the download");
            }
        }
    }
}

/// The file name of segment `number`.
#[must_use]
pub fn segment_file_name(number: u64) -> String {
    format!("{SPILL_FILE_PREFIX}{number:0SEGMENT_NUMBER_DIGITS$}.{SPILL_FILE_EXTENSION}")
}

/// Whether `file_name` is a segment's: what the start of a download removes.
fn is_segment_file_name(file_name: &str) -> bool {
    file_name.starts_with(SPILL_FILE_PREFIX)
        && Path::new(file_name)
            .extension()
            .is_some_and(|extension| extension == SPILL_FILE_EXTENSION)
}

/// Removes every segment file of `directory`, whatever run left it. One that cannot be removed does
/// not keep the others: they all go, then the first failure is said.
fn remove_leftover_segments(directory: &Path) -> Result<(), SpillError> {
    let entries = match fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(spill_error(directory, "listing leftovers", &error)),
    };
    let mut first_failure = None;
    for entry in entries {
        let entry = entry.map_err(|error| spill_error(directory, "listing leftovers", &error))?;
        let file_name = entry.file_name();
        if !is_segment_file_name(&file_name.to_string_lossy()) {
            continue;
        }
        let path = entry.path();
        if let Err(error) = held_files::remove_file(&path) {
            let failure = spill_error(&path, "removing a leftover", &error);
            first_failure = first_failure.or(Some(failure));
        }
    }
    match first_failure {
        Some(failure) => Err(failure),
        None => Ok(()),
    }
}

/// A count of bytes as a file offset: a block's length always fits, a `usize` holding at most 64
/// bits on the platforms the node builds for.
fn byte_count_as_offset(byte_count: usize) -> u64 {
    u64::try_from(byte_count).unwrap_or(u64::MAX)
}

/// A checksum of a block's bytes and of its identifiers', for what is read back: the standard library's
/// hasher, whose keys are fixed within a process, enough to catch a damaged file in the same run.
fn checksum_of(block_bytes: &[u8], identifiers_bytes: &[u8]) -> u64 {
    let mut hasher = DefaultHasher::new();
    hasher.write(block_bytes);
    hasher.write(identifiers_bytes);
    hasher.finish()
}

fn bytes_of_identifiers(identifiers: &[TransactionIdentifiers]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(identifiers.len().saturating_mul(IDENTIFIERS_BYTES));
    for transaction in identifiers {
        bytes.extend_from_slice(transaction.txid.as_hash().as_bytes());
        bytes.extend_from_slice(transaction.wtxid.as_hash().as_bytes());
    }
    bytes
}

/// The identifiers [`bytes_of_identifiers`] wrote.
fn identifiers_of(bytes: &[u8]) -> Vec<TransactionIdentifiers> {
    let (hashes, _none_left) = bytes.as_chunks::<HASH_BYTES>();
    let (pairs, _none_alone) = hashes.as_chunks::<2>();
    let mut identifiers = Vec::with_capacity(pairs.len());
    for [txid, wtxid] in pairs {
        identifiers.push(TransactionIdentifiers {
            txid: Txid::from_hash(Hash256::from_bytes(*txid)),
            wtxid: Wtxid::from_hash(Hash256::from_bytes(*wtxid)),
        });
    }
    identifiers
}

fn spill_error(path: &Path, operation: &'static str, error: &io::Error) -> SpillError {
    SpillError {
        path: path.to_path_buf(),
        operation,
        kind: error.kind(),
    }
}

#[cfg(test)]
mod tests;
