//! The transaction index's records on disk.
//!
//! A run holds its header; then its records, sorted by key, in strides that each have their checksum after them; then
//! the first key of each stride, and the checksum of these keys with the header. Opening a run reads the header and the
//! keys, a lookup the strides that may hold its key: what is read is checked first.

use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};

use bitcoin2050_primitives::{BlockHash, Hash256};
use bitcoin2050_utxo_store::held_files;

use crate::disk_checksum::checksum_of;
use crate::system_files::{PositionedBytes, sync_names_in};

/// The start of every run file: the node's own format.
const RUN_MAGIC: [u8; 8] = *b"B2050TXI";
/// The version of the run format: the first one had no checksum.
const RUN_FORMAT_VERSION: u32 = 2;
/// Magic, version, first sequence, record count, first and last heights, last block.
pub const HEADER_SIZE_BYTES: usize = 8 + 4 + 8 + 8 + 4 + 4 + 32;
/// A record: key (8 bytes), height (4) and position (4).
pub const RECORD_SIZE_BYTES: usize = 16;
/// A sparse key: 8 bytes.
const SPARSE_KEY_SIZE_BYTES: usize = 8;
/// One sparse key every this many records: a lookup reads one stride, 4 KiB.
pub const SPARSE_STRIDE_RECORDS: usize = 256;
const CHECKSUM_SIZE_BYTES: usize = 8;
/// A whole stride and its checksum.
const STORED_STRIDE_BYTES: usize = SPARSE_STRIDE_RECORDS * RECORD_SIZE_BYTES + CHECKSUM_SIZE_BYTES;
/// The place of the header and the sparse keys, for their checksum: that of no stride.
const DESCRIPTION_PLACE: u64 = u64::MAX;
/// The strides a merge reads from each input at a time (64 KiB).
const MERGE_READ_STRIDES: u64 = 16;
/// The extension of a finished run.
const RUN_EXTENSION: &str = "dat";
/// The extension of a run being written.
const PARTIAL_EXTENSION: &str = "partial";
/// The start of a run's file name.
const RUN_FILE_PREFIX: &str = "run-";

/// Where a transaction whose txid starts with [`PlaceRecord::key`] was confirmed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlaceRecord {
    /// The first eight bytes of the txid, in its internal order, read big-endian.
    pub key: u64,
    /// The height of its block on the active chain when it was indexed.
    pub height: u32,
    /// Its position in the block, the coinbase at 0.
    pub position: u32,
}

impl PlaceRecord {
    fn encode(&self) -> [u8; RECORD_SIZE_BYTES] {
        let mut bytes = [0_u8; RECORD_SIZE_BYTES];
        bytes[..8].copy_from_slice(&self.key.to_be_bytes());
        bytes[8..12].copy_from_slice(&self.height.to_le_bytes());
        bytes[12..].copy_from_slice(&self.position.to_le_bytes());
        bytes
    }

    fn decode(bytes: &[u8; RECORD_SIZE_BYTES]) -> PlaceRecord {
        let mut key_bytes = [0_u8; 8];
        key_bytes.copy_from_slice(&bytes[..8]);
        let mut height_bytes = [0_u8; 4];
        height_bytes.copy_from_slice(&bytes[8..12]);
        let mut position_bytes = [0_u8; 4];
        position_bytes.copy_from_slice(&bytes[12..]);
        PlaceRecord {
            key: u64::from_be_bytes(key_bytes),
            height: u32::from_le_bytes(height_bytes),
            position: u32::from_le_bytes(position_bytes),
        }
    }
}

/// The blocks a run covers: its records come from the blocks of heights
/// `first_height..=last_height` on the active chain of the time, the last one named.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunCoverage {
    /// The first height indexed into it.
    pub first_height: u32,
    /// The last height indexed into it.
    pub last_height: u32,
    /// The block indexed last: the index's best block when the run was written.
    pub last_block: BlockHash,
}

/// What a run's header says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunHeader {
    /// The oldest run it replaces: its own sequence for a run written from memory.
    pub first_sequence: u64,
    /// How many records it holds.
    pub record_count: u64,
    /// The blocks it covers.
    pub coverage: RunCoverage,
}

impl RunHeader {
    fn encode(&self) -> [u8; HEADER_SIZE_BYTES] {
        let mut bytes = [0_u8; HEADER_SIZE_BYTES];
        bytes[..8].copy_from_slice(&RUN_MAGIC);
        bytes[8..12].copy_from_slice(&RUN_FORMAT_VERSION.to_le_bytes());
        bytes[12..20].copy_from_slice(&self.first_sequence.to_le_bytes());
        bytes[20..28].copy_from_slice(&self.record_count.to_le_bytes());
        bytes[28..32].copy_from_slice(&self.coverage.first_height.to_le_bytes());
        bytes[32..36].copy_from_slice(&self.coverage.last_height.to_le_bytes());
        bytes[36..].copy_from_slice(self.coverage.last_block.as_hash().as_bytes());
        bytes
    }

    fn decode(bytes: &[u8; HEADER_SIZE_BYTES], path: &Path) -> Result<RunHeader, RunError> {
        let mut reader = bitcoin2050_primitives::ByteReader::new(bytes);
        let damaged = |_short| RunError::NotARun {
            path: path.to_path_buf(),
        };
        let magic: [u8; 8] = reader.read_array().map_err(damaged)?;
        if magic != RUN_MAGIC {
            return Err(RunError::NotARun {
                path: path.to_path_buf(),
            });
        }
        let version = reader.read_u32_le().map_err(damaged)?;
        if version != RUN_FORMAT_VERSION {
            return Err(RunError::UnknownVersion {
                path: path.to_path_buf(),
                version,
            });
        }
        let first_sequence = reader.read_u64_le().map_err(damaged)?;
        let record_count = reader.read_u64_le().map_err(damaged)?;
        let first_height = reader.read_u32_le().map_err(damaged)?;
        let last_height = reader.read_u32_le().map_err(damaged)?;
        let last_block_bytes: [u8; 32] = reader.read_array().map_err(damaged)?;
        Ok(RunHeader {
            first_sequence,
            record_count,
            coverage: RunCoverage {
                first_height,
                last_height,
                last_block: BlockHash::from_hash(Hash256::from_bytes(last_block_bytes)),
            },
        })
    }
}

/// Why a run cannot be written or read.
#[derive(Debug)]
pub enum RunError {
    /// The disk refused a read or a write.
    Disk {
        /// The file.
        path: PathBuf,
        /// The refusal.
        source: std::io::Error,
    },
    /// The file does not start as a run.
    NotARun {
        /// The file.
        path: PathBuf,
    },
    /// The run is of a format this node does not read.
    UnknownVersion {
        /// The file.
        path: PathBuf,
        /// The version it announces.
        version: u32,
    },
    /// The file's length is not the one its header announces: cut or grown.
    WrongLength {
        /// The file.
        path: PathBuf,
        /// The length the header announces.
        expected_bytes: u64,
        /// The file's length.
        actual_bytes: u64,
    },
    /// The disk does not give back what was written.
    Damaged {
        /// The file.
        path: PathBuf,
        /// Where the part that changed starts.
        offset_bytes: u64,
    },
    /// A merge was asked without any run to merge.
    NothingToMerge {
        /// The run it would have written.
        path: PathBuf,
    },
    /// A writer handed fewer or more records than it announced.
    CountMismatch {
        /// The file.
        path: PathBuf,
        announced: u64,
        /// The records handed.
        written: u64,
    },
}

impl std::fmt::Display for RunError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RunError::Disk { path, source } => {
                write!(
                    formatter,
                    "transaction index run {}: {source}",
                    path.display()
                )
            }
            RunError::NotARun { path } => write!(
                formatter,
                "transaction index run {}: not a run of this node",
                path.display()
            ),
            RunError::UnknownVersion { path, version } => write!(
                formatter,
                "transaction index run {}: unknown format version {version}",
                path.display()
            ),
            RunError::WrongLength {
                path,
                expected_bytes,
                actual_bytes,
            } => write!(
                formatter,
                "transaction index run {}: {actual_bytes} bytes where its header announces {expected_bytes}",
                path.display()
            ),
            RunError::Damaged { path, offset_bytes } => write!(
                formatter,
                "transaction index run {}: the disk does not give back what was written at byte {offset_bytes}. The node forgets this run and indexes its blocks again; if this comes back, stop the node and delete indexes/{} in the data directory",
                path.display(),
                index_name_in(path)
            ),
            RunError::NothingToMerge { path } => write!(
                formatter,
                "transaction index run {}: a merge without any run to merge",
                path.display()
            ),
            RunError::CountMismatch {
                path,
                announced,
                written,
            } => write!(
                formatter,
                "transaction index run {}: {written} records written where {announced} were announced",
                path.display()
            ),
        }
    }
}

impl std::error::Error for RunError {}

/// The name of the index that the run at `path` is of: that of its folder.
fn index_name_in(path: &Path) -> &str {
    let folder_name = path.parent().and_then(Path::file_name);
    folder_name
        .and_then(std::ffi::OsStr::to_str)
        .unwrap_or_default()
}

fn disk_error(path: &Path) -> impl FnOnce(std::io::Error) -> RunError + '_ {
    move |source| RunError::Disk {
        path: path.to_path_buf(),
        source,
    }
}

/// The file name of the run of `sequence`.
#[must_use]
pub fn run_file_name(sequence: u64) -> String {
    format!("{RUN_FILE_PREFIX}{sequence:010}.{RUN_EXTENSION}")
}

/// The sequence a run's file name carries, or `None` for any other file.
#[must_use]
pub fn sequence_of_file_name(file_name: &str) -> Option<u64> {
    let digits = file_name
        .strip_prefix(RUN_FILE_PREFIX)?
        .strip_suffix(RUN_EXTENSION)?
        .strip_suffix('.')?;
    let is_all_digits = !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit());
    if !is_all_digits {
        return None;
    }
    digits.parse().ok()
}

/// Whether a file name is a run left half-written by a crash.
#[must_use]
pub fn is_partial_run_name(file_name: &str) -> bool {
    file_name.starts_with(RUN_FILE_PREFIX)
        && Path::new(file_name)
            .extension()
            .is_some_and(|extension| extension == PARTIAL_EXTENSION)
}

/// The length a run of `record_count` records has on disk.
#[must_use]
pub fn run_length_bytes(record_count: u64) -> u64 {
    let sparse_keys = stride_count_of(record_count).saturating_mul(SPARSE_KEY_SIZE_BYTES as u64);
    sparse_keys_offset(record_count)
        .saturating_add(sparse_keys)
        .saturating_add(CHECKSUM_SIZE_BYTES as u64)
}

fn stride_count_of(record_count: u64) -> u64 {
    record_count.div_ceil(SPARSE_STRIDE_RECORDS as u64)
}

/// Where the stride numbered `stride` starts.
fn stride_offset(stride: u64) -> u64 {
    let strides_before = stride.saturating_mul(STORED_STRIDE_BYTES as u64);
    (HEADER_SIZE_BYTES as u64).saturating_add(strides_before)
}

/// Where the sparse keys start: after the last stride, which may be short.
fn sparse_keys_offset(record_count: u64) -> u64 {
    let records = record_count.saturating_mul(RECORD_SIZE_BYTES as u64);
    let checksums = stride_count_of(record_count).saturating_mul(CHECKSUM_SIZE_BYTES as u64);
    (HEADER_SIZE_BYTES as u64)
        .saturating_add(records)
        .saturating_add(checksums)
}

/// A run on disk, opened: its header, its sparse keys and its file.
#[derive(Debug)]
pub struct Run {
    sequence: u64,
    header: RunHeader,
    sparse_keys: Vec<u64>,
    file: File,
    path: PathBuf,
}

impl Run {
    /// Opens the run at `path`, whose file name carries `sequence`, checking its length against its
    /// header, and the checksum of the header and of the sparse keys.
    ///
    /// # Errors
    ///
    /// [`RunError`].
    pub fn open(path: &Path, sequence: u64) -> Result<Run, RunError> {
        let file = held_files::open(path).map_err(disk_error(path))?;
        let mut header_bytes = [0_u8; HEADER_SIZE_BYTES];
        let actual_bytes = file.metadata().map_err(disk_error(path))?.len();
        if actual_bytes < HEADER_SIZE_BYTES as u64 {
            return Err(RunError::NotARun {
                path: path.to_path_buf(),
            });
        }
        file.read_exact_at(&mut header_bytes, 0)
            .map_err(disk_error(path))?;
        let header = RunHeader::decode(&header_bytes, path)?;
        let expected_bytes = run_length_bytes(header.record_count);
        if actual_bytes != expected_bytes {
            return Err(RunError::WrongLength {
                path: path.to_path_buf(),
                expected_bytes,
                actual_bytes,
            });
        }
        let sparse_keys = read_sparse_keys(&file, path, &header)?;
        Ok(Run {
            sequence,
            header,
            sparse_keys,
            file,
            path: path.to_path_buf(),
        })
    }

    /// The sequence in its file name.
    #[must_use]
    pub fn sequence(&self) -> u64 {
        self.sequence
    }

    #[must_use]
    pub fn header(&self) -> &RunHeader {
        &self.header
    }

    /// Its file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The bytes its sparse keys take in memory.
    #[must_use]
    pub fn sparse_key_bytes(&self) -> usize {
        self.sparse_keys
            .capacity()
            .saturating_mul(SPARSE_KEY_SIZE_BYTES)
    }

    /// The records of `key`, read from the one or two strides that may hold them.
    ///
    /// # Errors
    ///
    /// [`RunError::Disk`], [`RunError::Damaged`].
    pub fn records_with_key(&self, key: u64) -> Result<Vec<PlaceRecord>, RunError> {
        let first_stride_above = self.sparse_keys.partition_point(|first| *first < key);
        // Records of `key` may start in the stride before the first one whose first key reaches it.
        let first_stride = first_stride_above.saturating_sub(1) as u64;
        let mut found = Vec::new();
        for stride in first_stride..self.stride_count() {
            for record in self.read_strides(stride, 1)? {
                if record.key > key {
                    return Ok(found);
                }
                if record.key == key {
                    found.push(record);
                }
            }
        }
        Ok(found)
    }

    fn stride_count(&self) -> u64 {
        stride_count_of(self.header.record_count)
    }

    /// The records of up to `wanted` strides from `first_stride` on, each stride checked.
    fn read_strides(&self, first_stride: u64, wanted: u64) -> Result<Vec<PlaceRecord>, RunError> {
        let end_stride = first_stride.saturating_add(wanted).min(self.stride_count());
        let start = stride_offset(first_stride);
        // The last stride may be short.
        let end = stride_offset(end_stride).min(sparse_keys_offset(self.header.record_count));
        let length = usize::try_from(end.saturating_sub(start)).unwrap_or(usize::MAX);
        let mut bytes = vec![0_u8; length];
        self.file
            .read_exact_at(&mut bytes, start)
            .map_err(disk_error(&self.path))?;
        let mut records = Vec::with_capacity(length / RECORD_SIZE_BYTES);
        for (stride, stored) in (first_stride..).zip(bytes.chunks(STORED_STRIDE_BYTES)) {
            let record_bytes = checked(stored, stride).ok_or_else(|| RunError::Damaged {
                path: self.path.clone(),
                offset_bytes: stride_offset(stride),
            })?;
            for record in record_bytes.as_chunks::<RECORD_SIZE_BYTES>().0 {
                records.push(PlaceRecord::decode(record));
            }
        }
        Ok(records)
    }

    /// Reads its records in order, a block at a time.
    fn cursor(&self) -> RunCursor<'_> {
        RunCursor {
            run: self,
            next_stride: 0,
            buffered: Vec::new().into_iter(),
        }
    }
}

/// The bytes of `stored` before their checksum, when it is theirs, at `place` of the file.
fn checked(stored: &[u8], place: u64) -> Option<&[u8]> {
    let (content, checksum) = stored.split_last_chunk::<CHECKSUM_SIZE_BYTES>()?;
    (checksum_of(content, place) == u64::from_le_bytes(*checksum)).then_some(content)
}

fn read_sparse_keys(file: &File, path: &Path, header: &RunHeader) -> Result<Vec<u64>, RunError> {
    let key_count = usize::try_from(stride_count_of(header.record_count)).unwrap_or(usize::MAX);
    let key_bytes = key_count.saturating_mul(SPARSE_KEY_SIZE_BYTES);
    let mut stored = vec![0_u8; key_bytes.saturating_add(CHECKSUM_SIZE_BYTES)];
    let offset_bytes = sparse_keys_offset(header.record_count);
    file.read_exact_at(&mut stored, offset_bytes)
        .map_err(disk_error(path))?;
    // The checksum is that of the header and of the keys, as if they followed each other.
    let mut description = header.encode().to_vec();
    description.append(&mut stored);
    let described = checked(&description, DESCRIPTION_PLACE).ok_or_else(|| RunError::Damaged {
        path: path.to_path_buf(),
        offset_bytes,
    })?;
    let mut keys = Vec::with_capacity(key_count);
    for key in described.split_at(HEADER_SIZE_BYTES).1.as_chunks().0 {
        keys.push(u64::from_be_bytes(*key));
    }
    Ok(keys)
}

/// A run's records in order, read [`MERGE_READ_STRIDES`] at a time.
struct RunCursor<'run> {
    run: &'run Run,
    next_stride: u64,
    buffered: std::vec::IntoIter<PlaceRecord>,
}

impl RunCursor<'_> {
    fn next_record(&mut self) -> Result<Option<PlaceRecord>, RunError> {
        if let Some(record) = self.buffered.next() {
            return Ok(Some(record));
        }
        if self.next_stride >= self.run.stride_count() {
            return Ok(None);
        }
        let block = self
            .run
            .read_strides(self.next_stride, MERGE_READ_STRIDES)?;
        self.next_stride = self.next_stride.saturating_add(MERGE_READ_STRIDES);
        self.buffered = block.into_iter();
        Ok(self.buffered.next())
    }
}

/// What a new run is made of: where it goes, its header, and its records in order.
pub struct RunPlan<'directory> {
    /// The index's directory.
    pub directory: &'directory Path,
    /// Its sequence, the next one of the directory.
    pub sequence: u64,
    pub header: RunHeader,
}

/// Writes a run from records already sorted, under a temporary name, synced, then renamed to its
/// final name; then opens it.
///
/// # Errors
///
/// [`RunError::Disk`], or [`RunError::CountMismatch`] when `records` does not hold the header's
/// count (the temporary file is then deleted).
pub fn write_run(
    plan: &RunPlan<'_>,
    records: impl Iterator<Item = Result<PlaceRecord, RunError>>,
) -> Result<Run, RunError> {
    let final_path = plan.directory.join(run_file_name(plan.sequence));
    let partial_path = final_path.with_extension(PARTIAL_EXTENSION);
    let outcome = write_partial_run(&partial_path, &plan.header, records);
    if let Err(error) = outcome {
        // The partial file is worthless once its writing failed; a removal that fails too leaves it
        // for the next opening, which deletes every partial run.
        held_files::remove_file(&partial_path).ok();
        return Err(error);
    }
    held_files::rename(&partial_path, &final_path).map_err(disk_error(&final_path))?;
    sync_directory(plan.directory)?;
    Run::open(&final_path, plan.sequence)
}

fn write_partial_run(
    path: &Path,
    header: &RunHeader,
    records: impl Iterator<Item = Result<PlaceRecord, RunError>>,
) -> Result<(), RunError> {
    let file = held_files::open_with(
        OpenOptions::new().create(true).write(true).truncate(true),
        path,
    )
    .map_err(disk_error(path))?;
    let mut writer = RunWriter {
        output: BufWriter::new(file),
        stride: Vec::with_capacity(STORED_STRIDE_BYTES),
        next_stride: 0,
        description: header.encode().to_vec(),
    };
    writer
        .output
        .write_all(&header.encode())
        .map_err(disk_error(path))?;
    let mut written: u64 = 0;
    for record in records {
        writer.push(&record?).map_err(disk_error(path))?;
        written = written.saturating_add(1);
    }
    if written != header.record_count {
        return Err(RunError::CountMismatch {
            path: path.to_path_buf(),
            announced: header.record_count,
            written,
        });
    }
    writer.finish().map_err(disk_error(path))
}

/// The bytes of a run after its header, written as its records come.
struct RunWriter {
    output: BufWriter<File>,
    /// The records of the stride that is not whole yet.
    stride: Vec<u8>,
    next_stride: u64,
    /// The header, then the first key of each stride so far: what the last checksum is of.
    description: Vec<u8>,
}

impl RunWriter {
    fn push(&mut self, record: &PlaceRecord) -> std::io::Result<()> {
        if self.stride.is_empty() {
            self.description.extend(record.key.to_be_bytes());
        }
        self.stride.extend(record.encode());
        if self.stride.len() == SPARSE_STRIDE_RECORDS * RECORD_SIZE_BYTES {
            self.end_stride()?;
        }
        Ok(())
    }

    fn end_stride(&mut self) -> std::io::Result<()> {
        let checksum = checksum_of(&self.stride, self.next_stride);
        self.stride.extend(checksum.to_le_bytes());
        self.output.write_all(&self.stride)?;
        self.stride.clear();
        self.next_stride = self.next_stride.saturating_add(1);
        Ok(())
    }

    /// Writes what is left, and brings the file to the disk.
    fn finish(mut self) -> std::io::Result<()> {
        if !self.stride.is_empty() {
            self.end_stride()?;
        }
        let checksum = checksum_of(&self.description, DESCRIPTION_PLACE);
        self.description.extend(checksum.to_le_bytes());
        let (_header, sparse_keys) = self.description.split_at(HEADER_SIZE_BYTES);
        self.output.write_all(sparse_keys)?;
        let file = self
            .output
            .into_inner()
            .map_err(std::io::IntoInnerError::into_error)?;
        file.sync_all()
    }
}

/// Makes a rename in `directory` durable.
fn sync_directory(directory: &Path) -> Result<(), RunError> {
    sync_names_in(directory).map_err(disk_error(directory))
}

/// Merges `inputs`, oldest first, into one run that replaces them all.
///
/// # Errors
///
/// [`RunError`].
pub fn merge_runs(directory: &Path, sequence: u64, inputs: &[&Run]) -> Result<Run, RunError> {
    let (Some(oldest), Some(newest)) = (inputs.first(), inputs.last()) else {
        return Err(RunError::NothingToMerge {
            path: directory.join(run_file_name(sequence)),
        });
    };
    let mut record_count: u64 = 0;
    for input in inputs {
        record_count = record_count.saturating_add(input.header.record_count);
    }
    let header = RunHeader {
        first_sequence: oldest.header.first_sequence,
        record_count,
        coverage: RunCoverage {
            first_height: oldest.header.coverage.first_height,
            last_height: newest.header.coverage.last_height,
            last_block: newest.header.coverage.last_block,
        },
    };
    let plan = RunPlan {
        directory,
        sequence,
        header,
    };
    let merged = MergedRecords::new(inputs)?;
    write_run(&plan, merged)
}

/// The records of several runs in key order: each step takes the smallest head.
struct MergedRecords<'run> {
    cursors: Vec<RunCursor<'run>>,
    heads: Vec<Option<PlaceRecord>>,
    failed: bool,
}

impl<'run> MergedRecords<'run> {
    fn new(inputs: &[&'run Run]) -> Result<MergedRecords<'run>, RunError> {
        let mut cursors = Vec::with_capacity(inputs.len());
        let mut heads = Vec::with_capacity(inputs.len());
        for input in inputs {
            let mut cursor = input.cursor();
            heads.push(cursor.next_record()?);
            cursors.push(cursor);
        }
        Ok(MergedRecords {
            cursors,
            heads,
            failed: false,
        })
    }

    fn smallest_head(&self) -> Option<usize> {
        let mut smallest: Option<(usize, PlaceRecord)> = None;
        for (input_index, head) in self.heads.iter().enumerate() {
            let Some(record) = head else {
                continue;
            };
            let is_smaller = smallest.is_none_or(|(_, best)| *record < best);
            if is_smaller {
                smallest = Some((input_index, *record));
            }
        }
        smallest.map(|(input_index, _)| input_index)
    }
}

impl Iterator for MergedRecords<'_> {
    type Item = Result<PlaceRecord, RunError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed {
            return None;
        }
        let input_index = self.smallest_head()?;
        let record = self.heads.get(input_index).copied().flatten()?;
        let refill = self.cursors.get_mut(input_index)?.next_record();
        match refill {
            Ok(next_head) => {
                if let Some(head) = self.heads.get_mut(input_index) {
                    *head = next_head;
                }
                Some(Ok(record))
            }
            Err(error) => {
                self.failed = true;
                Some(Err(error))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;
    use crate::system_files::write_all_at;

    fn scratch_directory(name: &str) -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let number = COUNTER.fetch_add(1, Ordering::Relaxed);
        let directory = crate::test_folders::own_folder().join(format!(
            "bitcoin2050-txindex-runs-{name}-{}-{number}",
            std::process::id()
        ));
        drop(std::fs::remove_dir_all(&directory));
        std::fs::create_dir_all(&directory).unwrap();
        directory
    }

    fn record(key: u64, height: u32, position: u32) -> PlaceRecord {
        PlaceRecord {
            key,
            height,
            position,
        }
    }

    fn header(first_sequence: u64, record_count: u64, heights: (u32, u32)) -> RunHeader {
        RunHeader {
            first_sequence,
            record_count,
            coverage: RunCoverage {
                first_height: heights.0,
                last_height: heights.1,
                last_block: BlockHash::from_hash(Hash256::from_bytes([7; 32])),
            },
        }
    }

    fn written_run(directory: &Path, sequence: u64, records: &[PlaceRecord]) -> Run {
        let mut sorted = records.to_vec();
        sorted.sort_unstable();
        let plan = RunPlan {
            directory,
            sequence,
            header: header(sequence, sorted.len() as u64, (1, 2)),
        };
        write_run(&plan, sorted.into_iter().map(Ok)).unwrap()
    }

    #[test]
    fn passing_a_written_run_finds_each_key_it_holds() {
        let directory = scratch_directory("find");
        let records: Vec<PlaceRecord> = (0..1_000_u32)
            .map(|index| record(u64::from(index) * 7_919, index, index % 5))
            .collect();

        let run = written_run(&directory, 1, &records);

        for expected in &records {
            assert_eq!(run.records_with_key(expected.key).unwrap(), vec![*expected]);
        }
    }

    #[test]
    fn passing_records_of_one_key_across_a_stride_are_all_found() {
        let directory = scratch_directory("across-stride");
        let mut records: Vec<PlaceRecord> = (0..600_u32)
            .map(|index| record(u64::from(index), index, 0))
            .collect();
        let shared_key = 255;
        for height in 1_000..1_010 {
            records.push(record(shared_key, height, 3));
        }

        let run = written_run(&directory, 1, &records);

        let found = run.records_with_key(shared_key).unwrap();
        assert_eq!(found.len(), 11);
        assert!(found.iter().all(|place| place.key == shared_key));
    }

    #[test]
    fn breaking_a_cut_run_is_refused_with_its_lengths() {
        let directory = scratch_directory("cut");
        let run = written_run(&directory, 1, &[record(1, 1, 0), record(2, 1, 1)]);
        let path = run.path().to_path_buf();
        drop(run);
        let full_length = std::fs::metadata(&path).unwrap().len();
        let file = OpenOptions::new().write(true).open(&path).unwrap();
        file.set_len(full_length - 3).unwrap();

        let refused = Run::open(&path, 1);

        match refused {
            Err(RunError::WrongLength {
                expected_bytes,
                actual_bytes,
                ..
            }) => {
                assert_eq!(expected_bytes, full_length);
                assert_eq!(actual_bytes, full_length - 3);
            }
            other => panic!("expected WrongLength, got {other:?}"),
        }
    }

    /// Every record of `run`, as a merge reads them.
    fn all_records(run: &Run) -> Result<Vec<PlaceRecord>, RunError> {
        let mut cursor = run.cursor();
        let mut records = Vec::new();
        while let Some(record) = cursor.next_record()? {
            records.push(record);
        }
        Ok(records)
    }

    /// One bit of the file changed, whichever it is: the opening or the reading says so, and what is read all the same is
    /// what was written. A record never comes back changed, and never goes missing without a word.
    #[test]
    fn breaking_a_bit_changed_by_the_disk_is_never_answered() {
        let directory = scratch_directory("one-bit");
        // Two strides, the second one of a single record: 0, 3, 6…
        let records: Vec<PlaceRecord> = (0..=256_u32)
            .map(|index| record(u64::from(index) * 3, index, index % 7))
            .collect();
        let path = written_run(&directory, 1, &records).path().to_path_buf();
        let whole = std::fs::read(&path).unwrap();
        let file = OpenOptions::new().write(true).open(&path).unwrap();
        // One key of each stride, and one that was never written.
        let asked_keys = [255 * 3, 256 * 3, 4];

        for bit in 0..whole.len() * 8 {
            let place = bit / 8;
            let changed = whole[place] ^ (1 << (bit % 8));
            write_all_at(&file, &[changed], place as u64).unwrap();

            let opened = Run::open(&path, 1);

            if let Ok(run) = &opened {
                let read = all_records(run);
                assert!(
                    matches!(read, Err(RunError::Damaged { .. })),
                    "bit {bit}: {read:?}"
                );
                for key in asked_keys {
                    let expected: Vec<PlaceRecord> = records
                        .iter()
                        .filter(|written| written.key == key)
                        .copied()
                        .collect();
                    match run.records_with_key(key) {
                        Ok(found) => assert_eq!(found, expected, "bit {bit}, key {key}"),
                        Err(RunError::Damaged { .. }) => {}
                        Err(other) => panic!("bit {bit}, key {key}: {other}"),
                    }
                }
            }
            write_all_at(&file, &[whole[place]], place as u64).unwrap();
        }
        assert_eq!(all_records(&Run::open(&path, 1).unwrap()).unwrap(), records);
    }

    /// The same stride put in the place of another reads as damaged: its checksum says where it belongs.
    #[test]
    fn breaking_a_stride_in_the_place_of_another_is_damaged() {
        let directory = scratch_directory("moved-stride");
        let records: Vec<PlaceRecord> = (0..512_u32)
            .map(|index| record(u64::from(index), index, 0))
            .collect();
        let path = written_run(&directory, 1, &records).path().to_path_buf();
        let mut bytes = std::fs::read(&path).unwrap();
        let first_stride = HEADER_SIZE_BYTES..HEADER_SIZE_BYTES + STORED_STRIDE_BYTES;
        bytes.copy_within(first_stride, HEADER_SIZE_BYTES + STORED_STRIDE_BYTES);
        std::fs::write(&path, bytes).unwrap();

        let run = Run::open(&path, 1).unwrap();

        match run.records_with_key(300) {
            Err(RunError::Damaged { offset_bytes, .. }) => {
                assert_eq!(offset_bytes, stride_offset(1));
            }
            other => panic!("expected Damaged, got {other:?}"),
        }
        assert_eq!(run.records_with_key(7).unwrap(), vec![record(7, 7, 0)]);
    }

    /// A run of the format that had no checksum is refused by its version: the index deletes it and makes it again.
    #[test]
    fn breaking_a_run_of_the_format_without_checksums_is_refused_by_its_version() {
        let directory = scratch_directory("first-format");
        let run = written_run(&directory, 1, &[record(1, 1, 0)]);
        let path = run.path().to_path_buf();
        drop(run);
        let mut bytes = std::fs::read(&path).unwrap();
        bytes[8..12].copy_from_slice(&1_u32.to_le_bytes());
        std::fs::write(&path, bytes).unwrap();

        let refused = Run::open(&path, 1);

        assert!(matches!(
            refused,
            Err(RunError::UnknownVersion { version: 1, .. })
        ));
    }

    /// The message of a damaged run names the file, the byte, and what to delete if the node does not mend it.
    #[test]
    fn derived_the_message_of_a_damaged_run_says_where_and_what_to_delete() {
        let damaged = RunError::Damaged {
            path: PathBuf::from("indexes/txindex/run-0000000004.dat"),
            offset_bytes: 4_172,
        };

        assert_eq!(
            damaged.to_string(),
            "transaction index run indexes/txindex/run-0000000004.dat: the disk does not give back what was written at byte 4172. The node forgets this run and indexes its blocks again; if this comes back, stop the node and delete indexes/txindex in the data directory"
        );
    }

    #[test]
    fn breaking_a_file_of_another_kind_is_not_a_run() {
        let directory = scratch_directory("other-kind");
        let path = directory.join(run_file_name(4));
        std::fs::write(&path, vec![0x42_u8; HEADER_SIZE_BYTES + 16]).unwrap();

        let refused = Run::open(&path, 4);

        assert!(matches!(refused, Err(RunError::NotARun { .. })));
    }

    #[test]
    fn breaking_a_writer_short_of_its_count_leaves_no_run() {
        let directory = scratch_directory("short");
        let plan = RunPlan {
            directory: &directory,
            sequence: 3,
            header: header(3, 5, (1, 1)),
        };

        let refused = write_run(&plan, vec![Ok(record(1, 1, 0))].into_iter());

        assert!(matches!(
            refused,
            Err(RunError::CountMismatch {
                announced: 5,
                written: 1,
                ..
            })
        ));
        let left: Vec<_> = std::fs::read_dir(&directory).unwrap().collect();
        assert!(left.is_empty());
    }

    #[test]
    fn neutral_a_key_absent_from_the_run_reads_nothing() {
        let directory = scratch_directory("absent");
        let run = written_run(&directory, 1, &[record(10, 1, 0), record(30, 1, 1)]);

        assert_eq!(run.records_with_key(20).unwrap(), Vec::new());
        assert_eq!(run.records_with_key(0).unwrap(), Vec::new());
        assert_eq!(run.records_with_key(u64::MAX).unwrap(), Vec::new());
    }

    #[test]
    fn inverse_a_record_encoded_decodes_to_itself() {
        let original = record(0x0102_0304_0506_0708, 980_983, 4_242);

        let decoded = PlaceRecord::decode(&original.encode());

        assert_eq!(decoded, original);
    }

    #[test]
    fn inverse_a_merge_holds_every_record_of_its_inputs_in_order() {
        let directory = scratch_directory("merge");
        let older = written_run(&directory, 1, &[record(5, 1, 0), record(9, 1, 1)]);
        let newer = written_run(&directory, 2, &[record(5, 2, 0), record(7, 2, 1)]);

        let merged = merge_runs(&directory, 3, &[&older, &newer]).unwrap();

        assert_eq!(merged.header().record_count, 4);
        assert_eq!(merged.header().first_sequence, 1);
        assert_eq!(merged.records_with_key(5).unwrap().len(), 2);
        let mut cursor = merged.cursor();
        let mut keys = Vec::new();
        while let Some(place) = cursor.next_record().unwrap() {
            keys.push(place.key);
        }
        assert_eq!(keys, vec![5, 5, 7, 9]);
    }

    #[test]
    fn derived_the_file_length_is_the_announced_one() {
        let directory = scratch_directory("length");
        let records: Vec<PlaceRecord> = (0..513_u64).map(|key| record(key, 1, 0)).collect();

        let run = written_run(&directory, 1, &records);

        let length = std::fs::metadata(run.path()).unwrap().len();
        assert_eq!(length, run_length_bytes(513));
        // Three strides: a checksum and a key each. Then the checksum of the header and the keys.
        assert_eq!(length, 68 + 513 * 16 + 3 * 8 + 3 * 8 + 8);
    }

    #[test]
    fn derived_a_file_name_carries_its_sequence_both_ways() {
        assert_eq!(sequence_of_file_name(&run_file_name(42)), Some(42));
        assert_eq!(sequence_of_file_name("run-.dat"), None);
        assert_eq!(sequence_of_file_name("run-12x.dat"), None);
        assert_eq!(sequence_of_file_name("other-0000000001.dat"), None);
        assert!(is_partial_run_name("run-0000000001.partial"));
        assert!(!is_partial_run_name(&run_file_name(1)));
    }
}
