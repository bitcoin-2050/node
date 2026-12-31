//! The blocks received ahead of their turn, kept from a stop to the next start.

use std::fmt;
use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use bitcoin2050_obfuscation::{OBFUSCATION_KEY_SIZE_BYTES, ObfuscatedReader, ObfuscationKey};
use bitcoin2050_primitives::constants::MAX_BLOCK_WEIGHT_UNITS;
use bitcoin2050_utxo_store::held_files;

use crate::disk_writes::{self, WritePurpose};
use crate::storage::flat_files::sync_directory;
use crate::system_files::Refusal;

/// The file's name, in the state's directory.
pub const KEPT_BLOCKS_FILE_NAME: &str = "blocks-kept.dat";
/// The file it is written to before it takes its name.
const TEMPORARY_FILE_NAME: &str = "blocks-kept.dat.new";
/// The first bytes of the file, with its format's version.
const FILE_MAGIC: &[u8; 8] = b"B2050KB1";
/// Bytes of a record's length.
const LENGTH_BYTES: usize = 4;
/// The largest block read: a byte weighs one unit at least (BIP141).
const MAX_BLOCK_BYTES: u64 = MAX_BLOCK_WEIGHT_UNITS;
/// The most bytes of blocks kept: a few hundred recent blocks, written in about a second.
pub const MOST_KEPT_BYTES: u64 = 512 << 20;

/// Why the kept blocks could not be written or read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeptBlocksError {
    /// The file.
    pub path: PathBuf,
    /// What was being done.
    pub operation: &'static str,
    /// What the system answered.
    pub kind: io::ErrorKind,
}

impl fmt::Display for KeptBlocksError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "blocks kept for the next start, {} {}: {}",
            self.operation,
            self.path.display(),
            Refusal(self.kind)
        )
    }
}

impl std::error::Error for KeptBlocksError {}

/// What adding a block to the file did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Keeping {
    /// It is in the file.
    Kept,
    /// The file holds as much as it may ([`MOST_KEPT_BYTES`]): the block is left out.
    Full,
}

/// What the file held once written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct KeptTotals {
    pub block_count: usize,
    /// Their bytes.
    pub bytes: u64,
}

/// Where the blocks are kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeptBlocks {
    directory: PathBuf,
    most_bytes: u64,
}

impl KeptBlocks {
    /// Kept in `directory`, the state's.
    #[must_use]
    pub fn in_directory(directory: &Path) -> KeptBlocks {
        KeptBlocks {
            directory: directory.to_path_buf(),
            most_bytes: MOST_KEPT_BYTES,
        }
    }

    /// The same, at most `most_bytes` of blocks in place of [`MOST_KEPT_BYTES`].
    #[must_use]
    pub fn with_most_bytes(self, most_bytes: u64) -> KeptBlocks {
        KeptBlocks { most_bytes, ..self }
    }

    /// The file's path.
    #[must_use]
    pub fn path(&self) -> PathBuf {
        self.directory.join(KEPT_BLOCKS_FILE_NAME)
    }

    /// Starts a new file; the one before stands until [`KeptBlocksWriter::finish`].
    ///
    /// # Errors
    ///
    /// [`KeptBlocksError`]: the file cannot be created, or no key drawn.
    pub fn start(&self) -> Result<KeptBlocksWriter, KeptBlocksError> {
        let temporary_path = self.directory.join(TEMPORARY_FILE_NAME);
        let failed = |operation: &'static str| {
            let path = temporary_path.clone();
            move |error: io::Error| KeptBlocksError {
                path,
                operation,
                kind: error.kind(),
            }
        };
        let key = ObfuscationKey::random()
            .map_err(|_failed| io::Error::from(io::ErrorKind::Other))
            .map_err(failed("drawing the key of"))?;
        let file = held_files::create(&temporary_path).map_err(failed("creating"))?;
        let mut writer = BufWriter::new(file);
        writer.write_all(FILE_MAGIC).map_err(failed("writing"))?;
        writer
            .write_all(key.as_bytes())
            .map_err(failed("writing"))?;
        Ok(KeptBlocksWriter {
            kept: self.clone(),
            temporary_path,
            writer,
            is_finished: false,
            key,
            masked_offset_bytes: 0,
            totals: KeptTotals::default(),
        })
    }

    /// Opens the file for one reading, and takes it from the disk: a node that fails on it does not
    /// meet it again. What a node killed while it wrote the file left goes too.
    ///
    /// # Errors
    ///
    /// [`KeptBlocksError`]: the file stands but cannot be opened, read or removed.
    pub fn take(&self) -> Result<Option<KeptBlocksReader>, KeptBlocksError> {
        let path = self.path();
        let failed = |operation: &'static str| {
            let path = path.clone();
            move |error: io::Error| KeptBlocksError {
                path,
                operation,
                kind: error.kind(),
            }
        };
        self.remove_cut_writing()?;
        let file = match held_files::open(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(failed("opening")(error)),
        };
        // The open file is still read once its name is gone (POSIX `unlink`).
        held_files::remove_file(&path).map_err(failed("removing"))?;
        let mut reader = BufReader::new(file);
        let Some(key) = read_header(&mut reader).map_err(failed("reading"))? else {
            return Ok(None);
        };
        Ok(Some(KeptBlocksReader {
            path,
            records: ObfuscatedReader::new(reader, key),
        }))
    }

    /// Removes the file a writing cut short left under its temporary name, if any.
    fn remove_cut_writing(&self) -> Result<(), KeptBlocksError> {
        let path = self.directory.join(TEMPORARY_FILE_NAME);
        match held_files::remove_file(&path) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(KeptBlocksError {
                path,
                operation: "removing",
                kind: error.kind(),
            }),
            Ok(()) | Err(_) => Ok(()),
        }
    }
}

/// The key of a file that starts as ours does; `None` for any other.
fn read_header(reader: &mut impl Read) -> io::Result<Option<ObfuscationKey>> {
    let mut magic = [0; FILE_MAGIC.len()];
    let mut key_bytes = [0; OBFUSCATION_KEY_SIZE_BYTES];
    for part in [&mut magic[..], &mut key_bytes[..]] {
        match reader.read_exact(part) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(error) => return Err(error),
        }
    }
    let is_ours = magic == *FILE_MAGIC;
    Ok(is_ours.then(|| ObfuscationKey::from_bytes(key_bytes)))
}

/// The file being written.
#[derive(Debug)]
pub struct KeptBlocksWriter {
    kept: KeptBlocks,
    temporary_path: PathBuf,
    writer: BufWriter<File>,
    /// Whether the file took its name: nothing is left to remove.
    is_finished: bool,
    key: ObfuscationKey,
    /// Where the next byte stands among the masked ones.
    masked_offset_bytes: u64,
    totals: KeptTotals,
}

impl KeptBlocksWriter {
    /// Adds the block `block_bytes`, unless the file holds as much as it may.
    ///
    /// # Errors
    ///
    /// [`KeptBlocksError`]: the file cannot be written.
    pub fn add(&mut self, block_bytes: &[u8]) -> Result<Keeping, KeptBlocksError> {
        let Ok(length) = u32::try_from(block_bytes.len()) else {
            return Ok(Keeping::Full);
        };
        let total_bytes = self.totals.bytes.saturating_add(u64::from(length));
        if total_bytes > self.kept.most_bytes {
            return Ok(Keeping::Full);
        }
        self.write_masked(length.to_le_bytes().to_vec())?;
        self.write_masked(block_bytes.to_vec())?;
        self.totals.bytes = total_bytes;
        self.totals.block_count = self.totals.block_count.saturating_add(1);
        Ok(Keeping::Kept)
    }

    fn write_masked(&mut self, mut bytes: Vec<u8>) -> Result<(), KeptBlocksError> {
        self.key.apply(&mut bytes, self.masked_offset_bytes);
        let written_bytes = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        self.masked_offset_bytes = self.masked_offset_bytes.saturating_add(written_bytes);
        self.writer
            .write_all(&bytes)
            .map_err(|error| self.failed("writing", &error))?;
        disk_writes::count(WritePurpose::BlocksAhead, written_bytes);
        Ok(())
    }

    /// Makes the file durable and gives it its name, in place of the one before; without a block,
    /// no file is left.
    ///
    /// # Errors
    ///
    /// [`KeptBlocksError`]: the file cannot be made durable or renamed.
    pub fn finish(mut self) -> Result<KeptTotals, KeptBlocksError> {
        if self.totals.block_count == 0 {
            return Ok(self.totals);
        }
        self.writer
            .flush()
            .map_err(|error| self.failed("writing", &error))?;
        self.writer
            .get_ref()
            .sync_all()
            .map_err(|error| self.failed("syncing", &error))?;
        held_files::rename(&self.temporary_path, self.kept.path())
            .map_err(|error| self.failed("renaming", &error))?;
        self.is_finished = true;
        sync_directory(&self.kept.directory).map_err(|error| KeptBlocksError {
            path: self.kept.directory.clone(),
            operation: "syncing the directory",
            kind: error.kind,
        })?;
        Ok(self.totals)
    }

    fn failed(&self, operation: &'static str, error: &io::Error) -> KeptBlocksError {
        KeptBlocksError {
            path: self.temporary_path.clone(),
            operation,
            kind: error.kind(),
        }
    }
}

impl Drop for KeptBlocksWriter {
    /// A file that did not take its name goes: half a gigabyte, on a disk that may just have filled
    /// up.
    fn drop(&mut self) {
        if self.is_finished {
            return;
        }
        if let Err(error) = held_files::remove_file(&self.temporary_path) {
            crate::log_warning!("{}", self.failed("removing", &error));
        }
    }
}

/// The blocks of a file taken from the disk, in the order they were written.
pub struct KeptBlocksReader {
    path: PathBuf,
    records: ObfuscatedReader<BufReader<File>>,
}

impl fmt::Debug for KeptBlocksReader {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("KeptBlocksReader")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl KeptBlocksReader {
    /// The next block's bytes; `None` at the end, or at a record that is cut or longer than any
    /// block: nothing after it can be found.
    ///
    /// # Errors
    ///
    /// [`KeptBlocksError`]: the file cannot be read.
    pub fn next_block(&mut self) -> Result<Option<Vec<u8>>, KeptBlocksError> {
        let mut length_bytes = [0; LENGTH_BYTES];
        if !self.fill(&mut length_bytes)? {
            return Ok(None);
        }
        let length = u32::from_le_bytes(length_bytes);
        let Ok(length_as_size) = usize::try_from(length) else {
            return Ok(None);
        };
        if u64::from(length) > MAX_BLOCK_BYTES {
            return Ok(None);
        }
        let mut block_bytes = vec![0; length_as_size];
        if !self.fill(&mut block_bytes)? {
            return Ok(None);
        }
        Ok(Some(block_bytes))
    }

    /// Fills `buffer` from the file; `false` when it ends before.
    fn fill(&mut self, buffer: &mut [u8]) -> Result<bool, KeptBlocksError> {
        match self.records.read_exact(buffer) {
            Ok(()) => Ok(true),
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
            Err(error) => Err(KeptBlocksError {
                path: self.path.clone(),
                operation: "reading",
                kind: error.kind(),
            }),
        }
    }
}

#[cfg(test)]
#[path = "kept_blocks_tests.rs"]
mod tests;
