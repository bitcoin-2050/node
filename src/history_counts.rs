//! How many transactions each block of the history has, kept once the blocks are gone.
//!
//! A node started from a snapshot validates the history under it, then throws its blocks away with
//! their index: the counts would go with them, and every old block would seem to have none. They are
//! written in one small file beside the state, four bytes a block, when the history is validated.

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

use bitcoin2050_primitives::{BlockHash, ByteReader, Hash256};
use bitcoin2050_utxo_store::held_files;
use bitcoin2050_validation::chain::ChainTip;

use crate::archive::small_files::write_replacing;
use crate::storage::INDEX_LOG_FILE_NAME;
use crate::storage::index_log::{IndexLogError, transaction_counts_in};
use crate::sync::Persistence;
use crate::system_files::Refusal;

/// The file, beside the state.
const FILE_NAME: &str = "history-counts";
/// What the file starts with: its name, and the version of its form.
const MAGIC: [u8; 8] = *b"BHCOUNT1";
/// The hash of the last block counted, after the magic.
const HASH_SIZE_BYTES: usize = 32;
const COUNT_SIZE_BYTES: usize = 4;
/// The double SHA-256 of all that precedes it, at the end.
const CHECKSUM_SIZE_BYTES: usize = 32;

/// The counts of a chain, from its first block to `last`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryCounts {
    /// The last block counted: a chain that does not hold it is another one.
    pub last: ChainTip,
    /// The transactions of the block at each height, from the genesis block; 0 when unknown.
    by_height: Vec<u32>,
}

/// Why the counts could not be kept or read back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HistoryCountsError {
    /// The file system refused.
    File {
        /// The file.
        path: PathBuf,
        /// The kind of failure.
        kind: io::ErrorKind,
    },
    /// The index of the history did not read.
    Index(IndexLogError),
    /// The file is not one of ours, or is damaged.
    Damaged {
        /// The file.
        path: PathBuf,
    },
}

impl fmt::Display for HistoryCountsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HistoryCountsError::File { path, kind } => {
                write!(
                    formatter,
                    "{}: {reason}",
                    path.display(),
                    reason = Refusal(*kind)
                )
            }
            HistoryCountsError::Index(error) => write!(formatter, "{error}"),
            HistoryCountsError::Damaged { path } => {
                write!(formatter, "{} is damaged", path.display())
            }
        }
    }
}

impl std::error::Error for HistoryCountsError {}

impl HistoryCounts {
    /// The counts `by_height` of a chain that ends at `last`.
    #[cfg(test)]
    pub(crate) fn for_tests(last: ChainTip, by_height: Vec<u32>) -> HistoryCounts {
        HistoryCounts { last, by_height }
    }

    /// The counts the index in `storage_directory` holds of the chain that ends at `last`.
    ///
    /// # Errors
    ///
    /// [`HistoryCountsError::Index`].
    pub fn of_index(
        storage_directory: &Path,
        last: ChainTip,
    ) -> Result<HistoryCounts, HistoryCountsError> {
        let by_height = counts_up_to(storage_directory, last.height)?;
        Ok(HistoryCounts { last, by_height })
    }

    /// Each block whose transactions are counted, by height.
    pub fn counted_blocks(&self) -> impl Iterator<Item = (u32, u32)> + '_ {
        (0_u32..)
            .zip(self.by_height.iter().copied())
            .filter(|(_, count)| *count > 0)
    }

    /// Writes the counts at `path`, whole or not at all.
    ///
    /// # Errors
    ///
    /// [`HistoryCountsError::File`].
    pub fn write(&self, path: &Path) -> Result<(), HistoryCountsError> {
        write_replacing(path, &self.encode()).map_err(|error| file_error(path, &error))
    }

    /// The counts at `path`; `None` without a file.
    ///
    /// # Errors
    ///
    /// [`HistoryCountsError`]: the file does not read, or is damaged.
    pub fn read(path: &Path) -> Result<Option<HistoryCounts>, HistoryCountsError> {
        let bytes = match held_files::read(path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(file_error(path, &error)),
        };
        let damaged = || HistoryCountsError::Damaged {
            path: path.to_path_buf(),
        };
        HistoryCounts::decode(&bytes).map(Some).ok_or_else(damaged)
    }

    fn encode(&self) -> Vec<u8> {
        let counts_bytes = self.by_height.len().saturating_mul(COUNT_SIZE_BYTES);
        let mut bytes =
            Vec::with_capacity(MAGIC.len() + HASH_SIZE_BYTES + counts_bytes + CHECKSUM_SIZE_BYTES);
        bytes.extend_from_slice(&MAGIC);
        bytes.extend_from_slice(self.last.block_hash.as_hash().as_bytes());
        for count in &self.by_height {
            bytes.extend_from_slice(&count.to_le_bytes());
        }
        let checksum = Hash256::double_sha256(&bytes);
        bytes.extend_from_slice(checksum.as_bytes());
        bytes
    }

    /// `None` for bytes that [`HistoryCounts::encode`] never gives.
    fn decode(bytes: &[u8]) -> Option<HistoryCounts> {
        let checked_length = bytes.len().checked_sub(CHECKSUM_SIZE_BYTES)?;
        let (checked, checksum) = bytes.split_at_checked(checked_length)?;
        if Hash256::double_sha256(checked).as_bytes().as_slice() != checksum {
            return None;
        }
        let after_magic = checked.strip_prefix(&MAGIC)?;
        let (hash_bytes, counts) = after_magic.split_at_checked(HASH_SIZE_BYTES)?;
        let hash = <[u8; HASH_SIZE_BYTES]>::try_from(hash_bytes).ok()?;
        if counts.len() % COUNT_SIZE_BYTES != 0 {
            return None;
        }
        let block_count = counts.len() / COUNT_SIZE_BYTES;
        let mut reader = ByteReader::new(counts);
        let mut by_height = Vec::with_capacity(block_count);
        for _ in 0..block_count {
            by_height.push(reader.read_u32_le().ok()?);
        }
        let last = ChainTip {
            height: u32::try_from(block_count.checked_sub(1)?).ok()?,
            block_hash: BlockHash::from_hash(Hash256::from_bytes(hash)),
        };
        Some(HistoryCounts { last, by_height })
    }
}

/// The transactions of the chain whose index is in `storage_directory`, from its first block to the one at `last_height`.
///
/// # Errors
///
/// [`HistoryCountsError::Index`].
pub fn transactions_up_to(
    storage_directory: &Path,
    last_height: u32,
) -> Result<u64, HistoryCountsError> {
    let by_height = counts_up_to(storage_directory, last_height)?;
    Ok(by_height.into_iter().map(u64::from).sum())
}

fn counts_up_to(
    storage_directory: &Path,
    last_height: u32,
) -> Result<Vec<u32>, HistoryCountsError> {
    let log = storage_directory.join(INDEX_LOG_FILE_NAME);
    transaction_counts_in(&log, last_height).map_err(HistoryCountsError::Index)
}

/// Where the counts of the history of `persistence` are.
#[must_use]
pub fn history_counts_file(persistence: &Persistence) -> PathBuf {
    let state_directory = persistence.state_file.parent();
    state_directory
        .unwrap_or_else(|| Path::new("."))
        .join(FILE_NAME)
}

fn file_error(path: &Path, error: &io::Error) -> HistoryCountsError {
    HistoryCountsError::File {
        path: path.to_path_buf(),
        kind: error.kind(),
    }
}

#[cfg(test)]
#[path = "history_counts_tests.rs"]
mod tests;
