//! The two flushes the node does at shutdown after `-reindex-chainstate`, done by the assembly too.

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use bitcoin2050_utxo_store::held_files;

use crate::system_files::{is_there, open_to_sync};
use std::time::Duration;

use crate::clock::Instant;

/// The name of the log of index records, beside the final state.
pub const SHUTDOWN_INDEX_LOG_NAME: &str = "shutdown-index.log";
/// The prefix and suffix of the block and undo files (`blk00094.dat`, `rev00094.dat`).
const BLOCK_FILE_PREFIX: &str = "blk";
const UNDO_FILE_PREFIX: &str = "rev";
const FILE_SUFFIX: &str = ".dat";
/// The key of the record the batch holds, as the record's first byte.
const LAST_BLOCK_RECORD_KEY: u8 = b'l';

/// Why a shutdown flush failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShutdownFlushError {
    /// The blocks directory holds no block file.
    NoBlockFile { directory: PathBuf },
    /// The file system refused.
    FileSystem {
        /// The file or directory.
        path: PathBuf,
        /// What was attempted.
        operation: &'static str,
        /// The system's answer.
        reason: String,
    },
}

impl fmt::Display for ShutdownFlushError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ShutdownFlushError::NoBlockFile { directory } => {
                write!(formatter, "no block file in {}", directory.display())
            }
            ShutdownFlushError::FileSystem {
                path,
                operation,
                reason,
            } => write!(formatter, "{operation} {}: {reason}", path.display()),
        }
    }
}

impl std::error::Error for ShutdownFlushError {}

fn io_error(path: &Path, operation: &'static str, error: &io::Error) -> ShutdownFlushError {
    ShutdownFlushError::FileSystem {
        path: path.to_path_buf(),
        operation,
        reason: error.to_string(),
    }
}

/// What one shutdown flush took, step by step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlushTimes {
    /// Syncing the current block file and its undo file.
    pub block_files: Duration,
    /// Appending the index record and syncing the log.
    pub index: Duration,
}

/// One of the shutdown flushes, without the coins: the current block and undo files of
/// `blocks_directory` synced, then one index record appended to `index_log` and synced.
///
/// # Errors
///
/// [`ShutdownFlushError`]: no block file, or the file system refused.
pub fn flush_at_shutdown(
    blocks_directory: &Path,
    index_log: &Path,
) -> Result<FlushTimes, ShutdownFlushError> {
    let files_start = Instant::now();
    let last_file_number = sync_current_block_files(blocks_directory)?;
    let block_files = files_start.elapsed();
    let index_start = Instant::now();
    append_index_record_synced(index_log, last_file_number)?;
    Ok(FlushTimes {
        block_files,
        index: index_start.elapsed(),
    })
}

/// Removes the log a previous run left, as the final state is removed before a rebuild.
///
/// # Errors
///
/// [`ShutdownFlushError::FileSystem`] when it exists and cannot be removed.
pub fn remove_previous_index_log(index_log: &Path) -> Result<(), ShutdownFlushError> {
    match held_files::remove_file(index_log) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(io_error(index_log, "remove", &error)),
    }
}

/// The log of index records beside `state_file`.
#[must_use]
pub fn index_log_beside(state_file: &Path) -> PathBuf {
    state_file.with_file_name(SHUTDOWN_INDEX_LOG_NAME)
}

/// Syncs the block file of the highest number in `blocks_directory`, the current file after a
/// rebuild, and its undo file when there is one; returns that number.
fn sync_current_block_files(blocks_directory: &Path) -> Result<u32, ShutdownFlushError> {
    let last_file_number = highest_block_file_number(blocks_directory)?;
    let file_name = |prefix: &str| format!("{prefix}{last_file_number:05}{FILE_SUFFIX}");
    let block_file = blocks_directory.join(file_name(BLOCK_FILE_PREFIX));
    sync_read_only(&block_file)?;
    let undo_file = blocks_directory.join(file_name(UNDO_FILE_PREFIX));
    if is_there(&undo_file).map_err(|error| io_error(&undo_file, "look for", &error))? {
        sync_read_only(&undo_file)?;
    }
    Ok(last_file_number)
}

/// The highest number of a block file in `directory`.
fn highest_block_file_number(directory: &Path) -> Result<u32, ShutdownFlushError> {
    let entries = fs::read_dir(directory).map_err(|error| io_error(directory, "list", &error))?;
    let mut highest = None;
    for entry in entries {
        let entry = entry.map_err(|error| io_error(directory, "list", &error))?;
        let name = entry.file_name();
        let Some(number) = block_file_number(&name.to_string_lossy()) else {
            continue;
        };
        highest = highest.max(Some(number));
    }
    highest.ok_or_else(|| ShutdownFlushError::NoBlockFile {
        directory: directory.to_path_buf(),
    })
}

/// The number of a block file's name, `blk00094.dat` giving 94.
fn block_file_number(name: &str) -> Option<u32> {
    let digits = name
        .strip_prefix(BLOCK_FILE_PREFIX)?
        .strip_suffix(FILE_SUFFIX)?;
    let is_all_digits = !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit());
    if !is_all_digits {
        return None;
    }
    digits.parse().ok()
}

/// Asks the drive to make `path` durable, its content left alone.
fn sync_read_only(path: &Path) -> Result<(), ShutdownFlushError> {
    let file = open_to_sync(path).map_err(|error| io_error(path, "open", &error))?;
    file.sync_all()
        .map_err(|error| io_error(path, "sync", &error))
}

/// Appends the record of `last_file_number` to `index_log` and syncs it.
fn append_index_record_synced(
    index_log: &Path,
    last_file_number: u32,
) -> Result<(), ShutdownFlushError> {
    let mut file = held_files::open_with(OpenOptions::new().create(true).append(true), index_log)
        .map_err(|error| io_error(index_log, "open", &error))?;
    let mut record = vec![LAST_BLOCK_RECORD_KEY];
    record.extend_from_slice(&last_file_number.to_le_bytes());
    file.write_all(&record)
        .map_err(|error| io_error(index_log, "append", &error))?;
    file.sync_all()
        .map_err(|error| io_error(index_log, "sync", &error))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use super::{
        LAST_BLOCK_RECORD_KEY, ShutdownFlushError, block_file_number, flush_at_shutdown,
        index_log_beside, remove_previous_index_log,
    };

    fn directory(name: &str) -> PathBuf {
        let path = crate::test_folders::own_folder()
            .join(format!("shutdown-flush-{}-{name}", std::process::id()));
        fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn passing_two_flushes_sync_the_files_and_append_two_records_of_the_last_file() {
        let blocks = directory("two-flushes");
        for name in [
            "blk00000.dat",
            "blk00002.dat",
            "rev00002.dat",
            "blk00001.dat",
        ] {
            fs::write(blocks.join(name), b"block bytes").unwrap();
        }
        let index_log = blocks.join("index.log");

        flush_at_shutdown(&blocks, &index_log).unwrap();
        flush_at_shutdown(&blocks, &index_log).unwrap();

        let record = [LAST_BLOCK_RECORD_KEY, 2, 0, 0, 0];
        assert_eq!(fs::read(&index_log).unwrap(), [record, record].concat());
        fs::remove_dir_all(&blocks).unwrap();
    }

    #[test]
    fn breaking_a_directory_without_block_files_is_refused() {
        let blocks = directory("no-block-file");

        let refusal = flush_at_shutdown(&blocks, &blocks.join("index.log"));

        assert_eq!(
            refusal,
            Err(ShutdownFlushError::NoBlockFile {
                directory: blocks.clone()
            })
        );
        fs::remove_dir_all(&blocks).unwrap();
    }

    /// The block files are only synced: their bytes stay as they were.
    #[test]
    fn neutral_the_block_files_are_left_unchanged() {
        let blocks = directory("unchanged");
        fs::write(blocks.join("blk00007.dat"), b"seven").unwrap();

        flush_at_shutdown(&blocks, &blocks.join("index.log")).unwrap();

        assert_eq!(fs::read(blocks.join("blk00007.dat")).unwrap(), b"seven");
        fs::remove_dir_all(&blocks).unwrap();
    }

    /// The log of a previous run is removed before a rebuild, as the final state is.
    #[test]
    fn inverse_the_log_of_a_previous_run_is_removed_then_written_again() {
        let blocks = directory("removed");
        fs::write(blocks.join("blk00000.dat"), b"genesis").unwrap();
        let index_log = index_log_beside(&blocks.join("state.bin"));
        flush_at_shutdown(&blocks, &index_log).unwrap();

        remove_previous_index_log(&index_log).unwrap();

        assert!(!index_log.exists());
        assert_eq!(remove_previous_index_log(&index_log), Ok(()));
        fs::remove_dir_all(&blocks).unwrap();
    }

    #[test]
    fn derived_only_the_block_file_names_are_numbered() {
        assert_eq!(block_file_number("blk00094.dat"), Some(94));
        assert_eq!(block_file_number("rev00094.dat"), None);
        assert_eq!(block_file_number("blk.dat"), None);
        assert_eq!(block_file_number("blk0009x.dat"), None);
    }
}
