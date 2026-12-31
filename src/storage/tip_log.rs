//! The tip log of a storage directory, one line per new tip, opened at its first line and kept
//! open.

use std::fs::{File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use bitcoin2050_utxo_store::held_files;

use crate::storage::flat_files::{FileError, FileOperation, file_error};

/// The tip log, in the storage directory.
pub const TIP_LOG_FILE_NAME: &str = "tip.log";
/// Past this, the log starts again: a line for each block of the whole chain would take a hundred
/// megabytes, and `debug.log` has them too.
const MOST_TIP_LOG_BYTES: u64 = 16 * 1024 * 1024;

/// A storage's tip log, opened once.
#[derive(Debug)]
pub struct TipLog {
    path: PathBuf,
    file: Option<File>,
}

impl TipLog {
    /// The tip log of the storage `directory`, not opened yet.
    #[must_use]
    pub fn in_directory(directory: &Path) -> TipLog {
        TipLog {
            path: directory.join(TIP_LOG_FILE_NAME),
            file: None,
        }
    }

    /// Opens the log to append to it, created if absent, unless it is open already.
    ///
    /// # Errors
    ///
    /// [`FileError`] with [`FileOperation::Open`] when the file system refuses.
    pub fn open(&mut self) -> Result<(), FileError> {
        self.opened_file().map(|_| ())
    }

    /// Appends `lines`, one or several, with one write call, the log opened first if it is not.
    ///
    /// # Errors
    ///
    /// [`FileError`]: the log cannot be opened, or the write fails.
    pub fn append(&mut self, lines: &str) -> Result<(), FileError> {
        self.append_within(lines, MOST_TIP_LOG_BYTES)
    }

    fn append_within(&mut self, lines: &str, most_bytes: u64) -> Result<(), FileError> {
        let path = self.path.clone();
        let file = self.opened_file()?;
        let refused = |error: std::io::Error| file_error(&path, FileOperation::Write, &error);
        let length_bytes = file.seek(SeekFrom::End(0)).map_err(refused)?;
        if length_bytes >= most_bytes {
            file.set_len(0).map_err(refused)?;
            file.seek(SeekFrom::Start(0)).map_err(refused)?;
        }
        file.write_all(lines.as_bytes()).map_err(refused)
    }

    /// The open log: the descriptor kept, or a new one, then kept.
    fn opened_file(&mut self) -> Result<&mut File, FileError> {
        let file = match self.file.take() {
            Some(kept) => kept,
            // Not in append mode: Windows then refuses to cut the file.
            None => held_files::open_with(
                OpenOptions::new().create(true).write(true).truncate(false),
                &self.path,
            )
            .map_err(|error| file_error(&self.path, FileOperation::Open, &error))?,
        };
        Ok(self.file.insert(file))
    }
}

#[cfg(test)]
mod tests {
    use super::{TIP_LOG_FILE_NAME, TipLog};

    #[test]
    fn derived_the_log_starts_again_once_full() {
        let directory =
            crate::test_folders::own_folder().join(format!("node-tip-log-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let mut log = TipLog::in_directory(&directory);

        for line in ["one\n", "two\n", "three\n"] {
            log.append_within(line, 8).unwrap();
        }

        let text = std::fs::read_to_string(directory.join(TIP_LOG_FILE_NAME)).unwrap();
        assert_eq!(text, "three\n");
        std::fs::remove_dir_all(&directory).unwrap();
    }
}
