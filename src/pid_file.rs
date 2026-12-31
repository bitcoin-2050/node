//! The file that holds the number of the process while it runs (`-pid`).

use std::fmt;
use std::path::{Path, PathBuf};

use bitcoin2050_utxo_store::held_files;

use crate::tools::text::os_error_description;

/// The file, removed once this is dropped.
#[derive(Debug)]
pub struct PidFile {
    path: PathBuf,
}

/// The file cannot be written.
#[derive(Debug)]
pub struct UnwritablePidFile {
    path: PathBuf,
    error: std::io::Error,
}

impl fmt::Display for UnwritablePidFile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "Unable to create the PID file '{}': {}",
            self.path.display(),
            os_error_description(&self.error)
        )?;
        self.error
            .raw_os_error()
            .map_or(Ok(()), |code| write!(formatter, " ({code})"))
    }
}

impl std::error::Error for UnwritablePidFile {}

impl PidFile {
    /// Writes the number of this process at `path`.
    ///
    /// # Errors
    ///
    /// [`UnwritablePidFile`].
    pub fn write_at(path: &Path) -> Result<PidFile, UnwritablePidFile> {
        let number = format!("{}\n", std::process::id());
        held_files::write(path, number).map_err(|error| UnwritablePidFile {
            path: path.to_path_buf(),
            error,
        })?;
        Ok(PidFile {
            path: path.to_path_buf(),
        })
    }
}

impl Drop for PidFile {
    fn drop(&mut self) {
        if let Err(error) = held_files::remove_file(&self.path) {
            crate::log_warning!("Unable to remove PID file: {error}");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::PidFile;

    #[test]
    fn passing_the_file_holds_the_number_while_the_program_runs() {
        let path =
            crate::test_folders::own_folder().join(format!("pid-file-{}", std::process::id()));

        let file = PidFile::write_at(&path).unwrap();
        let written = fs::read_to_string(&path).unwrap();
        drop(file);

        assert_eq!(written, format!("{}\n", std::process::id()));
        assert!(!path.exists());
    }

    #[test]
    fn breaking_a_place_that_cannot_be_written_is_told() {
        let path = crate::test_folders::own_folder().join("no-such-folder/node.pid");

        let refusal = PidFile::write_at(&path).unwrap_err().to_string();

        let expected = format!("Unable to create the PID file '{}': ", path.display());
        assert!(refusal.starts_with(&expected), "{refusal}");
        assert!(
            refusal.ends_with(')') && !refusal.contains("os error"),
            "{refusal}"
        );
    }
}
