//! The BIP-456 hintsfile of the snapshot's base height, read whole from the operator's file and
//! checked before anything else (the `swiftsync` crate's reader).

use std::fmt;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use bitcoin2050_swiftsync::{HintsfileError, HintsfileIndex, UnspentIndices};
use bitcoin2050_utxo_store::held_files;

use crate::system_files::Refusal;

/// The largest hintsfile read: eight times the draft's mainnet estimate at height 930,000 (119 MB),
/// so that a file of the mainnet's coming years fits, and a wrong path to some huge file is refused
/// before it is read.
pub const MAX_HINTSFILE_BYTES: u64 = 8 * 119_000_000;

/// Why the hintsfile cannot be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HintsLoadError {
    /// The file cannot be opened or read.
    Unreadable {
        /// The file.
        path: PathBuf,
        /// What the system said.
        kind: io::ErrorKind,
    },
    /// The file is larger than [`MAX_HINTSFILE_BYTES`].
    TooLarge {
        /// The file.
        path: PathBuf,
        length_bytes: u64,
    },
    /// The file is not a hintsfile of the base height.
    Refused(HintsfileError),
}

impl fmt::Display for HintsLoadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HintsLoadError::Unreadable { path, kind } => {
                write!(
                    formatter,
                    "hintsfile {}: {reason}",
                    path.display(),
                    reason = Refusal(*kind)
                )
            }
            HintsLoadError::TooLarge { path, length_bytes } => write!(
                formatter,
                "hintsfile {}: {length_bytes} bytes, above the {MAX_HINTSFILE_BYTES} read",
                path.display()
            ),
            HintsLoadError::Refused(refusal) => write!(formatter, "{refusal}"),
        }
    }
}

impl std::error::Error for HintsLoadError {}

/// A hintsfile read and checked, owned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedHints {
    bytes: Vec<u8>,
    index: HintsfileIndex,
}

impl LoadedHints {
    /// Reads the hintsfile at `path`, which must hint `base_height`.
    ///
    /// # Errors
    ///
    /// [`HintsLoadError`]: the file unreadable, too large, or refused with the reader's exact
    /// error.
    pub fn load(path: &Path, base_height: u32) -> Result<LoadedHints, HintsLoadError> {
        let io_error = |error: io::Error| HintsLoadError::Unreadable {
            path: path.to_path_buf(),
            kind: error.kind(),
        };
        let file = held_files::open(path).map_err(io_error)?;
        let length_bytes = file.metadata().map_err(io_error)?.len();
        if length_bytes > MAX_HINTSFILE_BYTES {
            return Err(HintsLoadError::TooLarge {
                path: path.to_path_buf(),
                length_bytes,
            });
        }
        let mut bytes = Vec::new();
        file.take(MAX_HINTSFILE_BYTES)
            .read_to_end(&mut bytes)
            .map_err(io_error)?;
        LoadedHints::from_bytes(bytes, base_height)
    }

    /// The hintsfile `bytes`, which must hint `base_height`.
    ///
    /// # Errors
    ///
    /// [`HintsLoadError::Refused`] with the reader's exact error.
    pub fn from_bytes(bytes: Vec<u8>, base_height: u32) -> Result<LoadedHints, HintsLoadError> {
        let index = HintsfileIndex::of_file_for_height(&bytes, base_height)
            .map_err(HintsLoadError::Refused)?;
        Ok(LoadedHints { bytes, index })
    }

    /// The unspent indices of the block at `height`.
    ///
    /// # Errors
    ///
    /// [`HintsfileError::BlockNotHinted`] for 0 or a height above the base.
    pub fn unspent_indices(&self, height: u32) -> Result<UnspentIndices, HintsfileError> {
        self.index.unspent_indices(&self.bytes, height)
    }

    /// The bytes the file takes in memory.
    #[must_use]
    pub fn memory_bytes(&self) -> usize {
        self.bytes.len()
    }
}
