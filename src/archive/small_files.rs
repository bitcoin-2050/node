//! The archive's small files (`archive.limit`, `archive.choice`, `archive.seed`).

use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use bitcoin2050_utxo_store::held_files;

use crate::system_files::sync_name_of;

/// The suffix of the file written before it replaces the old one.
const PENDING_SUFFIX: &str = ".new";

/// The bytes of `path`, refused past `max_bytes` before anything is allocated for them.
///
/// # Errors
///
/// The file system's error, or [`io::ErrorKind::InvalidData`] past `max_bytes`.
pub fn read_bounded_bytes(path: &Path, max_bytes: u64) -> io::Result<Vec<u8>> {
    let file = held_files::open(path)?;
    let mut bytes = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)?;
    let length_bytes = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if length_bytes > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "longer than the archive's file can be",
        ));
    }
    Ok(bytes)
}

/// The text of `path`, refused past `max_bytes` or when it is not UTF-8.
///
/// # Errors
///
/// As [`read_bounded_bytes`], and [`io::ErrorKind::InvalidData`] for text that is not UTF-8.
pub fn read_bounded_text(path: &Path, max_bytes: u64) -> io::Result<String> {
    let bytes = read_bounded_bytes(path, max_bytes)?;
    String::from_utf8(bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "not UTF-8 text"))
}

/// Writes `contents` to `path` whole, in place of the old file; once this returns, a power cut
/// leaves the new one.
///
/// # Errors
///
/// The file system's error.
pub fn write_replacing(path: &Path, contents: &[u8]) -> io::Result<()> {
    let mut pending_name = path.as_os_str().to_owned();
    pending_name.push(PENDING_SUFFIX);
    let pending = PathBuf::from(pending_name);
    let mut file = held_files::create(&pending)?;
    file.write_all(contents)?;
    file.sync_all()?;
    held_files::rename(&pending, path)?;
    sync_name_of(path)
}
