//! Whether the file that a wallet has open is still the one its path names. Renamed, removed, or replaced meanwhile, it goes on taking what the wallet
//! writes, and nobody finds it there: a removed one is gone for good once the wallet is closed.

use std::fs::{self, File};
use std::io;
use std::path::Path;

/// Whether `path` names `file`. A path that the system does not tell about is taken to name it.
pub(super) fn is_in_its_place(file: &File, path: &Path) -> bool {
    match fs::metadata(path) {
        Ok(named) => is_the_same_file(file, &named),
        Err(refusal) => !matches!(
            refusal.kind(),
            io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
        ),
    }
}

#[cfg(unix)]
fn is_the_same_file(file: &File, named: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;

    file.metadata().map_or(true, |open| {
        (open.dev(), open.ino()) == (named.dev(), named.ino())
    })
}

/// The standard library does not tell which file it is on these systems: only one that is missing is seen.
#[cfg(not(unix))]
fn is_the_same_file(_file: &File, _named: &fs::Metadata) -> bool {
    true
}
