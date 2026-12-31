//! Whether the file of a descriptor wallet may be read by itself: not while the program that wrote it holds it, nor when that program was cut off
//! in the middle of a change. The change is undone from a second file, which only that program reads.

use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use bitcoin2050_utxo_store::held_files;

/// What the second file is named, after the first.
const JOURNAL_SUFFIX: &str = "-journal";
/// How the second file starts while a change is not whole: it is then removed, emptied, or its start erased (the rollback journal of the database
/// file format).
const JOURNAL_MAGIC: [u8; 8] = [0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7];
/// The bytes by which programs tell one another that they hold the database, far past the end of most files: its format sets them at 1 GiB.
const FIRST_LOCK_BYTE: u64 = 0x4000_0000;
const LOCK_BYTE_COUNT: u16 = 512;

/// Refuses the database `data_file` when another program holds it or its last change was cut off. To ask once it is read: whoever came meanwhile is
/// seen too.
///
/// # Errors
///
/// What stands in the way and what to do, or the failure to know.
pub(super) fn refuse_unsettled(data_file: &Path) -> Result<(), String> {
    let unknown = |error: io::Error| format!("{}: {error}", data_file.display());
    if is_held(data_file).map_err(unknown)? {
        return Err(
            "Another program holds this wallet open: unload it there, or stop that program, first."
                .to_owned(),
        );
    }
    let journal = journal_of(data_file);
    if holds_a_cut_change(&journal).map_err(unknown)? {
        return Err(format!(
            "Its last change was cut off, and what undoes it is in {}: open the wallet once with the program that wrote it.",
            journal.display()
        ));
    }
    Ok(())
}

fn journal_of(data_file: &Path) -> PathBuf {
    let mut name = data_file.as_os_str().to_owned();
    name.push(JOURNAL_SUFFIX);
    PathBuf::from(name)
}

fn holds_a_cut_change(journal: &Path) -> io::Result<bool> {
    let file = match held_files::open(journal) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    let mut start = Vec::new();
    let magic_length = u64::try_from(JOURNAL_MAGIC.len()).unwrap_or(u64::MAX);
    file.take(magic_length).read_to_end(&mut start)?;
    Ok(start == JOURNAL_MAGIC)
}

/// Whether another program holds the database for itself. Nothing is locked here.
#[cfg(unix)]
fn is_held(data_file: &Path) -> io::Result<bool> {
    use rustix::process::{Flock, FlockOffsetType, FlockType, fcntl_getlk};

    let file: File = held_files::open(data_file)?;
    let to_read = Flock {
        start: FIRST_LOCK_BYTE,
        length: u64::from(LOCK_BYTE_COUNT),
        pid: None,
        typ: FlockType::ReadLock,
        offset_type: FlockOffsetType::Set,
    };
    Ok(fcntl_getlk(&file, &to_read)?.is_some())
}

/// Whether another program holds the database for itself: Windows then refuses to read the bytes it locked, there or past the end of the file.
/// Nothing is locked here.
#[cfg(windows)]
fn is_held(data_file: &Path) -> io::Result<bool> {
    use std::os::windows::fs::FileExt;

    /// `ERROR_LOCK_VIOLATION`: another program locked some of these bytes for itself.
    const LOCKED_ELSEWHERE: i32 = 33;
    let file: File = held_files::open(data_file)?;
    let mut lock_bytes = vec![0; usize::from(LOCK_BYTE_COUNT)];
    match file.seek_read(&mut lock_bytes, FIRST_LOCK_BYTE) {
        Ok(_) => Ok(false),
        Err(error) if error.raw_os_error() == Some(LOCKED_ELSEWHERE) => Ok(true),
        Err(error) => Err(error),
    }
}

/// On Windows a lock belongs to the open file, not to its program: two files opened here are two programs.
#[cfg(all(test, windows))]
#[allow(
    clippy::unwrap_used,
    reason = "a failure is the test failure, with its location"
)]
mod tests {
    use super::*;

    /// A file as long as a small wallet, and the same opened by another.
    fn file_opened_twice(name: &str) -> (PathBuf, File) {
        let path = crate::test_folders::own_folder()
            .join(format!("wallet-state-{}-{name}", std::process::id()));
        std::fs::write(&path, [0; 4_096]).unwrap();
        let opened_by_another = held_files::open(&path).unwrap();
        (path, opened_by_another)
    }

    #[test]
    fn breaking_a_file_that_another_program_holds_is_refused_until_it_lets_go() {
        let (path, other) = file_opened_twice("held");
        other.lock().unwrap();
        let while_held = refuse_unsettled(&path);
        other.unlock().unwrap();
        let once_free = refuse_unsettled(&path);
        std::fs::remove_file(&path).unwrap();

        let reason = while_held.unwrap_err();
        assert!(
            reason.starts_with("Another program holds this wallet open"),
            "{reason}"
        );
        assert_eq!(once_free, Ok(()));
    }

    /// It has the file open, and locks it only against whoever would write.
    #[test]
    fn neutral_a_program_that_only_reads_stops_nobody() {
        let (path, other) = file_opened_twice("read");
        other.lock_shared().unwrap();
        let while_read = refuse_unsettled(&path);
        other.unlock().unwrap();
        std::fs::remove_file(&path).unwrap();

        assert_eq!(while_read, Ok(()));
    }
}
