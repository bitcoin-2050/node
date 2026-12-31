//! What the node asks of a file or a folder in the words of the system it runs on, in one place: a read or a write at
//! a position, a folder made durable, a file kept to its owner, the room left on the disk.

use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
#[cfg(any(windows, test))]
use std::time::Duration;

use bitcoin2050_utxo_store::held_files;
use bitcoin2050_utxo_store::system_folders::is_made_by_the_system;

pub(crate) use bitcoin2050_block_files::PositionedBytes;

/// Writes all of `bytes` into `file` from `offset_bytes`. On Windows, the file's own cursor moves.
///
/// # Errors
///
/// The file system's.
#[cfg(unix)]
pub(crate) fn write_all_at(file: &File, bytes: &[u8], offset_bytes: u64) -> io::Result<()> {
    std::os::unix::fs::FileExt::write_all_at(file, bytes, offset_bytes)
}

/// Writes all of `bytes` into `file` from `offset_bytes`. On Windows, the file's own cursor moves.
///
/// # Errors
///
/// The file system's.
#[cfg(windows)]
pub(crate) fn write_all_at(file: &File, bytes: &[u8], offset_bytes: u64) -> io::Result<()> {
    write_all_by(bytes, offset_bytes, |part, part_offset_bytes| {
        std::os::windows::fs::FileExt::seek_write(file, part, part_offset_bytes)
    })
}

/// Writes all of `bytes` from `offset_bytes`, `write_at` taking some of them at each call: how many.
#[cfg(any(windows, test))]
fn write_all_by(
    bytes: &[u8],
    offset_bytes: u64,
    write_at: impl Fn(&[u8], u64) -> io::Result<usize>,
) -> io::Result<()> {
    let mut left = bytes;
    let mut next_offset_bytes = offset_bytes;
    while !left.is_empty() {
        match write_at(left, next_offset_bytes) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(written_count) => {
                left = left.get(written_count..).unwrap_or_default();
                let written_bytes = u64::try_from(written_count).map_err(io::Error::other)?;
                next_offset_bytes = next_offset_bytes.saturating_add(written_bytes);
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// What the system said of `path`, that file named before its words: told `Permission denied` alone, the owner of the node would look for it.
pub(crate) fn naming(path: &Path) -> impl Fn(io::Error) -> io::Error + '_ {
    |error| io::Error::new(error.kind(), format!("{}: {error}", path.display()))
}

/// Whether there is something at `path`, or behind it when it is a link. To ask before removing, moving or writing over anything: `exists` says no as well when
/// the system refuses to look, and what is there would be taken for gone.
///
/// # Errors
///
/// The refusal of the system, that file named.
pub(crate) fn is_there(path: &Path) -> io::Result<bool> {
    match path.try_exists() {
        // What should be a folder on the way is a file: there is nothing under it.
        Err(error) if error.kind() == io::ErrorKind::NotADirectory => Ok(false),
        looked => looked.map_err(naming(path)),
    }
}

/// [`is_there`], for whoever does the harmless thing when something is: what the system refuses to look at counts.
pub(crate) fn may_be_there(path: &Path) -> bool {
    !matches!(is_there(path), Ok(false))
}

/// Whether `path` is a folder; not when nothing is there.
///
/// # Errors
///
/// Those of [`is_there`].
pub(crate) fn is_a_directory(path: &Path) -> io::Result<bool> {
    Ok(is_there(path)? && std::fs::metadata(path).map_err(naming(path))?.is_dir())
}

/// Whether `directory` holds anything, beside what a system makes by itself at the root of each disk. One that is not there holds nothing.
///
/// # Errors
///
/// The file system's.
pub(crate) fn holds_anything(directory: &Path) -> io::Result<bool> {
    let entries = match std::fs::read_dir(directory) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        listed => listed?,
    };
    for entry in entries {
        if !is_made_by_the_system(&entry?.file_name()) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Removes `directory` and all that it holds. One that is a link stays, and only what it leads to is emptied: its owner keeps that on another disk most
/// often, and what is made there next has to go to the same place. So does one that is the root of a disk, which no system removes.
///
/// # Errors
///
/// The file system's.
pub(crate) fn remove_directory(directory: &Path) -> io::Result<()> {
    empty_directory(directory)?;
    if directory.is_symlink() {
        return Ok(());
    }
    match held_files::remove_dir_all(directory) {
        Err(_) if directory.is_dir() && !holds_anything(directory)? => Ok(()),
        removed => removed,
    }
}

/// Removes what `directory` holds, but for what a system makes by itself at the root of each disk: that is often not the node's to remove.
fn empty_directory(directory: &Path) -> io::Result<()> {
    for entry in std::fs::read_dir(directory)? {
        let entry = entry?;
        if is_made_by_the_system(&entry.file_name()) {
            continue;
        }
        if entry.file_type()?.is_dir() {
            held_files::remove_dir_all(entry.path())?;
        } else {
            held_files::remove_file(entry.path())?;
        }
    }
    Ok(())
}

/// Puts `contents` in `file`, whole or not at all, a power cut included.
///
/// # Errors
///
/// The file system's.
pub(crate) fn replace_file(file: &Path, contents: &[u8]) -> io::Result<()> {
    let new_file = file.with_extension("new");
    let mut opened = held_files::create(&new_file)?;
    opened.write_all(contents)?;
    opened.sync_all()?;
    drop(opened);
    held_files::rename(&new_file, file)?;
    sync_name_of(file)
}

/// The most links followed from one name: more than any system follows.
const MOST_LINKS_FOLLOWED: usize = 64;

/// Where the file at `path` is, or would be made: every link of its name followed, one that leads to nothing yet too. What is written beside a link and
/// takes its place is not where its owner keeps it, on another disk most often.
///
/// # Errors
///
/// The file system's, or links that lead to one another.
pub(crate) fn behind_its_links(path: &Path) -> io::Result<PathBuf> {
    let mut place = path.to_path_buf();
    for _ in 0..MOST_LINKS_FOLLOWED {
        if !place.is_symlink() {
            return Ok(place);
        }
        let target = std::fs::read_link(&place)?;
        let directory = place.parent().unwrap_or_else(|| Path::new(""));
        place = directory.join(target);
    }
    Err(io::Error::other(format!(
        "the links of {} lead to one another",
        path.display()
    )))
}

/// Whether a file can be made in `directory`: asked of the system by making one, since the rights of a folder do not say all.
pub(crate) fn can_write_in(directory: &Path) -> bool {
    let probe = directory.join(format!(".writable-{}", std::process::id()));
    if held_files::create(&probe).is_err() {
        return false;
    }
    held_files::remove_file(&probe).is_ok()
}

/// Makes durable the names in `directory`: of the files created there, renamed or removed.
///
/// # Errors
///
/// The file system's.
pub(crate) fn sync_names_in(directory: &Path) -> io::Result<()> {
    open_directory(directory)?.sync_all()
}

/// [`sync_names_in`] for the directory that holds `path`; a name alone is in the current one.
///
/// # Errors
///
/// The file system's.
pub(crate) fn sync_name_of(path: &Path) -> io::Result<()> {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => sync_names_in(parent),
        Some(_) | None => sync_names_in(Path::new(".")),
    }
}

#[cfg(unix)]
fn open_directory(directory: &Path) -> io::Result<File> {
    held_files::open(directory)
}

/// Windows opens a directory as a file only when told so, and brings to the disk only what is open for writing.
#[cfg(windows)]
fn open_directory(directory: &Path) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;

    /// `CreateFileW`'s flag for a directory.
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    held_files::open_with(
        OpenOptions::new()
            .write(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS),
        directory,
    )
}

/// Gives the file or the directory `from` the name `destination`, at once: whoever is stopped meanwhile finds it whole, under one name or the other.
///
/// # Errors
///
/// The file system's, and [`io::ErrorKind::ResourceBusy`] for what another program holds.
pub(crate) fn rename(from: &Path, destination: &Path) -> io::Result<()> {
    if is_a_directory(from)? {
        return rename_directory(from, destination);
    }
    held_files::rename(from, destination)
}

#[cfg(unix)]
fn rename_directory(from: &Path, destination: &Path) -> io::Result<()> {
    held_files::rename(from, destination)
}

/// Windows moves no directory as long as one of its files is open, in this program or in another, as a backup: it is asked again until they are all closed. They
/// are never moved one by one: stopped in the middle, the node would find half of them under each name.
#[cfg(windows)]
fn rename_directory(from: &Path, destination: &Path) -> io::Result<()> {
    let Err(refusal) = once_its_files_are_closed(|| held_files::rename(from, destination)) else {
        return Ok(());
    };
    let is_denied = refusal.kind() == io::ErrorKind::PermissionDenied;
    let Some(file) = open_file_under(from).filter(|_file| is_denied) else {
        // A right is missing, or a program is in the directory without a file of it: Windows does not say which.
        return Err(refusal);
    };
    let reason = format!("{} is open in a program", file.display());
    crate::log_warning!(
        "{reason}, and its folder cannot take the name {}: close it, and try again",
        destination.display()
    );
    Err(io::Error::new(io::ErrorKind::ResourceBusy, reason))
}

/// The first file found open under `directory`, in any program: its owner knows then what to close.
#[cfg(windows)]
fn open_file_under(directory: &Path) -> Option<PathBuf> {
    use std::os::windows::fs::OpenOptionsExt;

    /// Nobody else may have the file open.
    const NO_SHARING: u32 = 0;
    /// `ERROR_SHARING_VIOLATION`: somebody has.
    const OPEN_ELSEWHERE: i32 = 32;
    for entry in std::fs::read_dir(directory).ok()?.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if let Some(file) = open_file_under(&path) {
                return Some(file);
            }
            continue;
        }
        let alone = OpenOptions::new()
            .read(true)
            .share_mode(NO_SHARING)
            .open(&path);
        if alone.is_err_and(|refusal| refusal.raw_os_error() == Some(OPEN_ELSEWHERE)) {
            return Some(path);
        }
    }
    None
}

/// Between two tries: about one step of the clock of Windows.
#[cfg(any(windows, test))]
const NEXT_TRY: Duration = Duration::from_millis(20);
/// They last as long as a file may be held, [`held_files::LONGEST_HOLD`].
#[cfg(any(windows, test))]
const MOST_TRIES: u32 = 500;

/// The answer of `rename`, asked again as long as it is "access denied", [`MOST_TRIES`] in all: what Windows says of a directory that has an open file, and of
/// a right that is missing.
#[cfg(any(windows, test))]
fn once_its_files_are_closed(mut rename: impl FnMut() -> io::Result<()>) -> io::Result<()> {
    for _ in 1..MOST_TRIES {
        match rename() {
            Err(refusal) if refusal.kind() == io::ErrorKind::PermissionDenied => {}
            answer => return answer,
        }
        std::thread::sleep(NEXT_TRY);
    }
    rename()
}

/// Why the system refused a file, said after its name.
pub(crate) struct Refusal(pub(crate) io::ErrorKind);

impl fmt::Display for Refusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0 == io::ErrorKind::ResourceBusy {
            return formatter.write_str("another program holds it");
        }
        self.0.fmt(formatter)
    }
}

/// Opens `path` so that it may be brought to the disk, its content left alone: for reading, and for
/// writing too on Windows, which refuses it otherwise.
///
/// # Errors
///
/// The file system's.
pub(crate) fn open_to_sync(path: &Path) -> io::Result<File> {
    held_files::open_with(OpenOptions::new().read(true).write(cfg!(windows)), path)
}

/// Who may read a file of the node, beside the user that runs it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Readers {
    #[default]
    ItsOwner,
    ItsGroup,
    Everyone,
}

impl Readers {
    /// Those that an option names.
    #[must_use]
    pub fn named(name: &str) -> Option<Readers> {
        match name {
            "owner" => Some(Readers::ItsOwner),
            "group" => Some(Readers::ItsGroup),
            "all" => Some(Readers::Everyone),
            _ => None,
        }
    }
}

/// Lets `readers` read the open file, whatever the user's own habit takes away from new files.
///
/// # Errors
///
/// The file system's.
#[cfg(unix)]
pub(crate) fn let_read(file: &File, readers: Readers) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let mode = match readers {
        Readers::ItsOwner => return Ok(()),
        Readers::ItsGroup => 0o640,
        Readers::Everyone => 0o644,
    };
    file.set_permissions(std::fs::Permissions::from_mode(mode))
}

/// On Windows a file takes the permissions of its folder, and only the user changes those.
#[cfg(windows)]
#[expect(clippy::unnecessary_wraps, reason = "elsewhere the system may refuse")]
pub(crate) fn let_read(_file: &File, _readers: Readers) -> io::Result<()> {
    Ok(())
}

/// Whoever opens a file with `options` and creates it is the only one who may read it: mode 0600.
#[cfg(unix)]
pub(crate) fn for_its_owner_only(options: &mut OpenOptions) -> &mut OpenOptions {
    use std::os::unix::fs::OpenOptionsExt;

    options.mode(crate::process_setup::PRIVATE_FILE_MODE)
}

/// On Windows a file takes the permissions of its folder, and the user's own folders are closed to the other users.
#[cfg(windows)]
pub(crate) fn for_its_owner_only(options: &mut OpenOptions) -> &mut OpenOptions {
    options
}

/// Puts `contents` in the file at `path`, for its owner alone: written beside it, then renamed over it.
///
/// # Errors
///
/// The file system's; the file already there is then unchanged.
pub(crate) fn replace_file_of_its_owner(path: &Path, contents: &[u8]) -> io::Result<()> {
    let temporary_path = path.with_extension("tmp");
    // One left by a run that was cut may be open to others.
    held_files::remove_file(&temporary_path).or_else(none_if_absent)?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    let mut file = held_files::open_with(for_its_owner_only(&mut options), &temporary_path)?;
    file.write_all(contents)?;
    file.sync_all()?;
    held_files::rename(&temporary_path, path)
}

/// What removing a file gives when a file that is not there is no failure.
pub(crate) fn none_if_absent(error: io::Error) -> io::Result<()> {
    if error.kind() == io::ErrorKind::NotFound {
        return Ok(());
    }
    Err(error)
}

/// The room left to the node on the disk of `directory`; none where the system does not tell.
///
/// # Errors
///
/// The file system's.
#[cfg(unix)]
pub(crate) fn free_bytes_around(directory: &Path) -> io::Result<Option<u64>> {
    let disk = rustix::fs::statvfs(directory)?;
    Ok(Some(disk.f_bavail.saturating_mul(disk.f_frsize)))
}

/// The room left to the node on the disk of `directory`; none where the system does not tell.
///
/// # Errors
///
/// The file system's.
#[cfg(windows)]
#[expect(
    clippy::unnecessary_wraps,
    reason = "the same signature as where the question can fail"
)]
pub(crate) fn free_bytes_around(_directory: &Path) -> io::Result<Option<u64>> {
    Ok(None)
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::io;
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use bitcoin2050_utxo_store::held_files;

    #[cfg(windows)]
    use super::open_file_under;
    use super::{
        MOST_TRIES, NEXT_TRY, PositionedBytes, free_bytes_around, once_its_files_are_closed,
        open_to_sync, rename, sync_name_of, sync_names_in, write_all_at, write_all_by,
    };
    #[cfg(unix)]
    use super::{holds_anything, remove_directory};

    fn scratch_directory(name: &str) -> PathBuf {
        let directory = crate::test_folders::own_folder()
            .join(format!("node-files-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        directory
    }

    /// The root of an ext4 disk: its `lost+found` belongs to the system, and nobody else reads it.
    #[cfg(unix)]
    #[test]
    fn breaking_what_the_system_made_at_the_root_of_a_disk_is_neither_counted_nor_removed() {
        use std::os::unix::fs::PermissionsExt;

        let directory = scratch_directory("new-disk");
        let made_by_the_system = directory.join("lost+found");
        std::fs::create_dir(&made_by_the_system).unwrap();
        std::fs::set_permissions(&made_by_the_system, PermissionsExt::from_mode(0o000)).unwrap();
        assert!(!holds_anything(&directory).unwrap());

        std::fs::create_dir(directory.join("coins")).unwrap();
        std::fs::write(directory.join("coins/segment"), b"coins").unwrap();
        assert!(holds_anything(&directory).unwrap());
        remove_directory(&directory).unwrap();

        assert!(!directory.join("coins").exists());
        assert!(!holds_anything(&directory).unwrap());
        // Whoever is root took the whole directory away.
        if made_by_the_system.exists() {
            std::fs::set_permissions(&made_by_the_system, PermissionsExt::from_mode(0o700))
                .unwrap();
            std::fs::remove_dir_all(&directory).unwrap();
        }
    }

    #[test]
    fn passing_bytes_written_at_a_position_leave_those_before() {
        let directory = scratch_directory("write-at");
        let path = directory.join("file");
        std::fs::write(&path, b"0123456789").unwrap();
        let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();

        write_all_at(&file, b"abc", 4).unwrap();
        write_all_at(&file, b"end", 9).unwrap();

        drop(file);
        assert_eq!(std::fs::read(&path).unwrap(), b"0123abc78end");
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn inverse_bytes_written_at_a_position_are_read_there() {
        let directory = scratch_directory("read-back");
        let path = directory.join("file");
        let written = std::fs::File::create_new(&path).unwrap();
        write_all_at(&written, b"far away", 100_000).unwrap();
        drop(written);

        let mut read_back = [0; 8];
        let file = std::fs::File::open(&path).unwrap();
        file.read_exact_at(&mut read_back, 100_000).unwrap();

        assert_eq!(&read_back, b"far away");
        drop(file);
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// The system takes some of the bytes at each call, or is interrupted by a signal.
    #[test]
    fn neutral_bytes_taken_by_pieces_are_all_written_in_order() {
        let written = RefCell::new(Vec::new());
        let is_interrupted = Cell::new(true);

        write_all_by(b"seven b", 5, |part, offset_bytes| {
            if is_interrupted.replace(false) {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let taken = part.len().min(3);
            written
                .borrow_mut()
                .push((offset_bytes, part[..taken].to_vec()));
            Ok(taken)
        })
        .unwrap();

        let expected = [
            (5, b"sev".to_vec()),
            (8, b"en ".to_vec()),
            (11, b"b".to_vec()),
        ];
        assert_eq!(written.into_inner(), expected);
    }

    /// A directory in `scratch`, with a file in it and another one deeper; and the name that it is to take.
    fn directory_to_move(scratch: &Path) -> (PathBuf, PathBuf) {
        let (from, destination) = (scratch.join("from"), scratch.join("to"));
        std::fs::create_dir_all(from.join("inner")).unwrap();
        std::fs::write(from.join("held"), b"held").unwrap();
        std::fs::write(from.join("inner/other"), b"other").unwrap();
        (from, destination)
    }

    fn assert_is_whole(directory: &Path) {
        assert_eq!(std::fs::read(directory.join("held")).unwrap(), b"held");
        let deeper = directory.join("inner/other");
        assert_eq!(std::fs::read(deeper).unwrap(), b"other");
    }

    /// One of its files is open for a moment, as an antivirus or a backup opens it.
    #[test]
    fn passing_a_directory_takes_its_name_once_its_files_are_closed() {
        let scratch = scratch_directory("moved");
        let (from, destination) = directory_to_move(&scratch);
        let held = std::fs::File::open(from.join("inner/other")).unwrap();

        std::thread::scope(|scope| {
            scope.spawn(move || {
                std::thread::sleep(Duration::from_millis(200));
                drop(held);
            });
            rename(&from, &destination).unwrap();
        });

        assert!(!from.exists());
        assert_is_whole(&destination);
        std::fs::remove_dir_all(&scratch).unwrap();
    }

    /// Whatever program has it open, and however: nothing has moved.
    #[cfg(windows)]
    #[test]
    fn breaking_a_directory_whose_file_stays_open_is_left_whole() {
        let scratch = scratch_directory("held");
        let (from, destination) = directory_to_move(&scratch);
        let held = std::fs::File::open(from.join("inner/other")).unwrap();

        let refusal = rename(&from, &destination).unwrap_err();

        assert_eq!(refusal.kind(), io::ErrorKind::ResourceBusy);
        assert!(!destination.exists());
        assert_is_whole(&from);
        assert_eq!(open_file_under(&from), Some(from.join("inner/other")));
        drop(held);
        assert_eq!(open_file_under(&from), None);
        rename(&from, &destination).unwrap();
        assert_is_whole(&destination);
        std::fs::remove_dir_all(&scratch).unwrap();
    }

    /// Two directories never become one.
    #[test]
    fn breaking_a_directory_does_not_go_into_one_that_holds_something() {
        let scratch = scratch_directory("in-the-way");
        let (from, destination) = directory_to_move(&scratch);
        std::fs::create_dir(&destination).unwrap();
        std::fs::write(destination.join("already"), b"there").unwrap();

        let refusal = rename(&from, &destination).unwrap_err();

        assert_eq!(refusal.kind(), io::ErrorKind::DirectoryNotEmpty);
        assert_is_whole(&from);
        assert_eq!(std::fs::read_dir(&destination).unwrap().count(), 1);
        std::fs::remove_dir_all(&scratch).unwrap();
    }

    #[test]
    fn derived_a_directory_is_asked_for_again_until_its_files_are_closed() {
        const DENIED: u32 = 3;
        let tries = Cell::new(0);

        let moved = once_its_files_are_closed(|| {
            tries.set(tries.get() + 1);
            if tries.get() <= DENIED {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            Ok(())
        });

        assert!(moved.is_ok());
        assert_eq!(tries.get(), DENIED + 1);
        assert_eq!(MOST_TRIES * NEXT_TRY, held_files::LONGEST_HOLD);
    }

    /// A program is in it, as a terminal, and has none of its files open. Windows says the same of a right that is missing: no file is accused.
    #[cfg(windows)]
    #[test]
    fn breaking_a_directory_refused_without_an_open_file_says_that_it_is_denied() {
        use std::os::windows::fs::OpenOptionsExt;

        /// `CreateFileW`'s flag for a directory.
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        let scratch = scratch_directory("walked-in");
        let (from, destination) = directory_to_move(&scratch);
        let place = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(from.join("inner"))
            .unwrap();

        let refusal = rename(&from, &destination).unwrap_err();

        assert_eq!(refusal.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(open_file_under(&from), None);
        assert_is_whole(&from);
        drop(place);
        rename(&from, &destination).unwrap();
        assert_is_whole(&destination);
        std::fs::remove_dir_all(&scratch).unwrap();
    }

    #[test]
    fn neutral_another_refusal_is_told_at_once() {
        let tries = Cell::new(0);

        let refusal = once_its_files_are_closed(|| {
            tries.set(tries.get() + 1);
            Err(io::ErrorKind::NotFound.into())
        })
        .unwrap_err();

        assert_eq!(refusal.kind(), io::ErrorKind::NotFound);
        assert_eq!(tries.get(), 1);
    }

    /// Opened to be synced, a file keeps its content.
    #[test]
    fn neutral_a_file_opened_to_be_synced_keeps_its_content() {
        let directory = scratch_directory("synced");
        let path = directory.join("file");
        std::fs::write(&path, b"unchanged").unwrap();

        open_to_sync(&path).unwrap().sync_all().unwrap();

        assert_eq!(std::fs::read(&path).unwrap(), b"unchanged");
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn breaking_a_disk_that_takes_nothing_is_told() {
        let refused = write_all_by(b"bytes", 0, |_part, _offset_bytes| Ok(0)).unwrap_err();

        assert_eq!(refused.kind(), io::ErrorKind::WriteZero);
    }

    #[test]
    fn breaking_a_folder_that_is_gone_is_not_said_durable() {
        let directory = scratch_directory("gone");
        std::fs::remove_dir_all(&directory).unwrap();

        let refused = sync_names_in(&directory).unwrap_err();

        assert_eq!(refused.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn derived_the_names_beside_a_file_are_those_of_its_folder() {
        let directory = scratch_directory("name-of");

        assert!(sync_name_of(&directory.join("file")).is_ok());
        assert!(sync_name_of(Path::new("a-name-alone")).is_ok());

        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn derived_the_room_left_is_told_where_the_system_tells_it() {
        let free_bytes = free_bytes_around(&crate::test_folders::own_folder()).unwrap();

        assert_eq!(free_bytes.is_some(), cfg!(unix));
        assert_ne!(free_bytes, Some(0));
    }
}
