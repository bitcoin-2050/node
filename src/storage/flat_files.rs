//! Numbered files that only grow, from `blocks-00000.dat` and `undo-00000.dat` on.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::{fmt, io};

use bitcoin2050_utxo_store::held_files;

use crate::disk_writes::{self, WritePurpose};
use crate::system_files::{PositionedBytes, Refusal, sync_names_in, write_all_at};

/// Bytes in a mebibyte.
const BYTES_PER_MEBIBYTE: u64 = 1024 * 1024;
/// The chunk a block file grows by.
pub const BLOCK_FILE_CHUNK_SIZE_BYTES: u64 = 16 * BYTES_PER_MEBIBYTE;
/// The chunk an undo file grows by.
pub const UNDO_FILE_CHUNK_SIZE_BYTES: u64 = BYTES_PER_MEBIBYTE;

/// What a sequence of files holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FileKind {
    /// Blocks, as received.
    Blocks,
    /// The undo data of the blocks of the block file of the same number.
    Undo,
}

impl FileKind {
    /// The start of each file's name.
    #[must_use]
    pub const fn prefix(self) -> &'static str {
        match self {
            FileKind::Blocks => "blocks",
            FileKind::Undo => "undo",
        }
    }

    /// The name of file `file_number`.
    #[must_use]
    pub fn file_name(self, file_number: u32) -> String {
        format!("{}-{file_number:05}.dat", self.prefix())
    }

    /// Whether `name` is that of a file of this kind.
    #[must_use]
    pub fn is_name_of_one(self, name: &str) -> bool {
        self.number_in(name).is_some()
    }

    /// The number in `name`, when it is one that [`Self::file_name`] gives.
    fn number_in(self, name: &str) -> Option<u32> {
        let after_the_prefix = name.strip_prefix(self.prefix())?.strip_prefix('-')?;
        let number = after_the_prefix.strip_suffix(".dat")?.parse().ok()?;
        (self.file_name(number) == name).then_some(number)
    }

    /// What the bytes written in the files are counted as.
    const fn write_purpose(self) -> WritePurpose {
        match self {
            FileKind::Blocks => WritePurpose::Blocks,
            FileKind::Undo => WritePurpose::UndoData,
        }
    }

    /// The chunk the files grow by.
    #[must_use]
    pub const fn chunk_size_bytes(self) -> u64 {
        match self {
            FileKind::Blocks => BLOCK_FILE_CHUNK_SIZE_BYTES,
            FileKind::Undo => UNDO_FILE_CHUNK_SIZE_BYTES,
        }
    }
}

/// Writes `file` out before it is cut: Apple's file system otherwise reserves for good the part that was
/// grown and not yet written.
#[cfg(target_vendor = "apple")]
fn write_out_before_the_cut(file: &File) -> io::Result<()> {
    Ok(rustix::fs::fsync(file)?)
}

/// Nothing to do elsewhere: what a cut takes away is given back.
#[cfg(not(target_vendor = "apple"))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "the same signature as where the writing can fail"
)]
fn write_out_before_the_cut(_file: &File) -> io::Result<()> {
    Ok(())
}

/// What a flush does besides syncing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlushMode {
    /// The file stays open for more records: its pre-allocated tail is kept.
    KeepPreallocation,
    /// No record will be added: the file is cut back to the bytes used.
    Finalize,
}

/// The file operation that failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileOperation {
    /// Creating the directory.
    CreateDirectory,
    /// Opening the file.
    Open,
    /// Reading its length.
    Measure,
    /// Growing it by a chunk.
    Preallocate,
    /// Writing a record.
    Write,
    /// Cutting it back to the bytes used.
    Truncate,
    /// Syncing it.
    Sync,
    /// Syncing its directory.
    SyncDirectory,
    /// Reading a record.
    Read,
    /// Renaming it over the file it replaces.
    Rename,
    /// Deleting it, once pruned.
    Remove,
}

impl fmt::Display for FileOperation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FileOperation::CreateDirectory => formatter.write_str("create the directory"),
            FileOperation::Open => formatter.write_str("open"),
            FileOperation::Measure => formatter.write_str("measure"),
            FileOperation::Preallocate => formatter.write_str("grow"),
            FileOperation::Write => formatter.write_str("write"),
            FileOperation::Truncate => formatter.write_str("shorten"),
            FileOperation::Sync => formatter.write_str("sync"),
            FileOperation::SyncDirectory => formatter.write_str("sync the directory of"),
            FileOperation::Read => formatter.write_str("read"),
            FileOperation::Rename => formatter.write_str("rename"),
            FileOperation::Remove => formatter.write_str("remove"),
        }
    }
}

/// A file operation that failed: where, what, and the system's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileError {
    /// The file or directory.
    pub path: PathBuf,
    /// What failed.
    pub operation: FileOperation,
    /// The system's answer.
    pub kind: io::ErrorKind,
}

impl fmt::Display for FileError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "cannot {} {}: {}",
            self.operation,
            self.path.display(),
            Refusal(self.kind)
        )
    }
}

impl std::error::Error for FileError {}

impl FileError {
    /// Whether the file is missing or ends too soon. Any other answer of the system leaves it as it was: the rights on it, its owner, the disk it is on.
    #[must_use]
    pub fn is_damage(&self) -> bool {
        matches!(
            self.kind,
            io::ErrorKind::NotFound | io::ErrorKind::UnexpectedEof
        )
    }
}

type FilesByNumber = HashMap<u32, Arc<File>>;

/// The files a sequence's writer holds open, by number, shared with the readers made from it: a
/// reader reads a file the writer holds through the writer's descriptor (module documentation).
#[derive(Debug, Clone)]
enum OpenFiles {
    OfTheWriter(Arc<Mutex<FilesByNumber>>),
    /// Seen by a reader, which may live for longer: they close with the writer all the same. Windows moves no folder that has an open file, and that of the
    /// blocks changes its name while the node runs.
    SeenByAReader(Weak<Mutex<FilesByNumber>>),
}

impl OpenFiles {
    fn of_a_writer() -> OpenFiles {
        OpenFiles::OfTheWriter(Arc::default())
    }

    fn seen_by_a_reader(&self) -> OpenFiles {
        OpenFiles::SeenByAReader(match self {
            OpenFiles::OfTheWriter(files) => Arc::downgrade(files),
            OpenFiles::SeenByAReader(files) => Weak::clone(files),
        })
    }

    /// The descriptor of file `file_number`, if the writer holds it open.
    fn get(&self, file_number: u32) -> Option<Arc<File>> {
        self.with(|files| files.get(&file_number).cloned())
            .flatten()
    }

    /// Holds `file` open as file `file_number`, and returns it.
    fn insert(&self, file_number: u32, file: File) -> Arc<File> {
        let shared = Arc::new(file);
        self.with(|files| files.insert(file_number, Arc::clone(&shared)));
        shared
    }

    /// Stops holding file `file_number`: it closes once the last read through it ends.
    fn remove(&self, file_number: u32) {
        self.with(|files| files.remove(&file_number));
    }

    /// What `look` finds in the files, or does to them; `None` once their writer is gone.
    fn with<Found>(&self, look: impl FnOnce(&mut FilesByNumber) -> Found) -> Option<Found> {
        let files = match self {
            OpenFiles::OfTheWriter(files) => Arc::clone(files),
            OpenFiles::SeenByAReader(files) => files.upgrade()?,
        };
        // A thread that panicked holding the lock left the map whole: each change is one insertion
        // or one removal, done under the lock alone.
        let mut files = files.lock().unwrap_or_else(PoisonError::into_inner);
        Some(look(&mut files))
    }
}

/// When the bytes given to a sequence go to its files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WriteTime {
    /// Before the call that gives them returns.
    #[default]
    AtOnce,
    /// At the next [`FlatFiles::write_what_was_put_off`] or [`FlatFiles::flush`]: a disk that somebody else keeps busy takes
    /// hundreds of milliseconds for a few bytes. They are read meanwhile as if they were written.
    Later,
}

/// Bytes given to a file, not written yet.
#[derive(Debug, Clone)]
struct PutOffWrite {
    file_number: u32,
    offset_bytes: u64,
    bytes: Arc<[u8]>,
}

impl PutOffWrite {
    fn end_bytes(&self) -> u64 {
        let length_bytes = u64::try_from(self.bytes.len()).unwrap_or(u64::MAX);
        self.offset_bytes.saturating_add(length_bytes)
    }

    /// The `length` bytes at `offset_bytes`, when they are all of this write.
    fn part_at(&self, offset_bytes: u64, length: usize) -> Option<&[u8]> {
        let start = usize::try_from(offset_bytes.checked_sub(self.offset_bytes)?).ok()?;
        self.bytes.get(start..start.checked_add(length)?)
    }
}

/// The writes put off, in the order they were given, shared with the readers.
#[derive(Debug, Clone, Default)]
struct PutOffWrites {
    waiting: Arc<Mutex<Vec<PutOffWrite>>>,
}

impl PutOffWrites {
    fn lock(&self) -> MutexGuard<'_, Vec<PutOffWrite>> {
        // Each change is one push or one removal: a thread that panicked left the list whole.
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn first(&self) -> Option<PutOffWrite> {
        self.lock().first().cloned()
    }

    fn of_file(&self, file_number: u32) -> Vec<PutOffWrite> {
        let waiting = self.lock();
        let of_this_file = waiting
            .iter()
            .filter(|write| write.file_number == file_number);
        of_this_file.cloned().collect()
    }
}

/// A sequence of numbered files of one kind in one directory, with the files written to kept open,
/// and read through those descriptors.
#[derive(Debug)]
pub struct FlatFiles {
    directory: PathBuf,
    kind: FileKind,
    open_files: OpenFiles,
    write_time: WriteTime,
    put_off: PutOffWrites,
}

/// One flat file open for reading, its length known: a record is read by its header, then its data,
/// and opening the file twice for them cost more than reading them.
#[derive(Debug)]
pub struct FlatFileReader {
    /// `None` when every byte of the file is still to be written.
    file: Option<Arc<File>>,
    path: PathBuf,
    length_bytes: u64,
    /// What was still to be written when this was opened.
    put_off: Vec<PutOffWrite>,
}

impl FlatFileReader {
    /// The file at `path`, that no node writes any more.
    ///
    /// # Errors
    ///
    /// [`FileError`]: a missing file, or one the system does not measure.
    pub(super) fn of_path(path: &Path) -> Result<FlatFileReader, FileError> {
        let file = held_files::open(path)
            .map_err(|error| file_error(path, FileOperation::Open, &error))?;
        let metadata = file
            .metadata()
            .map_err(|error| file_error(path, FileOperation::Measure, &error))?;
        Ok(FlatFileReader {
            file: Some(Arc::new(file)),
            path: path.to_path_buf(),
            length_bytes: metadata.len(),
            put_off: Vec::new(),
        })
    }

    pub(super) fn length_bytes(&self) -> u64 {
        self.length_bytes
    }

    /// The `length_bytes` bytes at `offset_bytes`, once the file is known to hold them.
    ///
    /// # Errors
    ///
    /// [`FileError`]: a range past the file's end ([`io::ErrorKind::UnexpectedEof`]).
    pub fn read_at(&self, offset_bytes: u64, length_bytes: u32) -> Result<Vec<u8>, FileError> {
        let refusal = |kind: io::ErrorKind| FileError {
            path: self.path.clone(),
            operation: FileOperation::Read,
            kind,
        };
        let end_bytes = offset_bytes.checked_add(u64::from(length_bytes));
        let is_within_file = end_bytes.is_some_and(|end| end <= self.length_bytes);
        if !is_within_file {
            return Err(refusal(io::ErrorKind::UnexpectedEof));
        }
        let length =
            usize::try_from(length_bytes).map_err(|_| refusal(io::ErrorKind::OutOfMemory))?;
        // A record is given whole: what is read of it is all put off, or all written.
        let mut put_off = self.put_off.iter();
        if let Some(bytes) = put_off.find_map(|write| write.part_at(offset_bytes, length)) {
            return Ok(bytes.to_vec());
        }
        let file = self
            .file
            .as_ref()
            .ok_or_else(|| refusal(io::ErrorKind::UnexpectedEof))?;
        let mut bytes = vec![0; length];
        file.read_exact_at(&mut bytes, offset_bytes)
            .map_err(|error| file_error(&self.path, FileOperation::Read, &error))?;
        Ok(bytes)
    }
}

impl FlatFiles {
    /// The files of `kind` in `directory`, created on the first write.
    #[must_use]
    pub fn new(directory: &Path, kind: FileKind) -> FlatFiles {
        FlatFiles {
            directory: directory.to_path_buf(),
            kind,
            open_files: OpenFiles::of_a_writer(),
            write_time: WriteTime::AtOnce,
            put_off: PutOffWrites::default(),
        }
    }

    /// A reader of the same files for another thread, which reads a file this sequence holds open
    /// through its descriptor, the files it opens later included, and opens the others itself. It
    /// keeps none open: they close with this sequence.
    #[must_use]
    pub fn reading_copy(&self) -> FlatFiles {
        FlatFiles {
            directory: self.directory.clone(),
            kind: self.kind,
            open_files: self.open_files.seen_by_a_reader(),
            write_time: self.write_time,
            put_off: self.put_off.clone(),
        }
    }

    /// Says when the bytes given from now on go to the files; those put off before stay so.
    pub fn set_write_time(&mut self, write_time: WriteTime) {
        self.write_time = write_time;
    }

    /// Writes what was put off, in the order it was given: how many writes there were.
    ///
    /// # Errors
    ///
    /// [`FileError`] when a file cannot be opened, grown or written: what is left stays put off.
    pub fn write_what_was_put_off(&mut self) -> Result<usize, FileError> {
        let mut written_count = 0;
        while let Some(write) = self.put_off.first() {
            let PutOffWrite {
                file_number,
                offset_bytes,
                bytes,
            } = &write;
            let length_bytes = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
            self.grow(*file_number, *offset_bytes, length_bytes)?;
            self.write_now(*file_number, *offset_bytes, bytes)?;
            // Once written, and not before: a reader finds the bytes in one place or the other.
            self.put_off.lock().remove(0);
            written_count += 1;
        }
        Ok(written_count)
    }

    /// Deletes file `file_number`, closing it first; a file already gone is no error.
    ///
    /// # Errors
    ///
    /// [`FileError`] when the file system refuses, of kind [`io::ErrorKind::ResourceBusy`] while
    /// another program holds the file.
    pub fn remove(&mut self, file_number: u32) -> Result<(), FileError> {
        self.put_off
            .lock()
            .retain(|write| write.file_number != file_number);
        self.open_files.remove(file_number);
        let path = self.path_of(file_number);
        match held_files::remove_file_unless_held(&path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(file_error(&path, FileOperation::Remove, &error)),
        }
    }

    /// The path of file `file_number`.
    #[must_use]
    pub fn path_of(&self, file_number: u32) -> PathBuf {
        self.directory.join(self.kind.file_name(file_number))
    }

    /// Grows file `file_number`, whose records end at `used_bytes`, by whole chunks so that
    /// `added_bytes` more fit, if they do not already. A file whose bytes are written later grows then.
    ///
    /// # Errors
    ///
    /// [`FileError`] when the file cannot be opened or grown.
    pub fn preallocate(
        &mut self,
        file_number: u32,
        used_bytes: u64,
        added_bytes: u64,
    ) -> Result<(), FileError> {
        match self.write_time {
            WriteTime::AtOnce => self.grow(file_number, used_bytes, added_bytes),
            WriteTime::Later => Ok(()),
        }
    }

    fn grow(
        &mut self,
        file_number: u32,
        used_bytes: u64,
        added_bytes: u64,
    ) -> Result<(), FileError> {
        let chunk_size_bytes = self.kind.chunk_size_bytes();
        let chunks_before = used_bytes.div_ceil(chunk_size_bytes);
        let end_bytes = used_bytes.saturating_add(added_bytes);
        let chunks_after = end_bytes.div_ceil(chunk_size_bytes);
        if chunks_after <= chunks_before {
            return Ok(());
        }
        let new_length_bytes = chunks_after.saturating_mul(chunk_size_bytes);
        let path = self.path_of(file_number);
        let file = self.open_for_writing(file_number)?;
        file.set_len(new_length_bytes)
            .map_err(|error| file_error(&path, FileOperation::Preallocate, &error))
    }

    /// Writes `bytes` at `offset_bytes` in file `file_number`, without syncing, now or later ([`WriteTime`]).
    ///
    /// # Errors
    ///
    /// [`FileError`] when the file cannot be opened or written now.
    pub fn write_at(
        &mut self,
        file_number: u32,
        offset_bytes: u64,
        bytes: &[u8],
    ) -> Result<(), FileError> {
        match self.write_time {
            WriteTime::AtOnce => {
                // In their order: what was put off may be under these bytes.
                self.write_what_was_put_off()?;
                self.write_now(file_number, offset_bytes, bytes)
            }
            WriteTime::Later => {
                self.put_off.lock().push(PutOffWrite {
                    file_number,
                    offset_bytes,
                    bytes: bytes.into(),
                });
                Ok(())
            }
        }
    }

    fn write_now(
        &mut self,
        file_number: u32,
        offset_bytes: u64,
        bytes: &[u8],
    ) -> Result<(), FileError> {
        let path = self.path_of(file_number);
        let file = self.open_for_writing(file_number)?;
        write_all_at(&file, bytes, offset_bytes)
            .map_err(|error| file_error(&path, FileOperation::Write, &error))?;
        disk_writes::count_usize(self.kind.write_purpose(), bytes.len());
        Ok(())
    }

    /// Syncs file `file_number`, whose records end at `used_bytes`, then its directory, once what was put off is written; when
    /// finalizing, cuts it back to `used_bytes` first and closes it.
    ///
    /// # Errors
    ///
    /// [`FileError`] when a step fails.
    pub fn flush(
        &mut self,
        file_number: u32,
        used_bytes: u64,
        mode: FlushMode,
    ) -> Result<(), FileError> {
        self.write_what_was_put_off()?;
        let path = self.path_of(file_number);
        let file = self.open_for_writing(file_number)?;
        if mode == FlushMode::Finalize {
            write_out_before_the_cut(&file)
                .map_err(|error| file_error(&path, FileOperation::Sync, &error))?;
            file.set_len(used_bytes)
                .map_err(|error| file_error(&path, FileOperation::Truncate, &error))?;
        }
        file.sync_all()
            .map_err(|error| file_error(&path, FileOperation::Sync, &error))?;
        sync_directory(&self.directory)?;
        if mode == FlushMode::Finalize {
            self.open_files.remove(file_number);
        }
        Ok(())
    }

    /// The `length_bytes` bytes at `offset_bytes` in file `file_number`: [`FlatFiles::reader_of`],
    /// then [`FlatFileReader::read_at`].
    ///
    /// # Errors
    ///
    /// Those of both.
    pub fn read_at(
        &self,
        file_number: u32,
        offset_bytes: u64,
        length_bytes: u32,
    ) -> Result<Vec<u8>, FileError> {
        self.reader_of(file_number)?
            .read_at(offset_bytes, length_bytes)
    }

    /// File `file_number` opened once for several reads: through the writer's descriptor when it
    /// holds the file open, through a new one otherwise.
    ///
    /// # Errors
    ///
    /// [`FileError`]: a missing file, or one the system does not measure.
    pub fn reader_of(&self, file_number: u32) -> Result<FlatFileReader, FileError> {
        let path = self.path_of(file_number);
        // Before the file is measured: what is written in between is found in it.
        let put_off = self.put_off.of_file(file_number);
        let file = match self.open_for_reading(file_number) {
            Ok(file) => Some(file),
            // Its first bytes are still to be written.
            Err(error) if error.kind == io::ErrorKind::NotFound && !put_off.is_empty() => None,
            Err(error) => return Err(error),
        };
        let written_bytes = match &file {
            Some(file) => file
                .metadata()
                .map_err(|error| file_error(&path, FileOperation::Measure, &error))?
                .len(),
            None => 0,
        };
        let put_off_ends = put_off.iter().map(PutOffWrite::end_bytes);
        Ok(FlatFileReader {
            length_bytes: put_off_ends.fold(written_bytes, u64::max),
            file,
            path,
            put_off,
        })
    }

    /// File `file_number` for reading: the writer's descriptor when it holds the file open; a new
    /// descriptor otherwise, which closes after the read.
    fn open_for_reading(&self, file_number: u32) -> Result<Arc<File>, FileError> {
        if let Some(held) = self.open_files.get(file_number) {
            return Ok(held);
        }
        let path = self.path_of(file_number);
        let file = held_files::open(&path)
            .map_err(|error| file_error(&path, FileOperation::Open, &error))?;
        Ok(Arc::new(file))
    }

    /// File `file_number` for writing, opened, or created, once and then held open.
    fn open_for_writing(&mut self, file_number: u32) -> Result<Arc<File>, FileError> {
        if let Some(held) = self.open_files.get(file_number) {
            return Ok(held);
        }
        fs::create_dir_all(&self.directory)
            .map_err(|error| file_error(&self.directory, FileOperation::CreateDirectory, &error))?;
        let path = self.path_of(file_number);
        let file = held_files::open_with(
            OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false),
            &path,
        )
        .map_err(|error| file_error(&path, FileOperation::Open, &error))?;
        Ok(self.open_files.insert(file_number, file))
    }
}

/// The numbers of the files of `kind` that `directory` holds, in order; none when it is not there.
///
/// # Errors
///
/// [`FileError`] when the directory cannot be listed.
pub(super) fn numbers_of_files(directory: &Path, kind: FileKind) -> Result<Vec<u32>, FileError> {
    let refused = |error: &io::Error| file_error(directory, FileOperation::Read, error);
    let listed = match fs::read_dir(directory) {
        Ok(listed) => listed,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(refused(&error)),
    };
    let mut numbers = Vec::new();
    for entry in listed {
        let name = entry.map_err(|error| refused(&error))?.file_name();
        numbers.extend(name.to_str().and_then(|name| kind.number_in(name)));
    }
    numbers.sort_unstable();
    Ok(numbers)
}

/// Syncs `directory`, so that a file created or resized in it survives a power loss.
///
/// # Errors
///
/// [`FileError`] when the directory cannot be opened or synced.
pub fn sync_directory(directory: &Path) -> Result<(), FileError> {
    sync_names_in(directory)
        .map_err(|error| file_error(directory, FileOperation::SyncDirectory, &error))
}

/// The error of `operation` on `path`.
pub(crate) fn file_error(path: &Path, operation: FileOperation, error: &io::Error) -> FileError {
    FileError {
        path: path.to_path_buf(),
        operation,
        kind: error.kind(),
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::{fs, io};

    use super::{
        BLOCK_FILE_CHUNK_SIZE_BYTES, FileError, FileKind, FileOperation, FlatFiles, FlushMode,
        UNDO_FILE_CHUNK_SIZE_BYTES, WriteTime,
    };

    /// The unit in which the system counts what a file takes on the disk.
    #[cfg(unix)]
    const BYTES_PER_STAT_BLOCK: u64 = 512;
    /// The largest piece a disk gives a file, among those the tests run on.
    #[cfg(unix)]
    const LARGEST_DISK_PAGE_BYTES: u64 = 64 * 1024;

    fn scratch_directory(test_line: u32) -> PathBuf {
        let directory = crate::test_folders::own_folder()
            .join(format!("node-flat-{}-{test_line}", std::process::id()));
        let _ignored_when_absent = fs::remove_dir_all(&directory);
        directory
    }

    fn file_length(files: &FlatFiles, file_number: u32) -> u64 {
        fs::metadata(files.path_of(file_number)).unwrap().len()
    }

    #[test]
    fn passing_a_record_written_is_read_back_at_its_offset() {
        let directory = scratch_directory(line!());
        let mut files = FlatFiles::new(&directory, FileKind::Blocks);

        files.preallocate(0, 0, 5).unwrap();
        files.write_at(0, 0, b"hello").unwrap();

        assert_eq!(files.read_at(0, 1, 3).unwrap(), b"ell");
        fs::remove_dir_all(&directory).unwrap();
    }

    /// The block just told is asked for before the disk has it.
    #[test]
    fn passing_bytes_put_off_are_read_as_if_they_were_written() {
        let directory = scratch_directory(line!());
        let mut files = FlatFiles::new(&directory, FileKind::Blocks);
        let reader = files.reading_copy();
        files.set_write_time(WriteTime::Later);
        files.write_at(0, 0, b"first record").unwrap();
        files.write_at(0, 12, b"second").unwrap();
        let on_the_disk_before = files.path_of(0).exists();
        let read_before = reader.read_at(0, 12, 6).unwrap();

        files.write_what_was_put_off().unwrap();

        assert!(!on_the_disk_before);
        assert_eq!(read_before, b"second");
        assert_eq!(reader.read_at(0, 12, 6).unwrap(), b"second");
        let on_the_disk = fs::read(files.path_of(0)).unwrap();
        assert_eq!(on_the_disk[..18], *b"first recordsecond");
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn breaking_a_range_past_the_bytes_put_off_is_refused() {
        let directory = scratch_directory(line!());
        let mut files = FlatFiles::new(&directory, FileKind::Undo);
        files.set_write_time(WriteTime::Later);
        files.write_at(4, 0, b"record").unwrap();

        let past_the_end = files.read_at(4, 3, 4).unwrap_err();
        let of_another_file = files.read_at(5, 0, 1).unwrap_err();

        assert_eq!(past_the_end.kind, io::ErrorKind::UnexpectedEof);
        assert_eq!(of_another_file.kind, io::ErrorKind::NotFound);
    }

    /// A disk that refuses them now may take them at the next try: nothing is lost, nor written out of order.
    #[test]
    fn breaking_bytes_that_the_disk_refuses_stay_put_off() {
        let directory = scratch_directory(line!());
        let mut files = FlatFiles::new(&directory, FileKind::Blocks);
        files.set_write_time(WriteTime::Later);
        files.write_at(0, 0, b"record").unwrap();
        // A folder stands where the file goes.
        fs::create_dir_all(files.path_of(0)).unwrap();
        files.write_what_was_put_off().unwrap_err();
        let still_read = files.put_off.of_file(0);

        fs::remove_dir(files.path_of(0)).unwrap();
        files.write_what_was_put_off().unwrap();

        assert_eq!(still_read.len(), 1);
        assert_eq!(files.read_at(0, 0, 6).unwrap(), b"record");
        assert_eq!(files.put_off.of_file(0).len(), 0);
        fs::remove_dir_all(directory).unwrap();
    }

    /// What is written at once goes after what was put off before it.
    #[test]
    fn neutral_bytes_given_at_once_are_on_the_disk_when_the_call_returns() {
        let directory = scratch_directory(line!());
        let mut files = FlatFiles::new(&directory, FileKind::Blocks);
        files.set_write_time(WriteTime::Later);
        files.write_at(0, 0, b"old").unwrap();
        files.set_write_time(WriteTime::AtOnce);

        files.write_at(0, 0, b"new").unwrap();

        assert_eq!(fs::read(files.path_of(0)).unwrap()[..3], *b"new");
        fs::remove_dir_all(directory).unwrap();
    }

    /// A sync says that the bytes are safe: those put off are among them.
    #[test]
    fn inverse_a_flush_writes_what_was_put_off_first() {
        let directory = scratch_directory(line!());
        let mut files = FlatFiles::new(&directory, FileKind::Undo);
        files.set_write_time(WriteTime::Later);
        files.preallocate(2, 0, 6).unwrap();
        files.write_at(2, 0, b"record").unwrap();

        files.flush(2, 6, FlushMode::Finalize).unwrap();

        assert_eq!(fs::read(files.path_of(2)).unwrap(), b"record");
        fs::remove_dir_all(directory).unwrap();
    }

    /// A file deleted takes with it what was still to be written there.
    #[test]
    fn derived_a_file_removed_does_not_come_back_with_its_bytes_put_off() {
        let directory = scratch_directory(line!());
        let mut files = FlatFiles::new(&directory, FileKind::Blocks);
        files.set_write_time(WriteTime::Later);
        files.write_at(1, 0, b"pruned").unwrap();

        files.remove(1).unwrap();
        files.write_what_was_put_off().unwrap();

        assert!(!files.path_of(1).exists());
    }

    #[test]
    fn derived_files_grow_by_whole_chunks_and_finalizing_cuts_the_tail() {
        let directory = scratch_directory(line!());
        let mut files = FlatFiles::new(&directory, FileKind::Undo);

        files.preallocate(3, 0, 10).unwrap();
        files.write_at(3, 0, &[7; 10]).unwrap();
        let preallocated_length = file_length(&files, 3);
        files.flush(3, 10, FlushMode::Finalize).unwrap();

        assert_eq!(preallocated_length, UNDO_FILE_CHUNK_SIZE_BYTES);
        assert_eq!(file_length(&files, 3), 10);
        fs::remove_dir_all(&directory).unwrap();
    }

    /// What a file takes on the disk once finished is what it holds: nothing stays reserved of the
    /// chunk it had grown by.
    #[cfg(unix)]
    #[test]
    fn derived_a_finished_file_takes_only_what_it_holds() {
        use std::os::unix::fs::MetadataExt;

        let directory = scratch_directory(line!());
        for (kind, file_number) in [(FileKind::Blocks, 0), (FileKind::Undo, 1)] {
            let mut files = FlatFiles::new(&directory, kind);
            files.preallocate(file_number, 0, 2_000).unwrap();
            files.write_at(file_number, 0, &[7; 2_000]).unwrap();

            files
                .flush(file_number, 2_000, FlushMode::Finalize)
                .unwrap();

            let metadata = fs::metadata(files.path_of(file_number)).unwrap();
            let taken_bytes = metadata.blocks() * BYTES_PER_STAT_BLOCK;
            assert!(taken_bytes <= LARGEST_DISK_PAGE_BYTES, "{taken_bytes}");
        }
        fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn neutral_a_record_that_fits_the_last_chunk_does_not_grow_the_file() {
        let directory = scratch_directory(line!());
        let mut files = FlatFiles::new(&directory, FileKind::Blocks);
        files.preallocate(0, 0, 1).unwrap();

        files.preallocate(0, 1, 1000).unwrap();
        files.flush(0, 1001, FlushMode::KeepPreallocation).unwrap();

        assert_eq!(file_length(&files, 0), BLOCK_FILE_CHUNK_SIZE_BYTES);
        fs::remove_dir_all(&directory).unwrap();
    }

    /// One opening serves a record's header and its data, even once the file's name is gone; a
    /// range past its end is refused as before.
    #[test]
    fn derived_a_file_opened_once_serves_several_reads() {
        let directory = scratch_directory(line!());
        let mut files = FlatFiles::new(&directory, FileKind::Blocks);
        files.write_at(0, 0, b"header and data").unwrap();
        let reader = files.reader_of(0).unwrap();
        fs::remove_file(files.path_of(0)).unwrap();

        assert_eq!(reader.read_at(0, 6).unwrap(), b"header");
        assert_eq!(reader.read_at(11, 4).unwrap(), b"data");
        let refusal = reader.read_at(11, u32::MAX).unwrap_err();
        assert_eq!(refusal.kind, io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn breaking_a_range_past_the_end_of_the_file_is_refused_before_allocating() {
        let directory = scratch_directory(line!());
        let mut files = FlatFiles::new(&directory, FileKind::Blocks);
        files.write_at(0, 0, b"short").unwrap();
        files.flush(0, 5, FlushMode::Finalize).unwrap();

        let refusal = files.read_at(0, 2, u32::MAX).unwrap_err();

        assert_eq!(refusal.operation, FileOperation::Read);
        assert_eq!(refusal.kind, io::ErrorKind::UnexpectedEof);
        fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn inverse_the_file_name_carries_its_kind_and_five_digit_number() {
        let files = FlatFiles::new(std::path::Path::new("store"), FileKind::Undo);

        assert_eq!(
            files.path_of(42),
            std::path::Path::new("store").join("undo-00042.dat")
        );
    }

    /// Writes `bytes` at the start of file `file_number`, which `files` then holds open.
    fn written_and_held(files: &mut FlatFiles, file_number: u32, bytes: &[u8]) {
        let length_bytes = u64::try_from(bytes.len()).unwrap();
        files.preallocate(file_number, 0, length_bytes).unwrap();
        files.write_at(file_number, 0, bytes).unwrap();
    }

    /// The file being written is read through the writer's descriptor, never opened again: its
    /// record is read even once its name is gone from the directory, which a new `open` could not
    /// find.
    #[test]
    fn passing_a_reading_copy_reads_the_file_being_written_without_opening_it() {
        let directory = scratch_directory(line!());
        let mut writer = FlatFiles::new(&directory, FileKind::Blocks);
        written_and_held(&mut writer, 0, b"newest block");
        let reader = writer.reading_copy();

        fs::remove_file(writer.path_of(0)).unwrap();

        assert_eq!(reader.read_at(0, 0, 12).unwrap(), b"newest block");
        fs::remove_dir_all(&directory).unwrap();
    }

    /// A pruned file is no longer read through the writer's descriptor: the reader finds it gone,
    /// and no descriptor keeps its disk space taken.
    #[test]
    fn breaking_a_removed_file_is_no_longer_read_through_the_writers_descriptor() {
        let directory = scratch_directory(line!());
        let mut writer = FlatFiles::new(&directory, FileKind::Blocks);
        written_and_held(&mut writer, 0, b"pruned block");
        let reader = writer.reading_copy();

        writer.remove(0).unwrap();

        let refusal = reader.read_at(0, 0, 12).unwrap_err();
        assert_eq!(
            refusal,
            FileError {
                path: writer.path_of(0),
                operation: FileOperation::Open,
                kind: io::ErrorKind::NotFound,
            }
        );
        fs::remove_dir_all(&directory).unwrap();
    }

    /// A finalized file, which the writer closed, is read as before: opened by the reader, the same
    /// bytes.
    #[test]
    fn neutral_a_finalized_file_is_opened_by_the_reader_and_reads_the_same() {
        let directory = scratch_directory(line!());
        let mut writer = FlatFiles::new(&directory, FileKind::Undo);
        written_and_held(&mut writer, 2, b"older undo");
        writer.flush(2, 10, FlushMode::Finalize).unwrap();
        let reader = writer.reading_copy();

        assert_eq!(reader.read_at(2, 0, 10).unwrap(), b"older undo");
        fs::remove_dir_all(&directory).unwrap();
    }

    /// The writer reads its own file through the descriptor it writes with, as its reading copy
    /// does.
    #[test]
    fn inverse_the_writer_reads_its_own_open_file_through_its_descriptor() {
        let directory = scratch_directory(line!());
        let mut writer = FlatFiles::new(&directory, FileKind::Blocks);
        written_and_held(&mut writer, 0, b"own block");

        fs::remove_file(writer.path_of(0)).unwrap();

        assert_eq!(writer.read_at(0, 0, 9).unwrap(), b"own block");
        fs::remove_dir_all(&directory).unwrap();
    }

    /// One table of open files for the writer and its copies: a file the writer opens after the
    /// copy was made is read through the writer's descriptor too.
    #[test]
    fn derived_a_copy_made_before_the_file_is_opened_shares_its_descriptor() {
        let directory = scratch_directory(line!());
        let mut writer = FlatFiles::new(&directory, FileKind::Blocks);
        let reader = writer.reading_copy();
        written_and_held(&mut writer, 5, b"later block");

        fs::remove_file(writer.path_of(5)).unwrap();

        assert_eq!(reader.read_at(5, 0, 11).unwrap(), b"later block");
        fs::remove_dir_all(&directory).unwrap();
    }

    /// The calls are answered by the same reader while the node changes its blocks for those of a snapshot: once the writer is gone, nothing keeps their folder
    /// from taking another name.
    #[test]
    fn neutral_a_copy_that_outlives_the_writer_keeps_no_file_open() {
        let directory = scratch_directory(line!());
        let blocks = directory.join("blocks");
        let mut writer = FlatFiles::new(&blocks, FileKind::Blocks);
        written_and_held(&mut writer, 0, b"last block");
        let reader = writer.reading_copy();

        drop(writer);

        assert_eq!(reader.read_at(0, 0, 10).unwrap(), b"last block");
        fs::rename(&blocks, directory.join("moved")).unwrap();
        let refusal = reader.read_at(0, 0, 10).unwrap_err();
        assert_eq!(refusal.kind, io::ErrorKind::NotFound);
        fs::remove_dir_all(&directory).unwrap();
    }
}
