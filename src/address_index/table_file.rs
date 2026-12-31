//! A file of the index: the rows of some blocks, sorted by key, never changed once written.
//!
//! It holds pages of about eight kilobytes ([`super::pages`]); then a directory that says where each
//! page starts, its first key and its checksum, in blocks with a checksum of their own; then what the
//! file covers and the first key of each block of the directory, the only part kept in memory. To find a
//! key takes two reads.

use std::collections::VecDeque;
use std::fmt;
use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use bitcoin2050_primitives::{BlockHash, ByteReader, DecodeError, Hash256};
use bitcoin2050_utxo_store::held_files;

use super::pages::{PageCursor, PageError, PageWriter, read_page};
use super::rows::{Coverage, PART_COUNT, Row, Table};
use crate::disk_checksum;
use crate::disk_writes::{self, WritePurpose};
use crate::system_files::{PositionedBytes, is_there, sync_names_in};

/// A page is closed once it has this many bytes.
const PAGE_TARGET_BYTES: usize = 8 * 1024;
/// The most a page may have: its target, then the two rows that may come before it is closed, four
/// numbers of ten bytes each at most.
const MOST_PAGE_BYTES: u64 = 8 * 1024 + 80;
/// The pages a block of the directory describes.
const PAGES_PER_DIRECTORY_BLOCK: usize = 128;
/// A page in the directory: its first key, where it starts, its checksum.
const DIRECTORY_ENTRY_BYTES: usize = 8 + 8 + 8;
const CHECKSUM_BYTES: usize = 8;
/// The end of the file: the length of the part before it, its checksum, the magic, then the format.
const END_BYTES: usize = 4 + CHECKSUM_BYTES + MAGIC.len() + 1;
/// The node's own format, then its number: another one is refused by its name.
const MAGIC: [u8; 7] = *b"B2050AX";
const FORMAT: u8 = 2;
/// The most the part before the end may have: its fixed fields, the first keys of a directory of
/// a hundred gigabytes, and the hashes of the blocks of one buffer.
const MOST_DESCRIPTION_BYTES: u32 = 4 * 1024 * 1024;
/// How a file that holds every part says so, in the place of a part's number.
const EVERY_PART: u8 = u8::MAX;
/// Bytes gathered before a write.
const WRITE_BUFFER_BYTES: usize = 1024 * 1024;
/// The pages read at once when a file is read from one end to the other, 32 kilobytes: a thousand and a
/// half files put together at the end of a synchronization take 50 MB.
const PAGES_READ_AHEAD: u64 = 4;
pub(super) const FILE_EXTENSION: &str = "table";
pub(super) const PARTIAL_EXTENSION: &str = "partial";
/// A part of the file is found by where the directory says that it starts: no checksum tells its place.
const NO_PLACE: u64 = 0;

/// Why a file of the index cannot be written or read.
#[derive(Debug)]
pub enum TableFileError {
    /// The disk refused.
    Disk { path: PathBuf, source: io::Error },
    /// The file is not one of the index, or is cut.
    NotATable { path: PathBuf },
    /// It was written by a version of the node whose index had another format.
    OtherFormat { path: PathBuf, format: u8 },
    /// A part of it does not have its checksum.
    Damaged { path: PathBuf, offset_bytes: u64 },
    /// Its description does not read.
    Description { path: PathBuf, source: DecodeError },
    /// One of its pages does not read.
    Page { path: PathBuf, source: PageError },
    /// Its blocks are not those of the chain: it is of an earlier day, or of another node.
    OfAnotherBranch { path: PathBuf },
}

impl fmt::Display for TableFileError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TableFileError::Disk { path, source } => {
                write!(formatter, "address index, {}: {source}", path.display())
            }
            TableFileError::NotATable { path } => write!(
                formatter,
                "address index, {}: not a file of this index, or cut",
                path.display()
            ),
            TableFileError::OtherFormat { path, format } => {
                let directory = path.parent().unwrap_or(path);
                write!(
                    formatter,
                    "the address index in {} has the format {format}, and this version of the node reads the format {FORMAT}: the index must be made again. Remove that directory, then start the node with -addressindex=1: it says what more it needs.",
                    directory.display()
                )
            }
            TableFileError::Damaged { path, offset_bytes } => write!(
                formatter,
                "address index, {}: damaged at byte {offset_bytes}",
                path.display()
            ),
            TableFileError::Description { path, source } => {
                write!(formatter, "address index, {}: {source}", path.display())
            }
            TableFileError::Page { path, source } => {
                write!(formatter, "address index, {}: {source}", path.display())
            }
            TableFileError::OfAnotherBranch { path } => write!(
                formatter,
                "address index, {}: holds the blocks of another branch",
                path.display()
            ),
        }
    }
}

impl std::error::Error for TableFileError {}

impl TableFileError {
    /// The file whose content is not what was written, or that is not there any more; `None` for a disk that refuses, and for a file
    /// that another version of the node wrote.
    pub(super) fn damaged_file(&self) -> Option<&Path> {
        match self {
            TableFileError::Disk { path, source } => {
                (source.kind() == io::ErrorKind::NotFound).then_some(path)
            }
            TableFileError::OtherFormat { .. } => None,
            TableFileError::NotATable { path }
            | TableFileError::Damaged { path, .. }
            | TableFileError::Description { path, .. }
            | TableFileError::Page { path, .. }
            | TableFileError::OfAnotherBranch { path } => Some(path),
        }
    }
}

/// The first block of the file at `path`, as its name says ([`Contents::file_name`]).
pub(super) fn first_height_in_the_name(path: &Path) -> Option<u32> {
    let name = path.file_stem()?.to_str()?;
    let first_height = name.split('-').nth(1)?;
    first_height.parse().ok()
}

fn disk_error(path: &Path) -> impl Fn(io::Error) -> TableFileError + '_ {
    move |source| TableFileError::Disk {
        path: path.to_path_buf(),
        source,
    }
}

fn checksum_of(bytes: &[u8]) -> u64 {
    disk_checksum::checksum_of(bytes, NO_PLACE)
}

/// What a file holds: which table, which of its parts, the blocks, and how many times its rows were
/// written before.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Contents {
    pub(super) table: Table,
    /// One part, or all of them.
    pub(super) part: Option<u8>,
    pub(super) tier: Tier,
    pub(super) coverage: Coverage,
    /// Which secret made its keys ([`super::keys::KeyMaker::tag`]).
    pub(super) secret_tag: u64,
}

impl Contents {
    pub(super) fn holds_part(&self, part: usize) -> bool {
        self.part
            .is_none_or(|own_part| usize::from(own_part) == part)
    }

    /// The name of the file, which says all of it but the last block.
    pub(super) fn file_name(&self) -> String {
        let part = self
            .part
            .map_or_else(|| "all".to_owned(), |part| format!("{part:02}"));
        format!(
            "{}-{:08}-{:08}-{part}-{}",
            self.table.name(),
            self.coverage.first_height,
            self.coverage.last_height,
            self.tier.number()
        )
    }
}

/// How large a file is, in steps: as it comes from the memory, put together with its neighbours, then
/// the one that takes them all in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) enum Tier {
    Fresh,
    Gathered,
    Whole,
}

impl Tier {
    const ALL: [Tier; 3] = [Tier::Fresh, Tier::Gathered, Tier::Whole];

    fn number(self) -> u8 {
        match self {
            Tier::Fresh => 0,
            Tier::Gathered => 1,
            Tier::Whole => 2,
        }
    }

    fn from_number(number: u8) -> Option<Tier> {
        Tier::ALL.into_iter().find(|tier| tier.number() == number)
    }
}

/// A page, as the directory describes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PageEntry {
    first_key: u64,
    offset_bytes: u64,
    checksum: u64,
}

/// A file of the index, ready to be read. It is opened at each search: a thousand files at rest take no
/// file descriptor.
#[derive(Debug)]
pub(super) struct TableFile {
    path: PathBuf,
    contents: Contents,
    row_count: u64,
    page_count: u64,
    file_bytes: u64,
    /// Where the directory starts, which is where the pages end.
    directory_offset_bytes: u64,
    /// The first key of each block of the directory.
    block_first_keys: Vec<u64>,
    /// The hash of each block covered, for a file fresh from the memory: the ones a branch may replace.
    block_hashes: Vec<BlockHash>,
    /// Whether the file goes with this: its rows are in another one.
    is_deleted_after: AtomicBool,
}

impl Drop for TableFile {
    fn drop(&mut self) {
        if !*self.is_deleted_after.get_mut() {
            return;
        }
        if let Err(error) = held_files::remove_file(&self.path) {
            crate::log_warning!(
                "address index: {} stays until the next start ({error})",
                self.path.display()
            );
        }
    }
}

impl TableFile {
    /// Reads the end of the file at `path`.
    ///
    /// # Errors
    ///
    /// [`TableFileError`].
    pub(super) fn opened_at(path: &Path) -> Result<TableFile, TableFileError> {
        let refused = disk_error(path);
        let not_a_table = || TableFileError::NotATable {
            path: path.to_path_buf(),
        };
        let file = held_files::open(path).map_err(&refused)?;
        let file_bytes = file.metadata().map_err(&refused)?.len();
        let end_offset = file_bytes
            .checked_sub(as_u64(END_BYTES))
            .ok_or_else(not_a_table)?;
        let mut end = [0_u8; END_BYTES];
        file.read_exact_at(&mut end, end_offset).map_err(&refused)?;
        let mut reader = ByteReader::new(&end);
        let unreadable = |source| TableFileError::Description {
            path: path.to_path_buf(),
            source,
        };
        let description_bytes = reader.read_u32_le().map_err(unreadable)?;
        let checksum = reader.read_u64_le().map_err(unreadable)?;
        let magic: [u8; MAGIC.len()] = reader.read_array().map_err(unreadable)?;
        let format = reader.read_u8().map_err(unreadable)?;
        if magic != MAGIC || description_bytes > MOST_DESCRIPTION_BYTES {
            return Err(not_a_table());
        }
        if format != FORMAT {
            return Err(TableFileError::OtherFormat {
                path: path.to_path_buf(),
                format,
            });
        }
        let description_offset = end_offset
            .checked_sub(u64::from(description_bytes))
            .ok_or_else(not_a_table)?;
        let mut description = vec![0_u8; usize::try_from(description_bytes).unwrap_or(0)];
        file.read_exact_at(&mut description, description_offset)
            .map_err(&refused)?;
        if checksum_of(&description) != checksum {
            return Err(TableFileError::Damaged {
                path: path.to_path_buf(),
                offset_bytes: description_offset,
            });
        }
        let mut table_file = decode_description(path, &description)?;
        table_file.file_bytes = file_bytes;
        Ok(table_file)
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }

    /// Has the file deleted once nobody reads it any more.
    pub(super) fn delete_after_its_last_reader(&self) {
        self.is_deleted_after.store(true, Ordering::Release);
    }

    /// Deletes the file now, whoever reads it.
    ///
    /// # Errors
    ///
    /// [`TableFileError::Disk`].
    pub(super) fn delete_now(&self) -> Result<(), TableFileError> {
        held_files::remove_file(&self.path).map_err(disk_error(&self.path))
    }

    pub(super) fn contents(&self) -> &Contents {
        &self.contents
    }

    pub(super) fn row_count(&self) -> u64 {
        self.row_count
    }

    pub(super) fn file_bytes(&self) -> u64 {
        self.file_bytes
    }

    fn unreadable_page(&self, source: PageError) -> TableFileError {
        TableFileError::Page {
            path: self.path.clone(),
            source,
        }
    }

    /// The hash of the block at `height`, when the file still has it.
    pub(super) fn hash_at(&self, height: u32) -> Option<BlockHash> {
        let coverage = &self.contents.coverage;
        if height == coverage.last_height {
            return Some(coverage.last_block);
        }
        let index = height.checked_sub(coverage.first_height)?;
        self.block_hashes.get(usize::try_from(index).ok()?).copied()
    }

    /// The memory it takes.
    pub(super) fn heap_bytes(&self) -> usize {
        let key_bytes = self.block_first_keys.capacity().saturating_mul(8);
        let hash_bytes = self.block_hashes.capacity().saturating_mul(32);
        key_bytes.saturating_add(hash_bytes)
    }
}

fn as_u64(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}

fn encode_description(file: &TableFile) -> Vec<u8> {
    let Contents {
        table,
        part,
        tier,
        coverage,
        secret_tag,
    } = file.contents;
    let mut bytes = vec![table.code(), part.unwrap_or(EVERY_PART), tier.number()];
    bytes.extend(secret_tag.to_le_bytes());
    bytes.extend(coverage.first_height.to_le_bytes());
    bytes.extend(coverage.last_height.to_le_bytes());
    bytes.extend(coverage.last_block.as_hash().as_bytes());
    bytes.extend(file.row_count.to_le_bytes());
    bytes.extend(file.page_count.to_le_bytes());
    bytes.extend(file.directory_offset_bytes.to_le_bytes());
    bytes.extend(as_u64(file.block_first_keys.len()).to_le_bytes());
    for key in &file.block_first_keys {
        bytes.extend(key.to_le_bytes());
    }
    bytes.extend(as_u64(file.block_hashes.len()).to_le_bytes());
    for block_hash in &file.block_hashes {
        bytes.extend(block_hash.as_hash().as_bytes());
    }
    bytes
}

fn decode_description(path: &Path, bytes: &[u8]) -> Result<TableFile, TableFileError> {
    let unreadable = |source| TableFileError::Description {
        path: path.to_path_buf(),
        source,
    };
    let not_a_table = || TableFileError::NotATable {
        path: path.to_path_buf(),
    };
    let mut reader = ByteReader::new(bytes);
    let table = reader.read_u8().map_err(unreadable)?;
    let part = reader.read_u8().map_err(unreadable)?;
    let tier = reader.read_u8().map_err(unreadable)?;
    let secret_tag = reader.read_u64_le().map_err(unreadable)?;
    let is_a_part = part == EVERY_PART || usize::from(part) < PART_COUNT;
    let (Some(table), Some(tier), true) =
        (Table::from_code(table), Tier::from_number(tier), is_a_part)
    else {
        return Err(not_a_table());
    };
    let coverage = Coverage {
        first_height: reader.read_u32_le().map_err(unreadable)?,
        last_height: reader.read_u32_le().map_err(unreadable)?,
        last_block: read_hash(&mut reader).map_err(unreadable)?,
    };
    if coverage.first_height > coverage.last_height {
        return Err(not_a_table());
    }
    let row_count = reader.read_u64_le().map_err(unreadable)?;
    let page_count = reader.read_u64_le().map_err(unreadable)?;
    let directory_offset_bytes = reader.read_u64_le().map_err(unreadable)?;
    // The checksum of these bytes was right: the counts are those that were written.
    let block_count = reader.read_u64_le().map_err(unreadable)?;
    let mut block_first_keys = Vec::new();
    for _ in 0..block_count {
        block_first_keys.push(reader.read_u64_le().map_err(unreadable)?);
    }
    let hash_count = reader.read_u64_le().map_err(unreadable)?;
    let mut block_hashes = Vec::new();
    for _ in 0..hash_count {
        block_hashes.push(read_hash(&mut reader).map_err(unreadable)?);
    }
    reader.expect_end().map_err(unreadable)?;
    Ok(TableFile {
        path: path.to_path_buf(),
        contents: Contents {
            table,
            part: (part != EVERY_PART).then_some(part),
            tier,
            coverage,
            secret_tag,
        },
        row_count,
        page_count,
        file_bytes: 0,
        directory_offset_bytes,
        block_first_keys,
        block_hashes,
        is_deleted_after: AtomicBool::new(false),
    })
}

fn read_hash(reader: &mut ByteReader<'_>) -> Result<BlockHash, DecodeError> {
    Ok(BlockHash::from_hash(Hash256::from_bytes(
        reader.read_array()?,
    )))
}

/// Writes a file, its rows given in order. It has a temporary name until it is whole.
#[derive(Debug)]
pub(super) struct TableWriter {
    contents: Contents,
    purpose: WritePurpose,
    partial_path: PathBuf,
    final_path: PathBuf,
    file: BufWriter<File>,
    page: PageWriter,
    pages: Vec<PageEntry>,
    written_bytes: u64,
    row_count: u64,
}

impl TableWriter {
    /// A new file of `contents` in `directory`.
    ///
    /// # Errors
    ///
    /// [`TableFileError::Disk`].
    pub(super) fn create(
        directory: &Path,
        contents: Contents,
        purpose: WritePurpose,
    ) -> Result<TableWriter, TableFileError> {
        let final_path = free_path_in(directory, &contents.file_name())?;
        let partial_path = final_path.with_extension(PARTIAL_EXTENSION);
        let file = held_files::create(&partial_path).map_err(disk_error(&partial_path))?;
        Ok(TableWriter {
            contents,
            purpose,
            partial_path,
            final_path,
            file: BufWriter::with_capacity(WRITE_BUFFER_BYTES, file),
            page: PageWriter::new(contents.table, contents.coverage.last_height),
            pages: Vec::new(),
            written_bytes: 0,
            row_count: 0,
        })
    }

    /// Adds `row`, which comes after the others.
    ///
    /// # Errors
    ///
    /// [`TableFileError::Disk`].
    pub(super) fn push(&mut self, row: Row) -> Result<(), TableFileError> {
        if self.page.size_bytes() >= PAGE_TARGET_BYTES {
            self.close_page()?;
        }
        self.page.push(row);
        self.row_count = self.row_count.saturating_add(1);
        Ok(())
    }

    fn close_page(&mut self) -> Result<(), TableFileError> {
        let Some((first_key, bytes)) = self.page.take_page() else {
            return Ok(());
        };
        self.pages.push(PageEntry {
            first_key,
            offset_bytes: self.written_bytes,
            checksum: checksum_of(&bytes),
        });
        self.write(&bytes)
    }

    fn write(&mut self, bytes: &[u8]) -> Result<(), TableFileError> {
        self.file
            .write_all(bytes)
            .map_err(disk_error(&self.partial_path))?;
        self.written_bytes = self.written_bytes.saturating_add(as_u64(bytes.len()));
        Ok(())
    }

    /// Ends the file, brings it to the disk, and gives it its name. `block_hashes` are those of its
    /// blocks, or none.
    ///
    /// # Errors
    ///
    /// [`TableFileError::Disk`].
    pub(super) fn finish(
        mut self,
        block_hashes: Vec<BlockHash>,
    ) -> Result<TableFile, TableFileError> {
        self.close_page()?;
        let directory_offset_bytes = self.written_bytes;
        let pages = std::mem::take(&mut self.pages);
        let mut block_first_keys = Vec::new();
        for block in pages.chunks(PAGES_PER_DIRECTORY_BLOCK) {
            block_first_keys.extend(block.first().map(|page| page.first_key));
            let mut bytes = Vec::with_capacity(directory_block_bytes(block.len()));
            for page in block {
                bytes.extend(page.first_key.to_le_bytes());
                bytes.extend(page.offset_bytes.to_le_bytes());
                bytes.extend(page.checksum.to_le_bytes());
            }
            bytes.extend(checksum_of(&bytes).to_le_bytes());
            self.write(&bytes)?;
        }
        let mut table_file = TableFile {
            path: self.final_path.clone(),
            contents: self.contents,
            row_count: self.row_count,
            page_count: as_u64(pages.len()),
            file_bytes: 0,
            directory_offset_bytes,
            block_first_keys,
            block_hashes,
            is_deleted_after: AtomicBool::new(false),
        };
        let description = encode_description(&table_file);
        let description_bytes = u32::try_from(description.len()).unwrap_or(u32::MAX);
        let checksum = checksum_of(&description);
        self.write(&description)?;
        self.write(&description_bytes.to_le_bytes())?;
        self.write(&checksum.to_le_bytes())?;
        self.write(&MAGIC)?;
        self.write(&[FORMAT])?;
        table_file.file_bytes = self.written_bytes;
        self.bring_to_the_disk()?;
        Ok(table_file)
    }

    fn bring_to_the_disk(self) -> Result<(), TableFileError> {
        let refused = disk_error(&self.partial_path);
        let file = self
            .file
            .into_inner()
            .map_err(|error| refused(error.into_error()))?;
        file.sync_all().map_err(&refused)?;
        disk_writes::count(self.purpose, self.written_bytes);
        let renamed = disk_error(&self.final_path);
        held_files::rename(&self.partial_path, &self.final_path).map_err(&renamed)?;
        let directory = self.final_path.parent().unwrap_or_else(|| Path::new("."));
        sync_names_in(directory).map_err(renamed)
    }

    /// Gives up: what was written is deleted. A file that stays is deleted at the next start.
    pub(super) fn abandon(self) {
        held_files::remove_file(&self.partial_path).ok();
    }
}

/// The path of `name` in `directory`, or the next one when a file goes by that name: one put together with
/// others, which its last reader deletes later.
///
/// # Errors
///
/// [`TableFileError::Disk`]: the system does not say whether a file goes by a name. Taken for free, it would be written over.
fn free_path_in(directory: &Path, name: &str) -> Result<PathBuf, TableFileError> {
    let mut copy_number: u32 = 0;
    loop {
        let copy = if copy_number == 0 {
            String::new()
        } else {
            format!("-{copy_number}")
        };
        let path = directory.join(format!("{name}{copy}.{FILE_EXTENSION}"));
        if !is_there(&path).map_err(disk_error(&path))? {
            return Ok(path);
        }
        copy_number = copy_number.saturating_add(1);
    }
}

fn directory_block_bytes(page_count: usize) -> usize {
    page_count
        .saturating_mul(DIRECTORY_ENTRY_BYTES)
        .saturating_add(CHECKSUM_BYTES)
}

/// Reads a file opened for one search or one merge.
#[derive(Debug)]
pub(super) struct TableReader<'table> {
    table_file: &'table TableFile,
    file: File,
    /// The last block of the directory read, and its number.
    directory_block: Option<(u64, Vec<PageEntry>)>,
}

impl<'table> TableReader<'table> {
    /// # Errors
    ///
    /// [`TableFileError::Disk`].
    pub(super) fn open(
        table_file: &'table TableFile,
    ) -> Result<TableReader<'table>, TableFileError> {
        let file = held_files::open(&table_file.path).map_err(disk_error(&table_file.path))?;
        Ok(TableReader {
            table_file,
            file,
            directory_block: None,
        })
    }

    fn damaged_at(&self, offset_bytes: u64) -> TableFileError {
        TableFileError::Damaged {
            path: self.table_file.path.clone(),
            offset_bytes,
        }
    }

    /// The pages of the block `number` of the directory.
    fn directory_block(&mut self, number: u64) -> Result<&[PageEntry], TableFileError> {
        let is_the_last_read = self
            .directory_block
            .as_ref()
            .is_some_and(|(read_number, _pages)| *read_number == number);
        if !is_the_last_read {
            let pages = self.read_directory_block(number)?;
            self.directory_block = Some((number, pages));
        }
        let pages = self.directory_block.as_ref().map(|(_number, pages)| pages);
        Ok(pages.map_or(&[], Vec::as_slice))
    }

    fn read_directory_block(&self, number: u64) -> Result<Vec<PageEntry>, TableFileError> {
        let pages_per_block = as_u64(PAGES_PER_DIRECTORY_BLOCK);
        let pages_before = number.saturating_mul(pages_per_block);
        let pages_left = self.table_file.page_count.saturating_sub(pages_before);
        let page_count = usize::try_from(pages_left.min(pages_per_block)).unwrap_or(0);
        let whole_block_bytes = as_u64(directory_block_bytes(PAGES_PER_DIRECTORY_BLOCK));
        let offset_bytes = self
            .table_file
            .directory_offset_bytes
            .saturating_add(number.saturating_mul(whole_block_bytes));
        let mut bytes = vec![0_u8; directory_block_bytes(page_count)];
        self.file
            .read_exact_at(&mut bytes, offset_bytes)
            .map_err(disk_error(&self.table_file.path))?;
        let damaged = || self.damaged_at(offset_bytes);
        let (entries, checksum) = bytes
            .split_last_chunk::<CHECKSUM_BYTES>()
            .ok_or_else(damaged)?;
        if checksum_of(entries) != u64::from_le_bytes(*checksum) {
            return Err(damaged());
        }
        let mut reader = ByteReader::new(entries);
        let mut pages = Vec::with_capacity(page_count);
        for _ in 0..page_count {
            let mut next_number = || reader.read_u64_le().map_err(|_short| damaged());
            pages.push(PageEntry {
                first_key: next_number()?,
                offset_bytes: next_number()?,
                checksum: next_number()?,
            });
        }
        Ok(pages)
    }

    /// How many pages, from the first one, have a first key that `is_before`.
    fn pages_whose_first_key(
        &mut self,
        is_before: impl Fn(u64) -> bool,
    ) -> Result<u64, TableFileError> {
        let blocks = self
            .table_file
            .block_first_keys
            .partition_point(|first_key| is_before(*first_key));
        let Some(last_block) = blocks.checked_sub(1) else {
            return Ok(0);
        };
        let last_block = as_u64(last_block);
        let pages = self.directory_block(last_block)?;
        let within = as_u64(pages.partition_point(|page| is_before(page.first_key)));
        let before = last_block.saturating_mul(as_u64(PAGES_PER_DIRECTORY_BLOCK));
        Ok(before.saturating_add(within))
    }

    /// The pages that may hold rows of `key`: the first and the one after the last.
    pub(super) fn pages_of(&mut self, key: u64) -> Result<(u64, u64), TableFileError> {
        let first_from_the_key = self.pages_whose_first_key(|first_key| first_key < key)?;
        let end = self.pages_whose_first_key(|first_key| first_key <= key)?;
        // The rows of the key may start in the page before the first one that starts with it.
        Ok((first_from_the_key.saturating_sub(1), end))
    }

    fn page_entry(&mut self, number: u64) -> Result<PageEntry, TableFileError> {
        let pages_per_block = as_u64(PAGES_PER_DIRECTORY_BLOCK);
        let block = number / pages_per_block;
        let index = usize::try_from(number % pages_per_block).unwrap_or(0);
        let entry = self.directory_block(block)?.get(index).copied();
        entry.ok_or_else(|| self.damaged_at(self.table_file.directory_offset_bytes))
    }

    /// Where the page `number` ends.
    fn end_of_page(&mut self, number: u64) -> Result<u64, TableFileError> {
        let next = number.saturating_add(1);
        if next >= self.table_file.page_count {
            return Ok(self.table_file.directory_offset_bytes);
        }
        Ok(self.page_entry(next)?.offset_bytes)
    }

    /// Adds to `rows` those of the page `number`.
    ///
    /// # Errors
    ///
    /// [`TableFileError`].
    pub(super) fn read_page(
        &mut self,
        number: u64,
        rows: &mut Vec<Row>,
    ) -> Result<(), TableFileError> {
        let raw = self.raw_pages(number, number.saturating_add(1))?;
        let last_height = self.table_file.contents.coverage.last_height;
        let table = self.table_file.contents.table;
        for (first_key, page_bytes) in raw.iter() {
            read_page(table, first_key, last_height, page_bytes, rows)
                .map_err(|source| self.table_file.unreadable_page(source))?;
        }
        Ok(())
    }

    /// The bytes of the pages from `first` to `end`, read at once, each one with its checksum.
    fn raw_pages(&mut self, first: u64, end: u64) -> Result<RawPages, TableFileError> {
        let mut raw = RawPages::default();
        let Some(last) = end.checked_sub(1).filter(|last| *last >= first) else {
            return Ok(raw);
        };
        let start_bytes = self.page_entry(first)?.offset_bytes;
        let end_bytes = self.end_of_page(last)?;
        let page_count = end.saturating_sub(first);
        let length_bytes = end_bytes
            .checked_sub(start_bytes)
            .filter(|length| *length <= MOST_PAGE_BYTES.saturating_mul(page_count))
            .and_then(|length| usize::try_from(length).ok())
            .ok_or_else(|| self.damaged_at(start_bytes))?;
        raw.bytes = vec![0_u8; length_bytes];
        self.file
            .read_exact_at(&mut raw.bytes, start_bytes)
            .map_err(disk_error(&self.table_file.path))?;
        for number in first..end {
            let page = self.page_entry(number)?;
            let page_end = self.end_of_page(number)?;
            let place_of = |offset: u64| usize::try_from(offset.checked_sub(start_bytes)?).ok();
            let range = place_of(page.offset_bytes)
                .zip(place_of(page_end))
                .map(|(first_byte, end_byte)| first_byte..end_byte)
                .filter(|range| raw.has_checksum(range, page.checksum))
                .ok_or_else(|| self.damaged_at(page.offset_bytes))?;
            raw.pages.push_back((page.first_key, range));
        }
        Ok(raw)
    }
}

/// Pages as they are in the file, one after the other.
#[derive(Debug, Default)]
struct RawPages {
    bytes: Vec<u8>,
    /// The first key of each, and where it is in `bytes`.
    pages: VecDeque<(u64, Range<usize>)>,
}

impl RawPages {
    fn has_checksum(&self, range: &Range<usize>, checksum: u64) -> bool {
        let page_bytes = self.bytes.get(range.clone());
        page_bytes.is_some_and(|page_bytes| checksum_of(page_bytes) == checksum)
    }

    fn page_at(&self, range: &Range<usize>) -> &[u8] {
        self.bytes.get(range.clone()).unwrap_or_default()
    }

    fn iter(&self) -> impl Iterator<Item = (u64, &[u8])> {
        let pages = self.pages.iter();
        pages.map(|(first_key, range)| (*first_key, self.page_at(range)))
    }
}

/// The rows of a file in order, from a key on, to be put together with those of a thousand others: it
/// keeps a few pages in memory, as they are in the file, and no file open.
#[derive(Debug)]
pub(super) struct RowStream<'table> {
    table_file: &'table TableFile,
    next_page: u64,
    end_page: u64,
    raw: RawPages,
    /// Where the reading of the first of the pages read is.
    cursor: Option<PageCursor>,
    first_key: u64,
    /// The first key past the rows wanted, if there is one.
    end_key: Option<u64>,
}

impl<'table> RowStream<'table> {
    /// The rows of `table_file` whose key is `first_key` or above, and under `end_key` if given.
    ///
    /// # Errors
    ///
    /// [`TableFileError`].
    pub(super) fn between(
        table_file: &'table TableFile,
        first_key: u64,
        end_key: Option<u64>,
    ) -> Result<RowStream<'table>, TableFileError> {
        let mut reader = TableReader::open(table_file)?;
        let (next_page, _end) = reader.pages_of(first_key)?;
        let end_page = match end_key {
            Some(end_key) => reader.pages_whose_first_key(|key| key < end_key)?,
            None => table_file.page_count,
        };
        Ok(RowStream {
            table_file,
            next_page,
            end_page,
            raw: RawPages::default(),
            cursor: None,
            first_key,
            end_key,
        })
    }

    /// The next row, if any.
    ///
    /// # Errors
    ///
    /// [`TableFileError`].
    pub(super) fn next_row(&mut self) -> Result<Option<Row>, TableFileError> {
        loop {
            let Some(row) = self.next_row_of_the_page()? else {
                if self.raw.pages.is_empty() && !self.read_more()? {
                    return Ok(None);
                }
                continue;
            };
            if self.end_key.is_some_and(|end_key| row.key >= end_key) {
                self.raw = RawPages::default();
                self.cursor = None;
                self.next_page = self.end_page;
                return Ok(None);
            }
            if row.key >= self.first_key {
                return Ok(Some(row));
            }
        }
    }

    /// The next row of the first page read; `None` once it is over, and gone.
    fn next_row_of_the_page(&mut self) -> Result<Option<Row>, TableFileError> {
        let Some((first_key, range)) = self.raw.pages.front() else {
            return Ok(None);
        };
        let Contents {
            table, coverage, ..
        } = self.table_file.contents;
        let cursor = self
            .cursor
            .get_or_insert_with(|| PageCursor::new(table, *first_key, coverage.last_height));
        let row = cursor
            .next_row(self.raw.page_at(range))
            .map_err(|source| self.table_file.unreadable_page(source))?;
        if row.is_none() {
            self.raw.pages.pop_front();
            self.cursor = None;
        }
        Ok(row)
    }

    /// Reads the next pages; whether there were any.
    fn read_more(&mut self) -> Result<bool, TableFileError> {
        if self.next_page >= self.end_page {
            return Ok(false);
        }
        let end = self
            .next_page
            .saturating_add(PAGES_READ_AHEAD)
            .min(self.end_page);
        self.raw = TableReader::open(self.table_file)?.raw_pages(self.next_page, end)?;
        self.next_page = end;
        Ok(true)
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::arithmetic_side_effects,
    reason = "a failure is the test failure"
)]
mod tests {
    use super::*;
    use crate::system_files::write_all_at;

    const LAST_HEIGHT: u32 = 700_000;
    /// A script seen in so many blocks that its pages fill three blocks of the directory.
    const BUSY_KEY: u64 = 5_000;
    const BUSY_ROWS: u32 = 600_000;

    struct Directory(PathBuf);

    impl Directory {
        fn new(name: &str) -> Directory {
            let path = crate::test_folders::own_folder().join(format!(
                "bitcoin2050-table-file-{name}-{}",
                std::process::id()
            ));
            std::fs::remove_dir_all(&path).ok();
            std::fs::create_dir_all(&path).unwrap();
            Directory(path)
        }
    }

    impl Drop for Directory {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).ok();
        }
    }

    fn contents() -> Contents {
        Contents {
            table: Table::Scripts,
            part: None,
            tier: Tier::Fresh,
            coverage: Coverage {
                first_height: 1,
                last_height: LAST_HEIGHT,
                last_block: BlockHash::from_hash(Hash256::ZERO),
            },
            secret_tag: 9,
        }
    }

    fn write(directory: &Directory, rows: impl Iterator<Item = Row>) -> TableFile {
        let purpose = WritePurpose::AddressIndex;
        let mut writer = TableWriter::create(&directory.0, contents(), purpose).unwrap();
        for row in rows {
            writer.push(row).unwrap();
        }
        writer.finish(Vec::new()).unwrap()
    }

    fn row(key: u64, height: u32) -> Row {
        Row {
            key,
            height,
            received_sats: u64::from(height) * 1_001,
            sent_sats: 0,
        }
    }

    /// Two rows for each key around the busy one.
    fn rows() -> impl Iterator<Item = Row> {
        let of_key = |key: u64| [row(key, 10), row(key, 20)];
        (0..BUSY_KEY)
            .flat_map(of_key)
            .chain((1..=BUSY_ROWS).map(|height| row(BUSY_KEY, height)))
            .chain((BUSY_KEY + 1..2 * BUSY_KEY).flat_map(of_key))
    }

    fn rows_of(file: &TableFile, key: u64) -> Vec<Row> {
        let mut stream = RowStream::between(file, key, key.checked_add(1)).unwrap();
        let mut found = Vec::new();
        while let Some(row) = stream.next_row().unwrap() {
            found.push(row);
        }
        found
    }

    #[test]
    fn passing_a_key_is_found_whatever_its_place_and_its_size() {
        let directory = Directory::new("found");
        let file = write(&directory, rows());
        assert!(file.page_count > 2 * as_u64(PAGES_PER_DIRECTORY_BLOCK));
        for key in [0, 1, BUSY_KEY - 1, BUSY_KEY + 1, 2 * BUSY_KEY - 1] {
            assert_eq!(rows_of(&file, key), [row(key, 10), row(key, 20)]);
        }
        let busy = rows_of(&file, BUSY_KEY);
        assert!(
            busy.into_iter()
                .eq((1..=BUSY_ROWS).map(|height| row(BUSY_KEY, height)))
        );
        assert_eq!(rows_of(&file, 2 * BUSY_KEY), []);
    }

    #[test]
    fn inverse_the_file_read_again_is_the_one_written() {
        let directory = Directory::new("again");
        let written = write(&directory, rows().take(5_000));
        let read = TableFile::opened_at(written.path()).unwrap();
        assert_eq!(read.contents(), written.contents());
        assert_eq!(read.row_count(), 5_000);
        assert_eq!(read.file_bytes(), written.file_bytes());
        assert_eq!(read.block_first_keys, written.block_first_keys);
        let mut stream = RowStream::between(&read, 0, None).unwrap();
        for expected in rows().take(5_000) {
            assert_eq!(stream.next_row().unwrap(), Some(expected));
        }
        assert_eq!(stream.next_row().unwrap(), None);
    }

    #[test]
    fn neutral_a_file_without_a_row_answers_nothing() {
        let directory = Directory::new("empty");
        let file = write(&directory, std::iter::empty());
        assert_eq!(rows_of(&file, 0), []);
        let read = TableFile::opened_at(file.path()).unwrap();
        assert_eq!(rows_of(&read, u64::MAX), []);
    }

    /// A bit changed anywhere is seen, by the start or by the read that meets it.
    #[test]
    fn breaking_no_bit_of_a_file_changes_unseen() {
        let directory = Directory::new("bits");
        let file = write(&directory, rows().take(2_000));
        let whole = std::fs::read(file.path()).unwrap();
        let expected: Vec<Row> = rows().take(2_000).collect();
        for position in (0..whole.len())
            .step_by(61)
            .chain(whole.len() - 200..whole.len())
        {
            let mut damaged = whole.clone();
            *damaged.get_mut(position).unwrap() ^= 0x10;
            std::fs::write(file.path(), &damaged).unwrap();
            let Ok(opened) = TableFile::opened_at(file.path()) else {
                continue;
            };
            let Ok(mut stream) = RowStream::between(&opened, 0, None) else {
                continue;
            };
            let mut found = Vec::new();
            let refused = loop {
                match stream.next_row() {
                    Ok(Some(row)) => found.push(row),
                    Ok(None) => break false,
                    Err(_damaged) => break true,
                }
            };
            assert!(refused, "byte {position}");
            assert!(expected.starts_with(&found));
        }
    }

    /// Every bit of a small file, one after the other: none gives a row that was not written, and none hides the rows
    /// that follow without a refusal.
    #[test]
    fn breaking_each_bit_of_a_small_file_is_seen() {
        const ROW_COUNT: usize = 300;
        let directory = Directory::new("every-bit");
        let file = write(&directory, rows().take(ROW_COUNT));
        let whole = std::fs::read(file.path()).unwrap();
        let changing = std::fs::OpenOptions::new()
            .write(true)
            .open(file.path())
            .unwrap();
        let expected: Vec<Row> = rows().take(ROW_COUNT).collect();
        for bit in 0..whole.len() * 8 {
            let place = bit / 8;
            let changed = whole[place] ^ (1 << (bit % 8));
            write_all_at(&changing, &[changed], as_u64(place)).unwrap();
            let read = rows_until_a_refusal(file.path());
            write_all_at(&changing, &[whole[place]], as_u64(place)).unwrap();
            let Some((found, is_refused)) = read else {
                continue;
            };
            assert!(is_refused, "bit {bit}");
            assert!(expected.starts_with(&found), "bit {bit}");
        }
    }

    /// The rows read from the file at `path` and whether a refusal ended them; `None` when the file does not open.
    fn rows_until_a_refusal(path: &Path) -> Option<(Vec<Row>, bool)> {
        let opened = TableFile::opened_at(path).ok()?;
        let mut stream = RowStream::between(&opened, 0, None).ok()?;
        let mut found = Vec::new();
        loop {
            match stream.next_row() {
                Ok(Some(row)) => found.push(row),
                Ok(None) => return Some((found, false)),
                Err(_damaged) => return Some((found, true)),
            }
        }
    }

    /// A file put together with others stays as long as somebody reads it, and a new one of the same
    /// blocks goes by another name.
    #[test]
    fn derived_the_last_reader_deletes_its_own_file_only() {
        let directory = Directory::new("reader");
        let old = write(&directory, rows().take(10));
        old.delete_after_its_last_reader();
        assert!(old.path().exists());
        let new = write(&directory, rows().take(20));
        assert_ne!(new.path(), old.path());
        let old_path = old.path().to_path_buf();
        drop(old);
        assert!(!old_path.exists());
        assert_eq!(TableFile::opened_at(new.path()).unwrap().row_count(), 20);
    }

    /// A file that the disk refuses to look at may be one that a search still reads: another is not written over it.
    #[cfg(unix)]
    #[test]
    fn breaking_a_name_that_cannot_be_seen_is_not_taken_for_free() {
        let directory = Directory::new("unseen");
        let taken = free_path_in(&directory.0, "rows").unwrap();
        crate::refused_looks_tests::make_what_no_one_can_look_at(&taken);

        assert!(free_path_in(&directory.0, "rows").is_err());
    }
}
