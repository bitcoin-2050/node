//! The legacy wallet file, read only, for `dump`.

use std::collections::{BTreeMap, HashSet};
use std::fmt;

/// The b-tree's magic.
const BTREE_MAGIC: u32 = 0x0005_3162;
/// The only metadata version the node reads.
const SUPPORTED_VERSION: u32 = 9;
/// The only b-tree flag the node accepts: the file holds subdatabases.
const SUBDATABASES_FLAG: u32 = 0x20;
/// The log sequence number of a page whose log was reset, so that the file needs no log file: file
/// 0, offset 1.
const RESET_LOG_FILE: u32 = 0;
const RESET_LOG_OFFSET: u32 = 1;
/// The bytes of the fields read.
const U16_BYTES: usize = 2;
const U32_BYTES: usize = 4;
/// Where every page keeps its log sequence number and its own number.
const LOG_FILE_OFFSET: usize = 0;
const LOG_OFFSET_OFFSET: usize = 4;
const PAGE_NUMBER_OFFSET: usize = 8;
/// Where a metadata page keeps its fields.
const MAGIC_OFFSET: usize = 12;
const VERSION_OFFSET: usize = 16;
const PAGE_SIZE_OFFSET: usize = 20;
const ENCRYPTION_OFFSET: usize = 24;
const LAST_PAGE_OFFSET: usize = 32;
const FLAGS_OFFSET: usize = 48;
const ROOT_OFFSET: usize = 88;
/// A metadata page's fields: 512 bytes.
const METADATA_PAGE_BYTES: usize = 512;
/// The value that says a file is not encrypted.
const NO_ENCRYPTION: u8 = 0;
/// The smallest and largest page sizes.
const MIN_PAGE_SIZE: u32 = 512;
const MAX_PAGE_SIZE: u32 = 65_536;
/// Where a data page's header keeps its fields (`PageHeader`), and its length.
const NEXT_PAGE_OFFSET: usize = 16;
const ENTRIES_OFFSET: usize = 20;
const FREE_OFFSET_OFFSET: usize = 22;
const LEVEL_OFFSET: usize = 24;
const TYPE_OFFSET: usize = 25;
const PAGE_HEADER_BYTES: usize = 26;
/// The bytes of one entry of a page's table of item offsets.
const ITEM_OFFSET_BYTES: usize = 2;
/// Page types.
const INTERNAL_PAGE: u8 = 3;
const LEAF_PAGE: u8 = 5;
const OVERFLOW_PAGE: u8 = 7;
const BTREE_METADATA_PAGE: u8 = 9;
/// The level of a leaf, and of an overflow page.
const LEAF_LEVEL: u8 = 1;
const OVERFLOW_LEVEL: u8 = 0;
/// Item types, and the deletion flag.
const KEY_DATA_ITEM: u8 = 1;
const OVERFLOW_ITEM: u8 = 3;
const DELETED_FLAG: u8 = 0x80;
/// An item's header: its length (two bytes), then its type.
const ITEM_HEADER_BYTES: usize = 3;
const ITEM_TYPE_OFFSET: usize = 2;
/// What follows an internal item's header: an unused byte, the child page and a record count, then
/// its key.
const INTERNAL_ITEM_FIXED_BYTES: usize = 9;
/// What follows an overflow item's header: an unused byte, the first page and the total length.
const OVERFLOW_ITEM_BYTES: usize = 9;
/// Where an internal or overflow item keeps its page, and an overflow item its length, from the
/// item's start.
const ITEM_PAGE_OFFSET: usize = 4;
const ITEM_LENGTH_OFFSET: usize = 8;
/// The page number that ends an overflow chain.
const NO_NEXT_PAGE: u32 = 0;
/// The master database's root: two items, the name and the page of `main`'s metadata, a number of
/// four bytes.
const OUTER_ROOT_ITEMS: u16 = 2;
const MAIN_DATABASE_NAME: &[u8] = b"main";

/// A wallet record: its key and its value.
pub type WalletRecord = (Vec<u8>, Vec<u8>);

/// What a page was read as when its type surprised.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PageRole {
    /// A metadata page ("Unexpected page type, should be 9").
    Metadata,
    /// The master database's root ("Unexpected outer database root page type").
    OuterRoot,
    /// A page of `main`'s tree ("Unexpected page type").
    TreePage,
    /// A page of an overflow chain ("Bad overflow record page type").
    OverflowPage,
}

/// Which level rule a page broke.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LevelRule {
    /// An overflow page at a level other than 0, another page at 0 ("Bad btree level").
    PageKind,
    /// A page at another level than its parent gives it (`"BTree page has an unexpected level"`).
    Parent,
    /// A leaf at another level than 1 (`"BTree Leaf page is not at level 1"`).
    Leaf,
}

/// What is wrong with an item of a page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ItemFault {
    /// Its offset points back into the page's table of offsets ("record position not in page").
    PositionInOffsetTable,
    /// Its type is neither key-data nor overflow ("Unknown record type").
    UnknownType,
    /// It runs past the end of its page.
    PastPageEnd,
}

impl fmt::Display for ItemFault {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ItemFault::PositionInOffsetTable => {
                formatter.write_str("its offset points into the table of offsets")
            }
            ItemFault::UnknownType => formatter.write_str("its type is unknown"),
            ItemFault::PastPageEnd => formatter.write_str("it runs past the end of the page"),
        }
    }
}

impl std::error::Error for ItemFault {}

/// Why a legacy file does not read: each of the refusals, a file cut short, and the three
/// files this reader refuses where the node reads on (module doc).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LegacyWalletError {
    /// The file ends before a page or a field it announces, or names a page past any file.
    Truncated,
    /// A metadata page's magic is not a b-tree's ("Not a BDB file").
    NotBtree,
    /// A metadata page's size is not a power of two in range ("Bad page size").
    BadPageSize(u32),
    /// `main`'s page size is not the file's ("Unexpected page size").
    MainPageSizeMismatch {
        /// `main`'s.
        found: u32,
        /// The file's.
        expected: u32,
    },
    /// The metadata is of another version ("Unsupported BDB data file version number").
    UnsupportedVersion(u32),
    /// The metadata carries other flags than "subdatabases" ("Unexpected database flags").
    UnsupportedFlags(u32),
    /// The file is encrypted ("BDB builtin encryption is not supported").
    Encrypted,
    /// A page holds another page's number ("Meta page number mismatch", "Page number mismatch").
    PageNumberMismatch {
        /// The page read.
        page: u32,
        /// The number it holds.
        found: u32,
    },
    /// The last page the metadata names is not the file's last ("Last page number could not fit in
    /// file").
    LastPageMismatch {
        /// The last page the metadata names.
        recorded: u32,
        /// The file's last whole page.
        expected: u32,
    },
    /// A page's log sequence number was not reset: the file needs its log ("LSNs are not reset").
    LogNotReset { page: u32 },
    /// A page is not of the type expected there.
    UnexpectedPageType {
        page: u32,
        /// Its type.
        page_type: u8,
        /// What it was read as.
        role: PageRole,
    },
    /// The master database's root does not hold two items ("Unexpected number of entries in outer
    /// database root page").
    OuterRootItems(u16),
    /// The master database's root does not name `main` first ("Subdatabase has an unexpected
    /// name").
    SubdatabaseName,
    /// The page of `main`'s metadata is not a number of four bytes ("Subdatabase page number has
    /// unexpected length").
    SubdatabasePageNumberLength {
        /// The length found.
        length: u32,
    },
    /// The page of `main`'s metadata lies past the file's last page ("Page number is greater than
    /// database last page").
    MainPagePastEnd {
        /// The page named.
        page: u32,
        /// The file's last page.
        last_page: u32,
    },
    /// `main`'s last page lies past the file's ("Subdatabase last page is greater than database
    /// last page").
    MainLastPagePastEnd {
        /// `main`'s last page.
        main_last_page: u32,
        /// The file's last page.
        last_page: u32,
    },
    /// A page breaks a level rule.
    BadLevel {
        page: u32,
        level: u8,
        /// The rule broken.
        rule: LevelRule,
    },
    /// An item of a page is bad.
    BadItem {
        page: u32,
        /// What is wrong.
        fault: ItemFault,
    },
    /// An overflow chain comes back to one of its pages.
    OverflowChainLoops {
        /// The page reached again.
        page: u32,
    },
    /// An overflow page belongs to the chain of an item read before.
    OverflowPageShared { page: u32 },
    /// An overflow item is longer than the file could hold ("Overflow record has an impossible
    /// length").
    OverflowLongerThanFile {
        /// Its first page.
        page: u32,
        /// The length it states.
        total_length: u32,
    },
    /// An overflow item's pages hold more than it states ("Overflow record data is larger than
    /// stated size").
    OverflowLongerThanStated {
        /// The page where it went past.
        page: u32,
    },
    /// A leaf lists an odd number of items ("Records page has odd number of records").
    UnpairedKey { page: u32 },
}

impl fmt::Display for LegacyWalletError {
    #[expect(
        clippy::too_many_lines,
        reason = "one arm per refusal, none left to a catch-all"
    )]
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LegacyWalletError::Truncated => formatter.write_str("the file is cut short"),
            LegacyWalletError::NotBtree => formatter.write_str("not a legacy wallet"),
            LegacyWalletError::BadPageSize(size) => write!(formatter, "bad page size {size}"),
            LegacyWalletError::MainPageSizeMismatch { found, expected } => {
                write!(
                    formatter,
                    "main's page size is {found}, the file's {expected}"
                )
            }
            LegacyWalletError::UnsupportedVersion(version) => {
                write!(
                    formatter,
                    "unsupported version of a legacy wallet: {version}"
                )
            }
            LegacyWalletError::UnsupportedFlags(flags) => {
                write!(formatter, "unsupported database flags {flags:#x}")
            }
            LegacyWalletError::Encrypted => formatter.write_str("the file is encrypted"),
            LegacyWalletError::PageNumberMismatch { page, found } => {
                write!(formatter, "page {page} holds the number {found}")
            }
            LegacyWalletError::LastPageMismatch { recorded, expected } => write!(
                formatter,
                "the last page is {recorded}, the file's last page {expected}"
            ),
            LegacyWalletError::LogNotReset { page } => {
                write!(formatter, "the log of page {page} was not reset")
            }
            LegacyWalletError::UnexpectedPageType {
                page,
                page_type,
                role,
            } => write!(
                formatter,
                "page {page} has the unexpected type {page_type} for a {role:?} page"
            ),
            LegacyWalletError::OuterRootItems(items) => {
                write!(formatter, "the master root holds {items} items, not 2")
            }
            LegacyWalletError::SubdatabaseName => {
                formatter.write_str("the master root names no main")
            }
            LegacyWalletError::SubdatabasePageNumberLength { length } => {
                write!(formatter, "main's page number takes {length} bytes, not 4")
            }
            LegacyWalletError::MainPagePastEnd { page, last_page } => {
                write!(
                    formatter,
                    "main's page {page} lies past the last page {last_page}"
                )
            }
            LegacyWalletError::MainLastPagePastEnd {
                main_last_page,
                last_page,
            } => write!(
                formatter,
                "main's last page {main_last_page} lies past the file's {last_page}"
            ),
            LegacyWalletError::BadLevel { page, level, rule } => {
                write!(
                    formatter,
                    "page {page} has the level {level}, against {rule:?}"
                )
            }
            LegacyWalletError::BadItem { page, fault } => {
                write!(formatter, "page {page} holds a bad item: {fault}")
            }
            LegacyWalletError::OverflowChainLoops { page } => {
                write!(formatter, "the overflow chain comes back to page {page}")
            }
            LegacyWalletError::OverflowPageShared { page } => {
                write!(formatter, "overflow page {page} belongs to two items")
            }
            LegacyWalletError::OverflowLongerThanFile { page, total_length } => write!(
                formatter,
                "the overflow item at page {page} states {total_length} bytes, more than the file"
            ),
            LegacyWalletError::OverflowLongerThanStated { page } => {
                write!(
                    formatter,
                    "the overflow item went past its length at page {page}"
                )
            }
            LegacyWalletError::UnpairedKey { page } => {
                write!(formatter, "page {page} holds a key without its value")
            }
        }
    }
}

impl std::error::Error for LegacyWalletError {}

/// The byte order of a database of the file: the metadata page's magic gives it, and each database
/// is read in its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Endianness {
    Little,
    Big,
}

/// The byte order the magic of the metadata page `page` gives; little-endian when it names neither,
/// so that the page's number is checked first.
fn endianness_of_metadata(page: &[u8]) -> Endianness {
    let Some(magic_bytes) = four_bytes_at(page, MAGIC_OFFSET) else {
        return Endianness::Little;
    };
    if u32::from_be_bytes(magic_bytes) == BTREE_MAGIC {
        return Endianness::Big;
    }
    Endianness::Little
}

fn four_bytes_at(bytes: &[u8], offset: usize) -> Option<[u8; U32_BYTES]> {
    bytes
        .get(offset..offset.checked_add(U32_BYTES)?)?
        .try_into()
        .ok()
}

/// The number of `U32_BYTES` at `offset` of `bytes`, in `endianness`.
fn u32_in(bytes: &[u8], offset: usize, endianness: Endianness) -> Result<u32, LegacyWalletError> {
    let field = four_bytes_at(bytes, offset).ok_or(LegacyWalletError::Truncated)?;
    Ok(match endianness {
        Endianness::Little => u32::from_le_bytes(field),
        Endianness::Big => u32::from_be_bytes(field),
    })
}

/// The number of `U16_BYTES` at `offset` of `bytes`, in `endianness`.
fn u16_in(bytes: &[u8], offset: usize, endianness: Endianness) -> Result<u16, LegacyWalletError> {
    let field: [u8; U16_BYTES] = offset
        .checked_add(U16_BYTES)
        .and_then(|end| bytes.get(offset..end))
        .and_then(|slice| slice.try_into().ok())
        .ok_or(LegacyWalletError::Truncated)?;
    Ok(match endianness {
        Endianness::Little => u16::from_le_bytes(field),
        Endianness::Big => u16::from_be_bytes(field),
    })
}

fn byte_at(page: &[u8], offset: usize) -> Result<u8, LegacyWalletError> {
    page.get(offset)
        .copied()
        .ok_or(LegacyWalletError::Truncated)
}

/// The file's pages, read in the byte order of one of its databases.
#[derive(Debug, Clone, Copy)]
struct Pages<'file> {
    bytes: &'file [u8],
    page_size: u32,
    endianness: Endianness,
}

impl<'file> Pages<'file> {
    /// The bytes of a page, its size checked to fit memory when the metadata was read.
    fn page_size_bytes(&self) -> usize {
        usize::try_from(self.page_size).unwrap_or(usize::MAX)
    }

    /// The whole page `number`.
    fn page(&self, number: u32) -> Result<&'file [u8], LegacyWalletError> {
        let start = usize::try_from(number)
            .ok()
            .and_then(|index| index.checked_mul(self.page_size_bytes()))
            .ok_or(LegacyWalletError::Truncated)?;
        let end = start
            .checked_add(self.page_size_bytes())
            .ok_or(LegacyWalletError::Truncated)?;
        self.bytes
            .get(start..end)
            .ok_or(LegacyWalletError::Truncated)
    }

    /// The number of the file's last whole page.
    fn last_whole_page(&self) -> Result<u32, LegacyWalletError> {
        let whole_pages = self.bytes.len() / self.page_size_bytes();
        let last_page = whole_pages
            .checked_sub(1)
            .ok_or(LegacyWalletError::Truncated)?;
        u32::try_from(last_page).map_err(|_pages| LegacyWalletError::Truncated)
    }

    /// The same pages, read in `endianness`.
    fn in_order(self, endianness: Endianness) -> Pages<'file> {
        Pages { endianness, ..self }
    }

    fn u32_at(&self, page: &[u8], offset: usize) -> Result<u32, LegacyWalletError> {
        u32_in(page, offset, self.endianness)
    }

    fn u16_at(&self, page: &[u8], offset: usize) -> Result<u16, LegacyWalletError> {
        u16_in(page, offset, self.endianness)
    }
}

/// What a metadata page says, once checked.
#[derive(Debug, Clone, Copy)]
struct Metadata {
    page_size: u32,
    encryption: u8,
    last_page: u32,
    root: u32,
    endianness: Endianness,
}

/// What a data page's header says, once checked.
#[derive(Debug, Clone, Copy)]
struct PageHeader {
    next_page: u32,
    entries: u16,
    free_offset: u16,
    level: u8,
    page_type: u8,
}

/// One item of a leaf, as its page holds it.
#[derive(Debug, Clone, Copy)]
struct LeafItem<'file> {
    content: LeafContent<'file>,
    is_deleted: bool,
}

/// What a leaf item holds: its bytes, or where they continue.
#[derive(Debug, Clone, Copy)]
enum LeafContent<'file> {
    Data(&'file [u8]),
    Overflow { first_page: u32, total_length: u32 },
}

/// The records of the legacy wallet file `bytes`, key and value, in key order.
///
/// # Errors
///
/// [`LegacyWalletError`]: the file is not a file the node reads, or it is damaged.
pub fn read_wallet_records(bytes: &[u8]) -> Result<Vec<WalletRecord>, LegacyWalletError> {
    let (pages, outer) = read_outer_metadata(bytes)?;
    let main_page = main_database_page(&pages, &outer)?;
    let inner = read_main_metadata(&pages, &outer, main_page)?;
    let mut tree = TreeReader {
        pages: pages.in_order(inner.endianness),
        max_item_bytes: u64::from(outer.last_page).saturating_mul(u64::from(pages.page_size)),
        overflow_pages_read: HashSet::new(),
    };
    tree.records_under(inner.root)
}

fn check_page_size(page_size: u32) -> Result<(), LegacyWalletError> {
    let is_valid_size =
        page_size.is_power_of_two() && (MIN_PAGE_SIZE..=MAX_PAGE_SIZE).contains(&page_size);
    if !is_valid_size {
        return Err(LegacyWalletError::BadPageSize(page_size));
    }
    Ok(())
}

/// The metadata page `page`, number `page_number`, checked: its number, then its magic, its
/// version, its page size, its type and its flags.
fn check_metadata(page: &[u8], page_number: u32) -> Result<Metadata, LegacyWalletError> {
    let endianness = endianness_of_metadata(page);
    let found = u32_in(page, PAGE_NUMBER_OFFSET, endianness)?;
    if found != page_number {
        return Err(LegacyWalletError::PageNumberMismatch {
            page: page_number,
            found,
        });
    }
    if u32_in(page, MAGIC_OFFSET, endianness)? != BTREE_MAGIC {
        return Err(LegacyWalletError::NotBtree);
    }
    let version = u32_in(page, VERSION_OFFSET, endianness)?;
    if version != SUPPORTED_VERSION {
        return Err(LegacyWalletError::UnsupportedVersion(version));
    }
    let page_size = u32_in(page, PAGE_SIZE_OFFSET, endianness)?;
    check_page_size(page_size)?;
    let page_type = byte_at(page, TYPE_OFFSET)?;
    if page_type != BTREE_METADATA_PAGE {
        return Err(LegacyWalletError::UnexpectedPageType {
            page: page_number,
            page_type,
            role: PageRole::Metadata,
        });
    }
    let flags = u32_in(page, FLAGS_OFFSET, endianness)?;
    if flags != SUBDATABASES_FLAG {
        return Err(LegacyWalletError::UnsupportedFlags(flags));
    }
    Ok(Metadata {
        page_size,
        encryption: byte_at(page, ENCRYPTION_OFFSET)?,
        last_page: u32_in(page, LAST_PAGE_OFFSET, endianness)?,
        root: u32_in(page, ROOT_OFFSET, endianness)?,
        endianness,
    })
}

/// The master database's metadata, checked: its fields, then its last page is the file's, the file
/// is not encrypted, and no page needs a log file; and the file's pages, in its byte order.
fn read_outer_metadata(bytes: &[u8]) -> Result<(Pages<'_>, Metadata), LegacyWalletError> {
    let page_zero = bytes
        .get(..METADATA_PAGE_BYTES)
        .ok_or(LegacyWalletError::Truncated)?;
    let outer = check_metadata(page_zero, 0)?;
    let pages = Pages {
        bytes,
        page_size: outer.page_size,
        endianness: outer.endianness,
    };
    let expected = pages.last_whole_page()?;
    if outer.last_page != expected {
        return Err(LegacyWalletError::LastPageMismatch {
            recorded: outer.last_page,
            expected,
        });
    }
    if outer.encryption != NO_ENCRYPTION {
        return Err(LegacyWalletError::Encrypted);
    }
    for page_number in 0..=outer.last_page {
        check_log_reset(&pages, page_number)?;
    }
    Ok((pages, outer))
}

fn check_log_reset(pages: &Pages<'_>, page_number: u32) -> Result<(), LegacyWalletError> {
    let page = pages.page(page_number)?;
    let log_file = pages.u32_at(page, LOG_FILE_OFFSET)?;
    let log_offset = pages.u32_at(page, LOG_OFFSET_OFFSET)?;
    if log_file != RESET_LOG_FILE || log_offset != RESET_LOG_OFFSET {
        return Err(LegacyWalletError::LogNotReset { page: page_number });
    }
    Ok(())
}

/// The page of `main`'s metadata, named by the master database's root: a leaf of two items, the
/// name `main` and a page number of four bytes, kept big-endian whatever the file's byte order.
fn main_database_page(pages: &Pages<'_>, outer: &Metadata) -> Result<u32, LegacyWalletError> {
    let (page, header) = read_page_header(pages, outer.root)?;
    if header.page_type != LEAF_PAGE {
        return Err(LegacyWalletError::UnexpectedPageType {
            page: outer.root,
            page_type: header.page_type,
            role: PageRole::OuterRoot,
        });
    }
    if header.entries != OUTER_ROOT_ITEMS {
        return Err(LegacyWalletError::OuterRootItems(header.entries));
    }
    let items = leaf_items(pages, page, &header, outer.root)?;
    let [name, number]: [LeafItem<'_>; 2] = items
        .try_into()
        .map_err(|_items| LegacyWalletError::OuterRootItems(header.entries))?;
    let LeafContent::Data(MAIN_DATABASE_NAME) = name.content else {
        return Err(LegacyWalletError::SubdatabaseName);
    };
    let number_bytes = match number.content {
        LeafContent::Data(number_bytes) => number_bytes,
        LeafContent::Overflow { total_length, .. } => {
            return Err(LegacyWalletError::SubdatabasePageNumberLength {
                length: total_length,
            });
        }
    };
    let page_number_bytes: [u8; U32_BYTES] = number_bytes.try_into().map_err(|_length| {
        LegacyWalletError::SubdatabasePageNumberLength {
            length: u32::try_from(number_bytes.len()).unwrap_or(u32::MAX),
        }
    })?;
    let main_page = u32::from_be_bytes(page_number_bytes);
    if main_page > outer.last_page {
        return Err(LegacyWalletError::MainPagePastEnd {
            page: main_page,
            last_page: outer.last_page,
        });
    }
    Ok(main_page)
}

/// `main`'s metadata, checked as page 0's in its own byte order, then against page 0.
fn read_main_metadata(
    pages: &Pages<'_>,
    outer: &Metadata,
    main_page: u32,
) -> Result<Metadata, LegacyWalletError> {
    let inner = check_metadata(pages.page(main_page)?, main_page)?;
    if inner.page_size != pages.page_size {
        return Err(LegacyWalletError::MainPageSizeMismatch {
            found: inner.page_size,
            expected: pages.page_size,
        });
    }
    if inner.last_page > outer.last_page {
        return Err(LegacyWalletError::MainLastPagePastEnd {
            main_last_page: inner.last_page,
            last_page: outer.last_page,
        });
    }
    if inner.encryption != NO_ENCRYPTION {
        return Err(LegacyWalletError::Encrypted);
    }
    Ok(inner)
}

/// The header of the data page `page_number`, checked: its own number, and its level, 0 for an
/// overflow page and at least 1 for another.
fn read_page_header<'file>(
    pages: &Pages<'file>,
    page_number: u32,
) -> Result<(&'file [u8], PageHeader), LegacyWalletError> {
    let page = pages.page(page_number)?;
    let found = pages.u32_at(page, PAGE_NUMBER_OFFSET)?;
    if found != page_number {
        return Err(LegacyWalletError::PageNumberMismatch {
            page: page_number,
            found,
        });
    }
    let header = PageHeader {
        next_page: pages.u32_at(page, NEXT_PAGE_OFFSET)?,
        entries: pages.u16_at(page, ENTRIES_OFFSET)?,
        free_offset: pages.u16_at(page, FREE_OFFSET_OFFSET)?,
        level: byte_at(page, LEVEL_OFFSET)?,
        page_type: byte_at(page, TYPE_OFFSET)?,
    };
    let is_level_valid = if header.page_type == OVERFLOW_PAGE {
        header.level == OVERFLOW_LEVEL
    } else {
        header.level >= LEAF_LEVEL
    };
    if !is_level_valid {
        return Err(LegacyWalletError::BadLevel {
            page: page_number,
            level: header.level,
            rule: LevelRule::PageKind,
        });
    }
    Ok((page, header))
}

/// Where item `index` of `page` starts: past the page's table of offsets up to it, as the node
/// refuses an item that points back into the table ("record position not in page").
fn item_start(
    pages: &Pages<'_>,
    page: &[u8],
    index: usize,
    page_number: u32,
) -> Result<usize, LegacyWalletError> {
    let in_table = LegacyWalletError::BadItem {
        page: page_number,
        fault: ItemFault::PositionInOffsetTable,
    };
    let table_entry = index
        .checked_mul(ITEM_OFFSET_BYTES)
        .and_then(|table_bytes| table_bytes.checked_add(PAGE_HEADER_BYTES))
        .ok_or(in_table.clone())?;
    let start = usize::from(pages.u16_at(page, table_entry)?);
    let table_end = table_entry.saturating_add(ITEM_OFFSET_BYTES);
    if start < table_end {
        return Err(in_table);
    }
    Ok(start)
}

/// The type of the item at `start` of `page`, its deletion flag apart.
fn item_type_at(
    page: &[u8],
    start: usize,
    page_number: u32,
) -> Result<(u8, bool), LegacyWalletError> {
    let raw_type = start
        .checked_add(ITEM_TYPE_OFFSET)
        .and_then(|type_offset| page.get(type_offset))
        .copied()
        .ok_or(LegacyWalletError::BadItem {
            page: page_number,
            fault: ItemFault::PastPageEnd,
        })?;
    Ok((raw_type & !DELETED_FLAG, raw_type & DELETED_FLAG != 0))
}

/// The items of the leaf `page`, deleted ones included, each checked: a known type, whole within
/// the page.
fn leaf_items<'file>(
    pages: &Pages<'file>,
    page: &'file [u8],
    header: &PageHeader,
    page_number: u32,
) -> Result<Vec<LeafItem<'file>>, LegacyWalletError> {
    let mut items = Vec::with_capacity(usize::from(header.entries));
    for index in 0..usize::from(header.entries) {
        let start = item_start(pages, page, index, page_number)?;
        items.push(leaf_item_at(pages, page, start, page_number)?);
    }
    Ok(items)
}

fn leaf_item_at<'file>(
    pages: &Pages<'file>,
    page: &'file [u8],
    start: usize,
    page_number: u32,
) -> Result<LeafItem<'file>, LegacyWalletError> {
    let past_end = LegacyWalletError::BadItem {
        page: page_number,
        fault: ItemFault::PastPageEnd,
    };
    let length = usize::from(pages.u16_at(page, start)?);
    let (item_type, is_deleted) = item_type_at(page, start, page_number)?;
    let content_start = start.saturating_add(ITEM_HEADER_BYTES);
    let content = match item_type {
        KEY_DATA_ITEM => {
            let content_end = content_start.saturating_add(length);
            LeafContent::Data(page.get(content_start..content_end).ok_or(past_end)?)
        }
        OVERFLOW_ITEM => {
            if content_start.saturating_add(OVERFLOW_ITEM_BYTES) > page.len() {
                return Err(past_end);
            }
            LeafContent::Overflow {
                first_page: pages.u32_at(page, start.saturating_add(ITEM_PAGE_OFFSET))?,
                total_length: pages.u32_at(page, start.saturating_add(ITEM_LENGTH_OFFSET))?,
            }
        }
        _ => {
            return Err(LegacyWalletError::BadItem {
                page: page_number,
                fault: ItemFault::UnknownType,
            });
        }
    };
    Ok(LeafItem {
        content,
        is_deleted,
    })
}

/// The children of the internal `page` that are not deleted, in key order, each item checked: of
/// the key-data type, whole within the page.
fn internal_children(
    pages: &Pages<'_>,
    page: &[u8],
    header: &PageHeader,
    page_number: u32,
) -> Result<Vec<u32>, LegacyWalletError> {
    let mut children = Vec::with_capacity(usize::from(header.entries));
    for index in 0..usize::from(header.entries) {
        let start = item_start(pages, page, index, page_number)?;
        let key_length = usize::from(pages.u16_at(page, start)?);
        let (item_type, is_deleted) = item_type_at(page, start, page_number)?;
        if item_type != KEY_DATA_ITEM {
            return Err(LegacyWalletError::BadItem {
                page: page_number,
                fault: ItemFault::UnknownType,
            });
        }
        let item_end = start
            .saturating_add(ITEM_HEADER_BYTES + INTERNAL_ITEM_FIXED_BYTES)
            .saturating_add(key_length);
        if item_end > page.len() {
            return Err(LegacyWalletError::BadItem {
                page: page_number,
                fault: ItemFault::PastPageEnd,
            });
        }
        // The node walks no deleted child.
        if is_deleted {
            continue;
        }
        children.push(pages.u32_at(page, start.saturating_add(ITEM_PAGE_OFFSET))?);
    }
    Ok(children)
}

/// The walk of `main`'s tree, in its byte order: the bound of an overflow item, the file's pages
/// but the metadata, and the overflow pages read so far, each read once.
struct TreeReader<'file> {
    pages: Pages<'file>,
    max_item_bytes: u64,
    overflow_pages_read: HashSet<u32>,
}

impl TreeReader<'_> {
    /// The records of the tree at `root`, in key order.
    fn records_under(&mut self, root: u32) -> Result<Vec<WalletRecord>, LegacyWalletError> {
        let (_, root_header) = read_page_header(&self.pages, root)?;
        let mut records = BTreeMap::new();
        let mut pages_read = HashSet::new();
        let mut stack = vec![(root, root_header.level)];
        while let Some((page_number, expected_level)) = stack.pop() {
            let (page, header) = read_page_header(&self.pages, page_number)?;
            if header.level != expected_level {
                return Err(LegacyWalletError::BadLevel {
                    page: page_number,
                    level: header.level,
                    rule: LevelRule::Parent,
                });
            }
            // Reached again at its level, the page gives records the table holds already.
            if !pages_read.insert(page_number) {
                continue;
            }
            match header.page_type {
                INTERNAL_PAGE => {
                    let children = internal_children(&self.pages, page, &header, page_number)?;
                    // A level of at least 1 was checked with the header: its children are one level
                    // down.
                    let child_level = header.level.saturating_sub(1);
                    for child in children {
                        stack.push((child, child_level));
                    }
                }
                LEAF_PAGE => self.keep_leaf_records(&mut records, page, &header, page_number)?,
                page_type => {
                    return Err(LegacyWalletError::UnexpectedPageType {
                        page: page_number,
                        page_type,
                        role: PageRole::TreePage,
                    });
                }
            }
        }
        Ok(records.into_iter().collect())
    }

    /// Puts the records of the leaf `page` in `records`: a leaf at level 1 listing an even number
    /// of items, deleted ones included.
    fn keep_leaf_records(
        &mut self,
        records: &mut BTreeMap<Vec<u8>, Vec<u8>>,
        page: &[u8],
        header: &PageHeader,
        page_number: u32,
    ) -> Result<(), LegacyWalletError> {
        if header.level != LEAF_LEVEL {
            return Err(LegacyWalletError::BadLevel {
                page: page_number,
                level: header.level,
                rule: LevelRule::Leaf,
            });
        }
        if !header.entries.is_multiple_of(2) {
            return Err(LegacyWalletError::UnpairedKey { page: page_number });
        }
        let mut pending_key: Option<Vec<u8>> = None;
        for item in leaf_items(&self.pages, page, header, page_number)? {
            if item.is_deleted {
                continue;
            }
            let bytes = self.item_bytes(item.content)?;
            match pending_key.take() {
                None => pending_key = Some(bytes),
                Some(key) => {
                    records.entry(key).or_insert(bytes);
                }
            }
        }
        Ok(())
    }

    /// The bytes of a leaf item: held on its page, or read from its overflow pages.
    fn item_bytes(&mut self, content: LeafContent<'_>) -> Result<Vec<u8>, LegacyWalletError> {
        match content {
            LeafContent::Data(bytes) => Ok(bytes.to_vec()),
            LeafContent::Overflow {
                first_page,
                total_length,
            } => self.overflow_item(first_page, total_length),
        }
    }

    /// The item continued on the overflow pages from `first_page`, at most `total_length` bytes:
    /// each page's data appended until a page names no next page; each page belonging to this item
    /// alone.
    fn overflow_item(
        &mut self,
        first_page: u32,
        total_length: u32,
    ) -> Result<Vec<u8>, LegacyWalletError> {
        if u64::from(total_length) > self.max_item_bytes {
            return Err(LegacyWalletError::OverflowLongerThanFile {
                page: first_page,
                total_length,
            });
        }
        let total = usize::try_from(total_length).unwrap_or(usize::MAX);
        let mut item = Vec::new();
        let mut chain = HashSet::new();
        let mut current = first_page;
        while current != NO_NEXT_PAGE {
            self.claim_overflow_page(&mut chain, current)?;
            let (page, header) = read_page_header(&self.pages, current)?;
            if header.page_type != OVERFLOW_PAGE {
                return Err(LegacyWalletError::UnexpectedPageType {
                    page: current,
                    page_type: header.page_type,
                    role: PageRole::OverflowPage,
                });
            }
            let data_end = PAGE_HEADER_BYTES.saturating_add(usize::from(header.free_offset));
            let data = page
                .get(PAGE_HEADER_BYTES..data_end)
                .ok_or(LegacyWalletError::BadItem {
                    page: current,
                    fault: ItemFault::PastPageEnd,
                })?;
            item.extend_from_slice(data);
            if item.len() > total {
                return Err(LegacyWalletError::OverflowLongerThanStated { page: current });
            }
            current = header.next_page;
        }
        Ok(item)
    }

    /// Takes `page` for the chain being read: never twice in that chain, never once more after
    /// another item's.
    fn claim_overflow_page(
        &mut self,
        chain: &mut HashSet<u32>,
        page: u32,
    ) -> Result<(), LegacyWalletError> {
        if !chain.insert(page) {
            return Err(LegacyWalletError::OverflowChainLoops { page });
        }
        if !self.overflow_pages_read.insert(page) {
            return Err(LegacyWalletError::OverflowPageShared { page });
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "legacy_wallet_tests.rs"]
mod tests;
