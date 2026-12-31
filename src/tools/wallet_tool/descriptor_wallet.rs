//! A read-only reader of descriptor wallets: a database of one table, `main(key, value)`.

use std::collections::BTreeSet;
use std::fmt;

/// The file's first bytes (section 1.3).
const DESCRIPTOR_WALLET_MAGIC: &[u8; 16] = b"SQLite format 3\0";
/// The size of the database header on page 1.
const DATABASE_HEADER_BYTES: usize = 100;
/// Where the header keeps the page size, the reserved bytes, the user version and the application
/// id.
const PAGE_SIZE_OFFSET: usize = 16;
const RESERVED_BYTES_OFFSET: usize = 20;
const USER_VERSION_OFFSET: usize = 60;
const APPLICATION_ID_OFFSET: usize = 68;
/// The page size field's value for 65 536 bytes.
const PAGE_SIZE_65536_MARKER: u16 = 1;
/// The largest page size.
const LARGEST_PAGE_BYTES: usize = 65_536;
/// The smallest page size, the least a file takes.
pub const SMALLEST_PAGE_BYTES: usize = 512;
/// The b-tree page types (section 1.6).
const INTERIOR_TABLE_PAGE: u8 = 0x05;
const LEAF_TABLE_PAGE: u8 = 0x0d;
/// The schema table's root page.
const SCHEMA_ROOT_PAGE: u32 = 1;
/// The table of records.
const WALLET_TABLE_NAME: &[u8] = b"main";
/// The deepest tree walked: real ones stay far shallower.
const MAX_TREE_DEPTH: usize = 64;
/// The longest varint, in bytes.
const MAX_VARINT_BYTES: usize = 9;

/// Why the file could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DescriptorWalletError {
    /// Not such a file (magic or size).
    NotADescriptorWallet,
    /// A header field out of the format's range, with its name.
    BadHeader(&'static str),
    /// A page, a cell or a record that does not hold together, with what failed.
    Corrupt(&'static str),
    /// No table `main` in the schema.
    NoWalletTable,
}

impl fmt::Display for DescriptorWalletError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DescriptorWalletError::NotADescriptorWallet => {
                formatter.write_str("not a wallet database")
            }
            DescriptorWalletError::BadHeader(field) => {
                write!(formatter, "bad header field: {field}")
            }
            DescriptorWalletError::Corrupt(what) => {
                write!(formatter, "damaged wallet database: {what}")
            }
            DescriptorWalletError::NoWalletTable => {
                formatter.write_str("no wallet table in the database")
            }
        }
    }
}

impl std::error::Error for DescriptorWalletError {}

/// A wallet file's identity and records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DescriptorWalletReader {
    /// `PRAGMA application_id`: the network's message start, big-endian.
    pub application_id: u32,
    /// `PRAGMA user_version`: the schema version.
    pub user_version: u32,
    /// The records, key and value, in rowid order.
    pub records: Vec<(Vec<u8>, Vec<u8>)>,
}

/// Whether `bytes` start as a descriptor wallet of the network of `network_magic`.
#[must_use]
pub fn is_descriptor_wallet_of(bytes: &[u8], network_magic: [u8; 4]) -> bool {
    let has_magic =
        bytes.starts_with(DESCRIPTOR_WALLET_MAGIC) && bytes.len() >= SMALLEST_PAGE_BYTES;
    let application_id = bytes.get(APPLICATION_ID_OFFSET..APPLICATION_ID_OFFSET + 4);
    has_magic && application_id == Some(network_magic.as_slice())
}

/// The wallet file's identity and records.
///
/// # Errors
///
/// [`DescriptorWalletError`] for anything the format does not allow.
pub fn read_descriptor_wallet(
    bytes: &[u8],
) -> Result<DescriptorWalletReader, DescriptorWalletError> {
    if !bytes.starts_with(DESCRIPTOR_WALLET_MAGIC) || bytes.len() < DATABASE_HEADER_BYTES {
        return Err(DescriptorWalletError::NotADescriptorWallet);
    }
    let file = DescriptorWalletPages::new(bytes)?;
    let user_version = read_u32(bytes, USER_VERSION_OFFSET)
        .ok_or(DescriptorWalletError::BadHeader("user version"))?;
    let application_id = read_u32(bytes, APPLICATION_ID_OFFSET)
        .ok_or(DescriptorWalletError::BadHeader("application id"))?;
    let root = file.wallet_table_root()?;
    let mut records = Vec::new();
    for row in file.table_rows(root)? {
        let columns = record_columns(&row)?;
        let [key, value] = columns.as_slice() else {
            return Err(DescriptorWalletError::Corrupt(
                "a wallet row without two columns",
            ));
        };
        records.push((key.clone(), value.clone()));
    }
    Ok(DescriptorWalletReader {
        application_id,
        user_version,
        records,
    })
}

fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let field = bytes.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_be_bytes([*field.first()?, *field.get(1)?]))
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let field: [u8; 4] = bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_be_bytes(field))
}

/// A varint (section 2.1) at `offset`, and the offset after it.
fn read_varint(bytes: &[u8], offset: usize) -> Option<(u64, usize)> {
    const LOW_SEVEN_BITS: u8 = 0x7f;
    const CONTINUATION_BIT: u8 = 0x80;
    let mut value: u64 = 0;
    for index in 0..MAX_VARINT_BYTES {
        let byte = *bytes.get(offset.checked_add(index)?)?;
        if index == MAX_VARINT_BYTES - 1 {
            value = (value << 8) | u64::from(byte);
            return Some((value, offset.checked_add(MAX_VARINT_BYTES)?));
        }
        value = (value << 7) | u64::from(byte & LOW_SEVEN_BITS);
        if byte & CONTINUATION_BIT == 0 {
            return Some((value, offset.checked_add(index)?.checked_add(1)?));
        }
    }
    None
}

/// The rows of a table, which together never hold more bytes than the file.
struct TableRows {
    payloads: Vec<Vec<u8>>,
    /// What the rows to come may still take.
    unused_bytes: usize,
}

impl TableRows {
    fn in_a_file_of(file_bytes: usize) -> TableRows {
        TableRows {
            payloads: Vec::new(),
            unused_bytes: file_bytes,
        }
    }

    /// Counts a row of `payload_bytes`, before any of it is copied.
    fn reserve(&mut self, payload_bytes: usize) -> Result<(), DescriptorWalletError> {
        self.unused_bytes = self
            .unused_bytes
            .checked_sub(payload_bytes)
            .ok_or(DescriptorWalletError::Corrupt("rows longer than the file"))?;
        Ok(())
    }
}

/// The file cut into pages.
struct DescriptorWalletPages<'bytes> {
    bytes: &'bytes [u8],
    page_bytes: usize,
    usable_bytes: usize,
    page_count: u32,
}

impl<'bytes> DescriptorWalletPages<'bytes> {
    fn new(bytes: &'bytes [u8]) -> Result<DescriptorWalletPages<'bytes>, DescriptorWalletError> {
        let page_field = read_u16(bytes, PAGE_SIZE_OFFSET)
            .ok_or(DescriptorWalletError::BadHeader("page size"))?;
        let page_bytes = if page_field == PAGE_SIZE_65536_MARKER {
            LARGEST_PAGE_BYTES
        } else {
            usize::from(page_field)
        };
        let is_valid_size = page_bytes.is_power_of_two()
            && (SMALLEST_PAGE_BYTES..=LARGEST_PAGE_BYTES).contains(&page_bytes);
        if !is_valid_size {
            return Err(DescriptorWalletError::BadHeader("page size"));
        }
        let reserved = usize::from(
            *bytes
                .get(RESERVED_BYTES_OFFSET)
                .ok_or(DescriptorWalletError::BadHeader("reserved bytes"))?,
        );
        let usable_bytes = page_bytes.saturating_sub(reserved);
        // The format requires at least 480 usable bytes per page.
        if usable_bytes < 480 {
            return Err(DescriptorWalletError::BadHeader("reserved bytes"));
        }
        let page_count = u32::try_from(bytes.len() / page_bytes)
            .map_err(|_| DescriptorWalletError::BadHeader("file size"))?;
        Ok(DescriptorWalletPages {
            bytes,
            page_bytes,
            usable_bytes,
            page_count,
        })
    }

    /// The bytes of page `number` (from 1).
    fn page(&self, number: u32) -> Result<&'bytes [u8], DescriptorWalletError> {
        if number == 0 || number > self.page_count {
            return Err(DescriptorWalletError::Corrupt(
                "a page number outside the file",
            ));
        }
        let index = usize::try_from(number - 1)
            .map_err(|_| DescriptorWalletError::Corrupt("a page number outside the file"))?;
        let start = index
            .checked_mul(self.page_bytes)
            .ok_or(DescriptorWalletError::Corrupt(
                "a page number outside the file",
            ))?;
        let end = start
            .checked_add(self.page_bytes)
            .ok_or(DescriptorWalletError::Corrupt(
                "a page number outside the file",
            ))?;
        self.bytes
            .get(start..end)
            .ok_or(DescriptorWalletError::Corrupt(
                "a page number outside the file",
            ))
    }

    /// The root page of the table `main`, from the schema table.
    fn wallet_table_root(&self) -> Result<u32, DescriptorWalletError> {
        for row in self.table_rows(SCHEMA_ROOT_PAGE)? {
            let columns = record_columns(&row)?;
            let is_wallet_table = columns.first().map(Vec::as_slice) == Some(b"table".as_slice())
                && columns.get(1).map(Vec::as_slice) == Some(WALLET_TABLE_NAME);
            if !is_wallet_table {
                continue;
            }
            let root = columns.get(3).ok_or(DescriptorWalletError::Corrupt(
                "a schema row without root page",
            ))?;
            return integer_of(root).ok_or(DescriptorWalletError::Corrupt(
                "a schema row without root page",
            ));
        }
        Err(DescriptorWalletError::NoWalletTable)
    }

    /// Every row payload of the table rooted at `root`, in rowid order.
    fn table_rows(&self, root: u32) -> Result<Vec<Vec<u8>>, DescriptorWalletError> {
        let mut rows = TableRows::in_a_file_of(self.bytes.len());
        let mut seen = BTreeSet::new();
        let mut pending: Vec<(u32, usize)> = vec![(root, 0)];
        while let Some((number, depth)) = pending.pop() {
            if depth > MAX_TREE_DEPTH {
                return Err(DescriptorWalletError::Corrupt("a b-tree too deep"));
            }
            if !seen.insert(number) {
                return Err(DescriptorWalletError::Corrupt("a page reached twice"));
            }
            let children = self.visit_table_page(number, &mut rows)?;
            for child in children.into_iter().rev() {
                pending.push((child, depth.saturating_add(1)));
            }
        }
        Ok(rows.payloads)
    }

    /// The rows of a leaf, or the children of an interior page in order.
    fn visit_table_page(
        &self,
        number: u32,
        rows: &mut TableRows,
    ) -> Result<Vec<u32>, DescriptorWalletError> {
        let page = self.page(number)?;
        let header_start = if number == 1 {
            DATABASE_HEADER_BYTES
        } else {
            0
        };
        let page_type = *page
            .get(header_start)
            .ok_or(DescriptorWalletError::Corrupt("a page without header"))?;
        let cell_count = read_u16(page, header_start.saturating_add(3))
            .ok_or(DescriptorWalletError::Corrupt("a page without header"))?;
        match page_type {
            LEAF_TABLE_PAGE => {
                let pointers_start = header_start.saturating_add(8);
                for cell_offset in cell_offsets(page, pointers_start, cell_count)? {
                    self.read_row(page, cell_offset, rows)?;
                }
                Ok(Vec::new())
            }
            INTERIOR_TABLE_PAGE => {
                let right_most = read_u32(page, header_start.saturating_add(8))
                    .ok_or(DescriptorWalletError::Corrupt("a page without header"))?;
                let pointers_start = header_start.saturating_add(12);
                let mut children = Vec::new();
                for cell_offset in cell_offsets(page, pointers_start, cell_count)? {
                    children.push(
                        read_u32(page, cell_offset)
                            .ok_or(DescriptorWalletError::Corrupt("a cell outside its page"))?,
                    );
                }
                children.push(right_most);
                Ok(children)
            }
            _ => Err(DescriptorWalletError::Corrupt(
                "a table page of another type",
            )),
        }
    }

    /// A leaf cell's whole payload, overflow pages followed, added to `rows`.
    fn read_row(
        &self,
        page: &[u8],
        cell_offset: usize,
        rows: &mut TableRows,
    ) -> Result<(), DescriptorWalletError> {
        let truncated = DescriptorWalletError::Corrupt("a cell outside its page");
        let (payload_length, after_length) =
            read_varint(page, cell_offset).ok_or(truncated.clone())?;
        let (_rowid, payload_start) = read_varint(page, after_length).ok_or(truncated.clone())?;
        let payload_bytes = usize::try_from(payload_length).map_err(|_| truncated.clone())?;
        rows.reserve(payload_bytes)?;
        let local_bytes = self.local_payload_bytes(payload_bytes);
        let local_end = payload_start
            .checked_add(local_bytes)
            .ok_or(truncated.clone())?;
        let mut payload = page
            .get(payload_start..local_end)
            .ok_or(truncated.clone())?
            .to_vec();
        if local_bytes < payload_bytes {
            let first_overflow = read_u32(page, local_end).ok_or(truncated)?;
            self.follow_overflow(first_overflow, payload_bytes, &mut payload)?;
        }
        rows.payloads.push(payload);
        Ok(())
    }

    /// The bytes of a payload kept on its leaf (section 1.6, table leaf: X = U − 35).
    fn local_payload_bytes(&self, payload_bytes: usize) -> usize {
        let usable = self.usable_bytes;
        let max_local = usable.saturating_sub(35);
        if payload_bytes <= max_local {
            return payload_bytes;
        }
        let min_local = (usable.saturating_sub(12) * 32 / 255).saturating_sub(23);
        let overflow_page_bytes = usable.saturating_sub(4).max(1);
        let candidate = min_local + (payload_bytes - min_local) % overflow_page_bytes;
        if candidate <= max_local {
            candidate
        } else {
            min_local
        }
    }

    /// The overflow chain appended to `payload` until it holds `payload_bytes`.
    fn follow_overflow(
        &self,
        first: u32,
        payload_bytes: usize,
        payload: &mut Vec<u8>,
    ) -> Result<(), DescriptorWalletError> {
        let mut next = first;
        let mut seen = BTreeSet::new();
        while payload.len() < payload_bytes {
            if !seen.insert(next) {
                return Err(DescriptorWalletError::Corrupt(
                    "an overflow page reached twice",
                ));
            }
            let page = self.page(next)?;
            next = read_u32(page, 0)
                .ok_or(DescriptorWalletError::Corrupt("an overflow page too short"))?;
            let wanted = payload_bytes - payload.len();
            let content_bytes = self.usable_bytes.saturating_sub(4).min(wanted);
            let content = page
                .get(4..4 + content_bytes)
                .ok_or(DescriptorWalletError::Corrupt("an overflow page too short"))?;
            payload.extend_from_slice(content);
        }
        Ok(())
    }
}

/// The cells' offsets from the pointer array.
fn cell_offsets(
    page: &[u8],
    pointers_start: usize,
    cell_count: u16,
) -> Result<Vec<usize>, DescriptorWalletError> {
    let mut offsets = Vec::with_capacity(usize::from(cell_count).min(page.len() / 2));
    for index in 0..usize::from(cell_count) {
        let pointer_offset = pointers_start.saturating_add(index.saturating_mul(2));
        let offset = read_u16(page, pointer_offset).ok_or(DescriptorWalletError::Corrupt(
            "a cell pointer outside its page",
        ))?;
        offsets.push(usize::from(offset));
    }
    Ok(offsets)
}

/// The columns of a record (section 2.1): blobs and texts as bytes, integers as their eight
/// big-endian bytes, null as nothing.
fn record_columns(record: &[u8]) -> Result<Vec<Vec<u8>>, DescriptorWalletError> {
    let truncated = DescriptorWalletError::Corrupt("a record cut short");
    let (header_length, mut header_position) = read_varint(record, 0).ok_or(truncated.clone())?;
    let header_end = usize::try_from(header_length).map_err(|_| truncated.clone())?;
    if header_end > record.len() || header_end < header_position {
        return Err(truncated);
    }
    let mut serial_types = Vec::new();
    while header_position < header_end {
        let (serial_type, next) = read_varint(record, header_position).ok_or(truncated.clone())?;
        serial_types.push(serial_type);
        header_position = next;
    }
    let mut body_position = header_end;
    let mut columns = Vec::with_capacity(serial_types.len());
    for serial_type in serial_types {
        let (column, length) = column_of(record, body_position, serial_type)?;
        columns.push(column);
        body_position = body_position.checked_add(length).ok_or(truncated.clone())?;
    }
    Ok(columns)
}

/// One column's value and its length in the body.
fn column_of(
    record: &[u8],
    position: usize,
    serial_type: u64,
) -> Result<(Vec<u8>, usize), DescriptorWalletError> {
    const INTEGER_BYTES: [usize; 7] = [0, 1, 2, 3, 4, 6, 8];
    const FIRST_VARIABLE_TYPE: u64 = 12;
    let truncated = DescriptorWalletError::Corrupt("a record cut short");
    let length = match serial_type {
        0 | 8 | 9 => 0,
        1..=6 => INTEGER_BYTES
            .get(usize::try_from(serial_type).map_err(|_| truncated.clone())?)
            .copied()
            .unwrap_or(0),
        7 => 8,
        10 | 11 => return Err(DescriptorWalletError::Corrupt("a reserved serial type")),
        variable => {
            usize::try_from((variable - FIRST_VARIABLE_TYPE) / 2).map_err(|_| truncated.clone())?
        }
    };
    let end = position.checked_add(length).ok_or(truncated.clone())?;
    let bytes = record.get(position..end).ok_or(truncated)?;
    let value = match serial_type {
        1..=6 => sign_extended(bytes).to_be_bytes().to_vec(),
        8 => 0_i64.to_be_bytes().to_vec(),
        9 => 1_i64.to_be_bytes().to_vec(),
        _ => bytes.to_vec(),
    };
    Ok((value, length))
}

/// A big-endian two's-complement integer of 1 to 8 bytes.
fn sign_extended(bytes: &[u8]) -> i64 {
    let is_negative = bytes.first().is_some_and(|first| first & 0x80 != 0);
    let mut value: i64 = if is_negative { -1 } else { 0 };
    for byte in bytes {
        value = (value << 8) | i64::from(*byte);
    }
    value
}

/// An integer column's value as a page number.
fn integer_of(column: &[u8]) -> Option<u32> {
    let bytes: [u8; 8] = column.try_into().ok()?;
    u32::try_from(i64::from_be_bytes(bytes)).ok()
}

#[cfg(test)]
mod tests;
