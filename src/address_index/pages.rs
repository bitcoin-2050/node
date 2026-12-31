//! The rows of a page, written close to one another.
//!
//! Keys are written as the distance from the one before. A transaction's row is its key, its height,
//! counted down from the last one of the file, and its fee. The rows of a script follow its key: for each, a number
//! that holds the height, what happened, and whether it is the script's last one of the page; then the
//! amounts. A script that spends all it holds needs no amount: the page says what it received.

use std::fmt;

use bitcoin2050_compact_encoding::{Leb128Error, read_leb128, write_leb128};
use bitcoin2050_primitives::ByteReader;

use super::rows::{Row, Table};

/// The bits beside the height in the first number of a script's row: whether it is the last one of its
/// key, then what happened.
const FLAG_BITS: u32 = 3;
const LAST_OF_ITS_KEY: u64 = 1;
/// An amount is written without its trailing zeros, nine of them at most, whose number comes with it.
const MOST_ZEROS: u64 = 9;
const DECIMAL_BASE: u64 = 10;
/// The largest amount written: hundreds of times all the coins there will be, moved in one block.
const MOST_SATS: u64 = 1_000_000_000_000_000_000;

/// Why a page does not read: it is damaged, or was not written here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PageError {
    /// A number is cut, or does not fit.
    Number(Leb128Error),
    /// A key, a height or an amount goes past what it may be.
    OutOfRange,
    /// The page ends in the middle of a script's rows.
    CutKey,
}

impl From<Leb128Error> for PageError {
    fn from(error: Leb128Error) -> PageError {
        PageError::Number(error)
    }
}

impl fmt::Display for PageError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PageError::Number(error) => write!(formatter, "{error}"),
            PageError::OutOfRange => {
                formatter.write_str("a key, a height or an amount is too large")
            }
            PageError::CutKey => formatter.write_str("the rows of a script are cut"),
        }
    }
}

impl std::error::Error for PageError {}

/// What a script did in a block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Happening {
    Received,
    Sent,
    ReceivedAndSent,
    /// It spent all that the rows before it in the page left it.
    SentAll,
}

impl Happening {
    fn of_row(row: &Row, held_sats: Option<u64>) -> Happening {
        let is_receiving = row.received_sats > 0;
        let is_sending = row.sent_sats > 0;
        if is_receiving && is_sending {
            return Happening::ReceivedAndSent;
        }
        if !is_sending {
            // An output of no value is a receipt too.
            return Happening::Received;
        }
        if held_sats == Some(row.sent_sats) {
            return Happening::SentAll;
        }
        Happening::Sent
    }

    fn code(self) -> u64 {
        match self {
            Happening::Received => 0,
            Happening::Sent => 1,
            Happening::ReceivedAndSent => 2,
            Happening::SentAll => 3,
        }
    }

    fn from_code(code: u64) -> Happening {
        match code & 3 {
            0 => Happening::Received,
            1 => Happening::Sent,
            2 => Happening::ReceivedAndSent,
            _ => Happening::SentAll,
        }
    }
}

/// An amount as one number: its digits without the zeros at the end, then how many there were.
fn compress(amount_sats: u64) -> u64 {
    let mut digits = amount_sats.min(MOST_SATS);
    let mut zeros = 0;
    while zeros < MOST_ZEROS && digits != 0 && digits.is_multiple_of(DECIMAL_BASE) {
        digits /= DECIMAL_BASE;
        zeros += 1;
    }
    digits.saturating_mul(DECIMAL_BASE).saturating_add(zeros)
}

fn decompress(compressed: u64) -> Result<u64, PageError> {
    let zeros = u32::try_from(compressed % DECIMAL_BASE).map_err(|_| PageError::OutOfRange)?;
    let digits = compressed / DECIMAL_BASE;
    digits
        .checked_mul(DECIMAL_BASE.pow(zeros))
        .filter(|amount_sats| *amount_sats <= MOST_SATS)
        .ok_or(PageError::OutOfRange)
}

/// What a script holds after the rows of a page, as far as they tell: `None` once it spent more than
/// they gave it.
#[derive(Debug, Clone, Copy)]
struct Holding {
    held_sats: Option<u64>,
}

impl Holding {
    const NOTHING: Holding = Holding { held_sats: Some(0) };

    fn after(self, row: &Row) -> Holding {
        let received = self
            .held_sats
            .and_then(|held| held.checked_add(row.received_sats));
        Holding {
            held_sats: received.and_then(|held| held.checked_sub(row.sent_sats)),
        }
    }

    /// What there is to spend whole, if anything.
    fn spendable_sats(self) -> Option<u64> {
        self.held_sats.filter(|held| *held > 0)
    }
}

/// The row before the one being written.
#[derive(Debug, Clone, Copy)]
struct PreviousRow {
    row: Row,
    /// Whether it follows another row of its key in the page, and that row's height.
    height_before: Option<u32>,
    holding_before: Holding,
}

/// Writes one page. The rows come sorted, each block of a key once.
#[derive(Debug)]
pub(super) struct PageWriter {
    table: Table,
    /// The last height of the file: no row is above it.
    last_height: u32,
    bytes: Vec<u8>,
    first_key: Option<u64>,
    last_written_key: u64,
    /// The last row given, written once the next one says whether it is of the same key.
    held_back: Option<PreviousRow>,
}

impl PageWriter {
    pub(super) fn new(table: Table, last_height: u32) -> PageWriter {
        PageWriter {
            table,
            last_height,
            bytes: Vec::new(),
            first_key: None,
            last_written_key: 0,
            held_back: None,
        }
    }

    /// The bytes written so far.
    pub(super) fn size_bytes(&self) -> usize {
        self.bytes.len()
    }

    /// Adds `row`, which comes after the others.
    pub(super) fn push(&mut self, row: Row) {
        if self.first_key.is_none() {
            self.first_key = Some(row.key);
            self.last_written_key = row.key;
        }
        let Some(previous) = self.held_back.take() else {
            self.held_back = Some(PreviousRow {
                row,
                height_before: None,
                holding_before: Holding::NOTHING,
            });
            return;
        };
        let is_same_key = previous.row.key == row.key;
        self.write(&previous, is_same_key);
        let (height_before, holding_before) = if is_same_key {
            let holding = previous.holding_before.after(&previous.row);
            (Some(previous.row.height), holding)
        } else {
            (None, Holding::NOTHING)
        };
        self.held_back = Some(PreviousRow {
            row,
            height_before,
            holding_before,
        });
    }

    /// The first key and the bytes of the page, which starts again empty; `None` without a row.
    pub(super) fn take_page(&mut self) -> Option<(u64, Vec<u8>)> {
        let last = self.held_back.take()?;
        self.write(&last, false);
        let first_key = self.first_key.take()?;
        self.last_written_key = 0;
        Some((first_key, std::mem::take(&mut self.bytes)))
    }

    fn write(&mut self, previous: &PreviousRow, is_followed_by_its_key: bool) {
        let row = &previous.row;
        let height_from_the_end = u64::from(self.last_height.saturating_sub(row.height));
        let key_distance = row.key.wrapping_sub(self.last_written_key);
        match self.table {
            Table::Transactions => {
                write_leb128(&mut self.bytes, key_distance);
                write_leb128(&mut self.bytes, height_from_the_end);
                write_leb128(&mut self.bytes, row.sent_sats.min(MOST_SATS));
            }
            Table::Scripts => {
                if previous.height_before.is_none() {
                    write_leb128(&mut self.bytes, key_distance);
                }
                let height_code = previous
                    .height_before
                    .map_or(height_from_the_end, |before| {
                        u64::from(row.height.saturating_sub(before).saturating_sub(1))
                    });
                let spendable_sats = previous.holding_before.spendable_sats();
                let happening = Happening::of_row(row, spendable_sats);
                let last_flag = if is_followed_by_its_key {
                    0
                } else {
                    LAST_OF_ITS_KEY
                };
                let head = height_code << FLAG_BITS | happening.code() << 1 | last_flag;
                write_leb128(&mut self.bytes, head);
                self.write_amounts(row, happening);
            }
        }
        self.last_written_key = row.key;
    }

    fn write_amounts(&mut self, row: &Row, happening: Happening) {
        match happening {
            Happening::Received => write_leb128(&mut self.bytes, compress(row.received_sats)),
            Happening::Sent => write_leb128(&mut self.bytes, compress(row.sent_sats)),
            Happening::ReceivedAndSent => {
                write_leb128(&mut self.bytes, compress(row.received_sats));
                write_leb128(&mut self.bytes, compress(row.sent_sats));
            }
            Happening::SentAll => {}
        }
    }
}

/// The bytes of one page that holds `rows`, sorted, none above `last_height`: what the files hold page
/// after page.
#[must_use]
pub fn write_page(table: Table, last_height: u32, rows: &[Row]) -> Vec<u8> {
    let mut writer = PageWriter::new(table, last_height);
    for row in rows {
        writer.push(*row);
    }
    writer
        .take_page()
        .map_or_else(Vec::new, |(_first_key, bytes)| bytes)
}

/// The rows of the page `bytes`, whose first key is `first_key`, in a file that ends at `last_height`,
/// added to `rows`.
///
/// # Errors
///
/// [`PageError`]: bytes that no [`PageWriter`] wrote.
pub fn read_page(
    table: Table,
    first_key: u64,
    last_height: u32,
    bytes: &[u8],
    rows: &mut Vec<Row>,
) -> Result<(), PageError> {
    let mut cursor = PageCursor::new(table, first_key, last_height);
    while let Some(row) = cursor.next_row(bytes)? {
        rows.push(row);
    }
    Ok(())
}

/// Where a reading of a page is: its rows come one after the other, and take no room of their own.
#[derive(Debug, Clone)]
pub(super) struct PageCursor {
    table: Table,
    last_height: u32,
    key: u64,
    /// The bytes read so far.
    position: usize,
    /// Among the rows of a script: the height of the one before, and what they left it.
    within: Option<(u32, Holding)>,
}

impl PageCursor {
    /// At the start of a page whose first key is `first_key`, in a file that ends at `last_height`.
    pub(super) fn new(table: Table, first_key: u64, last_height: u32) -> PageCursor {
        PageCursor {
            table,
            last_height,
            key: first_key,
            position: 0,
            within: None,
        }
    }

    /// The next row of `bytes`, the page read since the start; `None` at its end.
    ///
    /// # Errors
    ///
    /// [`PageError`].
    pub(super) fn next_row(&mut self, bytes: &[u8]) -> Result<Option<Row>, PageError> {
        let unread = bytes.get(self.position..).unwrap_or_default();
        if unread.is_empty() {
            return match self.within {
                Some(_) => Err(PageError::CutKey),
                None => Ok(None),
            };
        }
        let mut reader = ByteReader::new(unread);
        let row = match self.table {
            Table::Transactions => self.read_transaction(&mut reader)?,
            Table::Scripts => self.read_script_row(&mut reader)?,
        };
        self.position = bytes.len().saturating_sub(reader.unread_byte_count());
        Ok(Some(row))
    }

    /// The first key is the page's own, so that nothing separates it from the first row; `may_repeat`
    /// says whether another row may have the key of the one before.
    fn read_key(&mut self, reader: &mut ByteReader<'_>, may_repeat: bool) -> Result<(), PageError> {
        let distance = read_leb128(reader)?;
        let is_first = self.position == 0;
        let is_wrong = (is_first && distance != 0) || (!is_first && distance == 0 && !may_repeat);
        if is_wrong {
            return Err(PageError::OutOfRange);
        }
        self.key = self
            .key
            .checked_add(distance)
            .ok_or(PageError::OutOfRange)?;
        Ok(())
    }

    fn read_transaction(&mut self, reader: &mut ByteReader<'_>) -> Result<Row, PageError> {
        self.read_key(reader, true)?;
        let height = self.height_at(read_leb128(reader)?)?;
        let fee_sats = read_leb128(reader)?;
        if fee_sats > MOST_SATS {
            return Err(PageError::OutOfRange);
        }
        Ok(Row {
            key: self.key,
            height,
            received_sats: 0,
            sent_sats: fee_sats,
        })
    }

    fn read_script_row(&mut self, reader: &mut ByteReader<'_>) -> Result<Row, PageError> {
        if self.within.is_none() {
            self.read_key(reader, false)?;
        }
        let head = read_leb128(reader)?;
        let height_code = head >> FLAG_BITS;
        let (height, holding) = match self.within {
            None => (self.height_at(height_code)?, Holding::NOTHING),
            Some((before, holding)) => (self.height_after(before, height_code)?, holding),
        };
        let (received_sats, sent_sats) =
            read_amounts(reader, Happening::from_code(head >> 1), holding)?;
        let row = Row {
            key: self.key,
            height,
            received_sats,
            sent_sats,
        };
        let is_the_last_of_its_key = head & LAST_OF_ITS_KEY == LAST_OF_ITS_KEY;
        self.within = (!is_the_last_of_its_key).then(|| (height, holding.after(&row)));
        Ok(row)
    }

    fn height_at(&self, from_the_end: u64) -> Result<u32, PageError> {
        u32::try_from(from_the_end)
            .ok()
            .and_then(|from_the_end| self.last_height.checked_sub(from_the_end))
            .ok_or(PageError::OutOfRange)
    }

    fn height_after(&self, before: u32, gap: u64) -> Result<u32, PageError> {
        u32::try_from(gap)
            .ok()
            .and_then(|gap| before.checked_add(1)?.checked_add(gap))
            .filter(|height| *height <= self.last_height)
            .ok_or(PageError::OutOfRange)
    }
}

/// What the script received and sent, after a number that said which.
fn read_amounts(
    reader: &mut ByteReader<'_>,
    happening: Happening,
    holding: Holding,
) -> Result<(u64, u64), PageError> {
    let amounts = match happening {
        Happening::Received => (read_amount(reader)?, 0),
        Happening::Sent => (0, read_amount(reader)?),
        Happening::ReceivedAndSent => (read_amount(reader)?, read_amount(reader)?),
        Happening::SentAll => (0, holding.spendable_sats().ok_or(PageError::OutOfRange)?),
    };
    Ok(amounts)
}

fn read_amount(reader: &mut ByteReader<'_>) -> Result<u64, PageError> {
    decompress(read_leb128(reader)?)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "a failure is the test failure")]
mod tests {
    use super::*;

    const LAST_HEIGHT: u32 = 1_000_000;

    fn row(key: u64, height: u32, received_sats: u64, sent_sats: u64) -> Row {
        Row {
            key,
            height,
            received_sats,
            sent_sats,
        }
    }

    fn read(table: Table, first_key: u64, bytes: &[u8]) -> Result<Vec<Row>, PageError> {
        let mut rows = Vec::new();
        read_page(table, first_key, LAST_HEIGHT, bytes, &mut rows)?;
        Ok(rows)
    }

    /// Every happening, at the ends of what a key, a height and an amount may be.
    fn rows_of_scripts() -> Vec<Row> {
        vec![
            row(0, 1, 5_000_000_000, 0),
            row(0, 2, 0, 5_000_000_000),
            row(7, 1, 1, 0),
            row(7, 2, 0, 0),
            row(7, 9, 12_345, 1),
            row(7, 900_000, 0, 12_345),
            row(7, LAST_HEIGHT, 21, 0),
            // It spends more than these rows gave it: what is before is in another page.
            row(8, 5, 0, 600),
            row(8, 6, 600, 0),
            row(8, 7, 0, 600),
            row(u64::MAX, LAST_HEIGHT, MOST_SATS, MOST_SATS),
        ]
    }

    #[test]
    fn passing_what_happened_to_each_script_reads_back() {
        let rows = rows_of_scripts();
        let bytes = write_page(Table::Scripts, LAST_HEIGHT, &rows);
        assert_eq!(read(Table::Scripts, 0, &bytes), Ok(rows));
    }

    #[test]
    fn inverse_the_place_of_each_transaction_reads_back() {
        let rows = vec![
            row(3, LAST_HEIGHT, 0, 0),
            row(4, 1, 0, 141),
            row(5, 1, 0, MOST_SATS),
            // The same identifier twice, as two blocks of 2010 have it.
            row(1 << 41, 91_722, 0, 0),
            row(1 << 41, 91_880, 0, 0),
        ];
        let bytes = write_page(Table::Transactions, LAST_HEIGHT, &rows);
        assert_eq!(read(Table::Transactions, 3, &bytes), Ok(rows));
    }

    #[test]
    fn neutral_a_page_without_a_row_is_empty() {
        assert_eq!(
            write_page(Table::Scripts, LAST_HEIGHT, &[]),
            Vec::<u8>::new()
        );
        assert_eq!(read(Table::Scripts, 9, &[]), Ok(Vec::new()));
    }

    /// An address used once, paid then emptied: its key, its two heights, and one amount.
    #[test]
    fn derived_the_amount_of_a_script_that_spends_all_is_not_written() {
        let paid_only = [row(1 << 33, 900_000, 1_234_567, 0)];
        let emptied = [paid_only[0], row(1 << 33, 900_144, 0, 1_234_567)];
        let one = write_page(Table::Scripts, LAST_HEIGHT, &paid_only);
        let both = write_page(Table::Scripts, LAST_HEIGHT, &emptied);
        assert_eq!(both.len() - one.len(), 2);
        // The zeros at the end of an amount cost nothing.
        assert!(compress(5_000_000_000) < 128);
    }

    #[test]
    fn breaking_every_cut_of_a_page_is_refused_or_ends_between_two_scripts() {
        let rows = rows_of_scripts();
        let bytes = write_page(Table::Scripts, LAST_HEIGHT, &rows);
        for length in 0..bytes.len() {
            let Ok(read_rows) = read(Table::Scripts, 0, bytes.get(..length).unwrap()) else {
                continue;
            };
            assert_eq!(rows.get(..read_rows.len()), Some(read_rows.as_slice()));
            let next = rows.get(read_rows.len()).unwrap();
            assert_ne!(read_rows.last().map(|last| last.key), Some(next.key));
        }
    }

    #[test]
    fn breaking_bytes_that_nobody_wrote_are_refused() {
        let first_with_a_distance = [1, 1, 0];
        let same_script_twice = [0, 1, 0, 0, 1, 0];
        // All it had, when it had nothing.
        let spends_nothing = [0, 0b111];
        let mut above_the_last_height = vec![0];
        write_leb128(
            &mut above_the_last_height,
            u64::from(LAST_HEIGHT + 1) << 3 | 1,
        );
        above_the_last_height.push(0);
        let mut after_the_last_height = vec![0, 0, 0];
        after_the_last_height.extend([LAST_OF_ITS_KEY.try_into().unwrap(), 0]);
        let mut too_much = vec![0, 1];
        write_leb128(&mut too_much, (MOST_SATS + 1) * DECIMAL_BASE);
        let mut past_every_number = vec![0, 1];
        write_leb128(&mut past_every_number, u64::MAX - 6);
        for bytes in [
            &first_with_a_distance[..],
            &same_script_twice,
            &spends_nothing,
            &above_the_last_height,
            &after_the_last_height,
            &too_much,
            &past_every_number,
        ] {
            assert_eq!(
                read(Table::Scripts, 0, bytes),
                Err(PageError::OutOfRange),
                "{bytes:?}"
            );
        }
        let mut large_fee = vec![0, 0];
        write_leb128(&mut large_fee, MOST_SATS + 1);
        assert_eq!(
            read(Table::Transactions, 0, &large_fee),
            Err(PageError::OutOfRange)
        );
        // Past the last key there is.
        assert_eq!(
            read(Table::Transactions, u64::MAX, &[0, 0, 0, 1, 0, 0]),
            Err(PageError::OutOfRange)
        );
        assert_eq!(read(Table::Scripts, 0, &[0, 0, 0]), Err(PageError::CutKey));
    }
}
