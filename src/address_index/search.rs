//! What the index answers: the block of a transaction, and what a script received and spent, all of it
//! or a page at a time.

use std::ops::ControlFlow;
use std::sync::Arc;

use bitcoin2050_primitives::Txid;

use super::AddressIndex;
use super::contents::IndexContents;
use super::rows::{Row, Table};
use super::table_file::{TableFile, TableFileError, TableReader};

/// A block where a transaction may be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransactionPlace {
    pub height: u32,
    /// What it left to the miner: nothing for the first transaction of a block.
    pub fee_sats: u64,
}

/// What a script received and spent in one block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Movement {
    pub height: u32,
    pub received_sats: u64,
    pub sent_sats: u64,
}

impl Movement {
    fn of_row(row: &Row) -> Movement {
        Movement {
            height: row.height,
            received_sats: row.received_sats,
            sent_sats: row.sent_sats,
        }
    }
}

/// What a script received and spent in all.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ScriptTotals {
    pub received_sats: u64,
    pub sent_sats: u64,
    /// The blocks where it received or spent.
    pub block_count: u64,
    /// The first and the last of them; none for a script never seen.
    pub heights: Option<(u32, u32)>,
}

impl ScriptTotals {
    /// Adds `row`, older than those before.
    fn add(&mut self, row: &Row) {
        self.received_sats = self.received_sats.saturating_add(row.received_sats);
        self.sent_sats = self.sent_sats.saturating_add(row.sent_sats);
        self.block_count = self.block_count.saturating_add(1);
        let last = self.heights.map_or(row.height, |(_first, last)| last);
        self.heights = Some((row.height, last));
    }

    /// What it holds.
    #[must_use]
    pub fn balance_sats(&self) -> u64 {
        self.received_sats.saturating_sub(self.sent_sats)
    }
}

/// Where rows are, whose blocks no other source has.
enum Source {
    /// Those of the blocks in memory.
    Memory {
        first_height: u32,
        rows: Vec<Row>,
    },
    File(Arc<TableFile>),
}

impl Source {
    fn first_height(&self) -> u32 {
        match self {
            Source::Memory { first_height, .. } => *first_height,
            Source::File(file) => file.contents().coverage.first_height,
        }
    }
}

/// The rows wanted: those of a key under a height.
#[derive(Debug, Clone, Copy)]
struct Wanted {
    table: Table,
    key: u64,
    before_height: u32,
}

impl Wanted {
    fn takes(&self, row: &Row) -> bool {
        row.key == self.key && row.height < self.before_height
    }
}

/// How many times a search starts again when a file it was about to read is gone: only a branch that
/// takes the place of another deletes one at once.
const MOST_SEARCHES: u32 = 3;

/// Runs `search`, and again if the chain left a branch meanwhile.
fn search_again_after_a_branch<Answer>(
    search: impl Fn() -> Result<Answer, TableFileError>,
) -> Result<Answer, TableFileError> {
    for _ in 1..MOST_SEARCHES {
        match search() {
            Err(TableFileError::Disk { source, .. })
                if source.kind() == std::io::ErrorKind::NotFound => {}
            outcome => return outcome,
        }
    }
    search()
}

impl AddressIndex {
    /// The blocks where `txid` may be, the last one first, with its fee if it is there: whoever reads the
    /// block looks whether it is.
    ///
    /// # Errors
    ///
    /// [`TableFileError`].
    pub fn places_of_transaction(
        &self,
        txid: &Txid,
    ) -> Result<Vec<TransactionPlace>, TableFileError> {
        let wanted = Wanted {
            table: Table::Transactions,
            key: self.keys.transaction_key(txid),
            before_height: u32::MAX,
        };
        self.searching(|| {
            let mut places = Vec::new();
            self.for_each_newest_first(wanted, &mut |row| {
                places.push(TransactionPlace {
                    height: row.height,
                    fee_sats: row.sent_sats,
                });
                ControlFlow::Continue(())
            })?;
            Ok(places)
        })
    }

    /// The last blocks under `before_height` where `script` received or spent, `count` of them at most,
    /// the last one first. However many it has, only those asked for are read.
    ///
    /// # Errors
    ///
    /// [`TableFileError`].
    pub fn movements(
        &self,
        script: &[u8],
        before_height: u32,
        count: usize,
    ) -> Result<Vec<Movement>, TableFileError> {
        let wanted = Wanted {
            table: Table::Scripts,
            key: self.keys.script_key(script),
            before_height,
        };
        if count == 0 {
            return Ok(Vec::new());
        }
        self.searching(|| {
            let mut movements = Vec::new();
            self.for_each_newest_first(wanted, &mut |row| {
                movements.push(Movement::of_row(row));
                if movements.len() >= count {
                    return ControlFlow::Break(());
                }
                ControlFlow::Continue(())
            })?;
            Ok(movements)
        })
    }

    /// What `script` did at `height`, if anything.
    ///
    /// # Errors
    ///
    /// [`TableFileError`].
    pub fn movement_at(
        &self,
        script: &[u8],
        height: u32,
    ) -> Result<Option<Movement>, TableFileError> {
        let last_up_to = self.movements(script, height.saturating_add(1), 1)?;
        Ok(last_up_to
            .into_iter()
            .find(|movement| movement.height == height))
    }

    /// What `script` received and spent in all under `before_height`. Its rows are added as they are read, a
    /// page at a time.
    ///
    /// # Errors
    ///
    /// [`TableFileError`].
    pub fn totals(
        &self,
        script: &[u8],
        before_height: u32,
    ) -> Result<ScriptTotals, TableFileError> {
        let wanted = Wanted {
            table: Table::Scripts,
            key: self.keys.script_key(script),
            before_height,
        };
        self.searching(|| {
            let mut totals = ScriptTotals::default();
            self.for_each_newest_first(wanted, &mut |row| {
                totals.add(row);
                ControlFlow::Continue(())
            })?;
            Ok(totals)
        })
    }

    /// What `search` finds. A damaged file that it meets is noted, to be made again.
    fn searching<Answer>(
        &self,
        search: impl Fn() -> Result<Answer, TableFileError>,
    ) -> Result<Answer, TableFileError> {
        search_again_after_a_branch(search).inspect_err(|error| self.note_damage(error))
    }

    /// Gives `take` the rows `wanted`, the last block first, until it breaks. The files are read once the
    /// index is let go: the blocks that connect meanwhile do not wait.
    fn for_each_newest_first(
        &self,
        wanted: Wanted,
        take: &mut dyn FnMut(&Row) -> ControlFlow<()>,
    ) -> Result<(), TableFileError> {
        let sources = sources_newest_first(&self.read_contents(), wanted);
        for source in sources {
            let end = match source {
                Source::Memory { rows, .. } => take_backwards(&rows, wanted, take),
                Source::File(file) => take_from_file(&file, wanted, take)?,
            };
            if end.is_break() {
                break;
            }
        }
        Ok(())
    }
}

fn sources_newest_first(contents: &IndexContents, wanted: Wanted) -> Vec<Source> {
    let mut sources = Vec::new();
    for lane in &contents.lanes {
        sources.push(Source::Memory {
            first_height: lane.open.first_height(),
            rows: lane.open.rows_of(wanted.table, wanted.key),
        });
    }
    for sealed in &contents.being_written {
        sources.push(Source::Memory {
            first_height: sealed.coverage.first_height,
            rows: sealed.rows_of(wanted.table, wanted.key),
        });
    }
    let part = wanted.table.part_of(wanted.key);
    let files = contents.files_of(wanted.table, part);
    sources.extend(files.iter().cloned().map(Source::File));
    sources.retain(|source| source.first_height() < wanted.before_height);
    sources.sort_by_key(|source| std::cmp::Reverse(source.first_height()));
    sources
}

fn take_backwards(
    rows: &[Row],
    wanted: Wanted,
    take: &mut dyn FnMut(&Row) -> ControlFlow<()>,
) -> ControlFlow<()> {
    for row in rows.iter().rev() {
        if wanted.takes(row) {
            take(row)?;
        }
    }
    ControlFlow::Continue(())
}

fn take_from_file(
    file: &TableFile,
    wanted: Wanted,
    take: &mut dyn FnMut(&Row) -> ControlFlow<()>,
) -> Result<ControlFlow<()>, TableFileError> {
    let mut reader = TableReader::open(file)?;
    let (first_page, end_page) = reader.pages_of(wanted.key)?;
    let mut page = last_page_under(&mut reader, first_page, end_page, wanted)?;
    let mut rows = Vec::new();
    while page > first_page {
        page = page.saturating_sub(1);
        rows.clear();
        reader.read_page(page, &mut rows)?;
        if take_backwards(&rows, wanted, take).is_break() {
            return Ok(ControlFlow::Break(()));
        }
    }
    Ok(ControlFlow::Continue(()))
}

/// The page after the last one that holds a row wanted, looked for by halves: a script seen in a million
/// blocks fills thousands of pages.
fn last_page_under(
    reader: &mut TableReader<'_>,
    first_page: u64,
    end_page: u64,
    wanted: Wanted,
) -> Result<u64, TableFileError> {
    // The rows of the key start in the first page, or with the second one; each page after starts with
    // one of them.
    let mut low = first_page.saturating_add(1).min(end_page);
    let mut high = end_page;
    let mut rows = Vec::new();
    while low < high {
        let middle = low.midpoint(high);
        rows.clear();
        reader.read_page(middle, &mut rows)?;
        let starts_under = rows.first().is_some_and(|row| wanted.takes(row));
        if starts_under {
            low = middle.saturating_add(1);
        } else {
            high = middle;
        }
    }
    Ok(low)
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::arithmetic_side_effects,
    reason = "a failure is the test failure"
)]
mod tests {
    use bitcoin2050_primitives::{BlockHash, Hash256};

    use super::*;
    use crate::address_index::rows::Coverage;
    use crate::address_index::table_file::{Contents, TableWriter, Tier};
    use crate::disk_writes::WritePurpose;

    /// A script that received in every other block of a long chain, between two others.
    const BUSY_KEY: u64 = 50;
    const LAST_HEIGHT: u32 = 100_000;

    fn busy_row(height: u32) -> Row {
        Row {
            key: BUSY_KEY,
            height,
            received_sats: u64::from(height) * 7,
            sent_sats: 0,
        }
    }

    fn other_row(key: u64) -> Row {
        Row {
            key,
            ..busy_row(LAST_HEIGHT)
        }
    }

    fn busy_file(name: &str) -> TableFile {
        let coverage = Coverage {
            first_height: 1,
            last_height: LAST_HEIGHT,
            last_block: BlockHash::from_hash(Hash256::ZERO),
        };
        let contents = Contents {
            table: Table::Scripts,
            part: None,
            tier: Tier::Fresh,
            coverage,
            secret_tag: 0,
        };
        let directory = crate::test_folders::own_folder().join(format!(
            "bitcoin2050-address-search-{name}-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let purpose = WritePurpose::AddressIndex;
        let mut writer = TableWriter::create(&directory, contents, purpose).unwrap();
        for key in 0..BUSY_KEY {
            writer.push(other_row(key)).unwrap();
        }
        for height in (2..=LAST_HEIGHT).step_by(2) {
            writer.push(busy_row(height)).unwrap();
        }
        writer.push(other_row(BUSY_KEY + 1)).unwrap();
        writer.finish(Vec::new()).unwrap()
    }

    /// The last rows under `before_height`, `count` of them at most.
    fn rows_under(file: &TableFile, key: u64, before_height: u32, count: usize) -> Vec<Row> {
        let wanted = Wanted {
            table: Table::Scripts,
            key,
            before_height,
        };
        let mut found = Vec::new();
        let mut take = |row: &Row| {
            found.push(*row);
            if found.len() >= count {
                return ControlFlow::Break(());
            }
            ControlFlow::Continue(())
        };
        let _end = take_from_file(file, wanted, &mut take).unwrap();
        found
    }

    /// Asked under any height, a page of the history starts with the block just under it, though the rows
    /// of the script fill many pages of the file.
    #[test]
    fn passing_a_page_of_a_busy_script_starts_where_it_is_asked() {
        let file = busy_file("asked");
        for before_height in (1..=LAST_HEIGHT + 2).step_by(997) {
            let last_under = (before_height - 1) / 2 * 2;
            let expected = (0..5).map_while(|older| last_under.checked_sub(2 * older));
            let expected: Vec<Row> = expected
                .filter(|height| *height > 0)
                .map(busy_row)
                .collect();
            let found = rows_under(&file, BUSY_KEY, before_height, 5);
            assert_eq!(found, expected, "under {before_height}");
        }
        file.delete_after_its_last_reader();
    }

    #[test]
    fn neutral_the_neighbours_of_a_busy_script_have_their_own_rows_only() {
        let file = busy_file("neighbours");
        for key in [0, BUSY_KEY - 1, BUSY_KEY + 1] {
            assert_eq!(rows_under(&file, key, u32::MAX, 9), [other_row(key)]);
            assert_eq!(rows_under(&file, key, LAST_HEIGHT, 9), []);
        }
        assert_eq!(rows_under(&file, BUSY_KEY + 2, u32::MAX, 9), []);
        file.delete_after_its_last_reader();
    }

    /// However many rows a script has, a page of its history reads a handful of pages of the file.
    #[test]
    fn derived_a_page_of_a_history_reads_few_pages_of_the_file() {
        let file = busy_file("few");
        let mut reader = TableReader::open(&file).unwrap();
        let (first_page, end_page) = reader.pages_of(BUSY_KEY).unwrap();
        assert!(end_page - first_page > 20, "{first_page} to {end_page}");
        let wanted = Wanted {
            table: Table::Scripts,
            key: BUSY_KEY,
            before_height: LAST_HEIGHT / 2,
        };
        let page_after = last_page_under(&mut reader, first_page, end_page, wanted).unwrap();
        let mut rows = Vec::new();
        reader.read_page(page_after - 1, &mut rows).unwrap();
        assert!(rows.first().is_some_and(|row| wanted.takes(row)));
        rows.clear();
        reader.read_page(page_after, &mut rows).unwrap();
        assert!(rows.first().is_some_and(|row| !wanted.takes(row)));
        file.delete_after_its_last_reader();
    }
}
