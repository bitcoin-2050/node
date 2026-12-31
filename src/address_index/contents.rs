//! All the index holds at a moment: its files, part by part, the buffers on their way to the disk, and
//! the rows of the last blocks.
//!
//! The blocks come as one or two series, the **lanes**: the chain from its first block, and, when the
//! index starts on a node that is already far, the blocks after that point. The two become one when the
//! first reaches the second.

use std::collections::{BTreeMap, HashSet};
use std::path::Path;
use std::sync::Arc;

use bitcoin2050_primitives::BlockHash;
use bitcoin2050_utxo_store::held_files;

use super::IndexError;
use super::buffer::{OpenBuffer, SealedBuffer};
use super::damage::Damage;
use super::rows::{PART_COUNT, Table};
use super::table_file::{FILE_EXTENSION, PARTIAL_EXTENSION, TableFile, TableFileError, Tier};

/// The blocks under the last one whose files are left as they came: a branch may still replace them.
pub(super) const BLOCKS_A_BRANCH_MAY_REPLACE: u32 = 100;
/// The first block with a row: nobody can spend what the genesis block created.
pub(super) const FIRST_HEIGHT: u32 = 1;

/// The files of one part of one table, the oldest blocks first. Two never cover the same block.
pub(super) type PartFiles = Vec<Arc<TableFile>>;

/// A block, by its height and its hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockAt {
    pub height: u32,
    pub block_hash: BlockHash,
}

/// A series of blocks that follow one another.
#[derive(Debug)]
pub(super) struct Lane {
    /// Its first block.
    pub(super) first_height: u32,
    /// Its last one, if it has any.
    pub(super) best: Option<BlockAt>,
    pub(super) open: OpenBuffer,
    /// Its last blocks at the two last times all of it was brought to the disk, the older first.
    flushed: [u32; 2],
}

impl Lane {
    pub(super) fn starting_at(first_height: u32) -> Lane {
        Lane {
            first_height,
            best: None,
            open: OpenBuffer::from_height(first_height),
            flushed: [0; 2],
        }
    }

    pub(super) fn ending_at(first_height: u32, best: BlockAt) -> Lane {
        Lane {
            first_height,
            best: Some(best),
            open: OpenBuffer::from_height(best.height.saturating_add(1)),
            flushed: [0, best.height],
        }
    }

    pub(super) fn next_height(&self) -> u32 {
        self.best
            .map_or(self.first_height, |best| best.height.saturating_add(1))
    }

    /// Notes that every block so far is on the disk.
    pub(super) fn note_flushed(&mut self) {
        let [_older, newer] = self.flushed;
        self.flushed = [newer, self.next_height().saturating_sub(1)];
    }

    /// The last block whose rows stay as they are: a state that stands on it was written since, and no
    /// branch goes that far back.
    fn settled_height(&self) -> u32 {
        let [older, _newer] = self.flushed;
        let last_height = self.next_height().saturating_sub(1);
        older.min(last_height.saturating_sub(BLOCKS_A_BRANCH_MAY_REPLACE))
    }

    fn covers(&self, height: u32) -> bool {
        self.first_height <= height && height < self.next_height()
    }
}

/// See the module.
#[derive(Debug)]
pub(super) struct IndexContents {
    files: BTreeMap<(Table, usize), PartFiles>,
    /// Sorted, and not in a file yet.
    pub(super) being_written: Vec<Arc<SealedBuffer>>,
    /// One, or two whose heights do not meet, the lower first.
    pub(super) lanes: Vec<Lane>,
}

impl IndexContents {
    /// What the files of `directory` hold. Those that a stop left unfinished, and those whose rows are
    /// all in others, are deleted.
    ///
    /// # Errors
    ///
    /// [`IndexError`]: a file that does not read, or files that do not follow one another.
    pub(super) fn open(directory: &Path, secret_tag: u64) -> Result<IndexContents, IndexError> {
        let (whole, damages) = open_files(directory)?;
        match damages.into_iter().next() {
            None => IndexContents::of_files(&whole, secret_tag),
            Some((error, _damage)) => Err(IndexError::File(error)),
        }
    }

    /// As [`IndexContents::open`], without the files that are damaged, which are given beside. Nothing of what follows them is kept.
    pub(super) fn open_what_is_whole(
        directory: &Path,
        secret_tag: u64,
    ) -> Result<(IndexContents, Vec<Damage>), IndexError> {
        let (whole, damages) = open_files(directory)?;
        let mut contents = IndexContents::of_files(&whole, secret_tag)?;
        contents.keep_the_first_series();
        let damages = damages.into_iter().map(|(_error, damage)| damage);
        Ok((contents, damages.collect()))
    }

    /// Forgets the blocks that do not follow the first one of the chain.
    pub(super) fn keep_the_first_series(&mut self) {
        self.lanes.retain(|lane| lane.first_height == FIRST_HEIGHT);
    }

    fn of_files(found: &[Arc<TableFile>], secret_tag: u64) -> Result<IndexContents, IndexError> {
        let mut contents = IndexContents {
            files: BTreeMap::new(),
            being_written: Vec::new(),
            lanes: Vec::new(),
        };
        for file in found {
            if file.contents().secret_tag != secret_tag {
                return Err(IndexError::AnotherSecret {
                    path: file.path().to_path_buf(),
                });
            }
        }
        for table in Table::BOTH {
            for part in 0..PART_COUNT {
                let kept = files_of_part(found, table, part)?;
                contents.files.insert((table, part), kept);
            }
        }
        for file in found {
            if !contents.is_used(file) {
                file.delete_after_its_last_reader();
            }
        }
        contents.lanes = contents.lanes_of_files();
        Ok(contents)
    }

    /// The files of `part` of `table`.
    pub(super) fn files_of(&self, table: Table, part: usize) -> &[Arc<TableFile>] {
        self.files.get(&(table, part)).map_or(&[], Vec::as_slice)
    }

    /// Every file, once.
    pub(super) fn every_file(&self) -> Vec<Arc<TableFile>> {
        let mut every_file: PartFiles = Vec::new();
        let mut known = HashSet::new();
        for file in self.files.values().flatten() {
            if known.insert(Arc::as_ptr(file)) {
                every_file.push(Arc::clone(file));
            }
        }
        every_file
    }

    /// Adds `file` to each part it holds.
    pub(super) fn add(&mut self, file: &Arc<TableFile>) {
        let contents = *file.contents();
        for part in 0..PART_COUNT {
            if !contents.holds_part(part) {
                continue;
            }
            let files = self.files.entry((contents.table, part)).or_default();
            files.push(Arc::clone(file));
            files.sort_by_key(|known| known.contents().coverage.first_height);
        }
    }

    /// Takes `file` out of `part`, its rows being in another file; deleted once no part holds it and no
    /// search reads it.
    pub(super) fn remove(&mut self, file: &Arc<TableFile>, part: usize) {
        let table = file.contents().table;
        if let Some(files) = self.files.get_mut(&(table, part)) {
            files.retain(|known| !Arc::ptr_eq(known, file));
        }
        if !self.is_used(file) {
            file.delete_after_its_last_reader();
        }
    }

    /// Puts `shorter`, if any, in the place of `file` in each part that reads it, and deletes that one at
    /// once: its last rows are those of a branch left, and must not be there with those of the new one,
    /// even after a cut.
    ///
    /// # Errors
    ///
    /// [`TableFileError::Disk`]: the disk refused.
    pub(super) fn shorten(
        &mut self,
        file: &Arc<TableFile>,
        shorter: Option<&Arc<TableFile>>,
    ) -> Result<(), TableFileError> {
        for files in self.files.values_mut() {
            let Some(position) = files.iter().position(|known| Arc::ptr_eq(known, file)) else {
                continue;
            };
            match (files.get_mut(position), shorter) {
                (Some(place), Some(shorter)) => *place = Arc::clone(shorter),
                (Some(_) | None, _) => {
                    files.remove(position);
                }
            }
        }
        file.delete_now()
    }

    /// Deletes the damaged file at `path`, whether it is among those read or was left out at the start.
    ///
    /// # Errors
    ///
    /// [`IndexError::Directory`]: the disk refused.
    pub(super) fn delete_damaged(&mut self, path: &Path) -> Result<(), IndexError> {
        for files in self.files.values_mut() {
            files.retain(|known| known.path() != path);
        }
        match held_files::remove_file(path) {
            Err(source) if source.kind() != std::io::ErrorKind::NotFound => {
                Err(IndexError::Directory {
                    path: path.to_path_buf(),
                    source,
                })
            }
            Ok(()) | Err(_) => Ok(()),
        }
    }

    fn is_used(&self, file: &Arc<TableFile>) -> bool {
        self.files
            .values()
            .flatten()
            .any(|known| Arc::ptr_eq(known, file))
    }

    /// The lane that covers `height`, or whose next block it is.
    pub(super) fn lane_for(&mut self, height: u32) -> Option<&mut Lane> {
        self.lanes.iter_mut().rev().find(|lane| {
            let is_next = lane.next_height() == height;
            lane.covers(height) || is_next
        })
    }

    /// The last block of the lane that starts with the first block of the chain.
    pub(super) fn whole_up_to(&self) -> Option<BlockAt> {
        let first = self.lanes.first()?;
        first
            .best
            .filter(|_best| first.first_height == FIRST_HEIGHT)
    }

    /// Whether it has a block at `height`.
    pub(super) fn covers(&self, height: u32) -> bool {
        self.lanes.iter().any(|lane| lane.covers(height))
    }

    /// The first block it does not have.
    pub(super) fn first_missing(&self) -> u32 {
        let first = self
            .lanes
            .first()
            .filter(|lane| lane.first_height == FIRST_HEIGHT);
        first.map_or(FIRST_HEIGHT, Lane::next_height)
    }

    /// Whether `height` is before the last lane, and neither in one nor next to it.
    pub(super) fn is_under_a_lane(&self, height: u32) -> bool {
        let is_reached = self
            .lanes
            .iter()
            .any(|lane| lane.covers(height) || lane.next_height() == height);
        self.is_before_the_last_lane(height) && !is_reached
    }

    /// Whether `height` is before the last lane.
    pub(super) fn is_before_the_last_lane(&self, height: u32) -> bool {
        let last = self.lanes.last();
        last.is_some_and(|lane| height < lane.first_height)
    }

    /// Has room for a block at `height` to come, in a new lane if none reaches it.
    pub(super) fn begin_at(&mut self, height: u32) {
        if self.lane_for(height).is_none() {
            self.lanes.push(Lane::starting_at(height));
        }
        if self.first_missing() == FIRST_HEIGHT && self.lane_for(FIRST_HEIGHT).is_none() {
            self.lanes.push(Lane::starting_at(FIRST_HEIGHT));
        }
        self.lanes.sort_by_key(|lane| lane.first_height);
    }

    /// Makes one lane of two that have met.
    pub(super) fn join_lanes(&mut self) {
        let [first, second] = self.lanes.as_slice() else {
            return;
        };
        let have_met = first.next_height() == second.first_height && first.open.is_empty();
        if !have_met {
            return;
        }
        let first_height = first.first_height;
        self.lanes.remove(0);
        if let Some(joined) = self.lanes.first_mut() {
            joined.first_height = first_height;
        }
    }

    /// Whether the rows of `file` stay as they are.
    pub(super) fn is_settled(&self, file: &TableFile) -> bool {
        let last_height = file.contents().coverage.last_height;
        let lane = self.lanes.iter().find(|lane| lane.covers(last_height));
        lane.is_some_and(|lane| last_height <= lane.settled_height())
    }

    /// The hash of the block at `height`, when the index still has it.
    pub(super) fn hash_at(&self, height: u32) -> Option<BlockHash> {
        for lane in &self.lanes {
            let is_its_best = lane.best.filter(|best| best.height == height);
            let known = is_its_best.map(|best| best.block_hash);
            if let Some(block_hash) = known.or_else(|| lane.open.hash_at(height)) {
                return Some(block_hash);
            }
        }
        for sealed in &self.being_written {
            if let Some(block_hash) = sealed.hash_at(height) {
                return Some(block_hash);
            }
        }
        let files = self.files_of(Table::Scripts, 0);
        files.iter().find_map(|file| file.hash_at(height))
    }

    /// The memory it takes.
    pub(super) fn heap_bytes(&self) -> usize {
        let open_bytes = self.lanes.iter().map(|lane| lane.open.heap_bytes());
        let sealed_bytes = self.being_written.iter().map(|sealed| sealed.heap_bytes());
        let every_file = self.every_file();
        let file_bytes = every_file.iter().map(|file| file.heap_bytes());
        open_bytes.chain(sealed_bytes).chain(file_bytes).sum()
    }

    /// The bytes of its files.
    pub(super) fn disk_bytes(&self) -> u64 {
        let of_each = Table::BOTH.map(|table| self.disk_bytes_of(table));
        of_each.iter().sum()
    }

    /// The bytes of the files of `table`.
    pub(super) fn disk_bytes_of(&self, table: Table) -> u64 {
        let every_file = self.every_file();
        let of_the_table = every_file
            .iter()
            .filter(|file| file.contents().table == table);
        of_the_table.map(|file| file.file_bytes()).sum()
    }

    /// The lanes that the files make: each ends where the part or the table furthest behind ends, a stop
    /// between two files having left the others ahead.
    fn lanes_of_files(&self) -> Vec<Lane> {
        let mut lanes: Vec<Lane> = Vec::new();
        for (part_number, files) in self.files.values().enumerate() {
            let segments = segments_of(files);
            if part_number == 0 {
                lanes = segments
                    .into_iter()
                    .map(|(first_height, best)| Lane::ending_at(first_height, best))
                    .collect();
                continue;
            }
            lanes.retain_mut(|lane| {
                let same = segments
                    .iter()
                    .find(|(first_height, _best)| *first_height == lane.first_height);
                let Some((_first_height, best)) = same else {
                    return false;
                };
                if lane.best.is_none_or(|own| own.height > best.height) {
                    *lane = Lane::ending_at(lane.first_height, *best);
                }
                true
            });
        }
        lanes
    }
}

/// The series of blocks that `files` cover: the first height of each, and its last block.
fn segments_of(files: &[Arc<TableFile>]) -> Vec<(u32, BlockAt)> {
    let mut segments: Vec<(u32, BlockAt)> = Vec::new();
    for file in files {
        let coverage = file.contents().coverage;
        let end = BlockAt {
            height: coverage.last_height,
            block_hash: coverage.last_block,
        };
        match segments.last_mut() {
            Some((_first_height, best))
                if best.height.saturating_add(1) == coverage.first_height =>
            {
                *best = end;
            }
            Some(_) | None => segments.push((coverage.first_height, end)),
        }
    }
    segments
}

/// The files of `directory` that are whole, and what is wrong with each of the others.
type OpenedFiles = (Vec<Arc<TableFile>>, Vec<(TableFileError, Damage)>);

/// Opens every file of `directory`.
fn open_files(directory: &Path) -> Result<OpenedFiles, IndexError> {
    let refused = |source| IndexError::Directory {
        path: directory.to_path_buf(),
        source,
    };
    let mut files = Vec::new();
    let mut damages = Vec::new();
    for entry in std::fs::read_dir(directory).map_err(refused)? {
        let path = entry.map_err(refused)?.path();
        let extension = path.extension().and_then(|extension| extension.to_str());
        match extension {
            Some(PARTIAL_EXTENSION) => {
                held_files::remove_file(&path).map_err(refused)?;
            }
            Some(FILE_EXTENSION) => match TableFile::opened_at(&path) {
                Ok(file) => files.push(Arc::new(file)),
                Err(error) => match Damage::told_by(&error) {
                    Some(damage) => damages.push((error, damage)),
                    None => return Err(IndexError::File(error)),
                },
            },
            Some(_) | None => {}
        }
    }
    Ok((files, damages))
}

/// The files that hold `part` of `table`, without those whose blocks are all in a larger one.
fn files_of_part(
    found: &[Arc<TableFile>],
    table: Table,
    part: usize,
) -> Result<PartFiles, IndexError> {
    let mut candidates: PartFiles = found
        .iter()
        .filter(|file| file.contents().table == table && file.contents().holds_part(part))
        .cloned()
        .collect();
    // The widest first among those that start together, and the most gathered among the same blocks.
    candidates.sort_by_key(|file| {
        let contents = file.contents();
        let last_height = std::cmp::Reverse(contents.coverage.last_height);
        let tier: std::cmp::Reverse<Tier> = std::cmp::Reverse(contents.tier);
        (contents.coverage.first_height, last_height, tier)
    });
    let mut kept: PartFiles = Vec::new();
    for file in candidates {
        let Some(last) = kept.last() else {
            kept.push(file);
            continue;
        };
        let (last_coverage, coverage) = (last.contents().coverage, file.contents().coverage);
        if last_coverage.contains(&coverage) {
            continue;
        }
        if coverage.first_height <= last_coverage.last_height {
            return Err(IndexError::OverlappingFiles {
                first: last.path().to_path_buf(),
                second: file.path().to_path_buf(),
            });
        }
        kept.push(file);
    }
    Ok(kept)
}
