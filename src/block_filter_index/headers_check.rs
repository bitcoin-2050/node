//! Whether each filter header of the index comes from the one of the block before it.
//!
//! A former version could compute one over a block of another branch, when the chain turned under the index. Every header after it is then false too, since
//! each one is made from the last. Nothing in the file tells: its records are as they were written. So the records of an earlier version are kept apart when
//! the index opens, and enter it one by one, from the first block up, each header computed again from the hash of its filter. No block is read for it: a node
//! that prunes no longer has them. The file stays as it is.
//!
//! Once every header is right, a mark beside the file has the last one: it is made from all those before it, and none of them is looked at again. What comes
//! after it is, at each start: an earlier version that is put back for a while writes there too.

use std::mem::take;

use bitcoin2050_primitives::{BlockHash, Hash256};
use bitcoin2050_utxo_store::held_files;

use super::{
    BlockFilterIndex, GENESIS_PREVIOUS_HEADER, HASH_BYTES, INDEX_DIRECTORY, IndexError,
    RecordPlace, hash_of, length_of, record_of,
};
use crate::block_filter::header_after;
use crate::clock::Instant;
use crate::logging::LogCategory;
use crate::services::chain_view::{ChainEntry, ChainPlace, PublishedChain};
use crate::system_files::{PositionedBytes, replace_file};

/// The file of the mark, beside that of the index: the last header found right on its first line, then what it is.
pub(super) const CHECKED_FILE_NAME: &str = "headers-checked";
const WHAT_THE_MARK_IS: &str = "This filter header, and each one before it in filters.dat, was found to come from the one of the block before it.";

/// The records whose header was not checked yet, and what was seen of the others.
#[derive(Debug, Default)]
pub(super) struct HeadersToCheck {
    next_step: CheckStep,
    /// By height.
    records: Vec<(BlockHash, RecordPlace)>,
    false_count: usize,
    lowest_false_height: Option<u32>,
}

/// The branches that the chain left are known later than the chain, once the node follows its peers: the records of their blocks wait for them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum CheckStep {
    BlocksOfTheChain,
    BlocksOfTheBranches,
    #[default]
    Done,
}

impl HeadersToCheck {
    fn of_records(mut records: Vec<(BlockHash, RecordPlace)>) -> HeadersToCheck {
        records.sort_unstable_by_key(|(_, place)| place.height);
        HeadersToCheck {
            next_step: CheckStep::BlocksOfTheChain,
            records,
            ..HeadersToCheck::default()
        }
    }

    fn note_false(&mut self, height: u32) {
        self.false_count = self.false_count.saturating_add(1);
        self.lowest_false_height.get_or_insert(height);
    }
}

impl BlockFilterIndex {
    /// Takes the records after the marked one out of the index, all of them without a mark, for [`BlockFilterIndex::check_headers`] to let them in.
    pub(super) fn keep_apart_what_was_not_checked(&self) {
        let marked_header = self.read_mark();
        let mut contents = self.lock_contents();
        let marked = contents
            .by_hash
            .values()
            .find(|place| Some(place.header) == marked_header);
        let checked_bytes = marked.map_or(0, RecordPlace::end_offset);
        let not_checked = contents
            .by_hash
            .extract_if(|_, place| place.end_offset() > checked_bytes);
        let records = not_checked.collect();
        contents.to_check = HeadersToCheck::of_records(records);
    }

    /// `None` without a mark, or when it does not read: every header is looked at then.
    fn read_mark(&self) -> Option<Hash256> {
        let text = held_files::read_to_string(&self.checked_file).ok()?;
        text.lines().next()?.parse().ok()
    }

    /// Lets into the index the records of an earlier version, each header computed again. Whoever asks for one of them meanwhile is told that the index does
    /// not have it yet.
    ///
    /// # Errors
    ///
    /// [`IndexError`]: the file of the index cannot be read or written, or the one that marks it cannot be written.
    pub(super) fn check_headers(&self, chain: &PublishedChain) -> Result<(), IndexError> {
        let mut to_check = take(&mut self.lock_contents().to_check);
        match to_check.next_step {
            CheckStep::Done => return Ok(()),
            CheckStep::BlocksOfTheChain => {
                let started = Instant::now();
                let record_count = to_check.records.len();
                self.let_in(chain, &mut to_check)?;
                tell(&to_check, record_count, chain, started);
                to_check.next_step = CheckStep::BlocksOfTheBranches;
            }
            CheckStep::BlocksOfTheBranches => {}
        }
        if chain.are_branches_known() {
            self.let_in(chain, &mut to_check)?;
            self.mark_when_all_is_right(&to_check)?;
            to_check = HeadersToCheck::default();
        }
        self.lock_contents().to_check = to_check;
        Ok(())
    }

    /// Lets in the records of `to_check` whose header can be computed. The others stay there: their block is unknown, or comes after one that the index does
    /// not have.
    fn let_in(
        &self,
        chain: &PublishedChain,
        to_check: &mut HeadersToCheck,
    ) -> Result<(), IndexError> {
        let mut is_a_block_out_of_reach = false;
        let mut left_aside = Vec::new();
        for (block_hash, place) in take(&mut to_check.records) {
            let Some(entry) = chain.entry_of(&block_hash) else {
                left_aside.push((block_hash, place));
                continue;
            };
            let mut last_header = self.header_under(&entry);
            if last_header.is_none()
                && entry.place == ChainPlace::Active
                && !is_a_block_out_of_reach
            {
                self.index_the_blocks_under(chain, &entry)?;
                last_header = self.header_under(&entry);
                is_a_block_out_of_reach = last_header.is_none();
            }
            let Some(last_header) = last_header else {
                left_aside.push((block_hash, place));
                continue;
            };
            let header = header_after(&self.filter_hash_written_at(&place)?, &last_header);
            if header != place.header {
                to_check.note_false(place.height);
            }
            let right = RecordPlace { header, ..place };
            self.lock_contents().by_hash.insert(block_hash, right);
        }
        to_check.records = left_aside;
        Ok(())
    }

    /// The header that the one of `entry` is computed from; `None` when the index does not have the block before.
    fn header_under(&self, entry: &ChainEntry) -> Option<Hash256> {
        if entry.height == 0 {
            return Some(GENESIS_PREVIOUS_HEADER);
        }
        self.header_of(&entry.header.previous_block_hash)
    }

    /// Indexes the blocks that the index does not have under `entry`, as far as they are read: an earlier version could leave some out.
    fn index_the_blocks_under(
        &self,
        chain: &PublishedChain,
        entry: &ChainEntry,
    ) -> Result<(), IndexError> {
        let mut missing = Vec::new();
        let mut current = *entry;
        while self.header_under(&current).is_none() {
            let Some(parent) = chain.entry_of(&current.header.previous_block_hash) else {
                return Ok(());
            };
            missing.push(parent);
            current = parent;
        }
        for block in missing.iter().rev() {
            let Some(last_header) = self.header_under(block) else {
                return Ok(());
            };
            // The pass that follows stops there too, and says why.
            let Ok(record) = record_of(chain, block, &last_header) else {
                return Ok(());
            };
            self.append(&record)?;
        }
        Ok(())
    }

    /// The hash written before the filter at `place`: the checksum of its record vouches for it since the opening.
    fn filter_hash_written_at(&self, place: &RecordPlace) -> Result<Hash256, IndexError> {
        let mut bytes = [0_u8; HASH_BYTES];
        let file = self.lock_file();
        file.read_exact_at(&mut bytes, place.hash_offset())
            .map_err(IndexError::Disk)?;
        Ok(hash_of(&bytes))
    }

    fn mark_when_all_is_right(&self, checked: &HeadersToCheck) -> Result<(), IndexError> {
        // A block left aside and indexed again since has a right record, after the other one.
        let is_every_block_in = checked
            .records
            .iter()
            .all(|(block_hash, _)| self.contains(block_hash));
        if checked.false_count > 0 || !is_every_block_in {
            return Ok(());
        }
        // The mark is never ahead of what is on the disk.
        self.sync_file()?;
        let last_header = {
            let contents = self.lock_contents();
            let last = contents
                .by_hash
                .values()
                .max_by_key(|place| place.end_offset());
            last.map(|place| place.header)
        };
        let Some(last_header) = last_header.filter(|header| self.read_mark() != Some(*header))
        else {
            return Ok(());
        };
        let mark = format!("{last_header}\n{WHAT_THE_MARK_IS}\n");
        replace_file(&self.checked_file, mark.as_bytes()).map_err(IndexError::Disk)
    }
}

/// Tells the log what was found in `record_count` records. A node that keeps every block can make the index again, and be done with it.
fn tell(checked: &HeadersToCheck, record_count: usize, chain: &PublishedChain, started: Instant) {
    let elapsed_seconds = started.elapsed().as_secs_f64();
    let Some(height) = checked.lowest_false_height else {
        crate::log_debug!(
            LogCategory::Bench,
            "block filter index: {record_count} filter headers looked at in {elapsed_seconds:.1} s"
        );
        return;
    };
    let way_out = match chain.prune_mode() {
        Some(_) => String::new(),
        None => format!(
            ". To have it done once and for all, stop the node, delete {INDEX_DIRECTORY} in the data directory and start again: the index is made again from the blocks"
        ),
    };
    crate::log_warning!(
        "block filter index: an earlier version of the node computed {} filter headers over another branch, from block {height} on. They are computed again at each start, in {elapsed_seconds:.1} s this time{way_out}",
        checked.false_count
    );
}

impl RecordPlace {
    /// Where the hash of the filter is written, after the header.
    pub(super) fn hash_offset(&self) -> u64 {
        let bytes_before_the_filter = HASH_BYTES.saturating_add(self.bytes_after_the_hash());
        self.filter_offset
            .saturating_sub(length_of(bytes_before_the_filter))
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::AtomicBool;

    use super::super::{INDEX_FILE_NAME, IndexRecord, catch_up};
    use super::*;
    use crate::services::chain_view::PruneMode;
    use crate::test_branches::{Branch, ForkedChain};

    fn directory_of(forked: &ForkedChain) -> PathBuf {
        forked.directory().join("filters")
    }

    /// The index as a node opens it.
    fn open_unchecked(forked: &ForkedChain) -> BlockFilterIndex {
        let index = BlockFilterIndex::open(&directory_of(forked)).unwrap();
        index.keep_apart_what_was_not_checked();
        index
    }

    fn is_marked(forked: &ForkedChain) -> bool {
        directory_of(forked).join(CHECKED_FILE_NAME).exists()
    }

    fn index_every_block(index: &BlockFilterIndex, chain: &PublishedChain) -> Option<u32> {
        let tip = chain.tip().unwrap();
        let never_stopped = AtomicBool::new(false);
        let reached = catch_up(index, chain, &tip, None, &never_stopped).unwrap();
        reached.not_held
    }

    fn append_over(
        index: &BlockFilterIndex,
        chain: &PublishedChain,
        block: &ChainEntry,
        last: &ChainEntry,
    ) {
        let last_header = index.header_of(&last.block_hash).unwrap();
        let record: IndexRecord = record_of(chain, block, &last_header).unwrap();
        index.append(&record).unwrap();
    }

    fn assert_headers_are_right(index: &BlockFilterIndex, blocks: &[ChainEntry]) {
        let mut last_header = GENESIS_PREVIOUS_HEADER;
        for block in blocks {
            let (filter, header) = index.lookup(&block.block_hash).unwrap();
            assert_eq!(header, filter.header(&last_header), "{}", block.height);
            last_header = header;
        }
    }

    /// What an earlier version left: the chain turned once the first branch was read, and the blocks of the other one came after it, without the first of them.
    fn leave_false_headers(forked: &ForkedChain) {
        let chain = &forked.published;
        let index = open_unchecked(forked);
        index_every_block(&index, chain);
        forked.turn_to(Branch::Second);
        let first = forked.after_the_fork(Branch::First);
        let second = forked.after_the_fork(Branch::Second);
        append_over(&index, chain, &second[1], &first[0]);
        append_over(&index, chain, &second[2], &second[1]);
    }

    /// The same blocks, on a node that has none of them on its disk any more.
    fn without_its_blocks(forked: &ForkedChain) -> PublishedChain {
        let pruned = PublishedChain::new(forked.published.chain(), None);
        pruned.publish_all(
            &forked.blocks_up_to(Branch::Second),
            forked.published.off_chain_entries(),
        );
        pruned.publish_prune_mode(Some(PruneMode::Manual));
        pruned
    }

    #[test]
    fn passing_an_index_whose_headers_are_right_is_marked_and_stays_as_it_is() {
        let forked = ForkedChain::new("headers-right", 3, 2);
        let index = open_unchecked(&forked);
        index_every_block(&index, &forked.published);
        forked.turn_to(Branch::Second);
        index_every_block(&index, &forked.published);
        drop(index);
        let file = directory_of(&forked).join(INDEX_FILE_NAME);
        let written = std::fs::read(&file).unwrap();

        let reopened = open_unchecked(&forked);
        reopened.check_headers(&forked.published).unwrap();

        assert!(is_marked(&forked));
        assert_eq!(std::fs::read(&file).unwrap(), written);
        for branch in [Branch::First, Branch::Second] {
            assert_headers_are_right(&reopened, &forked.blocks_up_to(branch));
        }
        drop(reopened);
        // Its records are there at once.
        assert_headers_are_right(
            &open_unchecked(&forked),
            &forked.blocks_up_to(Branch::First),
        );
    }

    #[test]
    fn breaking_headers_computed_over_another_branch_are_computed_again() {
        let forked = ForkedChain::new("headers-false", 2, 3);
        leave_false_headers(&forked);

        let reopened = open_unchecked(&forked);
        let tip = forked.tip_of(Branch::Second);
        assert_eq!(reopened.header_of(&tip.block_hash), None);
        reopened.check_headers(&forked.published).unwrap();

        // The first block of the branch was read again: its filter was not there.
        for branch in [Branch::First, Branch::Second] {
            assert_headers_are_right(&reopened, &forked.blocks_up_to(branch));
        }
        drop(reopened);
        assert!(!is_marked(&forked));
        let again = open_unchecked(&forked);
        again.check_headers(&forked.published).unwrap();
        assert_headers_are_right(&again, &forked.blocks_up_to(Branch::Second));
    }

    /// No filter is missing: the headers are put right without a block, and the node loses none of its filters.
    #[test]
    fn neutral_a_node_that_prunes_keeps_each_of_its_filters() {
        let forked = ForkedChain::new("headers-pruned", 2, 3);
        leave_false_headers(&forked);
        let index = BlockFilterIndex::open(&directory_of(&forked)).unwrap();
        let second = forked.after_the_fork(Branch::Second);
        let first = forked.after_the_fork(Branch::First);
        append_over(&index, &forked.published, &second[0], &first[0]);
        drop(index);
        let file = directory_of(&forked).join(INDEX_FILE_NAME);
        let written = std::fs::read(&file).unwrap();

        let reopened = open_unchecked(&forked);
        reopened
            .check_headers(&without_its_blocks(&forked))
            .unwrap();

        assert_eq!(std::fs::read(&file).unwrap(), written);
        for branch in [Branch::First, Branch::Second] {
            assert_headers_are_right(&reopened, &forked.blocks_up_to(branch));
        }
    }

    /// The node goes back to an earlier version for a while: what it writes comes after the mark, and is looked at. What the mark covers is not.
    #[test]
    fn breaking_false_headers_written_after_the_mark_are_seen() {
        let forked = ForkedChain::new("headers-put-back", 2, 3);
        let chain = &forked.published;
        let index = open_unchecked(&forked);
        index_every_block(&index, chain);
        index.check_headers(chain).unwrap();
        assert!(is_marked(&forked));
        let read_mark = || std::fs::read(directory_of(&forked).join(CHECKED_FILE_NAME)).unwrap();
        let mark = read_mark();
        drop(index);
        forked.turn_to(Branch::Second);
        let (first, second) = (
            forked.after_the_fork(Branch::First),
            forked.after_the_fork(Branch::Second),
        );
        let put_back = BlockFilterIndex::open(&directory_of(&forked)).unwrap();
        append_over(&put_back, chain, &second[1], &first[0]);
        append_over(&put_back, chain, &second[2], &second[1]);
        drop(put_back);

        let reopened = open_unchecked(&forked);

        let to_check = reopened.lock_contents().to_check.records.len();
        assert_eq!(to_check, 2);
        reopened.check_headers(chain).unwrap();
        for branch in [Branch::First, Branch::Second] {
            assert_headers_are_right(&reopened, &forked.blocks_up_to(branch));
        }
        assert_eq!(read_mark(), mark);
    }

    /// Each start marks what the one before it wrote: the next one has that much less to look at.
    #[test]
    fn neutral_the_mark_follows_an_index_that_is_right() {
        let forked = ForkedChain::new("headers-marked-again", 1, 2);
        let blocks = forked.blocks_up_to(Branch::First);
        let growing = PublishedChain::new(forked.published.chain(), None);
        let mut looked_at = Vec::new();
        let index = open_unchecked(&forked);
        index_every_block(&index, &forked.published);
        drop(index);

        for _ in 0..2 {
            growing.publish_all(&blocks, Vec::new());
            let reopened = open_unchecked(&forked);
            looked_at.push(reopened.lock_contents().to_check.records.len());
            reopened.check_headers(&growing).unwrap();
            assert_headers_are_right(&reopened, &blocks);
        }

        assert_eq!(looked_at, [blocks.len(), 0]);
    }

    /// A filter is missing, and its block is gone: nothing is told of the headers above it, and the index says which block it needs.
    #[test]
    fn breaking_nothing_is_told_above_a_filter_that_cannot_be_made() {
        let forked = ForkedChain::new("headers-gone", 2, 3);
        leave_false_headers(&forked);
        let pruned = without_its_blocks(&forked);

        let reopened = open_unchecked(&forked);
        reopened.check_headers(&pruned).unwrap();
        let not_held = index_every_block(&reopened, &pruned);

        let second = forked.after_the_fork(Branch::Second);
        assert_eq!(not_held, Some(second[0].height));
        for block in second {
            assert_eq!(reopened.header_of(&block.block_hash), None);
        }
        assert!(!is_marked(&forked));
    }

    /// The block was right once, and written again over another branch: the last record counts, and its header is put right.
    #[test]
    fn inverse_a_block_written_twice_goes_back_to_its_right_header() {
        let forked = ForkedChain::new("headers-twice", 1, 3);
        let chain = &forked.published;
        let index = open_unchecked(&forked);
        index_every_block(&index, chain);
        let first = forked.after_the_fork(Branch::First);
        let right = index.header_of(&first[1].block_hash).unwrap();
        append_over(&index, chain, &first[1], forked.fork());
        append_over(
            &index,
            chain,
            &first[1],
            &forked.blocks_up_to(Branch::First)[0],
        );
        assert_ne!(index.header_of(&first[1].block_hash).unwrap(), right);
        drop(index);

        let reopened = open_unchecked(&forked);
        reopened.check_headers(chain).unwrap();

        assert_eq!(reopened.header_of(&first[1].block_hash).unwrap(), right);
        assert_headers_are_right(&reopened, &forked.blocks_up_to(Branch::First));
    }

    /// The first chain that a node publishes has no branch, and a node that was killed starts again under the last blocks of its index: the records of the
    /// blocks that it does not know yet wait, and are not given meanwhile.
    #[test]
    fn derived_records_of_unknown_blocks_wait_for_them() {
        let forked = ForkedChain::new("headers-unknown", 2, 2);
        let index = open_unchecked(&forked);
        index_every_block(&index, &forked.published);
        drop(index);
        let known = forked.blocks_up_to(Branch::First);
        let early = PublishedChain::new(forked.published.chain(), None);
        early.publish_branches_to_come();
        early.publish_all(&known[..3], Vec::new());

        let reopened = open_unchecked(&forked);
        reopened.check_headers(&early).unwrap();

        assert!(reopened.contains(&known[2].block_hash));
        assert!(!reopened.contains(&known[3].block_hash));
        assert!(!is_marked(&forked));
        early.publish_all(&known, Vec::new());
        early.publish_branches_known();
        reopened.check_headers(&early).unwrap();
        assert_headers_are_right(&reopened, &known);
        assert!(is_marked(&forked));
    }
}
