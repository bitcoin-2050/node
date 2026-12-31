//! The blocks that an earlier version may have left out of the index: when the chain turned under it, it could go on with a block whose parent it had not read.
//! The payments of the blocks under that one were never found. Nothing in the runs tells it. It takes a branch of two blocks at least, connected then left:
//! what was indexed since the lowest of them is made again, once, and a file beside the runs says that it was done.

use std::collections::HashMap;

use bitcoin2050_primitives::BlockHash;

use super::{TransactionIndex, TransactionIndexError};
use crate::services::chain_view::{ChainEntry, ChainPlace, OffChainStatus, PublishedChain};
use crate::system_files::replace_file;

/// The file that says so.
pub(super) const CHECKED_FILE_NAME: &str = "blocks-checked";
/// What it tells whoever opens it: that it is there is what counts.
const CHECKED_TEXT: &str = "Each block of this index was read after the one before it.\n";

impl TransactionIndex {
    /// Whether what an earlier version left in this index was looked at already.
    pub(super) fn is_free_of_missed_blocks(&self) -> bool {
        self.directory.join(CHECKED_FILE_NAME).exists()
    }

    /// Forgets, once, what an earlier version may have indexed without the blocks before: they are to be indexed again. `chain` has the branches left before
    /// this start ([`PublishedChain::are_branches_known`]), or the index is empty.
    ///
    /// # Errors
    ///
    /// [`TransactionIndexError::Directory`]: the file that says that it was done cannot be written.
    pub(super) fn forget_what_may_miss_blocks(
        &self,
        chain: &PublishedChain,
    ) -> Result<(), TransactionIndexError> {
        if let Some(height) = lowest_branch_of_two_blocks(chain) {
            let forgotten =
                self.forget_runs_from(|run| run.header().coverage.last_height >= height);
            if !forgotten.is_empty() {
                crate::log_warning!(
                    "transaction index: the chain left a branch at block {height}, and an earlier version of the node may have missed blocks then: what was indexed since is made again"
                );
            }
        }
        let checked_file = self.directory.join(CHECKED_FILE_NAME);
        replace_file(&checked_file, CHECKED_TEXT.as_bytes()).map_err(|source| {
            TransactionIndexError::Directory {
                path: self.directory.clone(),
                source,
            }
        })
    }
}

/// The height where the lowest branch of two blocks or more that the chain may have left leaves it.
fn lowest_branch_of_two_blocks(chain: &PublishedChain) -> Option<u32> {
    let mut left: HashMap<BlockHash, ChainEntry> = HashMap::new();
    for entry in chain.off_chain_entries() {
        if may_have_been_connected(&entry) {
            left.insert(entry.block_hash, entry);
        }
    }
    let parents = left
        .values()
        .filter_map(|entry| left.get(&entry.header.previous_block_hash));
    parents.map(|parent| parent.height).min()
}

/// `invalidateblock` takes blocks off the chain that were on it, and nothing tells them from those that never were.
fn may_have_been_connected(off_the_chain: &ChainEntry) -> bool {
    match off_the_chain.place {
        ChainPlace::Active
        | ChainPlace::OffChain(OffChainStatus::HeadersOnly | OffChainStatus::ValidHeaders) => false,
        ChainPlace::OffChain(OffChainStatus::ValidFork | OffChainStatus::Invalid) => true,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    use bitcoin2050_primitives::{Block, Txid};

    use super::super::follow::follow_chain;
    use super::super::records_of_block;
    use super::*;
    use crate::index_progress::TIP_POLL;
    use crate::test_branches::{Branch, ForkedChain};

    const LONGEST_WAIT: Duration = Duration::from_secs(60);

    /// An index whose runs hold one block each.
    fn index_of(forked: &ForkedChain) -> TransactionIndex {
        let directory = forked.directory().join("transactions");
        TransactionIndex::open_with_runs_of(&directory, 1).unwrap()
    }

    fn append(index: &TransactionIndex, chain: &PublishedChain, blocks: &[ChainEntry]) {
        for block in blocks {
            let bytes = chain.read_block(block).unwrap();
            let records = records_of_block(block.height, &bytes).unwrap();
            index.append_block(block, records).unwrap();
        }
    }

    fn coinbase_of(chain: &PublishedChain, block: &ChainEntry) -> Txid {
        let bytes = chain.read_block(block).unwrap();
        Block::decode_exact(&bytes).unwrap().transactions[0].txid()
    }

    /// As an earlier version left it: the chain turned after the first block of a branch, and the index went on with the second one of the other.
    #[test]
    fn breaking_what_followed_a_lost_branch_is_indexed_again() {
        let forked = ForkedChain::new("missed", 2, 3);
        let chain = &forked.published;
        let index = index_of(&forked);
        append(&index, chain, &forked.blocks_up_to(Branch::First)[..4]);
        forked.turn_to(Branch::Second);
        let second = forked.after_the_fork(Branch::Second);
        append(&index, chain, &second[1..]);
        let hidden = coinbase_of(chain, &second[0]);
        assert!(index.find(&hidden, chain).unwrap().is_none());

        index.forget_what_may_miss_blocks(chain).unwrap();

        // It goes on from the end of a run, at the fork or lower.
        let next_height = index.progress.best().map_or(0, |(_, height)| height + 1);
        assert!(next_height <= second[0].height);
        let next = usize::try_from(next_height).unwrap();
        append(&index, chain, &forked.blocks_up_to(Branch::Second)[next..]);
        assert!(index.find(&hidden, chain).unwrap().is_some());
        assert!(index.is_free_of_missed_blocks());
    }

    /// The operator took the branch off the chain with `invalidateblock`: its blocks are said to be invalid, and they were on the chain all the same.
    #[test]
    fn inverse_a_branch_said_to_be_invalid_counts_as_one_that_was_left() {
        let forked = ForkedChain::new("missed-invalid", 2, 2);
        let chain = &forked.published;
        let mut refused = forked.after_the_fork(Branch::First).to_vec();
        for entry in &mut refused {
            entry.place = ChainPlace::OffChain(OffChainStatus::Invalid);
        }
        let first_refused_height = refused[0].height;
        chain.publish_all(&forked.blocks_up_to(Branch::Second), refused);

        assert_eq!(
            lowest_branch_of_two_blocks(chain),
            Some(first_refused_height)
        );
    }

    /// The first chain that a node publishes has no branch yet. The index of an earlier version waits for them, and does not say meanwhile that it is up to
    /// date.
    #[test]
    fn derived_an_index_of_an_earlier_version_waits_for_the_branches() {
        let forked = ForkedChain::new("missed-early", 2, 3);
        let chain = &forked.published;
        let index = Arc::new(index_of(&forked));
        append(&index, chain, &forked.blocks_up_to(Branch::First)[..4]);
        let second = forked.after_the_fork(Branch::Second);
        append(&index, chain, &second[1..]);
        let hidden = coinbase_of(chain, &second[0]);
        chain.publish_branches_to_come();
        chain.publish_all(&forked.blocks_up_to(Branch::Second), Vec::new());
        let stop_requested = Arc::new(AtomicBool::new(false));
        let (thread_index, thread_chain, thread_stop) = (
            Arc::clone(&index),
            chain.clone(),
            Arc::clone(&stop_requested),
        );
        let following =
            std::thread::spawn(move || follow_chain(&thread_index, &thread_chain, &thread_stop));
        std::thread::sleep(TIP_POLL + TIP_POLL);
        let told_before = (
            index.progress.summary().is_synced,
            index.is_free_of_missed_blocks(),
        );

        forked.turn_to(Branch::Second);
        chain.publish_branches_known();
        let waits_begun = Instant::now();
        while !index.progress.summary().is_synced && waits_begun.elapsed() < LONGEST_WAIT {
            std::thread::sleep(TIP_POLL);
        }

        stop_requested.store(true, Ordering::Release);
        chain.announce_shutdown();
        following.join().unwrap().unwrap();
        assert_eq!(told_before, (false, false));
        assert!(index.progress.summary().is_synced);
        assert!(index.find(&hidden, chain).unwrap().is_some());
    }

    /// One block was lost: the index cannot have gone on above it.
    #[test]
    fn neutral_a_lost_branch_of_one_block_changes_nothing() {
        let forked = ForkedChain::new("missed-none", 2, 1);
        let chain = &forked.published;
        let index = index_of(&forked);
        forked.turn_to(Branch::Second);
        append(&index, chain, &forked.blocks_up_to(Branch::Second));
        let run_count = index.run_count();

        index.forget_what_may_miss_blocks(chain).unwrap();

        assert_eq!(index.run_count(), run_count);
        assert!(index.directory.join(CHECKED_FILE_NAME).exists());
    }
}
