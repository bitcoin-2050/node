//! The index's thread: from its best block to the tip, block after block, then on each new tip;
//! after a reorganisation, from the block where the chains part.

use std::sync::atomic::{AtomicBool, Ordering};

use super::{DamageNote, TransactionIndex, TransactionIndexError};
use crate::index_progress::{ChainWait, TIP_POLL, TipReach, wait_for_the_chain};
use crate::index_walk::{BlockRead, ComingBack, blocks_after, last_shared_block};
use crate::services::chain_view::{ChainEntry, PublishedChain, ReadFailure};

/// Follows the active chain until a stop is asked.
pub(super) fn follow_chain(
    index: &TransactionIndex,
    chain: &PublishedChain,
    stop_requested: &AtomicBool,
) -> Result<(), TransactionIndexError> {
    let mut is_free_of_missed_blocks = index.is_free_of_missed_blocks();
    let mut coming_back = ComingBack::default();
    while !stop_requested.load(Ordering::Acquire) {
        let Some(tip) = chain.tip() else {
            match wait_for_the_chain(chain) {
                ChainWait::LookAgain => continue,
                ChainWait::ShuttingDown => break,
            }
        };
        if !is_free_of_missed_blocks && (index.run_count() == 0 || chain.are_branches_known()) {
            index.forget_what_may_miss_blocks(chain)?;
            is_free_of_missed_blocks = true;
        }
        index.forget_damaged_runs();
        let is_awaited = coming_back.is_awaited(chain, &tip, index.progress.best());
        if !is_awaited {
            index.forget_runs_above_the_node(chain);
        }
        if is_awaited || index.stays_above(&tip, chain) {
            let next_tip = chain.wait_tip_changed(&tip.block_hash, Some(TIP_POLL));
            if next_tip.is_none() {
                break;
            }
            continue;
        }
        let last = block_to_go_on_after(index.progress.best(), chain);
        let best = match catch_up(index, chain, &tip, last, stop_requested) {
            Ok(best) => best,
            Err(error) => match index.note_damage(&error) {
                // The next pass forgets the run, and starts below it.
                DamageNote::Noted => continue,
                DamageNote::NotADamage => {
                    crate::log_error!("{error}; the transaction index stops following the chain");
                    return Err(error);
                }
            },
        };
        if index.has_noted_damage() {
            continue;
        }
        let is_at_the_tip = best.map(|(hash, _)| hash) == Some(tip.block_hash);
        let reach = if is_at_the_tip && is_free_of_missed_blocks {
            TipReach::Reached
        } else {
            TipReach::Behind
        };
        index.progress.set_best(best, reach);
        let next_tip = chain.wait_tip_changed(&tip.block_hash, Some(TIP_POLL));
        if next_tip.is_none() {
            // The node shuts down: no other block comes.
            break;
        }
    }
    Ok(())
}

/// The block that the index goes on after: its best one while it is active, otherwise the one where its branch leaves the chain.
fn block_to_go_on_after(best: Option<BlockRead>, chain: &PublishedChain) -> Option<BlockRead> {
    let (best_hash, _) = best?;
    let shared = last_shared_block(chain, &best_hash)?;
    Some((shared.block_hash, shared.height))
}

/// Indexes the blocks after `last` up to `tip`; the best block reached.
fn catch_up(
    index: &TransactionIndex,
    chain: &PublishedChain,
    tip: &ChainEntry,
    last: Option<BlockRead>,
    stop_requested: &AtomicBool,
) -> Result<Option<BlockRead>, TransactionIndexError> {
    let mut best = last;
    for entry in blocks_after(chain, tip, last) {
        // A run that a search found damaged is forgotten at once, not at the end of a long pass.
        if stop_requested.load(Ordering::Acquire) || index.has_noted_damage() {
            break;
        }
        let block_bytes = match chain.read_block(&entry) {
            Ok(block_bytes) => block_bytes,
            // A snapshot takes the place of the chain, and the files of the blocks change place: the next pass looks again.
            Err(_) if chain.may_have_moved(&entry) => break,
            Err(ReadFailure::Files(reason) | ReadFailure::RefusedBySystem(reason)) => {
                index
                    .progress
                    .stay_under(index.looked_for_by.index_name(), &entry, &reason);
                break;
            }
            // Not stored yet, below a snapshot, before the background validation fetched it: the next pass starts from it again.
            Err(ReadFailure::NoStorage | ReadFailure::NotHeld) => break,
        };
        let records = index
            .looked_for_by
            .records_of_block(entry.height, &block_bytes);
        let Some(records) = records else {
            break;
        };
        index.append_block(&entry, records)?;
        best = Some((entry.block_hash, entry.height));
    }
    Ok(best)
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::*;
    use crate::test_branches::{Branch, ForkedChain};

    /// The chain changed branch while the index was off: it keeps the run that ends on the one that was left, and goes on from the block that both share.
    #[test]
    fn breaking_an_index_whose_last_block_left_meanwhile_keeps_its_runs() {
        const RECORDS_OF_A_LONG_RUN: usize = 1_000;
        const LONGEST_WAIT: Duration = Duration::from_secs(60);
        let forked = ForkedChain::new("transactions-early", 2, 3);
        let chain = &forked.published;
        let directory = forked.directory().join("transactions");
        let index = TransactionIndex::open_with_runs_of(&directory, RECORDS_OF_A_LONG_RUN).unwrap();
        let never_stopped = AtomicBool::new(false);
        let left = forked.tip_of(Branch::First);
        // Nothing of an earlier version is there to be made again.
        index.forget_what_may_miss_blocks(chain).unwrap();
        catch_up(&index, chain, left, None, &never_stopped).unwrap();
        index.flush().unwrap();
        chain.publish_branches_to_come();
        chain.publish_all(&forked.blocks_up_to(Branch::Second), Vec::new());

        let stop_requested = AtomicBool::new(false);
        let tip = forked.tip_of(Branch::Second);
        let place_of = |block: &ChainEntry| Some((block.block_hash, block.height));
        let (told_before, ended) = std::thread::scope(|scope| {
            let following = scope.spawn(|| follow_chain(&index, chain, &stop_requested));
            std::thread::sleep(TIP_POLL + TIP_POLL);
            let told_before = (index.progress.best(), index.run_count());
            chain
                .branches_left()
                .tell(forked.after_the_fork(Branch::First).to_vec());
            let started = Instant::now();
            while index.progress.best() != place_of(tip) && started.elapsed() < LONGEST_WAIT {
                std::thread::sleep(Duration::from_millis(5));
            }
            stop_requested.store(true, Ordering::Release);
            (told_before, following.join().unwrap())
        });

        ended.unwrap();
        assert_eq!(told_before, (place_of(left), 1));
        assert_eq!(index.progress.best(), place_of(tip));
        assert_eq!(index.run_count(), 1);
    }

    /// While a snapshot takes the place of the coins, the files of the blocks change place: the index stays where it is, without saying that a block is lost.
    #[test]
    fn neutral_an_index_says_nothing_of_a_block_while_the_files_change_place() {
        let forked = ForkedChain::new("transactions-files-moving", 3, 2);
        let never_stopped = AtomicBool::new(false);

        let [before, meanwhile, after] = forked.read_around_a_snapshot(|chain, unreadable| {
            let index = TransactionIndex::open(&forked.directory().join("transactions")).unwrap();
            let tip = forked.tip_of(Branch::First);
            let best = catch_up(&index, chain, tip, None, &never_stopped).unwrap();
            let next_height = best.map(|(_, height)| height + 1);
            (next_height == Some(unreadable.height), index.why_it_stays())
        });

        assert_eq!(meanwhile, (true, None));
        assert!(before.0 && before.1.is_some(), "{before:?}");
        assert_eq!(after, before);
    }

    /// The chain turns once the thread knows where to go on: the blocks under the next one would never be indexed, and their payments never found.
    #[test]
    fn breaking_a_chain_that_turns_under_a_pass_hides_no_block() {
        let forked = ForkedChain::new("transactions-turned", 1, 3);
        let index = TransactionIndex::open(&forked.directory().join("transactions")).unwrap();
        let never_stopped = AtomicBool::new(false);
        let pass = |tip: &ChainEntry, last| {
            let reached = catch_up(&index, &forked.published, tip, last, &never_stopped);
            reached.unwrap()
        };
        let best = pass(&forked.after_the_fork(Branch::First)[1], None);

        forked.turn_to(Branch::Second);
        let tip = forked.tip_of(Branch::Second);
        let best = pass(tip, best);
        let best = pass(tip, block_to_go_on_after(best, &forked.published));

        assert_eq!(best, Some((tip.block_hash, tip.height)));
        for block in forked.after_the_fork(Branch::Second) {
            let bytes = forked.published.read_block(block).unwrap();
            let stored = bitcoin2050_primitives::Block::decode_exact(&bytes).unwrap();
            let coinbase = stored.transactions[0].txid();
            let found = index.find(&coinbase, &forked.published).unwrap();
            assert!(found.is_some(), "height {}", block.height);
        }
    }
}
