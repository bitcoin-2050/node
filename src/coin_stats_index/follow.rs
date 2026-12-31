//! The index's thread: the blocks gone from the chain taken back, then those that came added, on each new tip.

use std::cmp::Reverse;
use std::collections::HashSet;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;

use bitcoin2050_primitives::BlockHash;

use super::block_change::{BlockChange, ChainPosition};
use super::files::BestBlock;
use super::record::BlockRecord;
use super::{COIN_STATS_INDEX_NAME, CoinStatsIndex, CoinStatsIndexError};
use crate::index_end::{UnreadBlock, run_to_its_end};
use crate::index_progress::{ChainWait, TIP_POLL, TipReach, wait_for_the_chain};
use crate::index_walk::{
    BlockNotRead, BlockRead, ComingBack, LastBlock, blocks_after, last_shared_block, look_for,
    read_with_spent_coins,
};
use crate::rpc::coin_stats::MuHash;
use crate::services::chain_view::{ChainEntry, PruneLockHolder, PublishedChain};

/// The blocks read at once, far from the tip: the division that each needs is then made once for all of them.
const BLOCKS_OF_A_BATCH: usize = 64;
/// The threads that read blocks at the same time, the index's own among them. More would take the processors from
/// the validation.
const MOST_THREADS: usize = 4;
/// Under this many blocks for each, a thread costs more than it brings: at the tip, there is one block.
const LEAST_BLOCKS_OF_A_THREAD: usize = 4;
/// Far from the tip, the blocks indexed between two writings for sure.
const BLOCKS_BETWEEN_COMMITS: u32 = 2_048;

/// Whether the index could go back to the chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WayBack {
    Found,
    /// The block to take back may be on a branch that the node left before this start, and has not told yet.
    NotToldYet,
    /// A block to take back is not here any more, or does not give back what it took.
    Lost,
}

/// What the thread of the index holds.
pub(super) struct Follower<'index> {
    index: &'index CoinStatsIndex,
    chain: &'index PublishedChain,
    stop_requested: &'index AtomicBool,
    best: Option<BestBlock>,
    blocks_since_commit: u32,
    coming_back: ComingBack,
    /// The blocks connected once that were off the chain at a pass before.
    left_blocks_seen: HashSet<BlockHash>,
}

impl<'index> Follower<'index> {
    pub(super) fn new(
        index: &'index CoinStatsIndex,
        chain: &'index PublishedChain,
        stop_requested: &'index AtomicBool,
    ) -> Follower<'index> {
        Follower {
            index,
            chain,
            stop_requested,
            best: None,
            blocks_since_commit: 0,
            coming_back: ComingBack::default(),
            left_blocks_seen: HashSet::new(),
        }
    }

    /// Follows the active chain until a stop is asked, or the index cannot go on.
    pub(super) fn run(self) -> Result<(), CoinStatsIndexError> {
        let chain = self.chain;
        run_to_its_end(chain, PruneLockHolder::CoinStatsIndex, || {
            self.follow_every_tip()
        })
    }

    fn follow_every_tip(mut self) -> Result<(), CoinStatsIndexError> {
        self.best = self.index.lock_files().best()?;
        while !self.is_stopping() {
            let Some(tip) = self.chain.tip() else {
                match wait_for_the_chain(self.chain) {
                    ChainWait::LookAgain => continue,
                    ChainWait::ShuttingDown => break,
                }
            };
            // Before the next block takes its place: the state may have been written since the last pass.
            self.keep_the_block_of_a_state();
            let last = self.last_block();
            if !self.coming_back.is_awaited(self.chain, &tip, last) {
                self.go_back_to_the_chain_of(&tip)?;
                self.read_what_came_and_went(&tip)?;
                self.catch_up(&tip)?;
                self.commit()?;
            }
            self.tell_progress(&tip);
            let next_tip = self.chain.wait_tip_changed(&tip.block_hash, Some(TIP_POLL));
            if next_tip.is_none() {
                // The node shuts down: no other block comes.
                break;
            }
        }
        Ok(())
    }

    fn last_block(&self) -> Option<BlockRead> {
        let best = self.best.as_ref().map(|best| &best.record);
        best.map(|record| (record.block_hash, record.height))
    }

    /// Reads the branches that entered the chain and left it since the last pass, and comes back to the chain of `tip` after each.
    fn read_what_came_and_went(&mut self, tip: &ChainEntry) -> Result<(), CoinStatsIndexError> {
        for left in self.branches_that_came_and_went() {
            if !self.is_indexed(&left)? {
                self.catch_up(&left)?;
                self.go_back_to_the_chain_of(tip)?;
            }
        }
        Ok(())
    }

    /// The branches above the last block indexed that entered the chain and left it since the last pass, by their last block. Whoever asks for one of their
    /// blocks finds its statistics, as those of a block that this index saw leave.
    fn branches_that_came_and_went(&mut self) -> Vec<ChainEntry> {
        let mut branches = Vec::new();
        for block in self.chain.off_chain_entries() {
            // Its undo data was written when it was connected: a block without never was on the chain.
            let was_connected = block.undo_position.is_some();
            if was_connected && self.left_blocks_seen.insert(block.block_hash) {
                branches.push(block);
            }
        }
        // An index that catches up reads the chain alone, and those that left long ago are not looked for.
        if !self.index.summary().is_synced {
            return Vec::new();
        }
        let best = self.best.as_ref().map(|best| best.record);
        branches.retain(|block| best.is_some_and(|best| self.is_under(block, &best)));
        // From the lowest fork: the index goes back to none that it passed. On one branch, the way to the last block takes the others.
        branches.sort_by_cached_key(|block| {
            let fork = last_shared_block(self.chain, &block.block_hash);
            (fork.map(|fork| fork.height), Reverse(block.height))
        });
        branches
    }

    fn is_indexed(&self, block: &ChainEntry) -> Result<bool, CoinStatsIndexError> {
        let files = self.index.lock_files();
        let record = files.record_of(&block.block_hash, block.height)?;
        Ok(record.is_some())
    }

    fn is_stopping(&self) -> bool {
        self.stop_requested.load(Ordering::Acquire)
    }

    /// Tells the readers how far the index is, and the pruning what it may delete.
    fn tell_progress(&self, tip: &ChainEntry) {
        let best = self.last_block();
        let reach = if best.map(|(hash, _)| hash) == Some(tip.block_hash) {
            TipReach::Reached
        } else {
            TipReach::Behind
        };
        self.index.progress.set_best(best, reach);
        if let Some((_, height)) = best {
            self.chain
                .publish_prune_lock(PruneLockHolder::CoinStatsIndex, Some(height));
        }
    }

    /// Takes back the blocks that left the chain, one by one, down to the one where the branches part.
    fn go_back_to_the_chain_of(&mut self, tip: &ChainEntry) -> Result<(), CoinStatsIndexError> {
        let mut has_moved = false;
        if self.best.is_none() {
            // The last block of the file does not read, and those kept beside it may.
            self.best = self.restart_block_under(tip);
        }
        while let Some(best) = self.best.take() {
            if self.is_under(tip, &best.record) {
                self.best = Some(best);
                break;
            }
            let way_back = self.take_back(&best)?;
            if way_back == WayBack::Found {
                has_moved = true;
                continue;
            }
            self.best = self.restart_block_under(tip);
            if let Some(kept) = &self.best {
                crate::log_info!(
                    "{COIN_STATS_INDEX_NAME}: the node starts again under block {}, the last one indexed: the index goes on from block {}",
                    best.record.height,
                    kept.record.height
                );
                has_moved = true;
                break;
            }
            if way_back == WayBack::NotToldYet {
                // Looked for again at the next pass: a node that prunes does not have the first blocks, to start again from them.
                self.best = Some(best);
                break;
            }
            crate::log_warning!(
                "{COIN_STATS_INDEX_NAME}: block {} left the chain and is not here any more: the index starts again from the first block",
                best.record.height
            );
            self.index.lock_files().forget_best()?;
            self.tell_progress(tip);
            return Ok(());
        }
        if has_moved {
            // Before the records of another branch take the place of those.
            self.blocks_since_commit = 1;
            self.commit()?;
        }
        Ok(())
    }

    /// The last of the blocks kept for a restart that is on the chain of `tip`.
    fn restart_block_under(&self, tip: &ChainEntry) -> Option<BestBlock> {
        let files = self.index.lock_files();
        let kept = files.restart_blocks().iter().rev();
        let mut on_the_chain = kept.filter(|block| self.is_under(tip, &block.record));
        on_the_chain.next().cloned()
    }

    /// Keeps the best block when the state of the node is written after it: were the node killed, it would start again from
    /// there, and no block above would be known to it.
    fn keep_the_block_of_a_state(&mut self) {
        let Some(best) = &self.best else {
            return;
        };
        let place = (best.record.block_hash, best.record.height);
        let is_after_a_state = self.chain.state_writes().contains(&place);
        let mut files = self.index.lock_files();
        let is_kept = files.restart_blocks().contains(best);
        if is_after_a_state && !is_kept {
            files.keep_for_a_restart(best);
            // The next commit has something to write.
            self.blocks_since_commit = self.blocks_since_commit.max(1);
        }
    }

    fn is_under(&self, tip: &ChainEntry, record: &BlockRecord) -> bool {
        let entry = self.chain.ancestor_at(tip, record.height);
        entry.is_some_and(|active| active.block_hash == record.block_hash)
    }

    /// Makes the block before `best` the best one, the set of coins as it was then.
    fn take_back(&mut self, best: &BestBlock) -> Result<WayBack, CoinStatsIndexError> {
        let entry = match look_for(self.chain, &best.record.block_hash) {
            LastBlock::Known(entry) => entry,
            LastBlock::NotToldYet => return Ok(WayBack::NotToldYet),
            LastBlock::Unknown => return Ok(WayBack::Lost),
        };
        let Ok(change) = change_of(self.chain, &entry) else {
            return Ok(WayBack::Lost);
        };
        let Some(height_before) = entry.height.checked_sub(1) else {
            return Ok(WayBack::Lost);
        };
        let mut files = self.index.lock_files();
        let previous_hash = &entry.header.previous_block_hash;
        let Some(record) = files.record_of(previous_hash, height_before)? else {
            return Ok(WayBack::Lost);
        };
        let Some(created) = change.created.set.inverse() else {
            return Ok(WayBack::Lost);
        };
        let mut set = best.set.clone();
        set.insert_all(&created);
        set.insert_all(&change.spent.set);
        if record.digest != set.finalize() {
            return Ok(WayBack::Lost);
        }
        files.keep_gone(&best.record)?;
        self.best = Some(BestBlock { record, set });
        Ok(WayBack::Found)
    }

    /// Indexes the blocks after the best one, up to `tip` or the first block that is not held.
    fn catch_up(&mut self, tip: &ChainEntry) -> Result<(), CoinStatsIndexError> {
        while !self.is_stopping() {
            let entries = self.next_entries(tip);
            let Some(last) = entries.last() else {
                return Ok(());
            };
            let last_hash = last.block_hash;
            let (changes, not_read) = read_changes(self.chain, &entries);
            self.append(&changes)?;
            self.keep_the_block_of_a_state();
            if let Some((entry, why)) = not_read {
                return match why {
                    BlockNotRead::NotThere => self.wait_for_block(entry.height),
                    BlockNotRead::StillToCome => Ok(()),
                    BlockNotRead::Unreadable(unread) => {
                        let progress = &self.index.progress;
                        progress
                            .stay_or_end_under(COIN_STATS_INDEX_NAME, self.chain, &entry, &unread)
                            .map_err(CoinStatsIndexError::BlockUnread)
                    }
                };
            }
            if self.blocks_since_commit >= BLOCKS_BETWEEN_COMMITS {
                self.commit()?;
                self.tell_progress(tip);
            }
            if last_hash == tip.block_hash {
                return Ok(());
            }
        }
        Ok(())
    }

    /// The next blocks to index on the way to `tip`.
    fn next_entries(&self, tip: &ChainEntry) -> Vec<ChainEntry> {
        let last = self.last_block();
        let first_height = last.map_or(0, |(_, height)| height.saturating_add(1));
        let last_height = self.last_height_of_the_batch(first_height, tip);
        blocks_after(self.chain, tip, last)
            .take_while(|entry| entry.height <= last_height)
            .take(BLOCKS_OF_A_BATCH)
            .collect()
    }

    /// A batch ends with the block that a state is written after: the set is kept there.
    fn last_height_of_the_batch(&self, first_height: u32, tip: &ChainEntry) -> u32 {
        let writes = self.chain.state_writes();
        let heights = writes.iter().map(|(_hash, height)| *height);
        let next_write = heights.filter(|height| *height >= first_height).min();
        next_write.map_or(tip.height, |height| height.min(tip.height))
    }

    /// The block at `height` is not here: it may still come, unless the node prunes.
    fn wait_for_block(&mut self, height: u32) -> Result<(), CoinStatsIndexError> {
        if self.chain.prune_mode().is_none() {
            return Ok(());
        }
        self.commit()?;
        Err(CoinStatsIndexError::BlockNotHeld { height })
    }

    /// Writes the records of `changes`, which come one after the other above the best block.
    fn append(&mut self, changes: &[BlockChange]) -> Result<(), CoinStatsIndexError> {
        let before = self.best.as_ref().map(|best| best.set.clone());
        let Some(first) = changes.first() else {
            return Ok(());
        };
        let sets = sets_after(before.unwrap_or_default(), changes).ok_or(
            CoinStatsIndexError::Inconsistent {
                height: first.height,
            },
        )?;
        let files = self.index.lock_files();
        for (change, set) in changes.iter().zip(sets) {
            let previous = self.best.as_ref().map(|best| &best.record);
            let record = BlockRecord::after(previous, change, set.finalize()).ok_or(
                CoinStatsIndexError::Inconsistent {
                    height: change.height,
                },
            )?;
            files.write(&record)?;
            self.best = Some(BestBlock { record, set });
            self.blocks_since_commit = self.blocks_since_commit.saturating_add(1);
        }
        Ok(())
    }

    /// Brings to the disk what was indexed since the last time.
    fn commit(&mut self) -> Result<(), CoinStatsIndexError> {
        if self.blocks_since_commit == 0 {
            return Ok(());
        }
        if let Some(best) = &self.best {
            self.index.lock_files().commit(best)?;
        }
        self.blocks_since_commit = 0;
        Ok(())
    }
}

/// The set of coins after each of `changes`, `before` being the one before the first. A division costs as much as
/// thousands of products: there is one, by what all the blocks spent, and products find the others from it.
pub(super) fn sets_after(before: MuHash, changes: &[BlockChange]) -> Option<Vec<MuHash>> {
    let mut all_spent = MuHash::new();
    for change in changes {
        all_spent.insert_all(&change.spent.set);
    }
    let mut inverse = all_spent.inverse()?;
    let mut inverses = Vec::with_capacity(changes.len());
    for change in changes.iter().rev() {
        inverses.push(inverse.clone());
        inverse.insert_all(&change.spent.set);
    }
    let mut created = before;
    let mut sets = Vec::with_capacity(changes.len());
    for (change, spent_so_far) in changes.iter().zip(inverses.iter().rev()) {
        created.insert_all(&change.created.set);
        let mut set = created.clone();
        set.insert_all(spent_so_far);
        sets.push(set);
    }
    Some(sets)
}

/// What the blocks of `entries` do, up to the first one that is not read, and why.
fn read_changes(
    chain: &PublishedChain,
    entries: &[ChainEntry],
) -> (Vec<BlockChange>, Option<(ChainEntry, BlockNotRead)>) {
    let next_position = AtomicUsize::new(0);
    let read_some = || {
        let mut read = Vec::new();
        loop {
            let position = next_position.fetch_add(1, Ordering::Relaxed);
            let Some(entry) = entries.get(position) else {
                return read;
            };
            read.push((*entry, change_of(chain, entry)));
        }
    };
    let mut read = thread::scope(|scope| {
        let mut others = Vec::new();
        for _ in 1..thread_count_for(entries.len()) {
            // Without a thread, this one reads its share.
            others.extend(thread::Builder::new().spawn_scoped(scope, read_some).ok());
        }
        let mut read = read_some();
        for other in others {
            let of_other = other
                .join()
                .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
            read.extend(of_other);
        }
        read
    });
    read.sort_unstable_by_key(|(entry, _)| entry.height);
    let mut changes = Vec::with_capacity(read.len());
    for (entry, change) in read {
        match change {
            Ok(change) => changes.push(change),
            Err(why) => return (changes, Some((entry, why))),
        }
    }
    (changes, None)
}

fn thread_count_for(block_count: usize) -> usize {
    let most_threads = thread::available_parallelism()
        .map_or(1, NonZeroUsize::get)
        .min(MOST_THREADS);
    (block_count / LEAST_BLOCKS_OF_A_THREAD).clamp(1, most_threads)
}

/// What the block of `entry` does, from its stored bytes and undo data.
fn change_of(chain: &PublishedChain, entry: &ChainEntry) -> Result<BlockChange, BlockNotRead> {
    let (block, spent_coins) = read_with_spent_coins(chain, entry)?;
    let position = ChainPosition {
        chain: chain.chain(),
        height: entry.height,
        block_hash: entry.block_hash,
    };
    BlockChange::of_block(&position, &block, &spent_coins).ok_or_else(|| {
        let reason = "the coins kept with it are not those it spent".to_owned();
        BlockNotRead::Unreadable(UnreadBlock::damaged(reason))
    })
}
