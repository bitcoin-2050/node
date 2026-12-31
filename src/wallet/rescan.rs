//! The blocks the node holds, read again for a wallet: once keys are imported, or when its owner
//! asks. The wallet answers other calls between two of its writes, each of a few blocks when they are small.

use std::ops::RangeInclusive;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use super::context::LoadedWallet;
use super::log::{WalletLogCategory, log_wallet};
use super::model::WalletError;
use super::model::catch_up::{
    BlocksTogether, ChainBlock, MissedBlock, MissedContent, OldBlockDates, WalletChain,
};
use super::model::sync::BlockFacts;
use super::model::watched_scripts::{FilterAnswer, WatchedScripts};
use crate::clock::Instant;

/// The place of a wallet's rescan: one runs at a time.
#[derive(Debug, Default)]
pub struct RescanSlot {
    running: Mutex<Option<RunningRescan>>,
}

#[derive(Debug, Clone, Copy)]
struct RunningRescan {
    started_at: Instant,
    blocks_read: u32,
    block_count: u32,
    is_abort_asked: bool,
}

/// How far a rescan is.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RescanProgress {
    /// Since when it runs.
    pub elapsed: Duration,
    /// The part of the blocks read, from 0 to 1.
    pub fraction: f64,
}

/// A rescan under way: its slot is free again once it is dropped.
#[derive(Debug)]
pub struct Rescan<'slot> {
    slot: &'slot RescanSlot,
}

/// Whether a rescan went to its last block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RescanEnd {
    Reached,
    /// Its owner asked it to stop, the node shuts down, or the wallet is being unloaded.
    Aborted,
}

/// What a rescan read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RescanReport {
    /// The highest block read.
    pub last_read_height: Option<i32>,
    /// The highest block the node could not give: the wallet knows nothing of it.
    pub last_missing: Option<ChainBlock>,
    pub end: RescanEnd,
}

impl RescanSlot {
    fn lock(&self) -> MutexGuard<'_, Option<RunningRescan>> {
        self.running.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Takes the slot; `None` while another rescan holds it.
    #[must_use]
    pub fn reserve(&self) -> Option<Rescan<'_>> {
        let mut running = self.lock();
        if running.is_some() {
            return None;
        }
        *running = Some(RunningRescan {
            started_at: Instant::now(),
            blocks_read: 0,
            block_count: 0,
            is_abort_asked: false,
        });
        Some(Rescan { slot: self })
    }

    /// How far the rescan under way is, if one is.
    #[must_use]
    pub fn progress(&self) -> Option<RescanProgress> {
        let running = (*self.lock())?;
        let fraction = match running.block_count {
            0 => 0.0,
            block_count => f64::from(running.blocks_read) / f64::from(block_count),
        };
        Some(RescanProgress {
            elapsed: running.started_at.elapsed(),
            fraction,
        })
    }

    /// Asks the rescan under way to stop; `false` when none is, or when it was asked already.
    pub fn abort(&self) -> bool {
        match self.lock().as_mut() {
            Some(running) if !running.is_abort_asked => {
                running.is_abort_asked = true;
                true
            }
            _ => false,
        }
    }
}

impl Drop for Rescan<'_> {
    fn drop(&mut self) {
        *self.slot.lock() = None;
    }
}

impl Rescan<'_> {
    fn is_abort_asked(&self) -> bool {
        self.slot
            .lock()
            .is_some_and(|running| running.is_abort_asked)
    }

    fn note(&self, change: impl FnOnce(&mut RunningRescan)) {
        if let Some(running) = self.slot.lock().as_mut() {
            change(running);
        }
    }

    /// Reads the active blocks at `heights` for `loaded`, the lowest first. A block the node does
    /// not hold is passed over: the report names the highest one.
    ///
    /// # Errors
    ///
    /// [`WalletError`]: the wallet's file refused a write.
    pub fn read_blocks(
        &self,
        loaded: &LoadedWallet,
        chain: &dyn WalletChain,
        heights: RangeInclusive<i32>,
        now: u32,
    ) -> Result<RescanReport, WalletError> {
        let block_count = heights.end().saturating_sub(*heights.start());
        self.note(|running| {
            running.block_count = u32::try_from(block_count).unwrap_or(0).saturating_add(1);
        });
        let mut reading = Reading::from_height(loaded, chain, *heights.start(), now);
        reading.tell_that_it_begins();
        for height in heights {
            if self.is_abort_asked() || chain.is_scan_abandoned() {
                reading.report.end = RescanEnd::Aborted;
                break;
            }
            let Some(located) = chain.active_at(height) else {
                break;
            };
            reading.take(located)?;
            self.note(|running| running.blocks_read = running.blocks_read.saturating_add(1));
        }
        reading.give_what_is_left()?;
        reading.tell_that_it_ends();
        Ok(reading.report)
    }
}

/// A rescan at work.
struct Reading<'scan> {
    loaded: &'scan LoadedWallet,
    chain: &'scan dyn WalletChain,
    first_height: i32,
    now: u32,
    started_at: Instant,
    /// The scripts of the wallet, when it may pass over the blocks that have none.
    watched: Option<WatchedScripts>,
    dates: OldBlockDates,
    /// The blocks read that the wallet does not have yet.
    together: BlocksTogether,
    report: RescanReport,
}

impl<'scan> Reading<'scan> {
    fn from_height(
        loaded: &'scan LoadedWallet,
        chain: &'scan dyn WalletChain,
        first_height: i32,
        now: u32,
    ) -> Reading<'scan> {
        Reading {
            loaded,
            chain,
            first_height,
            now,
            started_at: Instant::now(),
            watched: WatchedScripts::when_useful_to(&loaded.lock(), chain),
            dates: OldBlockDates::from_height(chain, first_height),
            together: BlocksTogether::for_one_write(),
            report: RescanReport {
                last_read_height: None,
                last_missing: None,
                end: RescanEnd::Reached,
            },
        }
    }

    /// Reads the block at `located`, or passes over it. One that the node does not hold is told in the report.
    fn take(&mut self, located: ChainBlock) -> Result<(), WalletError> {
        if self.passes_over(&located)? {
            self.dates.pass_over_one();
            self.report.last_read_height = Some(located.height);
            return Ok(());
        }
        match self.chain.read_block(&located) {
            Ok(block) => {
                let date = self.dates.date_of(self.chain, located.height, &block);
                let content = MissedContent::Read { date, block };
                self.together.push(MissedBlock { located, content });
            }
            Err(_) => self.report.last_missing = Some(located),
        }
        if self.together.is_full() {
            self.give_what_is_left()?;
        }
        Ok(())
    }

    /// Whether the filter of the block at `located` has none of the wallet's scripts. The wallet is given what was read before it: a payment to its
    /// last scripts makes it derive others, which this block may pay.
    fn passes_over(&mut self, located: &ChainBlock) -> Result<bool, WalletError> {
        if self.ask_the_filter(located) == FilterAnswer::Read {
            return Ok(false);
        }
        if self.together.is_empty() {
            return Ok(true);
        }
        self.give_what_is_left()?;
        Ok(self.ask_the_filter(located) == FilterAnswer::PassOver)
    }

    fn ask_the_filter(&mut self, located: &ChainBlock) -> FilterAnswer {
        let Some(watched) = &mut self.watched else {
            return FilterAnswer::Read;
        };
        watched.follow(&self.loaded.lock());
        watched.answer_for(self.chain, located)
    }

    /// Gives the wallet the blocks read. One that left the chain meanwhile was, or will be, told as disconnected.
    fn give_what_is_left(&mut self) -> Result<(), WalletError> {
        if self.together.is_empty() {
            return Ok(());
        }
        let together = std::mem::replace(&mut self.together, BlocksTogether::for_one_write());
        let mut wallet = self.loaded.lock();
        let still_active: Vec<BlockFacts<'_>> = together
            .blocks()
            .iter()
            .filter(|read| {
                self.chain.active_height_of(&read.located.block_hash) == Some(read.located.height)
            })
            .map(MissedBlock::facts)
            .collect();
        wallet.blocks_read_again(&still_active, self.now)?;
        drop(wallet);
        self.report.note_read(&together);
        Ok(())
    }

    fn tell_that_it_begins(&self) {
        if let Some(first) = self.chain.active_at(self.first_height) {
            tell_that_a_rescan_begins(self.loaded.name(), &first, self.watched.is_some());
        }
    }

    fn tell_that_it_ends(&self) {
        let message = match self.report.end {
            RescanEnd::Reached => format!(
                "Rescan completed in {:>15}ms",
                self.started_at.elapsed().as_millis()
            ),
            RescanEnd::Aborted => format!(
                "Rescan aborted at block {}",
                self.report.last_read_height.unwrap_or(self.first_height)
            ),
        };
        log_wallet(WalletLogCategory::Default, self.loaded.name(), &message);
    }
}

/// Tells the operator from which block a wallet reads the chain again, and whether the filters of the blocks spare it some.
pub(super) fn tell_that_a_rescan_begins(wallet_name: &str, first: &ChainBlock, uses_filters: bool) {
    let variant = if uses_filters {
        "fast variant using block filters"
    } else {
        "slow variant inspecting all blocks"
    };
    log_wallet(
        WalletLogCategory::Default,
        wallet_name,
        &format!(
            "Rescan started from block {}... ({variant})",
            first.block_hash
        ),
    );
}

impl RescanReport {
    fn note_read(&mut self, together: &BlocksTogether) {
        let last_read = together.blocks().last();
        self.last_read_height = last_read
            .map(|read| read.located.height)
            .or(self.last_read_height);
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use bitcoin2050_primitives::{Block, BlockHash, Txid};

    use super::*;
    use crate::wallet::model::Wallet;
    use crate::wallet::model::catch_up::BlockUnavailable;
    use crate::wallet::model::test_support::{
        TestChain, payment, receiving_script, test_wallet, wallet_with_counted_writes,
    };

    const NOW: u32 = 1_800_000_100;

    /// Ten blocks, each paying a wallet that stands at the tip and has read none of them.
    struct PaidTenTimes {
        chain: TestChain,
        loaded: LoadedWallet,
        txid_by_height: Vec<Txid>,
    }

    impl PaidTenTimes {
        fn new() -> PaidTenTimes {
            PaidTenTimes::or_more(10, test_wallet())
        }

        /// The same with a block for each of `block_count` payments of `wallet`.
        fn or_more(block_count: i64, mut wallet: Wallet) -> PaidTenTimes {
            let mut chain = TestChain::new();
            let script = receiving_script(&mut wallet);
            let mut txid_by_height = Vec::new();
            for height in 1..=block_count {
                let paid = payment(&[], &[(script.clone(), 1_000 * height)]);
                txid_by_height.push(paid.txid());
                chain.mine(vec![paid]);
            }
            wallet.catch_up(&chain, NOW).unwrap();
            PaidTenTimes {
                chain,
                loaded: LoadedWallet::alone(wallet),
                txid_by_height,
            }
        }

        fn read(&self, heights: RangeInclusive<i32>) -> RescanReport {
            let rescan = self.loaded.rescan().reserve().unwrap();
            rescan
                .read_blocks(&self.loaded, &self.chain, heights, NOW)
                .unwrap()
        }

        /// The heights whose payment the wallet knows.
        fn known_heights(&self) -> Vec<usize> {
            let wallet = self.loaded.lock();
            let known = self.txid_by_height.iter().zip(1..);
            known
                .filter(|(txid, _)| wallet.transactions().contains_key(txid))
                .map(|(_, height)| height)
                .collect()
        }
    }

    #[test]
    fn passing_the_blocks_read_again_give_the_wallet_its_payments() {
        let paid = PaidTenTimes::new();
        assert_eq!(paid.known_heights(), Vec::<usize>::new());

        let report = paid.read(0..=10);

        assert_eq!(report.last_read_height, Some(10));
        assert_eq!(report.last_missing, None);
        assert_eq!(report.end, RescanEnd::Reached);
        assert_eq!(paid.known_heights(), (1..=10).collect::<Vec<_>>());
    }

    /// The disk takes milliseconds for a write, and a small block takes none to read.
    #[test]
    fn passing_many_small_blocks_wait_for_the_disk_a_few_times() {
        let (wallet, writes) = wallet_with_counted_writes();
        let paid = PaidTenTimes::or_more(130, wallet);
        writes.forget();

        let report = paid.read(0..=130);

        assert_eq!(report.last_read_height, Some(130));
        assert_eq!(paid.known_heights().len(), 130);
        assert_eq!(writes.count(), 3);
    }

    /// The wallet then knows no more than its file.
    #[test]
    fn breaking_blocks_that_the_disk_refuses_leave_the_wallet_as_it_was() {
        let (wallet, writes) = wallet_with_counted_writes();
        let paid = PaidTenTimes::or_more(10, wallet);
        writes.refuse_the_next();
        let rescan = paid.loaded.rescan().reserve().unwrap();

        let refused = rescan.read_blocks(&paid.loaded, &paid.chain, 0..=10, NOW);

        assert!(matches!(refused, Err(WalletError::Store(_))), "{refused:?}");
        assert_eq!(paid.known_heights(), Vec::<usize>::new());
    }

    /// The node pruned some blocks: the others are read all the same, and the report says which one
    /// the wallet knows nothing of.
    #[test]
    fn breaking_a_missing_block_is_told_and_the_next_ones_are_read() {
        let mut paid = PaidTenTimes::new();
        paid.chain.prune(3);
        paid.chain.prune(4);

        let report = paid.read(0..=10);

        assert_eq!(report.last_missing, paid.chain.active_at(4));
        assert_eq!(report.last_read_height, Some(10));
        assert_eq!(paid.known_heights(), [1, 2, 5, 6, 7, 8, 9, 10]);
    }

    /// The wallet stands where it stood: the next block connects on its last one.
    #[test]
    fn neutral_the_last_block_of_the_wallet_does_not_move() {
        let paid = PaidTenTimes::new();
        let before = paid.loaded.lock().last_block();

        paid.read(2..=6);

        assert_eq!(paid.loaded.lock().last_block(), before);
    }

    #[test]
    fn inverse_some_blocks_give_their_payments_alone() {
        let paid = PaidTenTimes::new();

        let report = paid.read(4..=6);

        assert_eq!(report.last_read_height, Some(6));
        assert_eq!(paid.known_heights(), [4, 5, 6]);
    }

    /// A chain that asks for the rescan to be aborted once it gave the block at height 5.
    struct AbortingChain<'paid>(&'paid PaidTenTimes);

    impl WalletChain for AbortingChain<'_> {
        fn tip(&self) -> Option<ChainBlock> {
            self.0.chain.tip()
        }
        fn active_at(&self, height: i32) -> Option<ChainBlock> {
            self.0.chain.active_at(height)
        }
        fn active_height_of(&self, block_hash: &BlockHash) -> Option<i32> {
            self.0.chain.active_height_of(block_hash)
        }
        fn block_of(&self, block_hash: &BlockHash) -> Option<ChainBlock> {
            self.0.chain.block_of(block_hash)
        }
        fn first_block_from_time(&self, time_seconds: i64) -> Option<ChainBlock> {
            self.0.chain.first_block_from_time(time_seconds)
        }
        fn read_block(&self, block: &ChainBlock) -> Result<Block, BlockUnavailable> {
            if block.height == 5 {
                let slot = self.0.loaded.rescan();
                assert!(slot.abort());
                assert!(!slot.abort(), "asked twice, it stops once");
                assert!(slot.progress().unwrap().fraction < 1.0);
            }
            self.0.chain.read_block(block)
        }
        fn holds(&self, block: &ChainBlock) -> bool {
            self.0.chain.holds(block)
        }
        fn latest_time_up_to(&self, height: i32) -> Option<u32> {
            self.0.chain.latest_time_up_to(height)
        }
    }

    /// A chain whose block at height 5 leaves it as soon as it is read.
    struct LosingChain<'paid> {
        paid: &'paid PaidTenTimes,
        has_lost_it: Cell<bool>,
    }

    impl WalletChain for LosingChain<'_> {
        fn tip(&self) -> Option<ChainBlock> {
            self.paid.chain.tip()
        }
        fn active_at(&self, height: i32) -> Option<ChainBlock> {
            self.paid.chain.active_at(height)
        }
        fn active_height_of(&self, block_hash: &BlockHash) -> Option<i32> {
            let height = self.paid.chain.active_height_of(block_hash);
            height.filter(|height| *height != 5 || !self.has_lost_it.get())
        }
        fn block_of(&self, block_hash: &BlockHash) -> Option<ChainBlock> {
            self.paid.chain.block_of(block_hash)
        }
        fn first_block_from_time(&self, time_seconds: i64) -> Option<ChainBlock> {
            self.paid.chain.first_block_from_time(time_seconds)
        }
        fn read_block(&self, block: &ChainBlock) -> Result<Block, BlockUnavailable> {
            self.has_lost_it
                .set(self.has_lost_it.get() || block.height == 5);
            self.paid.chain.read_block(block)
        }
        fn holds(&self, block: &ChainBlock) -> bool {
            self.paid.chain.holds(block)
        }
        fn latest_time_up_to(&self, height: i32) -> Option<u32> {
            self.paid.chain.latest_time_up_to(height)
        }
    }

    /// The wallet was, or will be, told that it left: what it paid is not in the chain.
    #[test]
    fn breaking_a_block_that_leaves_the_chain_once_read_gives_nothing() {
        let paid = PaidTenTimes::new();
        let chain = LosingChain {
            paid: &paid,
            has_lost_it: Cell::new(false),
        };
        let rescan = paid.loaded.rescan().reserve().unwrap();

        rescan
            .read_blocks(&paid.loaded, &chain, 0..=10, NOW)
            .unwrap();

        assert_eq!(paid.known_heights(), [1, 2, 3, 4, 6, 7, 8, 9, 10]);
    }

    /// A chain that notes, at each block read, whether another caller could have the wallet.
    struct WatchedChain<'paid> {
        paid: &'paid PaidTenTimes,
        blocks_read_under_lock: Cell<u32>,
        blocks_read: Cell<u32>,
    }

    impl WalletChain for WatchedChain<'_> {
        fn tip(&self) -> Option<ChainBlock> {
            self.paid.chain.tip()
        }
        fn active_at(&self, height: i32) -> Option<ChainBlock> {
            self.paid.chain.active_at(height)
        }
        fn active_height_of(&self, block_hash: &BlockHash) -> Option<i32> {
            self.paid.chain.active_height_of(block_hash)
        }
        fn block_of(&self, block_hash: &BlockHash) -> Option<ChainBlock> {
            self.paid.chain.block_of(block_hash)
        }
        fn first_block_from_time(&self, time_seconds: i64) -> Option<ChainBlock> {
            self.paid.chain.first_block_from_time(time_seconds)
        }
        fn read_block(&self, block: &ChainBlock) -> Result<Block, BlockUnavailable> {
            self.blocks_read.set(self.blocks_read.get() + 1);
            if self.paid.loaded.try_lock().is_none() {
                self.blocks_read_under_lock
                    .set(self.blocks_read_under_lock.get() + 1);
            }
            assert!(self.paid.loaded.is_catching_up());
            self.paid.chain.read_block(block)
        }
        fn holds(&self, block: &ChainBlock) -> bool {
            self.paid.chain.holds(block)
        }
        fn latest_time_up_to(&self, height: i32) -> Option<u32> {
            self.paid.chain.latest_time_up_to(height)
        }
    }

    /// The events of the node wait for the wallet, and the node for its events.
    #[test]
    fn breaking_a_wallet_that_catches_up_is_not_held_while_it_reads_its_blocks() {
        let mut paid = PaidTenTimes::new();
        for _ in 0..5 {
            paid.chain.mine(Vec::new());
        }
        let chain = WatchedChain {
            paid: &paid,
            blocks_read_under_lock: Cell::new(0),
            blocks_read: Cell::new(0),
        };

        let last_block = paid.loaded.catch_up(&chain, NOW).unwrap().last_block();

        assert_eq!(chain.blocks_read_under_lock.get(), 0);
        assert_eq!(chain.blocks_read.get(), 5);
        assert_eq!(last_block.unwrap().height, 15);
        assert!(!paid.loaded.is_catching_up());
    }

    #[test]
    fn breaking_a_rescan_aborted_stops_and_keeps_what_it_found() {
        let paid = PaidTenTimes::new();
        let rescan = paid.loaded.rescan().reserve().unwrap();

        let report = rescan
            .read_blocks(&paid.loaded, &AbortingChain(&paid), 0..=10, NOW)
            .unwrap();

        assert_eq!(report.end, RescanEnd::Aborted);
        assert_eq!(report.last_read_height, Some(5));
        assert_eq!(paid.known_heights(), [1, 2, 3, 4, 5]);
    }

    #[test]
    fn derived_one_rescan_runs_at_a_time_and_leaves_its_place() {
        let slot = RescanSlot::default();
        assert_eq!(slot.progress(), None);
        assert!(!slot.abort());

        let first = slot.reserve().unwrap();
        assert!(slot.reserve().is_none());
        assert!(slot.progress().is_some());
        drop(first);

        assert!(slot.reserve().is_some());
        assert_eq!(slot.progress(), None);
    }
}
