//! The wallet brought up to the node's active chain before it answers.

use std::collections::HashMap;
use std::fmt;

use bitcoin2050_primitives::constants::MAX_BLOCK_WEIGHT_UNITS;
use bitcoin2050_primitives::{Block, BlockHash, Hash256, Txid};

use super::block_trail::BlockTrail;
use super::sync::{BlockDate, BlockFacts};
use super::transaction::TransactionState;
use super::watched_scripts::{FilterAnswer, WatchedScripts};
use super::{LastBlock, Standing, Wallet, WalletError};

/// How far before its birth time a wallet scans, in seconds.
pub(in crate::wallet) const TIMESTAMP_WINDOW_SECONDS: i64 = 2 * 60 * 60;

/// Where a wallet that has read no block goes on: the first block names this one as its parent.
const BEFORE_THE_FIRST_BLOCK: LastBlock = LastBlock {
    block_hash: BlockHash::from_hash(Hash256::from_bytes([0; 32])),
    height: -1,
};

/// What a wallet takes in one write at most: as many payments as a full block has, so that nobody waits for it longer than for one of those, and a
/// few dozen blocks when they are small.
const MOST_TRANSACTIONS_TOGETHER: usize = 4_000;
const MOST_BLOCKS_TOGETHER: usize = 64;
/// Once the blocks read have as many bytes as the largest one may, no other is read before the wallet has them: they are held in memory until then,
/// and a heavy block may have a single payment.
const MOST_BYTES_TOGETHER: u64 = MAX_BLOCK_WEIGHT_UNITS;

/// The error when a wallet would need blocks the node pruned.
pub const BEYOND_PRUNED_DATA: &str = "Prune: last wallet synchronisation goes beyond pruned data. You need to -reindex (download the whole blockchain again in case of a pruned node)";

/// A block of the node's chain, as the wallet locates it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainBlock {
    /// Its hash.
    pub block_hash: BlockHash,
    pub height: i32,
    /// Its parent's hash.
    pub previous_hash: BlockHash,
}

/// Why a block the wallet needs cannot be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockUnavailable {
    /// Its data is pruned, or was never held.
    Pruned,
    /// The block files refused it, with their reason.
    Unreadable(String),
}

/// The node's chain, as a wallet reads it.
pub trait WalletChain {
    /// The active tip, once the chain is published.
    fn tip(&self) -> Option<ChainBlock>;

    /// The active block at `height`.
    fn active_at(&self, height: i32) -> Option<ChainBlock>;

    /// The height of `block_hash` when it is on the active chain.
    fn active_height_of(&self, block_hash: &BlockHash) -> Option<i32>;

    /// The height of each of `block_hashes` that is on the active chain, all asked at once: the chain does not move between two of them.
    fn active_heights_of(&self, block_hashes: &[BlockHash]) -> Vec<Option<i32>> {
        let one_by_one = block_hashes
            .iter()
            .map(|block_hash| self.active_height_of(block_hash));
        one_by_one.collect()
    }

    /// The block `block_hash`, on the active chain or off it.
    fn block_of(&self, block_hash: &BlockHash) -> Option<ChainBlock>;

    /// Where the block `block_hash` is, when the active chain goes to it from its tip: the node started behind where it was.
    fn block_to_come(&self, _block_hash: &BlockHash) -> Option<LastBlock> {
        None
    }

    /// The first active block whose time, or an earlier block's, reaches `time_seconds`.
    fn first_block_from_time(&self, time_seconds: i64) -> Option<ChainBlock>;

    /// The block's transactions, read from the node's block files.
    ///
    /// # Errors
    ///
    /// [`BlockUnavailable`].
    fn read_block(&self, block: &ChainBlock) -> Result<Block, BlockUnavailable>;

    /// Whether the node still has the bytes of `block`.
    fn holds(&self, block: &ChainBlock) -> bool;

    /// The latest time of the active blocks up to `height`, in seconds since 1970.
    fn latest_time_up_to(&self, height: i32) -> Option<u32>;

    /// Whether the node keeps a filter of each block, which tells a wallet the blocks it may pass over.
    fn has_block_filters(&self) -> bool {
        false
    }

    /// Whether the node has the filter of `block`: it makes it a little after it connects the block.
    fn has_filter_of(&self, _block: &ChainBlock) -> bool {
        false
    }

    /// Whether `block` may have one of `scripts`, as its filter tells; `None` without a filter of it.
    fn may_have_one_of(&self, _block: &ChainBlock, _scripts: &[Vec<u8>]) -> Option<bool> {
        None
    }

    /// Whether a scan under way is to stop before its next block: the node shuts down, or the
    /// wallet is being unloaded.
    fn is_scan_abandoned(&self) -> bool {
        false
    }
}

/// Dates old blocks read one after the other ([`BlockDate::ReadBack`]).
#[derive(Debug)]
pub(in crate::wallet) struct OldBlockDates {
    latest_time_seconds: u32,
    /// Blocks were passed over since the last one read: their times count too.
    are_some_passed_over: bool,
}

impl OldBlockDates {
    /// For blocks read from `first_height` on.
    pub(in crate::wallet) fn from_height(
        chain: &dyn WalletChain,
        first_height: i32,
    ) -> OldBlockDates {
        let height_before = first_height.saturating_sub(1);
        OldBlockDates {
            latest_time_seconds: chain.latest_time_up_to(height_before).unwrap_or(0),
            are_some_passed_over: false,
        }
    }

    pub(in crate::wallet) const fn pass_over_one(&mut self) {
        self.are_some_passed_over = true;
    }

    /// The date of the next block that is read, at `height`.
    pub(in crate::wallet) fn date_of(
        &mut self,
        chain: &dyn WalletChain,
        height: i32,
        block: &Block,
    ) -> BlockDate {
        if self.are_some_passed_over {
            *self = OldBlockDates::from_height(chain, height);
        }
        self.latest_time_seconds = self.latest_time_seconds.max(block.header.time);
        BlockDate::ReadBack {
            latest_time_seconds: self.latest_time_seconds,
        }
    }
}

/// What a catch-up did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CatchUp {
    /// The node has not published its chain yet: nothing to do.
    ChainNotPublished,
    /// The wallet was already at the tip.
    AlreadySynced,
    /// The wallet connected `block_count` blocks from `first_height`.
    Scanned {
        /// The first block connected.
        first_height: i32,
        /// How many.
        block_count: u32,
    },
}

/// Why a wallet could not catch up.
#[derive(Debug)]
pub enum CatchUpError {
    /// The block at `height`, which the wallet needs, is pruned ([`BEYOND_PRUNED_DATA`]).
    BeyondPrunedData {
        /// The first block missing.
        height: i32,
    },
    /// The block at `height` could not be read or decoded.
    Unreadable {
        /// The block.
        height: i32,
        /// What the files or the decoder said.
        reason: String,
    },
    /// The wallet's store refused a write.
    Wallet(WalletError),
    /// The scan stopped before the tip, the node shutting down or the wallet being unloaded
    /// ([`WalletChain::is_scan_abandoned`]).
    Abandoned,
}

impl fmt::Display for CatchUpError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CatchUpError::BeyondPrunedData { height } => {
                write!(formatter, "{BEYOND_PRUNED_DATA} (block {height})")
            }
            CatchUpError::Unreadable { height, reason } => {
                write!(
                    formatter,
                    "the block at height {height} was not read: {reason}"
                )
            }
            CatchUpError::Wallet(error) => {
                write!(formatter, "{error}")
            }
            CatchUpError::Abandoned => formatter.write_str("the scan stopped before the tip"),
        }
    }
}

impl std::error::Error for CatchUpError {}

impl From<WalletError> for CatchUpError {
    fn from(error: WalletError) -> CatchUpError {
        CatchUpError::Wallet(error)
    }
}

/// The blocks a wallet has not processed, read one after the other. No wallet is needed to read
/// them: it is free for the others meanwhile ([`Wallet::connect_missed_blocks`]).
#[derive(Debug)]
pub(in crate::wallet) struct MissedBlocks {
    next_height: i32,
    last_height: i32,
    dates: OldBlockDates,
    /// The scripts of the wallet, when it may pass over the blocks that have none.
    watched: Option<WatchedScripts>,
    /// How many blocks the next write takes at most: one at first, so that a wallet a little behind has each as soon as it is read, then twice as
    /// many each time.
    next_most_blocks: usize,
}

/// A block a wallet missed.
#[derive(Debug)]
pub(in crate::wallet) struct MissedBlock {
    pub(in crate::wallet) located: ChainBlock,
    pub(in crate::wallet) content: MissedContent,
}

/// What a wallet has to look at in a block it missed.
#[derive(Debug)]
pub(in crate::wallet) enum MissedContent {
    Read {
        date: BlockDate,
        block: Block,
    },
    /// Nothing: the filter of the block has none of the scripts that the wallet had when it was asked.
    PassedOver,
}

impl MissedBlock {
    /// The block as the wallet sees it.
    pub(in crate::wallet) fn facts(&self) -> BlockFacts<'_> {
        let (date, transactions) = match &self.content {
            MissedContent::Read { date, block } => (*date, block.transactions.as_slice()),
            MissedContent::PassedOver => (BlockDate::OF_NO_PAYMENT, [].as_slice()),
        };
        BlockFacts {
            block_hash: self.located.block_hash,
            height: self.located.height,
            previous_hash: self.located.previous_hash,
            date,
            transactions,
        }
    }

    const fn is_passed_over(&self) -> bool {
        matches!(self.content, MissedContent::PassedOver)
    }
}

/// Blocks read one after the other, for one write of the wallet: it waits for the disk once, and not after each of them.
#[derive(Debug)]
pub(in crate::wallet) struct BlocksTogether {
    blocks: Vec<MissedBlock>,
    most_blocks: usize,
    transaction_count: usize,
    byte_count: u64,
}

impl BlocksTogether {
    /// As many blocks as one write takes.
    pub(in crate::wallet) fn for_one_write() -> BlocksTogether {
        BlocksTogether::of_at_most(MOST_BLOCKS_TOGETHER)
    }

    fn of_at_most(most_blocks: usize) -> BlocksTogether {
        BlocksTogether {
            blocks: Vec::new(),
            most_blocks,
            transaction_count: 0,
            byte_count: 0,
        }
    }

    pub(in crate::wallet) fn push(&mut self, block: MissedBlock) {
        if let MissedContent::Read { block: read, .. } = &block.content {
            let transaction_count = read.transactions.len();
            self.transaction_count = self.transaction_count.saturating_add(transaction_count);
            let byte_count = u64::try_from(read.total_size_bytes()).unwrap_or(u64::MAX);
            self.byte_count = self.byte_count.saturating_add(byte_count);
        }
        self.blocks.push(block);
    }

    /// Whether the wallet is to take them before another is read.
    pub(in crate::wallet) fn is_full(&self) -> bool {
        self.blocks.len() >= self.most_blocks
            || self.transaction_count >= MOST_TRANSACTIONS_TOGETHER
            || self.byte_count >= MOST_BYTES_TOGETHER
    }

    pub(in crate::wallet) fn is_empty(&self) -> bool {
        self.blocks.is_empty()
    }

    pub(in crate::wallet) fn blocks(&self) -> &[MissedBlock] {
        &self.blocks
    }
}

/// What brings a wallet to the tip.
#[derive(Debug)]
pub(in crate::wallet) enum CatchUpNeed {
    /// Nothing to read.
    Done(CatchUp),
    /// Blocks to read and connect.
    Blocks(MissedBlocks),
}

impl MissedBlocks {
    fn between(first_height: i32, last_height: i32, dates: OldBlockDates) -> MissedBlocks {
        MissedBlocks {
            next_height: first_height,
            last_height,
            dates,
            watched: None,
            next_most_blocks: 1,
        }
    }

    /// The same blocks, those whose filter has none of `watched` passed over.
    fn passing_over_those_without(self, watched: Option<WatchedScripts>) -> MissedBlocks {
        MissedBlocks { watched, ..self }
    }

    /// Whether the filters of these blocks are asked before the blocks are read.
    pub(in crate::wallet) const fn uses_filters(&self) -> bool {
        self.watched.is_some()
    }

    /// The scripts that these blocks were asked for, if they were.
    pub(in crate::wallet) const fn watched(&self) -> Option<&WatchedScripts> {
        self.watched.as_ref()
    }

    /// The next block, when others are to be read after it.
    pub(in crate::wallet) fn first_of_several(
        &self,
        chain: &dyn WalletChain,
    ) -> Option<ChainBlock> {
        let are_several = self.next_height < self.last_height;
        are_several.then(|| self.next_block(chain)).flatten()
    }

    /// How many blocks are still to be read.
    pub(in crate::wallet) fn count(&self) -> i32 {
        let after_the_last = self.last_height.saturating_add(1);
        after_the_last.saturating_sub(self.next_height)
    }

    /// Where the next block to read is; `None` past the last one.
    fn next_block(&self, chain: &dyn WalletChain) -> Option<ChainBlock> {
        if self.next_height > self.last_height {
            return None;
        }
        chain.active_at(self.next_height)
    }

    /// Nothing to read, for a wallet that has still to look for its place in a chain whose tip was at `tip_height`.
    fn none_after(tip_height: i32) -> MissedBlocks {
        let dates = OldBlockDates {
            latest_time_seconds: 0,
            are_some_passed_over: false,
        };
        MissedBlocks::between(tip_height.saturating_add(1), tip_height, dates)
    }

    /// The next blocks for one write of the wallet; `None` past the last one, or when the active chain became shorter meanwhile.
    ///
    /// # Errors
    ///
    /// [`CatchUpError`]: the scan is told to stop, or the next block cannot be read. The blocks read before it are given first: the error comes when
    /// it is asked again.
    pub(in crate::wallet) fn read_next_together(
        &mut self,
        chain: &dyn WalletChain,
    ) -> Result<Option<BlocksTogether>, CatchUpError> {
        let mut together = BlocksTogether::of_at_most(self.next_most_blocks);
        let twice_as_many = self.next_most_blocks.saturating_mul(2);
        self.next_most_blocks = twice_as_many.min(MOST_BLOCKS_TOGETHER);
        while !together.is_full() {
            match self.read_next(chain) {
                Ok(Some(block)) => together.push(block),
                Err(error) if together.is_empty() => return Err(error),
                Ok(None) | Err(_) => break,
            }
        }
        Ok((!together.is_empty()).then_some(together))
    }

    /// The next block; `None` past the last one, or when the active chain became shorter meanwhile.
    ///
    /// # Errors
    ///
    /// [`CatchUpError`]: the scan is told to stop, or the block cannot be read.
    fn read_next(&mut self, chain: &dyn WalletChain) -> Result<Option<MissedBlock>, CatchUpError> {
        if chain.is_scan_abandoned() {
            return Err(CatchUpError::Abandoned);
        }
        let Some(located) = self.next_block(chain) else {
            return Ok(None);
        };
        let content = self.content_of(chain, &located)?;
        self.next_height = located.height.saturating_add(1);
        Ok(Some(MissedBlock { located, content }))
    }

    fn content_of(
        &mut self,
        chain: &dyn WalletChain,
        located: &ChainBlock,
    ) -> Result<MissedContent, CatchUpError> {
        if let Some(watched) = &self.watched
            && watched.answer_for(chain, located) == FilterAnswer::PassOver
        {
            self.dates.pass_over_one();
            return Ok(MissedContent::PassedOver);
        }
        let block = chain
            .read_block(located)
            .map_err(|unavailable| unavailable_error(unavailable, located.height))?;
        let date = self.dates.date_of(chain, located.height, &block);
        Ok(MissedContent::Read { date, block })
    }
}

impl Wallet {
    /// Connects every active block the wallet has not processed, up to the tip.
    ///
    /// # Errors
    ///
    /// [`CatchUpError`]: the wallet keeps the blocks it connected before the failure.
    pub fn catch_up(&mut self, chain: &dyn WalletChain, now: u32) -> Result<CatchUp, CatchUpError> {
        let mut missed = match self.start_catch_up(chain)? {
            CatchUpNeed::Done(outcome) => return Ok(outcome),
            CatchUpNeed::Blocks(missed) => missed,
        };
        let first_height = missed.next_height;
        let mut block_count: u32 = 0;
        loop {
            let read = match missed.read_next_together(chain) {
                Ok(read) => read,
                Err(error) => {
                    self.keep_last_block()?;
                    return Err(error);
                }
            };
            let Some(together) = read else {
                break;
            };
            let connected_count = self.connect_missed_blocks(&together, missed.watched(), now)?;
            block_count = block_count.saturating_add(connected_count);
            if connected_count == 0 {
                break;
            }
        }
        Ok(CatchUp::Scanned {
            first_height,
            block_count,
        })
    }

    /// Whether the wallet has looked where its transactions are in the chain.
    #[must_use]
    pub fn standing(&self) -> Standing {
        self.standing
    }

    /// Attaches the wallet to the active chain, its last block the one before those it must read.
    ///
    /// # Errors
    ///
    /// [`CatchUpError::Wallet`].
    pub(in crate::wallet) fn start_catch_up(
        &mut self,
        chain: &dyn WalletChain,
    ) -> Result<CatchUpNeed, CatchUpError> {
        let Some(tip) = chain.tip() else {
            return Ok(CatchUpNeed::Done(CatchUp::ChainNotPublished));
        };
        let Some(last_block) = self.last_block else {
            self.set_last_block(Some(LastBlock {
                block_hash: tip.block_hash,
                height: tip.height,
            }))?;
            return Ok(CatchUpNeed::Done(CatchUp::AlreadySynced));
        };
        if self.standing == Standing::Placed && last_block.block_hash == tip.block_hash {
            return Ok(CatchUpNeed::Done(CatchUp::AlreadySynced));
        }
        let last_read = self.read_ahead.unwrap_or(last_block);
        let joined =
            self.write_together(|wallet| wallet.join_chain(chain, last_read.block_hash))?;
        let Some(first_height) = joined else {
            return Ok(CatchUpNeed::Blocks(MissedBlocks::none_after(tip.height)));
        };
        self.standing = Standing::Placed;
        if self.read_ahead.is_some() {
            // It has read what the node has connected, and what it connects meanwhile.
            return Ok(CatchUpNeed::Done(CatchUp::Scanned {
                first_height,
                block_count: 0,
            }));
        }
        // The chain may have grown, or turned, while it was asked.
        let last_height = chain.tip().map_or(tip.height, |tip| tip.height);
        let dates = OldBlockDates::from_height(chain, first_height);
        let missed = MissedBlocks::between(first_height, last_height, dates);
        // A wallet that follows the chain is told of each block before its filter is made, and reads it.
        let is_first_known = missed
            .next_block(chain)
            .is_some_and(|first| chain.has_filter_of(&first));
        let watched = is_first_known
            .then(|| WatchedScripts::when_useful_to(self, chain))
            .flatten();
        Ok(CatchUpNeed::Blocks(
            missed.passing_over_those_without(watched),
        ))
    }

    /// Finds where the wallet stands in the active chain, takes that block for its last one, and places its transactions among the blocks up to it:
    /// gives the first block to read. When its last block left the chain, the file is told so along with what it changes for the payments: a wallet
    /// loaded again must not take that block for read once it comes back.
    ///
    /// When the node has that last block to connect again, nothing is undone: the wallet follows it up to there with what it knows.
    ///
    /// The chain may move meanwhile. The transactions are placed in one state of it, which goes through the junction: `None`, and nothing changed, when
    /// it does not any more. A block above the junction is not taken for read, whatever the chain says of it by then: it is read next.
    fn join_chain(
        &mut self,
        chain: &dyn WalletChain,
        last_block_hash: BlockHash,
    ) -> Result<Option<i32>, WalletError> {
        // Asked first: a block that is connected meanwhile is then the junction.
        let to_come = chain.block_to_come(&last_block_hash);
        let mut trail = self.trail.clone();
        trail.place(&|block_hash| chain.active_height_of(block_hash));
        let junction = self.junction_with(chain, last_block_hash, &trail);
        let Some(heights) = junction.heights_up_to_it(chain, &self.blocks_of_transactions()) else {
            return Ok(None);
        };
        self.trail = trail;
        self.read_ahead = to_come;
        self.move_last_block_to(junction.last_read);
        let back_in_their_blocks =
            self.place_transactions(&|block_hash| heights.get(block_hash).copied());
        for txid in &back_in_their_blocks {
            self.write_transaction(txid)?;
        }
        if self.standing == Standing::Unplaced || !back_in_their_blocks.is_empty() {
            self.mark_rivals_of_payments_in_blocks()?;
        }
        if self.read_ahead.is_none() {
            self.abandon_lost_coinbases()?;
            if junction.has_last_block_left {
                self.keep_last_block()?;
            }
        }
        Ok(Some(junction.last_read.height.saturating_add(1)))
    }

    /// A block that is in the chain again is not read again: what the wallet made meanwhile in the place of a payment that it holds lost.
    fn mark_rivals_of_payments_in_blocks(&mut self) -> Result<(), WalletError> {
        let mut with_rivals = Vec::new();
        for payment in self.transactions().values() {
            let TransactionState::Confirmed {
                block_hash,
                block_height,
                ..
            } = payment.state
            else {
                continue;
            };
            let spenders = self.spenders_of_the_coins_of(&payment.transaction);
            if spenders.iter().any(|spender| *spender != payment.txid) {
                with_rivals.push((payment.transaction.clone(), block_hash, block_height));
            }
        }
        for (transaction, block_hash, block_height) in with_rivals {
            self.mark_conflicts_of(&transaction, transaction.txid(), block_hash, block_height)?;
        }
        Ok(())
    }

    /// The coins of the blocks that left the chain while the wallet was not told of them are gone, with what was paid with
    /// them; a block that comes back brings its own back.
    fn abandon_lost_coinbases(&mut self) -> Result<(), WalletError> {
        let lost = TransactionState::Inactive {
            is_abandoned: false,
        };
        let coinbases: Vec<Txid> = self
            .transactions()
            .iter()
            .filter(|(_, transaction)| transaction.is_coinbase() && transaction.state == lost)
            .map(|(txid, _)| *txid)
            .collect();
        for coinbase in coinbases {
            self.abandon_with_descendants(coinbase)?;
        }
        Ok(())
    }

    /// Connects `together`, in one write, up to the first that does not follow the wallet's last block: that one moved while they were read, or the
    /// chain turned. A block passed over for `watched` stops it too, once the wallet has derived other scripts: its filter is to be asked for them.
    /// How many were connected.
    ///
    /// # Errors
    ///
    /// [`WalletError::Store`]: none of them is then connected.
    pub(in crate::wallet) fn connect_missed_blocks(
        &mut self,
        together: &BlocksTogether,
        watched: Option<&WatchedScripts>,
        now: u32,
    ) -> Result<u32, WalletError> {
        self.write_together(|wallet| {
            let mut connected_count: u32 = 0;
            for missed in together.blocks() {
                let is_to_be_asked_again = missed.is_passed_over()
                    && watched.is_none_or(|watched| !watched.are_all_of(wallet));
                if is_to_be_asked_again || !wallet.is_followed_by(&missed.located) {
                    break;
                }
                wallet.connect_within_a_write(&missed.facts(), now)?;
                connected_count = connected_count.saturating_add(1);
            }
            Ok(connected_count)
        })
    }

    fn is_followed_by(&self, block: &ChainBlock) -> bool {
        self.last_block
            .is_some_and(|last_block| last_block.block_hash == block.previous_hash)
    }

    /// The first block a catch-up would need and the node no longer has, once the wallet is attached
    /// to the chain.
    #[must_use]
    pub fn first_block_missing(&self, chain: &dyn WalletChain) -> Option<ChainBlock> {
        let tip = chain.tip()?;
        let last_block = self.last_block?;
        if last_block.block_hash == tip.block_hash {
            return None;
        }
        let junction = self.junction_with(chain, last_block.block_hash, &self.trail);
        let first_height = junction.last_read.height.saturating_add(1);
        (first_height..=tip.height)
            .map_while(|height| chain.active_at(height))
            .find(|block| !chain.holds(block))
    }

    /// Where the wallet, whose last block was `last_block_hash`, goes on in `chain`: the fork of that block, or the highest block that the wallet
    /// remembers there, in `trail`, when the node does not know it. No block older than its first key can pay it: the last of those counts as read.
    fn junction_with(
        &self,
        chain: &dyn WalletChain,
        last_block_hash: BlockHash,
        trail: &BlockTrail,
    ) -> Junction {
        let met_at = fork_of(chain, last_block_hash).or_else(|| trail.last_placed());
        let last_read = met_at.unwrap_or(BEFORE_THE_FIRST_BLOCK);
        let last_too_old = self.last_block_before_its_keys(chain);
        Junction {
            last_read: last_too_old
                .filter(|too_old| too_old.height > last_read.height)
                .unwrap_or(last_read),
            has_last_block_left: met_at.is_none_or(|block| block.block_hash != last_block_hash),
        }
    }

    /// The last block of `chain` that is older than the wallet's first key: the tip when all are.
    fn last_block_before_its_keys(&self, chain: &dyn WalletChain) -> Option<LastBlock> {
        let birth_time_seconds = i64::try_from(self.birth_time?).unwrap_or(i64::MAX);
        let earliest_time = birth_time_seconds.saturating_sub(TIMESTAMP_WINDOW_SECONDS);
        let Some(first_to_read) = chain.first_block_from_time(earliest_time) else {
            return chain.tip().map(|tip| LastBlock {
                block_hash: tip.block_hash,
                height: tip.height,
            });
        };
        Some(LastBlock {
            block_hash: first_to_read.previous_hash,
            height: first_to_read.height.saturating_sub(1),
        })
    }
}

/// Where a wallet goes on in a chain.
#[derive(Debug, Clone, Copy)]
struct Junction {
    /// The last block it has read, or has no need to: the one after is the first to read.
    last_read: LastBlock,
    /// Whether the block that was its last one is not in the chain.
    has_last_block_left: bool,
}

impl Junction {
    /// The heights of those of `block_hashes` that `chain` has up to the junction; `None` when it does not go through it any more.
    fn heights_up_to_it(
        &self,
        chain: &dyn WalletChain,
        block_hashes: &[BlockHash],
    ) -> Option<HashMap<BlockHash, i32>> {
        if self.last_read == BEFORE_THE_FIRST_BLOCK {
            return Some(HashMap::new());
        }
        let mut asked = vec![self.last_read.block_hash];
        asked.extend_from_slice(block_hashes);
        let mut answers = asked
            .iter()
            .zip(chain.active_heights_of(&asked))
            .filter_map(|(block_hash, height)| Some((*block_hash, height?)));
        let (first_found, _) = answers.next()?;
        if first_found != self.last_read.block_hash {
            return None;
        }
        let up_to_it = answers.filter(|(_, height)| *height <= self.last_read.height);
        Some(up_to_it.collect())
    }
}

/// The block where the chain of `block_hash` meets the active chain, walking its parents back.
fn fork_of(chain: &dyn WalletChain, block_hash: BlockHash) -> Option<LastBlock> {
    let mut current_hash = block_hash;
    let mut child_height = i32::MAX;
    loop {
        if let Some(height) = chain.active_height_of(&current_hash) {
            return Some(LastBlock {
                block_hash: current_hash,
                height,
            });
        }
        let stale_block = chain.block_of(&current_hash)?;
        if stale_block.height >= child_height {
            return None;
        }
        child_height = stale_block.height;
        current_hash = stale_block.previous_hash;
    }
}

fn unavailable_error(unavailable: BlockUnavailable, height: i32) -> CatchUpError {
    match unavailable {
        BlockUnavailable::Pruned => CatchUpError::BeyondPrunedData { height },
        BlockUnavailable::Unreadable(reason) => CatchUpError::Unreadable { height, reason },
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{Block, BlockHash, Hash256, OutPoint, Transaction, Txid};

    use super::*;
    use crate::chain::ChainName;
    use crate::rpc::json::hex_string;
    use crate::wallet::descriptor::parse::{ChecksumRequirement, parse};
    use crate::wallet::keys::PrivateKey;
    use crate::wallet::model::addresses::DescriptorImport;
    use crate::wallet::model::test_support::{
        CREATION_TIME_SECONDS, CountedWrites, TestChain, foreign_script, joining, loaded_again,
        payment, receiving_script, test_wallet, wallet_with_counted_writes,
    };

    const NOW: u32 = 1_800_000_100;

    /// A block of the chain, as it was given the first time.
    type BlockAgain = (ChainBlock, Block);

    #[test]
    fn passing_a_wallet_behind_the_chain_finds_a_payment_in_the_blocks_it_missed() {
        let mut chain = TestChain::new();
        let mut wallet = test_wallet();
        wallet.catch_up(&chain, NOW).unwrap();
        let script = receiving_script(&mut wallet);
        let paid = payment(&[], &[(script, 25_000)]);
        let paid_txid = paid.txid();
        let mined = chain.mine(vec![paid]);

        let outcome = wallet.catch_up(&chain, NOW).unwrap();

        assert_eq!(
            outcome,
            CatchUp::Scanned {
                first_height: 1,
                block_count: 1
            }
        );
        assert_eq!(
            wallet.transactions()[&paid_txid].state,
            TransactionState::Confirmed {
                block_hash: mined.block_hash,
                block_height: 1,
                position_in_block: 1,
            }
        );
        assert_eq!(wallet.last_block().unwrap().block_hash, mined.block_hash);
    }

    /// A node cut off right after goes on from there: its files may not have the blocks before for long.
    #[test]
    fn derived_the_file_names_the_block_of_a_payment_as_soon_as_it_is_read() {
        let mut chain = TestChain::new();
        let mut wallet = test_wallet();
        wallet.catch_up(&chain, NOW).unwrap();
        let script = receiving_script(&mut wallet);
        let paid = chain.mine(vec![payment(&[], &[(script, 25_000)])]);
        chain.mine(Vec::new());

        wallet.catch_up(&chain, NOW).unwrap();

        let in_the_file = loaded_again(&wallet).last_block().unwrap();
        assert_eq!(in_the_file.block_hash, paid.block_hash);
    }

    /// Its keys were made at different times: a wallet read from its file looks as far back as the oldest one may have been paid.
    #[test]
    fn derived_a_wallet_read_again_is_as_old_as_its_oldest_key() {
        const OLD_KEY_SECONDS: u64 = CREATION_TIME_SECONDS - 86_400;
        let mut wallet = test_wallet();
        let old_key = PrivateKey::from_bytes(&[7; 32], true).unwrap();
        let public_key = hex_string(&old_key.public_key().to_bytes());
        let text = format!("wpkh({public_key})");
        let mut parsed = parse(&text, ChainName::Regtest, ChecksumRequirement::Optional).unwrap();
        let import = DescriptorImport {
            descriptor: parsed.descriptors.remove(0),
            keys: parsed.keys,
            range: (0, 1, 0),
            creation_time: OLD_KEY_SECONDS,
            label: String::new(),
            is_internal: false,
        };
        wallet.import_descriptor(&import).unwrap();

        assert_eq!(loaded_again(&wallet).birth_time(), Some(OLD_KEY_SECONDS));
    }

    /// The wallet is told of none of the blocks that left, only that others took their place: what was paid with their
    /// coins is abandoned with them, and the block that comes back brings its coins back.
    #[test]
    fn derived_what_was_paid_with_the_coins_of_blocks_it_did_not_see_leave_is_abandoned() {
        let mut chain = TestChain::new();
        let mut wallet = test_wallet();
        wallet.catch_up(&chain, NOW).unwrap();
        let script = receiving_script(&mut wallet);
        let orphan = chain.mine_coinbase_to(&script, 50);
        let coinbase = chain.read_block(&orphan).unwrap().transactions[0].txid();
        wallet.catch_up(&chain, NOW).unwrap();
        let coin = OutPoint {
            txid: coinbase,
            output_index: 0,
        };
        let spending = payment(&[coin], &[(foreign_script(), 40)]);
        wallet.transaction_added_to_mempool(&spending, NOW).unwrap();

        chain.disconnect_tip();
        chain.mine(Vec::new());
        chain.mine(Vec::new());
        wallet.catch_up(&chain, NOW).unwrap();

        let abandoned = TransactionState::Inactive { is_abandoned: true };
        for lost in [coinbase, spending.txid()] {
            assert_eq!(wallet.transactions()[&lost].state, abandoned);
        }
    }

    /// A chain whose last blocks pay the wallet, which read them; then the node is cut off, and comes back without them.
    fn cut_off_after_payments(block_count: i32) -> (TestChain, Wallet, Vec<Txid>, Vec<BlockAgain>) {
        let mut chain = TestChain::new();
        let mut wallet = test_wallet();
        wallet.catch_up(&chain, NOW).unwrap();
        let mut paid = Vec::new();
        for amount_sats in 1..=i64::from(block_count) {
            let script = receiving_script(&mut wallet);
            let payment = payment(&[], &[(script, amount_sats * 1_000)]);
            paid.push(payment.txid());
            chain.mine(vec![payment]);
        }
        wallet.catch_up(&chain, NOW).unwrap();
        let mut blocks: Vec<BlockAgain> = paid.iter().map(|_| chain.disconnect_tip()).collect();
        blocks.reverse();
        chain.forget_stale_blocks();
        wallet.attach_to_chain(&|block_hash| chain.active_height_of(block_hash));
        (chain, wallet, paid, blocks)
    }

    fn confirmed_in(wallet: &Wallet, txid: &Txid) -> Option<i32> {
        match wallet.transactions()[txid].state {
            TransactionState::Confirmed { block_height, .. } => Some(block_height),
            _ => None,
        }
    }

    /// The state of the chain is older than the wallet once the node is cut off. Its blocks are given again before the wallet compares itself to the
    /// chain: what they paid is confirmed again, though none of them is read.
    #[test]
    fn breaking_payments_of_blocks_given_again_after_a_cut_are_confirmed_again() {
        let (mut chain, mut wallet, paid, blocks) = cut_off_after_payments(3);
        assert_eq!(
            paid.iter().find_map(|txid| confirmed_in(&wallet, txid)),
            None
        );
        for block in blocks {
            chain.connect_again(block);
        }

        wallet.catch_up(&chain, NOW).unwrap();

        let heights: Vec<_> = paid
            .iter()
            .map(|txid| confirmed_in(&wallet, txid))
            .collect();
        assert_eq!(heights, [Some(1), Some(2), Some(3)]);
    }

    /// What `change` made of a wallet cut off after payments, once its file is read again and the blocks are back.
    fn after_a_second_stop(
        change: impl FnOnce(&TestChain, &mut Wallet, &[Txid]),
    ) -> Vec<Option<i32>> {
        let (mut chain, mut wallet, paid, blocks) = cut_off_after_payments(2);
        change(&chain, &mut wallet, &paid);
        let mut read_again = loaded_again(&wallet);
        for block in blocks {
            chain.connect_again(block);
        }
        read_again.attach_to_chain(&|block_hash| chain.active_height_of(block_hash));

        read_again.catch_up(&chain, NOW).unwrap();

        paid.iter()
            .map(|txid| confirmed_in(&read_again, txid))
            .collect()
    }

    /// The node stops a second time before the blocks are back: what the wallet made of its payments meanwhile, in its
    /// file, hides none of them once the blocks are there.
    #[test]
    fn breaking_payments_of_blocks_given_again_after_two_stops_are_confirmed_again() {
        let looked_at = after_a_second_stop(|chain, wallet, _| {
            wallet.catch_up(chain, NOW).unwrap();
        });
        let abandoned = after_a_second_stop(|chain, wallet, paid| {
            wallet.catch_up(chain, NOW).unwrap();
            wallet.abandon_transaction(&paid[1]).unwrap();
        });
        let heard_again = after_a_second_stop(|_, wallet, paid| {
            for txid in paid {
                let payment = wallet.transactions()[txid].transaction.clone();
                wallet.transaction_added_to_mempool(&payment, NOW).unwrap();
                wallet.transaction_removed_from_mempool(txid).unwrap();
            }
        });

        let both = vec![Some(1), Some(2)];
        assert_eq!(
            [looked_at, abandoned, heard_again],
            [both.clone(), both.clone(), both]
        );
    }

    /// A chain whose last block is away for the first look of a wallet, and there for the next: a node that puts its blocks back, after a cut,
    /// while a wallet reads the chain.
    struct ReturningChain<'chain> {
        chain: &'chain TestChain,
        /// How many more times it is said to be away when asked for by its name.
        looks_away: std::cell::Cell<u32>,
    }

    impl ReturningChain<'_> {
        fn returning(&self) -> ChainBlock {
            self.chain.tip().unwrap()
        }

        fn is_away(&self) -> bool {
            self.looks_away.get() > 0
        }
    }

    impl WalletChain for ReturningChain<'_> {
        fn tip(&self) -> Option<ChainBlock> {
            if self.is_away() {
                return self.chain.active_at(self.returning().height - 1);
            }
            self.chain.tip()
        }
        fn active_at(&self, height: i32) -> Option<ChainBlock> {
            if self.is_away() && height == self.returning().height {
                return None;
            }
            self.chain.active_at(height)
        }
        fn active_height_of(&self, block_hash: &BlockHash) -> Option<i32> {
            if self.is_away() && *block_hash == self.returning().block_hash {
                self.looks_away.set(self.looks_away.get() - 1);
                return None;
            }
            self.chain.active_height_of(block_hash)
        }
        fn block_of(&self, block_hash: &BlockHash) -> Option<ChainBlock> {
            self.chain.block_of(block_hash)
        }
        fn first_block_from_time(&self, time_seconds: i64) -> Option<ChainBlock> {
            self.chain.first_block_from_time(time_seconds)
        }
        fn read_block(&self, block: &ChainBlock) -> Result<Block, BlockUnavailable> {
            self.chain.read_block(block)
        }
        fn holds(&self, block: &ChainBlock) -> bool {
            self.chain.holds(block)
        }
        fn latest_time_up_to(&self, height: i32) -> Option<u32> {
            self.chain.latest_time_up_to(height)
        }
    }

    /// How many times a wallet asks for `block` by its name when it looks where its transactions stand.
    fn questions_of_one_look(wallet: &mut Wallet, chain: &TestChain, block: &ChainBlock) -> u32 {
        let asked = std::cell::Cell::new(0);
        wallet.attach_to_chain(&|block_hash| {
            if *block_hash == block.block_hash {
                asked.set(asked.get() + 1);
            }
            chain.active_height_of(block_hash)
        });
        asked.get()
    }

    /// The block comes back between two questions of the wallet: away for the first, it is the last block read for the next. Its reward and its
    /// payment are confirmed all the same, and the file says so to a node that starts again.
    #[test]
    fn breaking_a_block_that_returns_while_the_wallet_looks_keeps_its_payments() {
        let mut chain = TestChain::new();
        let mut wallet = test_wallet();
        wallet.catch_up(&chain, NOW).unwrap();
        let reward_script = receiving_script(&mut wallet);
        let paid_script = receiving_script(&mut wallet);
        let paid = payment(&[], &[(paid_script, 7_000)]);
        let block = chain.mine_reward_with(&reward_script, 50, vec![paid]);
        let found = chain.read_block(&block).unwrap().transactions;
        let txids: Vec<Txid> = found.iter().map(Transaction::txid).collect();
        wallet.catch_up(&chain, NOW).unwrap();
        let moving = ReturningChain {
            chain: &chain,
            looks_away: std::cell::Cell::new(questions_of_one_look(&mut wallet, &chain, &block)),
        };
        let confirmed = |read: &Wallet| -> Vec<Option<i32>> {
            txids.iter().map(|txid| confirmed_in(read, txid)).collect()
        };

        wallet.catch_up(&moving, NOW).unwrap();

        assert!(!moving.is_away());
        assert_eq!(confirmed(&wallet), [Some(1), Some(1)]);
        assert_eq!(wallet.last_block().unwrap().block_hash, block.block_hash);
        let mut read_again = loaded_again(&wallet);
        read_again.attach_to_chain(&|block_hash| chain.active_height_of(block_hash));
        read_again.catch_up(&chain, NOW).unwrap();
        assert_eq!(confirmed(&read_again), [Some(1), Some(1)]);
    }

    /// A wallet that is still on the chain has nothing to tell its file before it reads the blocks it missed.
    #[test]
    fn neutral_a_wallet_whose_last_block_stayed_writes_nothing_before_it_reads() {
        let mut chain = TestChain::new();
        let mut wallet = test_wallet();
        wallet.catch_up(&chain, NOW).unwrap();
        chain.mine(Vec::new());
        let written = wallet.records().clone();

        wallet.start_catch_up(&chain).unwrap();

        assert_eq!(wallet.records(), &written);
    }

    /// The same, one block at a time: those that are not back yet stay unconfirmed.
    #[test]
    fn passing_blocks_that_come_back_one_by_one_confirm_what_they_paid() {
        let (mut chain, mut wallet, paid, blocks) = cut_off_after_payments(2);
        let mut blocks = blocks.into_iter();
        chain.connect_again(blocks.next().unwrap());

        wallet.catch_up(&chain, NOW).unwrap();

        assert_eq!(confirmed_in(&wallet, &paid[0]), Some(1));
        assert_eq!(confirmed_in(&wallet, &paid[1]), None);
        chain.connect_again(blocks.next().unwrap());
        wallet.catch_up(&chain, NOW).unwrap();
        assert_eq!(confirmed_in(&wallet, &paid[1]), Some(2));
    }

    /// Other blocks took the place of those: what they paid is not confirmed, and is where the new chain has it.
    #[test]
    fn neutral_payments_of_blocks_that_do_not_come_back_stay_unconfirmed() {
        let (mut chain, mut wallet, paid, blocks) = cut_off_after_payments(2);
        let (_, first) = blocks.into_iter().next().unwrap();
        chain.mine(Vec::new());
        chain.mine(vec![first.transactions[1].clone()]);

        wallet.catch_up(&chain, NOW).unwrap();

        assert_eq!(confirmed_in(&wallet, &paid[0]), Some(2));
        assert_eq!(confirmed_in(&wallet, &paid[1]), None);
    }

    /// A wallet at the first block of a chain, what it writes from there on, and `block_count` blocks after it, each of which pays it.
    fn behind_by(block_count: i64) -> (TestChain, Wallet, CountedWrites) {
        let mut chain = TestChain::new();
        let (mut wallet, writes) = wallet_with_counted_writes();
        wallet.catch_up(&chain, NOW).unwrap();
        let script = receiving_script(&mut wallet);
        for amount_sats in 1..=block_count {
            chain.mine(vec![payment(&[], &[(script.clone(), amount_sats)])]);
        }
        writes.forget();
        (chain, wallet, writes)
    }

    /// The disk takes milliseconds for a write, and a small block takes none to read.
    #[test]
    fn passing_a_wallet_far_behind_waits_for_the_disk_once_for_many_small_blocks() {
        let (chain, mut wallet, writes) = behind_by(130);

        let outcome = wallet.catch_up(&chain, NOW).unwrap();

        let all = CatchUp::Scanned {
            first_height: 1,
            block_count: 130,
        };
        assert_eq!(outcome, all);
        assert_eq!(wallet.transactions().len(), 130);
        // One block, then twice as many each time, up to 64.
        assert_eq!(writes.count(), 8);
    }

    /// Nothing of them is kept in memory alone: the wallet reads them again.
    #[test]
    fn breaking_blocks_that_the_disk_refuses_together_are_all_read_again() {
        let (chain, mut wallet, writes) = behind_by(5);
        writes.refuse_the_next();

        let refused = wallet.catch_up(&chain, NOW);

        let is_said = matches!(refused, Err(CatchUpError::Wallet(WalletError::Store(_))));
        assert!(is_said, "{refused:?}");
        assert_eq!(wallet.last_block().unwrap().height, 0);
        assert_eq!(wallet.transactions().len(), 0);

        wallet.catch_up(&chain, NOW).unwrap();
        assert_eq!(wallet.last_block().unwrap().height, 5);
        assert_eq!(loaded_again(&wallet).transactions().len(), 5);
    }

    /// The blocks before it were read for something: the wallet, and its file, stand at the last of them.
    #[test]
    fn breaking_a_block_that_is_gone_takes_nothing_from_those_before_it() {
        let (mut chain, mut wallet, _writes) = behind_by(5);
        chain.prune(4);

        let outcome = wallet.catch_up(&chain, NOW);

        let is_said = matches!(outcome, Err(CatchUpError::BeyondPrunedData { height: 4 }));
        assert!(is_said, "{outcome:?}");
        assert_eq!(wallet.last_block().unwrap().height, 3);
        assert_eq!(loaded_again(&wallet).transactions().len(), 3);
    }

    fn missed_at(chain: &TestChain, height: i32) -> MissedBlock {
        let located = chain.active_at(height).unwrap();
        let block = chain.read_block(&located).unwrap();
        let date = joining(&block);
        MissedBlock {
            located,
            content: MissedContent::Read { date, block },
        }
    }

    /// The chain turned while they were read. Taken with the others, what such a block paid would count as confirmed, were the chain to turn back.
    #[test]
    fn breaking_a_block_of_another_branch_read_with_the_others_is_not_taken() {
        let (mut chain, mut wallet, _writes) = behind_by(2);
        let mut together = BlocksTogether::for_one_write();
        together.push(missed_at(&chain, 1));
        together.push(missed_at(&chain, 2));
        let script = receiving_script(&mut wallet);
        chain.disconnect_tip();
        chain.mine(Vec::new());
        chain.mine(vec![payment(&[], &[(script, 1_000)])]);
        together.push(missed_at(&chain, 3));

        let connected_count = wallet.connect_missed_blocks(&together, None, NOW).unwrap();

        assert_eq!(connected_count, 2);
        assert_eq!(wallet.last_block().unwrap().height, 2);
        assert_eq!(wallet.transactions().len(), 2);
    }

    /// A caller waits for the wallet while it takes the blocks of one write.
    #[test]
    fn neutral_full_blocks_are_taken_one_at_a_time() {
        let mut chain = TestChain::new();
        let (mut wallet, writes) = wallet_with_counted_writes();
        wallet.catch_up(&chain, NOW).unwrap();
        let script = receiving_script(&mut wallet);
        for amount_sats in 1..=2 {
            let mut transactions = vec![payment(&[], &[(script.clone(), amount_sats)])];
            transactions.resize(MOST_TRANSACTIONS_TOGETHER, foreign_payment());
            chain.mine(transactions);
        }
        writes.forget();

        wallet.catch_up(&chain, NOW).unwrap();

        assert_eq!(wallet.transactions().len(), 2);
        assert_eq!(writes.count(), 2);
    }

    /// A wallet far behind would hold sixty-four of them in memory.
    #[test]
    fn breaking_heavy_blocks_of_one_payment_are_not_held_by_the_dozen() {
        const HEAVY_SCRIPT_BYTES: usize = 1_000_000;
        const BLOCK_COUNT: i32 = 15;
        let mut chain = TestChain::new();
        let heavy_payment = payment(&[], &[(vec![0; HEAVY_SCRIPT_BYTES], 9)]);
        for _ in 0..BLOCK_COUNT {
            chain.mine(vec![heavy_payment.clone()]);
        }
        let dates = OldBlockDates::from_height(&chain, 1);
        let mut missed = MissedBlocks::between(1, BLOCK_COUNT, dates);
        let (mut most_together, mut read_count) = (0, 0);

        while let Some(together) = missed.read_next_together(&chain).unwrap() {
            most_together = most_together.max(together.blocks().len());
            read_count += together.blocks().len();
        }

        assert_eq!((most_together, read_count), (4, 15));
    }

    fn foreign_payment() -> Transaction {
        payment(&[], &[(foreign_script(), 9)])
    }

    #[test]
    fn breaking_a_missed_block_that_is_pruned_gives_the_prune_error() {
        let mut chain = TestChain::new();
        let mut wallet = test_wallet();
        wallet.catch_up(&chain, NOW).unwrap();
        chain.mine(Vec::new());
        chain.mine(Vec::new());
        chain.prune(1);

        let outcome = wallet.catch_up(&chain, NOW);

        assert!(matches!(
            outcome,
            Err(CatchUpError::BeyondPrunedData { height: 1 })
        ));
        assert_eq!(
            BEYOND_PRUNED_DATA,
            "Prune: last wallet synchronisation goes beyond pruned data. You need to -reindex (download the whole blockchain again in case of a pruned node)"
        );
    }

    /// The first of the blocks it lacks is named; one below its last block is none of its business.
    #[test]
    fn derived_the_first_missing_block_is_the_first_one_the_wallet_needs() {
        let mut chain = TestChain::new();
        let mut wallet = test_wallet();
        chain.mine(Vec::new());
        wallet.catch_up(&chain, NOW).unwrap();
        chain.prune(1);
        assert_eq!(wallet.first_block_missing(&chain), None);

        for _ in 2..=5 {
            chain.mine(Vec::new());
        }
        assert_eq!(wallet.first_block_missing(&chain), None);
        chain.prune(3);
        chain.prune(4);

        assert_eq!(wallet.first_block_missing(&chain), chain.active_at(3));
    }

    /// A wallet made while the node downloads the chain: the blocks that came since are years older
    /// than its keys, and it needs none of them.
    #[test]
    fn neutral_a_new_wallet_needs_no_block_older_than_its_keys() {
        let mut chain = TestChain::begun_a_day_before_the_wallet();
        let mut wallet = test_wallet();
        wallet.catch_up(&chain, NOW).unwrap();
        for height in 1..=20 {
            chain.mine(Vec::new());
            chain.prune(height);
        }

        assert_eq!(wallet.first_block_missing(&chain), None);
        let outcome = wallet.catch_up(&chain, NOW).unwrap();

        assert_eq!(
            outcome,
            CatchUp::Scanned {
                first_height: 21,
                block_count: 0
            }
        );
        assert_eq!(wallet.last_block().unwrap().height, 20);
    }

    /// Given an old key, the same wallet needs them after all.
    #[test]
    fn inverse_a_wallet_as_old_as_the_blocks_needs_them() {
        let mut chain = TestChain::begun_a_day_before_the_wallet();
        let mut wallet = test_wallet();
        wallet.catch_up(&chain, NOW).unwrap();
        chain.mine(Vec::new());
        chain.prune(1);
        wallet.note_birth_time(CREATION_TIME_SECONDS - 86_400);

        assert_eq!(wallet.first_block_missing(&chain), chain.active_at(1));
    }

    /// A chain whose reader is told to stop once it read `reads_left` blocks.
    struct AbandonedChain<'chain> {
        chain: &'chain TestChain,
        reads_left: std::cell::Cell<u32>,
    }

    impl WalletChain for AbandonedChain<'_> {
        fn tip(&self) -> Option<ChainBlock> {
            self.chain.tip()
        }
        fn active_at(&self, height: i32) -> Option<ChainBlock> {
            self.chain.active_at(height)
        }
        fn active_height_of(&self, block_hash: &BlockHash) -> Option<i32> {
            self.chain.active_height_of(block_hash)
        }
        fn block_of(&self, block_hash: &BlockHash) -> Option<ChainBlock> {
            self.chain.block_of(block_hash)
        }
        fn first_block_from_time(&self, time_seconds: i64) -> Option<ChainBlock> {
            self.chain.first_block_from_time(time_seconds)
        }
        fn read_block(&self, block: &ChainBlock) -> Result<Block, BlockUnavailable> {
            self.reads_left.set(self.reads_left.get() - 1);
            self.chain.read_block(block)
        }
        fn holds(&self, block: &ChainBlock) -> bool {
            self.chain.holds(block)
        }
        fn latest_time_up_to(&self, height: i32) -> Option<u32> {
            self.chain.latest_time_up_to(height)
        }
        fn is_scan_abandoned(&self) -> bool {
            self.reads_left.get() == 0
        }
    }

    /// A scan told to stop reads no other block, keeps what it found, and goes on from there.
    #[test]
    fn breaking_a_scan_abandoned_stops_between_two_blocks_and_keeps_its_place() {
        let mut chain = TestChain::new();
        let mut wallet = test_wallet();
        wallet.catch_up(&chain, NOW).unwrap();
        let script = receiving_script(&mut wallet);
        let paid = payment(&[], &[(script, 25_000)]);
        chain.mine(vec![paid.clone()]);
        for _ in 0..9 {
            chain.mine(Vec::new());
        }
        let abandoned = AbandonedChain {
            chain: &chain,
            reads_left: std::cell::Cell::new(4),
        };

        let outcome = wallet.catch_up(&abandoned, NOW);

        assert!(matches!(outcome, Err(CatchUpError::Abandoned)));
        assert_eq!(wallet.last_block().unwrap().height, 4);
        assert!(wallet.transactions()[&paid.txid()].state.is_confirmed());
        assert_eq!(
            wallet.catch_up(&chain, NOW).unwrap(),
            CatchUp::Scanned {
                first_height: 5,
                block_count: 6
            }
        );
    }

    #[test]
    fn neutral_a_wallet_at_the_tip_reads_no_block() {
        let mut chain = TestChain::new();
        chain.mine(Vec::new());
        let mut wallet = test_wallet();
        wallet.catch_up(&chain, NOW).unwrap();
        chain.prune(0);
        chain.prune(1);

        let outcome = wallet.catch_up(&chain, NOW).unwrap();

        assert_eq!(outcome, CatchUp::AlreadySynced);
        assert!(wallet.transactions().is_empty());
    }

    #[test]
    fn neutral_a_chain_not_yet_published_leaves_the_wallet_as_it_is() {
        struct UnpublishedChain;
        impl WalletChain for UnpublishedChain {
            fn tip(&self) -> Option<ChainBlock> {
                None
            }
            fn active_at(&self, _height: i32) -> Option<ChainBlock> {
                None
            }
            fn active_height_of(&self, _block_hash: &BlockHash) -> Option<i32> {
                None
            }
            fn block_of(&self, _block_hash: &BlockHash) -> Option<ChainBlock> {
                None
            }
            fn first_block_from_time(&self, _time_seconds: i64) -> Option<ChainBlock> {
                None
            }
            fn read_block(&self, _block: &ChainBlock) -> Result<Block, BlockUnavailable> {
                Err(BlockUnavailable::Pruned)
            }
            fn holds(&self, _block: &ChainBlock) -> bool {
                false
            }
            fn latest_time_up_to(&self, _height: i32) -> Option<u32> {
                None
            }
        }
        let mut wallet = test_wallet();

        let outcome = wallet.catch_up(&UnpublishedChain, NOW).unwrap();

        assert_eq!(outcome, CatchUp::ChainNotPublished);
        assert_eq!(wallet.last_block(), None);
    }

    #[test]
    fn inverse_a_last_block_taken_off_the_chain_is_scanned_again_from_the_fork() {
        let mut chain = TestChain::new();
        let mut wallet = test_wallet();
        wallet.catch_up(&chain, NOW).unwrap();
        let script = receiving_script(&mut wallet);
        let paid = payment(&[], &[(script, 25_000)]);
        let paid_txid = paid.txid();
        chain.mine(vec![paid]);
        wallet.catch_up(&chain, NOW).unwrap();
        assert!(wallet.transactions()[&paid_txid].state.is_confirmed());
        chain.disconnect_tip();
        chain.mine(vec![payment(&[], &[(foreign_script(), 1_000)])]);
        let new_tip = chain.mine(Vec::new());

        let outcome = wallet.catch_up(&chain, NOW).unwrap();

        assert_eq!(
            outcome,
            CatchUp::Scanned {
                first_height: 1,
                block_count: 2
            }
        );
        assert_eq!(
            wallet.transactions()[&paid_txid].state,
            TransactionState::Inactive {
                is_abandoned: false
            }
        );
        assert_eq!(wallet.last_block().unwrap().block_hash, new_tip.block_hash);
    }

    /// The wallet's last block left the chain while the node was stopped, and the node forgot it.
    #[test]
    fn breaking_a_last_block_the_node_forgot_is_scanned_from_the_block_before_it() {
        let mut chain = TestChain::new();
        for height in 1..=200 {
            chain.mine(Vec::new());
            if height <= 150 {
                chain.prune(height);
            }
        }
        chain.prune(0);
        let mut wallet = test_wallet();
        wallet.set_last_block(None).unwrap();
        // The wallet sees the last fifty blocks connect, then the node stops.
        for height in 151..=200 {
            let located = chain.active_at(height).unwrap();
            let block = chain.read_block(&located).unwrap();
            let facts = BlockFacts {
                block_hash: located.block_hash,
                height,
                previous_hash: located.previous_hash,
                date: joining(&block),
                transactions: &block.transactions,
            };
            wallet.block_connected(&facts, NOW).unwrap();
        }
        chain.disconnect_tip();
        chain.forget_stale_blocks();
        chain.mine(vec![payment(&[], &[(foreign_script(), 1_000)])]);
        let new_tip = chain.mine(Vec::new());

        let outcome = wallet.catch_up(&chain, NOW).unwrap();

        assert_eq!(
            outcome,
            CatchUp::Scanned {
                first_height: 200,
                block_count: 2
            }
        );
        assert_eq!(wallet.last_block().unwrap().block_hash, new_tip.block_hash);
    }

    /// The node comes back with a state older than its wallet, as after a power cut.
    #[test]
    fn inverse_a_wallet_ahead_of_its_node_stands_at_the_node_s_tip() {
        let mut chain = TestChain::new();
        let mut wallet = test_wallet();
        wallet.catch_up(&chain, NOW).unwrap();
        let script = receiving_script(&mut wallet);
        let paid = payment(&[], &[(script, 25_000)]);
        let paid_txid = paid.txid();
        chain.mine(vec![paid]);
        for _ in 2..=8 {
            chain.mine(Vec::new());
        }
        wallet.catch_up(&chain, NOW).unwrap();
        let older_tip = chain.active_at(5).unwrap();
        for _ in 6..=8 {
            chain.disconnect_tip();
        }
        chain.forget_stale_blocks();

        let outcome = wallet.catch_up(&chain, NOW).unwrap();

        assert_eq!(
            outcome,
            CatchUp::Scanned {
                first_height: 6,
                block_count: 0
            }
        );
        assert_eq!(
            wallet.last_block(),
            Some(LastBlock {
                block_hash: older_tip.block_hash,
                height: 5
            })
        );
        assert!(wallet.transactions()[&paid_txid].state.is_confirmed());
        assert_eq!(
            wallet.catch_up(&chain, NOW).unwrap(),
            CatchUp::AlreadySynced
        );
    }

    #[test]
    fn derived_a_last_block_the_node_never_knew_scans_from_the_birth_time_less_two_hours() {
        let mut chain = TestChain::begun_a_day_before_the_wallet();
        let mut wallet = test_wallet();
        let script = receiving_script(&mut wallet);
        let early = payment(&[], &[(script.clone(), 1_000)]);
        let early_txid = early.txid();
        let late = payment(&[], &[(script, 2_000)]);
        let late_txid = late.txid();
        for height in 1..=140 {
            match height {
                10 => chain.mine(vec![early.clone()]),
                135 => chain.mine(vec![late.clone()]),
                _ => chain.mine(Vec::new()),
            };
        }
        let unknown = BlockHash::from_hash(Hash256::from_bytes([0x5a; 32]));
        wallet
            .set_last_block(Some(LastBlock {
                block_hash: unknown,
                height: 5,
            }))
            .unwrap();

        let outcome = wallet.catch_up(&chain, NOW).unwrap();

        // The tests' blocks start a day before the birth time, ten minutes apart: the first block
        // within two hours of the birth time is at (86 400 - 7 200) / 600.
        assert_eq!(
            outcome,
            CatchUp::Scanned {
                first_height: 132,
                block_count: 9
            }
        );
        assert!(wallet.transactions().contains_key(&late_txid));
        assert!(!wallet.transactions().contains_key(&early_txid));
    }
}
