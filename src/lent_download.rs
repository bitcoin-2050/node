//! The background chainstate's download, through the active chainstate's peers.

mod kept_copies;

use std::path::Path;
use std::time::Duration;

use bitcoin2050_p2p::header_chain::HeaderChain;
use bitcoin2050_primitives::BlockHash;
use bitcoin2050_validation::chain::{BatchLimits, BatchSource, ReceivedBatch};

use crate::block_download::{
    BatchFilling, BatchMemory, BatchRoom, CheckpointHeights, DownloadError, DownloadStop,
    HeaderChainBlocks, header_hash_of,
};
use crate::block_rules::{CheckedDownloadError, ReceiptRefusal, contextual_facts_along};
use crate::block_spill::BlockSpill;
use crate::chain::ChainName;
use crate::chainstate_share::ChainstateRole;
use crate::clock::Instant;
use crate::header_rules::ChainAncestry;
use crate::kept_blocks::{Keeping, KeptBlocks, KeptBlocksError, KeptTotals};
use crate::lent_blocks::ahead::{AHEAD_LEAST_FREE_BYTES, AheadWriter};
use crate::lent_blocks::{DeliveredBlock, LentBlocks};
use crate::memory_owners::{self, MemoryOwner};
use crate::misbehaviour::DropCause;
use crate::receipt_check::{CopyRefusal, ExpectedBlock, ReceivedCopy, check_copy_on_receipt};
use bitcoin2050_consensus::NetworkParameters;

use self::kept_copies::KeptCopies;

/// How far past the next block the history asks for others. The bytes of the blocks ahead are bounded apart
/// ([`crate::lent_blocks`]): this bounds their count alone, for those of a few hundred kilobytes. A window
/// of a thousand of them is three seconds of download, and one slow peer stops all the others.
const HISTORY_WINDOW_BLOCKS: usize = 8 * 1_024;
/// How long one wait for the next block lasts before the window is looked at again.
const DELIVERY_WAIT: Duration = Duration::from_millis(200);

/// The background chainstate's download through the loan.
pub struct LentDownload<'chain> {
    loan: LentBlocks,
    chain: ChainName,
    header_chain: &'chain HeaderChain,
    network: &'static NetworkParameters,
    /// The next block to hand over.
    next_height: u32,
    /// The next block to name to the loan.
    next_wanted_height: u32,
    /// The last block of the download.
    last_height: u32,
    batch_limits: BatchLimits,
    batch_room: BatchRoom,
    batch_boundary: Option<CheckpointHeights>,
    batch_memory: BatchMemory,
    /// A block refused for a contextual rule, handed over after the batch before it.
    pending_refusal: Option<ReceiptRefusal>,
    /// How the download ends when the node stops.
    stop: DownloadStop,
    /// The blocks an earlier run kept, each checked at its turn.
    kept_copies: KeptCopies,
    /// Writes to disk the blocks received ahead past a budget of memory; `None`: they all wait in
    /// memory, and fewer are asked for at once.
    ahead_writer: Option<AheadWriter>,
}

impl<'chain> LentDownload<'chain> {
    /// The download of `blocks` through `loan`, in batches within `batch_limits` and `batch_room`.
    #[must_use]
    pub fn along_header_chain(
        loan: LentBlocks,
        blocks: HeaderChainBlocks<'chain>,
        batch_limits: BatchLimits,
        batch_room: BatchRoom,
    ) -> LentDownload<'chain> {
        let block_count = u32::try_from(blocks.block_count).unwrap_or(u32::MAX);
        let last_height = blocks
            .first_height
            .saturating_add(block_count)
            .saturating_sub(1);
        loan.discard_below(blocks.first_height);
        LentDownload {
            loan,
            chain: blocks.chain,
            header_chain: blocks.header_chain,
            network: blocks.network,
            next_height: blocks.first_height,
            next_wanted_height: blocks.first_height,
            last_height,
            batch_limits,
            batch_room,
            batch_boundary: None,
            batch_memory: BatchMemory::default(),
            pending_refusal: None,
            stop: DownloadStop::default(),
            kept_copies: KeptCopies::default(),
            ahead_writer: None,
        }
    }

    /// The same download, the blocks received ahead of their turn kept on disk in `directory` past
    /// a budget of memory.
    #[must_use]
    pub fn spilling_in(self, directory: &Path) -> LentDownload<'chain> {
        match BlockSpill::in_directory(directory) {
            Ok(spill) => {
                let download = self.spilling_to(spill.leaving_free(AHEAD_LEAST_FREE_BYTES));
                if let Some(ahead_writer) = &download.ahead_writer {
                    ahead_writer.fill_the_memory();
                }
                download
            }
            Err(error) => {
                crate::log_warning!(
                    "[background validation] {error}: the blocks received ahead stay in memory, and fewer are asked for at once"
                );
                self
            }
        }
    }

    /// The same download, the blocks received ahead of their turn kept in `spill` past its budget
    /// of memory: to say before [`Self::stopping_as`], whose kept blocks may pass the budget too.
    #[must_use]
    pub fn spilling_to(mut self, spill: BlockSpill) -> LentDownload<'chain> {
        let ahead_writer = AheadWriter::start(&self.loan, spill);
        self.kept_copies = KeptCopies::spilling_to(ahead_writer.spill().clone());
        self.ahead_writer = Some(ahead_writer);
        self
    }

    /// The same download, which ends as `stop` says when the node stops, and starts with the blocks
    /// an earlier run kept there.
    #[must_use]
    pub fn stopping_as(mut self, stop: DownloadStop) -> LentDownload<'chain> {
        if let Some(kept_blocks) = stop.kept_blocks.as_ref()
            && let Err(error) = self.take_kept_blocks(kept_blocks)
        {
            crate::log_warning!("{error}: these blocks are asked of the peers again");
        }
        self.stop = stop;
        self
    }

    /// Takes the blocks an earlier run kept that this download is to hand over.
    fn take_kept_blocks(&mut self, kept_blocks: &KeptBlocks) -> Result<(), KeptBlocksError> {
        let Some(mut reader) = kept_blocks.take()? else {
            return Ok(());
        };
        while let Some(payload) = reader.next_block()? {
            let height = header_hash_of(&payload)
                .and_then(|block_hash| self.header_chain.height_of(&block_hash))
                .filter(|height| (self.next_height..=self.last_height).contains(height));
            let Some(height) = height else {
                continue;
            };
            if let Err(error) = self.kept_copies.add(height, payload) {
                crate::log_warning!(
                    "[background validation] {error}: the blocks kept from height {height} on are asked of the peers again"
                );
                return Ok(());
            }
        }
        Ok(())
    }

    /// Whether the node was asked to stop: the download is then over, what it held kept.
    pub(crate) fn is_stopped(&mut self) -> bool {
        if !self.loan.is_stop_asked() {
            return false;
        }
        self.end_for_stop();
        true
    }

    /// Ends the download for a stop, once: notes the last block handed over, and keeps those
    /// delivered after it.
    fn end_for_stop(&mut self) {
        if self.stop.is_over() {
            return;
        }
        self.stop
            .stopped_at
            .note(self.next_height.saturating_sub(1));
        let Some(kept_blocks) = self.stop.kept_blocks.clone() else {
            return;
        };
        match self.keep_waiting_blocks(&kept_blocks) {
            Ok(totals) => crate::log_info!(
                "[background validation] stopped; {} blocks received ahead ({} bytes) are kept for the next start",
                totals.block_count,
                totals.bytes
            ),
            Err(error) => crate::log_warning!("{error}: the next start asks for them again"),
        }
    }

    fn keep_waiting_blocks(
        &mut self,
        kept_blocks: &KeptBlocks,
    ) -> Result<KeptTotals, KeptBlocksError> {
        let mut writer = kept_blocks.start()?;
        while let Some(payload) = self.take_lowest_waiting() {
            if writer.add(&payload)? == Keeping::Full {
                break;
            }
        }
        writer.finish()
    }

    /// The lowest block that waits for its turn, kept from an earlier run or delivered since.
    fn take_lowest_waiting(&mut self) -> Option<Vec<u8>> {
        while let Some(kept_height) = self.kept_copies.lowest_height() {
            let is_delivered_lower = self
                .loan
                .lowest_delivered_height()
                .is_some_and(|delivered_height| delivered_height < kept_height);
            if is_delivered_lower {
                break;
            }
            if let Some(payload) = self.kept_copies.take(kept_height) {
                return Some(payload);
            }
        }
        let delivered = self.loan.take_lowest_delivered()?;
        Some(delivered.payload)
    }

    /// The same download, each batch closed after the block at each of `checkpoints`, so that the
    /// state is written there.
    #[must_use]
    pub fn closing_batches_at(mut self, checkpoints: CheckpointHeights) -> LentDownload<'chain> {
        self.batch_boundary = Some(checkpoints);
        self
    }

    fn is_complete(&self) -> bool {
        self.next_height > self.last_height
    }

    /// The blocks delivered and waiting for the validation.
    #[must_use]
    pub fn waiting_block_count(&self) -> usize {
        self.loan.outstanding().delivered_count
    }

    fn hash_at(&self, height: u32) -> Result<BlockHash, DownloadError> {
        self.header_chain
            .hash_at(height)
            .ok_or(DownloadError::LostBlock { height })
    }

    /// Names to the loan the next blocks of the window, while the loan holds less than the window.
    fn name_wanted_blocks(&mut self) -> Result<(), DownloadError> {
        let window_end = self
            .next_height
            .saturating_add(u32::try_from(HISTORY_WINDOW_BLOCKS).unwrap_or(u32::MAX))
            .min(self.last_height);
        while self.next_wanted_height <= window_end {
            let outstanding = self.loan.outstanding();
            if outstanding.block_count >= HISTORY_WINDOW_BLOCKS {
                return Ok(());
            }
            if !self.kept_copies.contains(self.next_wanted_height) {
                let block_hash = self.hash_at(self.next_wanted_height)?;
                self.loan.want(self.next_wanted_height, block_hash);
            }
            self.next_wanted_height = self.next_wanted_height.saturating_add(1);
        }
        Ok(())
    }

    /// What the receipt check reads of the block at `height`: its hash, and the facts of its chain
    /// the contextual rules read.
    fn expected_at(&self, height: u32) -> Result<ExpectedBlock, CheckedDownloadError> {
        let block_hash = self.hash_at(height)?;
        let ancestry = ChainAncestry {
            chain: self.header_chain,
        };
        let contextual = if height == 0 {
            None
        } else {
            Some(
                contextual_facts_along(&ancestry, self.network, height)
                    .map_err(CheckedDownloadError::Refused)?,
            )
        };
        Ok(ExpectedBlock {
            chain: self.chain,
            height,
            block_hash,
            contextual,
        })
    }

    /// The copy `delivered` checked: kept when it passes; asked of another peer, its sender left,
    /// when it is not the block or is mutated; a refusal for a broken rule.
    fn check_delivered(
        &self,
        delivered: DeliveredBlock,
    ) -> Result<Option<ReceivedCopy>, CheckedDownloadError> {
        let expected = self.expected_at(delivered.height)?;
        let sender = delivered.peer;
        let mut delivered = delivered;
        // The bytes go to the check; what a refusal needs of the copy stays.
        let payload = std::mem::take(&mut delivered.payload);
        let payload_bytes = payload.len();
        match check_copy_on_receipt(payload, &expected) {
            Ok(copy) => {
                self.loan.note_good_copy(payload_bytes);
                Ok(Some(copy))
            }
            Err(CopyRefusal::NotTheBlock(failure)) => {
                self.loan
                    .refuse_copy(delivered, DropCause::Download(failure));
                Ok(None)
            }
            Err(CopyRefusal::Mutated(mutated)) => {
                self.loan
                    .refuse_copy(delivered, DropCause::MutatedBlock(mutated));
                Ok(None)
            }
            Err(CopyRefusal::Unmarked(refused)) => {
                self.loan
                    .refuse_copy(delivered, DropCause::InvalidBlock(refused));
                Ok(None)
            }
            Err(CopyRefusal::RuleBroken(refusal)) => {
                self.loan
                    .refuse_sender(sender, DropCause::BlockRuleBroken(refusal.clone()));
                Err(CheckedDownloadError::Refused(refusal))
            }
        }
    }

    /// The memory of the blocks received and not taken yet, in the background chainstate's gauge of
    /// the blocks ahead of its validation.
    fn note_blocks_ahead(&self) {
        let delivered_bytes = self.loan.outstanding().delivered_bytes;
        let memory_bytes = delivered_bytes.saturating_add(self.kept_copies.memory_bytes());
        let owner = MemoryOwner::blocks_ahead_of(ChainstateRole::Background);
        memory_owners::record_usize(owner, memory_bytes);
    }

    fn note_batch_memory(&mut self, filling_bytes: usize) {
        self.batch_memory.note_filling(filling_bytes);
        let owner = MemoryOwner::validation_batches_of(ChainstateRole::Background);
        memory_owners::record_usize(owner, self.batch_memory.total_bytes());
    }

    /// The copy of the next block an earlier run kept, checked now; `None` when there is none, or
    /// it is not the block: the loan is then asked for it.
    fn take_kept_copy(&mut self) -> Result<Option<ReceivedCopy>, CheckedDownloadError> {
        let height = self.next_height;
        if !self.kept_copies.contains(height) {
            return Ok(None);
        }
        let expected = self.expected_at(height)?;
        if let Some(payload) = self.kept_copies.take(height)
            && let Ok(copy) = check_copy_on_receipt(payload, &expected)
        {
            return Ok(Some(copy));
        }
        self.loan.want(height, expected.block_hash);
        Ok(None)
    }

    /// The copy of the next block, kept from an earlier run or delivered by the loan; `None` when
    /// none came within [`DELIVERY_WAIT`], or the one that came is not the block.
    fn next_copy(&mut self) -> Result<Option<ReceivedCopy>, CheckedDownloadError> {
        if let Some(copy) = self.take_kept_copy()? {
            return Ok(Some(copy));
        }
        let taken = self.loan.take_delivered(self.next_height, DELIVERY_WAIT);
        self.note_blocks_ahead();
        match taken {
            Some(delivered) => self.check_delivered(delivered),
            None => Ok(None),
        }
    }

    /// The next batch: the blocks from the next height on, as the loan delivers them, until the
    /// batch is full or due, a checkpoint is reached, the download is complete, or the node stops.
    fn fill_batch(&mut self) -> Result<Option<ReceivedBatch>, CheckedDownloadError> {
        self.batch_memory.start_filling();
        self.note_batch_memory(0);
        let mut filling = BatchFilling::default();
        loop {
            if !self.loan.is_open() {
                return Err(CheckedDownloadError::Download(DownloadError::LoanClosed));
            }
            if self.is_stopped() {
                return Ok(filling.into_received_batch());
            }
            if filling.is_due(Instant::now()) {
                return Ok(filling.into_received_batch());
            }
            self.name_wanted_blocks()?;
            let height = self.next_height;
            let block_hash = self.hash_at(height)?;
            let copy = match self.next_copy() {
                Ok(Some(copy)) => copy,
                Ok(None) => continue,
                Err(refusal) => {
                    return close_before(filling, refusal, &mut self.pending_refusal).map(Some);
                }
            };
            filling.push(copy, block_hash, height)?;
            self.note_batch_memory(filling.held_bytes());
            self.next_height = height.saturating_add(1);
            let is_closing = filling.is_full(self.batch_limits, self.batch_room)
                || self.is_complete()
                || self
                    .batch_boundary
                    .is_some_and(|checkpoints| checkpoints.contains(height));
            if is_closing {
                return Ok(filling.into_received_batch());
            }
        }
    }
}

/// The batch filled before a refusal, the refusal kept in `pending` for the next call; the refusal
/// itself when no block comes before it.
fn close_before(
    filling: BatchFilling,
    refusal: CheckedDownloadError,
    pending: &mut Option<ReceiptRefusal>,
) -> Result<ReceivedBatch, CheckedDownloadError> {
    let CheckedDownloadError::Refused(receipt_refusal) = refusal else {
        return Err(refusal);
    };
    let Some(batch) = filling.into_received_batch() else {
        return Err(CheckedDownloadError::Refused(receipt_refusal));
    };
    *pending = Some(receipt_refusal);
    Ok(batch)
}

impl BatchSource for LentDownload<'_> {
    type Error = CheckedDownloadError;

    fn next_batch(&mut self) -> Option<Result<ReceivedBatch, CheckedDownloadError>> {
        if let Some(refusal) = self.pending_refusal.take() {
            return Some(Err(CheckedDownloadError::Refused(refusal)));
        }
        if self.is_complete() {
            return None;
        }
        if self.is_stopped() {
            return None;
        }
        self.fill_batch().transpose()
    }
}

impl Drop for LentDownload<'_> {
    /// The download over, its blocks ahead and its batches leave the background chainstate's
    /// gauges.
    fn drop(&mut self) {
        memory_owners::record(MemoryOwner::blocks_ahead_of(ChainstateRole::Background), 0);
        let owner = MemoryOwner::validation_batches_of(ChainstateRole::Background);
        memory_owners::record(owner, 0);
    }
}

#[cfg(test)]
#[path = "lent_download_tests.rs"]
mod tests;
