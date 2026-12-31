//! What a download leaves when the node stops before its end.

use std::time::Duration;

use crate::block_download::{PoolDownload, ReceivedBlock, header_hash_of};
use crate::clock::Instant;
use crate::kept_blocks::{Keeping, KeptBlocks, KeptBlocksError, KeptTotals};
use crate::peer_pool::PeerEvent;
use crate::receipt_check::{ExpectedBlock, check_waiting_copy};
use crate::shared_chain::EarlyEnd;

/// How long a download that ends waits for the checks under way of the copies it received: each
/// takes a few milliseconds.
const LAST_CHECKS_WAIT: Duration = Duration::from_secs(1);

/// How a download ends when the node stops.
#[derive(Debug, Clone, Default)]
pub struct DownloadStop {
    /// The last block handed over, noted once the download ended for a stop.
    pub stopped_at: EarlyEnd,
    /// Where the blocks that wait for their turn are kept; `None`: they are dropped.
    pub kept_blocks: Option<KeptBlocks>,
}

impl DownloadStop {
    /// Whether the download ended because the node stops.
    #[must_use]
    pub fn is_over(&self) -> bool {
        self.stopped_at.last_height().is_some()
    }
}

impl PoolDownload<'_> {
    /// The same download, which ends as `stop` says when the node stops, and starts with the blocks
    /// an earlier run kept there.
    #[must_use]
    pub fn stopping_as(mut self, stop: DownloadStop) -> Self {
        let kept_blocks = stop.kept_blocks.clone();
        self.stop = stop;
        if let Some(kept_blocks) = kept_blocks {
            match self.take_kept_blocks(&kept_blocks) {
                Ok(0) => {}
                Ok(count) => {
                    crate::log_info!("download: {count} blocks kept from the last run are taken");
                }
                Err(error) => {
                    crate::log_warning!("{error}: these blocks are asked of the peers again");
                }
            }
        }
        self
    }

    /// Whether the node was asked to stop: the download is then over, what it held kept.
    pub(crate) fn is_stopped(&mut self) -> bool {
        if !self.pool.is_stop_requested() {
            return false;
        }
        self.end_for_stop();
        true
    }

    /// Ends the download for a stop, once: notes the last block handed over, and keeps those
    /// received after it.
    fn end_for_stop(&mut self) {
        if self.stop.is_over() {
            return;
        }
        self.finish_checks();
        let handed_over = u32::try_from(self.scheduler.next_delivery_position());
        let last_height = self
            .first_height
            .saturating_add(handed_over.unwrap_or(u32::MAX))
            .saturating_sub(1);
        self.stop.stopped_at.note(last_height);
        let Some(kept_blocks) = self.stop.kept_blocks.clone() else {
            return;
        };
        match self.keep_waiting_blocks(&kept_blocks) {
            Ok(totals) => crate::log_info!(
                "download: stopped after height {last_height}; {} blocks received after it ({} bytes) are kept for the next start",
                totals.block_count,
                totals.bytes
            ),
            Err(error) => crate::log_warning!("{error}: the next start asks for them again"),
        }
    }

    /// Takes the verdicts on the copies under check: blocks received like the others.
    fn finish_checks(&mut self) {
        let deadline = Instant::now() + LAST_CHECKS_WAIT;
        while self.verdict_order.is_awaiting() {
            let Some(event) = self.pool.next_event(deadline) else {
                return;
            };
            if let PeerEvent::CopyChecked(checked) = event {
                self.take_verdict(*checked);
            }
        }
    }

    /// Writes the blocks received and checked that wait for their turn, the first ones first, as
    /// many as the file may hold.
    fn keep_waiting_blocks(
        &mut self,
        kept_blocks: &KeptBlocks,
    ) -> Result<KeptTotals, KeptBlocksError> {
        let mut positions: Vec<usize> = self.received.keys().copied().collect();
        positions.sort_unstable();
        let mut writer = kept_blocks.start()?;
        for position in positions {
            let Some(block_bytes) = self.take_waiting_bytes(position) else {
                continue;
            };
            if writer.add(&block_bytes)? == Keeping::Full {
                break;
            }
        }
        writer.finish()
    }

    /// The bytes of the block that waits at `position`; `None` for a refusal that waits there, or a
    /// block its spill does not give back: the next start asks for it.
    pub(super) fn take_waiting_bytes(&mut self, position: usize) -> Option<Vec<u8>> {
        match self.received.remove(&position)? {
            ReceivedBlock::Accepted(ready) => Some(ready.copy.bytes),
            ReceivedBlock::Waiting(copy) => Some(copy.bytes),
            ReceivedBlock::BeingDecoded(copy) => Some(copy.bytes.clone()),
            ReceivedBlock::Spilled(spilled) | ReceivedBlock::ComingBack(spilled) => {
                match self.spill.as_mut()?.read(spilled) {
                    Ok(block_bytes) => Some(block_bytes),
                    Err(error) => {
                        crate::log_warning!("{error}: the next start asks for this block again");
                        None
                    }
                }
            }
            // Of the last one, the disk of the node has the bytes.
            ReceivedBlock::RuleBroken(_) | ReceivedBlock::BeingRead => None,
        }
    }

    /// Takes the blocks an earlier run kept, each checked as a peer's copy; how many the download
    /// wanted.
    fn take_kept_blocks(&mut self, kept_blocks: &KeptBlocks) -> Result<usize, KeptBlocksError> {
        let Some(mut reader) = kept_blocks.take()? else {
            return Ok(0);
        };
        let mut taken_count: usize = 0;
        while let Some(block_bytes) = reader.next_block()? {
            if self.take_kept_block(block_bytes) {
                taken_count = taken_count.saturating_add(1);
            }
        }
        Ok(taken_count)
    }

    /// Whether `block_bytes` are a block the download waits for, which passes the check on receipt:
    /// it then waits for its turn.
    fn take_kept_block(&mut self, block_bytes: Vec<u8>) -> bool {
        let position = header_hash_of(&block_bytes)
            .and_then(|block_hash| self.scheduler.position_of(&block_hash));
        let Some(position) = position else {
            return false;
        };
        let Some(expected) = self.expected_block_at(position) else {
            return false;
        };
        let Ok(copy) = check_waiting_copy(block_bytes, &expected) else {
            return false;
        };
        if !self.scheduler.take_kept(position) {
            return false;
        }
        let waiting = self.keep_or_spill(copy);
        self.received.insert(position, waiting);
        true
    }

    /// What the check on receipt reads of the block at `position`; `None` past the chain.
    pub(super) fn expected_block_at(&self, position: usize) -> Option<ExpectedBlock> {
        let height = self.height_of(position).ok()?;
        let block_hash = self.hash_at(position).ok()?;
        let contextual = self.contextual_facts_at(position, height).ok()?;
        Some(ExpectedBlock {
            chain: self.chain,
            height,
            block_hash,
            contextual,
        })
    }
}
