//! The next blocks made ready before their turn, on threads of their own.
//!
//! A block waits as it was received, in memory or on the disk, with the identifiers of its transactions.
//! When its turn comes near, it is decoded, once, and passes the rules a block is judged on alone: the
//! validation has only its coins and its scripts left to look at. When the validation sets the pace, nine blocks out of
//! ten go through the disk: done on the download's own thread, that work leaves it no time for the
//! peers.

use std::num::NonZeroUsize;
use std::sync::Arc;

use bitcoin2050_consensus::Network;
use bitcoin2050_primitives::{BlockHash, BlockView, ByteReader, IdentifiedBlock};
use bitcoin2050_validation::check::{
    BlockPlace, CheckedRules, HeaderCheck, ReceiptChecks, check_decoded_block,
};

use super::own_blocks::OwnBlock;
use super::{
    DownloadError, PoolDownload, ReadyCopy, ReceivedBlock, SpillFaultCause, header_hash_of,
};
use crate::block_memory::waiting_copy_bytes;
use crate::block_spill::{BlockSpill, SpilledBlock, SpilledBytes, SpilledContent};
use crate::job_threads::JobThreads;
use crate::peer_pool::{PeerEvent, PeerPool};
use crate::receipt_check::{ReceivedCopy, WaitingCopy};

/// The next blocks made ready at once, for each thread that does it: the one it works on, and the
/// one it takes next.
const BLOCKS_AHEAD_PER_THREAD: usize = 2;

/// Where a block waits.
#[derive(Debug)]
pub(super) enum WaitingPlace {
    Memory(Arc<WaitingCopy>),
    Disk(SpilledBytes),
    /// Among the blocks of the node.
    Storage(OwnBlock),
}

/// A block to make ready.
#[derive(Debug)]
struct ReadBackJob {
    chain: Network,
    position: usize,
    height: u32,
    block_hash: BlockHash,
    place: WaitingPlace,
}

/// A block ready for its turn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadyBlock {
    /// Read back from the disk, and decoded.
    FromDisk(ReadyCopy),
    /// What the copy that the download holds lacks.
    FromMemory {
        /// Its decoded form.
        decoded: IdentifiedBlock,
        /// The rules it passed ([`ReadyCopy::checked_rules`]).
        checked_rules: Option<CheckedRules>,
    },
}

/// A block made ready, or why it could not be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockReadBack {
    /// Its place in the download.
    pub position: usize,
    pub block_hash: BlockHash,
    pub outcome: Result<ReadyBlock, DownloadError>,
}

/// The threads that make a download's blocks ready.
#[derive(Debug)]
pub(super) struct ReadBackThreads {
    threads: JobThreads<ReadBackJob>,
    /// How many of the next blocks they make ready at once.
    blocks_ahead: usize,
}

impl ReadBackThreads {
    /// `thread_count` threads, whose blocks come back among the events of `pool`.
    pub(super) fn start(thread_count: NonZeroUsize, pool: &PeerPool) -> ReadBackThreads {
        let work = |job| PeerEvent::BlockReadBack(Box::new(make_ready(job)));
        ReadBackThreads {
            threads: JobThreads::start(
                thread_count,
                "decoding the blocks received",
                &pool.event_sender(),
                work,
            ),
            blocks_ahead: thread_count.get().saturating_mul(BLOCKS_AHEAD_PER_THREAD),
        }
    }
}

fn make_ready(job: ReadBackJob) -> BlockReadBack {
    let ReadBackJob {
        chain,
        position,
        height,
        block_hash,
        place,
    } = job;
    let outcome = match place {
        WaitingPlace::Memory(copy) => {
            decoded_form_of(&copy, height).map(|decoded| ReadyBlock::FromMemory {
                checked_rules: rules_passed(chain, height, &decoded, copy.bytes.len()),
                decoded,
            })
        }
        WaitingPlace::Disk(bytes) => bytes
            .read()
            .map_err(SpillFaultCause::Storage)
            .and_then(|content| decode_again(content, block_hash))
            .map(|copy| {
                let checked_rules = rules_passed(chain, height, &copy.decoded, copy.bytes.len());
                ReadyBlock::FromDisk(ReadyCopy::new(copy, checked_rules))
            })
            .map_err(|cause| DownloadError::SpillFault {
                height,
                block_hash,
                cause,
            }),
        WaitingPlace::Storage(own_block) => own_block.read().map(|copy| {
            let checked_rules = rules_passed(chain, height, &copy.decoded, copy.bytes.len());
            ReadyBlock::FromDisk(ReadyCopy::new(copy, checked_rules))
        }),
    };
    BlockReadBack {
        position,
        block_hash,
        outcome,
    }
}

/// The rules that the block at `height` of `chain` is judged on alone, if it passes them, for the
/// validation to take. It runs them itself on a block that does not, and names the one it breaks.
fn rules_passed(
    chain: Network,
    height: u32,
    decoded: &IdentifiedBlock,
    size_bytes: usize,
) -> Option<CheckedRules> {
    // Those of the validation, or it would not take them.
    let place = BlockPlace {
        network: chain,
        height,
        header_check: HeaderCheck::ProofOfWork,
    };
    let receipt_checks = ReceiptChecks::MerkleRootAndWitnessCommitment;
    check_decoded_block(place, receipt_checks, decoded, size_bytes).ok()
}

/// The block at `height` that `copy` holds. Its check on receipt already decoded these bytes.
fn decoded_form_of(copy: &WaitingCopy, height: u32) -> Result<IdentifiedBlock, DownloadError> {
    copy.decode().ok_or(DownloadError::LostBlock { height })
}

/// The copy of `block_hash` that `content`, read back from a spill, holds. Its identifiers are the ones
/// computed on receipt, the checksum of the whole says so.
fn decode_again(
    content: SpilledContent,
    block_hash: BlockHash,
) -> Result<ReceivedCopy, SpillFaultCause> {
    let SpilledContent {
        block_bytes: bytes,
        identifiers,
    } = content;
    if header_hash_of(&bytes) != Some(block_hash) {
        return Err(SpillFaultCause::OtherBytes);
    }
    let view =
        BlockView::decode(&mut ByteReader::new(&bytes)).map_err(|_| SpillFaultCause::OtherBytes)?;
    let decoded = match identifiers {
        Some(identifiers) => IdentifiedBlock::from_parts(view.to_owned_block(), identifiers)
            .ok_or(SpillFaultCause::OtherBytes)?,
        None => view.to_identified_block(),
    };
    Ok(ReceivedCopy::new(bytes, decoded))
}

/// The copy of `block_hash`, at `height`, read back from `spill` by the caller itself.
///
/// # Errors
///
/// [`DownloadError::SpillFault`].
pub fn read_back_spilled(
    spill: &mut BlockSpill,
    spilled: SpilledBlock,
    block_hash: BlockHash,
    height: u32,
) -> Result<ReceivedCopy, DownloadError> {
    let read = spill
        .read_content(spilled)
        .map_err(SpillFaultCause::Storage);
    read.and_then(|content| decode_again(content, block_hash))
        .map_err(|cause| DownloadError::SpillFault {
            height,
            block_hash,
            cause,
        })
}

impl PoolDownload<'_> {
    /// The next block to hand over, if it was received and is in memory: its position.
    pub(super) fn take_ready_position(&mut self) -> Option<usize> {
        if self.is_next_block_not_ready() {
            return None;
        }
        self.scheduler.take_deliverable()
    }

    /// Whether the next block to hand over is received, and still has to be made ready by a thread.
    fn is_next_block_not_ready(&self) -> bool {
        let next = self.scheduler.next_delivery_position();
        match self.received.get(&next) {
            // Without threads, it is decoded when it is taken.
            Some(ReceivedBlock::Waiting(_)) => self.read_back_threads.is_some(),
            Some(
                ReceivedBlock::BeingDecoded(_)
                | ReceivedBlock::BeingRead
                | ReceivedBlock::Spilled(_)
                | ReceivedBlock::ComingBack(_),
            ) => true,
            Some(ReceivedBlock::Accepted(_) | ReceivedBlock::RuleBroken(_)) => false,
            None => self.is_own_block(next),
        }
    }

    /// Hands to the threads the next blocks to hand over that are not ready.
    pub(super) fn bring_back_next_blocks(&mut self) -> Result<(), DownloadError> {
        let Some(threads) = &self.read_back_threads else {
            return Ok(());
        };
        let next = self.scheduler.next_delivery_position();
        for position in next..next.saturating_add(threads.blocks_ahead) {
            match self.received.get(&position) {
                Some(ReceivedBlock::Spilled(spilled)) => self.bring_back(position, *spilled)?,
                Some(ReceivedBlock::Waiting(_)) => self.have_decoded(position)?,
                None if self.is_own_block(position) => self.read_own_block(position)?,
                _ => {}
            }
        }
        Ok(())
    }

    /// Hands the copy that waits in memory at `position` to the threads.
    fn have_decoded(&mut self, position: usize) -> Result<(), DownloadError> {
        let height = self.height_of(position)?;
        let block_hash = self.hash_at(position)?;
        let lost = DownloadError::LostBlock { height };
        let (Some(ReceivedBlock::Waiting(copy)), Some(threads)) =
            (self.received.remove(&position), &self.read_back_threads)
        else {
            return Err(lost);
        };
        let copy = Arc::new(copy);
        let job = ReadBackJob {
            chain: self.chain.rule_chain(),
            position,
            height,
            block_hash,
            place: WaitingPlace::Memory(Arc::clone(&copy)),
        };
        let is_queued = threads.threads.submit(job).is_ok();
        if is_queued {
            self.received
                .insert(position, ReceivedBlock::BeingDecoded(copy));
            return Ok(());
        }
        // No thread is left: the block is decoded here.
        let decoded = decoded_form_of(&copy, height)?;
        self.take_decoded(position, copy, decoded, None);
        Ok(())
    }

    /// The copy at `height`, taken out of the download, decoded by the download itself.
    pub(super) fn decode_here(
        &mut self,
        copy: WaitingCopy,
        height: u32,
    ) -> Result<ReceivedCopy, DownloadError> {
        let held_bytes = waiting_copy_bytes(&copy);
        self.in_memory_bytes = self.in_memory_bytes.saturating_sub(held_bytes);
        self.note_blocks_ahead();
        let decoded = decoded_form_of(&copy, height)?;
        Ok(ReceivedCopy::new(copy.bytes, decoded))
    }

    /// The copy at `position`, now with its `decoded` form and the rules it passed.
    fn take_decoded(
        &mut self,
        position: usize,
        copy: Arc<WaitingCopy>,
        decoded: IdentifiedBlock,
        checked_rules: Option<CheckedRules>,
    ) {
        let held_bytes = waiting_copy_bytes(&copy);
        self.in_memory_bytes = self.in_memory_bytes.saturating_sub(held_bytes);
        // The thread is done with it: the copy is the download's alone again.
        let bytes =
            Arc::try_unwrap(copy).map_or_else(|shared| shared.bytes.clone(), |copy| copy.bytes);
        let ready = ReadyCopy::new(ReceivedCopy::new(bytes, decoded), checked_rules);
        self.keep_in_memory(position, ready);
    }

    fn bring_back(&mut self, position: usize, spilled: SpilledBlock) -> Result<(), DownloadError> {
        let height = self.height_of(position)?;
        let block_hash = self.hash_at(position)?;
        let lost = DownloadError::LostBlock { height };
        let (Some(spill), Some(threads)) = (self.spill.as_mut(), &self.read_back_threads) else {
            return Err(lost);
        };
        let bytes = spill
            .bytes_of(spilled)
            .map_err(|error| DownloadError::SpillFault {
                height,
                block_hash,
                cause: SpillFaultCause::Storage(error),
            })?;
        let job = ReadBackJob {
            chain: self.chain.rule_chain(),
            position,
            height,
            block_hash,
            place: WaitingPlace::Disk(bytes),
        };
        let is_queued = threads.threads.submit(job).is_ok();
        if is_queued {
            self.received
                .insert(position, ReceivedBlock::ComingBack(spilled));
            return Ok(());
        }
        // No thread is left: the block is read back here.
        let copy = read_back_spilled(spill, spilled, block_hash, height)?;
        self.keep_in_memory(position, copy.into());
        Ok(())
    }

    /// Takes a block made ready: it waits for its turn in memory. One of a download already over
    /// changes nothing.
    pub(super) fn take_read_back(&mut self, back: BlockReadBack) -> Result<(), DownloadError> {
        if self.scheduler.hash_at(back.position) != Some(back.block_hash) {
            return Ok(());
        }
        match self.received.get(&back.position) {
            Some(ReceivedBlock::BeingDecoded(copy)) => {
                let copy = Arc::clone(copy);
                if let ReadyBlock::FromMemory {
                    decoded,
                    checked_rules,
                } = back.outcome?
                {
                    // The place held in the download goes first, so that the copy is not shared.
                    self.received.remove(&back.position);
                    self.take_decoded(back.position, copy, decoded, checked_rules);
                }
                Ok(())
            }
            Some(ReceivedBlock::ComingBack(spilled)) => {
                let spilled = *spilled;
                if let ReadyBlock::FromDisk(ready) = back.outcome? {
                    self.take_from_disk(back.position, spilled, ready)?;
                }
                Ok(())
            }
            Some(ReceivedBlock::BeingRead) => self.take_own_block(back),
            _ => Ok(()),
        }
    }

    /// The block `spilled` at `position`, read back into `ready`: the disk forgets it.
    fn take_from_disk(
        &mut self,
        position: usize,
        spilled: SpilledBlock,
        ready: ReadyCopy,
    ) -> Result<(), DownloadError> {
        let height = self.height_of(position)?;
        let block_hash = self.hash_at(position)?;
        if let Some(spill) = self.spill.as_mut() {
            spill
                .forget(spilled)
                .map_err(|error| DownloadError::SpillFault {
                    height,
                    block_hash,
                    cause: SpillFaultCause::Storage(error),
                })?;
        }
        self.keep_in_memory(position, ready);
        Ok(())
    }

    /// Has a thread make the block at `position` ready where it is, in `place`; without a thread left, it is done here.
    pub(super) fn make_ready_beside(
        &mut self,
        position: usize,
        place: WaitingPlace,
    ) -> Result<(), DownloadError> {
        let job = ReadBackJob {
            chain: self.chain.rule_chain(),
            position,
            height: self.height_of(position)?,
            block_hash: self.hash_at(position)?,
            place,
        };
        let left_to_do = match &self.read_back_threads {
            Some(threads) => threads.threads.submit(job).err(),
            None => Some(Box::new(job)),
        };
        match left_to_do {
            Some(refused) => self.take_read_back(make_ready(*refused)),
            None => Ok(()),
        }
    }

    /// The block of the node at `position`, now `ready`.
    pub(super) fn take_ready_own_block(
        &mut self,
        position: usize,
        ready: ReadyBlock,
    ) -> Result<(), DownloadError> {
        let ReadyBlock::FromDisk(ready) = ready else {
            let height = self.height_of(position)?;
            return Err(DownloadError::LostBlock { height });
        };
        self.keep_in_memory(position, ready);
        Ok(())
    }

    fn keep_in_memory(&mut self, position: usize, ready: ReadyCopy) {
        self.in_memory_bytes = self.in_memory_bytes.saturating_add(ready.held_bytes);
        self.note_blocks_ahead();
        self.received
            .insert(position, ReceivedBlock::Accepted(Box::new(ready)));
    }
}

#[cfg(test)]
mod own_blocks_tests;
#[cfg(test)]
mod tests;
