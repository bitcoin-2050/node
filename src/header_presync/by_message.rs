//! The two passes over a branch that leaves the node's chain long ago, while the node follows the tip: one message of the peer
//! at a time, between those of the others.

use bitcoin2050_p2p::constants::MAX_HEADERS_PER_MESSAGE;
use bitcoin2050_p2p::hashed_header::HashedHeader;
use bitcoin2050_p2p::network::Network;
use bitcoin2050_primitives::{BlockHash, BlockHeader};

use super::{
    ChainStart, HeaderCommitments, HeadersSyncPhase, HeldForChain, LowWorkSync, PassWalk,
    PresyncError, RedownloadBuffer, max_commitments,
};
use crate::chain_work::ChainWork;
use crate::header_sync::HeaderSyncError;

/// The last block that the branch shares with what the node knows.
#[derive(Debug, Clone, Copy)]
pub(crate) struct BranchStart {
    pub(crate) height: u32,
    pub(crate) header: BlockHeader,
    pub(crate) chain_work: ChainWork,
    /// The median of the times of its last eleven blocks.
    pub(crate) median_time_past: i64,
}

/// How far the passes are over the branch of one peer.
#[derive(Debug)]
pub(crate) struct BranchPasses {
    start: ChainStart,
    network: Network,
    low_work: LowWorkSync,
    walk: PassWalk,
    /// How far the first pass went.
    counted_height: u32,
    held: HeldForChain,
}

/// What a message of the branch leads to.
#[derive(Debug)]
pub(crate) enum PassStep {
    /// `proven` can be kept, and the headers after the block `after` are asked for.
    GoOn {
        proven: Vec<BlockHeader>,
        after: BlockHash,
    },
    /// `proven` can be kept: the branch has the work asked, and nothing of it is held here any more.
    Done { proven: Vec<BlockHeader> },
    /// The branch ends at `height`, below the work asked.
    TooLittleWork { height: u32 },
}

impl BranchPasses {
    /// The first pass, before any message, over the branch that leaves at `start`.
    ///
    /// # Errors
    ///
    /// [`PresyncError::ClockBehindChainStart`].
    pub(crate) fn from_start(
        start: BranchStart,
        network: Network,
        low_work: LowWorkSync,
    ) -> Result<BranchPasses, PresyncError> {
        let period_blocks = low_work.headers_sync.commitment_period_blocks;
        let most_commitments =
            max_commitments(start.median_time_past, low_work.now, period_blocks)?;
        let start = ChainStart {
            height: start.height,
            block_hash: start.header.block_hash(),
            bits: start.header.bits,
            time: start.header.time,
            chain_work: start.chain_work,
        };
        Ok(BranchPasses {
            start,
            network,
            low_work,
            walk: PassWalk::starting_at(start, HeadersSyncPhase::Presync),
            counted_height: start.height,
            held: HeldForChain {
                commitments: HeaderCommitments::new(period_blocks, most_commitments),
                buffer: RedownloadBuffer::new(low_work.headers_sync.redownload_buffer_blocks),
            },
        })
    }

    /// Takes the next message of the peer.
    ///
    /// # Errors
    ///
    /// [`HeaderSyncError`]: the message does not go on with the branch, or not with the one of the first pass. The passes are
    /// then over.
    pub(crate) fn take(&mut self, headers: &[BlockHeader]) -> Result<PassStep, HeaderSyncError> {
        let received = HashedHeader::of_each(headers);
        let is_full = headers.len() >= MAX_HEADERS_PER_MESSAGE;
        match self.walk.phase {
            HeadersSyncPhase::Presync => self.take_in_first_pass(&received, is_full),
            HeadersSyncPhase::Redownload => self.take_in_second_pass(&received, is_full),
        }
    }

    fn take_in_first_pass(
        &mut self,
        received: &[HashedHeader],
        is_full: bool,
    ) -> Result<PassStep, HeaderSyncError> {
        self.walk.take_in_first_pass(
            received,
            &mut self.held.commitments,
            self.network,
            self.low_work.network,
        )?;
        self.counted_height = self.walk.height;
        if self.walk.chain_work >= self.low_work.minimum_chain_work {
            self.walk = PassWalk::starting_at(self.start, HeadersSyncPhase::Redownload);
        } else if !is_full {
            return Ok(PassStep::TooLittleWork {
                height: self.walk.height,
            });
        }
        Ok(PassStep::GoOn {
            proven: Vec::new(),
            after: self.walk.last_hash,
        })
    }

    fn take_in_second_pass(
        &mut self,
        received: &[HashedHeader],
        is_full: bool,
    ) -> Result<PassStep, HeaderSyncError> {
        self.walk
            .take_in_second_pass(received, &mut self.held, self.network, self.low_work)?;
        let ready = self.held.buffer.ready_headers();
        let proven = ready.iter().map(|header| *header.header()).collect();
        if self.held.buffer.is_releasing_everything() {
            return Ok(PassStep::Done { proven });
        }
        if !is_full {
            return Err(HeaderSyncError::Presync(
                PresyncError::RedownloadIncomplete {
                    height: self.walk.height,
                },
            ));
        }
        Ok(PassStep::GoOn {
            proven,
            after: self.walk.last_hash,
        })
    }

    /// The last header taken, or the block that the branch leaves at: the next message follows it.
    pub(crate) fn last_hash(&self) -> BlockHash {
        self.walk.last_hash
    }

    /// The height of the last header whose work was counted.
    pub(crate) fn counted_height(&self) -> u32 {
        self.counted_height
    }

    /// The bits and the headers held for the branch.
    #[cfg(test)]
    pub(crate) fn held_counts(&self) -> (usize, usize) {
        (
            self.held.commitments.bit_count(),
            self.held.buffer.headers.len(),
        )
    }
}

#[cfg(test)]
#[path = "by_message_tests.rs"]
mod tests;
