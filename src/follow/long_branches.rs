//! The branches that left the active chain long ago. Their first headers carry far less work than the node has, and anybody can
//! make such headers without end: none is kept before the peer has given enough of them. It gives them twice
//! ([`crate::header_presync`]): the first time, the node counts their work and keeps one bit in several hundred headers; the
//! second time, it keeps those that match these bits. A branch of more work than the active chain is then followed, however far
//! back it leaves.

use std::collections::BTreeMap;

use bitcoin2050_consensus::MEDIAN_TIME_SPAN_BLOCKS;
use bitcoin2050_p2p::constants::MAX_HEADERS_PER_MESSAGE;
use bitcoin2050_p2p::hashed_header::HashedHeader;
use bitcoin2050_primitives::{BlockHash, BlockHeader};

use super::{Follower, WorkShown, log_too_little_work};
use crate::branch_ancestry::BranchAncestry;
use crate::clock::Instant;
use crate::header_presync::LowWorkSync;
use crate::header_presync::by_message::{BranchPasses, BranchStart, PassStep};
use crate::header_rules::NodeClock;
use crate::logging::LogCategory;
use crate::peer_pool::PeerId;
use crate::state::UtxoState;

/// The branch that each peer is giving, one at most.
#[derive(Debug, Default)]
pub(super) struct LongBranches {
    by_peer: BTreeMap<PeerId, BranchPasses>,
}

impl LongBranches {
    /// How far the node counted the work of the branch that each peer is giving.
    pub(super) fn counted_heights(&self) -> impl Iterator<Item = (PeerId, u32)> {
        let peers = self.by_peer.iter();
        peers.map(|(peer, passes)| (*peer, passes.counted_height()))
    }

    /// `peer` left, or gives nothing more.
    pub(super) fn forget(&mut self, peer: PeerId) {
        self.by_peer.remove(&peer);
    }
}

impl<Set: UtxoState> Follower<'_, '_, Set> {
    /// Starts over the branch of `peer`, whose first `headers`, a full message, carry too little work to be kept.
    pub(super) fn begin_a_long_branch(&mut self, peer: PeerId, headers: &[BlockHeader]) {
        let parent_hash = headers.first().map(|first| first.previous_block_hash);
        let Some(start) = parent_hash.and_then(|parent_hash| self.branch_start_at(&parent_hash))
        else {
            return;
        };
        let chain = self.session.request.chain;
        let parameters = chain.parameters();
        let low_work = LowWorkSync {
            minimum_chain_work: self.anti_dos_work_threshold(),
            headers_sync: parameters.headers_sync(),
            network: parameters.consensus(),
            now: NodeClock::System.now(),
            // The time since the branch left bounds its length.
            budget_headers: usize::MAX,
            known_message_ends: &[],
        };
        match BranchPasses::from_start(start, chain.p2p_network(), low_work) {
            Ok(passes) => {
                self.header_intake
                    .long_branches
                    .by_peer
                    .insert(peer, passes);
                self.goes_on_with_a_long_branch(peer, headers);
            }
            Err(error) => log_given_up(peer, &error.to_string()),
        }
    }

    /// Whether `headers` go on with the branch that `peer` is giving. Those that do not are taken as any others, and the branch
    /// is forgotten.
    pub(super) fn goes_on_with_a_long_branch(
        &mut self,
        peer: PeerId,
        headers: &[BlockHeader],
    ) -> bool {
        if self.is_told_beside_a_long_branch(peer, headers) {
            return true;
        }
        let Some(passes) = self.header_intake.long_branches.by_peer.get_mut(&peer) else {
            return false;
        };
        let step = match passes.take(headers) {
            Ok(step) => step,
            Err(error) => {
                self.header_intake.long_branches.forget(peer);
                log_given_up(peer, &error.to_string());
                return false;
            }
        };
        self.session.pool.note_headers_answered(peer);
        match step {
            PassStep::GoOn { proven, after } => {
                if self.keep_proven_headers(peer, &proven) {
                    self.ask_for_headers_past(peer, after);
                }
            }
            PassStep::Done { proven } => {
                self.header_intake.long_branches.forget(peer);
                if self.keep_proven_headers(peer, &proven) {
                    self.note_end_of_long_branch(peer, headers);
                }
            }
            PassStep::TooLittleWork { height } => {
                self.header_intake.long_branches.forget(peer);
                log_too_little_work(peer, height);
            }
        }
        true
    }

    /// Whether `headers` are those of a block that `peer` tells of while it owes the next part of its branch: they follow nothing
    /// that the node knows, and the part owed is still to come. Taken for that part, they would end the branch, and what comes
    /// next would follow nothing either.
    fn is_told_beside_a_long_branch(&mut self, peer: PeerId, headers: &[BlockHeader]) -> bool {
        let long_branches = &self.header_intake.long_branches;
        let (Some(passes), Some(first)) = (long_branches.by_peer.get(&peer), headers.first())
        else {
            return false;
        };
        let parent_hash = first.previous_block_hash;
        let is_told_apart = parent_hash != passes.last_hash() && !self.is_known(&parent_hash);
        let is_part_owed = self
            .session
            .pool
            .is_awaiting_headers_from(peer, Instant::now());
        if !is_told_apart || !is_part_owed {
            return false;
        }
        if let Some(last) = headers.last() {
            self.note_peer_has(peer, last.block_hash());
        }
        true
    }

    /// Keeps the headers that `peer` gave twice; `false` when one breaks a rule, and the peer is left.
    fn keep_proven_headers(&mut self, peer: PeerId, proven: &[BlockHeader]) -> bool {
        for hashed in &HashedHeader::of_each(proven) {
            if let Err(refusal) = self.keep_header(Some(peer), hashed, WorkShown::Proven) {
                self.leave_for_headers(peer, refusal);
                return false;
            }
        }
        true
    }

    /// The branch is kept up to the last of `headers`: `peer` has its blocks, and gives what follows when there may be more.
    fn note_end_of_long_branch(&mut self, peer: PeerId, headers: &[BlockHeader]) {
        let Some(last_hash) = headers.last().map(BlockHeader::block_hash) else {
            return;
        };
        crate::log_info!(
            "peer={} gave twice the headers of a branch that leaves the chain far back: it has the work asked, and is kept",
            peer.number()
        );
        self.note_peer_has(peer, last_hash);
        if headers.len() >= MAX_HEADERS_PER_MESSAGE {
            self.ask_for_headers_past(peer, last_hash);
        }
    }

    /// The block `block_hash`, on the active chain or in the tree, as the start of a branch.
    fn branch_start_at(&self, block_hash: &BlockHash) -> Option<BranchStart> {
        let (height, chain_work) = self.height_and_work_of(block_hash)?;
        let ancestry = BranchAncestry::ending_at(*block_hash, &self.active, &self.tree)?;
        let span = u32::try_from(MEDIAN_TIME_SPAN_BLOCKS).unwrap_or(u32::MAX);
        let mut times = Vec::with_capacity(MEDIAN_TIME_SPAN_BLOCKS);
        for depth in 0..span {
            let Some(ancestor_height) = height.checked_sub(depth) else {
                break;
            };
            let Some(header) = ancestry.header_at_height(ancestor_height) else {
                break;
            };
            times.push(header.time);
        }
        times.sort_unstable();
        let median_time = times.get(times.len() / 2).copied()?;
        Some(BranchStart {
            height,
            header: ancestry.header_at_height(height)?,
            chain_work,
            median_time_past: i64::from(median_time),
        })
    }
}

fn log_given_up(peer: PeerId, reason: &str) {
    crate::log_debug!(
        LogCategory::Net,
        "Headers of a long branch given up, peer={}: {reason}",
        peer.number()
    );
}
