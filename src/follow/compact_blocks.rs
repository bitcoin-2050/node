//! Compact blocks received: the handlers of `cmpctblock` and `blocktxn`, the decisions taken by
//! [`crate::compact_receipt`], the requests kept by [`crate::blocks_in_flight`].

use crate::clock::Instant;

use bitcoin2050_p2p::hashed_header::HashedHeader;
use bitcoin2050_primitives::{BlockHash, BlockHeader, ByteReader};

use super::{Follower, WorkShown};
use crate::block_reconstruction::{
    InvalidCompactBlock, MempoolCandidates, MempoolInPlace, PartialBlock, RebuildContext,
    ReconstructionError,
};
use crate::blocks_in_flight::{AskedForm, CompactProgress, RemovalScope, RequestOutcome};
use crate::chain_work::ChainWork;
use crate::compact_block::{
    BlockTransactions, BlockTransactionsRequest, HeaderAndShortIds, ReceivedTransaction,
};
use crate::compact_receipt::{
    CompactBlockSituation, CompactBlockStart, FillStep, IgnoredCompactBlock, InitStep,
    Misbehaviour, RaceContext, RebuildStatus, after_fill, after_init, start_compact_block,
};
use crate::compact_relay::{GET_BLOCK_TRANSACTIONS_COMMAND, bip152_message};
use crate::logging::LogCategory;
use crate::misbehaviour::DropCause;
use crate::peer_pool::{ConnectionKind, PeerId};
use crate::served_chain::is_recent;
use crate::state::UtxoState;
use crate::tip_timeline::TipStage;

/// How far above the tip a compact block may be and still be rebuilt.
const MAX_COMPACT_BLOCK_HEIGHT_ABOVE_TIP: u32 = 2;
/// The most transactions the node names one by one after a reconstruction.
const MAX_REQUIRED_TRANSACTIONS_LOGGED: usize = 4;

/// What a reconstruction took, for its log lines: the counts.
struct Reconstruction {
    prefilled_count: usize,
    mempool_count: usize,
    extra_count: usize,
    requested_txids: Vec<bitcoin2050_primitives::Txid>,
    requested_bytes: usize,
}

impl Reconstruction {
    /// The counts of `partial`, filled with `received`.
    fn measure(partial: &PartialBlock, received: &[ReceivedTransaction]) -> Reconstruction {
        let mut requested_txids = Vec::with_capacity(received.len());
        let mut requested_bytes: usize = 0;
        for transaction in received {
            requested_txids.push(transaction.identifiers.txid);
            requested_bytes = requested_bytes.saturating_add(transaction.raw_bytes.len());
        }
        Reconstruction {
            prefilled_count: partial.prefilled_count(),
            mempool_count: partial.found_count(),
            extra_count: partial.extra_count(),
            requested_txids,
            requested_bytes,
        }
    }
}

/// A compact block whose header was accepted: the block, where it stands, and the size of its
/// message, for the log.
struct AcceptedCompactBlock<'compact> {
    compact: &'compact HeaderAndShortIds,
    block_hash: BlockHash,
    height: u32,
    size_bytes: usize,
}

/// What reading the compact block gave, and the step the node takes after it.
struct InitOutcome {
    step: Result<InitStep, Misbehaviour>,
    partial: Option<PartialBlock>,
    missing: Vec<u16>,
    invalid: Option<InvalidCompactBlock>,
}

/// How a step of a rebuild ended.
fn rebuild_status<T>(outcome: &Result<T, ReconstructionError>) -> RebuildStatus {
    match outcome {
        Ok(_) => RebuildStatus::Done,
        Err(ReconstructionError::Failed(_)) => RebuildStatus::Failed,
        Err(ReconstructionError::Invalid(_)) => RebuildStatus::Invalid,
    }
}

/// The peer's fault a reconstruction found, if any.
fn invalid_of<T>(outcome: &Result<T, ReconstructionError>) -> Option<InvalidCompactBlock> {
    match outcome {
        Err(ReconstructionError::Invalid(invalid)) => Some(*invalid),
        Ok(_) | Err(ReconstructionError::Failed(_)) => None,
    }
}

impl<Set: UtxoState> Follower<'_, '_, Set> {
    /// A `cmpctblock` from `peer` (module documentation).
    pub(super) fn take_compact_block(&mut self, peer: PeerId, payload: &[u8]) {
        if self.session.pool.takes_no_payment() {
            crate::log_debug!(
                LogCategory::CmpctBlock,
                "peer={} gave a compact block to a node that takes no payment",
                peer.number()
            );
            self.count_ignored_compact_block();
            return;
        }
        let provides = self
            .session
            .pool
            .compact_state_of(peer)
            .is_some_and(|compact| compact.provides_compact_blocks);
        if !provides {
            crate::log_debug!(
                LogCategory::CmpctBlock,
                "peer={} gave a compact block and never said that it does (no sendcmpct)",
                peer.number()
            );
        }
        let decoded = HeaderAndShortIds::decode(&mut ByteReader::new(payload));
        let (true, Ok(compact)) = (provides, decoded) else {
            self.count_ignored_compact_block();
            return;
        };
        let Some((height, work)) = self.accept_compact_header(peer, &compact) else {
            self.count_ignored_compact_block();
            return;
        };
        // Noted once its header passed, so that compact blocks of invented headers never push the
        // real tip out of the timeline's 16 places.
        self.note_compact_block_received(peer, &compact, height, payload.len());
        let accepted = AcceptedCompactBlock {
            compact: &compact,
            block_hash: compact.header.block_hash(),
            height,
            size_bytes: payload.len(),
        };
        let situation = self.compact_block_situation(peer, &accepted.block_hash, height, work);
        match start_compact_block(&situation) {
            CompactBlockStart::Ignore(reason) => self.ignore_compact_block(peer, reason),
            CompactBlockStart::AskWholeBlock => self.ask_whole_block(peer, accepted.block_hash),
            CompactBlockStart::Rebuild => self.rebuild_under_request(peer, &accepted),
            CompactBlockStart::RebuildOptimistically => {
                self.rebuild_optimistically(peer, &accepted);
            }
        }
    }

    /// The stage line of a compact block received whose header the node accepted, at `height`.
    fn note_compact_block_received(
        &mut self,
        peer: PeerId,
        compact: &HeaderAndShortIds,
        height: u32,
        size_bytes: usize,
    ) {
        self.note_stage(
            compact.header.block_hash(),
            height,
            TipStage::CompactBlockReceived,
            format_args!(" peer={}, {size_bytes} bytes", peer.number()),
        );
    }

    /// The handling of the compact block's header.
    fn accept_compact_header(
        &mut self,
        peer: PeerId,
        compact: &HeaderAndShortIds,
    ) -> Option<(u32, ChainWork)> {
        let header = compact.header;
        let block_hash = header.block_hash();
        let Some(claimed_work) = self.claimed_work_of(&header) else {
            self.ask_for_headers(peer);
            return None;
        };
        if claimed_work < self.anti_dos_work_threshold() {
            crate::log_debug!(
                LogCategory::Net,
                "Ignoring low-work compact block from peer {}",
                peer.number()
            );
            return None;
        }
        self.take_headers(peer, &[header]);
        let height_and_work = self.height_and_work_of(&block_hash)?;
        // The peer has this block, never announced back.
        self.session.pool.record_block_announced(peer, block_hash);
        Some(height_and_work)
    }

    /// The work of the chain that `header` ends, by its own word; `None` when its parent is unknown.
    fn claimed_work_of(&self, header: &BlockHeader) -> Option<ChainWork> {
        let (_, parent_work) = self.height_and_work_of(&header.previous_block_hash)?;
        Some(parent_work.saturating_add(ChainWork::of_bits(header.bits)))
    }

    /// The header of a compact block that `peer` is still sending: kept as any other is, by the same rules and within the
    /// same bounds, so that the miners work on it already. Somebody on the way may have changed it: nothing else is done for
    /// it, and a header refused says nothing of the peer. The whole message, once here, is judged as if this one had not
    /// come.
    pub(super) fn take_header_ahead(&mut self, peer: PeerId, header: &BlockHeader) {
        let provides_compact_blocks = self
            .session
            .pool
            .compact_state_of(peer)
            .is_some_and(|compact| compact.provides_compact_blocks);
        let Some(claimed_work) = self.claimed_work_of(header) else {
            return;
        };
        if !provides_compact_blocks || claimed_work < self.anti_dos_work_threshold() {
            return;
        }
        let hashed = HashedHeader::new(*header);
        if let Err(refusal) =
            self.keep_header(Some(peer), &hashed, WorkShown::Claimed(claimed_work))
        {
            crate::log_debug!(
                LogCategory::CmpctBlock,
                "peer={}: the header of a compact block still on its way is refused: {refusal}",
                peer.number()
            );
        }
    }

    /// What the handler reads of the block `block_hash`, at `height` with `work`, once its header
    /// is accepted from `peer`.
    fn compact_block_situation(
        &self,
        peer: PeerId,
        block_hash: &BlockHash,
        height: u32,
        work: ChainWork,
    ) -> CompactBlockSituation {
        let is_peer_our_announcer = self
            .session
            .pool
            .compact_state_of(peer)
            .is_some_and(|compact_peer| compact_peer.is_our_announcer);
        let tip_time = self.active.tip().map_or(0, |tip| tip.header.time);
        let highest_rebuilt = self
            .active
            .tip_height()
            .saturating_add(MAX_COMPACT_BLOCK_HEIGHT_ABOVE_TIP);
        CompactBlockSituation {
            has_block_data: self.has_data(block_hash),
            has_more_work_than_tip: work > self.active.tip_work(),
            requests_in_flight: self.in_flight.request_count(block_hash),
            is_requested_from_peer: self.in_flight.is_requested_from(block_hash, peer),
            peer_requests_in_flight: self.in_flight.peer_request_count(peer),
            is_peer_our_announcer,
            can_direct_fetch: is_recent(tip_time),
            is_within_two_of_tip: height <= highest_rebuilt,
        }
    }

    /// A compact block ignored.
    fn ignore_compact_block(&mut self, peer: PeerId, reason: IgnoredCompactBlock) {
        if reason == IgnoredCompactBlock::Unsolicited {
            crate::log_debug!(
                LogCategory::CmpctBlock,
                "peer={} gave a compact block that nobody asked it for",
                peer.number()
            );
        }
        self.count_ignored_compact_block();
    }

    fn count_ignored_compact_block(&mut self) {
        self.compact_counts.ignored = self.compact_counts.ignored.saturating_add(1);
    }

    /// What the node reads of the block's requests before this peer's is added.
    fn race_context(&self, peer: PeerId, block_hash: &BlockHash) -> RaceContext {
        let pool = &self.session.pool;
        let is_outbound =
            |asked: PeerId| pool.kind_of(asked).is_some_and(ConnectionKind::is_outbound);
        RaceContext {
            is_first_in_flight: self.in_flight.is_first_in_flight(block_hash, peer),
            is_asked_beside_others: self
                .in_flight
                .request_of(block_hash, peer)
                .is_some_and(|request| request.form == AskedForm::Compact),
            is_peer_our_announcer: pool
                .compact_state_of(peer)
                .is_some_and(|compact_peer| compact_peer.is_our_announcer),
            is_peer_inbound: pool.kind_of(peer) == Some(ConnectionKind::Inbound),
            is_requested_from_outbound: self
                .in_flight
                .is_requested_from_any(block_hash, is_outbound),
            requests_in_flight: self.in_flight.request_count(block_hash),
        }
    }

    /// Reads `compact`: its transactions looked for in the mempool, when the node keeps one, walked
    /// in place under its read lock.
    fn initialize_partial_block(
        &self,
        compact: &HeaderAndShortIds,
    ) -> Result<PartialBlock, ReconstructionError> {
        let Some(runtime) = &self.mempool else {
            return PartialBlock::from_compact_block(compact, &MempoolCandidates::empty());
        };
        let mempool = runtime.shared().read_in_a_turn();
        let candidates =
            MempoolInPlace::new(&mempool).with_extra_pool(runtime.relay().extra_transactions());
        PartialBlock::from_compact_block(compact, &candidates)
    }

    /// The rebuild under a request of `peer`, and its next step ([`after_init`]).
    fn rebuild_under_request(&mut self, peer: PeerId, accepted: &AcceptedCompactBlock<'_>) {
        let block_hash = accepted.block_hash;
        let race = self.race_context(peer, &block_hash);
        let request_outcome = self.in_flight.request(block_hash, peer, Instant::now());
        let has_compact_block = self
            .in_flight
            .request_of(&block_hash, peer)
            .is_some_and(|request| request.compact.has_compact_block());
        if request_outcome == RequestOutcome::AlreadyFromPeer && has_compact_block {
            crate::log_debug!(
                LogCategory::Net,
                "a peer gave twice the compact block that is being filled"
            );
            self.count_ignored_compact_block();
            return;
        }
        self.compact_counts.received = self.compact_counts.received.saturating_add(1);
        let size_bytes = accepted.size_bytes;
        crate::log_debug!(
            LogCategory::CmpctBlock,
            "Initializing PartiallyDownloadedBlock for block {block_hash} using a cmpctblock of {size_bytes} bytes"
        );
        let initialized = self.initialize_partial_block(accepted.compact);
        let status = rebuild_status(&initialized);
        let missing = initialized
            .as_ref()
            .map_or_else(|_| Vec::new(), PartialBlock::missing_indexes);
        if status == RebuildStatus::Done {
            crate::log_debug!(
                LogCategory::CmpctBlock,
                "Initialized PartiallyDownloadedBlock for block {block_hash} using a cmpctblock of {size_bytes} bytes"
            );
        }
        let outcome = InitOutcome {
            step: after_init(status, !missing.is_empty(), &race),
            invalid: invalid_of(&initialized),
            partial: initialized.ok(),
            missing,
        };
        self.take_init_step(peer, accepted, outcome);
    }

    /// The step after the compact block was read.
    fn take_init_step(
        &mut self,
        peer: PeerId,
        accepted: &AcceptedCompactBlock<'_>,
        outcome: InitOutcome,
    ) {
        let block_hash = accepted.block_hash;
        let InitOutcome {
            step,
            partial,
            missing,
            invalid,
        } = outcome;
        let Ok(step) = step else {
            let fault = invalid.unwrap_or(InvalidCompactBlock::NullHeaderOrEmpty);
            self.punish_compact_block(peer, block_hash, fault);
            return;
        };
        match (step, partial) {
            (InitStep::Fill, Some(partial)) => {
                self.start_template_on_announcement(&partial);
                self.keep_rebuilding(peer, block_hash, partial);
                self.fill_from_request(peer, block_hash, Vec::new());
            }
            (InitStep::RequestTransactions, Some(partial)) => {
                self.note_stage(
                    block_hash,
                    accepted.height,
                    TipStage::TransactionsRequested,
                    format_args!(
                        " for {} transactions to peer={}",
                        missing.len(),
                        peer.number()
                    ),
                );
                self.ask_block_transactions(peer, block_hash, missing);
                // Asked first: nothing here may delay what the block waits for.
                self.start_template_on_announcement(&partial);
                self.keep_rebuilding(peer, block_hash, partial);
            }
            (InitStep::AskWholeBlock, _) => {
                self.mark_reconstruction_spent(peer, block_hash);
                self.fall_back_to_whole_block(peer, block_hash);
            }
            (InitStep::GiveUp | InitStep::Fill | InitStep::RequestTransactions, _) => {
                self.give_up_compact_block(peer, block_hash);
            }
        }
    }

    /// Keeps `partial` as the compact block being rebuilt from `peer`.
    fn keep_rebuilding(&mut self, peer: PeerId, block_hash: BlockHash, partial: PartialBlock) {
        if let Some(progress) = self.in_flight.compact_progress_mut(&block_hash, peer) {
            *progress = CompactProgress::Rebuilding(Box::new(partial));
        }
    }

    /// Marks the reconstruction from `peer` spent: its next compact block for the block is ignored,
    /// its next `blocktxn` refused.
    fn mark_reconstruction_spent(&mut self, peer: PeerId, block_hash: BlockHash) {
        if let Some(progress) = self.in_flight.compact_progress_mut(&block_hash, peer) {
            *progress = CompactProgress::Spent;
        }
    }

    /// Sends `peer` a `getblocktxn` for `missing` of `block_hash`.
    fn ask_block_transactions(&mut self, peer: PeerId, block_hash: BlockHash, missing: Vec<u16>) {
        let missing_count = missing.len();
        let request = BlockTransactionsRequest {
            block_hash,
            indexes: missing,
        };
        let Ok(message) = bip152_message(GET_BLOCK_TRANSACTIONS_COMMAND, request.encode()) else {
            return;
        };
        if self.session.pool.send(peer, message) {
            let requested = self.compact_counts.transactions_requested;
            self.compact_counts.transactions_requested = requested.saturating_add(missing_count);
        }
    }

    /// A `blocktxn` from `peer`: the block it completes, if one is being rebuilt from it.
    pub(super) fn take_block_transactions(&mut self, peer: PeerId, payload: &[u8]) {
        let Ok(answer) = BlockTransactions::decode(&mut ByteReader::new(payload)) else {
            self.count_ignored_compact_block();
            return;
        };
        let is_expected = self
            .in_flight
            .request_of(&answer.block_hash, peer)
            .is_some_and(|request| request.compact.has_compact_block());
        if !is_expected {
            crate::log_debug!(
                LogCategory::Net,
                "peer={} gave the transactions of a block that it was not asked about",
                peer.number()
            );
            return;
        }
        self.fill_from_request(peer, answer.block_hash, answer.transactions);
    }

    /// Fills the compact block being rebuilt from `peer` with `received`, and gives its next step
    /// ([`after_fill`]).
    fn fill_from_request(
        &mut self,
        peer: PeerId,
        block_hash: BlockHash,
        received: Vec<ReceivedTransaction>,
    ) {
        let is_first_in_flight = self.in_flight.is_first_in_flight(&block_hash, peer);
        let Some(progress) = self.in_flight.compact_progress_mut(&block_hash, peer) else {
            return;
        };
        let partial = match std::mem::replace(progress, CompactProgress::Spent) {
            CompactProgress::Rebuilding(partial) => partial,
            CompactProgress::Spent => {
                let fault = InvalidCompactBlock::ReconstructionAlreadyFailed;
                self.punish_compact_block(peer, block_hash, fault);
                return;
            }
            CompactProgress::Awaited => {
                *progress = CompactProgress::Awaited;
                return;
            }
        };
        let Some(height) = self.tree.get(&block_hash).map(|entry| entry.height) else {
            return;
        };
        let context = RebuildContext {
            chain: self.session.request.chain.rule_chain(),
            height,
        };
        let reconstruction = Reconstruction::measure(&partial, &received);
        let filled = partial.fill_checked(received, context);
        let step = after_fill(rebuild_status(&filled), is_first_in_flight);
        let invalid = invalid_of(&filled);
        match (step, filled) {
            (Ok(FillStep::Take), Ok(rebuilt)) => {
                self.in_flight.remove(&block_hash, RemovalScope::Peer(peer));
                self.count_rebuilt(&reconstruction);
                self.note_reconstruction(block_hash, height, &reconstruction);
                self.take_rebuilt_block(peer, rebuilt);
            }
            (Ok(FillStep::AskWholeBlock), _) => self.fall_back_to_whole_block(peer, block_hash),
            (Ok(FillStep::GiveUp | FillStep::Take), _) => {
                crate::log_debug!(
                    LogCategory::Net,
                    "the compact block of peer={} does not come whole: the one that is on its way is waited for",
                    peer.number()
                );
                self.give_up_compact_block(peer, block_hash);
            }
            (Err(_misbehaviour), _) => {
                let fault = invalid.unwrap_or(InvalidCompactBlock::NullHeaderOrEmpty);
                self.punish_compact_block(peer, block_hash, fault);
            }
        }
    }

    /// Counts a block rebuilt under a request: at once, or after a `getblocktxn`.
    fn count_rebuilt(&mut self, reconstruction: &Reconstruction) {
        let counts = &mut self.compact_counts;
        if reconstruction.requested_txids.is_empty() {
            counts.rebuilt_at_once = counts.rebuilt_at_once.saturating_add(1);
        } else {
            counts.rebuilt_after_request = counts.rebuilt_after_request.saturating_add(1);
        }
    }

    /// The optimistic reconstruction: the block, in flight from enough peers already, rebuilt from
    /// the mempool alone without a request, and taken as asked for when nothing is missing.
    fn rebuild_optimistically(&mut self, peer: PeerId, accepted: &AcceptedCompactBlock<'_>) {
        let Ok(partial) = self.initialize_partial_block(accepted.compact) else {
            return;
        };
        if !partial.missing_indexes().is_empty() {
            return;
        }
        let context = RebuildContext {
            chain: self.session.request.chain.rule_chain(),
            height: accepted.height,
        };
        let reconstruction = Reconstruction::measure(&partial, &[]);
        let Ok(rebuilt) = partial.fill_checked(Vec::new(), context) else {
            return;
        };
        let counts = &mut self.compact_counts;
        counts.received = counts.received.saturating_add(1);
        counts.rebuilt_optimistically = counts.rebuilt_optimistically.saturating_add(1);
        self.note_reconstruction(accepted.block_hash, accepted.height, &reconstruction);
        self.take_rebuilt_block(peer, rebuilt);
    }

    /// `cmpctblock` lines of a block rebuilt, then its stage line.
    fn note_reconstruction(
        &mut self,
        block_hash: BlockHash,
        height: u32,
        reconstruction: &Reconstruction,
    ) {
        crate::log_debug!(
            LogCategory::CmpctBlock,
            "Successfully reconstructed block {block_hash} with {} txn prefilled, {} txn from mempool (incl at least {} from extra pool) and {} txn ({} bytes) requested",
            reconstruction.prefilled_count,
            reconstruction.mempool_count,
            reconstruction.extra_count,
            reconstruction.requested_txids.len(),
            reconstruction.requested_bytes
        );
        if reconstruction.requested_txids.len() <= MAX_REQUIRED_TRANSACTIONS_LOGGED {
            for txid in &reconstruction.requested_txids {
                crate::log_debug!(
                    LogCategory::CmpctBlock,
                    "Reconstructed block {block_hash} required tx {txid}"
                );
            }
        }
        self.note_stage(
            block_hash,
            height,
            TipStage::Reconstructed,
            format_args!(
                " ({} prefilled, {} from mempool, {} requested)",
                reconstruction.prefilled_count,
                reconstruction.mempool_count,
                reconstruction.requested_txids.len()
            ),
        );
    }

    /// The peer's fault: its request of the block forgotten, then left and discouraged.
    fn punish_compact_block(
        &mut self,
        peer: PeerId,
        block_hash: BlockHash,
        fault: InvalidCompactBlock,
    ) {
        self.in_flight.remove(&block_hash, RemovalScope::Peer(peer));
        self.forget_requests_of(peer);
        self.session
            .pool
            .drop_peer(peer, DropCause::InvalidCompactBlock(fault));
    }

    /// The first in line's reconstruction failed: the whole block is asked of it, under the same
    /// request.
    fn fall_back_to_whole_block(&mut self, peer: PeerId, block_hash: BlockHash) {
        let fell_back = self.compact_counts.fell_back_to_whole_block;
        self.compact_counts.fell_back_to_whole_block = fell_back.saturating_add(1);
        self.ask_whole_block(peer, block_hash);
    }

    /// A peer that is not first in line gives up its race: its request is forgotten, and the block
    /// awaited from the others.
    fn give_up_compact_block(&mut self, peer: PeerId, block_hash: BlockHash) {
        self.in_flight.remove(&block_hash, RemovalScope::Peer(peer));
        let counts = &mut self.compact_counts;
        counts.given_up = counts.given_up.saturating_add(1);
    }

    /// Asks `peer` for the whole block, with its witnesses, under its request of the block; a peer
    /// not asked yet is asked anew.
    fn ask_whole_block(&mut self, peer: PeerId, block_hash: BlockHash) {
        let entry = bitcoin2050_p2p::message::InventoryEntry::witness_block(block_hash);
        if self.in_flight.is_requested_from(&block_hash, peer) {
            // A peer gone meanwhile is reported by its own event.
            let _was_sent = self.send_getdata_message(peer, vec![entry]);
            return;
        }
        self.send_getdata(peer, block_hash, entry);
    }
}
