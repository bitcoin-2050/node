//! The follower's side of the node's interfaces (RPC, REST, ZMQ, mining).

use std::collections::HashSet;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, Sender, TryRecvError};
use std::time::Duration;

use bitcoin2050_consensus::UnixTimeSeconds;
use bitcoin2050_p2p::chunked_headers::ChunkedHeaders;
use bitcoin2050_p2p::header_chain::HeaderChainError;
use bitcoin2050_primitives::{BlockHash, IdentifiedBlock};

use super::pacing::Pacing;
use super::tip_log_lines::BlocksToCome;
use super::{FollowError, Follower, NO_PEER, ReceiptFault, ReceivedBlock};
use bitcoin2050_validation::chain::InvalidBlock;

use crate::chain_work::ChainWork;
use crate::clock::Instant;
use crate::coin_answers::{NO_COINS_YET, answer_about_coins, refuse_without_coins, snapshot_of};
use crate::coins_cache::WriteCause;
use crate::header_sync::{HeaderContextRefusal, HeaderSyncError};
use crate::header_tree::{TreeHeader, TreeStatus};
use crate::mempool::events::{MempoolEvent, RemovalReason};
use crate::mempool_runtime::{MempoolRuntime, unix_now_seconds};
use crate::mining::MiningService;
use crate::mining::proposal::ProposalVerdict;
use crate::misbehaviour::{BlockVerdict, DropCause, verdict_of};
use crate::receipt_check::{
    CopiedBlock, CopyRefusal, ReceivedCopy, SubmittedBlock, check_submitted_copy,
};
use crate::services::chain_view::{
    ActivePublication, ActiveRecord, ChainEntry, ChainPlace, DiskUsage, FoldedBlocks,
    OffChainStatus, PublishedChain,
};
use crate::services::event_queue::{EventQueue, MAX_PENDING_CALLBACKS, OwnedBlockEvent};
use crate::services::notifications::{ChainNotifications, DownloadState};
use crate::services::peer_facts::{InFlightHeights, find_peer, peer_summaries_of};
use crate::services::requests::{
    ChainCommand, CoinSetSnapshot, CoinSetUnavailable, CoinsAtTip, DisconnectTarget,
    FollowerQuestion, GENERIC_REJECTION, LaneRequest, LocalRequest, LocalRequests,
    PeerCommandRefusal, PeerSummary, PruneRefusal, SubmitVerdict, TemplateLane, answer_caller,
};
use crate::services::sync_publication::{answer_during_initial_sync, disk_usage_of, prune_mode_of};
use crate::solution_relay::{AnnouncedBlock, leave_unless_accepted};
use crate::state::UtxoState;
use crate::storage::NodeStorage;
use crate::storage::block_index::{BlockIndexEntry, BlockValidity};
use crate::storage::prune::MIN_BLOCKS_TO_KEEP;
use crate::sync::prune_after_height;
use crate::tx_relay::announcement::RelayPacing;

/// The node never prunes manually at height 0.
const FIRST_PRUNABLE_HEIGHT: u32 = 1;
/// The time between two publications of the headers off the chain while blocks are on their way: each block connected takes one
/// away, and a row of small blocks would have the others gone through again and again.
const LEAST_REST_WHILE_BLOCKS_COME: Duration = Duration::from_millis(50);
/// The reason for a block whose parent is unknown.
const UNKNOWN_PARENT_REASON: &str = "prev-blk-not-found";
/// The reason for a header failing its proof of work.
const HIGH_HASH_REASON: &str = "high-hash";
/// The reason for a header older than its median time past.
const TIME_TOO_OLD_REASON: &str = "time-too-old";
/// The reason for a block on an invalid branch.
pub(super) const INVALID_PARENT_REASON: &str = "bad-prevblk";

/// What the node's interfaces give the follower: where to publish the chain, where the requests
/// come from, the mining service to feed, and who to tell of new blocks.
#[derive(Clone)]
pub struct NodeInterfaces {
    /// The chain the interfaces read.
    pub chain: PublishedChain,
    /// The requests' way in, attached once the follower starts.
    pub requests: LocalRequests,
    /// The template path, when the chain is served.
    pub mining: Option<Arc<MiningService>>,
    /// The subscribers to the chain's and the mempool's events (ZMQ, the wallets), told through the
    /// follower's [`EventQueue`].
    pub notifications: Vec<Arc<dyn ChainNotifications>>,
}

impl std::fmt::Debug for NodeInterfaces {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NodeInterfaces")
            .field("chain", &self.chain.chain())
            .field("notification_count", &self.notifications.len())
            .finish_non_exhaustive()
    }
}

/// A block submitted (`submitblock`) waiting for its verdict.
struct Submission {
    block_hash: BlockHash,
    /// The block, checked again on the tip in the order if it is refused: shared, for few are.
    block: Arc<IdentifiedBlock>,
    reply: Sender<SubmitVerdict>,
}

/// The interfaces once attached, and what the follower keeps for them.
pub(super) struct AttachedInterfaces {
    interfaces: NodeInterfaces,
    /// The events on their way to the subscribers, delivered on a thread of their own.
    events: EventQueue,
    is_stop_requested: bool,
    submissions: Vec<Submission>,
    /// What the operator asks of the chain, obeyed between two events.
    chain_commands: Vec<ChainCommand>,
    published_tree_change: Option<u64>,
    /// When the headers off the active chain may be published again.
    off_chain_pacing: Pacing,
    /// The mempool's changes, from the follower's mempool runtime, for the publishers.
    mempool_events: Option<Receiver<MempoolEvent>>,
    /// The last block connected and not yet announced as the tip: announced once the step of the
    /// activation that connected it ends ([`Follower::announce_tip`]).
    unannounced_tip: Option<Arc<OwnedBlockEvent>>,
    /// The blocks connected and not yet told, in order: those that take the place of others wait for the payments of these to be back in the
    /// mempool ([`Follower::tell_connected_blocks`]).
    untold_blocks: Vec<Arc<OwnedBlockEvent>>,
    /// The requests of the template path, served between two pieces of the follower's work
    /// ([`Follower::serve_waiting_template_requests`]).
    template_lane: TemplateLane,
}

impl AttachedInterfaces {
    /// The interfaces as the program gave them.
    pub(super) const fn given(&self) -> &NodeInterfaces {
        &self.interfaces
    }

    /// The chain the interfaces read, for the memory probe.
    pub(super) fn published_chain(&self) -> &PublishedChain {
        &self.interfaces.chain
    }

    /// The way in of the requests, for a thread that answers with one.
    pub(super) fn requests(&self) -> &LocalRequests {
        &self.interfaces.requests
    }

    /// The mining service, for a thread that makes a template.
    pub(super) fn mining_shared(&self) -> Option<Arc<MiningService>> {
        self.interfaces.mining.clone()
    }

    /// The mining service, when the chain is served.
    pub(super) fn mining(&self) -> Option<&MiningService> {
        self.interfaces.mining.as_deref()
    }
}

/// The tree of headers at one moment: how many times it changed, and how many headers it holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct TreeMoment {
    change_count: u64,
    header_count: usize,
}

/// What `getchaintips` says of a header off the active chain: a branch of which a
/// block is missing is `headers-only`, whatever its own block.
fn off_chain_status_of(
    status: TreeStatus,
    validity: Option<BlockValidity>,
    is_whole: bool,
) -> OffChainStatus {
    match (status, validity) {
        (TreeStatus::Invalid, _) | (_, Some(BlockValidity::Failed)) => OffChainStatus::Invalid,
        (TreeStatus::Valid, _) if !is_whole => OffChainStatus::HeadersOnly,
        (TreeStatus::Valid, Some(BlockValidity::Scripts)) => OffChainStatus::ValidFork,
        (TreeStatus::Valid, _) => OffChainStatus::ValidHeaders,
    }
}

/// What is published of `tree_header`, off the active chain; `is_whole` when its block and all those before it came.
fn off_chain_entry_of(
    tree_header: &TreeHeader,
    block_hash: &BlockHash,
    index_entry: Option<BlockIndexEntry>,
    is_whole: bool,
) -> ChainEntry {
    let validity = index_entry.map(|entry| entry.validity);
    let status = off_chain_status_of(tree_header.status, validity, is_whole);
    ChainEntry {
        block_hash: *block_hash,
        header: tree_header.header,
        height: tree_header.height,
        chain_work: tree_header.chain_work,
        transaction_count: index_entry.map_or(0, |entry| entry.transaction_count),
        block_position: index_entry.and_then(|entry| entry.block_position),
        undo_position: index_entry.and_then(|entry| entry.undo_position),
        place: ChainPlace::OffChain(status),
    }
}

impl<Set: UtxoState> Follower<'_, '_, Set> {
    /// Publishes the whole chain, starts the delivery of the events, and takes requests from now
    /// on.
    ///
    /// # Errors
    ///
    /// [`FollowError::NotificationThread`]: the thread delivering the events did not start.
    pub(super) fn attach_interfaces(
        &mut self,
        interfaces: Option<NodeInterfaces>,
    ) -> Result<(), FollowError> {
        let Some(interfaces) = interfaces else {
            return Ok(());
        };
        let events = EventQueue::start(interfaces.notifications.clone())
            .map_err(|error| FollowError::NotificationThread(error.to_string()))?;
        if let Some(storage) = self.session.storage.as_ref() {
            interfaces.chain.set_reader(storage.block_reader());
        }
        let active = self.active_publication();
        let off_chain = self.off_chain_entries();
        interfaces
            .chain
            .publish_prune_mode(prune_mode_of(self.session.options.prune));
        // A block found here is told before it is kept: whoever asks for it meanwhile waits for it.
        let most_recent = self.session.served.most_recent_block();
        interfaces
            .chain
            .ready_peers()
            .keep_blocks_in(most_recent.clone());
        // The first to read the chain reads what is wrong with it too.
        self.publish_warnings_in(&interfaces.chain);
        interfaces.chain.publish_active(active, off_chain);
        interfaces.chain.publish_branches_known();
        interfaces.chain.publish_disk_usage(self.disk_usage());
        // The requests are taken once the chain they read is published.
        let template_lane = interfaces
            .requests
            .attach_with_template_lane(self.session.pool.event_sender());
        let attached = AttachedInterfaces {
            interfaces,
            events,
            // A stop asked while the initial sync ended is obeyed at the first turn.
            is_stop_requested: self.session.pool.is_stop_requested(),
            submissions: Vec::new(),
            chain_commands: Vec::new(),
            published_tree_change: Some(self.tree.change_count()),
            off_chain_pacing: Pacing::default(),
            mempool_events: self.mempool.as_mut().map(MempoolRuntime::subscribe),
            unannounced_tip: None,
            untold_blocks: Vec::new(),
            template_lane,
        };
        self.interfaces = Some(attached);
        Ok(())
    }

    /// Serves every request waiting on the template lane, oldest first: called between two pieces
    /// of the follower's work, where its chain, coins and mempool agree.
    pub(super) fn serve_waiting_template_requests(&mut self) {
        loop {
            let waiting = self
                .interfaces
                .as_ref()
                .and_then(|attached| attached.template_lane.next_waiting_timed());
            let Some(LaneRequest { request, asked_at }) = waiting else {
                return;
            };
            self.template_asked_at = Some(asked_at);
            self.take_local_request(request);
            self.template_asked_at = None;
        }
    }

    /// Before a block is connected: past the bound of pending callbacks, waits until they are all
    /// delivered.
    pub(super) fn limit_pending_callbacks(&self) {
        if let Some(attached) = self.interfaces.as_ref() {
            attached.events.limit_pending();
        }
    }

    /// Stops taking requests and wakes every waiter: the follower is shutting down.
    pub(super) fn detach_interfaces(&mut self) {
        if let Some(attached) = self.interfaces.as_ref() {
            attached.interfaces.requests.detach();
            // A node that leaves for a snapshot is back in a moment: those who wait for its tip go on.
            if !attached.interfaces.requests.is_leaving_for_a_snapshot() {
                attached.interfaces.chain.announce_shutdown();
            }
        }
    }

    /// Tells the publishers of the mempool's changes since the last turn: `rawtx` and `hashtx` for
    /// an addition, `sequence` for both; a removal for a block is told with the block instead.
    pub(super) fn publish_mempool_events(&self) {
        let Some(attached) = self.interfaces.as_ref() else {
            return;
        };
        let (Some(events), Some(runtime)) =
            (attached.mempool_events.as_ref(), self.mempool.as_ref())
        else {
            return;
        };
        loop {
            let event = match events.try_recv() {
                Ok(event) => event,
                Err(TryRecvError::Empty | TryRecvError::Disconnected) => return,
            };
            tell_mempool_event(&attached.events, runtime, &event);
        }
    }

    /// Whether `stop` was asked.
    pub(super) fn is_stop_requested(&self) -> bool {
        self.interfaces
            .as_ref()
            .is_some_and(|attached| attached.is_stop_requested)
    }

    /// The published entry of the active block at `height`.
    fn active_entry_at(&self, height: u32) -> Option<ChainEntry> {
        let block = self.active.block_at(height)?;
        let index_entry = self
            .session
            .storage
            .as_ref()
            .and_then(|storage| storage.index().entry(&block.block_hash));
        Some(ChainEntry {
            block_hash: block.block_hash,
            header: block.header,
            height,
            chain_work: block.chain_work,
            transaction_count: index_entry
                .as_ref()
                .map_or(0, |entry| entry.transaction_count),
            block_position: index_entry.as_ref().and_then(|entry| entry.block_position),
            undo_position: index_entry.as_ref().and_then(|entry| entry.undo_position),
            place: ChainPlace::Active,
        })
    }

    /// The active chain to publish: its headers shared with the served chain, which holds the same,
    /// and the record of each block.
    fn active_publication(&self) -> ActivePublication {
        let records = self.active_records();
        let record_count = records.len();
        let shared = ActivePublication {
            headers: self.session.served.active_headers(),
            heights: self.active.block_heights().clone(),
            records,
            folded: FoldedBlocks::default(),
        };
        let active_tip_header = self.active.tip().map(|block| block.header);
        if shared.ends_at(active_tip_header.as_ref()) {
            return shared;
        }
        crate::log_error!(
            "error: the served chain holds {} headers, the active chain {record_count} blocks; the published chain copies its headers",
            shared.headers.len()
        );
        ActivePublication {
            headers: self.active_headers_copied(),
            heights: shared.heights,
            records: shared.records,
            folded: FoldedBlocks::default(),
        }
    }

    /// What each active block adds to its header, from the genesis block.
    fn active_records(&self) -> Vec<ActiveRecord> {
        let block_count = usize::try_from(self.active.tip_height())
            .unwrap_or(0)
            .saturating_add(1);
        let mut records = Vec::with_capacity(block_count);
        for height in 0..=self.active.tip_height() {
            let Some(entry) = self.active_entry_at(height) else {
                break;
            };
            records.push(ActiveRecord::of_entry(&entry));
        }
        records
    }

    /// The active chain's headers, copied.
    fn active_headers_copied(&self) -> ChunkedHeaders {
        let mut headers = ChunkedHeaders::new();
        for height in 0..=self.active.tip_height() {
            let Some(block) = self.active.block_at(height) else {
                break;
            };
            headers.push(block.header);
        }
        headers
    }

    /// The headers off the active chain, with what `getchaintips` says of each.
    fn off_chain_entries(&self) -> Vec<ChainEntry> {
        let failed_before = self.false_blocks.failed_before_this_start();
        let failed_before = failed_before.filter(|(block_hash, _)| {
            self.tree.get(block_hash).is_none() && self.active.height_of(block_hash).is_none()
        });
        let mut by_height: Vec<_> = self.tree.entries().chain(failed_before).collect();
        by_height.sort_unstable_by_key(|(_, tree_header)| tree_header.height);
        // The blocks received, or pruned since, with every block before them.
        let mut whole_branches = HashSet::new();
        // The blocks known to be false, though the operator took them back, and those after them.
        let mut false_branches = HashSet::new();
        let mut entries = Vec::with_capacity(by_height.len());
        for (block_hash, tree_header) in by_height {
            let parent_hash = tree_header.header.previous_block_hash;
            let is_parent_whole = whole_branches.contains(&parent_hash)
                || self.active.height_of(&parent_hash).is_some();
            let index_entry = self.index_entry_of(block_hash);
            let is_whole =
                is_parent_whole && self.has_been_received(block_hash, index_entry.as_ref());
            if is_whole {
                whole_branches.insert(*block_hash);
            }
            let mut entry = off_chain_entry_of(tree_header, block_hash, index_entry, is_whole);
            if self.false_blocks.contains(block_hash) || false_branches.contains(&parent_hash) {
                false_branches.insert(*block_hash);
                entry.place = ChainPlace::OffChain(OffChainStatus::Invalid);
            }
            entries.push(entry);
        }
        entries
    }

    fn index_entry_of(&self, block_hash: &BlockHash) -> Option<BlockIndexEntry> {
        self.session.storage.as_ref()?.index().entry(block_hash)
    }

    /// Whether the block itself came, though pruned since: more than its header. `index_entry` is what the index has of it.
    fn has_been_received(
        &self,
        block_hash: &BlockHash,
        index_entry: Option<&BlockIndexEntry>,
    ) -> bool {
        index_entry.is_some_and(|entry| entry.transaction_count > 0)
            || self.received.contains_key(block_hash)
    }

    /// Has the headers off the active chain published again at the next turn: a block of one of
    /// them is now in the files, where `getblock` reads it.
    pub(super) fn note_side_block_stored(&mut self) {
        if let Some(attached) = self.interfaces.as_mut() {
            attached.published_tree_change = None;
        }
    }

    /// Publishes what the files take on the disk, once the state is written.
    pub(super) fn publish_disk_usage(&self) {
        if let Some(attached) = self.interfaces.as_ref() {
            let chain = &attached.interfaces.chain;
            chain.publish_disk_usage(self.disk_usage());
        }
    }

    /// The bytes of the block and undo files, and of the state file.
    fn disk_usage(&self) -> DiskUsage {
        let state_file = self
            .session
            .persistence
            .map(|persistence| persistence.state_file.as_path());
        disk_usage_of(self.session.storage.as_ref(), state_file)
    }

    /// Republishes the headers off the active chain when the tree changed, less often the longer it
    /// takes: the loop comes back within a tenth of a second for the last change.
    pub(super) fn refresh_off_chain(&mut self) {
        self.refresh_warnings();
        let now = Instant::now();
        let is_due = self
            .interfaces
            .as_ref()
            .is_some_and(|attached| attached.off_chain_pacing.is_due(now));
        if is_due {
            self.publish_off_chain();
        }
    }

    /// Publishes whether a refused chain is far ahead of the active one, and the rules in force that the node does not know.
    pub(super) fn refresh_warnings(&mut self) {
        let attached = self.interfaces.as_ref();
        if let Some(chain) = attached.map(|attached| attached.interfaces.chain.clone()) {
            self.publish_warnings_in(&chain);
        }
    }

    fn publish_warnings_in(&mut self, chain: &PublishedChain) {
        let tip_block_work = self
            .active
            .tip()
            .map_or(ChainWork::ZERO, |tip| ChainWork::of_bits(tip.header.bits));
        let is_far_ahead = self
            .chain_alarms
            .best_refused
            .is_far_ahead_of(self.active.tip_work(), tip_block_work);
        chain.publish_refused_chain_ahead(is_far_ahead);
        chain.publish_better_branch_left_aside(self.is_a_better_branch_left_aside());
        let tip = self.active_entry_at(self.active.tip_height());
        // Far behind, the node reads of rules that a later version may know: it is told of once it follows the chain.
        if tip.is_some_and(|tip| !chain.is_catching_up(&tip)) {
            chain.publish_unknown_rules(
                self.chain_alarms.unknown_rules.in_force_after(&self.active),
            );
        }
    }

    /// Publishes the headers off the active chain, if the tree changed since they were.
    pub(super) fn publish_off_chain(&mut self) {
        let tree_change = self.tree.change_count();
        let started = Instant::now();
        let is_changed = self
            .interfaces
            .as_ref()
            .is_some_and(|attached| attached.published_tree_change != Some(tree_change));
        if !is_changed {
            return;
        }
        let entries = self.off_chain_entries();
        let blocks_to_come = self.blocks_to_come();
        if let Some(attached) = self.interfaces.as_mut() {
            attached.interfaces.chain.replace_off_chain(entries);
            attached.published_tree_change = Some(tree_change);
            let least_rest = match blocks_to_come {
                BlocksToCome::Some => LEAST_REST_WHILE_BLOCKS_COME,
                BlocksToCome::None => Duration::ZERO,
            };
            let ended = Instant::now();
            attached
                .off_chain_pacing
                .note_done_unhurried(started, ended, least_rest);
        }
    }

    /// What the tree is now, for [`Follower::publish_added_header`] to know that it took one header and changed in no other way.
    pub(super) fn tree_moment(&self) -> TreeMoment {
        TreeMoment {
            change_count: self.tree.change_count(),
            header_count: self.tree.len(),
        }
    }

    /// Publishes the header `block_hash` beside those published, when it is all that the tree took since `before`: with
    /// thousands of headers off the chain, publishing them all again for each new one took longer than its checks. In any other
    /// case nothing is done, and all are published in their turn.
    pub(super) fn publish_added_header(&mut self, block_hash: &BlockHash, before: TreeMoment) {
        let now = self.tree_moment();
        let took_one_header = now.change_count == before.change_count.wrapping_add(1)
            && now.header_count == before.header_count.saturating_add(1);
        // A block that came makes others whole: they are all looked at.
        let index_entry = self.index_entry_of(block_hash);
        if !took_one_header || self.has_been_received(block_hash, index_entry.as_ref()) {
            return;
        }
        let Some(tree_header) = self.tree.get(block_hash) else {
            return;
        };
        let entry = off_chain_entry_of(tree_header, block_hash, index_entry, false);
        let Some(attached) = self.interfaces.as_mut() else {
            return;
        };
        if attached.published_tree_change == Some(before.change_count) {
            attached.interfaces.chain.add_off_chain(entry);
            attached.published_tree_change = Some(now.change_count);
        }
    }

    /// Step two of a connected block, before the peers are told: the published chain moves its tip
    /// and wakes its waiters.
    pub(super) fn publish_connected_tip(&mut self, height: u32) {
        let Some(entry) = self.active_entry_at(height) else {
            return;
        };
        if let Some(attached) = self.interfaces.as_ref() {
            attached.interfaces.chain.push_active(entry);
        }
        self.note_checked_ahead(&entry.block_hash, entry.chain_work);
    }

    /// Step three of a connected block, after the peers: the size on disk, then the publishers of
    /// events (`BlockConnected`), at once unless payments are to come back first; the tip is announced when the step ends
    /// ([`Follower::announce_tip`]).
    pub(super) fn tell_publishers_connected(
        &mut self,
        height: u32,
        block_hash: BlockHash,
        block: &Arc<IdentifiedBlock>,
    ) {
        // The files of the state change when it is written: they are not all looked at for each block.
        let blocks_bytes = self
            .session
            .storage
            .as_ref()
            .map_or(0, NodeStorage::current_usage_bytes);
        let Some(attached) = self.interfaces.as_mut() else {
            return;
        };
        attached.interfaces.chain.publish_blocks_usage(blocks_bytes);
        if !attached.events.has_subscribers() {
            return;
        }
        let event = Arc::new(OwnedBlockEvent {
            block_hash,
            height,
            block: Arc::clone(block),
        });
        attached.unannounced_tip = Some(Arc::clone(&event));
        attached.untold_blocks.push(event);
        // No more blocks wait than callbacks may: a long branch does not fill the memory.
        let has_too_many = attached.untold_blocks.len() > MAX_PENDING_CALLBACKS;
        let awaits_payments = self
            .mempool
            .as_ref()
            .is_some_and(MempoolRuntime::has_payments_to_return);
        if has_too_many || !awaits_payments {
            self.tell_connected_blocks();
        }
    }

    /// Tells the publishers of the blocks connected since the last call, after what changed in the mempool: whoever keeps a copy of it by
    /// the events alone sees a payment leave for a block's sake before the block, and those of a block that left come back before the block that takes
    /// its place.
    pub(super) fn tell_connected_blocks(&mut self) {
        let Some(attached) = self.interfaces.as_mut() else {
            return;
        };
        let blocks = std::mem::take(&mut attached.untold_blocks);
        if blocks.is_empty() {
            return;
        }
        if let Some(runtime) = self.mempool.as_mut() {
            runtime.tell_changes_before_the_block();
        }
        self.publish_mempool_events();
        if let Some(told) = self.interfaces.as_ref() {
            for block in blocks {
                told.events.block_connected(block);
            }
        }
    }

    /// The tip announced to the publishers: the last block connected, once a step of the activation
    /// ends on it.
    pub(super) fn announce_tip(&mut self) {
        self.tell_connected_blocks();
        let unannounced_tip = self
            .interfaces
            .as_mut()
            .and_then(|attached| attached.unannounced_tip.take());
        let Some(tip) = unannounced_tip else {
            return;
        };
        let state = self.download_state_at(tip.height);
        if let Some(attached) = self.interfaces.as_ref() {
            attached.events.tip_updated(tip, state);
        }
    }

    /// The operator had the chain step back: whoever follows its tip alone is told of the one that it is on now. A branch that takes the place of the
    /// blocks left is announced next, as any other.
    pub(super) fn tell_tip_taken_back(&self) {
        let height = self.active.tip_height();
        let state = self.download_state_at(height);
        let tip_hash = self.active.hash_at(height);
        if let (Some(attached), Some(tip_hash)) = (self.interfaces.as_ref(), tip_hash) {
            attached.events.tip_taken_back(tip_hash, state);
        }
    }

    fn download_state_at(&self, height: u32) -> DownloadState {
        let entry = self.active_entry_at(height);
        let is_following = self.interfaces.as_ref().is_some_and(|attached| {
            entry.is_some_and(|entry| !attached.interfaces.chain.is_catching_up(&entry))
        });
        if is_following {
            DownloadState::Following
        } else {
            DownloadState::InitialDownload
        }
    }

    /// The chain leaves a tip of work `work_left` for another branch ([`PublishedChain::start_branch_change`]).
    pub(super) fn start_branch_change(&self, work_left: ChainWork) {
        if let Some(attached) = self.interfaces.as_ref() {
            attached.published_chain().start_branch_change(work_left);
        }
    }

    pub(super) fn end_branch_change(&self) {
        if let Some(attached) = self.interfaces.as_ref() {
            attached.published_chain().end_branch_change();
        }
    }

    /// The block `block_hash`, disconnected at `height`: the published chain steps back, the publishers are given it.
    pub(super) fn tell_interfaces_disconnected(
        &mut self,
        height: u32,
        block_hash: BlockHash,
        block: Arc<IdentifiedBlock>,
    ) {
        self.tell_connected_blocks();
        if let Some(attached) = self.interfaces.as_mut() {
            attached.unannounced_tip = None;
        }
        let Some(attached) = self.interfaces.as_ref() else {
            return;
        };
        attached
            .interfaces
            .chain
            .pop_active(OffChainStatus::ValidFork);
        if !attached.events.has_subscribers() {
            return;
        }
        attached.events.block_disconnected(OwnedBlockEvent {
            block_hash,
            height,
            block,
        });
    }

    /// The active chain went back to a fork: the template kept is dropped.
    pub(super) fn rebuild_mining(&mut self) {
        self.tell_mining_the_tip_changed();
    }

    fn tell_mining_the_tip_changed(&self) {
        let mining = self
            .interfaces
            .as_ref()
            .and_then(|attached| attached.interfaces.mining.as_deref());
        if let Some(mining) = mining {
            mining.tip_changed();
        }
    }
}

/// The requests.
impl<Set: UtxoState> Follower<'_, '_, Set> {
    /// Answers one request of the interfaces.
    pub(super) fn take_local_request(&mut self, request: LocalRequest) {
        match request {
            LocalRequest::SubmitBlock {
                copy,
                announced,
                reply,
            } => self.take_submitted_copy(copy, announced, reply),
            LocalRequest::Chain(command) => self.keep_chain_command(command),
            LocalRequest::Question(question) => self.answer_question(question),
            question @ (LocalRequest::Coin { .. }
            | LocalRequest::CoinLookup(_)
            | LocalRequest::CoinSetStatistics { .. }) => self.take_coin_question(question),
            LocalRequest::OldBlock(request) => self.take_old_block_request(request),
            LocalRequest::Peers { reply } => {
                answer_caller(&reply, self.peer_summaries());
            }
            LocalRequest::RelayPacing { reply } => {
                answer_caller(&reply, self.relay_pacing());
            }
            // The pool's alone, as before the follower.
            request @ (LocalRequest::NetTotals { .. }
            | LocalRequest::AddedNodes { .. }
            | LocalRequest::LocalServices { .. }
            | LocalRequest::AddressTableSizes { .. }
            | LocalRequest::NetworkReach { .. }
            | LocalRequest::NodeAddresses { .. }
            | LocalRequest::AddNode { .. }
            | LocalRequest::PeerControl(_)
            | LocalRequest::AddConnection { .. }) => {
                let pool = &mut self.session.pool;
                answer_during_initial_sync(pool, request, InFlightHeights::none);
            }
            LocalRequest::DisconnectNode { target, reply } => {
                answer_caller(&reply, self.disconnect_node(&target));
            }
            LocalRequest::PruneBlockchain { height, reply } => {
                answer_caller(&reply, self.prune_blockchain(height));
            }
            request @ (LocalRequest::BlockTemplate { .. }
            | LocalRequest::BlockProposal { .. }
            | LocalRequest::IpcBlockTemplate { .. }
            | LocalRequest::IpcBlockCheck { .. }) => self.take_template_path_request(request),
            LocalRequest::TemplateRequestWaiting => self.serve_waiting_template_requests(),
            // Woken: the turn this event ends serves the request (`relay_transactions`).
            LocalRequest::MempoolRequestWaiting | LocalRequest::ClockMoved => {}
            LocalRequest::Stop | LocalRequest::LeaveForASnapshot => {
                if let Some(attached) = self.interfaces.as_mut() {
                    attached.is_stop_requested = true;
                }
            }
        }
    }

    fn answer_question(&mut self, question: FollowerQuestion) {
        match question {
            FollowerQuestion::Coins { reply } => answer_caller(&reply, self.coins_at_tip()),
            FollowerQuestion::HeadersPublished { reply } => {
                self.publish_off_chain();
                answer_caller(&reply, ());
            }
            FollowerQuestion::Orphans { reply } => {
                let runtime = self.mempool.as_ref();
                let orphans = runtime.map_or_else(Vec::new, |runtime| {
                    runtime.relay().download.orphanage().announced_orphans()
                });
                answer_caller(&reply, orphans);
            }
            FollowerQuestion::Deliveries { reply } => {
                let attached = self.interfaces.as_ref();
                answer_caller(
                    &reply,
                    attached.map(|attached| attached.events.deliveries()),
                );
            }
            FollowerQuestion::VerifyChain { check, reply } => {
                answer_caller(&reply, self.verify_chain(check));
            }
        }
    }

    /// Answers one request of the template path ([`LocalRequest::is_on_template_path`]).
    fn take_template_path_request(&mut self, request: LocalRequest) {
        match request {
            LocalRequest::BlockTemplate { now, reply } => {
                self.answer_block_template(now, &reply);
            }
            LocalRequest::BlockProposal { block, now, reply } => {
                self.answer_block_proposal(block, now, &reply);
            }
            LocalRequest::IpcBlockTemplate {
                now,
                options,
                reply,
            } => {
                self.answer_ipc_template(now, &options, &reply);
            }
            LocalRequest::IpcBlockCheck {
                block,
                checks,
                now,
                reply,
            } => {
                self.answer_ipc_block_check(block, checks, now, &reply);
            }
            // The other requests are not of the template path: `take_local_request` answers them.
            LocalRequest::SubmitBlock { .. }
            | LocalRequest::Chain(_)
            | LocalRequest::Question(_)
            | LocalRequest::Coin { .. }
            | LocalRequest::CoinLookup(_)
            | LocalRequest::OldBlock(_)
            | LocalRequest::CoinSetStatistics { .. }
            | LocalRequest::Peers { .. }
            | LocalRequest::NetTotals { .. }
            | LocalRequest::AddedNodes { .. }
            | LocalRequest::RelayPacing { .. }
            | LocalRequest::LocalServices { .. }
            | LocalRequest::AddressTableSizes { .. }
            | LocalRequest::NetworkReach { .. }
            | LocalRequest::NodeAddresses { .. }
            | LocalRequest::AddNode { .. }
            | LocalRequest::DisconnectNode { .. }
            | LocalRequest::PeerControl(_)
            | LocalRequest::AddConnection { .. }
            | LocalRequest::PruneBlockchain { .. }
            | LocalRequest::TemplateRequestWaiting
            | LocalRequest::MempoolRequestWaiting
            | LocalRequest::ClockMoved
            | LocalRequest::LeaveForASnapshot
            | LocalRequest::Stop => self.take_local_request(request),
        }
    }

    /// The relay's pacing for `getnetworkinfo`; as it starts, without a mempool.
    fn relay_pacing(&self) -> RelayPacing {
        let send_rate = self.session.pool.transaction_send_rate();
        self.mempool.as_ref().map_or_else(
            || RelayPacing::at_start(send_rate),
            |runtime| runtime.relay().pacing(),
        )
    }

    /// `pruneblockchain`: the height kept out of the last [`MIN_BLOCKS_TO_KEEP`] blocks, the state
    /// written, the files whose blocks all lie at or below it pruned, the chain published again.
    fn prune_blockchain(&mut self, height: u32) -> Result<Option<u32>, PruneRefusal> {
        let interfaces_chain = self
            .interfaces
            .as_ref()
            .map(|attached| attached.interfaces.chain.clone())
            .ok_or_else(|| PruneRefusal::Failed("no interfaces attached".to_owned()))?;
        if self.session.options.prune.is_none() {
            return Err(PruneRefusal::NotPruneMode);
        }
        let chain_height = self.active.tip_height();
        let chain = self.session.request.chain;
        if chain_height < prune_after_height(chain, self.session.options.block_file_size) {
            return Err(PruneRefusal::ChainTooShort);
        }
        if height > chain_height {
            return Err(PruneRefusal::BeyondTip);
        }
        let last_height_can_prune = height.min(chain_height.saturating_sub(MIN_BLOCKS_TO_KEEP));
        if last_height_can_prune >= FIRST_PRUNABLE_HEIGHT {
            self.prune_files_up_to(last_height_can_prune)?;
        }
        interfaces_chain.publish_active(self.active_publication(), self.off_chain_entries());
        interfaces_chain.publish_disk_usage(self.disk_usage());
        Ok(interfaces_chain.prune_height())
    }

    /// The state written, then the block files up to `last_height_can_prune` pruned, and the peers
    /// no longer served their blocks.
    fn prune_files_up_to(&mut self, last_height_can_prune: u32) -> Result<(), PruneRefusal> {
        // A manual prune keeps what an index still needs too.
        let prune_lock = self
            .interfaces
            .as_ref()
            .and_then(|attached| attached.interfaces.chain.prune_lock());
        let Some(last_height_can_prune) =
            crate::sync::locked_prunable_height(last_height_can_prune, prune_lock)
        else {
            return Ok(());
        };
        self.write_state(WriteCause::Checkpoint)
            .map_err(|error| PruneRefusal::Failed(error.to_string()))?;
        let storage = self
            .session
            .storage
            .as_mut()
            .ok_or_else(|| PruneRefusal::Failed("no block storage".to_owned()))?;
        let report = storage
            .prune_up_to(last_height_can_prune)
            .map_err(|error| PruneRefusal::Failed(error.to_string()))?;
        self.session
            .served
            .forget_blocks_in_files(&report.pruned_files);
        self.session.pruned_file_count = self
            .session
            .pruned_file_count
            .saturating_add(report.pruned_files.len());
        Ok(())
    }

    /// Answers a question about the coins at the tip. One about the whole set of a state on disk is
    /// answered from a snapshot of it, written at the tip with its cache kept, which the caller
    /// walks on its own thread while blocks keep connecting.
    fn take_coin_question(&mut self, question: LocalRequest) {
        let (Some(validator), Some(tip)) =
            (self.validator.as_ref(), self.active.tip_as_chain_tip())
        else {
            refuse_without_coins(question);
            return;
        };
        let Some(about_the_set) = answer_about_coins(validator.set(), tip, question) else {
            return;
        };
        if self.walks_from_snapshots()
            && let Err(error) = self.write_state(WriteCause::Checkpoint)
        {
            about_the_set.refuse(&error.to_string());
            return;
        }
        if let Some(written) = self.validator.as_ref() {
            about_the_set.answer(written.set(), tip);
        }
    }

    fn walks_from_snapshots(&self) -> bool {
        self.validator
            .as_ref()
            .is_some_and(|validator| validator.set().walks_from_snapshots())
    }

    fn coins_at_tip(&mut self) -> Result<CoinsAtTip, CoinSetUnavailable> {
        if self.walks_from_snapshots() {
            return self.coin_set_written().map(CoinsAtTip::Written);
        }
        let unavailable = |reason: String| CoinSetUnavailable { reason };
        let (Some(validator), Some(tip)) = (self.validator.as_ref(), self.active.tip()) else {
            return Err(unavailable(NO_COINS_YET.to_owned()));
        };
        let mut coins = Vec::new();
        validator
            .set()
            .for_each_coin(&mut |outpoint, coin| coins.push((*outpoint, coin.clone())))
            .map_err(|error| unavailable(error.to_string()))?;
        Ok(CoinsAtTip::Copied {
            height: self.active.tip_height(),
            best_block: tip.block_hash,
            coins,
        })
    }

    /// The state written at the tip with its cache kept, then a snapshot of it.
    fn coin_set_written(&mut self) -> Result<CoinSetSnapshot, CoinSetUnavailable> {
        self.write_state(WriteCause::Checkpoint)
            .map_err(|error| CoinSetUnavailable {
                reason: error.to_string(),
            })?;
        let validator = self.validator.as_ref().ok_or_else(|| CoinSetUnavailable {
            reason: NO_COINS_YET.to_owned(),
        })?;
        snapshot_of(validator.set())
    }

    fn peer_summaries(&self) -> Vec<PeerSummary> {
        let relay = self.mempool.as_ref().map(MempoolRuntime::relay);
        peer_summaries_of(&self.session.pool, relay, &self.in_flight_heights())
    }

    /// The heights of the blocks in flight from each peer, in the order they were asked, and how far its headers are counted.
    fn in_flight_heights(&self) -> InFlightHeights {
        let mut heights = InFlightHeights::none();
        for (peer, height) in self.header_intake.long_branches.counted_heights() {
            heights.note_counted(peer, height);
        }
        for (block_hash, peer) in self.in_flight.requests_in_asked_order() {
            if let Some((height, _chain_work)) = self.height_and_work_of(&block_hash) {
                heights.push(peer, height);
            }
        }
        heights
    }

    fn disconnect_node(&mut self, target: &DisconnectTarget) -> Result<(), PeerCommandRefusal> {
        let peer = find_peer(&self.session.pool, target).ok_or(PeerCommandRefusal::NotConnected)?;
        self.forget_requests_of(peer);
        self.session
            .pool
            .drop_peer(peer, DropCause::OperatorRequest);
        Ok(())
    }
}

/// The reason for a block refused by itself.
fn reason_alone(refusal: &CopyRefusal) -> &'static str {
    let reason = match refusal {
        CopyRefusal::Mutated(refused) | CopyRefusal::Unmarked(refused) => {
            refused.error.reject_reason()
        }
        CopyRefusal::RuleBroken(refusal) => refusal.reason(),
        CopyRefusal::NotTheBlock(_) => None,
    };
    reason.unwrap_or(GENERIC_REJECTION)
}

/// Blocks submitted (`submitblock`).
impl<Set: UtxoState> Follower<'_, '_, Set> {
    /// Takes a block given whole, or put together from a work; `announced` when the peers were told of it already. Its header
    /// is checked and added, its copy checked on receipt, then held for the best chain's activation, which the loop runs next;
    /// the verdict goes to `reply` after it.
    fn take_submitted_copy(
        &mut self,
        copy: ReceivedCopy,
        announced: Option<AnnouncedBlock>,
        reply: Sender<SubmitVerdict>,
    ) {
        let given_hash = copy.decoded.block().header.block_hash();
        self.session
            .served
            .most_recent_block()
            .note_taken(given_hash);
        if let Some(announced) = announced {
            self.note_announced(&announced);
        }
        let block = Arc::clone(&copy.decoded);
        match self.accept_submitted_block(copy) {
            Ok(block_hash) => {
                if let Some(attached) = self.interfaces.as_mut() {
                    attached.submissions.push(Submission {
                        block_hash,
                        block,
                        reply,
                    });
                }
            }
            Err(verdict) => self.answer_submission(&given_hash, &reply, verdict),
        }
    }

    fn keep_chain_command(&mut self, command: ChainCommand) {
        if let Some(attached) = self.interfaces.as_mut() {
            attached.chain_commands.push(command);
        }
    }

    /// The orders of the operator that wait.
    pub(super) fn take_waiting_chain_commands(&mut self) -> Vec<ChainCommand> {
        let attached = self.interfaces.as_mut();
        attached.map_or_else(Vec::new, |attached| {
            std::mem::take(&mut attached.chain_commands)
        })
    }

    /// Gives the verdict of a block submitted. One held off the active chain, or refused once its header was accepted,
    /// is published first: whoever submitted it may ask for its header at once.
    fn answer_submission(
        &mut self,
        block_hash: &BlockHash,
        reply: &Sender<SubmitVerdict>,
        verdict: SubmitVerdict,
    ) {
        if let Some(attached) = self.interfaces.as_ref() {
            leave_unless_accepted(attached.published_chain(), block_hash, &verdict);
        }
        if verdict != SubmitVerdict::Accepted {
            self.publish_off_chain();
        }
        answer_caller(reply, verdict);
    }

    /// A block submitted, up to its activation: checked by itself, then its header accepted, then
    /// the block in its place.
    fn accept_submitted_block(&mut self, given: ReceivedCopy) -> Result<BlockHash, SubmitVerdict> {
        let header = given.decoded.block().header;
        let block_hash = header.block_hash();
        let parent = self.height_and_work_of(&header.previous_block_hash);
        let parent_height = parent.map_or(0, |(height, _work)| height);
        let submitted_block = CopiedBlock {
            chain: self.session.request.chain,
            height: parent_height.saturating_add(1),
            block_hash,
        };
        let submitted = check_submitted_copy(given, submitted_block)
            .map_err(|refusal| SubmitVerdict::rejected_for(reason_alone(&refusal)))?;
        if self.active.height_of(&block_hash).is_some() {
            return Err(self.take_back(&submitted, &block_hash));
        }
        let is_refused =
            self.session.invalid_blocks.contains(&block_hash) || self.stays_refused(&block_hash);
        if is_refused {
            return Err(SubmitVerdict::DuplicateInvalid);
        }
        if self.has_data(&block_hash) {
            return Err(SubmitVerdict::Duplicate);
        }
        if self.follows_a_false_block(&header.previous_block_hash) {
            return Err(SubmitVerdict::rejected_for(INVALID_PARENT_REASON));
        }
        if parent.is_none() {
            return Err(SubmitVerdict::rejected_for(UNKNOWN_PARENT_REASON));
        }
        self.accept_header_from(None, &header)
            .map_err(|error| SubmitVerdict::Rejected {
                reason: header_reason(&error),
            })?;
        let Some(entry) = self.tree.get(&block_hash).copied() else {
            // The tree of headers had no room for it: nothing is known against the block.
            return Err(SubmitVerdict::Inconclusive);
        };
        let (checked_alone, refused_in_its_place) = match submitted {
            SubmittedBlock::Whole(whole) => (whole, None),
            SubmittedBlock::RefusedInItsPlace {
                copy: misplaced,
                refused,
            } => (misplaced, Some(refused)),
        };
        let copy = self
            .check_rebuilt_on_receipt(checked_alone, &block_hash, &entry)
            .map_err(|fault| SubmitVerdict::Rejected {
                reason: self.receipt_reason(fault),
            })?;
        if let Some(refused) = refused_in_its_place {
            return Err(self.refuse_submitted_in_its_place(&refused));
        }
        self.hold_received_block(block_hash, ReceivedBlock::new(copy, NO_PEER));
        Ok(block_hash)
    }

    /// A block of the active chain submitted again: one that the node deleted is kept with the old blocks it asks its peers
    /// for, and read again from there.
    fn take_back(&self, submitted: &SubmittedBlock, block_hash: &BlockHash) -> SubmitVerdict {
        let (Some(attached), SubmittedBlock::Whole(copy)) = (self.interfaces.as_ref(), submitted)
        else {
            return SubmitVerdict::Duplicate;
        };
        let chain = attached.published_chain();
        let is_deleted = chain
            .entry_of(block_hash)
            .is_some_and(|entry| !chain.holds_block(&entry));
        let Some(store) = chain.old_blocks().filter(|_| is_deleted) else {
            return SubmitVerdict::Duplicate;
        };
        match store.keep(block_hash, &copy.bytes) {
            Ok(()) => SubmitVerdict::Inconclusive,
            Err(refusal) => {
                crate::log_warning!("the block given again is not kept: {refusal}");
                SubmitVerdict::Duplicate
            }
        }
    }

    /// A block submitted whose witnesses or weight are wrong, the last rules of
    /// `ContextualCheckBlock`.
    fn refuse_submitted_in_its_place(&mut self, refused: &InvalidBlock) -> SubmitVerdict {
        if verdict_of(refused) == BlockVerdict::Invalid {
            self.mark_invalid(&refused.block_hash);
        }
        SubmitVerdict::rejected_for(refused.error.reject_reason().unwrap_or(GENERIC_REJECTION))
    }

    /// The reason for a copy refused on receipt; a block that breaks a contextual rule is marked
    /// invalid with its descendants.
    fn receipt_reason(&mut self, fault: ReceiptFault) -> String {
        match fault {
            ReceiptFault::Mutated(refused) | ReceiptFault::Unmarked(refused) => refused
                .error
                .reject_reason()
                .unwrap_or(GENERIC_REJECTION)
                .to_owned(),
            ReceiptFault::RuleBroken(refusal) => {
                if let Some(block_hash) = refusal.marked_block_hash() {
                    self.mark_invalid(&block_hash);
                }
                refusal.reason().unwrap_or(GENERIC_REJECTION).to_owned()
            }
            ReceiptFault::Download(_) => GENERIC_REJECTION.to_owned(),
        }
    }

    /// The verdicts of the blocks submitted, once the best chain was activated: connected, refused
    /// with the reason, or held off the best chain (`inconclusive`).
    pub(super) fn answer_submissions(&mut self) {
        let Some(attached) = self.interfaces.as_mut() else {
            return;
        };
        let submissions = std::mem::take(&mut attached.submissions);
        for submission in submissions {
            let verdict = self.submission_verdict(&submission);
            self.answer_submission(&submission.block_hash, &submission.reply, verdict);
        }
    }

    /// Whether `block_hash` was connected once, which checks all that it holds.
    fn held_every_rule(&self, block_hash: &BlockHash) -> bool {
        let storage = self.session.storage.as_ref();
        let known = storage.and_then(|storage| storage.index().entry(block_hash));
        known.is_some_and(|known| known.validity == BlockValidity::Scripts)
    }

    /// One submitted block's verdict: connected, refused with the reason, or held off the best
    /// chain.
    fn submission_verdict(&self, submission: &Submission) -> SubmitVerdict {
        let block_hash = submission.block_hash;
        if self.active.height_of(&block_hash).is_some() {
            return SubmitVerdict::Accepted;
        }
        let is_marked = self.session.invalid_blocks.contains(&block_hash);
        if !is_marked && self.has_data(&block_hash) {
            return if self.held_every_rule(&block_hash) {
                SubmitVerdict::GoodBesideTheChain
            } else {
                SubmitVerdict::Inconclusive
            };
        }
        let judged = self
            .session
            .refused_blocks
            .iter()
            .rev()
            .find(|refused| refused.block.block_hash == block_hash);
        let Some(judged) = judged else {
            // A block under it is refused: this one was never judged itself.
            return SubmitVerdict::Inconclusive;
        };
        let follower_reason = judged
            .block
            .error
            .reject_reason()
            .unwrap_or(GENERIC_REJECTION);
        let now = UnixTimeSeconds::new(unix_now_seconds());
        let tip_check = self.tip_check_of_refused_block(submission.block.block(), now);
        SubmitVerdict::Rejected {
            reason: submission_refusal_reason(follower_reason, tip_check.as_ref()),
        }
    }
}

/// The reason `submitblock` gives a refused block: the rule the check on the tip in the order
/// names, when it names one.
fn submission_refusal_reason(follower_reason: &str, tip_check: Option<&ProposalVerdict>) -> String {
    match tip_check {
        Some(ProposalVerdict::Rejected { reason }) => reason.clone(),
        Some(
            ProposalVerdict::Valid
            | ProposalVerdict::Duplicate
            | ProposalVerdict::DuplicateInvalid
            | ProposalVerdict::DuplicateInconclusive
            | ProposalVerdict::NotJudged { .. },
        )
        | None => follower_reason.to_owned(),
    }
}

/// The reason for a header refused.
pub(super) fn header_reason(error: &HeaderSyncError) -> String {
    match error {
        HeaderSyncError::ContextRefused { refusal, .. } => match refusal {
            HeaderContextRefusal::RuleBroken { reason, .. } => reason.clone(),
            HeaderContextRefusal::NoVerdict(_) => GENERIC_REJECTION.to_owned(),
        },
        HeaderSyncError::HeaderChain(chain_error) => match chain_error {
            HeaderChainError::InvalidProofOfWork { .. } => HIGH_HASH_REASON.to_owned(),
            HeaderChainError::TimeTooOld { .. } => TIME_TOO_OLD_REASON.to_owned(),
            HeaderChainError::DoesNotExtendTip { .. }
            | HeaderChainError::HeaderBudgetExceeded { .. }
            | HeaderChainError::HeightOverflow
            | HeaderChainError::Locator(_) => GENERIC_REJECTION.to_owned(),
        },
        HeaderSyncError::HeaderOnInvalidChain { .. }
        | HeaderSyncError::HeaderOnBlockRefusedByOrder { .. } => INVALID_PARENT_REASON.to_owned(),
        HeaderSyncError::Peer(_)
        | HeaderSyncError::Timeout { .. }
        | HeaderSyncError::HeadersDownloadTimeout { .. }
        | HeaderSyncError::PeerChainEndsBeforeTip { .. }
        | HeaderSyncError::TipNotOnPeerChain { .. }
        | HeaderSyncError::NoPeerLeft
        | HeaderSyncError::HeaderPeerLeft
        | HeaderSyncError::StopRequested
        | HeaderSyncError::Presync(_)
        | HeaderSyncError::LowWorkChain { .. } => GENERIC_REJECTION.to_owned(),
    }
}

/// One change of the mempool queued for the subscribers; an addition whose transaction already left
/// the mempool has no bytes to send, and is told only by its removal.
fn tell_mempool_event(events: &EventQueue, runtime: &MempoolRuntime, event: &MempoolEvent) {
    if !events.has_subscribers() {
        return;
    }
    match event {
        MempoolEvent::Added { txid, sequence, .. } => {
            let raw_bytes = runtime
                .shared()
                .read()
                .entry(txid)
                .map(|entry| Vec::clone(&entry.raw_bytes));
            let Some(raw_bytes) = raw_bytes else {
                return;
            };
            events.transaction_added(*txid, raw_bytes, *sequence);
        }
        MempoolEvent::Removed {
            txid,
            reason,
            sequence,
            ..
        } => match reason {
            RemovalReason::Block => {}
            RemovalReason::Conflict => events.transaction_thrown_out(*txid, *sequence),
            RemovalReason::Expiry
            | RemovalReason::SizeLimit
            | RemovalReason::Reorg
            | RemovalReason::Replaced => events.transaction_removed(*txid, *sequence),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rejected(reason: &str) -> ProposalVerdict {
        ProposalVerdict::Rejected {
            reason: reason.to_owned(),
        }
    }

    /// A block refused by the follower for its missing coin, which the node refuses for its
    /// overspending met first in its order: `submitblock` says the reason.
    #[test]
    fn passing_the_tip_check_s_reason_replaces_the_follower_s() {
        let tip_check = rejected("bad-txns-in-belowout");

        let reason = submission_refusal_reason("bad-txns-inputs-missingorspent", Some(&tip_check));

        assert_eq!(reason, "bad-txns-in-belowout");
    }

    /// A block the check on the tip could not judge (a coin not read) keeps the follower's reason:
    /// no reason is made up.
    #[test]
    fn breaking_a_tip_check_not_judged_keeps_the_follower_s_reason() {
        let tip_check = ProposalVerdict::NotJudged {
            reason: "the coin could not be read".to_owned(),
        };

        let reason = submission_refusal_reason("bad-cb-amount", Some(&tip_check));

        assert_eq!(reason, "bad-cb-amount");
    }

    /// A block off the tip is not checked again: the follower's reason stands, as before.
    #[test]
    fn neutral_a_block_off_the_tip_keeps_the_follower_s_reason() {
        let reason = submission_refusal_reason("bad-txns-inputs-missingorspent", None);

        assert_eq!(reason, "bad-txns-inputs-missingorspent");
    }

    /// The other answer of the check: it finds the block valid where the follower refused it; the
    /// follower, which ran the full validation, stays the authority.
    #[test]
    fn inverse_a_tip_check_finding_the_block_valid_keeps_the_follower_s_reason() {
        let reason = submission_refusal_reason("high-hash", Some(&ProposalVerdict::Valid));

        assert_eq!(reason, "high-hash");
    }

    /// When both orders name the same rule, the reason is that rule: a single fault reads the same
    /// in both.
    #[test]
    fn derived_a_single_fault_reads_the_same_in_both_orders() {
        let tip_check = rejected("bad-cb-amount");

        let reason = submission_refusal_reason("bad-cb-amount", Some(&tip_check));

        assert_eq!(reason, "bad-cb-amount");
    }
}

#[cfg(test)]
mod branch_status_tests {
    use super::{OffChainStatus, TreeStatus, off_chain_status_of};
    use crate::storage::block_index::BlockValidity;

    #[test]
    fn passing_a_whole_branch_is_named_by_how_far_it_was_validated() {
        let whole = |validity| off_chain_status_of(TreeStatus::Valid, Some(validity), true);

        assert_eq!(whole(BlockValidity::Scripts), OffChainStatus::ValidFork);
        assert_eq!(
            whole(BlockValidity::Transactions),
            OffChainStatus::ValidHeaders
        );
    }

    /// The last block is held, one under it is not
    #[test]
    fn breaking_a_branch_that_misses_a_block_is_headers_only() {
        for validity in [
            BlockValidity::Header,
            BlockValidity::Transactions,
            BlockValidity::Scripts,
        ] {
            assert_eq!(
                off_chain_status_of(TreeStatus::Valid, Some(validity), false),
                OffChainStatus::HeadersOnly
            );
        }
    }

    /// An invalid branch is invalid first, whatever it misses.
    #[test]
    fn derived_an_invalid_branch_is_said_so_before_anything_else() {
        assert_eq!(
            off_chain_status_of(TreeStatus::Invalid, None, false),
            OffChainStatus::Invalid
        );
        assert_eq!(
            off_chain_status_of(TreeStatus::Valid, Some(BlockValidity::Failed), true),
            OffChainStatus::Invalid
        );
    }
}
