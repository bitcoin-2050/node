//! The chain published for the interfaces during the initial sync, so that the RPC and REST answer.

use std::cell::Cell;
use std::path::Path;
use std::sync::mpsc::Sender;

use bitcoin2050_p2p::header_chain::HeaderChain;
use bitcoin2050_primitives::{BlockHash, BlockHeader};
use bitcoin2050_validation::chain::ChainTip;

use super::peer_control::answer_peer_control;
use crate::arguments::PruneTarget;
use crate::chain_work::ChainWork;
use crate::chainstate_share::ChainstateRole;
use crate::header_sync::HeaderProgress;
use crate::peer_pool::{PeerId, PeerPool};
use crate::refused_chains::is_refused_chain_ahead;
use crate::services::chain_view::{
    ActivePublication, ActiveRecord, ChainEntry, ChainPlace, DiskUsage, FoldedBlocks,
    OffChainStatus, PruneMode, PublishedChain,
};
use crate::services::peer_facts::{InFlightHeights, disconnect_peer, peer_summaries_of};
use crate::services::requests::{FollowerQuestion, LocalRequest, LocalRequests, answer_caller};
use crate::storage::NodeStorage;
use crate::storage::block_index::{BlockIndex, BlockIndexEntry};
use crate::storage_thread::StorageSnapshot;
use crate::sync::CHAINSTATE_DIRECTORY_NAME;
use crate::tx_relay::announcement::RelayPacing;

/// What the sync publishes for the interfaces, before the follower takes them over.
#[derive(Debug, Clone)]
pub struct SyncPublication {
    /// The chain the interfaces read.
    pub chain: PublishedChain,
    /// The way of the requests: attached to the sync's peers meanwhile.
    pub requests: LocalRequests,
    /// Whether the headers beyond the validated tip are published off the active chain.
    pub headers_beyond_tip: HeadersBeyondTip,
    /// The chainstate whose chain it publishes: the background one folds the records of the blocks
    /// it prunes ([`FoldedBlocks`]), the active one keeps them; each has its memory gauge.
    pub chainstate: ChainstateRole,
}

/// What a sync publishes of the headers it synced beyond its last validated block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeadersBeyondTip {
    /// Published off the active chain: the active chainstate's sync.
    Published,
    /// Left out: the interfaces read only the tip of the background chainstate (`getchainstates`,
    /// `getblockchaininfo.backgroundvalidation`), and the active chainstate publishes the same
    /// headers on its own chain.
    Left,
}

/// Where the sync stands when it publishes: its headers, its last validated block, its storage and
/// how it prunes.
#[derive(Debug, Clone, Copy)]
pub struct SyncStanding<'sync> {
    /// The headers synced from the peers.
    pub header_chain: &'sync HeaderChain,
    /// The last block validated and stored.
    pub last_validated_height: u32,
    /// The storage of the blocks, when kept and at hand.
    pub storage: Option<&'sync NodeStorage>,
    /// What the storage held of the blocks published, when the storage is on its thread (a
    /// checkpoint during the download); read when `storage` is not at hand.
    pub snapshot: Option<&'sync StorageSnapshot>,
    /// How the node prunes.
    pub prune_mode: Option<PruneMode>,
    /// The state file, for `size_on_disk`'s neighbour `disk_size`.
    pub state_file: Option<&'sync Path>,
}

impl SyncPublication {
    /// Publishes the whole chain ([`SyncPublication::publish_chain`]), then takes the peers'
    /// requests: the interfaces' warm-up is over.
    pub fn publish_start(&self, standing: &SyncStanding<'_>, pool: &PeerPool) {
        self.publish_chain(standing);
        self.take_requests(pool);
    }

    /// Publishes whether a chain refused before this start is far ahead of the last validated block. Done before the chain is
    /// published: the first to read it reads what is wrong with it too.
    fn publish_warnings(&self, standing: &SyncStanding<'_>) {
        let Some(storage) = standing.storage else {
            return;
        };
        let is_ahead = is_refused_chain_ahead(
            storage.index(),
            standing.header_chain,
            standing.last_validated_height,
        );
        self.chain.publish_refused_chain_ahead(is_ahead);
    }

    /// Takes the peers' requests, which ends the interfaces' warm-up once a chain is published.
    pub fn take_requests(&self, pool: &PeerPool) {
        self.requests
            .attach_during_initial_sync(pool.event_sender());
    }

    /// Whether a chain was published already.
    #[must_use]
    pub fn has_published(&self) -> bool {
        self.chain.tip().is_some()
    }

    /// Publishes the whole chain: the active blocks up to the last validated one, the headers
    /// beyond it off the active chain.
    pub fn publish_chain(&self, standing: &SyncStanding<'_>) {
        if let Some(storage) = standing.storage {
            self.chain.set_reader(storage.block_reader());
        }
        self.chain.publish_prune_mode(standing.prune_mode);
        let (mut active, beyond) = publication_of(standing, self.headers_beyond_tip);
        keep_published_folded_blocks(&mut active, &self.chain);
        keep_published_transaction_counts(&mut active, &self.chain);
        self.publish_warnings(standing);
        self.tell_the_branches_left(standing, &active);
        self.chain.publish_active(active, beyond);
        self.fold_pruned_records();
        self.chain
            .publish_disk_usage(disk_usage_of(standing.storage, standing.state_file));
        self.probe_memory();
    }

    /// Tells the indexes the branches that they stopped on, before the chain that left them is published.
    fn tell_the_branches_left(&self, standing: &SyncStanding<'_>, active: &ActivePublication) {
        // The genesis block alone is published while the header of the last block is not known: the chain of the node comes later.
        let is_chain_known = standing.header_chain.tip_height() > 0;
        let Some(storage) = standing.storage.filter(|_| is_chain_known) else {
            return;
        };
        let branches_left = self.chain.branches_left();
        let mut blocks = Vec::new();
        for last_block in branches_left.asked_for() {
            blocks.extend(branch_left(
                storage.index(),
                standing.header_chain,
                active,
                last_block,
            ));
        }
        branches_left.tell(blocks);
    }

    /// The sync pruned `pruned_files`: the published blocks stored in them lose their data and undo
    /// data, and a publication that folds its pruned records folds them.
    pub fn forget_pruned_files(&self, pruned_files: &[u32]) {
        self.chain.forget_blocks_in_files(pruned_files);
        self.fold_pruned_records();
        self.probe_memory();
    }

    /// Folds the pruned records at the bottom of the published chain, when it is the background
    /// chainstate's ([`FoldedBlocks`]).
    fn fold_pruned_records(&self) {
        match self.chainstate {
            ChainstateRole::Active => {}
            ChainstateRole::Background => {
                let folded_count = self.chain.fold_pruned_records();
                if folded_count > 0 {
                    crate::log_debug!(
                        crate::logging::LogCategory::Bench,
                        "published chain: {folded_count} records of pruned blocks folded, {} blocks folded in all",
                        self.chain.folded_blocks().block_count
                    );
                }
            }
        }
    }

    /// Sets the memory gauge of the published chain ([`crate::memory_owners`]).
    fn probe_memory(&self) {
        let owner = crate::memory_owners::MemoryOwner::published_chain_of(self.chainstate);
        crate::memory_owners::record_usize(owner, self.chain.heap_bytes());
    }

    /// Publishes the blocks after the published tip up to the last validated one
    /// ([`SyncPublication::publish_blocks`]), and the disk's new usage.
    pub fn publish_segment(&self, standing: &SyncStanding<'_>) {
        self.publish_blocks(standing);
        self.chain
            .publish_disk_usage(disk_usage_of_standing(standing));
        self.probe_memory();
    }

    /// Publishes the blocks after the published tip up to the last validated one, their headers
    /// shared with the header chain, each leaving the headers beyond the tip.
    pub(crate) fn publish_blocks(&self, standing: &SyncStanding<'_>) {
        let published_tip = self.chain.tip();
        let first_height = published_tip.map_or(0, |tip| tip.height.saturating_add(1));
        let mut chain_work =
            published_tip.map_or_else(|| ChainWork::from_u128(0), |tip| tip.chain_work);
        let mut records = Vec::new();
        for height in first_height..=standing.last_validated_height {
            let (Some(header), Some(block_hash)) = (
                standing.header_chain.header_at(height),
                standing.header_chain.hash_at(height),
            ) else {
                break;
            };
            chain_work = chain_work.saturating_add(ChainWork::of_bits(header.bits));
            records.push(record_of(standing, &block_hash, chain_work));
        }
        let header_chain = standing.header_chain;
        self.chain.extend_active(
            header_chain.headers(),
            header_chain.block_heights(),
            records,
        );
    }
}

/// Publishes the tip of the state on disk during the header sync, once the tip's header is known
/// and the header chain holds it at the tip's height.
pub struct StateTipPublication<'sync> {
    /// Where the interfaces read.
    pub publication: &'sync SyncPublication,
    /// The tip of the state on disk.
    pub state_tip: ChainTip,
    /// The storage of the blocks, when kept.
    pub storage: Option<&'sync NodeStorage>,
    /// How the node prunes.
    pub prune_mode: Option<PruneMode>,
    pub state_file: Option<&'sync Path>,
    /// Whether the tip was published.
    is_published: Cell<bool>,
}

impl<'sync> StateTipPublication<'sync> {
    /// The publication of `state_tip`, not yet done.
    #[must_use]
    pub fn new(
        publication: &'sync SyncPublication,
        state_tip: ChainTip,
        storage: Option<&'sync NodeStorage>,
        prune_mode: Option<PruneMode>,
        state_file: Option<&'sync Path>,
    ) -> StateTipPublication<'sync> {
        StateTipPublication {
            publication,
            state_tip,
            storage,
            prune_mode,
            state_file,
            is_published: Cell::new(false),
        }
    }

    /// Whether `chain` holds the state's tip at its height.
    fn holds_state_tip(&self, chain: &HeaderChain) -> bool {
        chain.hash_at(self.state_tip.height) == Some(self.state_tip.block_hash)
    }
}

impl HeaderProgress for StateTipPublication<'_> {
    fn headers_appended(&self, chain: &HeaderChain) {
        self.publish_state_tip_on(chain);
        self.publish_headers_reached(chain);
    }

    fn headers_given_up(&self, chain: &HeaderChain) {
        self.publish_headers_reached(chain);
    }
}

impl StateTipPublication<'_> {
    /// Tells how far the headers of `chain` go.
    fn publish_headers_reached(&self, chain: &HeaderChain) {
        if self.publication.headers_beyond_tip == HeadersBeyondTip::Published {
            let published = &self.publication.chain;
            published.publish_headers_reached(chain.tip_height());
        }
    }

    /// Publishes the state's tip, once `chain` holds it.
    fn publish_state_tip_on(&self, chain: &HeaderChain) {
        if self.is_published.get() || !self.holds_state_tip(chain) {
            return;
        }
        let standing = SyncStanding {
            header_chain: chain,
            last_validated_height: self.state_tip.height,
            storage: self.storage,
            snapshot: None,
            prune_mode: self.prune_mode,
            state_file: self.state_file,
        };
        self.publication.publish_chain(&standing);
        self.is_published.set(true);
    }
}

/// The disk the standing tells of: the storage's when at hand, else its snapshot's.
fn disk_usage_of_standing(standing: &SyncStanding<'_>) -> DiskUsage {
    let mut usage = disk_usage_of(standing.storage, standing.state_file);
    if standing.storage.is_none()
        && let Some(snapshot) = standing.snapshot
    {
        usage.blocks_and_undo_bytes = snapshot.usage_bytes;
    }
    usage
}

/// What the standing's storage, or its snapshot, holds of `block_hash`.
fn stored_entry(standing: &SyncStanding<'_>, block_hash: &BlockHash) -> Option<BlockIndexEntry> {
    if let Some(storage) = standing.storage {
        return storage.index().entry(block_hash);
    }
    standing.snapshot?.entries.get(block_hash).copied()
}

/// The active chain up to the last validated block, its headers shared with the header chain, and
/// the headers beyond it, off the active chain.
fn publication_of(
    standing: &SyncStanding<'_>,
    headers_beyond_tip: HeadersBeyondTip,
) -> (ActivePublication, Vec<ChainEntry>) {
    let header_chain = standing.header_chain;
    let last_published_height = match headers_beyond_tip {
        HeadersBeyondTip::Published => header_chain.tip_height(),
        HeadersBeyondTip::Left => header_chain
            .tip_height()
            .min(standing.last_validated_height),
    };
    let validated_count =
        usize::try_from(standing.last_validated_height.min(last_published_height))
            .unwrap_or(0)
            .saturating_add(1);
    // Sized at once: grown by doubling, the background chainstate's records took 48 MiB for 32 at
    // height 670,000.
    let mut records = Vec::with_capacity(validated_count);
    let mut beyond = Vec::new();
    let mut chain_work = ChainWork::from_u128(0);
    for height in 0..=last_published_height {
        let (Some(header), Some(block_hash)) =
            (header_chain.header_at(height), header_chain.hash_at(height))
        else {
            break;
        };
        chain_work = chain_work.saturating_add(ChainWork::of_bits(header.bits));
        if height <= standing.last_validated_height {
            records.push(record_of(standing, &block_hash, chain_work));
        } else {
            let known = KnownHeader {
                header: *header,
                block_hash,
                height,
            };
            beyond.push(header_beyond(standing, &known, chain_work));
        }
    }
    let active = ActivePublication {
        headers: header_chain.headers().clone(),
        heights: header_chain.block_heights().clone(),
        records,
        folded: FoldedBlocks::default(),
    };
    (active, beyond)
}

/// What the storage's index holds of the block `block_hash`, of `chain_work`.
fn record_of(
    standing: &SyncStanding<'_>,
    block_hash: &BlockHash,
    chain_work: ChainWork,
) -> ActiveRecord {
    let stored = stored_entry(standing, block_hash);
    ActiveRecord {
        chain_work,
        transaction_count: stored.map_or(0, |entry| entry.transaction_count),
        block_position: stored.and_then(|entry| entry.block_position),
        undo_position: stored.and_then(|entry| entry.undo_position),
    }
}

/// The blocks from `last_block`, which was connected once, down to `header_chain`: none when it holds `last_block`, or when the files do not have it.
fn branch_left(
    index: &BlockIndex,
    header_chain: &HeaderChain,
    active: &ActivePublication,
    last_block: BlockHash,
) -> Vec<ChainEntry> {
    let mut branch: Vec<BlockIndexEntry> = Vec::new();
    let mut next_hash = last_block;
    while let Some(entry) = index.entry(&next_hash) {
        if header_chain.hash_at(entry.height) == Some(next_hash) {
            break;
        }
        next_hash = entry.header.previous_block_hash;
        branch.push(entry);
    }
    let lowest_height = branch.last().map(|entry| entry.height);
    let shared = lowest_height
        .and_then(|height| usize::try_from(height.checked_sub(1)?).ok())
        .and_then(|height| active.records.get(height));
    let mut chain_work = shared.map_or(ChainWork::from_u128(0), |record| record.chain_work);
    let mut blocks = Vec::with_capacity(branch.len());
    for entry in branch.into_iter().rev() {
        chain_work = chain_work.saturating_add(ChainWork::of_bits(entry.header.bits));
        blocks.push(ChainEntry {
            block_hash: entry.block_hash(),
            header: entry.header,
            height: entry.height,
            chain_work,
            transaction_count: entry.transaction_count,
            block_position: entry.block_position,
            undo_position: entry.undo_position,
            place: ChainPlace::OffChain(OffChainStatus::ValidFork),
        });
    }
    blocks
}

/// Keeps the blocks `published` folded at the bottom of its chain ([`FoldedBlocks`]) when `active`
/// is the same chain through the last of them.
fn keep_published_folded_blocks(active: &mut ActivePublication, published: &PublishedChain) {
    let folded = published.folded_blocks();
    let Some(last_folded_height) = folded.block_count.checked_sub(1) else {
        return;
    };
    let Ok(folded_count) = usize::try_from(folded.block_count) else {
        return;
    };
    let is_tip_kept = active.records.len() > folded_count;
    let Ok(last_folded_index) = usize::try_from(last_folded_height) else {
        return;
    };
    let published_headers = published.active_headers();
    let is_same_chain = active.headers.get(last_folded_index).is_some()
        && active.headers.get(last_folded_index) == published_headers.get(last_folded_index);
    if !is_tip_kept || !is_same_chain || active.folded != FoldedBlocks::default() {
        return;
    }
    active.records.drain(..folded_count);
    active.folded = folded;
}

/// Keeps the transaction count of each block the storage's index no longer holds (the background
/// chainstate forgets its pruned blocks, `storage::PrunedEntries::Released`) from what `published`
/// held for the same block.
fn keep_published_transaction_counts(active: &mut ActivePublication, published: &PublishedChain) {
    let folded_count = usize::try_from(active.folded.block_count).unwrap_or(usize::MAX);
    for (offset, record) in active.records.iter_mut().enumerate() {
        if record.transaction_count != 0 {
            continue;
        }
        let index = folded_count.saturating_add(offset);
        let Ok(height) = u32::try_from(index) else {
            break;
        };
        let Some(header) = active.headers.get(index) else {
            break;
        };
        let Some(previous) = published.active_at(height) else {
            continue;
        };
        if previous.block_hash == header.block_hash() {
            record.transaction_count = previous.transaction_count;
        }
    }
}

/// A header of the header chain, its hash and its height.
struct KnownHeader {
    header: BlockHeader,
    block_hash: BlockHash,
    height: u32,
}

/// The entry of `known`, beyond the last validated block: its block held (`valid-headers`) or not
/// (`headers-only`).
fn header_beyond(
    standing: &SyncStanding<'_>,
    known: &KnownHeader,
    chain_work: ChainWork,
) -> ChainEntry {
    let record = record_of(standing, &known.block_hash, chain_work);
    let status = match record.block_position {
        Some(_) => OffChainStatus::ValidHeaders,
        None => OffChainStatus::HeadersOnly,
    };
    ChainEntry {
        block_hash: known.block_hash,
        header: known.header,
        height: known.height,
        chain_work,
        transaction_count: record.transaction_count,
        block_position: record.block_position,
        undo_position: record.undo_position,
        place: ChainPlace::OffChain(status),
    }
}

/// How the interfaces tell the node's pruning: the manual mode, or its target.
#[must_use]
pub fn prune_mode_of(prune: Option<PruneTarget>) -> Option<PruneMode> {
    let target = prune?;
    if target.is_manual() {
        return Some(PruneMode::Manual);
    }
    Some(PruneMode::Automatic {
        target_bytes: target.bytes(),
    })
}

/// The bytes of the block and undo files, and of the state file.
#[must_use]
pub fn disk_usage_of(storage: Option<&NodeStorage>, state_file: Option<&Path>) -> DiskUsage {
    let blocks_and_undo_bytes = storage.map_or(0, NodeStorage::current_usage_bytes);
    let state_bytes = state_file.map_or(0, state_bytes_of);
    DiskUsage {
        blocks_and_undo_bytes,
        state_bytes,
    }
}

/// What the state takes on the disk: the state file of a state held in memory, the engine's files
/// in `chainstate` beside it for a state on disk.
fn state_bytes_of(state_file: &Path) -> u64 {
    let file_bytes = std::fs::metadata(state_file).map_or(0, |metadata| metadata.len());
    let state_directory = state_file.parent().unwrap_or_else(|| Path::new("."));
    let chainstate_bytes = bytes_under(&state_directory.join(CHAINSTATE_DIRECTORY_NAME));
    file_bytes.saturating_add(chainstate_bytes)
}

/// The bytes of the files under `directory`, its subdirectories included.
fn bytes_under(directory: &Path) -> u64 {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return 0;
    };
    let mut total: u64 = 0;
    for entry in entries.flatten() {
        // Asked by its path: the list of a directory gives an old size of a file still open on Windows.
        let Ok(metadata) = std::fs::symlink_metadata(entry.path()) else {
            continue;
        };
        let entry_bytes = if metadata.is_dir() {
            bytes_under(&entry.path())
        } else {
            metadata.len()
        };
        total = total.saturating_add(entry_bytes);
    }
    total
}

/// A request of the interfaces taken by a loop of the initial sync: a stop is noted in `pool`,
/// where the loop reads it ([`PeerPool::is_stop_requested`]).
pub fn answer_during_initial_sync(
    pool: &mut PeerPool,
    request: LocalRequest,
    in_flight_of: impl FnOnce() -> InFlightHeights,
) {
    match request {
        LocalRequest::Peers { reply } => {
            // The relay starts with the follower: the starting relay facts meanwhile.
            answer_caller(&reply, peer_summaries_of(pool, None, &in_flight_of()));
        }
        LocalRequest::LocalServices { reply } => answer_caller(&reply, pool.local_services()),
        LocalRequest::AddressTableSizes { reply } => {
            answer_caller(&reply, pool.address_book().table_sizes());
        }
        LocalRequest::NetworkReach { reply } => answer_caller(&reply, pool.network_reach()),
        LocalRequest::NodeAddresses { wanted, reply } => {
            answer_caller(&reply, pool.node_addresses(wanted));
        }
        LocalRequest::NetTotals { reply } => answer_caller(&reply, pool.traffic_totals()),
        LocalRequest::RelayPacing { reply } => {
            // The relay starts with the follower: its buckets as they start.
            answer_caller(&reply, RelayPacing::at_start(pool.transaction_send_rate()));
        }
        LocalRequest::AddedNodes { reply } => answer_caller(&reply, pool.added_node_infos()),
        LocalRequest::AddNode {
            text,
            node,
            command,
            transport,
            reply,
        } => {
            let called = pool.command_added_node_over(text, node, command, transport);
            answer_once_open(pool, called, reply);
        }
        LocalRequest::PeerControl(control) => answer_peer_control(pool, control),
        LocalRequest::DisconnectNode { target, reply } => {
            answer_caller(&reply, disconnect_peer(pool, &target));
        }
        LocalRequest::AddConnection {
            address,
            requested,
            transport,
            reply,
        } => {
            let called = pool.call_on_request(address, requested, transport);
            answer_once_open(pool, called, reply);
        }
        LocalRequest::Question(question) => answer_question_before_the_follower(question),
        LocalRequest::SubmitBlock { .. }
        | LocalRequest::Chain(_)
        | LocalRequest::Coin { .. }
        | LocalRequest::CoinLookup(_)
        | LocalRequest::OldBlock(_)
        | LocalRequest::CoinSetStatistics { .. }
        | LocalRequest::PruneBlockchain { .. }
        | LocalRequest::BlockTemplate { .. }
        | LocalRequest::BlockProposal { .. }
        | LocalRequest::IpcBlockTemplate { .. }
        | LocalRequest::IpcBlockCheck { .. }
        | LocalRequest::TemplateRequestWaiting
        | LocalRequest::MempoolRequestWaiting
        | LocalRequest::ClockMoved => {}
        LocalRequest::Stop | LocalRequest::LeaveForASnapshot => pool.request_stop(),
    }
}

/// Answers who asked for a connection once it is open or will not be: the peer is then among those shown.
fn answer_once_open<Refusal: Send + 'static>(
    pool: &PeerPool,
    called: Result<Option<PeerId>, Refusal>,
    reply: Sender<Result<(), Refusal>>,
) {
    match called {
        Ok(called) => pool.tell_once_open(called, move || answer_caller(&reply, Ok(()))),
        Err(refusal) => answer_caller(&reply, Err(refusal)),
    }
}

/// The questions that the initial sync has an answer to; the others are not sent to it
/// ([`LocalRequest::is_answered_during_initial_sync`]).
fn answer_question_before_the_follower(question: FollowerQuestion) {
    match question {
        // It tells the interfaces of no block: there is nothing to wait for.
        FollowerQuestion::Deliveries { reply } => answer_caller(&reply, None),
        // It takes no payment from the peers: none waits for its parents.
        FollowerQuestion::Orphans { reply } => answer_caller(&reply, Vec::new()),
        _of_the_follower => {}
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use bitcoin2050_block_files::NetworkMagic;
    use bitcoin2050_p2p::header_chain::HeaderChain;
    use bitcoin2050_p2p::network::Network;
    use bitcoin2050_validation::chain::ChainTip;

    use super::{HeadersBeyondTip, StateTipPublication, SyncPublication, SyncStanding};
    use crate::chain::ChainName;
    use crate::chainstate_share::ChainstateRole;
    use crate::header_sync::HeaderProgress;
    use crate::services::chain_view::PublishedChain;
    use crate::services::requests::LocalRequests;
    use crate::storage::NodeStorage;
    use crate::test_blocks::mined_regtest_headers;

    /// The height of the state's tip in these tests.
    const STATE_TIP_HEIGHT: u32 = 30;

    fn publication() -> SyncPublication {
        publication_with(HeadersBeyondTip::Published)
    }

    fn publication_with(headers_beyond_tip: HeadersBeyondTip) -> SyncPublication {
        SyncPublication {
            chain: PublishedChain::new(ChainName::Regtest, None),
            requests: LocalRequests::new(),
            headers_beyond_tip,
            chainstate: ChainstateRole::Active,
        }
    }

    /// The standing of a sync of `header_chain` validated up to `last_validated_height`, without
    /// storage.
    fn standing_of(header_chain: &HeaderChain, last_validated_height: u32) -> SyncStanding<'_> {
        SyncStanding {
            header_chain,
            last_validated_height,
            storage: None,
            snapshot: None,
            prune_mode: None,
            state_file: None,
        }
    }

    /// The headers beyond the validated tip are published off the active chain.
    #[test]
    fn passing_the_headers_beyond_the_tip_are_published_off_the_chain() {
        let interfaces = publication_with(HeadersBeyondTip::Published);
        let headers = header_chain(40, 1);

        interfaces.publish_chain(&standing_of(&headers, 10));

        assert_eq!(interfaces.chain.tip().unwrap().height, 10);
        assert_eq!(interfaces.chain.off_chain_entries().len(), 30);
    }

    /// A storage that holds the headers of two branches from the genesis block, in a folder of its own.
    fn storage_with_two_branches(name: &str, length: usize) -> (PathBuf, NodeStorage) {
        let directory = crate::test_folders::own_folder()
            .join(format!("node-branches-left-{name}-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&directory));
        let mut storage = NodeStorage::open(&directory, NetworkMagic::REGTEST).unwrap();
        for variant in [1, 2] {
            for (height, header) in (1..).zip(mined_regtest_headers(length, variant)) {
                storage.add_header(height, header);
            }
        }
        (directory, storage)
    }

    /// An index stopped on a block that the chain has left: it has its branch with the first chain of the start, and no command shows it yet.
    #[test]
    fn passing_an_index_has_the_branch_it_stopped_on_with_the_first_chain() {
        let (directory, storage) = storage_with_two_branches("told", 5);
        let left = mined_regtest_headers(5, 2);
        let interfaces = publication();
        let headers = header_chain(5, 1);
        let last_block = left[3].block_hash();
        interfaces.chain.branches_left().ask_for(last_block);

        interfaces.publish_chain(&SyncStanding {
            storage: Some(&storage),
            ..standing_of(&headers, 5)
        });

        for (height, header) in (1..=4).zip(&left) {
            let told = interfaces
                .chain
                .branches_left()
                .entry_of(&header.block_hash());
            let same_height = interfaces.chain.active_at(height).unwrap();
            let told = told.map(|block| (block.height, block.chain_work));
            assert_eq!(told, Some((height, same_height.chain_work)));
        }
        let not_asked_for = left[4].block_hash();
        assert_eq!(
            interfaces.chain.branches_left().entry_of(&not_asked_for),
            None
        );
        assert_eq!(interfaces.chain.entry_of(&last_block), None);
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// The genesis block alone is shown until the node knows its chain: nothing is said of a branch then. Nor is a block of the chain a branch.
    #[test]
    fn neutral_no_branch_is_told_before_the_chain_nor_for_a_block_of_it() {
        let (directory, storage) = storage_with_two_branches("untold", 5);
        let interfaces = publication();
        let headers = header_chain(5, 1);
        let of_the_chain = headers.hash_at(3).unwrap();
        interfaces.chain.branches_left().ask_for(of_the_chain);
        let publish = |header_chain: &HeaderChain, height| {
            interfaces.publish_chain(&SyncStanding {
                storage: Some(&storage),
                ..standing_of(header_chain, height)
            });
        };

        publish(&HeaderChain::new(Network::Regtest), 0);
        assert!(!interfaces.chain.branches_left().are_told());

        publish(&headers, 5);
        assert!(interfaces.chain.branches_left().are_told());
        assert_eq!(
            interfaces.chain.branches_left().entry_of(&of_the_chain),
            None
        );
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// A publication that leaves the headers beyond its tip holds no entry off its chain, and
    /// publishes the same active chain and tip.
    #[test]
    fn derived_a_publication_leaving_the_headers_beyond_its_tip_holds_no_entry_off_its_chain() {
        let leaving = publication_with(HeadersBeyondTip::Left);
        let publishing = publication_with(HeadersBeyondTip::Published);
        let headers = header_chain(40, 1);

        leaving.publish_chain(&standing_of(&headers, 10));
        publishing.publish_chain(&standing_of(&headers, 10));

        assert_eq!(leaving.chain.off_chain_entries(), Vec::new());
        assert_eq!(leaving.chain.tip(), publishing.chain.tip());
        for height in 0..=10 {
            let block_hash = headers.hash_at(height).unwrap();
            assert_eq!(
                leaving.chain.entry_of(&block_hash),
                publishing.chain.entry_of(&block_hash)
            );
        }
    }

    /// A regtest header chain of `count` headers after the genesis block, of `variant`.
    fn header_chain(count: usize, variant: u8) -> HeaderChain {
        let mut chain = HeaderChain::new(Network::Regtest);
        chain
            .append(&mined_regtest_headers(count, variant))
            .unwrap();
        chain
    }

    /// The tip at `STATE_TIP_HEIGHT` of the chain of `variant`.
    fn state_tip_of(variant: u8) -> ChainTip {
        let chain = header_chain(40, variant);
        ChainTip {
            height: STATE_TIP_HEIGHT,
            block_hash: chain.hash_at(STATE_TIP_HEIGHT).unwrap(),
        }
    }

    /// Once the headers reach the state's tip, the interfaces answer its height.
    #[test]
    fn passing_the_state_tip_is_published_once_its_header_is_known() {
        let interfaces = publication();
        let state_tip = state_tip_of(1);
        let progress = StateTipPublication::new(&interfaces, state_tip, None, None, None);

        progress.headers_appended(&header_chain(40, 1));

        let tip = interfaces.chain.tip().unwrap();
        assert_eq!(tip.height, STATE_TIP_HEIGHT);
        assert_eq!(tip.block_hash, state_tip.block_hash);
    }

    /// The headers are told as they come, before they are published with their chain.
    #[test]
    fn passing_the_headers_are_counted_while_they_come() {
        let interfaces = publication();
        let progress = StateTipPublication::new(&interfaces, state_tip_of(1), None, None, None);

        for count in [20, 35, 40] {
            let headers = header_chain(count, 1);
            progress.headers_appended(&headers);

            assert_eq!(interfaces.chain.headers_reached(), headers.tip_height());
        }
        interfaces.publish_chain(&standing_of(&header_chain(40, 1), STATE_TIP_HEIGHT));

        assert_eq!(interfaces.chain.headers_reached(), 0);
    }

    /// The peer that gave them is left, and its chain with it: they are counted no more.
    #[test]
    fn inverse_the_headers_of_a_peer_left_are_counted_no_more() {
        let interfaces = publication();
        let progress = StateTipPublication::new(&interfaces, state_tip_of(1), None, None, None);
        let headers = header_chain(20, 1);
        progress.headers_appended(&headers);

        progress.headers_given_up(&headers.restarted());

        assert_eq!(interfaces.chain.headers_reached(), 0);
    }

    /// The headers of the history under a snapshot are those of the active chain, which are told already.
    #[test]
    fn neutral_the_headers_of_a_background_sync_are_not_counted() {
        let interfaces = publication_with(HeadersBeyondTip::Left);
        let progress = StateTipPublication::new(&interfaces, state_tip_of(1), None, None, None);

        progress.headers_appended(&header_chain(20, 1));

        assert_eq!(interfaces.chain.headers_reached(), 0);
    }

    /// Headers below the state's tip publish nothing: the genesis block stands.
    #[test]
    fn neutral_headers_below_the_state_tip_publish_nothing() {
        let interfaces = publication();
        let progress = StateTipPublication::new(&interfaces, state_tip_of(1), None, None, None);

        progress.headers_appended(&header_chain(20, 1));

        assert!(!interfaces.has_published());
    }

    /// Headers of another chain at the state's height publish nothing: the state's tip is not on
    /// the peer's chain (the sync takes it back later).
    #[test]
    fn breaking_another_block_at_the_state_tip_height_publishes_nothing() {
        let interfaces = publication();
        let progress = StateTipPublication::new(&interfaces, state_tip_of(1), None, None, None);

        progress.headers_appended(&header_chain(40, 2));

        assert!(!interfaces.has_published());
    }

    /// Published once: longer chains later leave the published chain as it was, until the sync
    /// publishes the whole chain with its headers synced.
    #[test]
    fn derived_the_state_tip_is_published_once() {
        let interfaces = publication();
        let progress = StateTipPublication::new(&interfaces, state_tip_of(1), None, None, None);
        progress.headers_appended(&header_chain(35, 1));
        let first_off_chain_count = interfaces.chain.off_chain_entries().len();

        progress.headers_appended(&header_chain(40, 1));

        assert_eq!(interfaces.chain.tip().unwrap().height, STATE_TIP_HEIGHT);
        assert_eq!(
            interfaces.chain.off_chain_entries().len(),
            first_off_chain_count
        );
    }

    /// The publication of a background chainstate whose index forgot its pruned blocks
    /// (`storage::PrunedEntries::Released`).
    mod kept_counts {
        use super::*;
        use crate::services::chain_view::{ActivePublication, ActiveRecord, FoldedBlocks};

        /// A published chain of `headers` up to `tip_height`, each block with `count` transactions.
        fn published_with_counts(
            headers: &HeaderChain,
            tip_height: u32,
            count: u32,
        ) -> PublishedChain {
            let interfaces = publication_with(HeadersBeyondTip::Left);
            interfaces.publish_chain(&standing_of(headers, tip_height));
            let mut entries = Vec::new();
            for height in 0..=tip_height {
                let mut entry = interfaces.chain.active_at(height).unwrap();
                entry.transaction_count = count;
                entries.push(entry);
            }
            interfaces.chain.publish_all(&entries, Vec::new());
            interfaces.chain
        }

        /// The records of `headers` up to `tip_height`, every count at `count`.
        fn active_of(headers: &HeaderChain, tip_height: u32, count: u32) -> ActivePublication {
            let mut active = ActivePublication {
                headers: headers.headers().clone(),
                heights: headers.block_heights().clone(),
                records: Vec::new(),
                folded: FoldedBlocks::default(),
            };
            let published = published_with_counts(headers, tip_height, 0);
            for height in 0..=tip_height {
                let entry = published.active_at(height).unwrap();
                let mut record = ActiveRecord::of_entry(&entry);
                record.transaction_count = count;
                active.records.push(record);
            }
            active
        }

        #[test]
        fn passing_a_count_the_index_forgot_comes_from_the_published_chain() {
            let headers = header_chain(12, 1);
            let published = published_with_counts(&headers, 12, 5);
            let mut active = active_of(&headers, 12, 0);

            super::super::keep_published_transaction_counts(&mut active, &published);

            assert!(
                active
                    .records
                    .iter()
                    .all(|record| record.transaction_count == 5)
            );
        }

        #[test]
        fn breaking_another_block_at_the_height_keeps_the_count_unknown() {
            let headers = header_chain(12, 1);
            let other_branch = header_chain(12, 2);
            let published = published_with_counts(&other_branch, 12, 5);
            let mut active = active_of(&headers, 12, 0);

            super::super::keep_published_transaction_counts(&mut active, &published);

            let genesis_count = active.records.first().unwrap().transaction_count;
            assert_eq!(genesis_count, 5, "the genesis block is shared");
            assert!(
                active
                    .records
                    .iter()
                    .skip(1)
                    .all(|record| record.transaction_count == 0)
            );
        }

        #[test]
        fn neutral_a_count_the_index_holds_is_kept() {
            let headers = header_chain(12, 1);
            let published = published_with_counts(&headers, 12, 5);
            let mut active = active_of(&headers, 12, 7);

            super::super::keep_published_transaction_counts(&mut active, &published);

            assert!(
                active
                    .records
                    .iter()
                    .all(|record| record.transaction_count == 7)
            );
        }

        #[test]
        fn inverse_a_publication_again_keeps_the_counts_published_before() {
            let headers = header_chain(12, 1);
            let mut interfaces = publication_with(HeadersBeyondTip::Left);
            interfaces.chain = published_with_counts(&headers, 12, 5);

            interfaces.publish_chain(&standing_of(&headers, 12));

            assert_eq!(interfaces.chain.active_at(12).unwrap().transaction_count, 5);
            assert_eq!(
                interfaces.chain.chain_transaction_count_at(12, |_| None),
                65
            );
        }

        #[test]
        fn derived_the_records_are_sized_at_once() {
            let headers = header_chain(40, 1);

            let (active, beyond) =
                super::super::publication_of(&standing_of(&headers, 25), HeadersBeyondTip::Left);

            assert_eq!(active.records.len(), 26);
            assert_eq!(active.records.capacity(), 26);
            assert_eq!(beyond, Vec::new());
        }
    }

    /// What a publication does with the blocks the sync prunes.
    mod pruned_files {
        use super::*;
        use crate::services::chain_view::{ChainEntry, FoldedBlocks, PruneMode};
        use crate::storage::block_index::{BlockPosition, UndoPosition};

        /// The chain of `headers` up to `tip_height` published by a publication of `chainstate`,
        /// every block of five transactions stored in file 2.
        fn publication_in_file(
            headers: &HeaderChain,
            tip_height: u32,
            chainstate: ChainstateRole,
        ) -> SyncPublication {
            let mut publication = publication_with(HeadersBeyondTip::Left);
            publication.chainstate = chainstate;
            publication.publish_chain(&standing_of(headers, tip_height));
            let mut entries: Vec<ChainEntry> = Vec::new();
            for height in 0..=tip_height {
                let mut entry = publication.chain.active_at(height).unwrap();
                entry.transaction_count = 5;
                entry.block_position = Some(BlockPosition {
                    file_number: 2,
                    data_offset_bytes: height,
                });
                entry.undo_position = Some(UndoPosition {
                    file_number: 2,
                    data_offset_bytes: u64::from(height),
                });
                entries.push(entry);
            }
            publication.chain.publish_all(&entries, Vec::new());
            publication
                .chain
                .publish_prune_mode(Some(PruneMode::Manual));
            publication
        }

        #[test]
        fn passing_the_background_publication_folds_the_blocks_pruned() {
            let headers = header_chain(12, 1);
            let publication = publication_in_file(&headers, 12, ChainstateRole::Background);

            publication.forget_pruned_files(&[2]);

            assert_eq!(
                publication.chain.folded_blocks(),
                FoldedBlocks {
                    block_count: 12,
                    chain_transaction_count: 60
                }
            );
            assert_eq!(
                publication.chain.chain_transaction_count_at(12, |_| None),
                65
            );
            assert_eq!(publication.chain.tip().unwrap().height, 12);
        }

        /// Once: a block pruned during the sync kept its position in the interfaces' chain, and
        /// `getblock` read a file that was gone instead of the "Block not available (pruned data)".
        #[test]
        fn breaking_a_block_pruned_during_the_sync_is_told_pruned_and_never_folded() {
            let headers = header_chain(12, 1);
            let publication = publication_in_file(&headers, 12, ChainstateRole::Active);
            let before = publication.chain.active_at(4).unwrap();

            publication.forget_pruned_files(&[2]);

            let after = publication.chain.active_at(4).unwrap();
            assert!(!publication.chain.is_block_pruned(&before));
            assert!(publication.chain.is_block_pruned(&after));
            assert_eq!((after.block_position, after.undo_position), (None, None));
            assert_eq!(publication.chain.folded_blocks(), FoldedBlocks::default());
        }

        /// A file holding none of the published blocks changes nothing.
        #[test]
        fn neutral_a_file_holding_no_published_block_changes_nothing() {
            let headers = header_chain(12, 1);
            let publication = publication_in_file(&headers, 12, ChainstateRole::Background);
            let before = publication.chain.active_at(4);

            publication.forget_pruned_files(&[7]);

            assert_eq!(publication.chain.active_at(4), before);
            assert_eq!(publication.chain.folded_blocks(), FoldedBlocks::default());
        }

        /// A whole publication after the fold, from a storage that forgot the pruned blocks, keeps
        /// the folded count and the chain's count at its tip.
        #[test]
        fn inverse_a_whole_publication_after_the_fold_keeps_the_folded_blocks() {
            let headers = header_chain(12, 1);
            let publication = publication_in_file(&headers, 12, ChainstateRole::Background);
            publication.forget_pruned_files(&[2]);
            let folded = publication.chain.folded_blocks();

            publication.publish_chain(&standing_of(&headers, 12));

            assert_eq!(publication.chain.folded_blocks(), folded);
            assert_eq!(
                publication.chain.chain_transaction_count_at(12, |_| None),
                65
            );
        }

        /// The folded publication holds fewer bytes than the same chain with every record.
        #[test]
        fn derived_the_folded_publication_holds_fewer_bytes() {
            let headers = header_chain(40, 1);
            let kept = publication_in_file(&headers, 40, ChainstateRole::Active);
            let folded = publication_in_file(&headers, 40, ChainstateRole::Background);

            kept.forget_pruned_files(&[2]);
            folded.forget_pruned_files(&[2]);

            assert!(folded.chain.heap_bytes() < kept.chain.heap_bytes());
            assert_eq!(
                folded.chain.chain_transaction_count_at(40, |_| None),
                kept.chain.chain_transaction_count_at(40, |_| None)
            );
        }
    }
}
