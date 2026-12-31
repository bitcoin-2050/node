//! The chain as the node's interfaces read it (RPC, REST, ZMQ, mining).

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError, RwLock};
use std::time::Duration;

use bitcoin2050_p2p::chunked_headers::ChunkedHeaders;
use bitcoin2050_p2p::shared_block_heights::SharedBlockHeights;
use bitcoin2050_primitives::{BlockHash, BlockHeader};

use crate::address_index::AddressIndex;
use crate::archive::history_blocks::HistoryBlocks;
use crate::archive::served_history::{HistoryValidity, ServedHistory};
use crate::blocks_wanted::BlocksWanted;
use crate::chain::ChainName;
use crate::chain_work::ChainWork;
use crate::clock::Instant;
use crate::genesis::GENESIS_HEIGHT;
use crate::header_rules::NodeClock;
use crate::history_counts::HistoryCounts;
use crate::linked_headers;
use crate::notify_commands::{NotifyCommand, Told};
use crate::old_blocks::SharedOldBlocks;
use crate::peer_clocks::PeerClocks;
use crate::ready_peers::ReadyPeers;
use crate::services::branches_left::BranchesLeft;
use crate::services::chainstates::ChainstatesPublication;
use crate::services::requests::LocalRequests;
use crate::shutdown::stop_once_heard;
use crate::storage::block_index::{BlockPosition, UndoPosition};
use crate::storage::undo::BlockUndo;
use crate::storage::{StorageError, StoredBlockReader};
use crate::tip_announcement::{InitialDownload, TipFacts};

/// Blocks whose times make the median time past.
pub const MEDIAN_TIME_SPAN_BLOCKS: usize = 11;

/// What is known of a header off the active chain, as `getchaintips` names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OffChainStatus {
    /// It, or an ancestor, failed validation: `invalid`.
    Invalid,
    /// Its block, or an ancestor's, is not held: `headers-only`.
    HeadersOnly,
    /// Its blocks are held, not all validated: `valid-headers`.
    ValidHeaders,
    /// Its blocks were all validated, then left for a chain of more work: `valid-fork`.
    ValidFork,
}

/// Where a block stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainPlace {
    /// On the active chain.
    Active,
    /// Off it.
    OffChain(OffChainStatus),
}

/// The records the published active chain makes room for at once when it holds no room left: four
/// weeks of blocks, 192 KiB of records.
const RECORDS_GROWTH_STEP: usize = 4096;

/// One block or header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainEntry {
    /// Its hash.
    pub block_hash: BlockHash,
    pub header: BlockHeader,
    pub height: u32,
    /// The work of its chain, from the genesis block to it included.
    pub chain_work: ChainWork,
    /// Its transactions, once its data was held (`nTx`), 0 before.
    pub transaction_count: u32,
    /// Where its bytes are.
    pub block_position: Option<BlockPosition>,
    /// Where its undo data is.
    pub undo_position: Option<UndoPosition>,
    /// Where it stands.
    pub place: ChainPlace,
}

/// What is said when a refused chain has far more work than the active one.
const REFUSED_CHAIN_AHEAD: &str = "Found invalid chain more than 6 blocks longer than our best chain. This could be due to database corruption or consensus incompatibility with peers.";

/// The same, as `warnings` and the operator's command are given it.
const REFUSED_CHAIN_WARNING: &str = "Warning: Found invalid chain more than 6 blocks longer than our best chain. This could be due to database corruption or consensus incompatibility with peers.";

/// What is said as long as the node stays on its chain because it cannot judge a better one.
const BRANCH_LEFT_ASIDE_WARNING: &str = "Warning: A chain of more work leaves ours under the snapshot that this node started from. It is left aside until the history under the snapshot is validated.";

/// What is said when the miners put in force a rule that the node does not know, by the version bit that they signalled it with.
fn unknown_rule_sentence(version_bit: u8) -> String {
    format!("Unknown new rules activated (versionbit {version_bit})")
}

/// What is kept of an active block beside its header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActiveRecord {
    /// The work of its chain, from the genesis block to it included.
    pub chain_work: ChainWork,
    /// Its transactions, once its data was held (`nTx`), 0 before.
    pub transaction_count: u32,
    /// Where its bytes are.
    pub block_position: Option<BlockPosition>,
    /// Where its undo data is.
    pub undo_position: Option<UndoPosition>,
}

impl ActiveRecord {
    /// What `entry` adds to its header.
    #[must_use]
    pub fn of_entry(entry: &ChainEntry) -> ActiveRecord {
        ActiveRecord {
            chain_work: entry.chain_work,
            transaction_count: entry.transaction_count,
            block_position: entry.block_position,
            undo_position: entry.undo_position,
        }
    }
}

/// The active chain, from the genesis block.
#[derive(Debug, Clone, Default)]
pub struct ActivePublication {
    /// The headers, from the genesis block.
    pub headers: ChunkedHeaders,
    /// The index the headers are recorded in, at their heights: the chain's they come from, which
    /// the node's chains share ([`SharedBlockHeights`]).
    pub heights: SharedBlockHeights,
    /// What each block adds to its header, from the first block not folded.
    pub records: Vec<ActiveRecord>,
    /// The blocks at the bottom of the chain whose records were folded into one count.
    pub folded: FoldedBlocks,
}

/// The blocks at the bottom of a published chain whose records were folded into their count of
/// transactions.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FoldedBlocks {
    /// How many, from the genesis block: the height of the first block with a record.
    pub block_count: u32,
    /// Their transactions, summed.
    pub chain_transaction_count: u64,
}

impl ActivePublication {
    /// The active chain of `entries`, from the genesis block, their headers copied and recorded in
    /// an index of their own.
    #[must_use]
    pub fn of_entries(entries: &[ChainEntry]) -> ActivePublication {
        let mut publication = ActivePublication {
            headers: ChunkedHeaders::new(),
            heights: SharedBlockHeights::new(),
            records: Vec::with_capacity(entries.len()),
            folded: FoldedBlocks::default(),
        };
        for entry in entries {
            publication.push(entry);
        }
        publication
    }

    /// Whether it holds a record for each header and its tip header is `tip_header`: the headers
    /// taken from another holder are those of the active chain.
    #[must_use]
    pub fn ends_at(&self, tip_header: Option<&BlockHeader>) -> bool {
        self.headers.len() == self.recorded_block_count() && self.headers.last() == tip_header
    }

    /// The blocks the folded ones and the records cover, from the genesis block.
    fn recorded_block_count(&self) -> usize {
        let folded_count = usize::try_from(self.folded.block_count).unwrap_or(usize::MAX);
        folded_count.saturating_add(self.records.len())
    }

    /// Its blocks: the shorter of its headers and what its records cover.
    fn block_count(&self) -> usize {
        self.headers.len().min(self.recorded_block_count())
    }

    /// Cuts the headers and the records to the blocks they both hold.
    fn trim(&mut self) {
        let block_count = self.block_count();
        let folded_count = usize::try_from(self.folded.block_count).unwrap_or(usize::MAX);
        self.headers.truncate(block_count);
        self.records
            .truncate(block_count.saturating_sub(folded_count));
    }

    /// The record of the block at `height`; `None` for a folded block.
    fn record_at(&self, height: u32) -> Option<&ActiveRecord> {
        let offset = height.checked_sub(self.folded.block_count)?;
        self.records.get(usize::try_from(offset).ok()?)
    }

    /// Which block is at `height`; `None` for a folded block, which is no longer part of what the chain answers.
    fn hash_at(&self, height: u32) -> Option<BlockHash> {
        self.record_at(height)?;
        linked_headers::hash_at(&self.headers, height)
    }

    /// Folds the records at the bottom of the chain whose blocks were pruned once their
    /// transactions were counted, never the tip's ([`FoldedBlocks`]); how many it folded.
    fn fold_pruned_records(&mut self) -> usize {
        let candidate_count = self.records.len().saturating_sub(1);
        let mut folded_count: usize = 0;
        let mut folded_transactions: u64 = 0;
        for record in self.records.iter().take(candidate_count) {
            if !is_foldable(record) {
                break;
            }
            folded_transactions =
                folded_transactions.saturating_add(u64::from(record.transaction_count));
            folded_count = folded_count.saturating_add(1);
        }
        let Ok(folded_blocks) = u32::try_from(folded_count) else {
            return 0;
        };
        let Some(block_count) = self.folded.block_count.checked_add(folded_blocks) else {
            return 0;
        };
        self.records.drain(..folded_count);
        self.records.shrink_to_fit();
        self.folded = FoldedBlocks {
            block_count,
            chain_transaction_count: self
                .folded
                .chain_transaction_count
                .saturating_add(folded_transactions),
        };
        folded_count
    }

    /// Forgets the data and undo data of every block stored in `pruned_files`: the undo file of a
    /// block bears the number of its block file.
    fn forget_blocks_in_files(&mut self, pruned_files: &[u32]) {
        for record in &mut self.records {
            let is_pruned = record
                .block_position
                .is_some_and(|stored| pruned_files.contains(&stored.file_number));
            if is_pruned {
                record.block_position = None;
                record.undo_position = None;
            }
        }
    }

    /// Gives each block of `counted`, `(height, count)`, its count of transactions if it has none
    /// yet.
    fn learn_transaction_counts(&mut self, counted: impl Iterator<Item = (u32, u32)>) {
        for (height, count) in counted {
            let index = height
                .checked_sub(self.folded.block_count)
                .and_then(|index| usize::try_from(index).ok());
            let record = index.and_then(|index| self.records.get_mut(index));
            if let Some(record) = record
                && record.transaction_count == 0
            {
                record.transaction_count = count;
            }
        }
    }

    /// The entry of the block at `height`, whose hash is `block_hash`.
    fn entry_with_hash(&self, height: u32, block_hash: BlockHash) -> Option<ChainEntry> {
        let index = usize::try_from(height).ok()?;
        let header = *self.headers.get(index)?;
        let record = self.record_at(height)?;
        Some(ChainEntry {
            block_hash,
            header,
            height,
            chain_work: record.chain_work,
            transaction_count: record.transaction_count,
            block_position: record.block_position,
            undo_position: record.undo_position,
            place: ChainPlace::Active,
        })
    }

    /// The entry of the block at `height`.
    fn entry_at(&self, height: u32) -> Option<ChainEntry> {
        let block_hash = self.hash_at(height)?;
        self.entry_with_hash(height, block_hash)
    }

    /// The entry of the tip.
    fn tip_entry(&self) -> Option<ChainEntry> {
        let tip_index = self.block_count().checked_sub(1)?;
        self.entry_at(u32::try_from(tip_index).ok()?)
    }

    /// `entry` connected on the tip, its height recorded in the index.
    fn push(&mut self, entry: &ChainEntry) {
        self.headers.push(entry.header);
        self.heights.record(&entry.block_hash, entry.height);
        self.make_room_for_records(1);
        self.records.push(ActiveRecord::of_entry(entry));
    }

    /// Room for `more_count` records beyond those held, made a step at a time
    /// ([`RECORDS_GROWTH_STEP`]), never by doubling.
    fn make_room_for_records(&mut self, more_count: usize) {
        let room_count = self.records.capacity().saturating_sub(self.records.len());
        if room_count >= more_count {
            return;
        }
        self.records
            .reserve_exact(more_count.max(RECORDS_GROWTH_STEP));
    }

    /// The tip, disconnected. Its height stays in the shared index: a hash is checked against the
    /// header at its height, which is no longer this one.
    fn pop(&mut self) -> Option<ChainEntry> {
        let tip = self.tip_entry()?;
        self.headers.pop();
        self.records.pop();
        Some(tip)
    }

    /// The height of the active block `block_hash`, if it is active and not folded: a candidate of
    /// the shared index, checked against the chain's own blocks.
    fn height_of(&self, block_hash: &BlockHash) -> Option<u32> {
        let is_held_at = |height: u32| self.hash_at(height) == Some(*block_hash);
        self.heights.height_of(block_hash, is_held_at)
    }
}

/// Whether a record may be folded: its transactions counted, its data and undo data gone.
fn is_foldable(record: &ActiveRecord) -> bool {
    record.transaction_count > 0
        && record.block_position.is_none()
        && record.undo_position.is_none()
}

/// The tip a waiter is told of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TipReference {
    /// The tip's hash.
    pub block_hash: BlockHash,
    pub height: u32,
}

/// How a wait for the tip ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TipWaitEnd {
    /// The tip waited for was published.
    Moved,
    /// The deadline passed first.
    DeadlinePassed,
    /// The waiter's stop condition held (an interrupt, a canceled call).
    Stopped,
    /// The node is shutting down.
    ShuttingDown,
}

/// The tip when a wait ended, and why it ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TipWait {
    /// The tip then, if any was published.
    pub tip: Option<TipReference>,
    /// Why the wait ended.
    pub ended_by: TipWaitEnd,
}

/// Why a block's bytes or undo data could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadFailure {
    /// The node does not store blocks.
    NoStorage,
    /// The block is known but its data is not held.
    NotHeld,
    /// The files refused (damaged or missing).
    Files(String),
    /// The system refused to read them: nothing says that they are not whole.
    RefusedBySystem(String),
}

impl ReadFailure {
    fn told_by(error: &StorageError) -> ReadFailure {
        if error.is_damage() {
            ReadFailure::Files(error.to_string())
        } else {
            ReadFailure::RefusedBySystem(error.to_string())
        }
    }
}

impl std::fmt::Display for ReadFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReadFailure::NoStorage => formatter.write_str("this node keeps no blocks"),
            ReadFailure::NotHeld => formatter.write_str("the node does not have its data"),
            ReadFailure::Files(reason) | ReadFailure::RefusedBySystem(reason) => {
                formatter.write_str(reason)
            }
        }
    }
}

/// How the node prunes its block files, as `getblockchaininfo` tells it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PruneMode {
    /// `-prune=1`: only `pruneblockchain` prunes.
    Manual,
    /// `-prune=<MiB>`: the oldest files are pruned past a target.
    Automatic {
        /// The target, in bytes (`prune_target_size`).
        target_bytes: u64,
    },
}

#[derive(Debug, Default)]
struct Snapshot {
    /// The active chain, whose heights are read in the index it shares
    /// ([`ActivePublication::heights`]).
    active: ActivePublication,
    off_chain: HashMap<BlockHash, ChainEntry>,
    disk_usage: DiskUsage,
    prune_mode: Option<PruneMode>,
}

impl Snapshot {
    /// The bytes it holds: the records at their capacity and the entries off the active chain (the
    /// header chunks are counted by the header chain that shares them, the index of heights on its
    /// own, [`crate::memory_owners`]).
    fn heap_bytes(&self) -> usize {
        let records_bytes = self
            .active
            .records
            .capacity()
            .saturating_mul(size_of::<ActiveRecord>());
        let off_chain_bytes = self
            .off_chain
            .capacity()
            .saturating_mul(size_of::<(BlockHash, ChainEntry)>().saturating_add(1));
        records_bytes.saturating_add(off_chain_bytes)
    }

    /// [`PublishedChain::extend_active`], under the lock.
    fn extend_active(
        &mut self,
        headers: &ChunkedHeaders,
        heights: &SharedBlockHeights,
        records: Vec<ActiveRecord>,
    ) {
        let first_height = self.active.block_count();
        let is_same_chain = first_height
            .checked_sub(1)
            .is_none_or(|tip_index| headers.get(tip_index) == self.active.headers.get(tip_index));
        if !is_same_chain {
            crate::log_error!(
                "error: the published chain below height {first_height} is not the chain extended; it takes the headers extended"
            );
        }
        let mut shared = headers.clone();
        shared.truncate(first_height.saturating_add(records.len()));
        self.active.headers = shared;
        self.active.heights = heights.clone();
        self.active.make_room_for_records(records.len());
        self.active.records.extend(records);
        self.active.trim();
        for index in first_height..self.active.block_count() {
            let Ok(height) = u32::try_from(index) else {
                break;
            };
            let Some(block_hash) = self.active.hash_at(height) else {
                break;
            };
            self.off_chain.remove(&block_hash);
        }
    }
}

/// What the node's files take on the disk.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DiskUsage {
    /// The records of the block and undo files.
    pub blocks_and_undo_bytes: u64,
    /// The state file holding the UTXO set.
    pub state_bytes: u64,
}

/// A block announced on the last one checked, given to the miners while the node checks it ([`crate::work_ahead`]), and
/// what the header after it needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockBeingChecked {
    pub block: TipReference,
    /// The earliest time of the next header.
    pub minimum_time: u32,
    /// The compact target of the next header.
    pub next_bits: u32,
    /// When the miners go back to the last block checked, even without a word of who follows the chain.
    pub given_until: Instant,
}

/// The block to mine on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MiningTip {
    /// The last block of the chain checked.
    Checked(TipReference),
    BeingChecked(BlockBeingChecked),
}

/// What a miner knows of the block it mines on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KnownMiningTip {
    pub block_hash: BlockHash,
    pub is_checked: bool,
}

impl MiningTip {
    /// What a miner knows once it was told of it.
    #[must_use]
    pub fn as_known(&self) -> KnownMiningTip {
        match self {
            MiningTip::Checked(tip) => KnownMiningTip {
                block_hash: tip.block_hash,
                is_checked: true,
            },
            MiningTip::BeingChecked(being_checked) => KnownMiningTip {
                block_hash: being_checked.block.block_hash,
                is_checked: false,
            },
        }
    }
}

/// Whether a miner may be told of blocks the node is still checking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkAheadUse {
    Allowed,
    /// The blocks checked alone.
    Refused,
}

/// The active chain on its way from one branch to a better one: nothing of it is published before the end.
#[derive(Debug)]
struct BranchChange {
    /// The work of the tip left.
    work_to_outdo: ChainWork,
    steps: Vec<ActiveStep>,
}

/// One block less, or one more, on the active chain.
#[derive(Debug)]
enum ActiveStep {
    Disconnected(OffChainStatus),
    Connected(ChainEntry),
}

impl ActiveStep {
    fn apply_to(self, snapshot: &mut Snapshot) {
        match self {
            ActiveStep::Connected(mut entry) => {
                entry.place = ChainPlace::Active;
                snapshot.off_chain.remove(&entry.block_hash);
                snapshot.active.push(&entry);
            }
            ActiveStep::Disconnected(status) => {
                let Some(mut entry) = snapshot.active.tip_entry() else {
                    return;
                };
                snapshot.active.pop();
                entry.place = ChainPlace::OffChain(status);
                snapshot.off_chain.insert(entry.block_hash, entry);
            }
        }
    }
}

#[derive(Debug, Default)]
struct TipNotice {
    tip: Option<TipReference>,
    being_checked: Option<BlockBeingChecked>,
    /// The block found here and told to the peers, and the one it stands on: before the follower has even read it.
    found_here: Option<(BlockHash, BlockBeingChecked)>,
    is_shutting_down: bool,
}

impl TipNotice {
    /// The block to mine on at `now`; `None` before the first tip.
    fn mining_tip(&self, now: Instant, work_ahead: WorkAheadUse) -> Option<MiningTip> {
        let tip = self.tip?;
        let is_ahead = |being_checked: &BlockBeingChecked| {
            work_ahead == WorkAheadUse::Allowed
                && being_checked.given_until > now
                && being_checked.block.block_hash != tip.block_hash
        };
        // A block of the node's own is whole here: no other of its height comes before it, whatever header was read meanwhile.
        let on_the_tip = self
            .found_here
            .filter(|(parent, _found)| *parent == tip.block_hash)
            .map(|(_parent, found)| found)
            .filter(is_ahead);
        let ahead = on_the_tip.or(self.being_checked.filter(is_ahead));
        Some(ahead.map_or(MiningTip::Checked(tip), MiningTip::BeingChecked))
    }
}

#[derive(Debug, Default)]
struct Shared {
    snapshot: RwLock<Snapshot>,
    branch_change: Mutex<Option<BranchChange>>,
    tip_notice: Mutex<TipNotice>,
    tip_changed: Condvar,
}

/// Who reads the blocks after the node connects them, and keeps from the pruning those it has not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PruneLockHolder {
    FilterIndex,
    CoinStatsIndex,
    /// The wallets, for the one furthest behind.
    Wallets,
}

/// Whose prune locks count on a chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LocksHeeded {
    OfEveryone,
    /// On the history under a snapshot: no wallet reads it.
    OfTheIndexes,
}

/// The last block that a state of the node holds, by its hash and its height.
pub type StateTip = (BlockHash, u32);

/// The states written last that are kept in mind: the write of the newer one may not have ended.
const STATE_WRITES_KEPT: usize = 2;

/// The height of the last block each holder has read.
#[derive(Debug, Clone, Copy, Default)]
struct PruneLocks {
    filter_index: Option<u32>,
    coin_stats_index: Option<u32>,
    wallets: Option<u32>,
}

/// How an index stops the node: whom it asks, and why, once it has.
#[derive(Debug, Default)]
struct NodeStop {
    requests: OnceLock<LocalRequests>,
    reason: OnceLock<String>,
}

/// The published chain, shared by the follower that writes it and the interfaces that read it.
#[derive(Debug, Clone)]
pub struct PublishedChain {
    chain: ChainName,
    /// The work below which the node is still catching up.
    minimum_chain_work: ChainWork,
    /// Whether it is: once it has caught up, it does not catch up again, however old its last block gets.
    initial_download: Arc<Mutex<InitialDownload>>,
    shared: Arc<Shared>,
    reader: Arc<RwLock<Option<Arc<StoredBlockReader>>>>,
    /// What the node keeps of its history apart from its active blocks: under a snapshot, or a
    /// partial archive.
    history: Arc<RwLock<ServedHistory>>,
    /// The node's chainstates, published once at start.
    chainstates: Arc<RwLock<Option<ChainstatesPublication>>>,
    /// What is kept from the pruning ([`PublishedChain::publish_prune_lock`]).
    prune_locks: Arc<RwLock<PruneLocks>>,
    locks_heeded: LocksHeeded,
    /// Whether an index stops the node, which would delete the blocks that it has still to read.
    node_stop: Arc<NodeStop>,
    /// The last blocks of the states written last, the older first ([`PublishedChain::note_state_write`]).
    state_writes: Arc<RwLock<Vec<StateTip>>>,
    /// Which of the blocks to come its readers will read.
    blocks_wanted: BlocksWanted,
    /// Which of them its indexes will: those of the history under a snapshot too.
    wanted_by_indexes: BlocksWanted,
    /// Whether the blocks connected now are left out of the files: the node prunes, and is far from the tip.
    are_blocks_left_out: Arc<AtomicBool>,
    /// Whether a refused chain has far more work than the active one.
    is_refused_chain_ahead: Arc<AtomicBool>,
    /// How far the headers that a sync still receives go; zero once they are published.
    headers_reached: Arc<AtomicU32>,
    /// Whether a chain of more work is left aside under the snapshot.
    is_better_branch_left_aside: Arc<AtomicBool>,
    /// Whether the branches left before this start are among the entries off the chain.
    are_branches_known: Arc<AtomicBool>,
    /// Those of them that the indexes stopped on.
    branches_left: BranchesLeft,
    /// The version bits of the rules in force that the node does not know.
    unknown_rules: Arc<Mutex<Vec<u8>>>,
    /// The command of the operator run at each new warning (`-alertnotify`).
    at_each_warning: Option<NotifyCommand>,
    /// The basic filter index, when the node serves BIP157 to its peers (`-peerblockfilters`): the
    /// sync's served chain takes it before any peer connects.
    peer_block_filters: Arc<RwLock<Option<Arc<crate::block_filter_index::BlockFilterIndex>>>>,
    /// The basic filter index, when the node keeps one (`-blockfilterindex`): the wallets pass over the blocks that do not concern them.
    block_filters: Arc<OnceLock<Arc<crate::block_filter_index::BlockFilterIndex>>>,
    /// The blocks the node deleted and got back from its peers.
    old_blocks: Arc<RwLock<Option<SharedOldBlocks>>>,
    /// The address index, when the node keeps one (`-addressindex`): whoever stores the blocks takes it
    /// before the first one.
    address_index: Arc<RwLock<Option<Arc<AddressIndex>>>>,
    /// Who is pushed the next block, for the thread that has it first.
    ready_peers: ReadyPeers,
    /// How far the clocks of the peers are from ours.
    peer_clocks: PeerClocks,
    /// How many peers are connected, as the follower last counted them; `None` before it follows.
    peer_count: Arc<Mutex<Option<usize>>>,
}

impl PublishedChain {
    /// Nothing published yet, for `chain`, its blocks read with `reader` when stored.
    #[must_use]
    pub fn new(chain: ChainName, reader: Option<StoredBlockReader>) -> PublishedChain {
        PublishedChain {
            chain,
            minimum_chain_work: chain.minimum_chain_work(),
            initial_download: Arc::default(),
            shared: Arc::new(Shared::default()),
            reader: Arc::new(RwLock::new(reader.map(Arc::new))),
            history: Arc::new(RwLock::new(ServedHistory::default())),
            chainstates: Arc::new(RwLock::new(None)),
            prune_locks: Arc::new(RwLock::new(PruneLocks::default())),
            locks_heeded: LocksHeeded::OfEveryone,
            node_stop: Arc::default(),
            state_writes: Arc::default(),
            blocks_wanted: BlocksWanted::default(),
            wanted_by_indexes: BlocksWanted::default(),
            are_blocks_left_out: Arc::new(AtomicBool::new(false)),
            is_refused_chain_ahead: Arc::new(AtomicBool::new(false)),
            headers_reached: Arc::default(),
            is_better_branch_left_aside: Arc::new(AtomicBool::new(false)),
            are_branches_known: Arc::new(AtomicBool::new(true)),
            branches_left: BranchesLeft::default(),
            unknown_rules: Arc::default(),
            at_each_warning: None,
            peer_block_filters: Arc::new(RwLock::new(None)),
            block_filters: Arc::new(OnceLock::new()),
            old_blocks: Arc::new(RwLock::new(None)),
            address_index: Arc::new(RwLock::new(None)),
            ready_peers: ReadyPeers::default(),
            peer_clocks: PeerClocks::default(),
            peer_count: Arc::new(Mutex::new(None)),
        }
    }

    /// The chain of the history under a snapshot of this one, for its own session to publish. The indexes of this chain read that history first: its session
    /// writes each block for them, and deletes none before they read it.
    #[must_use]
    pub fn history_chain(&self) -> PublishedChain {
        PublishedChain {
            blocks_wanted: self.wanted_by_indexes.clone(),
            prune_locks: Arc::clone(&self.prune_locks),
            locks_heeded: LocksHeeded::OfTheIndexes,
            node_stop: Arc::clone(&self.node_stop),
            ..PublishedChain::new(self.chain, None)
        }
    }

    /// The same chain, whose node an index stops through `requests`.
    #[must_use]
    pub fn stopped_through(self, requests: LocalRequests) -> PublishedChain {
        // Given once, before any index starts.
        self.node_stop.requests.get_or_init(|| requests);
        self
    }

    /// Stops the node for an index that cannot go on, and has still to read blocks that the node would delete. The first `reason` is the one told.
    pub(crate) fn stop_the_node_for(&self, reason: String) {
        if self.node_stop.reason.set(reason).is_err() {
            // Another index has asked already.
            return;
        }
        if let Some(requests) = self.node_stop.requests.get() {
            stop_once_heard(requests, self);
        }
    }

    /// Whether the files of the blocks change place for a snapshot, or have changed since `entry` was taken: a block that could not be read
    /// there is not lost, and is to be looked for again.
    #[must_use]
    pub(crate) fn may_have_moved(&self, entry: &ChainEntry) -> bool {
        let requests = self.node_stop.requests.get();
        let is_changing =
            requests.is_some_and(|requests| requests.snapshot_switch().is_changing_session());
        let places_of = |block: &ChainEntry| (block.block_position, block.undo_position);
        let places_now = self.entry_of(&entry.block_hash);
        is_changing || places_now.as_ref().map(places_of) != Some(places_of(entry))
    }

    /// Why an index stops the node, if one does.
    #[must_use]
    pub fn why_the_node_stops(&self) -> Option<String> {
        self.node_stop.reason.get().cloned()
    }

    /// How far the clocks of the peers are from ours, for the pool that calls them and the interfaces.
    #[must_use]
    pub fn peer_clocks(&self) -> &PeerClocks {
        &self.peer_clocks
    }

    /// Who is pushed the next block.
    #[must_use]
    pub fn ready_peers(&self) -> &ReadyPeers {
        &self.ready_peers
    }

    /// `count` peers are connected now.
    pub fn publish_peer_count(&self, count: usize) {
        *self
            .peer_count
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(count);
    }

    /// How many peers were connected a moment ago, without a question to the follower, which may be busy; `None` while the
    /// node does not follow the chain yet.
    #[must_use]
    pub fn peer_count(&self) -> Option<usize> {
        *self
            .peer_count
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The same chain, trusted from `minimum_chain_work` on instead of its own minimum.
    #[must_use]
    pub fn trusted_from(self, minimum_chain_work: ChainWork) -> PublishedChain {
        let initial_download = self.lock_initial_download().started_again();
        PublishedChain {
            minimum_chain_work,
            initial_download: Arc::new(Mutex::new(initial_download)),
            ..self
        }
    }

    /// Has the node said to catch up again, until it stands on a chain of `work_left` or more: it leaves one of that work before it has
    /// the blocks of a better one. Its last block is still that of the chain it leaves, and says nothing before
    /// [`PublishedChain::note_gone_back`].
    pub(crate) fn catch_up_again(&self, work_left: ChainWork) {
        let mut initial_download = self.lock_initial_download();
        *initial_download = initial_download
            .started_again_under(work_left)
            .while_going_back();
    }

    /// The last block published is where the node went back to, if it did.
    pub(crate) fn note_gone_back(&self) {
        let mut initial_download = self.lock_initial_download();
        *initial_download = initial_download.gone_back();
    }

    /// The same chain, caught up with once its last block is `max_tip_age` old at most.
    #[must_use]
    pub fn recent_within(self, max_tip_age: Duration) -> PublishedChain {
        let initial_download = InitialDownload::ending_with_a_tip_aged(max_tip_age);
        PublishedChain {
            initial_download: Arc::new(Mutex::new(initial_download)),
            ..self
        }
    }

    fn lock_initial_download(&self) -> MutexGuard<'_, InitialDownload> {
        // A thread that panicked while holding it left a whole value.
        self.initial_download
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The same chain, each new warning of which is told to `command`.
    #[must_use]
    pub fn telling_warnings_to(self, command: Option<NotifyCommand>) -> PublishedChain {
        PublishedChain {
            at_each_warning: command,
            ..self
        }
    }

    /// Whether the node, its last block `tip`, is still catching up: until `tip` has the work asked and is recent.
    #[must_use]
    pub fn is_catching_up(&self, tip: &ChainEntry) -> bool {
        let tip_facts = TipFacts {
            time_seconds: tip.header.time,
            chain_work: tip.chain_work,
        };
        let now = NodeClock::System.now();
        let mut initial_download = self.lock_initial_download();
        !initial_download.has_left_after(tip_facts, self.minimum_chain_work, now)
    }

    /// Has the blocks connected from now on given to `address_index`.
    pub fn set_address_index(&self, address_index: Arc<AddressIndex>) {
        let mut slot = self
            .address_index
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        *slot = Some(address_index);
    }

    /// The address index, if the node keeps one.
    #[must_use]
    pub fn address_index(&self) -> Option<Arc<AddressIndex>> {
        self.address_index
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Reads the blocks that `old_blocks` keeps too from now on. They are for the interfaces alone: what
    /// the peers are served ([`crate::served_chain`]) never reads them, or anyone could learn which old
    /// blocks this node was asked for.
    pub fn set_old_blocks(&self, old_blocks: SharedOldBlocks) {
        let mut slot = self
            .old_blocks
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        *slot = Some(old_blocks);
    }

    /// Where the blocks got back from the peers are kept, if the node keeps any.
    #[must_use]
    pub fn old_blocks(&self) -> Option<SharedOldBlocks> {
        self.old_blocks
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Publishes the filter index that the node keeps. The first one stays.
    pub fn publish_block_filters(&self, index: Arc<crate::block_filter_index::BlockFilterIndex>) {
        self.block_filters.get_or_init(|| index);
    }

    /// The filter index that the node keeps, if any.
    #[must_use]
    pub fn block_filters(&self) -> Option<&crate::block_filter_index::BlockFilterIndex> {
        self.block_filters.get().map(Arc::as_ref)
    }

    /// Publishes the filter index the peers are served from (`-peerblockfilters`).
    pub fn publish_peer_block_filters(
        &self,
        index: Arc<crate::block_filter_index::BlockFilterIndex>,
    ) {
        let mut slot = self
            .peer_block_filters
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        *slot = Some(index);
    }

    /// The filter index the peers are served from, if any.
    #[must_use]
    pub fn peer_block_filters(&self) -> Option<Arc<crate::block_filter_index::BlockFilterIndex>> {
        self.peer_block_filters
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Which of the blocks to come somebody will read: asked before the chain's tip is, for a node that prunes may
    /// connect a block without writing it.
    #[must_use]
    pub fn blocks_wanted(&self) -> &BlocksWanted {
        &self.blocks_wanted
    }

    /// Has every block to come written for the index of `holder`, those of the history under a snapshot too, and none deleted before that index tells how far
    /// it has read.
    pub(crate) fn start_to_read_for(&self, holder: PruneLockHolder) {
        self.blocks_wanted.want_every_block();
        self.wanted_by_indexes.want_every_block();
        self.publish_prune_lock(holder, Some(GENESIS_HEIGHT));
    }

    /// Whether an index reads the blocks of this chain.
    #[must_use]
    pub fn is_read_by_an_index(&self) -> bool {
        self.wanted_by_indexes.is_time_reached()
    }

    /// Notes whether the blocks connected now are left out of the files.
    pub(crate) fn note_blocks_left_out(&self, are_left_out: bool) {
        self.are_blocks_left_out
            .store(are_left_out, Ordering::Release);
    }

    /// Whether the node, which prunes and is far from the tip, leaves out of its files the blocks it connects now.
    #[must_use]
    pub fn are_blocks_left_out(&self) -> bool {
        self.are_blocks_left_out.load(Ordering::Acquire)
    }

    /// Publishes the height of the last block that `holder` has read: no block above it, nor within
    /// [`crate::block_filter_index::PRUNE_LOCK_BUFFER`] blocks below it, is pruned until `holder` moves on. `None`: it
    /// holds nothing.
    pub fn publish_prune_lock(&self, holder: PruneLockHolder, last_read_height: Option<u32>) {
        self.publish_prune_lock_of_now(holder, || last_read_height);
    }

    /// The same, for a holder that several threads look at: the height is asked while no other can publish one, so that an older look never takes the
    /// place of a newer one.
    pub fn publish_prune_lock_of_now(
        &self,
        holder: PruneLockHolder,
        last_read_height: impl FnOnce() -> Option<u32>,
    ) {
        let mut locks = self
            .prune_locks
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        let last_read_height = last_read_height();
        match holder {
            PruneLockHolder::FilterIndex => locks.filter_index = last_read_height,
            PruneLockHolder::CoinStatsIndex => locks.coin_stats_index = last_read_height,
            PruneLockHolder::Wallets => locks.wallets = last_read_height,
        }
    }

    /// The height that `holder` published, if it holds a prune lock.
    #[must_use]
    pub fn prune_lock_of(&self, holder: PruneLockHolder) -> Option<u32> {
        let locks = self.locks_that_count();
        match holder {
            PruneLockHolder::FilterIndex => locks.filter_index,
            PruneLockHolder::CoinStatsIndex => locks.coin_stats_index,
            PruneLockHolder::Wallets => locks.wallets,
        }
    }

    /// The lowest height published by those who hold a prune lock, if anyone does.
    #[must_use]
    pub fn prune_lock(&self) -> Option<u32> {
        let locks = self.locks_that_count();
        [locks.filter_index, locks.coin_stats_index, locks.wallets]
            .into_iter()
            .flatten()
            .min()
    }

    fn locks_that_count(&self) -> PruneLocks {
        let locks = *self
            .prune_locks
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        match self.locks_heeded {
            LocksHeeded::OfEveryone => locks,
            LocksHeeded::OfTheIndexes => PruneLocks {
                wallets: None,
                ..locks
            },
        }
    }

    /// The last block read by those that the sync waits for when what they have not read takes too much of the disk: the wallets, and on the history under a
    /// snapshot the indexes, which would have it kept whole.
    pub(crate) fn lock_of_those_waited_for(&self) -> Option<u32> {
        match self.locks_heeded {
            LocksHeeded::OfEveryone => self.prune_lock_of(PruneLockHolder::Wallets),
            LocksHeeded::OfTheIndexes => self.prune_lock(),
        }
    }

    /// Notes that the state of the node is being written with `tip` as its last block, before any other block is published: a node
    /// killed later starts again from there, or from the state before when the write did not end.
    pub fn note_state_write(&self, tip: StateTip) {
        let mut writes = self
            .state_writes
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        if writes.last() == Some(&tip) {
            return;
        }
        writes.push(tip);
        let too_many = writes.len().saturating_sub(STATE_WRITES_KEPT);
        writes.drain(..too_many);
    }

    /// The blocks that the node may start again from, were it killed now, the older first.
    #[must_use]
    pub fn state_writes(&self) -> Vec<StateTip> {
        self.state_writes
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Publishes the node's chainstates, for `getchainstates` and `getblockchaininfo`'s
    /// `backgroundvalidation`.
    pub fn publish_chainstates(&self, chainstates: ChainstatesPublication) {
        let mut slot = self
            .chainstates
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        *slot = Some(chainstates);
    }

    /// The node's chainstates, once published.
    #[must_use]
    pub fn chainstates(&self) -> Option<ChainstatesPublication> {
        self.chainstates
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Reads the stored blocks with `reader` from now on: the follower gives it once the storage is
    /// open.
    pub fn set_reader(&self, reader: StoredBlockReader) {
        let mut slot = self.reader.write().unwrap_or_else(PoisonError::into_inner);
        *slot = Some(Arc::new(reader));
    }

    /// Reads the blocks of `history` too from now on, once they are validated.
    pub fn set_history(&self, history: ServedHistory) {
        let mut slot = self.history.write().unwrap_or_else(PoisonError::into_inner);
        *slot = history;
    }

    /// Gives the active blocks under the snapshot their counts of transactions, which their
    /// history knows once it is validated.
    pub fn learn_counts_of_the_history(&self) {
        self.write_snapshot(|snapshot| {
            self.count_with_the_history(&mut snapshot.active);
        });
    }

    /// Gives the blocks of `active` the counts their history knows, once it is validated.
    fn count_with_the_history(&self, active: &mut ActivePublication) {
        let history = self
            .history
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if history.validity() != HistoryValidity::Validated {
            return;
        }
        if let Some(counts) = Self::kept_counts_of(&history, active) {
            active.learn_transaction_counts(counts.counted_blocks());
        }
        if let Some(blocks) = history.blocks() {
            active.learn_transaction_counts(blocks.positions().counted_blocks());
        }
    }

    /// The counts kept of `history`, if they are those of `active`.
    fn kept_counts_of(
        history: &ServedHistory,
        active: &ActivePublication,
    ) -> Option<HistoryCounts> {
        let counts = match HistoryCounts::read(&history.counts_file()?) {
            Ok(counts) => counts?,
            Err(error) => {
                crate::log_warning!("the transactions of the old blocks are not counted: {error}");
                return None;
            }
        };
        let is_of_this_chain = active.hash_at(counts.last.height) == Some(counts.last.block_hash);
        is_of_this_chain.then_some(counts)
    }

    /// The blocks kept apart from the active ones, when `entry` may be one of them.
    fn history_blocks(&self, entry: &ChainEntry) -> Option<Arc<HistoryBlocks>> {
        if entry.place != ChainPlace::Active {
            return None;
        }
        let history = self.history.read().unwrap_or_else(PoisonError::into_inner);
        if history.validity() != HistoryValidity::Validated {
            return None;
        }
        history.blocks()
    }

    /// Whether the node has the block of `entry`: in its active blocks, in its history, or got back
    /// from a peer.
    #[must_use]
    pub fn holds_block(&self, entry: &ChainEntry) -> bool {
        let is_in_history = || {
            let blocks = self.history_blocks(entry)?;
            blocks.positions().position_at(entry.height)
        };
        entry.block_position.is_some()
            || is_in_history().is_some()
            || self.is_an_old_block_kept(entry)
    }

    fn is_an_old_block_kept(&self, entry: &ChainEntry) -> bool {
        self.old_blocks()
            .is_some_and(|old_blocks| old_blocks.contains(&entry.block_hash))
    }

    /// Whether the node has the undo data of the block of `entry`, in the same two places.
    #[must_use]
    pub fn holds_undo(&self, entry: &ChainEntry) -> bool {
        let is_in_history = || {
            let blocks = self.history_blocks(entry)?;
            blocks.positions().undo_position_at(entry.height)
        };
        entry.undo_position.is_some() || is_in_history().is_some()
    }

    fn block_reader(&self) -> Option<Arc<StoredBlockReader>> {
        self.reader
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The chain followed.
    #[must_use]
    pub fn chain(&self) -> ChainName {
        self.chain
    }

    /// Replaces the whole chain: the active blocks from the genesis block, their headers copied,
    /// and the entries off it. Waiters are woken if the tip moved.
    pub fn publish_all(&self, active: &[ChainEntry], off_chain: Vec<ChainEntry>) {
        self.publish_active(ActivePublication::of_entries(active), off_chain);
    }

    /// Replaces the whole chain: the active blocks of `active`, whose headers stay shared with the
    /// chain they come from, and the entries off it. The old blocks come with the counts of their
    /// history: published before them, they had no transactions for a moment.
    pub fn publish_active(&self, mut active: ActivePublication, off_chain: Vec<ChainEntry>) {
        active.trim();
        let mut off_chain_by_hash = HashMap::with_capacity(off_chain.len());
        for entry in off_chain {
            off_chain_by_hash.insert(entry.block_hash, entry);
        }
        let tip = active.tip_entry().as_ref().map(tip_reference_of);
        self.lock_branch_change().take();
        self.headers_reached.store(0, Ordering::Relaxed);
        self.write_snapshot(|snapshot| {
            // Under the lock: a history validated meanwhile would give its counts to the chain
            // replaced here.
            self.count_with_the_history(&mut active);
            snapshot.active = active;
            snapshot.off_chain = off_chain_by_hash;
        });
        self.announce_tip(tip);
    }

    /// The headers of a sync go up to `height`. They are published together at their end: on a long chain, each publication takes
    /// longer than a message of them.
    pub fn publish_headers_reached(&self, height: u32) {
        self.headers_reached.store(height, Ordering::Relaxed);
    }

    /// How far the headers go that a sync received and did not publish yet; zero without any.
    #[must_use]
    pub fn headers_reached(&self) -> u32 {
        self.headers_reached.load(Ordering::Relaxed)
    }

    /// The chains published from now on lack the branches that the node left before this start: the blocks up to the last header are downloaded first.
    pub fn publish_branches_to_come(&self) {
        self.are_branches_known.store(false, Ordering::Release);
    }

    /// The chain published now has these branches among its entries off the chain, and so have the next ones.
    pub fn publish_branches_known(&self) {
        self.are_branches_known.store(true, Ordering::Release);
    }

    /// Whether the entries off the chain are all there ([`PublishedChain::publish_branches_to_come`]).
    #[must_use]
    pub fn are_branches_known(&self) -> bool {
        self.are_branches_known.load(Ordering::Acquire)
    }

    /// The branches that the indexes stopped on before this start, told before [`PublishedChain::are_branches_known`].
    #[must_use]
    pub fn branches_left(&self) -> &BranchesLeft {
        &self.branches_left
    }

    /// Connects `entry` on the active tip; it leaves the off-chain entries. Waiters are woken: the
    /// first thing the node does once a block is connected.
    pub fn push_active(&self, entry: ChainEntry) {
        let connected = ActiveStep::Connected(entry);
        let mut branch_change = self.lock_branch_change();
        let steps = match branch_change.take() {
            None => vec![connected],
            Some(mut under_way) => {
                under_way.steps.push(connected);
                if entry.chain_work <= under_way.work_to_outdo {
                    *branch_change = Some(under_way);
                    return;
                }
                under_way.steps
            }
        };
        drop(branch_change);
        self.publish_steps(steps);
    }

    /// Extends the active chain by the blocks after its tip whose records are `records`, their
    /// headers those of `headers` at the same heights, recorded in `heights`.
    pub fn extend_active(
        &self,
        headers: &ChunkedHeaders,
        heights: &SharedBlockHeights,
        records: Vec<ActiveRecord>,
    ) {
        let mut new_tip = None;
        self.write_snapshot(|snapshot| {
            snapshot.extend_active(headers, heights, records);
            new_tip = snapshot.active.tip_entry().as_ref().map(tip_reference_of);
        });
        self.announce_tip(new_tip);
    }

    /// Disconnects the active tip, which becomes an off-chain entry of `status`.
    pub fn pop_active(&self, status: OffChainStatus) {
        let disconnected = ActiveStep::Disconnected(status);
        if let Some(under_way) = self.lock_branch_change().as_mut() {
            under_way.steps.push(disconnected);
            return;
        }
        self.publish_steps(vec![disconnected]);
    }

    /// The chain leaves a tip of work `work_left` for a better branch: it is published as it was until a block outdoes that tip,
    /// or until [`Self::end_branch_change`]. Each tip on the way is worse than the one left: whoever asked would be given a chain
    /// that no other node ever shows, and the miners a block that others follow already. A second branch taken before the end,
    /// because the first had a block refused, must outdo the same tip.
    pub fn start_branch_change(&self, work_left: ChainWork) {
        self.lock_branch_change().get_or_insert(BranchChange {
            work_to_outdo: work_left,
            steps: Vec::new(),
        });
    }

    /// Whether the chain is leaving its tip for another branch, that tip being shown meanwhile.
    #[must_use]
    pub fn is_changing_branch(&self) -> bool {
        self.lock_branch_change().is_some()
    }

    /// The chain goes no further: it is published as it is, whatever its work.
    pub fn end_branch_change(&self) {
        let under_way = self.lock_branch_change().take();
        if let Some(under_way) = under_way {
            self.publish_steps(under_way.steps);
        }
    }

    /// Readers see the active chain before all of `steps`, or after them; waiters are woken if the tip moved.
    fn publish_steps(&self, steps: Vec<ActiveStep>) {
        let mut new_tip = None;
        self.write_snapshot(|snapshot| {
            for step in steps {
                step.apply_to(snapshot);
            }
            new_tip = snapshot.active.tip_entry().as_ref().map(tip_reference_of);
        });
        self.announce_tip(new_tip);
    }

    fn lock_branch_change(&self) -> MutexGuard<'_, Option<BranchChange>> {
        // Only the node's loop changes it: a panic there stops the node.
        self.shared
            .branch_change
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Records whether a refused chain has far more work than the active one; the log says when it
    /// starts to.
    pub fn publish_refused_chain_ahead(&self, is_ahead: bool) {
        let was_ahead = self
            .is_refused_chain_ahead
            .swap(is_ahead, Ordering::Relaxed);
        if !is_ahead || was_ahead {
            return;
        }
        crate::log_warning!("{REFUSED_CHAIN_AHEAD}");
        self.tell_the_operator(REFUSED_CHAIN_WARNING);
    }

    /// Records whether a chain of more work is left aside under the snapshot; the log said it when it was.
    pub fn publish_better_branch_left_aside(&self, is_left_aside: bool) {
        let was_left_aside = self
            .is_better_branch_left_aside
            .swap(is_left_aside, Ordering::Relaxed);
        if is_left_aside && !was_left_aside {
            self.tell_the_operator(BRANCH_LEFT_ASIDE_WARNING);
        }
    }

    fn tell_the_operator(&self, warning: &str) {
        if let Some(command) = &self.at_each_warning {
            command.run_apart(Told::Warning(warning));
        }
    }

    /// Records the version bits of the rules in force that the node does not know. The log and the operator's command say it
    /// of each of them once.
    pub fn publish_unknown_rules(&self, version_bits: Vec<u8>) {
        let mut known = self.lock_unknown_rules();
        for version_bit in &version_bits {
            if known.contains(version_bit) {
                continue;
            }
            let sentence = unknown_rule_sentence(*version_bit);
            crate::log_warning!("{sentence}");
            self.tell_the_operator(&sentence);
        }
        *known = version_bits;
    }

    fn lock_unknown_rules(&self) -> MutexGuard<'_, Vec<u8>> {
        // The list is replaced whole: a thread that panicked leaves the one before.
        self.unknown_rules
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// What the operator must know of the chain, then of the clock, a sentence each.
    #[must_use]
    pub fn warnings(&self) -> Vec<String> {
        let mut warnings = Vec::new();
        for version_bit in self.lock_unknown_rules().iter() {
            warnings.push(unknown_rule_sentence(*version_bit));
        }
        if self.is_refused_chain_ahead.load(Ordering::Relaxed) {
            warnings.push(REFUSED_CHAIN_WARNING.to_owned());
        }
        if self.is_better_branch_left_aside.load(Ordering::Relaxed) {
            warnings.push(BRANCH_LEFT_ASIDE_WARNING.to_owned());
        }
        warnings.extend(self.peer_clocks.warning().map(str::to_owned));
        warnings
    }

    /// Adds `entry`, off the active chain, to those published.
    pub fn add_off_chain(&self, entry: ChainEntry) {
        self.write_snapshot(|snapshot| {
            snapshot.off_chain.insert(entry.block_hash, entry);
        });
    }

    /// Replaces the entries off the active chain.
    pub fn replace_off_chain(&self, off_chain: Vec<ChainEntry>) {
        let mut by_hash = HashMap::with_capacity(off_chain.len());
        for entry in off_chain {
            by_hash.insert(entry.block_hash, entry);
        }
        self.write_snapshot(|snapshot| snapshot.off_chain = by_hash);
    }

    /// Records what the node's files take on the disk.
    pub fn publish_disk_usage(&self, usage: DiskUsage) {
        self.write_snapshot(|snapshot| snapshot.disk_usage = usage);
    }

    /// Records what the block and undo files take, once a block is added to them; the size of the state stays the one of
    /// its last write.
    pub fn publish_blocks_usage(&self, blocks_and_undo_bytes: u64) {
        self.write_snapshot(|snapshot| {
            snapshot.disk_usage.blocks_and_undo_bytes = blocks_and_undo_bytes;
        });
    }

    /// The records of the block and undo files, in bytes (`size_on_disk`).
    #[must_use]
    pub fn size_on_disk_bytes(&self) -> u64 {
        self.read_snapshot(|snapshot| snapshot.disk_usage.blocks_and_undo_bytes)
    }

    /// The state file's size, in bytes (`gettxoutsetinfo`'s `disk_size`).
    #[must_use]
    pub fn state_size_on_disk_bytes(&self) -> u64 {
        self.read_snapshot(|snapshot| snapshot.disk_usage.state_bytes)
    }

    /// Records how the node prunes its block files; `None` when it keeps them all.
    pub fn publish_prune_mode(&self, prune_mode: Option<PruneMode>) {
        self.write_snapshot(|snapshot| snapshot.prune_mode = prune_mode);
    }

    /// How the node prunes, `None` when it keeps every block.
    #[must_use]
    pub fn prune_mode(&self) -> Option<PruneMode> {
        self.read_snapshot(|snapshot| snapshot.prune_mode)
    }

    /// The height of the last block of the active chain whose data or undo data is missing below
    /// the blocks held up to the tip: the genesis block, which has no undo data, is never counted.
    #[must_use]
    pub fn prune_height(&self) -> Option<u32> {
        self.read_snapshot(|snapshot| last_unheld_height(&snapshot.active))
    }

    /// The earliest active block whose time, or an earlier block's, reaches `time_seconds`.
    #[must_use]
    pub fn earliest_active_at_least(&self, time_seconds: i64) -> Option<ChainEntry> {
        self.read_snapshot(|snapshot| {
            let mut latest_time_so_far: i64 = 0;
            for index in 0..snapshot.active.block_count() {
                let header = snapshot.active.headers.get(index)?;
                latest_time_so_far = latest_time_so_far.max(i64::from(header.time));
                if latest_time_so_far >= time_seconds {
                    return snapshot.active.entry_at(u32::try_from(index).ok()?);
                }
            }
            None
        })
    }

    /// The latest time of the active blocks up to `height`: a miner's clock may be behind the one
    /// before it.
    #[must_use]
    pub fn latest_time_up_to(&self, height: u32) -> Option<i64> {
        self.read_snapshot(|snapshot| {
            let mut latest_time: Option<i64> = None;
            for index in 0..=usize::try_from(height).ok()? {
                let header = snapshot.active.headers.get(index)?;
                latest_time = latest_time.max(Some(i64::from(header.time)));
            }
            latest_time
        })
    }

    /// The transactions of the chain up to the active block at `height`.
    #[must_use]
    pub fn chain_transaction_count_at(
        &self,
        height: u32,
        pinned_base_count: impl Fn(&BlockHash) -> Option<u64>,
    ) -> u64 {
        self.read_snapshot(|snapshot| {
            let active = &snapshot.active;
            let mut sum: u64 = 0;
            for index in (0..=height).rev() {
                let Some(record) = active.record_at(index) else {
                    return count_through_folded(active, index, sum);
                };
                if record.transaction_count == 0 {
                    let pinned = active
                        .hash_at(index)
                        .and_then(|hash| pinned_base_count(&hash));
                    return pinned.map_or(0, |base_count| sum.saturating_add(base_count));
                }
                sum = sum.saturating_add(u64::from(record.transaction_count));
            }
            sum
        })
    }

    /// Whether the data of the block of `entry` was pruned: the node prunes, the data is not held,
    /// and it once was (its transaction count is known).
    #[must_use]
    pub fn is_block_pruned(&self, entry: &ChainEntry) -> bool {
        let is_prune_mode = self.prune_mode().is_some();
        is_prune_mode && !self.holds_block(entry) && entry.transaction_count > 0
    }

    /// Wakes every waiter for good: the node is shutting down.
    pub fn announce_shutdown(&self) {
        let mut notice = self.lock_notice();
        notice.is_shutting_down = true;
        drop(notice);
        self.shared.tip_changed.notify_all();
    }

    /// Whether the node is shutting down: whoever works long on the chain stops there.
    #[must_use]
    pub fn is_shutting_down(&self) -> bool {
        self.lock_notice().is_shutting_down
    }

    /// The active tip, once published.
    #[must_use]
    pub fn tip(&self) -> Option<ChainEntry> {
        self.read_snapshot(|snapshot| snapshot.active.tip_entry())
    }

    /// The active block at `height`.
    #[must_use]
    pub fn active_at(&self, height: u32) -> Option<ChainEntry> {
        self.read_snapshot(|snapshot| snapshot.active.entry_at(height))
    }

    /// The block or header `block_hash`, on the active chain or off it.
    #[must_use]
    pub fn entry_of(&self, block_hash: &BlockHash) -> Option<ChainEntry> {
        self.read_snapshot(|snapshot| {
            if let Some(height) = snapshot.active.height_of(block_hash) {
                return snapshot.active.entry_with_hash(height, *block_hash);
            }
            snapshot.off_chain.get(block_hash).copied()
        })
    }

    /// The height of each of `block_hashes` that is active, in one state of the chain: it does not move between two of them.
    /// The headers of that state are held, and the chain is free meanwhile.
    #[must_use]
    pub fn active_heights_of(&self, block_hashes: &[BlockHash]) -> Vec<Option<u32>> {
        let (headers, heights) = self.read_snapshot(|snapshot| {
            let mut headers = snapshot.active.headers.clone();
            headers.truncate(snapshot.active.block_count());
            (headers, snapshot.active.heights.clone())
        });
        block_hashes
            .iter()
            .map(|block_hash| {
                heights.height_of(block_hash, |height| {
                    linked_headers::is_block_at(&headers, height, block_hash)
                })
            })
            .collect()
    }

    /// The headers of the active chain, from the genesis block, in chunks shared with it: what the
    /// background chainstate's header chain takes the same chunks of.
    #[must_use]
    pub fn active_headers(&self) -> ChunkedHeaders {
        self.read_snapshot(|snapshot| snapshot.active.headers.clone())
    }

    /// Every entry off the active chain.
    #[must_use]
    pub fn off_chain_entries(&self) -> Vec<ChainEntry> {
        self.read_snapshot(|snapshot| snapshot.off_chain.values().copied().collect())
    }

    /// The active block after `entry`, if `entry` is active and not the tip.
    #[must_use]
    pub fn next_active(&self, entry: &ChainEntry) -> Option<ChainEntry> {
        if entry.place != ChainPlace::Active {
            return None;
        }
        self.active_at(entry.height.checked_add(1)?)
    }

    /// The median of the times of `entry` and up to ten of its ancestors, walking off-chain entries
    /// back to the active chain, whose times are read from its headers by height.
    #[must_use]
    pub fn median_time_past(&self, entry: &ChainEntry) -> u32 {
        let mut times = Vec::with_capacity(MEDIAN_TIME_SPAN_BLOCKS);
        let mut current = Some(*entry);
        while let Some(block) = current {
            if block.place == ChainPlace::Active {
                self.push_active_times(block.height, &mut times);
                break;
            }
            times.push(block.header.time);
            if times.len() == MEDIAN_TIME_SPAN_BLOCKS || block.height == 0 {
                break;
            }
            current = self.entry_of(&block.header.previous_block_hash);
        }
        times.sort_unstable();
        times
            .get(times.len() / 2)
            .copied()
            .unwrap_or(entry.header.time)
    }

    /// Adds to `times` the times of the active headers from `height` down, until the span of the
    /// median time past is full or the genesis block is read.
    fn push_active_times(&self, height: u32, times: &mut Vec<u32>) {
        self.read_snapshot(|snapshot| {
            for ancestor_height in (0..=height).rev() {
                if times.len() == MEDIAN_TIME_SPAN_BLOCKS {
                    break;
                }
                let index = usize::try_from(ancestor_height).unwrap_or(usize::MAX);
                let Some(header) = snapshot.active.headers.get(index) else {
                    break;
                };
                times.push(header.time);
            }
        });
    }

    /// The ancestor of `entry` at `height`, walking off-chain entries back to the active chain.
    #[must_use]
    pub fn ancestor_at(&self, entry: &ChainEntry, height: u32) -> Option<ChainEntry> {
        let mut current = *entry;
        while current.height > height {
            if current.place == ChainPlace::Active {
                return self.active_at(height);
            }
            current = self.entry_of(&current.header.previous_block_hash)?;
        }
        (current.height == height).then_some(current)
    }

    /// Why a block with no position is not read: nothing is stored, or not this one.
    fn failure_without_a_position(&self) -> ReadFailure {
        if self.block_reader().is_none() {
            return ReadFailure::NoStorage;
        }
        ReadFailure::NotHeld
    }

    /// The stored bytes of the block of `entry`.
    ///
    /// # Errors
    ///
    /// [`ReadFailure`].
    pub fn read_block(&self, entry: &ChainEntry) -> Result<Vec<u8>, ReadFailure> {
        let in_the_files = |error: StorageError| ReadFailure::told_by(&error);
        if let Some(position) = entry.block_position {
            let reader = self.block_reader().ok_or(ReadFailure::NoStorage)?;
            let read = reader.read_block(position, &entry.block_hash);
            return read.map_err(in_the_files);
        }
        if let Some(blocks) = self.history_blocks(entry)
            && let Some(position) = blocks.positions().position_at(entry.height)
        {
            let read = blocks.reader().read_block(position, &entry.block_hash);
            return read.map_err(in_the_files);
        }
        let old_blocks = self.old_blocks();
        old_blocks
            .and_then(|old_blocks| old_blocks.read(&entry.block_hash))
            .ok_or_else(|| self.failure_without_a_position())
    }

    /// The undo data of the block of `entry`, checked against its checksum.
    ///
    /// # Errors
    ///
    /// [`ReadFailure`].
    pub fn read_undo(&self, entry: &ChainEntry) -> Result<BlockUndo, ReadFailure> {
        let previous_block_hash = &entry.header.previous_block_hash;
        let read = if let Some(position) = entry.undo_position {
            let reader = self.block_reader().ok_or(ReadFailure::NoStorage)?;
            reader.read_undo(position, previous_block_hash)
        } else {
            let blocks = self
                .history_blocks(entry)
                .ok_or_else(|| self.failure_without_a_position())?;
            let position = blocks.positions().undo_position_at(entry.height);
            let position = position.ok_or(ReadFailure::NotHeld)?;
            blocks.reader().read_undo(position, previous_block_hash)
        };
        read.map_err(|error| ReadFailure::told_by(&error))
    }

    /// Waits until the tip differs from `current_tip`, at most `timeout` when given
    /// (`Mining::waitTipChanged`); the tip then, or at the deadline.
    #[must_use]
    pub fn wait_tip_changed(
        &self,
        current_tip: &BlockHash,
        timeout: Option<Duration>,
    ) -> Option<TipReference> {
        let deadline = timeout.map(|wait| Instant::now() + wait);
        let waited = self.wait_for_tip_unless(Some(current_tip), deadline, &|| false);
        match waited.ended_by {
            TipWaitEnd::Moved | TipWaitEnd::DeadlinePassed => waited.tip,
            TipWaitEnd::ShuttingDown | TipWaitEnd::Stopped => None,
        }
    }

    /// Waits until a tip other than `current_tip` is published (any tip when `None`), until
    /// `deadline`, until the chain shuts down, or until `should_stop` holds.
    #[must_use]
    pub fn wait_for_tip_unless(
        &self,
        current_tip: Option<&BlockHash>,
        deadline: Option<Instant>,
        should_stop: &dyn Fn() -> bool,
    ) -> TipWait {
        let mut notice = self.lock_notice();
        loop {
            let has_moved = match (notice.tip, current_tip) {
                (Some(tip), Some(current)) => tip.block_hash != *current,
                (Some(_), None) => true,
                (None, _) => false,
            };
            let ended_by = if has_moved {
                Some(TipWaitEnd::Moved)
            } else if notice.is_shutting_down {
                Some(TipWaitEnd::ShuttingDown)
            } else if should_stop() {
                Some(TipWaitEnd::Stopped)
            } else {
                None
            };
            if let Some(ended_by) = ended_by {
                return TipWait {
                    tip: notice.tip,
                    ended_by,
                };
            }
            notice = match deadline {
                None => self
                    .shared
                    .tip_changed
                    .wait(notice)
                    .unwrap_or_else(PoisonError::into_inner),
                Some(deadline) => {
                    let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                        return TipWait {
                            tip: notice.tip,
                            ended_by: TipWaitEnd::DeadlinePassed,
                        };
                    };
                    let (next, _timed_out) = self
                        .shared
                        .tip_changed
                        .wait_timeout(notice, remaining)
                        .unwrap_or_else(PoisonError::into_inner);
                    next
                }
            };
        }
    }

    /// Waits until the block to mine on is another than `known`, or until `known` itself is checked, at most until
    /// `deadline`: the block to mine on then. `None` before the first tip, or when the chain shuts down.
    #[must_use]
    pub fn wait_for_mining_tip(
        &self,
        known: Option<KnownMiningTip>,
        deadline: Option<Instant>,
        work_ahead: WorkAheadUse,
    ) -> Option<MiningTip> {
        let mut notice = self.lock_notice();
        loop {
            let now = Instant::now();
            let mining_tip = notice.mining_tip(now, work_ahead)?;
            let has_news = known != Some(mining_tip.as_known());
            let is_over = deadline.is_some_and(|deadline| deadline <= now);
            if notice.is_shutting_down {
                return None;
            }
            if has_news || is_over {
                return Some(mining_tip);
            }
            let given_until = match mining_tip {
                MiningTip::Checked(_) => None,
                MiningTip::BeingChecked(being_checked) => Some(being_checked.given_until),
            };
            let next_look = [deadline, given_until].into_iter().flatten().min();
            notice = match next_look {
                None => self
                    .shared
                    .tip_changed
                    .wait(notice)
                    .unwrap_or_else(PoisonError::into_inner),
                Some(next_look) => {
                    let remaining = next_look.saturating_duration_since(now);
                    let (next, _timed_out) = self
                        .shared
                        .tip_changed
                        .wait_timeout(notice, remaining)
                        .unwrap_or_else(PoisonError::into_inner);
                    next
                }
            };
        }
    }

    /// Whether the miners were given `block_hash` to work on while it is checked.
    #[must_use]
    pub fn is_being_checked(&self, block_hash: &BlockHash) -> bool {
        let being_checked = self.lock_notice().being_checked;
        being_checked.is_some_and(|being_checked| being_checked.block.block_hash == *block_hash)
    }

    /// Gives the miners `being_checked` to work on, or, with `None`, the last block checked again.
    pub fn publish_block_being_checked(&self, being_checked: Option<BlockBeingChecked>) {
        let mut notice = self.lock_notice();
        let has_changed = notice.being_checked != being_checked;
        notice.being_checked = being_checked;
        drop(notice);
        if has_changed {
            self.shared.tip_changed.notify_all();
        }
    }

    /// Gives the miners `found` to work on, a block found here on `parent` and just told to the peers: until another block is
    /// the tip, or the follower refuses it ([`Self::leave_block_found_here`]).
    pub fn publish_block_found_here(&self, parent: BlockHash, found: BlockBeingChecked) {
        self.lock_notice().found_here = Some((parent, found));
        self.shared.tip_changed.notify_all();
    }

    /// The follower refused `block_hash`: the miners leave it at once if it was found here.
    pub fn leave_block_found_here(&self, block_hash: &BlockHash) {
        let mut notice = self.lock_notice();
        let is_this_one = |(_parent, found): &(BlockHash, BlockBeingChecked)| {
            found.block.block_hash == *block_hash
        };
        if notice.found_here.as_ref().is_some_and(is_this_one) {
            notice.found_here = None;
            drop(notice);
            self.shared.tip_changed.notify_all();
        }
    }

    /// Wakes every waiter of [`PublishedChain::wait_for_tip_unless`], so that each reads its stop
    /// condition again.
    pub fn wake_tip_waiters(&self) {
        let _notice = self.lock_notice();
        self.shared.tip_changed.notify_all();
    }

    fn announce_tip(&self, tip: Option<TipReference>) {
        let mut notice = self.lock_notice();
        let has_moved = notice.tip != tip;
        notice.tip = tip;
        drop(notice);
        if has_moved {
            self.shared.tip_changed.notify_all();
        }
    }

    fn lock_notice(&self) -> MutexGuard<'_, TipNotice> {
        // A waiter that panicked leaves the notice whole: it only reads it.
        self.shared
            .tip_notice
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn write_snapshot(&self, change: impl FnOnce(&mut Snapshot)) {
        // A reader that panicked leaves the snapshot whole: readers never change it.
        let mut snapshot = self
            .shared
            .snapshot
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        change(&mut snapshot);
    }

    /// The index the heights of its active blocks are read in, shared with the chain they were
    /// published from.
    #[must_use]
    pub fn block_heights(&self) -> SharedBlockHeights {
        self.read_snapshot(|snapshot| snapshot.active.heights.clone())
    }

    /// Forgets the data and undo data of the active blocks stored in `pruned_files`: the sync
    /// pruned them, and an interface asking for one is told it was pruned.
    pub fn forget_blocks_in_files(&self, pruned_files: &[u32]) {
        if pruned_files.is_empty() {
            return;
        }
        self.write_snapshot(|snapshot| snapshot.active.forget_blocks_in_files(pruned_files));
    }

    /// Folds the records of the pruned blocks at the bottom of the active chain into their count
    /// ([`FoldedBlocks`]); how many it folded.
    #[must_use = "the count tells whether anything was folded"]
    pub fn fold_pruned_records(&self) -> usize {
        let mut folded_count = 0;
        self.write_snapshot(|snapshot| folded_count = snapshot.active.fold_pruned_records());
        folded_count
    }

    /// The blocks folded at the bottom of the active chain.
    #[must_use]
    pub fn folded_blocks(&self) -> FoldedBlocks {
        self.read_snapshot(|snapshot| snapshot.active.folded)
    }

    /// The bytes the published chain holds, for the memory probe
    /// ([`crate::memory_owners::MemoryOwner::PublishedChain`]).
    #[must_use]
    pub fn heap_bytes(&self) -> usize {
        self.read_snapshot(Snapshot::heap_bytes)
    }

    fn read_snapshot<Answer>(&self, read: impl FnOnce(&Snapshot) -> Answer) -> Answer {
        let snapshot = self
            .shared
            .snapshot
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        read(&snapshot)
    }
}

/// The first height looked at: nothing undoes the genesis block.
const FIRST_BLOCK_AFTER_GENESIS_HEIGHT: u32 = 1;

/// Whether both the block and its undo data are held.
fn has_data_and_undo(record: &ActiveRecord) -> bool {
    record.block_position.is_some() && record.undo_position.is_some()
}

/// The highest block of `active` from height 1 to its tip whose data or undo data is not held.
fn last_unheld_height(active: &ActivePublication) -> Option<u32> {
    let block_count = u32::try_from(active.recorded_block_count()).ok()?;
    let tip_height = block_count.checked_sub(1)?;
    for height in (FIRST_BLOCK_AFTER_GENESIS_HEIGHT..=tip_height).rev() {
        let is_held = active.record_at(height).is_some_and(has_data_and_undo);
        if !is_held {
            return Some(height);
        }
    }
    None
}

/// The chain count of a sum `sum_above` of the blocks above `index`, where `index` has no record:
/// the folded blocks' count when `index` is the last of them.
fn count_through_folded(active: &ActivePublication, index: u32, sum_above: u64) -> u64 {
    let last_folded_height = active.folded.block_count.checked_sub(1);
    if last_folded_height != Some(index) {
        return 0;
    }
    sum_above.saturating_add(active.folded.chain_transaction_count)
}

fn tip_reference_of(entry: &ChainEntry) -> TipReference {
    TipReference {
        block_hash: entry.block_hash,
        height: entry.height,
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_p2p::chunked_headers::HEADER_CHUNK_LEN;
    use bitcoin2050_primitives::{Hash256, MerkleRoot};

    use super::*;

    fn header_after(previous: BlockHash, time: u32) -> BlockHeader {
        BlockHeader {
            version: 4,
            previous_block_hash: previous,
            merkle_root: MerkleRoot::from_hash(Hash256::ZERO),
            time,
            bits: 0x207f_ffff,
            nonce: time,
        }
    }

    fn entry_of(header: BlockHeader, height: u32, place: ChainPlace) -> ChainEntry {
        ChainEntry {
            block_hash: header.block_hash(),
            header,
            height,
            chain_work: ChainWork::from_u128(u128::from(height) + 1),
            transaction_count: 1,
            block_position: None,
            undo_position: None,
            place,
        }
    }

    /// An active chain of `count` blocks, times 100, 200, …
    fn active_chain(count: u32) -> Vec<ChainEntry> {
        let mut entries = Vec::new();
        let mut previous = BlockHash::from_hash(Hash256::ZERO);
        for height in 0..count {
            let header = header_after(previous, (height + 1) * 100);
            previous = header.block_hash();
            entries.push(entry_of(header, height, ChainPlace::Active));
        }
        entries
    }

    /// The blocks are looked for all at once, those off the active chain or unknown having no height there.
    #[test]
    fn passing_the_heights_of_many_blocks_are_those_of_the_active_chain() {
        let mut entries = active_chain(8);
        let stale = entries.pop().unwrap();
        let chain = PublishedChain::new(ChainName::Regtest, None);
        chain.publish_all(
            &entries,
            vec![ChainEntry {
                place: ChainPlace::OffChain(OffChainStatus::HeadersOnly),
                ..stale
            }],
        );
        let unknown = BlockHash::from_hash(Hash256::from_bytes([0x5a; 32]));
        let asked = [
            entries[6].block_hash,
            stale.block_hash,
            entries[0].block_hash,
            unknown,
            entries[6].block_hash,
        ];

        let heights = chain.active_heights_of(&asked);

        assert_eq!(heights, [Some(6), None, Some(0), None, Some(6)]);
    }

    /// The first block of a testnet4 of one's own, found now: far less work than the public chain.
    fn block_of_a_private_chain() -> ChainEntry {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap();
        let time = u32::try_from(now.as_secs()).unwrap();
        let header = header_after(BlockHash::from_hash(Hash256::ZERO), time);
        entry_of(header, 1, ChainPlace::Active)
    }

    /// The operator of a private chain says that a little work is enough; the commands, the wallet
    /// and the miners then see the node at its tip.
    #[test]
    fn passing_a_chain_trusted_from_less_work_is_at_its_tip() {
        let public = PublishedChain::new(ChainName::Testnet4, None);
        let private = public.clone().trusted_from(ChainWork::ZERO);
        let tip = block_of_a_private_chain();

        assert!(public.is_catching_up(&tip));
        assert!(!private.is_catching_up(&tip));
    }

    /// The node says that it goes back before it does, and its wallets look at its last block all the time: until it has gone back, they see
    /// the end of the chain that it leaves. A better chain refused, it comes back there, and is at its tip.
    #[test]
    fn breaking_a_look_while_the_node_goes_back_does_not_end_its_download() {
        let private = PublishedChain::new(ChainName::Testnet4, None).trusted_from(ChainWork::ZERO);
        let left = block_of_a_private_chain();
        assert!(!private.is_catching_up(&left));

        private.catch_up_again(left.chain_work);
        assert!(private.is_catching_up(&left));

        private.note_gone_back();
        let mut under_it = left;
        under_it.chain_work = ChainWork::ZERO;
        assert!(private.is_catching_up(&under_it));
        assert!(!private.is_catching_up(&left));
    }

    /// Less work asked does not make a tip a day old a recent one.
    #[test]
    fn neutral_a_day_old_tip_is_catching_up_whatever_the_work_asked() {
        let private = PublishedChain::new(ChainName::Testnet4, None).trusted_from(ChainWork::ZERO);
        let mut tip = block_of_a_private_chain();
        tip.header.time -= 2 * 24 * 60 * 60;

        assert!(private.is_catching_up(&tip));
    }

    #[test]
    fn passing_the_operator_says_how_old_a_recent_tip_may_be() {
        const THREE_DAYS: Duration = Duration::from_hours(3 * 24);
        let patient = PublishedChain::new(ChainName::Testnet4, None)
            .trusted_from(ChainWork::ZERO)
            .recent_within(THREE_DAYS);
        let mut tip = block_of_a_private_chain();
        tip.header.time -= 2 * 24 * 60 * 60;

        assert!(!patient.is_catching_up(&tip));
    }

    /// A chain may stay days without a block: the node that had its last one has not fallen behind.
    #[test]
    fn inverse_a_node_that_has_caught_up_is_not_said_to_catch_up_again() {
        let private = PublishedChain::new(ChainName::Testnet4, None).trusted_from(ChainWork::ZERO);
        let mut tip = block_of_a_private_chain();
        assert!(!private.is_catching_up(&tip));

        tip.header.time -= 2 * 24 * 60 * 60;

        assert!(!private.is_catching_up(&tip));
    }

    /// A block changes no file of the state, which is written once an hour or so.
    #[test]
    fn neutral_a_block_more_on_the_disk_leaves_the_size_of_the_state() {
        let chain = PublishedChain::new(ChainName::Regtest, None);
        chain.publish_disk_usage(DiskUsage {
            blocks_and_undo_bytes: 1_000,
            state_bytes: 70,
        });

        chain.publish_blocks_usage(1_300);

        assert_eq!(chain.size_on_disk_bytes(), 1_300);
        assert_eq!(chain.state_size_on_disk_bytes(), 70);
    }

    #[test]
    fn passing_published_blocks_are_found_by_height_and_hash() {
        let chain = PublishedChain::new(ChainName::Regtest, None);
        let active = active_chain(5);
        chain.publish_all(&active, Vec::new());
        assert_eq!(chain.tip(), active.last().copied());
        assert_eq!(chain.active_at(2), active.get(2).copied());
        let third = active.get(3).unwrap();
        assert_eq!(chain.entry_of(&third.block_hash), Some(*third));
        assert_eq!(
            chain.next_active(active.get(1).unwrap()),
            active.get(2).copied()
        );
    }

    #[test]
    fn breaking_a_block_without_storage_cannot_be_read() {
        let chain = PublishedChain::new(ChainName::Regtest, None);
        let active = active_chain(1);
        chain.publish_all(&active, Vec::new());
        assert_eq!(
            chain.read_block(active.first().unwrap()),
            Err(ReadFailure::NoStorage)
        );
    }

    #[test]
    fn neutral_a_wait_on_another_tip_returns_at_once() {
        let chain = PublishedChain::new(ChainName::Regtest, None);
        chain.publish_all(&active_chain(2), Vec::new());
        let other = BlockHash::from_hash(Hash256::ZERO);
        let tip = chain.wait_tip_changed(&other, Some(Duration::from_secs(60)));
        assert_eq!(tip.map(|reference| reference.height), Some(1));
    }

    /// A shutdown gives no tip, so that whoever waits in a loop knows to stop.
    #[test]
    fn breaking_a_wait_that_a_shutdown_ends_gives_no_tip() {
        let chain = PublishedChain::new(ChainName::Regtest, None);
        chain.publish_all(&active_chain(2), Vec::new());
        let tip_hash = chain.tip().unwrap().block_hash;

        chain.announce_shutdown();

        assert_eq!(chain.wait_tip_changed(&tip_hash, None), None);
    }

    #[test]
    fn inverse_pop_then_push_restores_the_tip_and_wakes_a_waiter() {
        let chain = PublishedChain::new(ChainName::Regtest, None);
        let active = active_chain(3);
        chain.publish_all(&active, Vec::new());
        let tip = *active.last().unwrap();
        chain.pop_active(OffChainStatus::ValidFork);
        assert_eq!(
            chain.entry_of(&tip.block_hash).map(|entry| entry.place),
            Some(ChainPlace::OffChain(OffChainStatus::ValidFork))
        );
        let waiter_chain = chain.clone();
        let old_tip = chain.tip().unwrap().block_hash;
        let waiter = std::thread::spawn(move || waiter_chain.wait_tip_changed(&old_tip, None));
        chain.push_active(tip);
        let woken = waiter.join().unwrap();
        assert_eq!(
            woken.map(|reference| reference.block_hash),
            Some(tip.block_hash)
        );
        assert_eq!(chain.tip(), Some(tip));
    }

    /// A chain of five blocks, and a branch from its third block that outdoes it with its third.
    fn chain_and_better_branch() -> (PublishedChain, ChainEntry, Vec<ChainEntry>) {
        let chain = PublishedChain::new(ChainName::Regtest, None);
        let active = active_chain(5);
        chain.publish_all(&active, Vec::new());
        let mut branch = Vec::new();
        let mut previous = active[2].block_hash;
        for height in 3..6 {
            let header = header_after(previous, 9_000 + height);
            previous = header.block_hash();
            branch.push(entry_of(header, height, ChainPlace::Active));
        }
        (chain, active[4], branch)
    }

    /// The tip that whoever waits is told of now, and the one that whoever asks is given: the same.
    fn told_tip(chain: &PublishedChain) -> BlockHash {
        let nothing_known = BlockHash::from_hash(Hash256::ZERO);
        let told = chain.wait_tip_changed(&nothing_known, Some(Duration::ZERO));
        let asked = chain.tip().unwrap().block_hash;
        assert_eq!(told.unwrap().block_hash, asked);
        asked
    }

    /// Neither the fork, nor the blocks of the branch that are no better than the tip left.
    #[test]
    fn passing_a_change_of_branch_is_published_once_by_its_last_tip() {
        let (chain, left, branch) = chain_and_better_branch();
        let mut told = Vec::new();

        chain.start_branch_change(left.chain_work);
        for _ in 0..2 {
            chain.pop_active(OffChainStatus::ValidFork);
            told.push(told_tip(&chain));
        }
        for entry in &branch {
            chain.push_active(*entry);
            told.push(told_tip(&chain));
        }

        let (left, better) = (left.block_hash, branch[2].block_hash);
        assert_eq!(told, [left, left, left, left, better]);
        let place_of_the_one_left = chain.entry_of(&left).map(|entry| entry.place);
        let left_behind = ChainPlace::OffChain(OffChainStatus::ValidFork);
        assert_eq!(place_of_the_one_left, Some(left_behind));
        assert_eq!(chain.active_at(4), Some(branch[1]));
    }

    /// A miner would find there a block that comes too late whatever happens.
    #[test]
    fn breaking_the_miners_are_never_given_the_fork() {
        let (chain, left, _branch) = chain_and_better_branch();
        let mining_tip = || {
            let now = Some(Instant::now());
            chain.wait_for_mining_tip(None, now, WorkAheadUse::Allowed)
        };
        let before = mining_tip();

        chain.start_branch_change(left.chain_work);
        chain.pop_active(OffChainStatus::ValidFork);

        assert_eq!(mining_tip(), before);
        assert_eq!(before, Some(MiningTip::Checked(tip_reference_of(&left))));
    }

    /// An operator who takes the last block back leaves no better one: that is told at once.
    #[test]
    fn neutral_a_block_taken_back_for_no_other_is_told() {
        let (chain, left, _branch) = chain_and_better_branch();

        chain.pop_active(OffChainStatus::ValidFork);

        assert_eq!(told_tip(&chain), left.header.previous_block_hash);
    }

    /// The branch had a block refused: the chain comes back to the tip it left, block after block, and nobody has to know.
    #[test]
    fn inverse_a_branch_given_up_leaves_the_chain_as_it_was() {
        let (chain, left, branch) = chain_and_better_branch();
        let before_the_last = chain.active_at(3).unwrap();
        let fork = chain.active_at(2).unwrap();
        chain.start_branch_change(left.chain_work);
        chain.pop_active(OffChainStatus::ValidFork);
        chain.pop_active(OffChainStatus::ValidFork);
        chain.push_active(branch[0]);

        chain.start_branch_change(fork.chain_work);
        chain.pop_active(OffChainStatus::Invalid);
        chain.push_active(before_the_last);
        let on_the_way_back = told_tip(&chain);
        chain.push_active(left);
        chain.end_branch_change();

        assert_eq!(on_the_way_back, left.block_hash);
        assert_eq!(told_tip(&chain), left.block_hash);
        assert_eq!(chain.active_at(3), Some(before_the_last));
    }

    /// Whatever stopped it on the way, the end of the change tells where the chain is, and the next block is told as ever.
    #[test]
    fn derived_the_end_of_the_change_tells_of_the_tip_there_is() {
        let (chain, left, branch) = chain_and_better_branch();
        chain.start_branch_change(left.chain_work);
        chain.pop_active(OffChainStatus::ValidFork);
        chain.pop_active(OffChainStatus::ValidFork);

        chain.end_branch_change();
        let at_the_end = told_tip(&chain);
        chain.push_active(branch[0]);

        assert_eq!(at_the_end, branch[0].header.previous_block_hash);
        assert_eq!(told_tip(&chain), branch[0].block_hash);
    }

    #[test]
    fn derived_median_time_past_takes_eleven_blocks() {
        let chain = PublishedChain::new(ChainName::Regtest, None);
        let active = active_chain(15);
        chain.publish_all(&active, Vec::new());
        // The eleven blocks ending at height 14 are heights 4 to 14, times 500 to 1500: their
        // median is the sixth, 1000.
        let tip = active.last().unwrap();
        assert_eq!(chain.median_time_past(tip), 1_000);
        let genesis = active.first().unwrap();
        assert_eq!(chain.median_time_past(genesis), 100);
        assert_eq!(chain.ancestor_at(tip, 4), active.get(4).copied());
    }

    /// An active chain of `count` blocks whose data and undo data are held from `first_held_height`
    /// on.
    fn chain_held_from(count: u32, first_held_height: u32) -> Vec<ChainEntry> {
        let mut entries = active_chain(count);
        for entry in &mut entries {
            let is_held = entry.height >= first_held_height || entry.height == 0;
            if !is_held {
                continue;
            }
            let position = BlockPosition {
                file_number: 0,
                data_offset_bytes: entry.height,
            };
            entry.block_position = Some(position);
            if entry.height > 0 {
                entry.undo_position = Some(UndoPosition {
                    file_number: 0,
                    data_offset_bytes: u64::from(entry.height),
                });
            }
        }
        entries
    }

    fn pruned_chain(entries: &[ChainEntry]) -> PublishedChain {
        let chain = PublishedChain::new(ChainName::Regtest, None);
        chain.publish_prune_mode(Some(PruneMode::Manual));
        chain.publish_all(entries, Vec::new());
        chain
    }

    /// An index far ahead takes nothing from a wallet that has read less.
    #[test]
    fn derived_the_pruning_waits_for_the_one_furthest_behind() {
        let chain = PublishedChain::new(ChainName::Regtest, None);
        chain.publish_prune_lock(PruneLockHolder::FilterIndex, Some(900));
        chain.publish_prune_lock(PruneLockHolder::Wallets, Some(100));
        assert_eq!(chain.prune_lock(), Some(100));
        chain.publish_prune_lock(PruneLockHolder::Wallets, None);
        assert_eq!(chain.prune_lock(), Some(900));
        chain.publish_prune_lock(PruneLockHolder::FilterIndex, None);
        assert_eq!(chain.prune_lock(), None);
    }

    /// A wallet reads nothing under a snapshot: it would have a node that prunes keep that whole history.
    #[test]
    fn derived_the_indexes_alone_keep_the_blocks_of_a_history() {
        let chain = PublishedChain::new(ChainName::Regtest, None);
        chain.blocks_wanted().want_every_block();
        chain.publish_prune_lock(PruneLockHolder::Wallets, Some(100));
        let history = chain.history_chain();
        assert_eq!(history.prune_lock(), None);
        assert!(!history.blocks_wanted().is_time_reached());

        chain.start_to_read_for(PruneLockHolder::FilterIndex);

        assert_eq!(history.prune_lock(), Some(GENESIS_HEIGHT));
        assert_eq!(history.lock_of_those_waited_for(), Some(GENESIS_HEIGHT));
        assert_eq!(chain.lock_of_those_waited_for(), Some(100));
        assert!(history.blocks_wanted().is_time_reached());
    }

    /// Two threads look at what the wallets have read: the one that looked first may end last.
    #[test]
    fn breaking_an_older_look_never_takes_the_place_of_a_newer_one() {
        let chain = PublishedChain::new(ChainName::Regtest, None);
        let (tell, looked) = std::sync::mpsc::channel();
        let slow_look = || {
            tell.send(()).unwrap();
            std::thread::sleep(Duration::from_millis(100));
            Some(5)
        };
        std::thread::scope(|scope| {
            scope.spawn(|| chain.publish_prune_lock_of_now(PruneLockHolder::Wallets, slow_look));
            looked.recv().unwrap();
            chain.publish_prune_lock(PruneLockHolder::Wallets, None);
        });
        assert_eq!(chain.prune_lock(), None);
    }

    /// The block below the first one held up to the tip.
    #[test]
    fn passing_the_prune_height_is_the_last_block_without_its_data() {
        let chain = pruned_chain(&chain_held_from(20, 6));
        assert_eq!(chain.prune_height(), Some(5));
        let pruned = chain.active_at(3).unwrap();
        assert!(chain.is_block_pruned(&pruned));
    }

    /// A tip without its data means everything is pruned.
    #[test]
    fn breaking_a_tip_without_its_data_is_the_prune_height() {
        let mut entries = chain_held_from(10, 1);
        let tip = entries.last_mut().unwrap();
        tip.block_position = None;
        tip.undo_position = None;
        let chain = pruned_chain(&entries);
        assert_eq!(chain.prune_height(), Some(9));
    }

    /// Every block held from height 1: nothing pruned, the genesis block's missing undo data
    /// notwithstanding; and without pruning no block counts as pruned.
    #[test]
    fn neutral_a_chain_held_whole_has_no_prune_height() {
        let chain = pruned_chain(&chain_held_from(10, 1));
        assert_eq!(chain.prune_height(), None);
        let unpruned = PublishedChain::new(ChainName::Regtest, None);
        let entries = chain_held_from(10, 4);
        let missing = *entries.get(2).unwrap();
        unpruned.publish_all(&entries, Vec::new());
        assert!(!unpruned.is_block_pruned(&missing));
        assert_eq!(unpruned.prune_mode(), None);
    }

    /// A block never downloaded (no transaction count, as under a snapshot) is not pruned
    #[test]
    fn inverse_a_block_never_downloaded_is_not_pruned() {
        let mut entries = chain_held_from(10, 5);
        entries.get_mut(2).unwrap().transaction_count = 0;
        let chain = pruned_chain(&entries);
        assert!(!chain.is_block_pruned(&chain.active_at(2).unwrap()));
        assert!(chain.is_block_pruned(&chain.active_at(3).unwrap()));
    }

    /// The latest time so far is read, not each block's own.
    #[test]
    fn derived_the_earliest_block_at_a_time_reads_the_running_maximum() {
        let mut entries = active_chain(5);
        entries.get_mut(1).unwrap().header.time = 450;
        let chain = PublishedChain::new(ChainName::Regtest, None);
        chain.publish_all(&entries, Vec::new());
        assert_eq!(chain.earliest_active_at_least(300).unwrap().height, 1);
        assert_eq!(chain.earliest_active_at_least(460).unwrap().height, 4);
        assert_eq!(chain.earliest_active_at_least(10_000), None);
    }

    /// The publication of `entries` with their headers in chunks of a header chain that holds
    /// `extra_headers` more beyond the tip.
    fn shared_publication(
        entries: &[ChainEntry],
        extra_headers: u32,
    ) -> (ChunkedHeaders, ActivePublication) {
        let mut source = ChunkedHeaders::new();
        for entry in entries {
            source.push(entry.header);
        }
        let mut previous = entries
            .last()
            .map_or(BlockHash::from_hash(Hash256::ZERO), |entry| {
                entry.block_hash
            });
        for extra in 0..extra_headers {
            let header = header_after(previous, 1_000_000 + extra);
            previous = header.block_hash();
            source.push(header);
        }
        let records = entries.iter().map(ActiveRecord::of_entry).collect();
        let publication = ActivePublication {
            headers: source.clone(),
            heights: SharedBlockHeights::recording(&source),
            records,
            folded: FoldedBlocks::default(),
        };
        (source, publication)
    }

    /// The same chain, published with its headers shared or copied, reads the same.
    #[test]
    fn passing_a_chain_published_with_shared_headers_reads_as_one_with_its_own() {
        let active = active_chain(9);
        let (_source, publication) = shared_publication(&active, 0);
        let shared = PublishedChain::new(ChainName::Regtest, None);
        let copied = PublishedChain::new(ChainName::Regtest, None);

        shared.publish_active(publication, Vec::new());
        copied.publish_all(&active, Vec::new());

        assert_eq!(shared.tip(), copied.tip());
        for entry in &active {
            assert_eq!(shared.active_at(entry.height), Some(*entry));
            assert_eq!(shared.entry_of(&entry.block_hash), Some(*entry));
        }
    }

    /// Headers beyond the last record, held by the header chain the publication shares, are not
    /// part of the active chain.
    #[test]
    fn neutral_headers_beyond_the_records_stay_off_the_active_chain() {
        let active = active_chain(6);
        let (source, publication) = shared_publication(&active, 3);
        let chain = PublishedChain::new(ChainName::Regtest, None);

        chain.publish_active(publication, Vec::new());

        let beyond_hash = source.get(7).unwrap().block_hash();
        assert_eq!(chain.tip(), active.last().copied());
        assert_eq!(chain.active_at(6), None);
        assert_eq!(chain.entry_of(&beyond_hash), None);
    }

    /// The segments of the sync: the active chain extended by records, its headers those of the
    /// header chain, each block found by height and by hash, out of the entries off the chain.
    #[test]
    fn inverse_a_chain_extended_by_records_then_popped_returns_to_its_tip() {
        let active = active_chain(8);
        let (source, _) = shared_publication(&active, 0);
        let chain = PublishedChain::new(ChainName::Regtest, None);
        let first_part = active.get(..5).unwrap();
        let second_part = active.get(5..).unwrap();
        chain.publish_all(first_part, second_part.to_vec());

        chain.extend_active(
            &source,
            &SharedBlockHeights::recording(&source),
            second_part.iter().map(ActiveRecord::of_entry).collect(),
        );
        let extended_tip = chain.tip();
        let off_chain_after_extension = chain.off_chain_entries();
        chain.pop_active(OffChainStatus::ValidFork);

        assert_eq!(extended_tip, active.last().copied());
        assert_eq!(off_chain_after_extension, Vec::new());
        for entry in second_part {
            assert_eq!(chain.active_at(entry.height).is_some(), entry.height < 7);
        }
        assert_eq!(chain.tip(), active.get(6).copied());
    }

    /// A header chain whose blocks below the published tip are another branch.
    #[test]
    fn breaking_an_extension_from_another_branch_takes_the_new_branch_and_its_heights() {
        let old_branch = active_chain(5);
        let mut new_branch = Vec::new();
        let mut previous = BlockHash::from_hash(Hash256::ZERO);
        for height in 0..8 {
            let header = header_after(previous, 7_000 + height);
            previous = header.block_hash();
            new_branch.push(entry_of(header, height, ChainPlace::Active));
        }
        let (new_source, _) = shared_publication(&new_branch, 0);
        let chain = PublishedChain::new(ChainName::Regtest, None);
        chain.publish_all(&old_branch, Vec::new());

        let new_records = new_branch
            .get(5..)
            .unwrap()
            .iter()
            .map(ActiveRecord::of_entry)
            .collect();
        let new_heights = SharedBlockHeights::recording(&new_source);
        chain.extend_active(&new_source, &new_heights, new_records);

        for entry in &old_branch {
            assert_eq!(chain.entry_of(&entry.block_hash), None);
        }
        for entry in &new_branch {
            assert_eq!(
                chain.entry_of(&entry.block_hash).map(|found| found.height),
                Some(entry.height)
            );
        }
    }

    /// The published chain holds the full chunks of the headers it was given, not a copy; the
    /// follower checks the headers it takes end at its own tip.
    #[test]
    fn derived_the_published_chain_shares_the_chunks_it_was_given() {
        let one_chunk_and_more = u32::try_from(HEADER_CHUNK_LEN).unwrap() + 10;
        let active = active_chain(one_chunk_and_more);
        let (source, publication) = shared_publication(&active, 0);
        let tip_header = active.last().map(|entry| entry.header);
        let other_header = active.get(3).map(|entry| entry.header);
        let ends_at_the_tip = publication.ends_at(tip_header.as_ref());
        let ends_elsewhere = publication.ends_at(other_header.as_ref());
        let chain = PublishedChain::new(ChainName::Regtest, None);

        chain.publish_active(publication, Vec::new());

        let shared_chunks =
            chain.read_snapshot(|snapshot| snapshot.active.headers.shared_chunk_count(&source));
        assert!(ends_at_the_tip);
        assert!(!ends_elsewhere);
        assert!(shared_chunks >= 1, "{shared_chunks}");
    }

    /// A chain started from a snapshot: blocks 0 to 5 hold no count, block 5 is the pinned base,
    /// blocks 6 and 7 hold 2 and 3 transactions.
    fn snapshot_started_chain() -> (PublishedChain, BlockHash) {
        let mut entries = active_chain(8);
        for entry in &mut entries {
            entry.transaction_count = match entry.height {
                6 => 2,
                7 => 3,
                _ => 0,
            };
        }
        let base_hash = entries.get(5).unwrap().block_hash;
        let chain = PublishedChain::new(ChainName::Regtest, None);
        chain.publish_all(&entries, Vec::new());
        (chain, base_hash)
    }

    /// The transactions of a chain after a snapshot: the base's known count plus those of every
    /// block after it.
    #[test]
    fn passing_the_chain_count_after_a_snapshot_adds_to_the_pinned_base() {
        let (chain, base_hash) = snapshot_started_chain();
        let pinned = |block_hash: &BlockHash| (*block_hash == base_hash).then_some(1_000);

        assert_eq!(chain.chain_transaction_count_at(7, pinned), 1_005);
        assert_eq!(chain.chain_transaction_count_at(5, pinned), 1_000);
    }

    /// Without the pinned count, a block whose count is unknown makes the chain's unknown: 0.
    #[test]
    fn breaking_an_unknown_count_on_the_way_makes_the_chain_count_unknown() {
        let (chain, _) = snapshot_started_chain();

        assert_eq!(chain.chain_transaction_count_at(7, |_| None), 0);
        assert_eq!(chain.chain_transaction_count_at(3, |_| Some(9)), 9);
    }

    /// A chain synced from the genesis block counts every block, the genesis included.
    #[test]
    fn derived_the_chain_count_from_the_genesis_sums_every_block() {
        let chain = PublishedChain::new(ChainName::Regtest, None);
        chain.publish_all(&active_chain(6), Vec::new());

        assert_eq!(chain.chain_transaction_count_at(5, |_| None), 6);
        assert_eq!(chain.chain_transaction_count_at(0, |_| None), 1);
    }

    /// The heap the published chain reports holds its records and its index of heights, and grows
    /// with the chain: the memory probe reads it (`crate::memory_owners`).
    #[test]
    fn derived_the_heap_holds_the_records_and_the_index_of_heights() {
        let chain = PublishedChain::new(ChainName::Regtest, None);
        let empty_bytes = chain.heap_bytes();
        let entries = active_chain(500);

        chain.publish_all(&entries, Vec::new());

        let record_bytes = 500 * size_of::<ActiveRecord>();
        assert!(chain.heap_bytes() >= record_bytes);
        assert!(chain.heap_bytes() > empty_bytes);
    }

    /// A background publication sharing the active chain's index of heights, whose blocks it holds
    /// up to its tip.
    mod shared_heights {
        use super::*;

        /// The publication of `entries` whose heights are read in `heights`, which holds them
        /// already.
        fn publication_sharing(
            entries: &[ChainEntry],
            heights: &SharedBlockHeights,
        ) -> ActivePublication {
            let mut publication = ActivePublication::of_entries(entries);
            publication.heights = heights.clone();
            publication
        }

        /// The active chain of 30 blocks published, and a background publication of its first 12
        /// sharing its index.
        fn chains() -> (Vec<ChainEntry>, PublishedChain, PublishedChain) {
            let entries = active_chain(30);
            let active = PublishedChain::new(ChainName::Regtest, None);
            active.publish_all(&entries, Vec::new());
            let background = PublishedChain::new(ChainName::Regtest, None);
            let shared = publication_sharing(&entries[..12], &active.block_heights());
            background.publish_active(shared, Vec::new());
            (entries, active, background)
        }

        fn height_in(chain: &PublishedChain, entry: &ChainEntry) -> Option<u32> {
            chain.entry_of(&entry.block_hash).map(|found| found.height)
        }

        #[test]
        fn passing_the_background_finds_its_blocks_in_the_shared_index() {
            let (entries, _active, background) = chains();

            for entry in &entries[..12] {
                assert_eq!(height_in(&background, entry), Some(entry.height));
            }
        }

        #[test]
        fn breaking_a_block_beyond_the_background_tip_is_not_its_own() {
            let (entries, active, background) = chains();

            assert_eq!(height_in(&active, &entries[20]), Some(20));
            assert_eq!(height_in(&background, &entries[20]), None);
        }

        #[test]
        fn neutral_a_chain_published_alone_keeps_an_index_of_its_own() {
            let entries = active_chain(10);
            let alone = PublishedChain::new(ChainName::Regtest, None);
            let (_, active, _) = chains();

            alone.publish_all(&entries, Vec::new());

            assert_eq!(height_in(&alone, &entries[6]), Some(6));
            assert!(
                !alone
                    .block_heights()
                    .is_shared_with(&active.block_heights())
            );
            assert_eq!(alone.block_heights().len(), 10);
        }

        #[test]
        fn inverse_a_block_pushed_on_the_background_is_found_then_left_with_it() {
            let (entries, active, background) = chains();

            background.push_active(entries[12]);
            assert_eq!(height_in(&background, &entries[12]), Some(12));
            let shared = publication_sharing(&entries[..12], &active.block_heights());
            background.publish_active(shared, Vec::new());

            assert_eq!(height_in(&background, &entries[12]), None);
            assert_eq!(height_in(&active, &entries[12]), Some(12));
        }

        #[test]
        fn derived_the_two_chains_share_one_index_and_record_nothing_twice() {
            let (entries, active, background) = chains();

            background.push_active(entries[12]);

            assert!(
                background
                    .block_heights()
                    .is_shared_with(&active.block_heights())
            );
            assert_eq!(active.block_heights().len(), 30);
            let tip = background.tip().unwrap();
            assert_eq!(
                background.median_time_past(&tip),
                active.median_time_past(&entries[12])
            );
            assert_eq!(
                background.heap_bytes(),
                background.read_snapshot(Snapshot::heap_bytes)
            );
        }
    }

    /// The old blocks under a snapshot, whose transactions only their validated history counts.
    mod counts_of_the_history {
        use std::path::PathBuf;

        use bitcoin2050_validation::chain::ChainTip;

        use super::*;
        use crate::archive::served_history::ArchiveMode;

        const BLOCK_COUNT: u32 = 10;
        /// The snapshot's height: the blocks up to it were never downloaded.
        const BASE_HEIGHT: u32 = 6;
        const TRANSACTIONS_OF_EACH: u32 = 5;

        /// A chain above a snapshot, and its history, whose counts are in a file of its own.
        struct Scene {
            entries: Vec<ChainEntry>,
            history: ServedHistory,
            directory: PathBuf,
        }

        impl Scene {
            fn new(name: &str) -> Scene {
                let mut entries = active_chain(BLOCK_COUNT);
                let base_index = usize::try_from(BASE_HEIGHT).unwrap();
                for entry in &mut entries[..=base_index] {
                    entry.transaction_count = 0;
                }
                let directory = crate::test_folders::own_folder().join(format!(
                    "node-counts-of-history-{}-{name}",
                    std::process::id()
                ));
                std::fs::create_dir_all(&directory).unwrap();
                let base = ChainTip {
                    height: BASE_HEIGHT,
                    block_hash: entries[base_index].block_hash,
                };
                let file = directory.join("history-counts");
                HistoryCounts::for_tests(base, vec![TRANSACTIONS_OF_EACH; base_index + 1])
                    .write(&file)
                    .unwrap();
                let history = ServedHistory::new(
                    ArchiveMode::NoArchive,
                    HistoryValidity::AwaitingBackgroundValidation,
                );
                history.count_from(file);
                Scene {
                    entries,
                    history,
                    directory,
                }
            }
        }

        impl Drop for Scene {
            fn drop(&mut self) {
                let _removed = std::fs::remove_dir_all(&self.directory).is_ok();
            }
        }

        fn count_at(chain: &PublishedChain, height: u32) -> u32 {
            chain.active_at(height).unwrap().transaction_count
        }

        /// A short history may be validated before the follower publishes its chain.
        #[test]
        fn passing_a_chain_published_after_its_history_is_validated_comes_counted() {
            let scene = Scene::new("after");
            let chain = PublishedChain::new(ChainName::Regtest, None);
            scene.history.attach_validated(None);
            chain.set_history(scene.history.clone());

            chain.publish_all(&scene.entries, Vec::new());

            assert_eq!(count_at(&chain, 1), TRANSACTIONS_OF_EACH);
            assert_eq!(count_at(&chain, BASE_HEIGHT), TRANSACTIONS_OF_EACH);
        }

        #[test]
        fn neutral_a_history_not_validated_yet_counts_nothing() {
            let scene = Scene::new("pending");
            let chain = PublishedChain::new(ChainName::Regtest, None);
            chain.set_history(scene.history.clone());

            chain.publish_all(&scene.entries, Vec::new());

            assert_eq!(count_at(&chain, 1), 0);
            assert_eq!(
                chain.active_at(9).unwrap().transaction_count,
                scene.entries[9].transaction_count
            );
        }

        /// The history ends while the chain is replaced, again and again: once it answered, its
        /// blocks are never without their transactions again.
        #[test]
        fn breaking_a_chain_replaced_meanwhile_never_loses_the_counts() {
            const REPLACEMENTS: usize = 500;
            let scene = Scene::new("meanwhile");
            let chain = PublishedChain::new(ChainName::Regtest, None);
            chain.publish_all(&scene.entries, Vec::new());

            std::thread::scope(|scope| {
                let replacing = scope.spawn(|| {
                    for _ in 0..REPLACEMENTS {
                        chain.publish_all(&scene.entries, Vec::new());
                    }
                });
                scene.history.attach_validated(None);
                chain.set_history(scene.history.clone());
                chain.learn_counts_of_the_history();
                while !replacing.is_finished() {
                    assert_eq!(count_at(&chain, 1), TRANSACTIONS_OF_EACH);
                }
            });
            // Whichever of the two ended last.
            assert_eq!(count_at(&chain, 1), TRANSACTIONS_OF_EACH);
        }
    }

    /// The records of pruned blocks folded at the bottom of the background chainstate's
    /// publication.
    mod folded_blocks {
        use super::*;

        /// The stored position of a block in `file_number`.
        fn stored_in(file_number: u32) -> BlockPosition {
            BlockPosition {
                file_number,
                data_offset_bytes: 8,
            }
        }

        /// The undo position of a block in `file_number`.
        fn undo_in(file_number: u32) -> UndoPosition {
            UndoPosition {
                file_number,
                data_offset_bytes: 8,
            }
        }

        /// Ten blocks of three transactions each: those under height `first_held` pruned, the
        /// others stored in file 1, their undo data too.
        fn chain_held_from(first_held: u32) -> (Vec<ChainEntry>, PublishedChain) {
            let mut entries = active_chain(10);
            for entry in &mut entries {
                entry.transaction_count = 3;
                if entry.height >= first_held {
                    entry.block_position = Some(stored_in(1));
                    entry.undo_position = Some(undo_in(1));
                }
            }
            let chain = PublishedChain::new(ChainName::Regtest, None);
            chain.publish_all(&entries, Vec::new());
            (entries, chain)
        }

        #[test]
        fn passing_pruned_records_at_the_bottom_are_folded_into_their_count() {
            let (entries, chain) = chain_held_from(6);
            let count_before = chain.chain_transaction_count_at(9, |_| None);
            let bytes_before = chain.heap_bytes();

            let folded_count = chain.fold_pruned_records();

            assert_eq!(folded_count, 6);
            assert_eq!(
                chain.folded_blocks(),
                FoldedBlocks {
                    block_count: 6,
                    chain_transaction_count: 18
                }
            );
            assert_eq!(chain.chain_transaction_count_at(9, |_| None), count_before);
            assert_eq!(chain.tip(), entries.last().copied());
            assert!(chain.heap_bytes() < bytes_before);
        }

        /// A block still held stops the fold, and the tip is never folded, pruned or not.
        #[test]
        fn breaking_a_held_block_and_the_tip_are_never_folded() {
            let (entries, chain) = chain_held_from(10);
            let tip_only_held = chain.fold_pruned_records();

            assert_eq!(tip_only_held, 9);
            assert_eq!(chain.tip(), entries.last().copied());
            assert_eq!(chain.fold_pruned_records(), 0);
            let (_, partly_held) = chain_held_from(0);
            assert_eq!(partly_held.fold_pruned_records(), 0);
        }

        /// A record whose transactions were never counted (a block never downloaded, under a
        /// snapshot) is no pruned block: it is not folded.
        #[test]
        fn neutral_a_block_never_downloaded_is_not_folded() {
            let mut entries = active_chain(5);
            for entry in &mut entries {
                entry.transaction_count = 0;
            }
            let chain = PublishedChain::new(ChainName::Regtest, None);
            chain.publish_all(&entries, Vec::new());

            assert_eq!(chain.fold_pruned_records(), 0);
            assert_eq!(chain.folded_blocks(), FoldedBlocks::default());
            assert_eq!(chain.active_at(2), Some(entries[2]));
        }

        /// The sync prunes a file: its blocks lose their data and undo data, then fold; a folded
        /// block is no longer answered, its header still read for the times.
        #[test]
        fn inverse_a_pruned_file_forgets_its_blocks_which_then_fold() {
            let (entries, chain) = chain_held_from(0);

            chain.forget_blocks_in_files(&[1]);
            let pruned = chain.active_at(4).unwrap();
            let folded_count = chain.fold_pruned_records();

            assert_eq!((pruned.block_position, pruned.undo_position), (None, None));
            assert_eq!(folded_count, 9);
            assert_eq!(chain.active_at(4), None);
            assert_eq!(chain.entry_of(&entries[4].block_hash), None);
            let tip = chain.tip().unwrap();
            assert_eq!(tip.height, 9);
            let unfolded = PublishedChain::new(ChainName::Regtest, None);
            unfolded.publish_all(&entries, Vec::new());
            assert_eq!(
                chain.median_time_past(&tip),
                unfolded.median_time_past(&entries[9])
            );
        }

        /// The prune height counts a folded block as pruned, and the chain count is known at the
        /// last folded block, unknown deeper.
        #[test]
        fn derived_the_prune_height_and_the_counts_read_through_the_folded_blocks() {
            let (_, chain) = chain_held_from(6);
            let prune_height_before = chain.prune_height();

            let folded_count = chain.fold_pruned_records();

            assert_eq!(folded_count, 6);
            assert_eq!(chain.prune_height(), prune_height_before);
            assert_eq!(chain.prune_height(), Some(5));
            assert_eq!(chain.chain_transaction_count_at(5, |_| None), 18);
            assert_eq!(chain.chain_transaction_count_at(6, |_| None), 21);
            assert_eq!(chain.chain_transaction_count_at(3, |_| None), 0);
        }
    }
}
