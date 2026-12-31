//! Following the tip: new blocks, and reorganisations.

use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bitcoin2050_consensus::BlockHeight;
use bitcoin2050_p2p::constants::{MAX_HEADERS_PER_MESSAGE, MAX_LOCATOR_HASHES, PROTOCOL_VERSION};
use bitcoin2050_p2p::hashed_header::HashedHeader;
use bitcoin2050_p2p::header_chain::HeaderChainError;
use bitcoin2050_p2p::message::{
    BlockLocator, GetHeadersMessage, InventoryEntry, InventoryList, NetworkMessage,
};
use bitcoin2050_p2p::proof_of_work::check_proof_of_work_of_hashed;
use bitcoin2050_primitives::{
    Block, BlockHash, BlockHeader, BlockView, ByteReader, DecodeError, IdentifiedBlock,
};
use bitcoin2050_script::ScriptFlags;
use bitcoin2050_validation::block_times::BlockTimes;
use bitcoin2050_validation::chain::{
    BlockBatch, ChainError, ChainTip, ChainValidator, InvalidBlock, ReceivedBatch,
};
use bitcoin2050_validation::check::{CheckedRules, DecodedBlocks, ReceiptChecks};
use bitcoin2050_validation::prepared_set::PreparedSet;
use bitcoin2050_validation::verify::InputVerifier;
use bitcoin2050_validation::{UndoRecord, UndoRetention};

use self::branch_sources::{
    BlockRequests, BranchSource, Offer, is_any_to_ask_from, take_source_of,
};
use self::branch_walks::{BranchStanding, BranchWalks, ChainMoment, Reach, WalkedBranch};
use self::chain_currency::chain_currency_for_fee_estimation;
use self::connectable_blocks::{Arrival, BranchFault, ConnectableBlocks};
use self::false_blocks::FalseBlocks;
use self::header_sources::HeaderSources;
use self::headers_put_off::HeadersPutOff;
use self::late_block::LateBlockWatch;
use self::long_branches::LongBranches;
use self::outbound_peers::OutboundTending;
use self::pacing::Pacing;
use self::peer_chains::PeerChains;
use self::script_runs::{KnownChains, NextBlock, ScriptRuns};
use self::slow_lenders::SlowLenders;
use self::template_ahead::{TemplateAhead, TemplatesAhead};
use self::tip_log_lines::{BlocksToCome, TipLogLines};
use self::tip_news::TipNews;
use self::unknown_rules::UnknownRules;
use self::waiting_blocks::{
    Expectations, MemoryLooks, Standing, WaitingBlock, blocks_leaving_memory,
};
use crate::active_chain::{ActiveBlock, ActiveChain};
use crate::address_index::BlockConnected;
use crate::archive::served_history::ServedHistory;
use crate::assume_valid::{AssumedValidVerifier, SharedAssumedHeight, assumed_valid_hash};
use crate::block_download::{DownloadError, header_hash_of};
use crate::block_memory::waiting_block_bytes;
use crate::block_rules::{ReceiptRefusal, contextual_facts_along};
use crate::blocks_in_flight::{BlocksInFlight, RemovalScope};
use crate::branch_ancestry::{BranchAncestry, BranchWalk};
use crate::chain::ChainName;
use crate::chain_check::{BrokenChain, check_branches, check_chain, check_disk};
use crate::chain_work::ChainWork;
use crate::chainstate_share::{ChainstateRole, ChainstateShare};
use crate::clock::Instant;
use crate::coins_cache::{CacheReport, WriteCause};
use crate::compact_block::HeaderAndShortIds;
use crate::compact_receipt::MAX_BLOCKS_IN_FLIGHT_PER_PEER;
use crate::compact_relay::{compact_block_of_identified, random_compact_nonce};
use crate::departure_text::refused_header_reason;
use crate::fast_announce::FastAnnouncer;
use crate::header_rules::{ConsensusHeaderRules, NodeClock, network_parameters_of};
use crate::header_sync::HeaderSyncError;
use crate::header_sync_peers::sync_line;
use crate::header_tree::{Branch, HeaderTree, TreeFull, TreeHeader, TreeStatus};
use crate::local_address::LocalAddressPolicy;
use crate::logging::LogCategory;
use crate::lost_coins::tell_what_to_do_of_a_damaged_file;
use crate::memory_owners::MemoryOwner;
use crate::mempool::arguments::MempoolFile as KeptMempool;
use crate::mempool::persistence::PersistenceError;
use crate::mempool::script_cache::{BlockScripts, BlockValidationPlan, CachedScriptVerifier};
use crate::mempool::service::{ClosedMempool, SharedMempool};
use crate::mempool::{Mempool, MempoolFault};
use crate::mempool_runtime::{
    BlockFollowUp, FollowerChainView, LoopTurn, MempoolRuntime, NodeState,
};
use crate::message_log::{line_of_unread_message, reason_not_to_read};
use crate::mining::MiningService;
use crate::misbehaviour::{BlockVerdict, DropCause, DroppedPeer};
use crate::old_blocks::fetches::OldBlockFetches;
use crate::peer_pool::{InitialDownloadState, PeerEvent, PeerId, PeerStanding};
use crate::pending_state::PendingStateLoad;
use crate::receipt_check::{
    CopiedBlock, CopyRefusal, ExpectedBlock, ReceivedCopy, check_copy_on_receipt,
    check_rebuilt_copy, check_received_copy, mutation_of_copy,
};
use crate::recent_history::push_recent;
use crate::refused_chains::BestRefused;
use crate::self_check::stop_if_broken;
use crate::services::chain_view::TipReference;
use crate::services::sync_publication::{HeadersBeyondTip, SyncPublication};
use crate::state::{StateError, UtxoState, cache_calls_for_write};
use crate::storage::block_files::BlockRecordOrigin;
use crate::storage::block_index::BlockPosition;
use crate::storage::flat_files::WriteTime;
use crate::storage::prune::MIN_BLOCKS_TO_KEEP;
use crate::storage::record_preparation::{PreparedBlockRecord, RecordPreparer};
use crate::storage::{DisconnectError, StorageError};
use crate::storage_sink::{SinkError, store_block_and_undo, tip_log_line};
use crate::sync::{
    AfterSync, BLOCK_TIMEOUT, BlockRefusedOnReceipt, Persistence, RefusedBlock, Session,
    SessionPlan, SyncError, SyncOptions, SyncRequest, SyncTarget, sync_keeping_session,
};
use crate::tip_announcement::{NewBlock, TipFacts};
use crate::tip_line::{NewTip, log_update_tip};
use crate::tip_timeline::{
    BlockSource, ConnectSample, ConnectTimes, StoreSample, StoreTimes, TipStage, TipTimeline,
    stage_line,
};
use crate::tx_relay::TransactionRelayMessage;
use crate::work_ahead::WorkAhead;

mod announced_blocks;
mod block_arrivals;
mod branch_sources;
mod branch_walks;
mod chain_currency;
mod compact_blocks;
mod connectable_blocks;
mod early_relay;
mod false_blocks;
mod header_sources;
pub(crate) mod headers_ahead;
mod headers_put_off;
mod interfaces;
mod late_block;
mod lending;
mod long_branches;
mod mining_requests;
mod old_blocks;
mod operator;
mod outbound_peers;
mod pacing;
mod passed_scripts;
mod peer_chains;
mod pushed_blocks;
mod remembered_branches;
mod script_runs;
mod second_request;
mod slow_lenders;
mod solutions;
mod template_ahead;
mod tip_log_lines;
mod tip_news;
mod unknown_rules;
mod waiting_blocks;

pub use interfaces::NodeInterfaces;

/// How a block given through the RPC interface (`submitblock`) is named where a peer's number would
/// be.
const SUBMITTED_SOURCE: &str = "submitblock";
/// How long the loop waits for an event before it looks at its timers.
const EVENT_WAIT: Duration = Duration::from_millis(100);
/// The age of the tip under which a block is asked of the peer that announces it, whatever it
/// serves: twenty blocks.
const DIRECT_FETCH_TIP_AGE_SECONDS: i64 = 20 * 600;
/// The blocks of work below the tip a competing branch may lag and still be kept: the anti-DoS
/// threshold, the tip's work less 144 blocks of the tip's own.
const ANTI_DOS_WORK_BLOCKS: u128 = 144;
/// The bytes of a block that takes as long to compress as the worker takes to wake, some tens of microseconds: smaller, in a row
/// of blocks, it is compressed where it is stored.
const SMALLEST_BLOCK_PREPARED_IN_A_ROW: usize = 16 * 1024;
/// Between two writes of the state while following
pub const DEFAULT_STATE_WRITE_INTERVAL: Duration = Duration::from_mins(60);

/// When following stops.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FollowUntil {
    /// After this long: the operator's run, which then shuts down.
    Elapsed(Duration),
    /// Once every block on the disk that belongs to the chain is in it (`-stopafterblockimport`).
    DiskRead,
    /// Once the active tip is `tip`, with at least `refused_at_least` blocks refused and nothing
    /// left to fetch; an error past `within`: the tests.
    TipReached {
        /// The tip awaited.
        tip: ChainTip,
        /// The refusals awaited.
        refused_at_least: usize,
        /// How long to wait at most.
        within: Duration,
    },
    /// Once `stop` is requested, from another thread; an error past `within`: the tests that wait
    /// for an event the node cannot see, such as a peer that has every answer it asked for.
    StopRequested {
        /// The request awaited.
        stop: StopRequest,
        /// How long to wait at most: a bound against hanging, not a deadline the event is expected
        /// to meet.
        within: Duration,
    },
}

/// A request to stop following, made from another thread; each clone is a handle on the same
/// request.
#[derive(Debug, Clone, Default)]
pub struct StopRequest {
    is_requested: Arc<AtomicBool>,
}

impl StopRequest {
    /// A request not made yet.
    #[must_use]
    pub fn new() -> StopRequest {
        StopRequest::default()
    }

    /// Makes the request: following stops at the next turn of its loop.
    pub fn request(&self) {
        self.is_requested.store(true, Ordering::Release);
    }

    /// Whether the request was made, through this handle or another.
    #[must_use]
    pub fn is_requested(&self) -> bool {
        self.is_requested.load(Ordering::Acquire)
    }
}

impl PartialEq for StopRequest {
    /// Two handles are equal when they are handles on the same request.
    fn eq(&self, other: &StopRequest) -> bool {
        Arc::ptr_eq(&self.is_requested, &other.is_requested)
    }
}

impl Eq for StopRequest {}

/// Whether following stops for `stop`, `elapsed` after it began: once the request is made, whatever
/// the time; an error once `within` passed without it.
fn is_stop_due(
    stop: &StopRequest,
    within: Duration,
    elapsed: Duration,
) -> Result<bool, FollowError> {
    if stop.is_requested() {
        return Ok(true);
    }
    if elapsed >= within {
        return Err(FollowError::StopNotRequested { within });
    }
    Ok(false)
}

/// How the node follows the tip.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FollowOptions {
    /// When it stops.
    pub until: FollowUntil,
    /// Between two writes of the state.
    pub state_write_interval: Duration,
}

/// One reorganisation: the active chain left at `fork_height` for another branch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reorganisation {
    /// The tip before.
    pub old_tip: ChainTip,
    /// The height of the last block both chains share.
    pub fork_height: u32,
    /// The blocks disconnected, the old tip first.
    pub disconnected: Vec<BlockHash>,
}

/// Why following stopped before its end.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FollowError {
    /// The initial sync failed.
    Sync(SyncError),
    /// Following needs the state and the storage on the disk.
    NoStorage,
    /// Following goes to the best chain, never to a named tip.
    NotTheBestChain,
    /// The storage refused.
    Storage(StorageError),
    /// A block could not be disconnected.
    Disconnect(DisconnectError),
    /// The best chain leaves the node's own under a block that is not kept: it was pruned, or came before the snapshot that
    /// the node started from.
    OutOfReach {
        /// The last block that both chains share.
        fork_height: u32,
        /// The highest block of the node's own chain that cannot be taken back.
        height_not_kept: u32,
    },
    /// The validation stopped on a fault of its own.
    Validation(ChainError),
    /// A validated block could not be stored.
    Sink(SinkError),
    /// The state could not be written.
    State(StateError),
    /// The mempool's bookkeeping failed.
    Mempool(MempoolFault),
    /// `mempool.dat` could not be written.
    MempoolFile(PersistenceError),
    /// The tip awaited was not reached in time.
    TipNotReached {
        /// The tip awaited.
        awaited: ChainTip,
        /// The tip reached.
        reached: Option<ChainTip>,
    },
    /// The stop awaited was not requested in time.
    StopNotRequested {
        /// How long it was awaited.
        within: Duration,
    },
    /// The thread delivering the chain's events could not be started.
    NotificationThread(String),
}

impl fmt::Display for FollowError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            // A question to the operator, whose words programs look for.
            FollowError::Sync(question @ SyncError::TipAheadOfTheClock) => {
                write!(formatter, "{question}")
            }
            FollowError::Sync(sync_error) => write!(formatter, "initial sync: {sync_error}"),
            FollowError::NoStorage => {
                formatter.write_str("following the tip needs a state file and its storage")
            }
            FollowError::NotTheBestChain => {
                formatter.write_str("following the tip goes to the best chain, not a named tip")
            }
            FollowError::Storage(storage_error) => write!(formatter, "{storage_error}"),
            FollowError::Disconnect(disconnect_error) => {
                write!(formatter, "disconnect: {disconnect_error}")
            }
            FollowError::OutOfReach {
                fork_height,
                height_not_kept,
            } => write!(
                formatter,
                "another branch has become the best chain, from the block at height {fork_height}: the block at height {height_not_kept} of this node's own chain is not kept, and cannot be taken back. Nothing was taken back. Started again with the same peers, the node goes back with the coins it kept, or says how to start over"
            ),
            FollowError::Validation(assembly_error) => {
                write!(formatter, "validation: {assembly_error}")
            }
            FollowError::Sink(sink_error) => write!(formatter, "storing: {sink_error}"),
            FollowError::State(state_error) => write!(formatter, "state: {state_error}"),
            FollowError::Mempool(fault) => write!(formatter, "mempool: {fault}"),
            FollowError::MempoolFile(error) => write!(formatter, "mempool file: {error}"),
            FollowError::TipNotReached { awaited, reached } => {
                write!(
                    formatter,
                    "tip {} at {} not reached in time",
                    awaited.block_hash, awaited.height
                )?;
                match reached {
                    Some(tip) => write!(formatter, ", at {} at {}", tip.block_hash, tip.height),
                    None => Ok(()),
                }
            }
            FollowError::StopNotRequested { within } => {
                write!(formatter, "no stop was requested within {within:?}")
            }
            FollowError::NotificationThread(reason) => {
                write!(formatter, "the notification thread did not start: {reason}")
            }
        }
    }
}

impl std::error::Error for FollowError {}

/// What following did with compact blocks.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CompactBlockCounts {
    /// Compact blocks received and taken up.
    pub received: usize,
    /// Rebuilt without asking for any transaction.
    pub rebuilt_at_once: usize,
    /// Rebuilt after a `getblocktxn`.
    pub rebuilt_after_request: usize,
    /// Transactions asked for with `getblocktxn`.
    pub transactions_requested: usize,
    /// Given up for the whole block.
    pub fell_back_to_whole_block: usize,
    /// Rebuilt from the mempool alone, without a request, while the block was in flight from enough
    /// peers already.
    pub rebuilt_optimistically: usize,
    /// Races given up by a peer that was not first in line, the block awaited from the others.
    pub given_up: usize,
    /// Compact blocks ignored, or dropped undecoded.
    pub ignored: usize,
}

/// What following did.
#[derive(Debug)]
pub struct FollowReport<Set = PreparedSet> {
    /// The set at the end.
    pub set: Set,
    /// The tip at the end.
    pub tip: ChainTip,
    /// The tip the initial sync reached.
    pub initial_tip: ChainTip,
    /// Blocks connected while following, those of reorganisations included.
    pub connected_block_count: usize,
    /// The reorganisations, in order.
    pub reorganisations: Vec<Reorganisation>,
    /// Blocks refused by the validation or found mutated on receipt, in order.
    pub refused_blocks: Vec<RefusedBlock>,
    /// Blocks refused on receipt for a contextual rule, in order.
    pub refused_on_receipt: Vec<BlockRefusedOnReceipt>,
    /// The peers left, the initial sync's included.
    pub dropped_peers: Vec<DroppedPeer>,
    /// States written while following, the one at shutdown included.
    pub state_write_count: usize,
    /// What became of the state's coins cache, the initial sync's writes included.
    pub cache: CacheReport,
    /// Announcements of new blocks sent to peers.
    pub announcement_count: usize,
    /// Of those, compact blocks pushed to high-bandwidth peers, before or after the block's
    /// connection.
    pub compact_blocks_sent: usize,
    /// Of those, compact blocks pushed before the block's connection.
    pub compact_blocks_pushed_early: usize,
    /// Blocks whose validation took the rules of the check stage they passed before their relay,
    /// instead of running them again (the `validation` crate's `CheckedRules`).
    pub blocks_connected_with_checked_rules: usize,
    /// The transactions of the blocks connected at the tip whose scripts were not run again, found
    /// in the mempool's script execution cache under their block's flags
    /// ([`CachedScriptVerifier`]).
    pub transactions_with_cached_scripts: u64,
    /// What became of the compact blocks received.
    pub compact: CompactBlockCounts,
    /// Blocks connected whose compact record was made ahead of its store, on the storage's worker
    /// while the block was validated ([`crate::storage::record_preparation`]).
    pub block_records_prepared_ahead: usize,
    /// What the pool counted of its inbound peers.
    pub inbound: crate::peer_pool::InboundCounts,
    /// The peers connected at the end.
    pub peers: Vec<crate::peer_pool::PeerSummary>,
}

/// Syncs `request`'s chain to the best chain its peers offer, then follows the tip as `follow`
/// says, keeping the state and the storage of `persistence`.
///
/// # Errors
///
/// [`FollowError`]: the initial sync's failure, a target that is not the best chain, a fault of the
/// storage or the validation, or a tip awaited that never came.
pub fn sync_and_follow(
    request: &SyncRequest,
    persistence: &Persistence,
    verifier: &dyn InputVerifier,
    options: SyncOptions,
    follow: FollowOptions,
) -> Result<FollowReport, FollowError> {
    sync_and_follow_with(
        request,
        persistence,
        verifier,
        options,
        Following {
            follow,
            mempool: None,
            binds: Vec::new(),
            interfaces: None,
        },
    )
}

/// How the node follows the tip, with which mempool, if any, and where it listens.
#[derive(Debug)]
pub struct Following {
    /// When following stops, and how often the state is written.
    pub follow: FollowOptions,
    /// The mempool and the transaction relay, when the node keeps them.
    pub mempool: Option<MempoolRuntime>,
    /// The addresses to listen on from the start; none: no listening.
    pub binds: Vec<std::net::SocketAddr>,
    /// The node's interfaces (RPC, REST, ZMQ, mining), served once the initial sync is over: the
    /// chain published, their requests answered, `stop` obeyed.
    pub interfaces: Option<NodeInterfaces>,
}

/// [`sync_and_follow`], with the mempool and the relay of `following` when it has them: the node
/// then announces that it relays transactions from its first connection.
///
/// # Errors
///
/// As [`sync_and_follow`], and [`SyncError::Listen`] when an address cannot be bound.
pub fn sync_and_follow_with(
    request: &SyncRequest,
    persistence: &Persistence,
    verifier: &dyn InputVerifier,
    options: SyncOptions,
    following: Following,
) -> Result<FollowReport, FollowError> {
    sync_and_follow_with_state::<PreparedSet>(request, persistence, verifier, options, following)
}

/// [`sync_and_follow_with`] with the UTXO state kept as `Set` keeps it: the set in memory written
/// to a file, or the state on disk ([`crate::paged_state::PagedUtxoState`]).
///
/// # Errors
///
/// Those of [`sync_and_follow_with`].
pub fn sync_and_follow_with_state<Set: UtxoState>(
    request: &SyncRequest,
    persistence: &Persistence,
    verifier: &dyn InputVerifier,
    options: SyncOptions,
    following: Following,
) -> Result<FollowReport<Set>, FollowError> {
    let setup = FollowSetup {
        following,
        local_addresses: LocalAddressPolicy::default(),
        chainstate_share: None,
        served_history: ServedHistory::default(),
        pending_state: None,
    };
    sync_and_follow_with_local_addresses::<Set>(request, persistence, verifier, options, setup)
}

/// How the node follows the tip, and how it learns and gives its own address.
#[derive(Debug)]
pub struct FollowSetup {
    /// The mempool, the interfaces, where it listens, how long it follows.
    pub following: Following,
    /// The node's own addresses ([`crate::local_address`]).
    pub local_addresses: LocalAddressPolicy,
    /// The active chainstate's share with the background one, while the history under a snapshot is
    /// validated in the background; `None` with one chainstate.
    pub chainstate_share: Option<ChainstateShare>,
    /// What the node keeps and serves of its history ([`crate::archive`]).
    pub served_history: ServedHistory,
    /// The snapshot loading into the state meanwhile, if any ([`crate::pending_state`]).
    pub pending_state: Option<PendingStateLoad>,
}

/// What the sync publishes for the interfaces `interfaces`, when they are served: the active
/// chainstate's chain, the headers beyond its tip shown off the chain.
///
/// They are given `history` before any chain: given it once the follower starts, a node that starts again answered for a
/// moment that its old blocks had no transactions, or were not there.
fn active_publication_of(
    interfaces: Option<&NodeInterfaces>,
    history: &ServedHistory,
) -> Option<SyncPublication> {
    let attached = interfaces?;
    attached.chain.set_history(history.clone());
    Some(SyncPublication {
        chain: attached.chain.clone(),
        requests: attached.requests.clone(),
        headers_beyond_tip: HeadersBeyondTip::Published,
        chainstate: ChainstateRole::Active,
    })
}

/// The verifier of the blocks at the tip: they skip the scripts the mempool's admission ran
/// ([`CachedScriptVerifier`]).
fn cached_verifier_of<'verifier>(
    verifier: &'verifier dyn InputVerifier,
    mempool: Option<&MempoolRuntime>,
) -> CachedScriptVerifier<'verifier> {
    let script_cache =
        mempool.map(|runtime| runtime.shared().read_in_a_turn().shared_script_cache());
    CachedScriptVerifier::new(verifier, script_cache)
}

/// When this session ends for a snapshot to take its place, gives `mempool` to the next one, and takes no request any more: the next one does once it sees
/// that nobody does.
fn leave_for_a_snapshot(interfaces: Option<&NodeInterfaces>, mempool: Option<MempoolRuntime>) {
    let (Some(interfaces), Some(mempool)) = (interfaces, mempool) else {
        return;
    };
    if interfaces.requests.is_leaving_for_a_snapshot() {
        interfaces.requests.detach();
        interfaces.requests.snapshot_switch().keep_mempool(mempool);
    }
}

/// The most bytes that the mempool may take.
fn size_limit_of(mempool: &MempoolRuntime) -> u64 {
    mempool.shared().read().options().max_size_bytes
}

/// [`sync_and_follow_with_state`], the node's own addresses learnt and given as `local_addresses`
/// says ([`crate::local_address`]: `--externalip`, `--discover`, `--advertise-address`).
///
/// # Errors
///
/// Those of [`sync_and_follow_with`].
pub fn sync_and_follow_with_local_addresses<Set: UtxoState>(
    request: &SyncRequest,
    persistence: &Persistence,
    verifier: &dyn InputVerifier,
    mut options: SyncOptions,
    setup: FollowSetup,
) -> Result<FollowReport<Set>, FollowError> {
    if request.target != SyncTarget::BestChain {
        return Err(FollowError::NotTheBestChain);
    }
    let FollowSetup {
        following,
        local_addresses,
        chainstate_share,
        served_history,
        pending_state,
    } = setup;
    let Following {
        follow,
        mempool,
        binds,
        interfaces,
    } = following;
    if let Some(runtime) = &mempool {
        options.transaction_relay = runtime.relay_mode();
    }
    let publication = active_publication_of(interfaces.as_ref(), &served_history);
    let session_plan = SessionPlan {
        after_sync: AfterSync::KeepFollowing,
        binds: &binds,
        local_addresses,
        publication,
        chainstate_share: chainstate_share.clone(),
        lent_mempool_limit_bytes: mempool.as_ref().map_or(0, size_limit_of),
        served_history,
        headers_shared_with: None,
        pending_state,
    };
    let cached_verifier = cached_verifier_of(verifier, mempool.as_ref());
    let synced_and_open = sync_keeping_session::<Set>(
        request,
        Some(persistence),
        verifier,
        &options,
        &session_plan,
    );
    let (mut synced, header_chain, session) = match synced_and_open {
        Ok(opened) => opened,
        Err(error) => {
            leave_for_a_snapshot(interfaces.as_ref(), mempool);
            return Err(sync_failure(error, request, persistence));
        }
    };
    synced.set.note_tip_reached().map_err(FollowError::State)?;
    let active = ActiveChain::from_header_chain(header_chain, synced.tip.height);
    let spared_height = SharedAssumedHeight::default();
    let sparing_verifier = AssumedValidVerifier::following(&cached_verifier, spared_height.clone());
    let mut follower = Follower::start(session, active, synced.set, &sparing_verifier, follow)?;
    let assumed = assumed_valid_hash(options.assume_valid, request.chain);
    follower.script_runs = ScriptRuns::new(assumed, spared_height);
    follower.attach_mempool(mempool);
    follower.await_last_run();
    follower.attach_interfaces(interfaces)?;
    tell_that_the_node_caught_up(chainstate_share.as_ref());
    let mut report = follower.run_to_the_end()?;
    report.transactions_with_cached_scripts = cached_verifier.transactions_from_cache();
    Ok(report)
}

/// Why the node never followed its chain, with what its operator can do of it.
fn sync_failure(error: SyncError, request: &SyncRequest, persistence: &Persistence) -> FollowError {
    FollowError::Sync(tell_what_to_do_of_a_damaged_file(
        error,
        request.chain,
        persistence,
    ))
}

/// The node has the last block of its peers: the background chainstate may start, once the follower takes requests, so that an invalid snapshot can stop it.
fn tell_that_the_node_caught_up(share: Option<&ChainstateShare>) {
    if let Some(share) = share {
        share.note_active_caught_up();
    }
    crate::memory_owners::log_at("tip reached, the follower starts");
}

/// A block received, waiting to be connected: its bytes, the block decoded from them on receipt,
/// which the validation takes as it is, who sent it, and how.
struct ReceivedBlock {
    copy: ReceivedCopy,
    /// The peer that sent it; `None` for a block submitted through the RPC interface.
    sender: Option<PeerId>,
    /// Whether it came whole or as a compact block.
    delivery: Delivery,
    /// Its compact record, made ahead of its store on the storage's worker while it is validated
    /// ([`crate::storage::record_preparation`]); `None` until it is held at the tip, and for plain
    /// bytes.
    prepared: Option<PreparedBlockRecord>,
    /// The rules of the check stage it passed before its relay, which its validation takes instead
    /// of running them again (the `validation` crate's `CheckedRules`); `None` until then.
    checked_rules: Option<CheckedRules>,
    /// That template on its way ([`template_ahead`]).
    template_ahead: Option<TemplateAhead>,
    /// The memory it takes while it waits.
    memory_bytes: usize,
}

impl ReceivedBlock {
    /// The block `copy` that `source` sent, just received.
    fn new(copy: ReceivedCopy, source: BlockSourcePeer) -> ReceivedBlock {
        let memory_bytes = waiting_block_bytes(copy.bytes.capacity(), &copy.decoded);
        ReceivedBlock {
            copy,
            sender: source.sender,
            delivery: source.delivery,
            prepared: None,
            checked_rules: None,
            template_ahead: None,
            memory_bytes,
        }
    }
}

/// How a block came, which decides whether its sender is punished when it turns out invalid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Delivery {
    /// Whole (`block`, or `submitblock`): an invalid one is its sender's fault.
    Whole,
    /// Rebuilt from a compact block: BIP152 lets a peer relay it after checking its header only, so
    /// an invalid one is not its sender's fault.
    Compact,
}

/// The block a connection takes: its copy, who sent it and how, and where it was taken from.
struct BlockToConnect {
    copy: ReceivedCopy,
    sender: Option<PeerId>,
    delivery: Delivery,
    source: BlockSource,
    prepared: Option<PreparedBlockRecord>,
    checked_rules: Option<CheckedRules>,
    template_ahead: Option<TemplateAhead>,
}

/// Why blocks leave the active chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LeftBlocks {
    /// Another chain has more work.
    ForABetterChain,
    /// The operator refuses them.
    Refused,
}

/// The blocks refused by the operator, from the tip, whose transactions go back to the mempool: past
/// them, to keep it up to date is most likely wasted.
const REFUSED_BLOCKS_WHOSE_TRANSACTIONS_RETURN: usize = 10;

impl LeftBlocks {
    /// What becomes of the transactions of a block that leaves after `left_before` others.
    fn return_after(self, left_before: usize) -> TransactionReturn {
        match self {
            LeftBlocks::Refused if left_before >= REFUSED_BLOCKS_WHOSE_TRANSACTIONS_RETURN => {
                TransactionReturn::GivenUp
            }
            LeftBlocks::Refused => TransactionReturn::EachUnderItsBlock,
            LeftBlocks::ForABetterChain => TransactionReturn::Expected,
        }
    }
}

/// What becomes of the transactions of a block that left the active chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TransactionReturn {
    /// They go back to the mempool, as of the end of the chain that takes over.
    Expected,
    /// They go back to the mempool, as of the chain that their own block left.
    EachUnderItsBlock,
    /// They are lost, and with them what spends their outputs.
    GivenUp,
}

/// Who sent a block and how, for its refusal.
#[derive(Debug, Clone, Copy)]
struct BlockSourcePeer {
    sender: Option<PeerId>,
    delivery: Delivery,
}

/// The source of a block no peer sent, or that nobody remembers: submitted through the RPC
/// interface, or read back from an earlier session.
const NO_PEER: BlockSourcePeer = BlockSourcePeer {
    sender: None,
    delivery: Delivery::Whole,
};

/// The store of a block connected: where it stands, what the whole store took, and its parts.
struct ConnectionStore {
    position: Option<BlockPosition>,
    storing: Duration,
    parts: StoreSample,
}

/// What became of a header that breaks no rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeaderPlace {
    /// The node holds it, from now or before.
    Kept,
    /// The tree is full of branches that lead to as much work.
    NoRoom,
}

/// What connecting one block gave.
enum Connection {
    Connected,
    /// It breaks a rule, or its stored copy is damaged: its branch stops under it.
    Refused,
}

/// Where the chain is once nothing better is left to connect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChainStop {
    /// On the last tip that the peers and the publishers were told of.
    OnTheTipTold,
    /// On another, no better: the operator preferred it, or the branch turned out false after it.
    OnAnotherTip,
}

/// What is known of the writes of the state, to say when the next one is due.
#[derive(Debug)]
struct StateWrites {
    last_at: Instant,
    /// Whether the disk refused the last one.
    is_last_refused: bool,
    /// The tip after which the room of the block files was looked at.
    room_looked_at: Option<ChainTip>,
}

impl StateWrites {
    fn since(last_at: Instant) -> StateWrites {
        StateWrites {
            last_at,
            is_last_refused: false,
            room_looked_at: None,
        }
    }
}

/// The node following the tip.
struct Follower<'context, 'verifier, Set: UtxoState> {
    session: Session<'context>,
    verifier: &'verifier dyn InputVerifier,
    header_rules: ConsensusHeaderRules,
    active: ActiveChain,
    tree: HeaderTree,
    /// The blocks that broke a rule when they were judged last.
    false_blocks: FalseBlocks,
    chain_alarms: ChainAlarms,
    validator: Option<ChainValidator<'verifier, Set>>,
    received: HashMap<BlockHash, ReceivedBlock>,
    templates_ahead: TemplatesAhead,
    /// The headers of the tree whose blocks are in the block files: with `received`, the only ones
    /// a branch to connect may end at.
    stored_side_blocks: HashMap<BlockHash, BlockSourcePeer>,
    /// The blocks received since the last turn wrote them to the block files.
    blocks_to_store: Vec<BlockHash>,
    /// When the blocks that leave the memory may be looked for again.
    memory_looks: MemoryLooks,
    /// The branches whose blocks the node asks for, as the last walk found them. A block received
    /// that is on one of them is expected: its branch is about to win.
    branch_walks: BranchWalks,
    /// When the branches may be walked again.
    block_requests_pacing: Pacing,
    /// The blocks at hand off the active chain, those that could be connected in order.
    connectable: ConnectableBlocks,
    /// What each peer is known to have: whom to ask for a block.
    peer_chains: PeerChains,
    /// The node's own connections, watched ([`crate::outbound_upkeep`]).
    outbound: OutboundTending,
    /// Who holds the history back.
    slow_lenders: SlowLenders,
    header_intake: HeaderIntake,
    /// The blocks asked of peers, up to three peers for one block when compact blocks race
    /// ([`crate::blocks_in_flight`]).
    in_flight: BlocksInFlight,
    /// The wait for the first block missing on the best branch.
    late_block: LateBlockWatch,
    options: FollowOptions,
    started_at: Instant,
    state_writes: StateWrites,
    initial_tip: ChainTip,
    connected_block_count: usize,
    reorganisations: Vec<Reorganisation>,
    state_write_count: usize,
    /// The mempool and the transaction relay, when the node keeps them; compact blocks are rebuilt
    /// from it.
    mempool: Option<MempoolRuntime>,
    compact_counts: CompactBlockCounts,
    /// The node's interfaces, when served ([`interfaces`]).
    interfaces: Option<interfaces::AttachedInterfaces>,
    /// Each new block at the tip, stage by stage, for the `bench` lines.
    timeline: TipTimeline,
    /// The connections so far, part by part, for `bench` lines.
    connect_times: ConnectTimes,
    /// The stores of the connected blocks so far, part by part, for their `bench` lines.
    store_times: StoreTimes,
    /// The storage's worker that compresses a block held at the tip while it is validated, when the
    /// storage writes compact records.
    record_preparer: Option<RecordPreparer>,
    /// Blocks connected whose record was made ahead by that worker.
    block_records_prepared_ahead: usize,
    /// The highest block relayed before its connection ([`crate::fast_announce`]).
    fast_announcer: FastAnnouncer,
    /// Compact blocks pushed before their connection.
    compact_blocks_pushed_early: usize,
    /// What the connections of this turn left for once the miners are served.
    deferred_work: DeferredWork,
    /// The lines of the tip log that wait to be written together.
    tip_log_lines: TipLogLines,
    /// Blocks whose validation took the rules they passed before their relay.
    blocks_connected_with_checked_rules: usize,
    /// The tip last published, and when: what a template served after it is timed from.
    tip_published_at: Option<(BlockHash, Instant)>,
    /// When the template request being served entered the template lane.
    template_asked_at: Option<Instant>,
    /// The tip for whose next block the peers were prepared, and when ([`Follower::prepare_next_push`]).
    ready_peers_for: Option<(BlockHash, Instant)>,
    /// The peers that said since something that changes how they are told of the next block.
    peers_to_look_at: BTreeSet<PeerId>,
    /// The blocks the node deleted, asked of the peers again ([`crate::old_blocks`]).
    old_blocks: OldBlockFetches,
    /// The headers followed while their blocks are checked, for the miners.
    work_ahead: WorkAhead,
    /// The one of them the miners were given.
    given_ahead: Option<TipReference>,
    /// The peers asked for headers, and those that wait for their turn.
    header_sources: HeaderSources,
    /// The blocks that the peers have not been told of.
    tip_news: TipNews,
    /// Whether the scripts of the next block are run.
    script_runs: ScriptRuns,
    /// The chain and the branches as the last turn left them: compared with themselves once they changed since.
    chain_last_seen: Option<ChainSeen>,
}

/// What changes whenever the chain or a branch does: the tip, and the count of the changes of the tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ChainSeen {
    tip: Option<ChainTip>,
    tree_changes: u64,
}

/// What the operator is warned of: his node may be on the wrong chain.
#[derive(Debug)]
struct ChainAlarms {
    /// The best chain that the node refused.
    best_refused: BestRefused,
    /// The rules that miners put in force and that it does not know.
    unknown_rules: UnknownRules,
}

impl ChainAlarms {
    fn of_chain(chain: ChainName) -> ChainAlarms {
        ChainAlarms {
            best_refused: BestRefused::default(),
            unknown_rules: UnknownRules::of_chain(chain),
        }
    }
}

/// What the node keeps of the headers that come, beside the tree.
#[derive(Debug, Default)]
struct HeaderIntake {
    /// The branches that left the active chain long ago and that a peer is giving, before any of their headers is kept.
    long_branches: LongBranches,
    /// The headers that the tree had no room for.
    put_off: HeadersPutOff,
    /// The way back from the last header checked: the next one mostly follows it.
    last_walk: Option<BranchWalk>,
}

/// What connecting a block leaves for later: the miners its tip wakes are served first.
#[derive(Debug, Default)]
struct DeferredWork {
    block_follow_ups: Vec<(Arc<IdentifiedBlock>, BlockFollowUp)>,
    bench_lines: Vec<String>,
}

/// A block validated and stored, about to be the tip.
struct StoredBlock<'block> {
    header: BlockHeader,
    /// Where its bytes are.
    position: Option<BlockPosition>,
    /// The block, for those who read it next.
    decoded: Option<&'block Arc<IdentifiedBlock>>,
}

/// The tip of `active`, which `session` must have a place on the disk to go on from.
fn tip_to_start_from(session: &Session<'_>, active: &ActiveChain) -> Result<ChainTip, FollowError> {
    if session.storage.is_none() {
        return Err(FollowError::NoStorage);
    }
    active.tip_as_chain_tip().ok_or(FollowError::NoStorage)
}

impl<'context, 'verifier, Set: UtxoState> Follower<'context, 'verifier, Set> {
    fn start(
        session: Session<'context>,
        active: ActiveChain,
        set: Set,
        verifier: &'verifier dyn InputVerifier,
        options: FollowOptions,
    ) -> Result<Follower<'context, 'verifier, Set>, FollowError> {
        let initial_tip = tip_to_start_from(&session, &active)?;
        let now = Instant::now();
        let timings = session.options.outbound_timings;
        let mut follower = Follower {
            header_rules: ConsensusHeaderRules::for_chain(session.request.chain, NodeClock::System),
            chain_alarms: ChainAlarms::of_chain(session.request.chain),
            session,
            verifier,
            active,
            tree: HeaderTree::new(),
            false_blocks: FalseBlocks::default(),
            validator: None,
            received: HashMap::new(),
            templates_ahead: TemplatesAhead::default(),
            stored_side_blocks: HashMap::new(),
            blocks_to_store: Vec::new(),
            memory_looks: MemoryLooks::default(),
            branch_walks: BranchWalks::default(),
            block_requests_pacing: Pacing::default(),
            connectable: ConnectableBlocks::default(),
            peer_chains: PeerChains::default(),
            outbound: OutboundTending::new(timings, now),
            slow_lenders: SlowLenders::starting_at(now, timings.lender_judgement),
            header_intake: HeaderIntake::default(),
            in_flight: BlocksInFlight::new(),
            late_block: LateBlockWatch::default(),
            options,
            started_at: now,
            state_writes: StateWrites::since(now),
            initial_tip,
            connected_block_count: 0,
            reorganisations: Vec::new(),
            state_write_count: 0,
            mempool: None,
            compact_counts: CompactBlockCounts::default(),
            interfaces: None,
            timeline: TipTimeline::new(),
            connect_times: ConnectTimes::new(),
            store_times: StoreTimes::new(),
            record_preparer: None,
            block_records_prepared_ahead: 0,
            fast_announcer: FastAnnouncer::new(),
            compact_blocks_pushed_early: 0,
            deferred_work: DeferredWork::default(),
            tip_log_lines: TipLogLines::default(),
            blocks_connected_with_checked_rules: 0,
            tip_published_at: None,
            template_asked_at: None,
            ready_peers_for: None,
            peers_to_look_at: BTreeSet::new(),
            old_blocks: OldBlockFetches::default(),
            work_ahead: WorkAhead::default(),
            given_ahead: None,
            header_sources: HeaderSources::default(),
            tip_news: TipNews::default(),
            script_runs: ScriptRuns::new(None, SharedAssumedHeight::default()),
            chain_last_seen: None,
        };
        follower.prepare_to_validate_on(set);
        Ok(follower)
    }

    /// Takes `set`, the coins at the tip, and what the disk knows of the branches beside it.
    fn prepare_to_validate_on(&mut self, set: Set) {
        self.validator = Some(self.validator_on(set, self.active.block_times()));
        self.record_preparer = record_preparer_for(self.session.storage.as_ref());
        self.remember_branches();
    }

    /// Takes the mempool and its relay, if any: the relay serves the transactions of the most
    /// recent block from then on.
    fn attach_mempool(&mut self, mempool: Option<MempoolRuntime>) {
        self.mempool = mempool;
        if let Some(runtime) = self.mempool.as_mut() {
            runtime.use_most_recent_block(self.session.served.most_recent_block().clone());
            if let Some(broadcast) = runtime.private_broadcast() {
                self.session.pool.carry_private_payments(broadcast.clone());
            }
        }
    }

    /// A validator on `set`, the set after the active chain's tip, with the times of the blocks of that chain.
    fn validator_on(&self, set: Set, block_times: BlockTimes) -> ChainValidator<'verifier, Set> {
        debug_assert_eq!(block_times.len(), self.active.headers().len());
        ChainValidator::resuming(
            set,
            block_times,
            self.session.request.chain.rule_chain(),
            self.verifier,
            self.session.options.assembly.pipeline,
        )
        .with_receipt_checks(ReceiptChecks::MerkleRootAndWitnessCommitment)
    }

    /// The loop: events, requests, the best chain, the state's writes, until the end.
    fn run(&mut self) -> Result<(), FollowError> {
        self.ask_every_peer_of_the_sync();
        while !self.is_done()? {
            self.session.pool.fill_connections();
            self.serve_waiting_template_requests();
            let mut turn = LoopTurn::Quiet;
            if let Some(event) = self.session.pool.next_event(self.next_turn_at()) {
                turn = LoopTurn::Busy;
                self.take_event(event);
            }
            self.take_back_late_work_ahead();
            self.leave_slow_peers();
            self.tend_header_sources();
            self.tend_outbound_peers();
            self.ask_for_headers_put_off();
            self.request_missing_blocks();
            self.ask_one_more_for_the_next_block();
            self.serve_loan();
            self.ask_for_old_blocks();
            let obeyed = self.obey_chain_commands()?;
            self.activate_best_chain()?;
            self.begin_awaited_last_run();
            self.prepare_next_push();
            self.serve_miners_then_write()?;
            self.store_waiting_blocks()?;
            self.write_state_before_the_answers()?;
            self.answer_submissions();
            self.answer_chain_commands(obeyed);
            self.refresh_off_chain();
            self.relay_transactions(turn);
            self.publish_mempool_events();
            self.write_state_when_due()?;
            self.keep_mempool_file_when_due();
            self.check_the_chain_when_due();
        }
        Ok(())
    }

    /// Compares the chain and the branches with themselves after a turn that changed them, as often as `-checkblockindex` asks; the node stops
    /// when they are broken.
    fn check_the_chain_when_due(&mut self) {
        let seen = ChainSeen {
            tip: self.active.tip_as_chain_tip(),
            tree_changes: self.tree.change_count(),
        };
        let last_seen = self.chain_last_seen.replace(seen);
        if last_seen == Some(seen) {
            return;
        }
        if last_seen.is_none_or(|last_seen| last_seen.tip != seen.tip) {
            self.check_the_mempool_on_the_new_tip();
        }
        if self.session.options.self_checks.block_index.is_due() {
            stop_if_broken("BLOCK INDEX", self.check_chain());
        }
    }

    /// The payments that wait are compared with the coins after each new tip too (`-checkmempool`).
    fn check_the_mempool_on_the_new_tip(&self) {
        let (Some(runtime), Some(validator)) = (self.mempool.as_ref(), self.validator.as_ref())
        else {
            return;
        };
        runtime.check_after_blocks(&FollowerChainView {
            set: validator.set(),
            active: &self.active,
            chain: self.session.request.chain,
        });
    }

    fn check_chain(&self) -> Result<(), BrokenChain> {
        let genesis = self.session.request.chain.parameters().genesis_block_hash();
        check_chain(&self.active, &genesis)?;
        check_branches(&self.tree, &self.active)?;
        for block_hash in self.stored_side_blocks.keys() {
            if self.tree.get(block_hash).is_none() {
                return Err(BrokenChain::BlockWithoutHeader(*block_hash));
            }
        }
        match &self.session.storage {
            Some(storage) => check_disk(&self.active, storage.index()),
            None => Ok(()),
        }
    }

    /// When the loop goes on without an event: soon enough for the work put off to a later turn,
    /// the requests of blocks and the look at those held in memory.
    fn next_turn_at(&self) -> Instant {
        let mut next_turn = Instant::now() + EVENT_WAIT;
        let put_off = [
            self.block_requests_pacing.awaited_at(),
            self.memory_looks.awaited_at(),
            self.work_ahead.next_deadline(),
            self.mempool.as_ref().and_then(MempoolRuntime::next_turn_at),
        ];
        for awaited_at in put_off.into_iter().flatten() {
            next_turn = next_turn.min(awaited_at);
        }
        next_turn
    }

    /// What follows the activation of the best chain: the miners woken by a new tip are served
    /// first, then what the connections deferred is done, then the miners who asked meanwhile.
    fn serve_miners_then_write(&mut self) -> Result<(), FollowError> {
        self.serve_waiting_template_requests();
        self.finish_deferred_work()?;
        self.serve_waiting_template_requests();
        Ok(())
    }

    /// Does what the connections deferred ([`DeferredWork`]), in the order they came: the mempool's
    /// subscribers told of each block, then the lines written.
    fn finish_deferred_work(&mut self) -> Result<(), FollowError> {
        let deferred = std::mem::take(&mut self.deferred_work);
        for (block, follow_up) in deferred.block_follow_ups {
            if let Some(runtime) = self.mempool.as_mut() {
                runtime.finish_block_connected(&block, &follow_up);
            }
            self.serve_waiting_template_requests();
        }
        self.write_what_was_put_off()?;
        for line in deferred.bench_lines {
            crate::log_debug!(LogCategory::Bench, "{line}");
        }
        self.write_tip_log_lines(self.blocks_to_come())
    }

    /// Writes the last block connected and its undo data, which were read from memory until now.
    fn write_what_was_put_off(&mut self) -> Result<(), FollowError> {
        let Some(storage) = self.session.storage.as_mut() else {
            return Ok(());
        };
        let started = Instant::now();
        let written = storage.write_what_was_put_off();
        let written_count =
            written.map_err(|refusal| FollowError::Sink(SinkError::Storage(refusal)))?;
        if written_count > 0 {
            crate::log_debug!(
                LogCategory::Bench,
                "  - Write the last block, its tip told: {:.2?}",
                started.elapsed()
            );
        }
        Ok(())
    }

    /// Whether following is over.
    fn is_done(&self) -> Result<bool, FollowError> {
        if self.is_stop_requested() {
            return Ok(true);
        }
        let elapsed = self.started_at.elapsed();
        match &self.options.until {
            FollowUntil::Elapsed(duration) => Ok(elapsed >= *duration),
            FollowUntil::DiskRead => {
                let is_read = self.connectable.best_rival_of(&self.active).is_none();
                if is_read {
                    crate::log_info!("Stopping after block import");
                }
                Ok(is_read)
            }
            FollowUntil::TipReached {
                tip,
                refused_at_least,
                within,
            } => {
                let reached = self.active.tip_as_chain_tip();
                let refused_count = self.session.refused_block_count();
                let is_settled = self.in_flight.is_empty() && self.best_wanted_header().is_none();
                if reached == Some(*tip) && refused_count >= *refused_at_least && is_settled {
                    return Ok(true);
                }
                if elapsed >= *within {
                    return Err(FollowError::TipNotReached {
                        awaited: *tip,
                        reached,
                    });
                }
                Ok(false)
            }
            FollowUntil::StopRequested { stop, within } => is_stop_due(stop, *within, elapsed),
        }
    }

    /// `peer` was connected before the node followed the tip: what it has is known from the headers that it gave. One that gave
    /// none is asked for the last one too.
    fn meet_again(&mut self, peer: PeerId) {
        let announcements = self.session.pool.announcements_of(peer);
        match announcements.and_then(|announcements| announcements.last_announced_block) {
            Some(block_hash) => {
                self.note_peer_has(peer, block_hash);
                self.ask_for_headers(peer);
            }
            None => self.ask_for_headers_before(peer, self.active.tip_height()),
        }
    }

    fn take_event(&mut self, event: PeerEvent) {
        self.note_who_waits_for_the_next_block(&event);
        match event {
            PeerEvent::Connected { peer, .. } => {
                self.outbound.begin_a_round(Instant::now());
                self.put_lender_on_trial(peer);
                self.await_headers_of(peer);
            }
            PeerEvent::Headers { peer, headers } => {
                self.take_headers(peer, headers.headers());
                self.outbound.begin_a_round(Instant::now());
            }
            PeerEvent::BlocksAnnounced { peer, block_hashes } => {
                self.take_announced_blocks(peer, &block_hashes);
            }
            PeerEvent::Block { peer, payload } => {
                let Some(payload) = self.keep_for_the_tip(peer, payload) else {
                    return;
                };
                self.note_block_received(peer, &payload);
                self.take_block(peer, payload, Delivery::Whole);
            }
            PeerEvent::BlocksNotFound { peer, block_hashes } => {
                self.take_lent_not_found(peer, &block_hashes);
                for block_hash in block_hashes {
                    self.forget_request_from(peer, &block_hash);
                }
            }
            PeerEvent::LinkFailed { peer, .. } | PeerEvent::ConnectionFailed { peer, .. } => {
                self.forget_who_left(peer);
            }
            PeerEvent::InboundConnected { peer, .. } => {
                self.put_lender_on_trial(peer);
                self.await_headers_of(peer);
            }
            PeerEvent::CompactBlock { peer, payload } => self.take_compact_block(peer, &payload),
            PeerEvent::HeaderAhead { peer, header } => self.take_header_ahead(peer, &header),
            PeerEvent::BlockTransactions { peer, payload } => {
                self.take_block_transactions(peer, &payload);
            }
            // The follower checks each copy on its own thread: a verdict on a copy here, a batch
            // started or a block read back comes from the initial sync's download, already over:
            // nobody awaits it.
            PeerEvent::PrefersHeaders { .. }
            | PeerEvent::Addresses { .. }
            | PeerEvent::HeadersServed { .. }
            | PeerEvent::PingInTurn { .. }
            | PeerEvent::AddressesRequested { .. }
            | PeerEvent::InboundConnection(_)
            | PeerEvent::I2p(_)
            | PeerEvent::PingAnswered { .. }
            | PeerEvent::CompactBlocksOffered { .. }
            | PeerEvent::CopyChecked(_)
            | PeerEvent::BatchStarted
            | PeerEvent::BlockReadBack(_) => {}
            PeerEvent::TransactionRelay { peer, message } => {
                self.take_relay_message(peer, message);
            }
            PeerEvent::Local(request) => self.take_local_request(*request),
        }
    }

    /// `peer` says that it has `block_hashes`: the last one that nobody told of is worth its headers.
    fn take_announced_blocks(&mut self, peer: PeerId, block_hashes: &[BlockHash]) {
        for block_hash in block_hashes {
            crate::log_debug!(
                LogCategory::Net,
                "got inv: block {block_hash} {} peer={}",
                if self.has_data(block_hash) {
                    "have"
                } else {
                    "new"
                },
                peer.number()
            );
            self.note_peer_has(peer, *block_hash);
        }
        let mut from_the_last = block_hashes.iter().rev();
        let last_unknown = from_the_last.find(|block_hash| !self.is_known(block_hash));
        if let Some(block_hash) = last_unknown {
            self.take_unknown_announcement(peer, *block_hash);
        }
    }

    /// Asks `peer`, which announced a block that nobody else told of, for its headers
    /// ([`self::announced_blocks`]).
    fn take_unknown_announcement(&mut self, peer: PeerId, block_hash: BlockHash) {
        if self.header_sources.is_to_ask_for(peer, block_hash) {
            self.ask_for_headers(peer);
        }
    }

    /// Asks `peer`, whose announcement does not connect, for the headers after the active chain's tip.
    fn ask_for_headers(&mut self, peer: PeerId) {
        self.ask_for_headers_after(peer, self.active.tip_height());
    }

    /// The request that checks an old chain: `peer` has the block at `height`, or not.
    fn ask_for_headers_before(&mut self, peer: PeerId, height: u32) {
        let height = height.min(self.active.tip_height()).saturating_sub(1);
        self.ask_for_headers_after(peer, height);
    }

    /// Asks `peer` for the headers after `last_hash`, the last one it gave: from the tip, it would
    /// give the same ones again for as long as their blocks have not come.
    fn ask_for_headers_past(&mut self, peer: PeerId, last_hash: BlockHash) {
        let Ok(from_the_tip) = self.active.locator_from(self.active.tip_height()) else {
            return;
        };
        let mut hashes = vec![last_hash];
        hashes.extend_from_slice(from_the_tip.hashes());
        hashes.truncate(MAX_LOCATOR_HASHES);
        if let Ok(locator) = BlockLocator::new(hashes) {
            self.send_getheaders(peer, locator);
        }
    }

    fn ask_for_headers_after(&mut self, peer: PeerId, height: u32) {
        if let Ok(locator) = self.active.locator_from(height) {
            self.send_getheaders(peer, locator);
        }
    }

    fn send_getheaders(&mut self, peer: PeerId, locator: BlockLocator) {
        let request = GetHeadersMessage {
            locator_version: PROTOCOL_VERSION,
            locator,
            stop_hash: BlockHash::from_hash(bitcoin2050_primitives::Hash256::ZERO),
        };
        // A request held back waits for the answer to the last one; a peer gone meanwhile is
        // reported by its own event.
        let _was_sent = self
            .session
            .pool
            .send_getheaders_when_due(peer, request, Instant::now());
    }

    /// Notes that the block `block_hash`, at `height`, reached `stage` now, and writes its `bench`
    /// line with `detail` ([`crate::tip_timeline`]).
    fn note_stage(
        &mut self,
        block_hash: BlockHash,
        height: u32,
        stage: TipStage,
        detail: fmt::Arguments<'_>,
    ) {
        let timing = self.timeline.note(block_hash, Instant::now());
        crate::log_debug!(
            LogCategory::Bench,
            "{}",
            stage_line(&block_hash, height, stage, timing, &detail.to_string())
        );
    }
}

/// Headers: announcements, and answers to the node's `getheaders`.
impl<Set: UtxoState> Follower<'_, '_, Set> {
    /// Whether `block_hash` is on the active chain or in the tree.
    fn is_known(&self, block_hash: &BlockHash) -> bool {
        self.active.height_of(block_hash).is_some() || self.tree.get(block_hash).is_some()
    }

    /// Whether the block `block_hash` was found invalid since the node started, by itself or with a block under it.
    fn is_seen_invalid(&self, block_hash: &BlockHash) -> bool {
        self.is_refused_in_the_tree(block_hash) || self.session.invalid_blocks.contains(block_hash)
    }

    /// The height and chain work of a known block.
    fn height_and_work_of(&self, block_hash: &BlockHash) -> Option<(u32, ChainWork)> {
        if let Some(height) = self.active.height_of(block_hash) {
            let block = self.active.block_at(height)?;
            return Some((height, block.chain_work));
        }
        let entry = self.tree.get(block_hash)?;
        Some((entry.height, entry.chain_work))
    }

    /// The anti-DoS threshold: the tip's work less 144 blocks of the tip's own, and never below the
    /// chain's minimum work.
    fn anti_dos_work_threshold(&self) -> ChainWork {
        let tip_work = self.active.tip_work();
        let tip_block_work = self
            .active
            .tip()
            .map_or(ChainWork::ZERO, |tip| ChainWork::of_bits(tip.header.bits));
        let margin = tip_block_work
            .as_u128()
            .saturating_mul(ANTI_DOS_WORK_BLOCKS);
        let near_tip_work = ChainWork::from_u128(tip_work.as_u128().saturating_sub(margin));
        near_tip_work.max(self.session.minimum_chain_work())
    }

    /// Notes that `peer` has the block `block_hash`.
    fn note_peer_has(&mut self, peer: PeerId, block_hash: BlockHash) {
        let work = self.height_and_work_of(&block_hash).map(|(_, work)| work);
        self.peer_chains.note(peer, block_hash, work);
        self.want_headers_once_known(peer);
    }

    /// Asks `peer` to announce its blocks by their headers once it is known to have a chain of enough work. Asked sooner, it would
    /// announce blocks whose headers do not connect while the node still takes those of the chain.
    fn want_headers_once_known(&mut self, peer: PeerId) {
        let least_work = self.session.minimum_chain_work();
        let best_work = self.peer_chains.best_work_of(peer);
        if best_work.is_some_and(|work| work > least_work) {
            self.session.pool.ask_for_announcements_by_headers(peer);
        }
    }

    /// The fault of a `headers` message that no chain could hold, whatever the node knows of its
    /// headers: a proof of work missed, or two headers that do not follow one another.
    fn fault_of_headers(&self, headers: &[HashedHeader]) -> Option<HeaderSyncError> {
        let network = self.session.request.chain.p2p_network();
        let mut previous_hash: Option<BlockHash> = None;
        for hashed in headers {
            if let Err(error) = check_proof_of_work_of_hashed(hashed, network) {
                let height = self.active.tip_height().saturating_add(1);
                return Some(HeaderSyncError::HeaderChain(
                    HeaderChainError::InvalidProofOfWork { height, error },
                ));
            }
            let header = hashed.header();
            if previous_hash.is_some_and(|hash| hash != header.previous_block_hash) {
                return Some(not_continuous(header, &self.active));
            }
            previous_hash = Some(hashed.block_hash());
        }
        None
    }

    /// Leaves `peer`, whose headers were refused. One ahead of the clock is no fault of its sender: the clock of this node may
    /// be the late one, and all its peers would go one after the other. A peer that the operator named stays: the chain refused
    /// may be so by order.
    fn leave_for_headers(&mut self, peer: PeerId, refusal: HeaderSyncError) {
        if refusal.is_for_now_only() {
            return;
        }
        self.forget_requests_of(peer);
        let cause = DropCause::Headers(refusal);
        let _standing = self.session.pool.leave_unless_named(peer, cause);
    }

    /// Takes a `headers` message from `peer`.
    fn take_headers(&mut self, peer: PeerId, headers: &[BlockHeader]) {
        let Some(first) = headers.first() else {
            // No header cannot be an announcement
            self.session.pool.note_headers_answered(peer);
            self.header_intake.long_branches.forget(peer);
            return;
        };
        let hashed_headers = HashedHeader::of_each(headers);
        if let Some(refusal) = self.fault_of_headers(&hashed_headers) {
            self.leave_for_headers(peer, refusal);
            return;
        }
        if self.goes_on_with_a_long_branch(peer, headers) {
            return;
        }
        let last_hash = hashed_headers
            .last()
            .map_or(first.block_hash(), HashedHeader::block_hash);
        let Some((parent_height, parent_work)) =
            self.height_and_work_of(&first.previous_block_hash)
        else {
            self.note_peer_has(peer, last_hash);
            self.ask_for_headers(peer);
            return;
        };
        // Headers that connect answer the request; those that do not cannot.
        self.session.pool.note_headers_answered(peer);
        let mut claimed_work = parent_work;
        for header in headers {
            claimed_work = claimed_work.saturating_add(ChainWork::of_bits(header.bits));
        }
        let is_trusted = self.session.pool.is_never_banned(peer);
        let needs_no_work = is_trusted || self.is_known(&last_hash);
        if claimed_work < self.anti_dos_work_threshold() && !needs_no_work {
            if headers.len() >= MAX_HEADERS_PER_MESSAGE {
                self.begin_a_long_branch(peer, headers);
            } else {
                log_too_little_work(peer, parent_height.saturating_add(count_of(headers)));
            }
            return;
        }
        for hashed in &hashed_headers {
            match self.keep_header(Some(peer), hashed, WorkShown::Claimed(claimed_work)) {
                Ok(HeaderPlace::Kept) => {}
                Ok(HeaderPlace::NoRoom) => {
                    // The choice is ours, not the peer's fault: it stays, and what follows this
                    // header, which would not connect, is left aside for now. The peer has the
                    // blocks before it all the same.
                    let last_kept = hashed.header().previous_block_hash;
                    self.note_peer_has(peer, last_kept);
                    self.note_peer_has(peer, last_hash);
                    self.header_intake.put_off.note(peer, last_kept);
                    return;
                }
                Err(refusal) => {
                    self.leave_for_headers(peer, refusal);
                    return;
                }
            }
        }
        self.note_peer_has(peer, last_hash);
        self.tell_how_far_headers_are(parent_height, headers);
        if headers.len() >= MAX_HEADERS_PER_MESSAGE {
            self.ask_for_headers_past(peer, last_hash);
        }
    }

    /// Tells the operator how far `headers`, after the block at `parent_height`, are, as long as the node downloads the chain.
    fn tell_how_far_headers_are(&self, parent_height: u32, headers: &[BlockHeader]) {
        if self.session.was_out_of_initial_download() {
            return;
        }
        if let Some(last) = headers.last() {
            let height = parent_height.saturating_add(count_of(headers));
            let now = NodeClock::System.now();
            crate::log_info!("{}", sync_line(height, last.time, now));
        }
    }

    /// Checks one header, alone, and keeps it in the tree: from a peer or, without one, from the
    /// RPC interface (`submitblock`).
    fn accept_header_from(
        &mut self,
        announcer: Option<PeerId>,
        header: &BlockHeader,
    ) -> Result<(), HeaderSyncError> {
        let parent_work = self
            .height_and_work_of(&header.previous_block_hash)
            .map_or(ChainWork::ZERO, |(_, parent_work)| parent_work);
        let own_work = parent_work.saturating_add(ChainWork::of_bits(header.bits));
        let hashed = HashedHeader::new(*header);
        self.keep_header(announcer, &hashed, WorkShown::Claimed(own_work))
            .map(drop)
    }

    /// Checks one header along its branch and keeps it in the tree, unless the tree is full of
    /// branches that lead to as much work as `shown` at least.
    fn keep_header(
        &mut self,
        announcer: Option<PeerId>,
        hashed: &HashedHeader,
        shown: WorkShown,
    ) -> Result<HeaderPlace, HeaderSyncError> {
        let (header, block_hash) = (hashed.header(), hashed.block_hash());
        if self.is_known(&block_hash) {
            self.hear_header_again(&block_hash, announcer);
            return Ok(HeaderPlace::Kept);
        }
        let parent_hash = header.previous_block_hash;
        let Some((parent_height, parent_work)) = self.height_and_work_of(&parent_hash) else {
            return Err(not_continuous(header, &self.active));
        };
        let height = parent_height.saturating_add(1);
        if self.is_seen_invalid(&block_hash) || self.is_seen_invalid(&parent_hash) {
            return Err(HeaderSyncError::HeaderOnInvalidChain { height, block_hash });
        }
        self.check_header_rules(hashed, height)?;
        let entry = TreeHeader {
            header: *header,
            height,
            chain_work: parent_work.saturating_add(ChainWork::of_bits(header.bits)),
            status: TreeStatus::Valid,
            announced_by: announcer,
        };
        let has_more_work_than_tip = entry.chain_work > self.active.tip_work();
        if self.keep_in_tree(entry, shown).is_err() {
            crate::log_debug!(
                LogCategory::Net,
                "header {block_hash} at height {height} not kept: the tree of headers holds {} that lead to as much work",
                crate::header_tree::MAX_TREE_HEADERS
            );
            return Ok(HeaderPlace::NoRoom);
        }
        if let (true, Some(peer)) = (has_more_work_than_tip, announcer) {
            self.session.pool.note_block_announcement(peer);
        }
        self.follow_header_ahead(block_hash, &entry);
        if has_more_work_than_tip {
            self.note_stage(
                block_hash,
                height,
                TipStage::HeaderReceived,
                format_args!(" from {}", HeaderSource(announcer)),
            );
        }
        if self.has_data(&block_hash) {
            self.note_stored_side_block(block_hash, NO_PEER);
        }
        if let Some(storage) = self.session.storage.as_mut() {
            storage.add_hashed_header(height, hashed);
        }
        Ok(HeaderPlace::Kept)
    }

    /// Puts `entry` in the tree: at the expense of the peer that fills it most when it is full,
    /// never of a header whose block is asked for or at hand.
    fn keep_in_tree(&mut self, entry: TreeHeader, shown: WorkShown) -> Result<(), TreeFull> {
        if entry.announced_by.is_none() {
            self.tree.insert_past_the_bound(entry);
            return Ok(());
        }
        let claimed_work = match shown {
            WorkShown::Claimed(claimed_work) => claimed_work,
            WorkShown::Proven => {
                self.tree.insert_proven(entry);
                return Ok(());
            }
        };
        if self.tree.is_full() {
            let pool = &self.session.pool;
            self.tree
                .release_absent_peers(|peer| pool.address_of(peer).is_some());
        }
        let (in_flight, received) = (&self.in_flight, &self.received);
        let stored_side_blocks = &self.stored_side_blocks;
        self.tree.insert_sparing(entry, claimed_work, |block_hash| {
            in_flight.is_requested(block_hash)
                || received.contains_key(block_hash)
                || stored_side_blocks.contains_key(block_hash)
        })
    }

    /// The proof of work of `hashed`, then the rules that read its branch.
    fn check_header_rules(
        &mut self,
        hashed: &HashedHeader,
        height: u32,
    ) -> Result<(), HeaderSyncError> {
        let (header, block_hash) = (hashed.header(), hashed.block_hash());
        let network = self.session.request.chain.p2p_network();
        check_proof_of_work_of_hashed(hashed, network).map_err(|error| {
            HeaderSyncError::HeaderChain(HeaderChainError::InvalidProofOfWork { height, error })
        })?;
        let parent_hash = header.previous_block_hash;
        let last_walk = self.header_intake.last_walk.take();
        let walk = last_walk
            .filter(|walk| walk.last_block() == parent_hash)
            .unwrap_or_else(|| BranchWalk::from(parent_hash));
        let Some(ancestry) = BranchAncestry::along(walk, &self.active, &self.tree) else {
            return Err(not_continuous(header, &self.active));
        };
        let verdict = self.header_rules.check_header_along(&ancestry, header);
        verdict.map_err(|refusal| HeaderSyncError::ContextRefused {
            height,
            block_hash,
            refusal,
        })?;
        let mut walk_so_far = ancestry.into_walk();
        walk_so_far.go_on_with(block_hash, *header);
        self.header_intake.last_walk = Some(walk_so_far);
        Ok(())
    }
}

/// Who gave a header, for its `bench` line: a peer, or this node's own interface.
struct HeaderSource(Option<PeerId>);

impl fmt::Display for HeaderSource {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Some(peer) => write!(formatter, "peer={}", peer.number()),
            None => formatter.write_str(SUBMITTED_SOURCE),
        }
    }
}

/// What speaks for a header that comes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WorkShown {
    /// The work of the last header of its message, which nothing proves before the blocks come.
    Claimed(ChainWork),
    /// Its branch was given twice, and has nearly as much work as the active chain ([`long_branches`]).
    Proven,
}

/// Said of a branch that ends at `height`, given by `peer`, and of which nothing is kept.
fn log_too_little_work(peer: PeerId, height: u32) {
    crate::log_debug!(
        LogCategory::Net,
        "Ignoring low-work chain (height={height}) from peer={}",
        peer.number()
    );
}

/// How many `headers` there are, for a height.
fn count_of(headers: &[BlockHeader]) -> u32 {
    u32::try_from(headers.len()).unwrap_or(u32::MAX)
}

/// The refusal of a header whose parent the node does not know, in a message whose headers must
/// follow one another: the "non-continuous headers sequence".
fn not_continuous(header: &BlockHeader, active: &ActiveChain) -> HeaderSyncError {
    let tip_hash = active
        .tip()
        .map_or(header.previous_block_hash, |tip| tip.block_hash);
    HeaderSyncError::HeaderChain(HeaderChainError::DoesNotExtendTip {
        height: active.tip_height().saturating_add(1),
        previous_block_hash: header.previous_block_hash,
        tip_hash,
    })
}

/// Blocks: what to ask for, from whom, and each one received.
impl<Set: UtxoState> Follower<'_, '_, Set> {
    /// The header of most work the node would connect, if it has more work than the active chain.
    fn best_wanted_header(&self) -> Option<BlockHash> {
        self.tree.most_work_above(self.active.tip_work())
    }

    /// Whether the bytes of `block_hash` are at hand: received, or stored.
    fn has_data(&self, block_hash: &BlockHash) -> bool {
        if self.received.contains_key(block_hash) {
            return true;
        }
        self.session.storage.as_ref().is_some_and(|storage| {
            storage
                .index()
                .entry(block_hash)
                .is_some_and(|entry| entry.block_position.is_some())
        })
    }

    /// Asks for the missing blocks of every branch of as much work as the active chain, or more, that a peer
    /// is known to have. A rival of the tip is not connected, but its block is at hand if the next one is
    /// built on it: the node then moves at once.
    fn request_missing_blocks(&mut self) {
        let started = Instant::now();
        let is_due = self.block_requests_pacing.take_turn(started);
        let connected = self.refresh_peer_chains();
        if !is_due {
            // The walk rests: the blocks that came since make room for the next ones all the same.
            if self.branch_walks.are_current(self.chain_moment()) {
                self.ask_along_walked_branches(&connected, Reach::Window);
            }
            return;
        }
        let peers_ends = self.wanted_ends_of(&connected, self.least_work_wanted());
        let moment = self.chain_moment();
        if !self.branch_walks.may_be_kept(moment, &peers_ends, started) {
            self.walk_wanted_branches(&peers_ends);
        }
        self.ask_along_walked_branches(&connected, Reach::Whole);
        self.branch_walks.pace(
            &mut self.block_requests_pacing,
            connected.len(),
            started,
            Instant::now(),
        );
    }

    /// The least work of a branch whose blocks are asked for. The headers of a trusted peer are kept whatever their work, and
    /// their blocks still wait for the work asked.
    fn least_work_wanted(&self) -> ChainWork {
        let tip_work = self.active.tip_work();
        tip_work.max(self.session.minimum_chain_work())
    }

    /// What the branches are walked on: the same tree and the same tip give the same branches.
    fn chain_moment(&self) -> ChainMoment {
        ChainMoment {
            tree_change: self.tree.change_count(),
            tip: self.active.tip().map(|tip| tip.block_hash),
        }
    }

    /// Walks back to the active chain each branch whose blocks the node asks for, that of most work then those of `peers_ends`, and
    /// keeps them until the next walk.
    fn walk_wanted_branches(&mut self, peers_ends: &[BlockHash]) {
        let mut walks = BranchWalks::starting_at(self.chain_moment(), Instant::now());
        let least_work = self.least_work_wanted();
        if let Some(best) = self.tree.most_work_from(least_work) {
            walks.walk_back_from(best, BranchStanding::MostWork, &self.tree, &self.active);
            for branch_end in peers_ends {
                walks.walk_back_from(
                    *branch_end,
                    BranchStanding::OfAPeer,
                    &self.tree,
                    &self.active,
                );
            }
        }
        self.branch_walks = walks;
    }

    /// Asks the `connected` peers for the blocks that are missing along the branches of the last
    /// walk, as far as `reach` goes.
    fn ask_along_walked_branches(&mut self, connected: &[PeerId], reach: Reach) {
        let mut walks = std::mem::take(&mut self.branch_walks);
        walks.pass_blocks_at_hand(|block_hash| self.has_data(block_hash));
        if reach == Reach::Whole {
            for walked in walks
                .branches()
                .filter(|walked| walked.leads_to_most_work())
            {
                self.look_for_a_late_block(&walks, walked, connected);
            }
        }
        let mut sources = self.sources_among(connected);
        // No branch is looked at while every peer owes all it may owe.
        if !sources.iter().all(BranchSource::is_busy) {
            for walked in walks.branches() {
                self.request_missing_blocks_of(&walks, walked, &mut sources, reach);
            }
        }
        self.branch_walks = walks;
    }

    /// The best block and the last one announced of each connected peer, when they have `least_work` or more, the most first.
    fn wanted_ends_of(&self, connected: &[PeerId], least_work: ChainWork) -> Vec<BlockHash> {
        let mut peers_ends: Vec<(ChainWork, BlockHash)> = Vec::new();
        for peers_end in connected
            .iter()
            .flat_map(|peer| self.peer_chains.ends_of(*peer))
        {
            let Some(entry) = self.tree.get(&peers_end) else {
                continue;
            };
            if entry.status == TreeStatus::Valid && entry.chain_work >= least_work {
                peers_ends.push((entry.chain_work, peers_end));
            }
        }
        peers_ends.sort_by_key(|(work, _)| std::cmp::Reverse(*work));
        peers_ends.into_iter().map(|(_, end)| end).collect()
    }

    /// Asks `sources` for every block of `walked`, within `reach`, that is neither at hand nor owed
    /// by a peer in time, each peer in one message, as long as one of them has room.
    fn request_missing_blocks_of(
        &mut self,
        walks: &BranchWalks,
        walked: &WalkedBranch,
        sources: &mut [BranchSource],
        reach: Reach,
    ) {
        let mut wanted = walked.blocks_within(reach).filter(|(_, block_hash)| {
            // Those on their way are told at once; the files hash a header to answer.
            !self.is_asked_in_time(block_hash) && !self.has_data(block_hash)
        });
        let Some(first_wanted) = wanted.next() else {
            return;
        };
        self.place_on_branch(sources, walks, walked);
        // Past the reach there may be another block to ask for.
        let may_be_single_on_tip = self.in_flight.is_empty()
            && walked.ends_within(reach)
            && walked.fork_height() == self.active.tip_height();
        let second_wanted = wanted.next();
        let is_single_on_tip = may_be_single_on_tip && second_wanted.is_none();
        let mut requests = BlockRequests::default();
        let from_the_first = std::iter::once(first_wanted)
            .chain(second_wanted)
            .chain(wanted);
        for (position, block_hash) in from_the_first {
            if !is_any_to_ask_from(sources, position) {
                break;
            }
            let wanted_block = self.wanted_block(position, block_hash);
            if let Some(peer) = take_source_of(sources, wanted_block) {
                requests.add(peer, block_hash);
            }
        }
        for (peer, block_hashes) in requests.by_peer() {
            self.request_blocks_of(peer, block_hashes, is_single_on_tip);
        }
    }

    /// Asks `peer` for `block_hashes` in one `getdata`, as the node gathers them, where a message
    /// each told the node from another node.
    fn request_blocks_of(
        &mut self,
        peer: PeerId,
        block_hashes: &[BlockHash],
        is_single_on_tip: bool,
    ) {
        let pool = &self.session.pool;
        let provides_compact = !pool.takes_no_payment()
            && pool
                .compact_state_of(peer)
                .is_some_and(|compact| compact.provides_compact_blocks);
        let is_asked_as_compact = is_single_on_tip && provides_compact;
        let mut entries = Vec::with_capacity(block_hashes.len());
        for block_hash in block_hashes {
            let mut entry = InventoryEntry::witness_block(*block_hash);
            if is_asked_as_compact {
                entry.kind = COMPACT_BLOCK_KIND;
            }
            entries.push(entry);
        }
        if !self.send_getdata_message(peer, entries) {
            return;
        }
        let asked_at = Instant::now();
        for block_hash in block_hashes {
            self.in_flight.request(*block_hash, peer, asked_at);
            if is_asked_as_compact {
                self.in_flight.note_asked_as_compact(block_hash, peer);
            }
        }
    }

    /// Sends `peer` a `getdata` of `entry`, for `block_hash`, and records the request.
    fn send_getdata(&mut self, peer: PeerId, block_hash: BlockHash, entry: InventoryEntry) {
        if self.send_getdata_message(peer, vec![entry]) {
            self.in_flight.request(block_hash, peer, Instant::now());
        }
    }

    /// Sends `peer` a `getdata` of `entries`; whether it was sent.
    fn send_getdata_message(&mut self, peer: PeerId, entries: Vec<InventoryEntry>) -> bool {
        let Ok(request) = InventoryList::new(entries) else {
            return false;
        };
        self.session
            .pool
            .send(peer, NetworkMessage::GetData(request))
    }

    /// The connected peers that may be asked for a block, the best block of each brought up to date
    /// with the headers known now.
    fn refresh_peer_chains(&mut self) -> Vec<PeerId> {
        let connected = self.session.pool.witness_peers();
        self.peer_chains
            .keep_connected(|peer| connected.contains(peer));
        let (active, tree) = (&self.active, &self.tree);
        let now_known = self.peer_chains.meet_unknown(|block_hash| {
            let is_active = active.height_of(block_hash);
            let active_work = is_active.and_then(|height| active.block_at(height));
            let in_tree = tree.get(block_hash).map(|entry| entry.chain_work);
            active_work.map(|block| block.chain_work).or(in_tree)
        });
        for peer in now_known {
            self.want_headers_once_known(peer);
        }
        connected
    }

    /// Each of the `connected` peers with what it may be asked for, on no branch yet
    /// ([`Follower::place_on_branch`]).
    fn sources_among(&self, connected: &[PeerId]) -> Vec<BranchSource> {
        let lent = self.lent_counts();
        let request_counts = self.in_flight.request_counts();
        let is_close_to_tip = self.is_close_to_the_present();
        let mut sources = Vec::with_capacity(connected.len());
        for peer in connected {
            let served = match self.session.pool.blocks_served_by(*peer) {
                Some(served) => Offer::Serves(served),
                None if is_close_to_tip => Offer::ItsAnnouncements,
                None => continue,
            };
            let best = self.peer_chains.best_of(*peer);
            let best_height = best.and_then(|best| self.height_and_work_of(&best));
            let own_count = request_counts.get(peer).copied().unwrap_or(0);
            let in_flight_count = own_count.saturating_add(lent.count_of(*peer));
            sources.push(BranchSource {
                peer: *peer,
                offer: served,
                best_height: best_height.map_or(0, |(height, _)| height),
                blocks_held: 0,
                room: MAX_BLOCKS_IN_FLIGHT_PER_PEER.saturating_sub(in_flight_count),
                is_late: self.late_block.is_late(*peer),
            });
        }
        sources
    }

    /// Notes how many blocks of `walked` each of `sources` is known to have, by its best block or by
    /// the last one it announced: the chain of that block leaves the branch there.
    fn place_on_branch(
        &self,
        sources: &mut [BranchSource],
        walks: &BranchWalks,
        walked: &WalkedBranch,
    ) {
        for source in sources {
            let ends = self.peer_chains.ends_of(source.peer).into_iter();
            let blocks_held = ends.map(|end| walks.blocks_up_to(&end, walked, &self.tree));
            source.blocks_held = blocks_held.max().unwrap_or(0);
        }
    }

    /// Whether the tip is less than twenty blocks old, the condition under which the node asks for
    /// a block the very peer that sends its header.
    fn is_close_to_the_present(&self) -> bool {
        let tip_time = self.active.tip().map_or(0, |tip| tip.header.time);
        let age_seconds = NodeClock::System
            .now()
            .seconds()
            .saturating_sub(i64::from(tip_time));
        age_seconds < DIRECT_FETCH_TIP_AGE_SECONDS
    }

    /// Forgets that `block_hash` was asked of `peer`: another peer will be asked.
    fn forget_request_from(&mut self, peer: PeerId, block_hash: &BlockHash) {
        self.in_flight.remove(block_hash, RemovalScope::Peer(peer));
        self.old_blocks.note_not_found(peer, block_hash);
    }

    fn forget_who_left(&mut self, peer: PeerId) {
        self.forget_requests_of(peer);
        self.header_sources.forget_announcer(peer);
    }

    /// Forgets every block asked of `peer`, compact blocks being rebuilt included; the blocks lent
    /// to it go back to the loan.
    fn forget_requests_of(&mut self, peer: PeerId) {
        self.header_intake.long_branches.forget(peer);
        self.header_intake.put_off.forget(peer);
        self.late_block.forget(peer);
        self.in_flight.forget_peer(peer);
        self.old_blocks.forget_peer(peer);
        if let Some(loan) = self.lent_loan() {
            loan.release_peer(peer);
        }
    }

    /// Leaves a peer late with a block it was asked for ([`crate::block_patience`]).
    fn leave_slow_peers(&mut self) {
        let now = Instant::now();
        self.session.pool.observe_receptions(BLOCK_TIMEOUT, now);
        let downloading_peer_count = self.in_flight.downloading_peer_count();
        let patience = self
            .session
            .pool
            .block_patience(BLOCK_TIMEOUT, downloading_peer_count, now);
        let Some((block_hash, peer)) = self.in_flight.first_overdue(patience, now) else {
            return;
        };
        // Another may have given it meanwhile: it is on the chain then, and no longer in the tree.
        let known = self.height_and_work_of(&block_hash);
        let height = known.map_or(0, |(height, _)| height);
        self.forget_requests_of(peer);
        let timeout = DownloadError::Timeout { height, block_hash };
        self.session
            .pool
            .drop_peer(peer, DropCause::Download(timeout));
    }

    /// The hash of a block of `header` that `peer` sent, when the block is to be taken: a block
    /// rebuilt from a compact block always is, since it was asked for.
    fn taken_block_hash(
        &mut self,
        peer: PeerId,
        header: &BlockHeader,
        delivery: Delivery,
    ) -> Option<BlockHash> {
        let block_hash = header.block_hash();
        let is_oldest_owed = self.in_flight.is_oldest_from(&block_hash, peer);
        if is_oldest_owed {
            self.late_block.note_giver(peer, Instant::now());
        }
        if delivery == Delivery::Compact {
            return Some(block_hash);
        }
        if self.in_flight.is_requested_from(&block_hash, peer) {
            if is_oldest_owed {
                self.session.pool.note_block_given(peer);
            }
            return Some(block_hash);
        }
        // Asked of another peer, who may never give it: the chain waits for it, whoever has it.
        if self.in_flight.is_requested(&block_hash) {
            return Some(block_hash);
        }
        self.takes_unrequested_block(peer, header, block_hash)
            .then_some(block_hash)
    }

    /// Whether a whole block of `header`, never asked of `peer`, is processed: a miner's or an
    /// explorer's node may push its blocks so.
    fn takes_unrequested_block(
        &mut self,
        peer: PeerId,
        header: &BlockHeader,
        block_hash: BlockHash,
    ) -> bool {
        let parent = self.height_and_work_of(&header.previous_block_hash);
        let Some((parent_height, parent_work)) = parent else {
            crate::log_debug!(
                LogCategory::Validation,
                "AcceptBlock FAILED (prev-blk-not-found): block {block_hash}, after {}",
                header.previous_block_hash
            );
            let unrequested = DownloadError::UnrequestedBlock {
                received: Some(block_hash),
            };
            let cause = DropCause::Download(unrequested);
            if self.session.pool.leave_unless_named(peer, cause) == PeerStanding::Left {
                self.forget_requests_of(peer);
            }
            return false;
        };
        let chain_work = parent_work.saturating_add(ChainWork::of_bits(header.bits));
        if chain_work < self.anti_dos_work_threshold() {
            crate::log_debug!(
                LogCategory::Validation,
                "AcceptBlockHeader: not adding new block header {block_hash}, missing anti-dos proof-of-work validation"
            );
            return false;
        }
        if let Err(refusal) = self.accept_header_from(Some(peer), header) {
            if let Some(reason) = refused_header_reason(&refusal) {
                crate::log_debug!(LogCategory::Validation, "AcceptBlock FAILED ({reason})");
            }
            self.leave_for_headers(peer, refusal);
            return false;
        }
        let is_known = self.has_data(&block_hash) || self.active.height_of(&block_hash).is_some();
        let furthest_height = self.active.tip_height().saturating_add(MIN_BLOCKS_TO_KEEP);
        !is_known
            && chain_work >= self.active.tip_work()
            && parent_height < furthest_height
            && chain_work >= self.session.minimum_chain_work()
    }

    /// The `bench` line of a whole block received, at the height its header has.
    fn note_block_received(&mut self, peer: PeerId, payload: &[u8]) {
        let Some(block_hash) = header_hash_of(payload) else {
            return;
        };
        let height = self.tree.get(&block_hash).map_or(0, |entry| entry.height);
        self.note_stage(
            block_hash,
            height,
            TipStage::BlockReceived,
            format_args!(" peer={}, {} bytes", peer.number(), payload.len()),
        );
    }

    /// The header of `payload`, a block that `peer` sent. One that was never asked for and does not read as a block to its end is
    /// dropped, as any message whose bytes do not read, and its sender kept: so is one shorter than a header.
    fn header_of_a_readable_block(&self, peer: PeerId, payload: &[u8]) -> Option<BlockHeader> {
        let drop_it = |error: &DecodeError| {
            let who = format!("peer={}", peer.number());
            let reason = reason_not_to_read(error);
            let line = line_of_unread_message("block", payload.len(), &reason, &who);
            crate::log_debug!(LogCategory::Net, "{line}");
        };
        let header = BlockHeader::decode(&mut ByteReader::new(payload))
            .inspect_err(drop_it)
            .ok()?;
        if self.in_flight.is_requested_from(&header.block_hash(), peer) {
            return Some(header);
        }
        BlockView::decode(&mut ByteReader::new(payload))
            .inspect_err(drop_it)
            .ok()?;
        Some(header)
    }

    /// Takes a block a peer sent, whole or rebuilt as `delivery` says: it must have been asked of
    /// that peer, pass the checks on receipt, and then waits to be connected.
    fn take_block(&mut self, peer: PeerId, payload: Vec<u8>, delivery: Delivery) {
        let Some(header) = self.header_of_a_readable_block(peer, &payload) else {
            return;
        };
        if let Some(block) = self.block_never_heard_of(&header) {
            self.take_block_never_heard_of(peer, &header, payload, block);
            return;
        }
        let Some(block_hash) = self.taken_block_hash(peer, &header, delivery) else {
            self.leave_for_mutated_copy(peer, &header, &payload, delivery);
            return;
        };
        let Some(entry) = self.tree.get(&block_hash).copied() else {
            return;
        };
        self.note_peer_has(peer, block_hash);
        let checked = self.check_on_receipt(payload, &block_hash, &entry);
        self.hold_checked_copy(peer, block_hash, checked, delivery);
    }

    /// Leaves `peer` if `payload`, a whole block the node does not process, is a mutated copy
    fn leave_for_mutated_copy(
        &mut self,
        peer: PeerId,
        header: &BlockHeader,
        payload: &[u8],
        delivery: Delivery,
    ) {
        let parent = self.height_and_work_of(&header.previous_block_hash);
        let Some((parent_height, _parent_work)) = parent else {
            return;
        };
        if !self.session.pool.is_running(peer) {
            return;
        }
        let block = CopiedBlock {
            chain: self.session.request.chain,
            height: parent_height.saturating_add(1),
            block_hash: header.block_hash(),
        };
        if let Some(mutated) = mutation_of_copy(payload, block) {
            self.refuse_on_receipt(peer, ReceiptFault::Mutated(mutated), delivery);
        }
    }

    /// Takes the block `copy` rebuilt from `peer`'s compact block, which its reconstruction decoded
    /// and found unmutated.
    fn take_rebuilt_block(&mut self, peer: PeerId, copy: ReceivedCopy) {
        let header = copy.decoded.block().header;
        let Some(block_hash) = self.taken_block_hash(peer, &header, Delivery::Compact) else {
            return;
        };
        let Some(entry) = self.tree.get(&block_hash).copied() else {
            return;
        };
        let checked = self.check_rebuilt_on_receipt(copy, &block_hash, &entry);
        self.hold_checked_copy(peer, block_hash, checked, Delivery::Compact);
    }

    /// A copy of `block_hash` from `peer` after its checks on receipt: held until its connection
    /// when it passed them, refused otherwise.
    fn hold_checked_copy(
        &mut self,
        peer: PeerId,
        block_hash: BlockHash,
        checked: Result<ReceivedCopy, ReceiptFault>,
        delivery: Delivery,
    ) {
        match checked {
            Ok(copy) => {
                if let (Delivery::Whole, Some(request)) =
                    (delivery, self.in_flight.request_of(&block_hash, peer))
                {
                    self.late_block
                        .note_block_received(request.sent_at.elapsed());
                }
                // Every request of a block that was stored is forgotten.
                self.in_flight.remove(&block_hash, RemovalScope::Everyone);
                self.session.pool.record_block_sender(block_hash, peer);
                let source = BlockSourcePeer {
                    sender: Some(peer),
                    delivery,
                };
                self.hold_received_block(block_hash, ReceivedBlock::new(copy, source));
            }
            Err(ReceiptFault::Download(DownloadError::UndecodableBlock {
                decode_error, ..
            })) => {
                // As if nothing had come: the peer still owes the block, and is late with it.
                crate::log_debug!(
                    LogCategory::Net,
                    "block {block_hash} from peer={} dropped: {}",
                    peer.number(),
                    reason_not_to_read(&decode_error)
                );
            }
            Err(refusal) => self.refuse_on_receipt(peer, refusal, delivery),
        }
    }

    /// The checks on receipt of the initial sync, on one decoding, along the block's branch: the
    /// bytes cut to the block, then BIP113 and BIP34.
    fn check_on_receipt(
        &self,
        payload: Vec<u8>,
        block_hash: &BlockHash,
        entry: &TreeHeader,
    ) -> Result<ReceivedCopy, ReceiptFault> {
        let expected = self.expected_block(block_hash, entry)?;
        check_copy_on_receipt(payload, &expected).map_err(receipt_fault_of)
    }

    /// The checks on receipt that remain for the block `copy` rebuilt from a compact block: BIP113
    /// and BIP34 along its branch ([`crate::receipt_check::check_rebuilt_copy`]).
    fn check_rebuilt_on_receipt(
        &self,
        copy: ReceivedCopy,
        block_hash: &BlockHash,
        entry: &TreeHeader,
    ) -> Result<ReceivedCopy, ReceiptFault> {
        let expected = self.expected_block(block_hash, entry)?;
        check_rebuilt_copy(copy, &expected).map_err(receipt_fault_of)
    }

    /// What the checks on receipt expect of the block `block_hash`, whose header is `entry`: its
    /// chain, and the facts its contextual rules read along its branch.
    fn expected_block(
        &self,
        block_hash: &BlockHash,
        entry: &TreeHeader,
    ) -> Result<ExpectedBlock, ReceiptFault> {
        let height = entry.height;
        let parent_hash = entry.header.previous_block_hash;
        let Some(ancestry) = BranchAncestry::ending_at(parent_hash, &self.active, &self.tree)
        else {
            return Err(ReceiptFault::RuleBroken(ReceiptRefusal::UnknownParent {
                height,
            }));
        };
        let network = network_parameters_of(self.session.request.chain);
        let facts =
            contextual_facts_along(&ancestry, network, height).map_err(ReceiptFault::RuleBroken)?;
        Ok(ExpectedBlock {
            chain: self.session.request.chain,
            height,
            block_hash: *block_hash,
            contextual: Some(facts),
        })
    }

    /// Leaves the peer that sent a block refused on receipt, unless the block was rebuilt from its
    /// compact block
    fn refuse_on_receipt(&mut self, peer: PeerId, fault: ReceiptFault, delivery: Delivery) {
        if delivery == Delivery::Compact {
            self.refuse_rebuilt_on_receipt(peer, fault);
            return;
        }
        let sender = self.session.pool.address_of(peer);
        self.forget_requests_of(peer);
        match fault {
            ReceiptFault::Download(download_error) => {
                self.session
                    .pool
                    .drop_peer(peer, DropCause::Download(download_error));
            }
            ReceiptFault::Mutated(mutated) => {
                push_recent(
                    &mut self.session.refused_blocks,
                    RefusedBlock {
                        block: mutated.clone(),
                        verdict: BlockVerdict::MutatedCopy,
                        sender,
                    },
                );
                let cause = DropCause::MutatedBlock(mutated);
                let _standing = self.session.pool.leave_unless_never_banned(peer, cause);
            }
            ReceiptFault::Unmarked(refused) => {
                push_recent(
                    &mut self.session.refused_blocks,
                    RefusedBlock {
                        block: refused.clone(),
                        verdict: BlockVerdict::RefusedUnmarked,
                        sender,
                    },
                );
                self.session
                    .pool
                    .drop_peer(peer, DropCause::InvalidBlock(refused));
            }
            ReceiptFault::RuleBroken(refusal) => {
                if let Some(block_hash) = refusal.marked_block_hash() {
                    self.mark_invalid(&block_hash);
                }
                push_recent(
                    &mut self.session.refused_on_receipt,
                    BlockRefusedOnReceipt {
                        refusal: refusal.clone(),
                        sender,
                    },
                );
                self.session
                    .pool
                    .drop_peer(peer, DropCause::BlockRuleBroken(refusal));
            }
        }
    }

    /// A block rebuilt from `peer`'s compact block refused on receipt: the peer may have relayed it
    /// before checking it, and stays.
    fn refuse_rebuilt_on_receipt(&mut self, peer: PeerId, fault: ReceiptFault) {
        let ReceiptFault::RuleBroken(refusal) = fault else {
            return;
        };
        if let Some(block_hash) = refusal.invalid_block_hash() {
            self.forget_headers_sent_of_refused(&block_hash);
        }
        if let Some(block_hash) = refusal.marked_block_hash() {
            self.mark_invalid(&block_hash);
        }
        let sender = self.session.pool.address_of(peer);
        self.session
            .refused_on_receipt
            .push(BlockRefusedOnReceipt { refusal, sender });
    }

    /// Starts making the compact record of the held block `block_hash` on the storage's worker when
    /// the block extends the active tip. In a row of blocks, a small one is not worth waking it.
    fn prepare_record_ahead(&mut self, block_hash: &BlockHash) {
        let Some(preparer) = self.record_preparer.as_ref() else {
            return;
        };
        let parent_hash = self
            .tree
            .get(block_hash)
            .map(|entry| entry.header.previous_block_hash);
        let tip_hash = self.active.tip().map(|tip| tip.block_hash);
        if parent_hash.is_none() || parent_hash != tip_hash {
            return;
        }
        let Some(held) = self.received.get_mut(block_hash) else {
            return;
        };
        let is_small = held.copy.bytes.len() < SMALLEST_BLOCK_PREPARED_IN_A_ROW;
        if is_small && !self.in_flight.is_empty() {
            return;
        }
        match preparer.prepare(&held.copy.bytes) {
            Ok(record) => held.prepared = Some(record),
            Err(refusal) => crate::log_debug!(
                LogCategory::Bench,
                "block {block_hash} is compressed when stored: {refusal}"
            ),
        }
    }

    /// Marks `block_hash` invalid, with every descendant the tree holds.
    fn mark_invalid(&mut self, block_hash: &BlockHash) {
        self.session.mark_invalid(block_hash);
        self.tree.mark_invalid_with_descendants(block_hash);
        if let Some((_, chain_work)) = self.height_and_work_of(block_hash) {
            self.chain_alarms.best_refused.note(*block_hash, chain_work);
        }
        self.received.remove(block_hash);
        self.note_refused_ahead(block_hash);
    }

    /// Notes how far goes the chain refused with `block_hash`: up to the blocks after it that the node has, and that it was
    /// about to follow.
    fn note_chain_refused_with(&mut self, block_hash: &BlockHash) {
        for member in self.tree.with_descendants(block_hash) {
            if !self.has_data(&member) {
                continue;
            }
            if let Some((_, chain_work)) = self.height_and_work_of(&member) {
                self.chain_alarms.best_refused.note(member, chain_work);
            }
        }
    }
}

/// The batch of the one block `block_bytes`, `block_hash` at `height`.
///
/// # Errors
///
/// [`DownloadError::UndecodableBlock`] when the bytes hold no header: no copy checked at its
/// receipt is so short.
fn batch_of_one(
    block_bytes: Vec<u8>,
    block_hash: BlockHash,
    height: u32,
) -> Result<BlockBatch, FollowError> {
    let mut batch = BlockBatch::starting_at(height);
    match batch.push(block_bytes) {
        Ok(_named) => Ok(batch),
        Err(decode_error) => {
            let undecodable = DownloadError::UndecodableBlock {
                height,
                block_hash,
                decode_error,
            };
            Err(FollowError::Sync(SyncError::Download(undecodable)))
        }
    }
}

/// The fault on receipt of a copy its check refused.
fn receipt_fault_of(refusal: CopyRefusal) -> ReceiptFault {
    match refusal {
        CopyRefusal::NotTheBlock(download_error) => ReceiptFault::Download(download_error),
        CopyRefusal::Mutated(mutated) => ReceiptFault::Mutated(mutated),
        CopyRefusal::Unmarked(refused) => ReceiptFault::Unmarked(refused),
        CopyRefusal::RuleBroken(broken) => ReceiptFault::RuleBroken(broken),
    }
}

/// Why a block was refused on receipt.
enum ReceiptFault {
    /// The bytes are not the block asked for.
    Download(DownloadError),
    /// The copy is mutated.
    Mutated(InvalidBlock),
    /// The block breaks a rule: it is never marked.
    Unmarked(InvalidBlock),
    /// The block breaks BIP113 or BIP34.
    RuleBroken(ReceiptRefusal),
}

/// The chain of most work.
impl<Set: UtxoState> Follower<'_, '_, Set> {
    /// The branch to the block of most work whose blocks are all at hand, if it beats the active
    /// chain.
    fn best_connectable_branch(&mut self) -> Option<Branch> {
        while let Some(best) = self.connectable.best_rival_of(&self.active) {
            let Some(branch) = self.tree.branch_to(&best, &self.active) else {
                self.connectable.give_up(&[best], BranchFault::Invalid);
                continue;
            };
            let Some((position, fault)) = self.first_fault_of(&branch) else {
                return Some(branch);
            };
            let from_fault_on = branch.blocks.iter().skip(position);
            let given_up: Vec<BlockHash> = from_fault_on.map(|(hash, _)| *hash).collect();
            self.connectable.give_up(&given_up, fault);
        }
        None
    }

    /// The position of the first block of `branch` that cannot be connected, and why.
    fn first_fault_of(&self, branch: &Branch) -> Option<(usize, BranchFault)> {
        for (position, (block_hash, _)) in branch.blocks.iter().enumerate() {
            let entry = self.tree.get(block_hash);
            if entry.is_none_or(|entry| entry.status == TreeStatus::Invalid) {
                return Some((position, BranchFault::Invalid));
            }
            if !self.has_data(block_hash) {
                return Some((position, BranchFault::BytesGone));
            }
        }
        None
    }

    /// The block of a header off the active chain is in the block files, sent by `source`:
    /// connected before, in this session or an earlier one, or received and still waiting.
    fn note_stored_side_block(&mut self, block_hash: BlockHash, source: BlockSourcePeer) {
        self.stored_side_blocks.insert(block_hash, source);
        self.connectable
            .note_at_hand(block_hash, Arrival::Before, &self.tree, &self.active);
    }

    /// Writes to the block files the blocks just received that the best chain did not take, and
    /// keeps in memory those that it may take next ([`waiting_blocks`]).
    fn store_waiting_blocks(&mut self) -> Result<(), FollowError> {
        for block_hash in std::mem::take(&mut self.blocks_to_store) {
            let entry = self.tree.get(&block_hash);
            // A block on an invalid one will never connect.
            if entry.is_some_and(|entry| entry.status == TreeStatus::Valid) {
                self.store_waiting_block(&block_hash)?;
            }
        }
        self.trim_waiting_blocks();
        Ok(())
    }

    /// Lets go of the blocks received that need not wait in memory, less often the longer it takes
    /// to look at them all.
    fn trim_waiting_blocks(&mut self) {
        let started = Instant::now();
        let expectations = match self.block_requests_pacing.awaited_at() {
            None => Expectations::UpToDate,
            Some(_) => Expectations::PutOff,
        };
        if self.received.is_empty() || !self.memory_looks.take_turn(started, expectations) {
            return;
        }
        let tree = &self.tree;
        self.received.retain(|block_hash, _| {
            let entry = tree.get(block_hash);
            entry.is_some_and(|entry| entry.status == TreeStatus::Valid)
        });
        let active_work = self.active.tip_work();
        let mut waiting = Vec::with_capacity(self.received.len());
        for (block_hash, held) in &self.received {
            let Some(entry) = self.tree.get(block_hash) else {
                continue;
            };
            let is_on_better_branch = self.branch_walks.holds(block_hash);
            waiting.push(WaitingBlock {
                block_hash: *block_hash,
                standing: Standing::of_work(entry.chain_work, active_work, is_on_better_branch),
                height: entry.height,
                memory_bytes: held.memory_bytes,
            });
        }
        for block_hash in blocks_leaving_memory(waiting) {
            self.received.remove(&block_hash);
        }
        self.memory_looks.note_done(started, Instant::now());
    }

    /// Writes the block `block_hash`, received, unless it is in the files already.
    fn store_waiting_block(&mut self, block_hash: &BlockHash) -> Result<(), FollowError> {
        if self.stored_side_blocks.contains_key(block_hash) {
            return Ok(());
        }
        let Some(held) = self.received.get_mut(block_hash) else {
            return Ok(());
        };
        let storage = self
            .session
            .storage
            .as_mut()
            .ok_or(FollowError::NoStorage)?;
        let transaction_count = held.copy.decoded.block().transactions.len();
        storage
            .store_block_timed(
                block_hash,
                &held.copy.bytes,
                u32::try_from(transaction_count).unwrap_or(u32::MAX),
                held.prepared.take(),
            )
            .map_err(FollowError::Storage)?;
        let source = BlockSourcePeer {
            sender: held.sender,
            delivery: held.delivery,
        };
        self.note_stored_side_block(*block_hash, source);
        self.note_side_block_stored();
        Ok(())
    }

    /// Moves the active chain to the best connectable branch, as long as one has more work:
    /// disconnects down to the fork, then connects the branch block by block.
    fn activate_best_chain(&mut self) -> Result<(), FollowError> {
        if let Some(tip) = self.active.tip() {
            self.tip_news.start_from(tip.block_hash, tip.chain_work);
        }
        self.take_up_what_was_left_under_the_snapshot();
        while let Some(branch) = self.best_connectable_branch() {
            if !self.goes_back_to_the_fork_of(&branch)? {
                continue;
            }
            if self.active.tip_height() > branch.fork_height {
                self.start_branch_change(self.active.tip_work());
            }
            self.disconnect_down_to(branch.fork_height, LeftBlocks::ForABetterChain)?;
            self.tip_news.go_back_to(branch.fork_height);
            let mut height = branch.fork_height;
            for (block_hash, header) in branch.blocks {
                height = height.saturating_add(1);
                self.limit_pending_callbacks();
                if let Connection::Refused = self.connect(block_hash, header, height)? {
                    break;
                }
                // The publishers are told of the same tips as the peers, once the payments of the blocks left are back.
                if self.tip_news.is_all_told() {
                    self.bring_back_payments_of_left_blocks()?;
                    self.announce_tip();
                }
            }
        }
        // Whatever came of the most recent block, its connection is over: the requests that waited
        // for it are answered from what is served now.
        self.session.served.most_recent_block().settle();
        self.end_branch_change();
        // Published first: whoever is told of the tip may ask for it at once.
        let stop = self.tell_peers_where_the_chain_stops();
        self.bring_back_payments_of_left_blocks()?;
        match stop {
            ChainStop::OnAnotherTip => self.announce_tip(),
            ChainStop::OnTheTipTold => self.tell_connected_blocks(),
        }
        Ok(())
    }

    /// Decides whether the scripts of the block `hash`, the next one at `height`, are run ([`self::script_runs`]).
    fn decide_on_scripts(&mut self, hash: BlockHash, height: u32) {
        let consensus = self.session.request.chain.parameters().consensus();
        let chains = KnownChains {
            active: &self.active,
            tree: &self.tree,
            minimum_chain_work: self.session.minimum_chain_work(),
            spacing_seconds: consensus.target_spacing_seconds().get(),
        };
        self.script_runs.decide(NextBlock { hash, height }, &chains);
    }

    /// Disconnects the active chain's tip until it stands at `fork_height`, each block with its
    /// undo data read back from the disk; each block goes back to the tree, its data still stored.
    fn disconnect_down_to(
        &mut self,
        fork_height: u32,
        left: LeftBlocks,
    ) -> Result<(), FollowError> {
        if self.active.tip_height() <= fork_height {
            return Ok(());
        }
        // What the blocks connected earlier in this activation left, their tip lines and the
        // mempool's subscribers told, comes before their disconnection.
        self.finish_deferred_work()?;
        let Some(old_tip) = self.active.tip_as_chain_tip() else {
            return Ok(());
        };
        let validator = self.validator.take().ok_or(FollowError::NoStorage)?;
        // Shared, and cut where the chain is: the headers of the whole chain are not gone through for a block taken back.
        let mut block_times = validator.block_times().clone();
        let mut set = validator.finish().map_err(FollowError::Validation)?.set;
        let mut disconnected = Vec::new();
        let chain = self.session.request.chain.rule_chain();
        while self.active.tip_height() > fork_height {
            let Some((height, block)) = self.active.pop_tip() else {
                break;
            };
            let storage = self
                .session
                .storage
                .as_mut()
                .ok_or(FollowError::NoStorage)?;
            let decoded = storage
                .disconnect_block(&block.block_hash, chain, &mut set)
                .map_err(FollowError::Disconnect)?;
            let tip_line = log_disconnection(storage, &block.header.previous_block_hash, height);
            self.tip_log_lines.note(&tip_line, Instant::now());
            self.write_tip_log_lines(BlocksToCome::Some)?;
            let scripts = self.script_runs.passed_scripts_of(&block.block_hash);
            let transactions = left.return_after(disconnected.len());
            self.note_block_disconnected(&decoded, scripts, transactions)?;
            self.session.served.pop_active_block(self.active.tip_work());
            self.tell_interfaces_disconnected(height, block.block_hash, decoded);
            self.put_back_in_the_tree(&block, height);
            disconnected.push(block.block_hash);
        }
        self.tree.restore_jumps_from(&old_tip.block_hash);
        block_times.keep_below(self.active.tip_height().saturating_add(1));
        self.validator = Some(self.validator_on(set, block_times));
        self.rebuild_mining();
        crate::log_info!(
            "Reorganisation: from {} (height {}) back to the fork at height {}, {} blocks disconnected",
            old_tip.block_hash,
            old_tip.height,
            fork_height,
            disconnected.len()
        );
        push_recent(
            &mut self.reorganisations,
            Reorganisation {
                old_tip,
                fork_height,
                disconnected,
            },
        );
        Ok(())
    }

    /// The header of `block`, which left the chain at `height`, comes back whatever the tree holds: the way back to this
    /// branch.
    fn put_back_in_the_tree(&mut self, block: &ActiveBlock, height: u32) {
        self.tree.insert_past_the_bound(TreeHeader {
            header: block.header,
            height,
            chain_work: block.chain_work,
            status: TreeStatus::Valid,
            announced_by: None,
        });
        self.note_stored_side_block(block.block_hash, NO_PEER);
    }

    /// Connects the block `block_hash`, whose parent is the tip: validated by the `validation`
    /// crate's validator, stored with its undo data, made the tip ([`Follower::adopt_tip`]), then
    /// announced.
    fn connect(
        &mut self,
        block_hash: BlockHash,
        header: BlockHeader,
        height: u32,
    ) -> Result<Connection, FollowError> {
        let load_start = Instant::now();
        let Some(to_connect) = self.copy_to_connect(&block_hash, height)? else {
            return Ok(Connection::Refused);
        };
        let load = load_start.elapsed();
        let BlockToConnect {
            copy,
            sender,
            delivery,
            source,
            prepared,
            checked_rules,
            template_ahead,
        } = to_connect;
        let compact = self.compact_form_to_announce(&block_hash, &header, &copy.decoded);
        let new_tip = NewTip {
            height,
            block_hash,
            version: header.version,
            block_time: header.time,
            transaction_count: copy.decoded.block().transactions.len(),
        };
        let connected_block = self.block_for_its_readers(&copy.decoded);
        let batch = batch_of_one(copy.bytes, block_hash, height)?;
        let validation_start = Instant::now();
        self.hand_known_coins(copy.decoded.block(), height);
        let source_peer = BlockSourcePeer { sender, delivery };
        let decoded = (copy.decoded, checked_rules);
        self.decide_on_scripts(block_hash, height);
        let Some((batch, undo_records)) = self.validate_block(batch, decoded, source_peer)? else {
            return Ok(Connection::Refused);
        };
        self.note_scripts_passed(block_hash, height);
        let validation = validation_start.elapsed();
        let stored = self.store_block(&batch, &undo_records, &block_hash, prepared)?;
        let postprocess_start = Instant::now();
        let stored_block = StoredBlock {
            header,
            position: stored.position,
            decoded: connected_block.as_ref(),
        };
        self.adopt_tip(&stored_block, &new_tip, template_ahead)?;
        let postprocess = postprocess_start.elapsed();
        let sample = ConnectSample {
            source,
            load,
            validation,
            storing: stored.storing,
            postprocess,
        };
        self.note_connection(block_hash, height, &sample, &stored.parts);
        self.announce(height, header, compact.as_ref());
        self.log_tip(&new_tip);
        if let Some(block) = connected_block.as_ref() {
            self.tell_publishers_connected(height, block_hash, block);
        }
        if let Some(peer) = sender {
            self.reward_block_sender(peer, &block_hash);
        }
        Ok(Connection::Connected)
    }

    fn log_tip(&mut self, tip: &NewTip) {
        let line = tip_log_line(tip.height, &tip.block_hash, tip.transaction_count);
        self.tip_log_lines.note(&line, Instant::now());
    }

    /// The block decoded once, with the identifiers its decoding hashed, for those who read it after the validation: the
    /// mempool and the interfaces. `None` when there are none.
    fn block_for_its_readers(
        &self,
        decoded: &Arc<IdentifiedBlock>,
    ) -> Option<Arc<IdentifiedBlock>> {
        let has_readers = self.mempool.is_some() || self.interfaces.is_some();
        has_readers.then(|| Arc::clone(decoded))
    }

    /// The block `new_tip`, validated and kept as `stored` says, becomes the tip.
    fn adopt_tip(
        &mut self,
        stored: &StoredBlock<'_>,
        new_tip: &NewTip,
        template_ahead: Option<TemplateAhead>,
    ) -> Result<(), FollowError> {
        self.active.push(stored.header);
        self.session.pool.note_tip_time(stored.header.time);
        self.session.served.push_active_block(
            stored.header,
            stored.position,
            self.active.tip_work(),
        );
        let tree_before = self.tree.change_count();
        self.tree.remove(&new_tip.block_hash);
        self.branch_walks
            .note_connected(&stored.header, tree_before, self.tree.change_count());
        self.stored_side_blocks.remove(&new_tip.block_hash);
        self.connectable.note_connected(&new_tip.block_hash);
        // Failed once, and good after all: the fault was the machine's.
        self.false_blocks.forget(&new_tip.block_hash);
        self.connected_block_count = self.connected_block_count.saturating_add(1);
        self.let_go_of_templates_on_the_tip();
        // Closed from before the tip is told until the block has left it: nobody reads the mempool of one tip with the
        // other. The tip waits neither for the change nor for the template on it.
        let shared_mempool = self
            .mempool
            .as_ref()
            .map(|runtime| runtime.shared().clone());
        let closed_mempool = shared_mempool.as_ref().map(SharedMempool::close);
        if let Some(block) = stored.decoded {
            self.foretell_block(new_tip.block_hash, block, template_ahead.as_ref());
        }
        // Before the tip is told: whoever finds a block on it at that very moment must know whom to tell. The peers that
        // hear of the tip from this node are made ready too, once they are told ([`Follower::prepare_next_push`]).
        // On the way to another branch, nobody is told of the tip, nor finds a block on it.
        if self.tip_news.tells_a_tip_of(self.active.tip_work()) {
            self.make_every_peer_ready();
        }
        self.publish_connected_tip(new_tip.height);
        self.tip_published_at = Some((new_tip.block_hash, Instant::now()));
        self.tell_of_those_that_waited(&new_tip.block_hash, None);
        self.serve_template_ahead(template_ahead);
        let mut held_mempool = closed_mempool.map(ClosedMempool::change);
        self.note_block_connected(stored.decoded, held_mempool.as_deref_mut())?;
        drop(held_mempool);
        self.tell_of_those_that_waited(&new_tip.block_hash, shared_mempool.as_ref());
        log_update_tip(new_tip);
        Ok(())
    }

    /// Hands the validator the confirmed coins of the mempool's transactions that `block` spends,
    /// so that its connection reads only the others from the disk.
    fn hand_known_coins(&mut self, block: &Block, height: u32) {
        let Some(runtime) = self.mempool.as_ref() else {
            return;
        };
        let mempool = runtime.shared().read_in_a_turn();
        let mut known = Vec::new();
        let mut input_count = 0_usize;
        for transaction in block.transactions.iter().skip(1) {
            for input in &transaction.inputs {
                input_count = input_count.saturating_add(1);
                let Some(coin) = mempool.confirmed_coin(&input.previous_output) else {
                    continue;
                };
                known.push(known_coin_of(&input.previous_output, coin));
            }
        }
        drop(mempool);
        let Some(validator) = self.validator.as_mut() else {
            return;
        };
        let taken_count = validator.set_mut().take_known_coins(known);
        crate::log_debug!(
            LogCategory::Bench,
            "  - Coins from the mempool for block {height}: {taken_count} of {input_count} inputs"
        );
    }

    /// How to validate `block` at `height`, after the scripts the mempool ran.
    fn validation_plan_for(&self, block: &IdentifiedBlock, height: u32) -> BlockValidationPlan {
        let Some(runtime) = self.mempool.as_ref() else {
            return BlockValidationPlan::EveryThread;
        };
        let flags = self.script_rules_of(&block.block().header.block_hash(), height);
        let script_cache = runtime.shared().read_in_a_turn().shared_script_cache();
        script_cache.validation_plan_for(block, flags)
    }

    /// The rules that the scripts of the block `block_hash`, at `height`, are run under.
    fn script_rules_of(&self, block_hash: &BlockHash, height: u32) -> ScriptFlags {
        let network = self.session.request.chain.rule_chain();
        ScriptFlags::for_block(network, BlockHeight::new(height), block_hash)
    }

    /// The block `block_hash`, at `height`, was found valid: whether its scripts were run is remembered with their rules.
    fn note_scripts_passed(&mut self, block_hash: BlockHash, height: u32) {
        let rules = self.script_rules_of(&block_hash, height);
        self.script_runs.note_valid(block_hash, rules);
    }

    /// Validates the one block of `batch`, decoded as `decoded` with the rules of the check stage
    /// it passed before, if any.
    fn validate_block(
        &mut self,
        batch: BlockBatch,
        decoded: (Arc<IdentifiedBlock>, Option<CheckedRules>),
        source_peer: BlockSourcePeer,
    ) -> Result<Option<(BlockBatch, Vec<UndoRecord>)>, FollowError> {
        let plan = self.validation_plan_for(&decoded.0, batch.first_height());
        let received = ReceivedBatch {
            batch,
            decoded_blocks: Some(DecodedBlocks::with_checked_rules(vec![decoded])),
        };
        let validator = self.validator.as_mut().ok_or(FollowError::NoStorage)?;
        let validated = match &plan {
            BlockValidationPlan::ThisThreadWhileCheap(scripts_left) => validator
                .validate_batch_on_this_thread_while_cheap(
                    &received,
                    UndoRetention::Keep,
                    scripts_left,
                ),
            BlockValidationPlan::EveryThread => {
                validator.validate_batch(&received, UndoRetention::Keep)
            }
        };
        match validated {
            Ok(undo_records) => {
                let has_reused_rules = received
                    .decoded_blocks
                    .as_ref()
                    .is_some_and(|decoded_blocks| decoded_blocks.reused_rules_count() > 0);
                if has_reused_rules {
                    self.blocks_connected_with_checked_rules =
                        self.blocks_connected_with_checked_rules.saturating_add(1);
                }
                Ok(Some((received.batch, undo_records)))
            }
            Err(ChainError::InvalidBlock(invalid)) => {
                let block_hash = invalid.block_hash;
                // It passed its own checks before it was held: what fails now marks it.
                self.refuse_invalid_block(&block_hash, source_peer, invalid, BlockVerdict::Invalid);
                Ok(None)
            }
            Err(other_error) => Err(FollowError::Validation(other_error)),
        }
    }

    /// Stores the validated block of `batch` with its undo data and its record `prepared` ahead, if
    /// any, without its tip lines, which [`Follower::adopt_tip`] and the announcement write.
    fn store_block(
        &mut self,
        batch: &BlockBatch,
        undo_records: &[UndoRecord],
        block_hash: &BlockHash,
        prepared: Option<PreparedBlockRecord>,
    ) -> Result<ConnectionStore, FollowError> {
        let storing_start = Instant::now();
        let (Some(block_bytes), Some(record)) = (batch.blocks().first(), undo_records.first())
        else {
            return Err(FollowError::Sink(SinkError::UndoRecordsMismatch {
                first_height: batch.first_height(),
                block_count: batch.len(),
                record_count: undo_records.len(),
            }));
        };
        let storage = self
            .session
            .storage
            .as_mut()
            .ok_or(FollowError::NoStorage)?;
        // The tip is told before the disk has it. No more than one block waits: a node that catches up writes each at the next.
        let written = storage.write_what_was_put_off();
        written.map_err(|refusal| FollowError::Sink(SinkError::Storage(refusal)))?;
        storage.set_write_time(WriteTime::Later);
        let stored = store_block_and_undo(storage, block_hash, block_bytes, record, prepared);
        storage.set_write_time(WriteTime::AtOnce);
        let sample = stored.map_err(FollowError::Sink)?;
        if let Some(address_index) = storage.address_index() {
            let block = BlockConnected {
                connected: record.block(),
                block_hash: *block_hash,
            };
            address_index.add_connected(&[block]).map_err(|error| {
                let refusal = StorageError::AddressIndex(error.to_string());
                FollowError::Sink(SinkError::Storage(refusal))
            })?;
        }
        let position = storage
            .index()
            .entry(block_hash)
            .and_then(|entry| entry.block_position);
        if sample.block_record_origin == Some(BlockRecordOrigin::PreparedAhead) {
            self.block_records_prepared_ahead = self.block_records_prepared_ahead.saturating_add(1);
        }
        Ok(ConnectionStore {
            position,
            storing: storing_start.elapsed(),
            parts: sample,
        })
    }

    /// The block's own stage line, then `bench` lines of the connection and the store's parts below
    /// them, written once the miners are served ([`DeferredWork`]).
    fn note_connection(
        &mut self,
        block_hash: BlockHash,
        height: u32,
        sample: &ConnectSample,
        store_sample: &StoreSample,
    ) {
        self.note_stage(block_hash, height, TipStage::Connected, format_args!(""));
        self.probe_memory_after_connection();
        let bench_lines = BenchLines::of_the_log();
        if bench_lines == BenchLines::Dropped {
            self.connect_times.count(sample);
            self.store_times.count(store_sample);
            return;
        }
        let step = format!("block {height} connected");
        let lines = &mut self.deferred_work.bench_lines;
        lines.extend(self.connect_times.add(sample));
        lines.extend(self.store_times.add(store_sample));
        lines.push(crate::memory_owners::line_at(&step));
        lines.extend(process_lines_at(&step, bench_lines));
    }

    /// Sets the memory probe's gauges the follower owns once a block is connected: the line of every gauge
    /// ([`crate::memory_owners`]) is written with the block's other `bench` lines, once the miners are served.
    fn probe_memory_after_connection(&self) {
        if let Some(validator) = self.validator.as_ref() {
            let set = validator.set();
            let coins_bytes = set.cache_usage().unwrap_or_default().total_bytes();
            let engine_bytes = set.engine_resident_bytes().unwrap_or(0);
            crate::memory_owners::record(MemoryOwner::ActiveCoinsCache, coins_bytes);
            crate::memory_owners::record(MemoryOwner::ActiveEngine, engine_bytes);
            if let Some(statistics) = set.engine_statistics() {
                crate::disk_writes::take_engine_totals(ChainstateRole::Active, &statistics);
            }
        }
        if let Some(runtime) = self.mempool.as_ref() {
            let mempool = runtime.shared().read_in_a_turn();
            crate::memory_owners::record(MemoryOwner::Mempool, mempool.usage_bytes());
            let coins_bytes = mempool.confirmed_coins_usage_bytes();
            crate::memory_owners::record(MemoryOwner::MempoolCoins, coins_bytes);
        }
        if let Some(attached) = self.interfaces.as_ref() {
            let published_bytes = attached.published_chain().heap_bytes();
            crate::memory_owners::record_usize(MemoryOwner::PublishedChain, published_bytes);
        }
        if let Some(storage) = self.session.storage.as_ref() {
            let index_bytes = storage.index().heap_bytes();
            crate::memory_owners::record_usize(MemoryOwner::ActiveBlockIndex, index_bytes);
        }
        self.probe_chains_memory();
    }

    /// Sets the gauges of the chains the follower holds.
    fn probe_chains_memory(&self) {
        let chain_work_bytes = self.active.heap_bytes();
        crate::memory_owners::record_usize(MemoryOwner::FollowerChain, chain_work_bytes);
        let header_bytes = self.active.headers().heap_bytes();
        crate::memory_owners::record_usize(MemoryOwner::ActiveHeaderChain, header_bytes);
        let heights_bytes = self.active.block_heights().heap_bytes();
        crate::memory_owners::record_usize(MemoryOwner::BlockHeights, heights_bytes);
        let served_bytes = self.session.served.heap_bytes();
        crate::memory_owners::record_usize(MemoryOwner::ServedChain, served_bytes);
    }

    /// A block refused with `verdict`: marked invalid with its descendants when it is
    /// [`BlockVerdict::Invalid`], let go otherwise.
    fn refuse_invalid_block(
        &mut self,
        block_hash: &BlockHash,
        source_peer: BlockSourcePeer,
        invalid: InvalidBlock,
        verdict: BlockVerdict,
    ) {
        self.forget_headers_sent_of_refused(block_hash);
        match verdict {
            BlockVerdict::Invalid => {
                self.mark_invalid(block_hash);
                self.false_blocks.note(*block_hash);
                self.note_chain_refused_with(block_hash);
            }
            BlockVerdict::RefusedUnmarked | BlockVerdict::MutatedCopy => {
                self.received.remove(block_hash);
            }
        }
        let BlockSourcePeer { sender, delivery } = source_peer;
        let address = sender.and_then(|peer| self.session.pool.address_of(peer));
        push_recent(
            &mut self.session.refused_blocks,
            RefusedBlock {
                block: invalid.clone(),
                verdict,
                sender: address,
            },
        );
        let (Some(peer), Delivery::Whole) = (sender, delivery) else {
            return;
        };
        self.forget_requests_of(peer);
        // Whoever sees the peer leave finds the block told invalid.
        self.publish_off_chain();
        self.session
            .pool
            .drop_peer(peer, DropCause::InvalidBlock(invalid));
    }

    /// The compact form announced at the connection of `block_hash`: the one it was pushed under
    /// before its connection, when it is the most recent block; otherwise built under a fresh
    /// nonce. None for a block on the way to another branch, which is not announced.
    fn compact_form_to_announce(
        &self,
        block_hash: &BlockHash,
        header: &BlockHeader,
        decoded: &IdentifiedBlock,
    ) -> Option<HeaderAndShortIds> {
        let own_work = ChainWork::of_bits(header.bits);
        let tip_work = self.active.tip_work().saturating_add(own_work);
        if !self.tip_news.tells_a_tip_of(tip_work) {
            return None;
        }
        if let Some(recent) = self.session.served.most_recent_block().get(block_hash) {
            return Some(recent.compact().clone());
        }
        random_compact_nonce().and_then(|nonce| compact_block_of_identified(decoded, nonce))
    }

    /// What the node does once a block a peer sent is connected: out of the initial download with
    /// nothing else in flight, the peer as a high-bandwidth announcer of compact blocks.
    fn reward_block_sender(&mut self, peer: PeerId, block_hash: &BlockHash) {
        // The "no other block in flight": every request in flight is this block's.
        let is_only_block_in_flight =
            self.in_flight.request_count(block_hash) == self.in_flight.total_count();
        if is_only_block_in_flight && self.session.was_out_of_initial_download() {
            self.session.pool.select_high_bandwidth_announcer(peer);
        }
    }

    /// The block to connect, its bytes and its decoding: the ones received, or the ones stored,
    /// read back and checked again. `None` when the disk gives something else: a peer is asked for the block then.
    fn copy_to_connect(
        &mut self,
        block_hash: &BlockHash,
        height: u32,
    ) -> Result<Option<BlockToConnect>, FollowError> {
        if let Some(received) = self.received.remove(block_hash) {
            return Ok(Some(BlockToConnect {
                copy: received.copy,
                sender: received.sender,
                delivery: received.delivery,
                source: BlockSource::Memory,
                prepared: received.prepared,
                checked_rules: received.checked_rules,
                template_ahead: received.template_ahead,
            }));
        }
        let Some(copy) = self.stored_copy(block_hash, height)? else {
            return Ok(None);
        };
        let source_peer = self.stored_side_blocks.get(block_hash);
        let BlockSourcePeer { sender, delivery } = source_peer.copied().unwrap_or(NO_PEER);
        Ok(Some(BlockToConnect {
            copy,
            sender,
            delivery,
            source: BlockSource::Disk,
            prepared: None,
            checked_rules: None,
            template_ahead: None,
        }))
    }

    /// The stored block `block_hash`, at `height`. A damaged one is let go of, as if it had never come, and `None` is returned.
    fn stored_copy(
        &mut self,
        block_hash: &BlockHash,
        height: u32,
    ) -> Result<Option<ReceivedCopy>, FollowError> {
        let chain = self.session.request.chain.rule_chain();
        let storage = self
            .session
            .storage
            .as_mut()
            .ok_or(FollowError::NoStorage)?;
        let damage = match storage.read_block(block_hash) {
            Ok(bytes) => match check_received_copy(&bytes, chain, height, *block_hash) {
                Ok(decoded) => {
                    storage.forget_damaged_undo(block_hash);
                    let decoded = Arc::new(decoded);
                    return Ok(Some(ReceivedCopy { bytes, decoded }));
                }
                // It passed this check before it was stored.
                Err(altered) => altered.to_string(),
            },
            Err(error) if error.is_damage() => error.to_string(),
            Err(refusal) => return Err(FollowError::Storage(refusal)),
        };
        crate::log_warning!(
            "Block {block_hash} at height {height} is damaged on the disk ({damage}): a peer is asked for it again. If that happens more than once, test the disk."
        );
        storage.forget_damaged_block(block_hash);
        self.stored_side_blocks.remove(block_hash);
        Ok(None)
    }

    /// Tells the peers of the new tip, once out of the initial download and once it is better than the one they know;
    /// `compact` is its compact form, for the peers that asked for them.
    fn announce(&mut self, height: u32, header: BlockHeader, compact: Option<&HeaderAndShortIds>) {
        let new_block = NewBlock { height, header };
        let news = self.tip_news.take_with(new_block, self.active.tip_work());
        if news.is_empty() {
            self.timeline.forget(&header.block_hash());
            return;
        }
        self.tell_peers(&news, compact);
    }

    /// Tells the peers of a tip no better than the one they know, where the chain stops all the same.
    fn tell_peers_where_the_chain_stops(&mut self) -> ChainStop {
        let news = self.tip_news.take_rest();
        if news.is_empty() {
            return ChainStop::OnTheTipTold;
        }
        self.make_every_peer_ready();
        self.tell_peers(&news, None);
        ChainStop::OnAnotherTip
    }

    /// Tells the peers of `news`, the blocks that lead to the tip, itself the last.
    fn tell_peers(&mut self, news: &[NewBlock], compact: Option<&HeaderAndShortIds>) {
        let Some(NewBlock { height, header }) = news.last().copied() else {
            return;
        };
        let tip_facts = TipFacts {
            time_seconds: header.time,
            chain_work: self.active.tip_work(),
        };
        let block_hash = header.block_hash();
        let (active, tree) = (&self.active, &self.tree);
        let announced_before = self.session.announcement_count;
        self.session.announce_tip(
            tip_facts,
            news,
            &|known_block| tree.fork_height_of(&known_block, active),
            compact,
        );
        let peer_count = self
            .session
            .announcement_count
            .saturating_sub(announced_before);
        self.note_stage(
            block_hash,
            height,
            TipStage::Announced,
            format_args!(" to {peer_count} peers"),
        );
        self.timeline.forget(&block_hash);
    }
}

/// `MSG_CMPCT_BLOCK` (BIP152).
const COMPACT_BLOCK_KIND: bitcoin2050_p2p::message::InventoryKind =
    bitcoin2050_p2p::message::InventoryKind::from_bits(4);

/// Logs the new tip, the parent of a block disconnected at `height`, and gives its line of the tip log.
fn log_disconnection(
    storage: &crate::storage::NodeStorage,
    parent_hash: &BlockHash,
    height: u32,
) -> String {
    let parent_entry = storage.index().entry(parent_hash);
    let transaction_count = parent_entry.map_or(0, |entry| entry.transaction_count);
    let parent_height = height.saturating_sub(1);
    let count = usize::try_from(transaction_count).unwrap_or(usize::MAX);
    if let Some(entry) = parent_entry {
        log_update_tip(&NewTip {
            height: parent_height,
            block_hash: *parent_hash,
            version: entry.header.version,
            block_time: entry.header.time,
            transaction_count: count,
        });
    }
    tip_log_line(parent_height, parent_hash, count)
}

/// The worker that makes the compact records of the blocks held at the tip ahead of their store,
/// for a storage whose new files hold compact records.
fn record_preparer_for(storage: Option<&crate::storage::NodeStorage>) -> Option<RecordPreparer> {
    if !storage?.writes_compact_records() {
        return None;
    }
    match RecordPreparer::start() {
        Ok(preparer) => Some(preparer),
        Err(start_error) => {
            crate::log_warning!("{start_error}: blocks are compressed when stored");
            None
        }
    }
}

/// The state: written at an interval, and at shutdown.
impl<Set: UtxoState> Follower<'_, '_, Set> {
    /// Writes the state once its interval is over, once there are block files to prune, or once its coins cache nears its bound, as the
    /// node checks its cache after each block ([`crate::coins_cache`]).
    fn write_state_when_due(&mut self) -> Result<(), FollowError> {
        if self.state_writes.is_last_refused {
            // Refused to a request, which was told: the node stops with the same reason.
            return self.write_state(WriteCause::Checkpoint);
        }
        if self.cache_calls_for_write() {
            return self.write_state(WriteCause::CacheBound);
        }
        let is_interval_over =
            self.state_writes.last_at.elapsed() >= self.options.state_write_interval;
        if is_interval_over || self.is_room_for_blocks_gone() {
            return self.write_state(WriteCause::Checkpoint);
        }
        Ok(())
    }

    /// A state whose writes are to end the node is written before anybody is told of the block that calls for it.
    fn write_state_before_the_answers(&mut self) -> Result<(), FollowError> {
        let state = self.validator.as_ref().map(ChainValidator::set);
        if state.is_some_and(UtxoState::has_planned_crashes) {
            return self.write_state_when_due();
        }
        Ok(())
    }

    /// Whether the block files are past the target of the pruning, which waits for the state to be written: a node whose network was away takes
    /// hundreds of blocks in a few minutes. Looked at once for each tip.
    fn is_room_for_blocks_gone(&mut self) -> bool {
        let tip = self.active.tip_as_chain_tip();
        if tip == self.state_writes.room_looked_at {
            return false;
        }
        self.state_writes.room_looked_at = tip;
        tip.is_some_and(|tip| self.session.has_a_file_to_prune_at(tip))
    }

    /// Whether the state's coins cache nears its bound.
    fn cache_calls_for_write(&mut self) -> bool {
        let Some(validator) = self.validator.as_ref() else {
            return false;
        };
        if let Some(runtime) = self.mempool.as_ref() {
            let mempool = runtime.shared().read_in_a_turn();
            let mempool_usage_bytes = mempool.usage_bytes();
            let mempool_coins_bytes = mempool.confirmed_coins_usage_bytes();
            drop(mempool);
            self.session
                .cache_watch
                .note_mempool_usage(mempool_usage_bytes);
            self.session
                .cache_watch
                .note_mempool_coins(mempool_coins_bytes);
        }
        cache_calls_for_write(validator.set(), &mut self.session.cache_watch)
    }

    /// The storage made durable, then the state at the active tip.
    fn write_state(&mut self, cause: WriteCause) -> Result<(), FollowError> {
        let Some(tip) = self.active.tip_as_chain_tip() else {
            return Ok(());
        };
        let validator = self.validator.as_mut().ok_or(FollowError::NoStorage)?;
        let written = self
            .session
            .write_checkpoint_of(validator.set_mut(), tip, cause);
        self.state_writes.is_last_refused = written.is_err();
        written.map_err(FollowError::Sync)?;
        self.state_writes.last_at = Instant::now();
        self.state_write_count = self.state_write_count.saturating_add(1);
        self.publish_disk_usage();
        Ok(())
    }

    /// Runs until it is told to stop, then shuts down. Nobody is told anything more once the run is over, however it ended.
    fn run_to_the_end(mut self) -> Result<FollowReport<Set>, FollowError> {
        let outcome = self.run();
        self.detach_interfaces();
        outcome?;
        self.shut_down()
    }

    /// Gives the mempool to the next session, when this one ends for a snapshot to take its place.
    fn leave_mempool_for_a_snapshot(&mut self) {
        let interfaces = self
            .interfaces
            .as_ref()
            .map(interfaces::AttachedInterfaces::given);
        leave_for_a_snapshot(interfaces, self.mempool.take());
    }

    /// The shutdown: the storage and the state, then the storage once more, then the mempool and the
    /// peers. A node starts without these last two: refused, they are told and stop nothing.
    fn shut_down(mut self) -> Result<FollowReport<Set>, FollowError> {
        self.write_tip_log_lines(BlocksToCome::None)?;
        self.write_state(WriteCause::Checkpoint)?;
        self.session
            .flush_storage_again_at_the_end()
            .map_err(FollowError::Sync)?;
        if let Err(error) = self.write_mempool_file() {
            crate::log_error!("{error}: the next start asks its peers for the transactions");
        }
        self.session.write_peers_file_or_tell();
        let tip = self
            .active
            .tip_as_chain_tip()
            .ok_or(FollowError::NoStorage)?;
        let validator = self.validator.take().ok_or(FollowError::NoStorage)?;
        let set = validator.finish().map_err(FollowError::Validation)?.set;
        self.leave_mempool_for_a_snapshot();
        Ok(FollowReport {
            set,
            tip,
            initial_tip: self.initial_tip,
            connected_block_count: self.connected_block_count,
            reorganisations: self.reorganisations,
            refused_blocks: self.session.refused_blocks.clone(),
            refused_on_receipt: self.session.refused_on_receipt.clone(),
            dropped_peers: self.session.pool.dropped_peers().to_vec(),
            state_write_count: self.state_write_count,
            cache: self.session.cache_watch.report(),
            announcement_count: self.session.announcements_made(),
            compact_blocks_sent: self.session.compact_blocks_sent,
            compact_blocks_pushed_early: self.compact_blocks_pushed_early,
            blocks_connected_with_checked_rules: self.blocks_connected_with_checked_rules,
            // Filled by the caller, which holds the verifier.
            transactions_with_cached_scripts: 0,
            compact: self.compact_counts,
            block_records_prepared_ahead: self.block_records_prepared_ahead,
            inbound: self.session.pool.inbound_counts(),
            peers: self.session.pool.peer_summaries(),
        })
    }
}

/// The mempool and the transaction relay, when the node keeps them.
impl<Set: UtxoState> Follower<'_, '_, Set> {
    /// One turn of the relay: the initial download's state, the RPC's requests, the orphans, the
    /// announcements, the requests and the fee filters.
    fn relay_transactions(&mut self, turn: LoopTurn) {
        let Some(tip) = self.active.tip() else {
            return;
        };
        let has_left = self
            .session
            .has_left_initial_download(tip.header.time, tip.chain_work);
        if has_left {
            self.session
                .pool
                .set_initial_download(InitialDownloadState::Left);
            if let Some(storage) = &self.session.storage {
                storage.note_tip_reached();
            }
        }
        let Some(runtime) = self.mempool.as_mut() else {
            return;
        };
        runtime.set_initial_download(!has_left);
        runtime.note_turn(turn);
        let currency =
            chain_currency_for_fee_estimation(has_left, &tip, self.active.tip_height(), &self.tree);
        runtime.set_chain_currency(currency);
        let Some(validator) = self.validator.as_ref() else {
            return;
        };
        let chain = FollowerChainView {
            set: validator.set(),
            active: &self.active,
            chain: self.session.request.chain,
        };
        let mut state = NodeState {
            chain: &chain,
            pool: &mut self.session.pool,
        };
        runtime.tick(&mut state);
    }

    /// A transaction relay message from `peer`.
    fn take_relay_message(&mut self, peer: PeerId, message: TransactionRelayMessage) {
        let (Some(runtime), Some(validator)) = (self.mempool.as_mut(), self.validator.as_ref())
        else {
            return;
        };
        runtime.sync_peers(&self.session.pool);
        let chain = FollowerChainView {
            set: validator.set(),
            active: &self.active,
            chain: self.session.request.chain,
        };
        let mut state = NodeState {
            chain: &chain,
            pool: &mut self.session.pool,
        };
        runtime.take_message(peer, message, &mut state);
    }

    /// A block disconnected: its transactions wait to come back to the mempool.
    fn note_block_disconnected(
        &mut self,
        block: &IdentifiedBlock,
        scripts: BlockScripts,
        transactions: TransactionReturn,
    ) -> Result<(), FollowError> {
        if self.mempool.is_none() {
            return Ok(());
        }
        self.let_go_of_templates_on_the_tip();
        let height_under_it = self.active.tip_height();
        let Some(runtime) = self.mempool.as_mut() else {
            return Ok(());
        };
        match transactions {
            TransactionReturn::Expected => runtime.block_disconnected(block, scripts),
            TransactionReturn::EachUnderItsBlock => {
                runtime.block_refused(block, scripts, height_under_it)
            }
            TransactionReturn::GivenUp => runtime.block_left_for_good(block),
        }
        .map_err(FollowError::Mempool)
    }

    /// A block connected: the mempool loses what it confirms or conflicts with now; its subscribers
    /// hear of the block once the miners are served ([`DeferredWork`]).
    fn note_block_connected(
        &mut self,
        block: Option<&Arc<IdentifiedBlock>>,
        held_mempool: Option<&mut Mempool>,
    ) -> Result<(), FollowError> {
        let (Some(runtime), Some(block), Some(held_mempool)) =
            (self.mempool.as_mut(), block, held_mempool)
        else {
            return Ok(());
        };
        let height = self.active.tip_height();
        let follow_up = runtime
            .remove_for_block_from(held_mempool, block, height)
            .map_err(FollowError::Mempool)?;
        self.deferred_work
            .block_follow_ups
            .push((Arc::clone(block), follow_up));
        Ok(())
    }

    /// Before the loop: lets the payments that the last run left come back from now on. Until the last one is, the mempool says that it is not loaded.
    fn await_last_run(&mut self) {
        if let Some(runtime) = &self.mempool {
            runtime.shared().await_last_run();
        }
        self.begin_awaited_last_run();
        let (Some(runtime), Some(validator)) = (self.mempool.as_mut(), self.validator.as_ref())
        else {
            return;
        };
        runtime.bring_first_payments_back(&FollowerChainView {
            set: validator.set(),
            active: &self.active,
            chain: self.session.request.chain,
        });
    }

    /// Starts to bring them back, unless blocks that the node has are still to be connected: a payment that spends their coins would be refused, and
    /// forgotten. So starts a node whose coins are older than its block files.
    fn begin_awaited_last_run(&mut self) {
        let has_begun = self
            .mempool
            .as_ref()
            .is_some_and(MempoolRuntime::is_bringing_payments_back);
        if has_begun || !self.is_last_run_awaited() || self.best_connectable_branch().is_some() {
            return;
        }
        let Some(runtime) = self.mempool.as_mut() else {
            return;
        };
        let (Some(persistence), Some(validator)) =
            (self.session.persistence, self.validator.as_ref())
        else {
            runtime.shared().settle_last_run();
            return;
        };
        let chain = FollowerChainView {
            set: validator.set(),
            active: &self.active,
            chain: self.session.request.chain,
        };
        runtime.begin_payments_back(&persistence.mempool_file(), &chain);
    }

    fn is_last_run_awaited(&self) -> bool {
        self.mempool
            .as_ref()
            .is_some_and(|runtime| runtime.shared().is_last_run_awaited())
    }

    /// Writes the mempool from time to time, beside the state, while somebody mines on this node: killed, it finds the fees of its next blocks again. A
    /// full mempool written all day is twenty gigabytes, which nobody else has a use for.
    fn keep_mempool_file_when_due(&mut self) {
        let mining = self
            .interfaces
            .as_ref()
            .and_then(|attached| attached.mining());
        if !mining.is_some_and(MiningService::is_in_use) {
            return;
        }
        if let (Some(runtime), Some(persistence)) =
            (self.mempool.as_mut(), self.session.persistence)
        {
            runtime.keep_file_when_due(&persistence.mempool_file());
        }
    }

    /// Writes the mempool at shutdown, beside the state: not over the payments of the last run when the node stops before
    /// they are back.
    fn write_mempool_file(&mut self) -> Result<(), FollowError> {
        let is_last_run_awaited = self.is_last_run_awaited();
        let (Some(runtime), Some(persistence)) = (self.mempool.as_mut(), self.session.persistence)
        else {
            return Ok(());
        };
        runtime.flush_fee_estimates_at_shutdown();
        runtime.write_unheard_file_at_shutdown();
        if runtime.file() == KeptMempool::Unused || is_last_run_awaited {
            return Ok(());
        }
        runtime
            .write_file(&persistence.mempool_file())
            .map_err(FollowError::MempoolFile)
    }

    /// The payments of the blocks that left the chain come back to the mempool, once those that take their place are connected.
    fn bring_back_payments_of_left_blocks(&mut self) -> Result<(), FollowError> {
        let has_some_to_return = self
            .mempool
            .as_ref()
            .is_some_and(MempoolRuntime::has_payments_to_return);
        if !has_some_to_return || self.validator.is_none() {
            return Ok(());
        }
        // One started since the new tip was told knows none of their coins: it would come to nothing.
        self.let_go_of_templates_on_the_tip();
        let (Some(runtime), Some(validator)) = (self.mempool.as_mut(), self.validator.as_ref())
        else {
            return Ok(());
        };
        let chain = FollowerChainView {
            set: validator.set(),
            active: &self.active,
            chain: self.session.request.chain,
        };
        runtime
            .after_activation(&chain)
            .map_err(FollowError::Mempool)
    }
}

/// A confirmed coin of the mempool in the engine's form.
fn known_coin_of(
    outpoint: &bitcoin2050_primitives::OutPoint,
    coin: &crate::mempool::chain_view::ChainCoin,
) -> (
    bitcoin2050_utxo_store::OutPoint,
    bitcoin2050_utxo_store::Coin,
) {
    let engine_outpoint = bitcoin2050_utxo_store::OutPoint {
        txid: *outpoint.txid.as_hash().as_bytes(),
        output_index: outpoint.output_index,
    };
    let engine_coin = bitcoin2050_utxo_store::Coin {
        height: coin.height,
        is_coinbase: coin.is_coinbase,
        amount_sats: coin.amount_sats,
        script_pubkey: coin.script_pubkey.as_slice().into(),
    };
    (engine_outpoint, engine_coin)
}

/// What the log does with the lines of the `bench` category.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BenchLines {
    Taken,
    Dropped,
}

impl BenchLines {
    /// What the node's log does with them now.
    fn of_the_log() -> Self {
        if crate::logging::is_logging(Some(LogCategory::Bench), crate::logging::LogLevel::Debug) {
            Self::Taken
        } else {
            Self::Dropped
        }
    }
}

/// The lines of the process at `step`: its threads and descriptors, then its writes. None for a log
/// that drops them: counting the threads and the descriptors opens two lists of the system, and
/// each block of a long chain would wait for them.
fn process_lines_at(step: &str, bench_lines: BenchLines) -> Vec<String> {
    match bench_lines {
        BenchLines::Dropped => Vec::new(),
        BenchLines::Taken => vec![
            crate::connection_threads::line_at(step),
            crate::disk_writes::line_at(step),
        ],
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;
    use std::time::Duration;

    use bitcoin2050_primitives::{BlockHash, Hash256};
    use bitcoin2050_validation::chain::ChainTip;

    use super::{
        BenchLines, FollowError, StopRequest, is_stop_due, leave_for_a_snapshot, process_lines_at,
    };
    use crate::chain::ChainName;
    use crate::follow::interfaces::NodeInterfaces;
    use crate::mempool::options::MempoolOptions;
    use crate::mempool_runtime::MempoolRuntime;
    use crate::services::chain_view::PublishedChain;
    use crate::services::requests::LocalRequests;
    use crate::snapshot_switch::AskedSwitch;
    use crate::sync::NetworkActivity;

    /// The bound the tests give a stop: far above the instants they ask about.
    const BOUND: Duration = Duration::from_secs(60);

    fn empty_mempool() -> MempoolRuntime {
        MempoolRuntime::with_options(MempoolOptions::default())
    }

    /// A session in its first download, whose requests nobody reads once it is over.
    fn session_that_ended() -> NodeInterfaces {
        let requests = LocalRequests::new();
        let (events_sender, _nobody_reads) = mpsc::channel();
        requests.attach_during_initial_sync(events_sender);
        NodeInterfaces {
            chain: PublishedChain::new(ChainName::Regtest, None),
            requests,
            mining: None,
            notifications: Vec::new(),
        }
    }

    /// The next session takes the requests when it sees that nobody does: left to a session that is over, they would be answered by nobody until the
    /// headers of the network are there, and a stop would be lost.
    #[test]
    fn breaking_a_first_download_that_ends_for_a_snapshot_leaves_its_requests() {
        let interfaces = session_that_ended();
        let switch = interfaces.requests.snapshot_switch();
        let loading = switch.start_loading().unwrap();
        loading.ask(AskedSwitch {
            base: ChainTip {
                height: 1,
                block_hash: BlockHash::from_hash(Hash256::from_bytes([7; 32])),
            },
            activity: NetworkActivity::Active,
        });

        leave_for_a_snapshot(Some(&interfaces), Some(empty_mempool()));

        assert!(!interfaces.requests.is_attached());
        assert!(switch.take_mempool().is_some());
    }

    /// One that ends because the node stops keeps nothing for another.
    #[test]
    fn neutral_a_session_that_ends_for_good_leaves_nothing_to_another() {
        let interfaces = session_that_ended();

        leave_for_a_snapshot(Some(&interfaces), Some(empty_mempool()));

        assert!(interfaces.requests.is_attached());
        let kept = interfaces.requests.snapshot_switch().take_mempool();
        assert!(kept.is_none());
    }

    #[test]
    fn passing_a_log_that_takes_the_bench_lines_has_those_of_the_process() {
        let lines = process_lines_at("a step", BenchLines::Taken);

        assert_eq!(lines.len(), 2);
        assert!(lines[0].starts_with("connections at a step: "));
        assert!(lines[1].starts_with("written at a step: "));
    }

    /// Each block connected would open two lists of the system for lines that nobody reads.
    #[test]
    fn neutral_a_log_that_drops_the_bench_lines_has_none_made_of_the_process() {
        let no_line: [String; 0] = [];
        assert_eq!(process_lines_at("a step", BenchLines::Dropped), no_line);
    }

    /// A stop requested ends following at once, whatever the time.
    #[test]
    fn passing_a_requested_stop_ends_following() {
        let stop = StopRequest::new();

        stop.request();

        assert_eq!(is_stop_due(&stop, BOUND, Duration::ZERO), Ok(true));
    }

    /// A stop never requested is an error once its bound passed: a test waiting for an event that
    /// never came fails instead of hanging.
    #[test]
    fn breaking_a_stop_not_requested_within_its_bound_is_an_error() {
        let stop = StopRequest::new();

        let verdict = is_stop_due(&stop, BOUND, BOUND);

        assert_eq!(
            verdict,
            Err(FollowError::StopNotRequested { within: BOUND })
        );
    }

    /// Before the request and within the bound, following goes on.
    #[test]
    fn neutral_a_stop_not_yet_requested_lets_following_go_on() {
        let stop = StopRequest::new();
        let just_within = BOUND.checked_sub(Duration::from_millis(1)).unwrap();

        let verdict = is_stop_due(&stop, BOUND, just_within);

        assert_eq!(verdict, Ok(false));
    }

    /// The request is made on one handle, the one the peer's thread holds, and seen on the other,
    /// the follower's.
    #[test]
    fn inverse_a_request_made_on_a_clone_is_seen_by_the_original() {
        let follower_handle = StopRequest::new();
        let peer_handle = follower_handle.clone();

        peer_handle.request();

        assert!(follower_handle.is_requested());
    }

    /// A request made by the time the bound passed stops following without an error: the request
    /// decides before the clock.
    #[test]
    fn derived_the_request_decides_before_the_bound() {
        let stop = StopRequest::new();

        stop.request();

        assert_eq!(is_stop_due(&stop, BOUND, BOUND), Ok(true));
    }

    /// Two handles are equal exactly when they share one request, which keeps
    /// [`super::FollowUntil`] comparable.
    #[test]
    fn derived_handles_are_equal_only_when_they_share_one_request() {
        let stop = StopRequest::new();

        let same_request = stop.clone();

        assert_eq!(stop, same_request);
        assert_ne!(stop, StopRequest::new());
    }
}
