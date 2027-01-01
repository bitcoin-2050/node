//! The sync of a chain from its peers, up to a tip named by its height and hash.

use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::sync_channel;
use std::time::Duration;
use std::{fmt, thread};

use crate::validation_options::ValidationOptions;
use bitcoin2050_consensus::MAX_FUTURE_BLOCK_TIME_SECONDS;
use bitcoin2050_p2p::chunked_headers::ChunkedHeaders;
use bitcoin2050_p2p::constants::MAX_HEADERS_PER_MESSAGE;
use bitcoin2050_p2p::header_chain::{HeaderBudget, HeaderChain, HeaderChainError};
use bitcoin2050_p2p::message::{HeadersMessage, NetworkMessage};
use bitcoin2050_primitives::{BlockHash, BlockHeader, BlockView};
use bitcoin2050_validation::block_times::BlockTimes;
use bitcoin2050_validation::chain::{
    BatchLimits, BatchSource, ChainError, ChainTip, ChainValidator, FeedError, FeedTimes,
    InvalidBlock, ReceivedBatch, SourceWaker,
};
use bitcoin2050_validation::check::ReceiptChecks;
use bitcoin2050_validation::prepared_set::PreparedSet;
use bitcoin2050_validation::verify::{InputVerifier, VerificationTally};
use bitcoin2050_validation::{StageTimes, UndoRetention};

use crate::address_book::sources::sources_file_in;
use crate::address_book::{AddressBook, SeedReach, StrangerDialing};
use crate::address_index::{self, AlignmentError};
use crate::anchors_file::{
    ANCHORS_FILE_NAME, anchors_file_path, take_anchors_file, write_anchors_file,
};
use crate::archive::history_blocks::HistoryBlocks;
use crate::archive::served_history::ServedHistory;
use crate::arguments::{MANUAL_PRUNE_MEBIBYTES, PruneTarget, UtxoStateForm};
use crate::as_map::AsMap;
use crate::assume_valid::{AssumedValidVerifier, SharedAssumedHeight, last_assumed_valid_height};
use crate::ban_list::BanList;
use crate::block_download::{
    ChainEnd, CheckpointHeights, DownloadError, DownloadOptions, DownloadStop, HeaderChainBlocks,
    OwnBlockReader, OwnBlocks, OwnPlace, PoolDownload,
};
use crate::block_filter_index::PRUNE_LOCK_BUFFER;
use crate::block_rules::{CheckedDownloadError, ReceiptRefusal};
use crate::block_spill::{BlockSpill, SpillError};
use crate::blocks_to_store::{BlocksToStore, LeftAtTheTip, StoringRule};
use crate::blocks_wanted::BlocksWanted;
use crate::cache_flush::{
    AfterCheckpoint, BoundedStore, CHECKPOINTS_WAITING, CacheBound, CacheFlushError,
    CheckpointPlan, OrderedCheckpoints, do_duties_until_hung_up, log_state_written,
};
use crate::chain::ChainName;
use crate::chain_work::{ChainWork, LowWorkGuard, work_between, work_of_chain};
use crate::chainstate_share::{ChainstateRole, ChainstateShare};
use crate::clock::Instant;
use crate::clock::signed_unix_seconds;
use crate::coin_answers::{AnswersMeanwhile, CoinQuestions, answering_meanwhile};
use crate::coin_store::{CoinReaders, CoinStoreOptions, FilesAtStart};
use crate::coin_writes::CoinWrites;
use crate::coins_cache::{CacheReport, CacheWatch, CoinsCacheBudget, MEBIBYTE_BYTES, WriteCause};
use crate::compact_block::HeaderAndShortIds;
use crate::compact_relay::{COMPACT_BLOCK_COMMAND, bip152_message};
use crate::dialer::Dialer;
use crate::dns_seeds::{HostResolver, SystemResolver, query_dns_seeds_together};
use crate::fixed_seeds::FixedSeeding;
use crate::genesis::{GENESIS_HEIGHT, genesis_block_bytes, load_genesis_block};
use crate::going_on_alone::{
    Absence, FAR_BEHIND_BLOCKS, GoingOnAlone, WithoutPeers, WorkAlone, longest_silence_with,
};
use crate::handshake::{HandshakeError, PeerHandshake};
use crate::header_rules::{ConsensusHeaderRules, NodeClock, network_parameters_of};
use crate::header_sync::{
    ChainLeftByPeer, HeaderChecks, HeaderProgress, HeaderSyncError, HeaderSyncReport, HeaderTarget,
    HeaderTimeouts, InvalidBlocks, has_connected_peer_before, sync_headers_from_pool,
};
use crate::header_sync_peers::{HEADERS_DOWNLOAD_TIMEOUT_BASE, InitialSyncProgress};
use crate::i2p::{I2pSettings, I2pWay};
use crate::invalidated_blocks::{INVALIDATED_BLOCKS_FILE_NAME, InvalidatedBlocks, UnreadableList};
use crate::last_blocks_check::{
    BlockFault, CheckMeans, CheckReach, CorruptedBlock, LastBlocks, LastBlocksCheck,
    check_tip_is_stored, reach_of_the_check,
};
use crate::lent_blocks::{LentBlocks, LoanRole};
use crate::lent_download::LentDownload;
use crate::listener::ListenError;
use crate::local_address::{LocalAddressPolicy, PortMapping};
use crate::logging::LogCategory;
use crate::lost_coins::{
    are_blocks_enough, holds_nothing, last_block_of_lost_coins, make_coins_again_on_request,
    make_lost_coins_again, tell_whether_the_blocks_are_enough,
};
use crate::memory_owners::MemoryOwner;
use crate::message_capture::{CaptureMode, MessageCapture};
use crate::mining::parameters::is_test_chain;
use crate::misbehaviour::{BlockVerdict, DropCause, DroppedPeer};
use crate::outbound_upkeep::OutboundTimings;
use crate::peer::PeerError;
use crate::peer_directions::{DnsSeeding, OnionReach, PeerDirections};
use crate::peer_endpoint::{PeerEndpoint, ReachableNetworks};
use crate::peer_permissions::PermissionLists;
use crate::peer_pool::{
    CandidateOrder, ConnectionError, DEFAULT_OUTBOUND_PEERS, NetworkSettings, OtherSources, PeerId,
    PeerPool, PeerSummary, PoolOptions,
};
use crate::peers_file::{PeersFileError, peers_file_path, read_peers_file, write_peers_file};
use crate::pending_state::PendingStateLoad;
use crate::reached_addresses::{ReachedAddresses, reached_file_in};
use crate::recent_history::push_recent;
use crate::reconciliation::ReconciliationMode;
use crate::reindex::{ASK_FOR_A_REBUILD, ReindexOptions};
use crate::self_check::SelfChecks;
use crate::served_blocks::RECENT_BLOCKS;
use crate::served_chain::{ActiveChainView, ServedChain};
use crate::services::chain_view::PublishedChain;
use crate::services::requests::LocalRequests;
use crate::services::sync_publication::{
    StateTipPublication, SyncPublication, SyncStanding, prune_mode_of,
};
use crate::shared_chain::EarlyEnd;
use crate::snapshot_chainstates::{ChainstatesError, read_snapshot_marker, read_state_base};
use crate::starting_over::ChainOnDisk;
use crate::state::{Checkpoint, StateError, UtxoState, cause_of_write};
use crate::state_form::CoinsLeftBehind;
use crate::storage::block_encoding::BlockEncoding;
use crate::storage::block_files::MAX_BLOCK_FILE_SIZE_BYTES;
use crate::storage::block_index::BlockPosition;
use crate::storage::every_block::{keeps_every_block, remember_what_was_asked};
use crate::storage::imported_blocks::ImportedBlocks;
use crate::storage::prune::{MIN_BLOCKS_TO_KEEP, PruneError, PruneReport, last_prunable_height};
use crate::storage::{
    DisconnectError, HOW_THE_INDEX_COMES_BACK, INDEX_LOG_FILE_NAME, NodeStorage, StorageError,
};
use crate::storage_sink::{BlocksPublication, SinkError};
use crate::storage_thread::{
    StorageThreadError, StoredBlocks, ThreadedStore, start_storage_thread_of,
};
use crate::swiftsync::serving::UndoSource;
use crate::tip_announcement::{
    Announcement, CompactBlockWish, InitialDownload, MAX_BLOCKS_TO_ANNOUNCE, MAX_TIP_AGE, NewBlock,
    PeerView, TipFacts, announcement_with_compact_blocks, blocks_to_announce, inventory_of_block,
};
use crate::tor::ServiceTarget;
use crate::tx_relay::TransactionRelayMode;
use crate::way_back::WayBack;

use self::refusals::PassRefusal;
use self::room_for_blocks::RoomForBlocks;

mod blocks_of_files;
mod chain_left;
mod refusals;
pub(crate) mod room_for_blocks;
mod stopping;
pub(crate) mod unread_blocks;

/// The directory of the blocks, their undo data and the block index, beside the state file: what
/// the node keeps in its data directory's `blocks/`.
pub const STORAGE_DIRECTORY_NAME: &str = "blocks";
/// The directory of the state on disk, beside the state file: the name for its coins database.
pub const CHAINSTATE_DIRECTORY_NAME: &str = "chainstate";

/// How long opening a connection may take: its own default.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// How long the version handshake may take
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(60);
/// How long a sync that ends at its target waits for the peers still connecting, to tell them its tip.
const OWED_TIPS_PATIENCE: Duration = Duration::from_secs(5);
/// How long one `headers` answer may take: 2,000 headers are 162 kB, which any peer that is not
/// stalling sends within a second; a minute leaves a loaded peer room.
pub const HEADERS_MESSAGE_TIMEOUT: Duration = Duration::from_secs(60);
/// How long a peer that owes blocks may send nothing before it is left: a silent peer is noticed in
/// a minute.
pub const BLOCK_TIMEOUT: Duration = Duration::from_secs(60);
/// Blocks asked for beyond the first block not handed over yet: the window.
pub const BLOCK_DOWNLOAD_WINDOW: NonZeroUsize = match NonZeroUsize::new(1_024) {
    Some(window_blocks) => window_blocks,
    None => NonZeroUsize::MIN,
};
/// Blocks in flight from one peer: its own per-peer limit.
pub const REQUEST_GROUP_BLOCKS: NonZeroUsize = match NonZeroUsize::new(16) {
    Some(request_group_blocks) => request_group_blocks,
    None => NonZeroUsize::MIN,
};

/// Where the peers come from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerSource {
    /// The operator's peers, tried in this order, and no other.
    Operator(Vec<PeerEndpoint>),
    /// The chain's DNS seeds, then the addresses the peers gossip.
    DnsSeeds,
    /// Either of the two above, with what else the operator says of the peers.
    Directed(Box<PeerDirections>),
    /// No peer of its own: the background chainstate's session borrows its blocks from the active
    /// chainstate's peers.
    ActiveChainstate,
}

impl PeerSource {
    /// How many addresses the operator names as the only peers.
    #[must_use]
    pub fn named_address_count(&self) -> usize {
        self.directions()
            .only
            .map_or(0, |addresses| addresses.len())
    }

    /// The same peers, and those of Tor that reach the node as `onion` says.
    #[must_use]
    pub fn reached_through(self, onion: OnionReach) -> PeerSource {
        let directions = PeerDirections {
            onion,
            ..self.directions()
        };
        PeerSource::Directed(Box::new(directions))
    }

    /// No peer, for a node that keeps to its disk: the files whose blocks the operator gives stay.
    #[must_use]
    pub fn with_the_files_alone(&self) -> PeerSource {
        let nobody = PeerSource::Operator(Vec::new());
        let block_files = self.directions().block_files;
        if block_files.is_empty() {
            return nobody;
        }
        PeerSource::Directed(Box::new(PeerDirections {
            block_files,
            ..nobody.directions()
        }))
    }

    /// The same peers, and those of I2P by the way of `settings`, if there is one.
    #[must_use]
    pub fn and_through_i2p(self, settings: Option<I2pSettings>) -> PeerSource {
        let directions = PeerDirections {
            i2p: settings,
            ..self.directions()
        };
        PeerSource::Directed(Box::new(directions))
    }

    /// The same peers, some of them with the permissions of `lists`.
    #[must_use]
    pub fn with_permissions(self, lists: PermissionLists) -> PeerSource {
        let directions = PeerDirections {
            permissions: lists,
            ..self.directions()
        };
        PeerSource::Directed(Box::new(directions))
    }

    /// The same peers, those that the node picks chosen by the networks of `map`.
    #[must_use]
    pub fn grouped_by(self, map: AsMap) -> PeerSource {
        let directions = PeerDirections {
            map: Some(map),
            ..self.directions()
        };
        PeerSource::Directed(Box::new(directions))
    }

    /// What the operator says of the peers.
    pub(crate) fn directions(&self) -> PeerDirections {
        match self {
            PeerSource::Operator(addresses) => PeerDirections {
                only: Some(addresses.clone()),
                dns_seeding: DnsSeeding::Off,
                ..PeerDirections::default()
            },
            PeerSource::DnsSeeds => PeerDirections::default(),
            PeerSource::Directed(directions) => (**directions).clone(),
            // Never dialled: the session borrows its blocks.
            PeerSource::ActiveChainstate => PeerDirections {
                only: Some(Vec::new()),
                dns_seeding: DnsSeeding::Off,
                ..PeerDirections::default()
            },
        }
    }
}

impl fmt::Display for PeerSource {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if *self == PeerSource::ActiveChainstate {
            return formatter.write_str("the active chainstate");
        }
        let directions = self.directions();
        match (&directions.only, directions.dns_seeding) {
            (Some(addresses), _) => {
                let mut named: Vec<String> = addresses.iter().map(ToString::to_string).collect();
                named.extend(directions.only_by_name.iter().map(|peer| peer.text.clone()));
                write!(formatter, "the peers named: [{}]", named.join(", "))?;
            }
            (None, DnsSeeding::Asked | DnsSeeding::AlwaysAsked) => {
                formatter.write_str("the DNS seeds")?;
            }
            (None, DnsSeeding::Off) => formatter.write_str("the peers already known")?,
        }
        let added_count = directions.added.len();
        let seed_node_count = directions.seed_nodes.len();
        if added_count + seed_node_count > 0 {
            write!(
                formatter,
                ", {added_count} added peers and {seed_node_count} seed nodes"
            )?;
        }
        Ok(())
    }
}

/// What becomes of a peer the operator named once its connection failed or ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NamedPeers {
    /// It is given up: a sync up to a named tip, and the test harnesses, end with its failure.
    DialledOnce,
    /// It is dialled again for ever: the daemon that follows the chain waits for its peers.
    DialledForEver,
}

/// How far the sync goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncTarget {
    /// Up to this block, named by its height and hash: a block of its chain found invalid ends the
    /// sync, since the tip can never be reached.
    Tip(ChainTip),
    /// Up to the end of the best valid chain the peers offer: a block found invalid is marked, with
    /// its descendants, and the sync goes on along another chain, or stops on the last valid block.
    BestChain,
}

/// Which chain, from which peers, how far.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncRequest {
    pub chain: ChainName,
    /// Where the peers come from.
    pub peers: PeerSource,
    /// How far.
    pub target: SyncTarget,
}

/// A block the validation refused during the sync, and who sent it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusedBlock {
    /// The block and the reason.
    pub block: InvalidBlock,
    /// Whether the block is invalid, or only the copy received.
    pub verdict: BlockVerdict,
    /// The peer that sent it, if known.
    pub sender: Option<PeerEndpoint>,
}

/// A block refused on receipt for a contextual rule (BIP113, BIP34) on the way to the best chain,
/// and who sent it: marked invalid, its sender left.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockRefusedOnReceipt {
    /// The block, the rule and the reason.
    pub refusal: ReceiptRefusal,
    /// The peer that sent it, if known.
    pub sender: Option<PeerEndpoint>,
}

/// How the sync runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncOptions {
    /// Whether the peers the operator named are given up.
    pub named_peers: NamedPeers,
    /// How the validation runs (the `validation` crate): its threads, its window, the set's sizing,
    /// and the size of each batch.
    pub assembly: ValidationOptions,
    /// How the blocks are asked for.
    pub download: DownloadOptions,
    /// How long opening the connection may take.
    pub connect_timeout: Duration,
    /// How long the version handshake may take.
    pub handshake_timeout: Duration,
    /// How long one `headers` answer may take.
    pub headers_message_timeout: Duration,
    /// Peers kept connected at once.
    pub outbound_peers: NonZeroUsize,
    /// The minimum work and the budget of headers below it, when not the chain's own.
    pub low_work: Option<LowWorkGuard>,
    /// The blocks and undo data kept, when the node prunes.
    pub prune: Option<PruneTarget>,
    /// Whether the scripts below the assumed-valid block are skipped.
    pub assume_valid: AssumeValid,
    /// Whether the coins left by the last run are taken.
    pub coins_at_start: CoinsAtStart,
    /// How old the last block may be for the node to leave its initial download.
    pub max_tip_age: Duration,
    /// The connection slots and the transport ([`crate::peer_pool::NetworkSettings`]): the slots,
    /// and v1 only unless the caller turns v2 on.
    pub network: NetworkSettings,
    /// The most the node sends in a day (`-maxuploadtarget`), in bytes; 0 for no limit.
    pub upload_limit_bytes: u64,
    /// Whether every message exchanged with a peer is kept on the disk ([`crate::message_capture`]).
    pub capture: CaptureMode,
    /// Whether the node offers its peers to reconcile their payments ([`crate::reconciliation`]).
    pub reconciliation: ReconciliationMode,
    /// Whether the node calls and answers others from the start (`-networkactive`).
    pub activity: NetworkActivity,
    /// The proxies of the connections the node opens.
    pub dialer: Dialer,
    /// The networks the node picks its peers on.
    pub reachable_networks: ReachableNetworks,
    /// Whether the onion services join them once Tor says the way.
    pub is_onion_wanted: bool,
    /// Whether the node relays transactions (its `version`'s relay flag, and the transaction
    /// `getdata` handed to the node's loop): on only when a mempool follows.
    pub transaction_relay: TransactionRelayMode,
    /// The bound of the state's coins cache, `-dbcache` share for its coins
    /// ([`crate::coins_cache`]); a state kept whole in memory has none.
    pub coins_cache: CoinsCacheBudget,
    /// How the state on the disk writes its coins, for those who test the node.
    pub coin_writes: CoinWrites,
    /// How the coins on the disk are read and kept.
    pub coin_store: CoinStoreOptions,
    /// How often the chain and the addresses are compared with themselves.
    pub self_checks: SelfChecks,
    /// Whether the addresses written in the program are used when nobody else gives any.
    pub fixed_seeding: FixedSeeding,
    /// The size of the block files: the usual one, or the small files of `-fastprune`.
    pub block_file_size: BlockFileSize,
    /// How a new storage directory writes its blocks and undo data: compact by default, or plain
    /// bytes.
    pub block_encoding: BlockEncoding,
    /// The last blocks verified at start, `-checkblocks` and `-checklevel`.
    pub last_blocks_check: LastBlocksCheck,
    /// Whether the operator asked for that check: the node then does not start when it cannot be
    /// made whole for want of memory.
    pub is_check_asked: bool,
    /// How far past the prune target the blocks that the wallets have not read may go before the sync waits for them: a
    /// test makes it smaller.
    pub most_unread_bytes: u64,
    /// The delays that keep the node's own connections useful, the ([`crate::outbound_upkeep`]); a
    /// test shortens them.
    pub outbound_timings: OutboundTimings,
}

/// Whether the node calls and answers others.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum NetworkActivity {
    #[default]
    Active,
    /// Nobody, until the operator says otherwise (`setnetworkactive`).
    Off,
}

/// The size of the block files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockFileSize {
    /// 128 MiB files.
    Standard,
    /// `-fastprune`: 64 KiB files, so that a test chain of small blocks spans several files and can
    /// be pruned; a larger block gets a file of its own.
    FastPrune,
}

/// `-fastprune` file size, 64 KiB.
const FAST_PRUNE_BLOCK_FILE_SIZE_BYTES: u32 = 0x1_0000;

impl BlockFileSize {
    /// The size a block file never reaches.
    #[must_use]
    pub const fn max_bytes(self) -> u32 {
        match self {
            BlockFileSize::Standard => MAX_BLOCK_FILE_SIZE_BYTES,
            BlockFileSize::FastPrune => FAST_PRUNE_BLOCK_FILE_SIZE_BYTES,
        }
    }
}

/// Whether the node skips the scripts below the assumed-valid block ([`crate::assume_valid`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssumeValid {
    /// The default: the chain's assumed-valid block.
    ChainDefault,
    /// The block of this hash, which its operator vouches for.
    Block(BlockHash),
    /// Every script run.
    Disabled,
}

/// What becomes of the coins that the last run left, at the start.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum CoinsAtStart {
    /// They are taken as they are.
    #[default]
    AsLeft,
    /// They are wiped, and made again from the blocks of the node.
    MadeAgain,
}

impl SyncOptions {
    /// What the headers of `chain` are measured against before they are kept: the chain's own
    /// floor and budget, unless [`SyncOptions::low_work`] says otherwise.
    #[must_use]
    pub fn low_work_guard(&self, chain: ChainName) -> LowWorkGuard {
        self.low_work
            .unwrap_or_else(|| LowWorkGuard::for_chain(chain))
    }

    /// How a state of the form of `Set` makes its coins again from the blocks. Those are known by their bytes alone before they are
    /// read: on the disk, no batch of them may bring more to the coins cache than its share, even at the worst.
    #[must_use]
    pub fn for_a_rebuild<Set: UtxoState>(&self) -> ReindexOptions {
        let mut assembly = self.assembly;
        match Set::FORM {
            Some(UtxoStateForm::Disk) => {
                assembly.batch_limits = self.coins_cache.batch_limits_within(assembly.batch_limits);
            }
            Some(UtxoStateForm::Memory) | None => {}
        }
        ReindexOptions {
            assembly,
            coins_cache: self.coins_cache,
            coin_writes: self.coin_writes,
        }
    }

    /// `thread_count` threads, the calling one included, batches within `batch_limits`, and the
    /// defaults of this module for the rest.
    #[must_use]
    pub fn with_threads(thread_count: NonZeroUsize, batch_limits: BatchLimits) -> SyncOptions {
        SyncOptions {
            named_peers: NamedPeers::DialledOnce,
            assembly: ValidationOptions::with_threads(thread_count, batch_limits),
            download: DownloadOptions::new(
                BLOCK_DOWNLOAD_WINDOW,
                REQUEST_GROUP_BLOCKS,
                BLOCK_TIMEOUT,
            ),
            connect_timeout: CONNECT_TIMEOUT,
            handshake_timeout: HANDSHAKE_TIMEOUT,
            headers_message_timeout: HEADERS_MESSAGE_TIMEOUT,
            outbound_peers: DEFAULT_OUTBOUND_PEERS,
            low_work: None,
            prune: None,
            assume_valid: AssumeValid::ChainDefault,
            coins_at_start: CoinsAtStart::AsLeft,
            max_tip_age: MAX_TIP_AGE,
            network: NetworkSettings::default(),
            upload_limit_bytes: 0,
            capture: CaptureMode::Off,
            reconciliation: ReconciliationMode::Off,
            activity: NetworkActivity::Active,
            dialer: Dialer::direct(),
            reachable_networks: ReachableNetworks::default(),
            is_onion_wanted: true,
            transaction_relay: TransactionRelayMode::Disabled,
            coins_cache: CoinsCacheBudget::default(),
            coin_writes: CoinWrites::default(),
            coin_store: CoinStoreOptions::default(),
            self_checks: SelfChecks::default(),
            fixed_seeding: FixedSeeding::default(),
            block_file_size: BlockFileSize::Standard,
            block_encoding: BlockEncoding::Compact,
            last_blocks_check: LastBlocksCheck::default(),
            is_check_asked: false,
            most_unread_bytes: unread_blocks::MOST_UNREAD_BYTES,
            outbound_timings: OutboundTimings::EXPECTED,
        }
    }
}

/// Where the node keeps its state, and how often it writes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Persistence {
    /// The state file: read back at the start if it exists, written at each checkpoint.
    pub state_file: PathBuf,
    /// Where the directory of the blocks is, when it is not beside the state file (`-blocksdir`).
    pub blocks_root: Option<PathBuf>,
    /// Blocks validated between two checkpoints; the tip is always one.
    pub checkpoint_interval_blocks: NonZeroUsize,
    /// The bytes of blocks since the last checkpoint that call for the next one however long the
    /// last write took, since there is then room to make on the disk.
    pub checkpoint_heavy_bytes: u64,
}

impl Persistence {
    /// The directory of the blocks, their undo data and the block index.
    #[must_use]
    pub fn storage_directory(&self) -> PathBuf {
        self.root_of_the_blocks().join(STORAGE_DIRECTORY_NAME)
    }

    /// The directory that holds that of the blocks.
    #[must_use]
    pub fn root_of_the_blocks(&self) -> &Path {
        match &self.blocks_root {
            Some(root) => root,
            None => self.state_directory(),
        }
    }

    /// The peers file, beside the state file ([`crate::peers_file`]).
    #[must_use]
    pub fn peers_file(&self) -> PathBuf {
        peers_file_path(self.state_directory())
    }

    /// The anchors file, beside the peers file.
    #[must_use]
    pub fn anchors_file(&self) -> PathBuf {
        anchors_file_path(self.state_directory())
    }

    /// The directory of the state on disk, the page engine ([`crate::paged_state`]), beside the
    /// state file: `chainstate/`.
    #[must_use]
    pub fn chainstate_directory(&self) -> PathBuf {
        self.state_directory().join(CHAINSTATE_DIRECTORY_NAME)
    }

    /// The file naming the chain of the state on disk, beside its directory.
    #[must_use]
    pub fn chain_marker_file(&self) -> PathBuf {
        self.state_directory()
            .join(crate::state::chain_marker_file_name())
    }

    /// The mempool file, beside the state file ([`crate::mempool::persistence`]).
    #[must_use]
    pub fn mempool_file(&self) -> PathBuf {
        self.state_directory()
            .join(crate::mempool::persistence::MEMPOOL_FILE_NAME)
    }

    pub(crate) fn state_directory(&self) -> &Path {
        self.state_file.parent().unwrap_or(Path::new("."))
    }
}

/// Why the sync stopped before the tip.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncError {
    /// No peer to connect to: no operator's peer given, no DNS seed answered.
    NoPeerAddress,
    /// The connection could not be opened.
    Connection(PeerError),
    /// The version handshake failed.
    Handshake(HandshakeError),
    /// The headers could not be synced to the tip.
    Headers(HeaderSyncError),
    /// A block could not be downloaded.
    Download(DownloadError),
    /// The validation refused a block or stopped on a fault (the `validation` crate's verdict).
    Validation(ChainError),
    /// The thread downloading the blocks stopped without its batches.
    DownloaderStopped,
    /// The state on disk could not be read or written.
    State(StateError),
    /// The blocks, their undo data or the block index could not be read or written.
    Storage(StorageError),
    /// A validated batch could not be kept.
    Sink(SinkError),
    /// A block broke a contextual block rule on receipt (BIP113, BIP34) on the way to a named tip,
    /// or the node failed to check it.
    RefusedOnReceipt(ReceiptRefusal),
    /// The peers file could not be read or written.
    PeersFile(PeersFileError),
    /// A block could not be taken back out of the state, to rewind it to the chain of most work.
    Disconnect(DisconnectError),
    /// The storage thread ended without handing the storage back.
    StorageThread(StorageThreadError),
    /// The thread that prunes and publishes after each write of the state ended without a word, or the
    /// system gave none.
    CheckpointThread,
    /// The oldest block files could not be pruned.
    Prune(PruneError),
    /// The state on disk stands past the tip asked for.
    CheckpointAboveTip {
        /// The last block the state holds.
        checkpoint: ChainTip,
        /// The tip asked for.
        tip: ChainTip,
    },
    /// The state on disk stands on a block the peer's chain does not hold at its height.
    CheckpointOffChain {
        /// The last block the state holds.
        checkpoint: ChainTip,
        /// The hash the peer's chain holds at that height, if it reaches it.
        found: Option<BlockHash>,
    },
    /// An address to listen on could not be bound.
    Listen(ListenError),
    /// The download's spill file could not be prepared ([`crate::block_spill`]).
    Spill(SpillError),
    /// The snapshot loading beside the headers failed ([`crate::pending_state`]), with the start's
    /// message.
    SnapshotLoad(String),
    /// The snapshot loaded beside the headers, but its state holds no checkpoint.
    LoadedStateWithoutCheckpoint,
    /// The sync ended with no validator made: a fault of the node's own order of steps.
    ValidatorNeverMade,
    /// The coins could not be made again from the blocks of the node, as its operator asked: the message says it whole.
    CoinsNotMadeAgain(String),
    /// The node was asked to stop before the tip: what the sync held is written
    /// (`sync/stopping.rs`).
    StopRequested,
    /// One of the last blocks does not verify at start ([`crate::last_blocks_check`]).
    CorruptedBlocks {
        /// The block, and what is wrong with it.
        block: Box<CorruptedBlock>,
        way_out: WayPastADamage,
    },
    /// The check of the last blocks that the operator asked for needs more memory than the coins
    /// cache has.
    NoRoomToVerify,
    /// The last block of the state is ahead of the clock: with a clock that late, the node would refuse the blocks that
    /// everybody takes.
    TipAheadOfTheClock,
    /// Another branch became the best chain from a block under the lowest one the node can go back to: neither the blocks
    /// under it nor the coins they spent are kept.
    NothingKeptUnder(NothingKeptUnder),
    /// The files that say how the chainstate started could not be read.
    Chainstates(ChainstatesError),
    /// The address index cannot follow the chain from the last block of the state: why, and what the
    /// owner of the node may do.
    AddressIndex(String),
    /// The blocks that the operator refused could not be read.
    InvalidatedBlocks(UnreadableList),
    /// The coins that the node is to go on with are those of a form that it left, and the blocks after them are gone.
    CoinsLeftBehind(CoinsLeftBehind),
    /// The node is to keep every block, and pruned before: nothing gives it back the blocks it no longer has.
    BlocksPruned(BlocksPruned),
    /// A session that borrows its blocks found the active chainstate's headers short of its target,
    /// or off it: they are taken again after a pause.
    SharedHeadersShort {
        /// The block the session goes to.
        target: ChainTip,
        /// The hash the active chainstate's headers hold at that height, if they reach it.
        found: Option<BlockHash>,
    },
}

/// What the owner of a node removes to go on past a block that is damaged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WayPastADamage {
    /// What goes to start over.
    chain: ChainOnDisk,
    /// Whether the node has every block: its coins alone are to be removed first.
    are_blocks_enough: bool,
    /// Whether the node was asked to keep every block: their index can then be made again from them.
    keeps_every_block: bool,
}

/// What a node says when one of its last blocks does not verify at start, and what its owner does then.
fn corrupted_blocks(block: &CorruptedBlock, way_out: &WayPastADamage) -> String {
    let WayPastADamage {
        chain,
        are_blocks_enough,
        keeps_every_block,
    } = way_out;
    if matches!(block.fault, BlockFault::NoBlockAtAll { .. }) {
        return format!(
            "{block}.\nIf the blocks are on another disk, plug it in; if they are in another folder, name it with -blocksdir. Then start again: nothing is lost.\nIf they are gone for good, delete {} too, leave the wallets, and start again: the node downloads and validates the chain anew.",
            chain.coins_alone()
        );
    }
    if !block.fault.is_damage() {
        return format!(
            "{block}.\nThe system refuses this file to the node: see who owns it, who may read it, and the disk it is on, then start again. Nothing tells that it is damaged."
        );
    }
    let index_without_it = if block.fault.is_unknown_to_the_index() {
        format!(
            "\n{INDEX_LOG_FILE_NAME} tells where each block is, and this one is not in it: the file was cut or lost, or is older than the coins."
        )
    } else {
        String::new()
    };
    if *keeps_every_block && !index_without_it.is_empty() {
        return format!("{block}.{index_without_it} {HOW_THE_INDEX_COMES_BACK}");
    }
    let coins_first = if *are_blocks_enough {
        format!(
            "\nOtherwise, remove {} first, leave the rest, and start again: this node has every block. It makes its coins again from them, and asks its peers for the one that is damaged. If it refuses again, start over.",
            chain.coins_alone()
        )
    } else {
        String::new()
    };
    format!(
        "{block}.{index_without_it}\nIf these files are a copy made while their node ran, nothing is lost: stop that node and copy its directory again.{coins_first}\nTo recover, remove the blocks and the chainstate, that is {chain}, leave the wallets, and start again: the node downloads and validates the chain anew."
    )
}

/// Said word for word as programs look for it.
fn clock_behind() -> String {
    format!(
        "The block database contains a block which appears to be from the future. This may be due to your computer's date and time being set incorrectly. Only rebuild the block database if you are sure that your computer's date and time are correct.\n{ASK_FOR_A_REBUILD}"
    )
}

/// The node cannot go back to where the best chain leaves its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NothingKeptUnder {
    /// The lowest block it can go back to.
    pub lowest_height: u32,
    /// What to remove to start over.
    pub chain: ChainOnDisk,
    /// Whether the best chain is without the block of the snapshot that the node started from.
    pub is_without_the_snapshot: bool,
}

impl fmt::Display for NothingKeptUnder {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "another branch has become the best chain, from a block under height {}: this node prunes, and keeps nothing to go back that far.\nTo follow it, stop the node, remove {}, leave the wallets, and start again: the node downloads and validates the chain anew.",
            self.lowest_height, self.chain
        )?;
        if self.is_without_the_snapshot {
            formatter.write_str(
                " Leave out `-snapshot` as well: it gives the coins of the branch left behind.",
            )?;
        }
        Ok(())
    }
}

/// The node no longer has every block of its chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlocksPruned {
    /// The last block it no longer has.
    pub last_height: u32,
    /// What to remove to have them all.
    pub chain: ChainOnDisk,
}

impl fmt::Display for BlocksPruned {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "this node pruned, and no longer has every block up to height {}: it cannot keep them all from now on, as -prune=0 asks.\nTo go on as before, start it with the value it had, or with -prune={MANUAL_PRUNE_MEBIBYTES}, which deletes nothing by itself. To have every block, stop the node, remove {}, leave the wallets, and start again: the node downloads and validates the chain anew.",
            self.last_height, self.chain
        )
    }
}

const STOPPED_BEFORE_THE_TIP: &str = "stopped before the tip, what the sync held written";

impl fmt::Display for SyncError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SyncError::NoPeerAddress => formatter.write_str("no peer address to connect to"),
            SyncError::Connection(peer_error) => write!(formatter, "connection: {peer_error}"),
            SyncError::Handshake(error) => write!(formatter, "handshake: {error}"),
            SyncError::Headers(header_error) => write!(formatter, "headers: {header_error}"),
            SyncError::Download(error) => write!(formatter, "download: {error}"),
            SyncError::Validation(error) => write!(formatter, "validation: {error}"),
            SyncError::DownloaderStopped => {
                formatter.write_str("the thread downloading the blocks stopped")
            }
            SyncError::State(state_error) => write!(formatter, "state: {state_error}"),
            SyncError::Storage(storage_error) => write!(formatter, "{storage_error}"),
            SyncError::Sink(sink_error) => write!(formatter, "storing: {sink_error}"),
            SyncError::RefusedOnReceipt(refusal) => write!(formatter, "on receipt: {refusal}"),
            SyncError::PeersFile(refusal) => formatter.write_str(&refusal.with_its_remedy()),
            SyncError::Disconnect(disconnect_error) => {
                write!(formatter, "rewinding the state: {disconnect_error}")
            }
            SyncError::StorageThread(lost) => write!(formatter, "{lost}"),
            SyncError::CheckpointThread => formatter
                .write_str("the thread that prunes after each write of the state ended abruptly"),
            SyncError::Prune(prune_error) => write!(formatter, "{prune_error}"),
            SyncError::CheckpointAboveTip { checkpoint, tip } => write!(
                formatter,
                "the state stands at height {}, past the tip {} at {}",
                checkpoint.height, tip.block_hash, tip.height
            ),
            SyncError::CheckpointOffChain { checkpoint, found } => {
                let place = PlaceInAChain::new(checkpoint, *found);
                write!(formatter, "the state stands on {place} of the peer")
            }
            SyncError::Listen(listen_error) => write!(formatter, "listening: {listen_error}"),
            SyncError::Spill(spill_error) => write!(formatter, "{spill_error}"),
            SyncError::SnapshotLoad(message)
            | SyncError::CoinsNotMadeAgain(message)
            | SyncError::AddressIndex(message) => formatter.write_str(message),
            SyncError::LoadedStateWithoutCheckpoint => {
                formatter.write_str("the snapshot loaded, but its state holds no checkpoint")
            }
            SyncError::ValidatorNeverMade => {
                formatter.write_str("the sync ended without a validator: the node's own fault")
            }
            SyncError::StopRequested => formatter.write_str(STOPPED_BEFORE_THE_TIP),
            SyncError::NothingKeptUnder(refusal) => write!(formatter, "{refusal}"),
            SyncError::CorruptedBlocks { block, way_out } => {
                formatter.write_str(&corrupted_blocks(block, way_out))
            }
            SyncError::NoRoomToVerify => formatter.write_str(NO_ROOM_TO_VERIFY),
            SyncError::TipAheadOfTheClock => formatter.write_str(&clock_behind()),
            SyncError::Chainstates(chainstates_error) => write!(formatter, "{chainstates_error}"),
            SyncError::InvalidatedBlocks(unreadable) => write!(formatter, "{unreadable}"),
            SyncError::BlocksPruned(refusal) => write!(formatter, "{refusal}"),
            SyncError::CoinsLeftBehind(refusal) => write!(formatter, "{refusal}"),
            SyncError::SharedHeadersShort { target, found } => {
                let place = PlaceInAChain::new(target, *found);
                write!(formatter, "the target is {place} of the active chainstate")
            }
        }
    }
}

impl std::error::Error for SyncError {}

/// A block, and what a chain holds in its place, for a message.
struct PlaceInAChain {
    block: ChainTip,
    held: Option<BlockHash>,
}

impl PlaceInAChain {
    fn new(block: &ChainTip, held: Option<BlockHash>) -> PlaceInAChain {
        PlaceInAChain {
            block: *block,
            held,
        }
    }
}

impl fmt::Display for PlaceInAChain {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ChainTip { block_hash, height } = self.block;
        write!(formatter, "{block_hash} at height {height}, ")?;
        match self.held {
            Some(held) => write!(formatter, "where {held} stands in the chain"),
            None => formatter.write_str("past the end of the chain"),
        }
    }
}

/// Where the wall time of a sync went, as the calling thread saw it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SyncWallTimes {
    /// Connecting and the version handshake, up to the first connected peer's.
    pub handshake: Duration,
    /// The header sync.
    pub headers: Duration,
    /// The genesis block, downloaded and checked, or the state read back from the disk.
    pub starting_point: Duration,
    /// Waiting for the download thread's next batch.
    pub waiting_for_blocks: Duration,
    /// Inside the validation, every batch added up.
    pub validating: Duration,
    /// Writing the checkpoints, the storage's flushes included.
    pub checkpoints: Duration,
    /// Storing the blocks and their undo data, every batch added up.
    pub storing: Duration,
}

/// What a sync reached.
#[derive(Debug)]
pub struct SyncedChain<Set = PreparedSet> {
    /// The UTXO set at the tip.
    pub set: Set,
    pub tip: ChainTip,
    /// What the peer that brought the headers said of itself; `None` for a session that took them
    /// from the active chainstate.
    pub peer: Option<PeerHandshake>,
    /// Headers in the chain, the genesis block's included.
    pub header_count: u64,
    /// What the verification of every block adds up to.
    pub tally: VerificationTally,
    /// Where the validation's time went, every batch added up.
    pub stage_times: StageTimes,
    /// Batches validated.
    pub batch_count: usize,
    /// The peers left during the sync, and why.
    pub dropped_peers: Vec<DroppedPeer>,
    /// The blocks refused during the sync, in order: invalid blocks, and mutated copies found on
    /// receipt.
    pub refused_blocks: Vec<RefusedBlock>,
    /// The blocks refused on receipt for a contextual rule on the way to the best chain, in order.
    pub refused_on_receipt: Vec<BlockRefusedOnReceipt>,
    /// The checkpoint the sync resumed from, if it found one.
    pub resumed_from: Option<ChainTip>,
    /// The highest height whose scripts were skipped, below the assumed-valid block
    /// ([`crate::assume_valid`]), if any.
    pub last_assumed_valid_height: Option<u32>,
    /// Inputs whose scripts were skipped there, counted among the verified ones.
    pub assumed_valid_inputs: u64,
    /// Checkpoints written.
    pub checkpoint_count: usize,
    /// The height of each checkpoint, in order.
    pub checkpoint_heights: Vec<u32>,
    /// Downloads started: one per sync, whatever its checkpoints.
    pub downloads_started: usize,
    /// What became of the state's coins cache: its writes on the bound, its peak.
    pub cache: CacheReport,
    /// Announcements of new blocks sent to peers, once out of the initial download.
    pub announcement_count: usize,
    /// Where the wall time went.
    pub wall_times: SyncWallTimes,
    /// The peers connected at the end, with their transport: what `getpeerinfo` shows of the same
    /// connections.
    pub peers: Vec<PeerSummary>,
}

/// What the validation of a sync adds up to, over the attempts that went on along another chain.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct ValidationTotals {
    tally: VerificationTally,
    stage_times: StageTimes,
    batch_count: usize,
}

impl ValidationTotals {
    /// Adds those of the attempt that reached `synced`.
    fn count<Set>(&mut self, synced: &SyncedChain<Set>) {
        *self = self.plus(ValidationTotals {
            tally: synced.tally,
            stage_times: synced.stage_times,
            batch_count: synced.batch_count,
        });
    }

    /// Reports them as those of the whole sync that reached `synced`.
    fn write_in<Set>(self, synced: &mut SyncedChain<Set>) {
        synced.tally = self.tally;
        synced.stage_times = self.stage_times;
        synced.batch_count = self.batch_count;
    }

    /// These totals and `others`.
    fn plus(self, others: ValidationTotals) -> ValidationTotals {
        ValidationTotals {
            tally: self.tally.combined_with(others.tally),
            stage_times: self.stage_times.plus(others.stage_times),
            batch_count: self.batch_count.saturating_add(others.batch_count),
        }
    }
}

/// Syncs `request.chain` from the peers of `request.peers` up to `request.tip`, judging each input
/// with `verifier`.
///
/// # Errors
///
/// [`SyncError`]: the first step that failed, with its cause.
pub fn sync_from_peer(
    request: &SyncRequest,
    persistence: Option<&Persistence>,
    verifier: &dyn InputVerifier,
    options: SyncOptions,
) -> Result<SyncedChain, SyncError> {
    sync_with_state::<PreparedSet>(request, persistence, verifier, options)
}

/// [`sync_from_peer`] with the UTXO state kept as `Set` keeps it: the set in memory written to a
/// file (`PreparedSet`), or the state on disk ([`crate::paged_state::PagedUtxoState`]).
///
/// # Errors
///
/// Those of [`sync_from_peer`].
pub fn sync_with_state<Set: UtxoState>(
    request: &SyncRequest,
    persistence: Option<&Persistence>,
    verifier: &dyn InputVerifier,
    options: SyncOptions,
) -> Result<SyncedChain<Set>, SyncError> {
    let not_listening = Listening {
        binds: &[],
        local_addresses: LocalAddressPolicy::default(),
        lent_mempool_limit_bytes: 0,
    };
    sync_with_state_listening::<Set>(request, persistence, verifier, options, &not_listening)
}

/// Where a sync listens, and how it learns and gives its own address.
#[derive(Debug, Clone)]
pub struct Listening<'binds> {
    /// The addresses to listen on; none: no listening.
    pub binds: &'binds [SocketAddr],
    /// The node's own addresses ([`crate::local_address`]).
    pub local_addresses: LocalAddressPolicy,
    /// The limit of the mempool the node runs, whose unused part the coins cache may hold during
    /// the sync, as it may whenever the node runs a mempool ([`CacheWatch::lend_mempool_limit`]).
    pub lent_mempool_limit_bytes: u64,
}

/// [`sync_with_state`], listening as `listening` says from the start.
///
/// # Errors
///
/// Those of [`sync_from_peer`], and [`SyncError::Listen`].
pub fn sync_with_state_listening<Set: UtxoState>(
    request: &SyncRequest,
    persistence: Option<&Persistence>,
    verifier: &dyn InputVerifier,
    options: SyncOptions,
    listening: &Listening<'_>,
) -> Result<SyncedChain<Set>, SyncError> {
    let setup = SyncSetup {
        listening: listening.clone(),
        served_history: ServedHistory::default(),
        pending_state: None,
    };
    sync_with_state_keeping_history::<Set>(request, persistence, verifier, options, &setup)
}

/// What a sync without following does beside syncing: where it listens, and what it keeps and
/// serves of its history.
#[derive(Debug, Clone)]
pub struct SyncSetup<'binds> {
    /// Where it listens, and how it learns and gives its own address.
    pub listening: Listening<'binds>,
    /// What it keeps and serves of its history ([`crate::archive`]).
    pub served_history: ServedHistory,
    /// The snapshot loading into the state meanwhile, if any ([`crate::pending_state`]): the sync
    /// connects, syncs its headers and downloads its first blocks while it loads.
    pub pending_state: Option<PendingStateLoad>,
}

/// [`sync_with_state_listening`], keeping and serving the history as `setup` says
/// ([`crate::archive`]): a partial archive's units kept out of pruning.
///
/// # Errors
///
/// Those of [`sync_with_state_listening`].
pub fn sync_with_state_keeping_history<Set: UtxoState>(
    request: &SyncRequest,
    persistence: Option<&Persistence>,
    verifier: &dyn InputVerifier,
    options: SyncOptions,
    setup: &SyncSetup<'_>,
) -> Result<SyncedChain<Set>, SyncError> {
    let listening = &setup.listening;
    let plan = SessionPlan {
        after_sync: AfterSync::ShutDown,
        binds: listening.binds,
        local_addresses: listening.local_addresses.clone(),
        publication: None,
        chainstate_share: None,
        lent_mempool_limit_bytes: listening.lent_mempool_limit_bytes,
        served_history: setup.served_history.clone(),
        headers_shared_with: None,
        pending_state: setup.pending_state.clone(),
    };
    let (synced, _, _) =
        sync_keeping_session::<Set>(request, persistence, verifier, &options, &plan)?;
    Ok(synced)
}

/// What the node does once the sync reached its target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AfterSync {
    /// It shuts down: the peers file, then the storage flushed a second time.
    ShutDown,
    /// It follows the tip ([`crate::follow`]): the shutdown comes later.
    KeepFollowing,
}

/// What a session does beside syncing: what comes after, and where it listens.
#[derive(Debug, Clone)]
pub(crate) struct SessionPlan<'binds> {
    /// What the node does once synced.
    pub(crate) after_sync: AfterSync,
    /// Where it listens from the start; none: nowhere.
    pub(crate) binds: &'binds [SocketAddr],
    /// How it learns and gives its own address.
    pub(crate) local_addresses: LocalAddressPolicy,
    /// The chain published for the interfaces as the sync goes, when they are served.
    pub(crate) publication: Option<SyncPublication>,
    /// The share of `-dbcache` and of the prune target with the other chainstate, while the history
    /// under a snapshot is validated in the background.
    pub(crate) chainstate_share: Option<ChainstateShare>,
    /// The limit of the node's mempool, whose unused part the coins cache may hold during the sync
    /// ([`CacheWatch::lend_mempool_limit`]); zero without a mempool.
    pub(crate) lent_mempool_limit_bytes: u64,
    /// What the node keeps and serves of its history ([`crate::archive`]): the units its storage
    /// keeps out of pruning, and what its peers are served.
    pub(crate) served_history: ServedHistory,
    /// The chain whose header chunks the session's header chain takes once synced: the active
    /// chainstate's, for the background chainstate.
    pub(crate) headers_shared_with: Option<PublishedChain>,
    /// The snapshot loading into the state meanwhile, if any ([`crate::pending_state`]): the
    /// session connects and syncs its headers, and waits for the load at its starting point.
    pub(crate) pending_state: Option<PendingStateLoad>,
}

/// A pass of the initial sync that ended before the end of its header chain.
#[derive(Debug, Clone, Copy)]
struct EarlyEndedPass {
    /// The work of the chain up to the block it ended at.
    tip_work: ChainWork,
    minimum_work: ChainWork,
    /// Whether it went further than the pass before it.
    has_progressed: bool,
    /// Whether some peer is far ahead.
    is_far_behind: bool,
    /// Whether the last blocks up to it are stored: a follower takes them back when another branch wins.
    has_stored_its_last_blocks: bool,
}

impl EarlyEndedPass {
    /// Whether the sync goes on, rather than leave the rest to the follower: always under the
    /// minimum work, where following refuses every header and would never go further, and among the blocks left out.
    fn needs_another(self) -> bool {
        self.tip_work < self.minimum_work
            || !self.has_stored_its_last_blocks
            || (self.has_progressed && self.is_far_behind)
    }
}

/// [`sync_from_peer`], keeping what following the tip needs: the header chain synced and the
/// session, its peers and its storage; as `plan` says.
pub(crate) fn sync_keeping_session<'context, Set: UtxoState>(
    request: &'context SyncRequest,
    persistence: Option<&'context Persistence>,
    verifier: &dyn InputVerifier,
    options: &SyncOptions,
    plan: &SessionPlan<'_>,
) -> Result<(SyncedChain<Set>, HeaderChain, Session<'context>), SyncError> {
    let checkpoint = match plan.pending_state {
        // The state is being written: read once loaded, at the starting point.
        Some(_) => None,
        None => read_or_remake_starting_checkpoint::<Set>(request, persistence, verifier, options)?,
    };
    let mut checkpoint = with_files_as_asked(checkpoint, options.coin_store.files_at_start)?;
    let resumed_from = checkpoint.as_ref().map(|found| found.tip);
    let starting = StartingCoins {
        form: Set::FORM,
        tip: resumed_from,
    };
    let mut storage = open_storage(request.chain, persistence, options, starting)?;
    refuse_a_tip_ahead_of_the_clock(time_of(storage.as_ref(), resumed_from))?;
    if let (Some(persistence), Some(opened), Some(found)) = (persistence, &storage, &checkpoint) {
        let behind = plan.served_history.blocks();
        let last = last_blocks_of(request.chain, persistence, opened, found, behind.as_deref())?;
        verify_at_start(&last, persistence, options, verifier)?;
    }
    if let (Some(persistence), Some(opened)) = (persistence, &mut storage) {
        take_address_index(opened, persistence, plan, resumed_from)?;
    }
    if let (Some(opened), Some(ledger)) = (&mut storage, plan.served_history.archive_ledger()) {
        opened.keep_archive_units(ledger);
    }
    let mut session = open_session(
        request,
        persistence,
        options,
        plan,
        StartingData {
            storage,
            resumed_from,
        },
    )?;
    loop {
        let Attempt {
            mut synced,
            header_chain,
            end,
        } = session.attempt(checkpoint, verifier)?;
        let goes_on = match end {
            // Nobody was asked for anything: the same pass would end at the same block, at once, for ever.
            AttemptEnd::WhereThePeersDo if session.asked_nobody(&synced) => false,
            AttemptEnd::WhereThePeersDo => {
                session.goes_on_along_another_chain(synced.tip, &header_chain)
            }
            AttemptEnd::BeforeARefusedBlock => {
                session.goes_on_after_a_refusal(synced.tip, &header_chain)
            }
        };
        if !goes_on {
            session.every_attempt.count(&synced);
            session.every_attempt.write_in(&mut synced);
            synced.resumed_from = resumed_from.or(session.loaded_state_base);
            return Ok((synced, header_chain, session));
        }
        checkpoint = session.left_for_the_next_pass(synced);
    }
}

/// The time of the block `tip`, when the storage knows its header.
fn time_of(storage: Option<&NodeStorage>, tip: Option<ChainTip>) -> Option<u32> {
    let entry = storage?.index().entry(&tip?.block_hash)?;
    Some(entry.header.time)
}

/// What a session starts from, read from the disk.
struct StartingData {
    storage: Option<NodeStorage>,
    /// The last block of the state read, if there is one.
    resumed_from: Option<ChainTip>,
}

/// The session of `request`, set as `plan` says, on what the disk gave: its peers called, its
/// addresses listened on.
fn open_session<'context>(
    request: &'context SyncRequest,
    persistence: Option<&'context Persistence>,
    options: &SyncOptions,
    plan: &SessionPlan<'_>,
    starting: StartingData,
) -> Result<Session<'context>, SyncError> {
    let StartingData {
        storage,
        resumed_from,
    } = starting;
    let remembered_addresses = read_remembered_addresses(request.chain, persistence)?;
    let served = served_chain_for(request, options, plan, storage.as_ref());
    if resumed_from.is_some() {
        // Before any peer connects.
        served.await_the_chain_held();
    }
    let loan = loan_role_of(request, plan.chainstate_share.as_ref())?;
    let last_run = LastRun {
        resumed_from,
        remembered_count: remembered_addresses.len(),
    };
    let mut session = Session::open(request, persistence, options, last_run, served)?;
    session.loan = loan;
    if let Some(tip_time) = time_of(storage.as_ref(), resumed_from) {
        session.pool.note_tip_time(tip_time);
    }
    if !session.borrows_blocks() {
        session.call_the_anchors_first();
        session.pool.fill_connections();
    }
    session
        .cache_watch
        .lend_mempool_limit(plan.lent_mempool_limit_bytes);
    session
        .pool
        .configure_local_addresses(plan.local_addresses.clone());
    session.pool.listen(plan.binds).map_err(SyncError::Listen)?;
    if let PortMapping::AskedOf(routers) = &plan.local_addresses.port_mapping {
        session.pool.keep_port_opened(routers.clone());
    }
    session.be_reached_through_tor()?;
    session.remember_addresses(&remembered_addresses);
    session.begin_with_the_seeds(remembered_addresses.len());
    session.read_address_sources_or_tell();
    session.read_reached_addresses_or_tell();
    session.storage = storage;
    session.take_blocks_of_files();
    session.refuse_what_the_operator_refused()?;
    session.after_sync = plan.after_sync;
    session.publication.clone_from(&plan.publication);
    if let Some(publication) = &plan.publication {
        let peer_clocks = publication.chain.peer_clocks().clone();
        session.pool.share_peer_clocks(peer_clocks);
        if let Some(tip) = resumed_from {
            publication
                .chain
                .note_state_write((tip.block_hash, tip.height));
        }
    }
    session
        .headers_shared_with
        .clone_from(&plan.headers_shared_with);
    session.pending_state.clone_from(&plan.pending_state);
    if let Some(share) = &plan.chainstate_share {
        session.share_chainstates(share.clone());
    }
    Ok(session)
}

/// The chain the session serves its peers, read from `storage`, as `plan` says.
fn served_chain_for(
    request: &SyncRequest,
    options: &SyncOptions,
    plan: &SessionPlan<'_>,
    storage: Option<&NodeStorage>,
) -> ServedChain {
    let reader = storage.map(NodeStorage::block_reader);
    let minimum_chain_work = options.low_work_guard(request.chain).minimum_chain_work;
    let served = ServedChain::new(minimum_chain_work, reader);
    let role = plan
        .chainstate_share
        .as_ref()
        .map_or(ChainstateRole::Active, ChainstateShare::role);
    served.measure_memory_as(MemoryOwner::served_chain_of(role));
    served.set_transaction_relay(options.transaction_relay);
    served.share_history(plan.served_history.clone());
    if let Some(publication) = &plan.publication {
        // The interfaces' chain carries each block's undo position: BIP-455's spent coins are read
        // from it ([`crate::swiftsync::serving`]).
        served.share_spent_coins(UndoSource::of_active_chain(publication.chain.clone()));
        if let Some(index) = publication.chain.peer_block_filters() {
            served.share_block_filters(index);
        }
    }
    if plan.chainstate_share.is_some() {
        // Before any peer connects, since the `version` carries the services: a node whose snapshot
        // is not validated offers those of a limited node.
        served.mark_pruned();
    }
    served
}

/// The session's part in the background chainstate's loan, from its share and where its peers come
/// from: the active chainstate's session lends its peers' spare budget.
///
/// # Errors
///
/// [`SyncError::NoPeerAddress`] for a session told to borrow without a background chainstate's
/// share to borrow through, or for the active chainstate's session told to borrow.
fn loan_role_of(
    request: &SyncRequest,
    share: Option<&ChainstateShare>,
) -> Result<Option<LoanRole>, SyncError> {
    let borrows = request.peers == PeerSource::ActiveChainstate;
    let Some(share) = share else {
        if borrows {
            return Err(SyncError::NoPeerAddress);
        }
        return Ok(None);
    };
    match share.role() {
        ChainstateRole::Active if borrows => Err(SyncError::NoPeerAddress),
        ChainstateRole::Active => Ok(Some(LoanRole::Lender(share.loan()))),
        ChainstateRole::Background if borrows => Ok(Some(LoanRole::Borrower(share.loan()))),
        ChainstateRole::Background => Ok(None),
    }
}

/// The addresses of the peers file at start; none without persistence or without a file.
fn read_remembered_addresses(
    chain: ChainName,
    persistence: Option<&Persistence>,
) -> Result<Vec<crate::address::GossipedAddress>, SyncError> {
    let Some(persistence) = persistence else {
        return Ok(Vec::new());
    };
    let magic = chain.block_file_magic();
    let started_at = Instant::now();
    let addresses =
        read_peers_file(&persistence.peers_file(), magic).map_err(SyncError::PeersFile)?;
    crate::log_info!(
        "Loaded {} addresses from peers.dat {}ms",
        addresses.len(),
        started_at.elapsed().as_millis()
    );
    Ok(addresses)
}

/// What one pass of the sync came to: every block up to its last one, valid, along the header chain it synced.
struct Attempt<Set> {
    synced: SyncedChain<Set>,
    header_chain: HeaderChain,
    end: AttemptEnd,
}

/// What stopped a pass where it ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AttemptEnd {
    /// The end of the header chain, or of what the peers give of it.
    WhereThePeersDo,
    /// The next block breaks a rule: who sent it is left.
    BeforeARefusedBlock,
}

/// The state the node left on its disk, if persistence is on and there is one.
fn read_starting_checkpoint<Set: UtxoState>(
    chain: ChainName,
    persistence: Option<&Persistence>,
) -> Result<Option<Checkpoint<Set>>, SyncError> {
    let Some(persistence) = persistence else {
        return Ok(None);
    };
    Set::read_checkpoint(persistence, chain).map_err(SyncError::State)
}

/// [`read_starting_checkpoint`], the coins made again first from the node's own block files when
/// they are gone and the blocks are still there ([`crate::lost_coins`]).
fn read_or_remake_starting_checkpoint<Set: UtxoState>(
    request: &SyncRequest,
    persistence: Option<&Persistence>,
    verifier: &dyn InputVerifier,
    options: &SyncOptions,
) -> Result<Option<Checkpoint<Set>>, SyncError> {
    let Some(persistence) = persistence else {
        return Ok(None);
    };
    let is_active = request.peers != PeerSource::ActiveChainstate;
    if is_active && options.coins_at_start == CoinsAtStart::MadeAgain {
        make_coins_again_on_request::<Set>(request.chain, persistence, verifier, options)?;
        return read_starting_checkpoint::<Set>(request.chain, Some(persistence));
    }
    let found = Set::read_checkpoint(persistence, request.chain).map_err(|refusal| {
        SyncError::State(tell_whether_the_blocks_are_enough(
            refusal,
            request.chain,
            persistence,
        ))
    })?;
    if found.is_some() {
        return Ok(found);
    }
    let lost_at =
        last_block_of_lost_coins(request.chain, persistence).map_err(SyncError::Storage)?;
    let Some(tip) = lost_at else {
        return Ok(None);
    };
    let reindex_options = options.for_a_rebuild::<Set>();
    make_lost_coins_again::<Set>(request.chain, tip, persistence, verifier, reindex_options);
    read_starting_checkpoint::<Set>(request.chain, Some(persistence))
}

/// `checkpoint`, the files of its state put together first when the operator asks for it.
fn with_files_as_asked<Set: UtxoState>(
    mut checkpoint: Option<Checkpoint<Set>>,
    files_at_start: FilesAtStart,
) -> Result<Option<Checkpoint<Set>>, SyncError> {
    if let Some(found) = &mut checkpoint
        && files_at_start == FilesAtStart::PutTogether
    {
        crate::log_info!("Starting database compaction of the coins");
        found.set.put_files_together().map_err(SyncError::State)?;
        crate::log_info!("Finished database compaction of the coins");
    }
    Ok(checkpoint)
}

/// The state's checkpoint once `pending` is loaded: the state the load handed over, taken as it
/// stands, when it is `Set`'s.
fn checkpoint_after_load<Set: UtxoState>(
    pending: &PendingStateLoad,
    chain: ChainName,
    persistence: Option<&Persistence>,
) -> Result<Option<Checkpoint<Set>>, SyncError> {
    if let Some(handed_over) = pending.take_loaded_state() {
        match handed_over.downcast::<Checkpoint<Set>>() {
            Ok(checkpoint) => {
                crate::log_debug!(
                    LogCategory::Bench,
                    "[snapshot] the state the load opened is taken as it stands, at {}",
                    checkpoint.tip.height
                );
                return Ok(Some(checkpoint));
            }
            Err(other_state) => drop(other_state),
        }
    }
    read_starting_checkpoint::<Set>(chain, persistence)
}

/// The last blocks of the chain that a start goes on with: `found` is its state, `storage` has its blocks, and `history` those validated behind a snapshot.
fn last_blocks_of<'node, Set: UtxoState>(
    chain: ChainName,
    persistence: &Persistence,
    storage: &'node NodeStorage,
    found: &'node Checkpoint<Set>,
    history: Option<&'node HistoryBlocks>,
) -> Result<LastBlocks<'node>, SyncError> {
    Ok(LastBlocks {
        chain,
        tip: found.tip,
        set: &found.set,
        storage,
        history,
        state_base: read_state_base(persistence).map_err(SyncError::Chainstates)?,
    })
}

/// Verifies the last blocks of the state read, before any connection
/// ([`crate::last_blocks_check`]).
fn verify_at_start(
    last_blocks: &LastBlocks<'_>,
    persistence: &Persistence,
    options: &SyncOptions,
    verifier: &dyn InputVerifier,
) -> Result<(), SyncError> {
    let means = CheckMeans {
        memory_bytes: usize::try_from(options.coins_cache.bytes()).unwrap_or(usize::MAX),
        verifier,
        assembly: options.assembly,
    };
    let reach =
        reach_of_the_check(last_blocks, options.last_blocks_check, &means).map_err(|block| {
            let are_blocks_enough = are_blocks_enough(last_blocks.chain, last_blocks.storage);
            corrupted_blocks_in(persistence, block, are_blocks_enough)
        })?;
    if options.is_check_asked && reach == CheckReach::CoinsPastMemory {
        return Err(SyncError::NoRoomToVerify);
    }
    Ok(())
}

/// What an operator who asked for the check is told when it cannot be made.
const NO_ROOM_TO_VERIFY: &str = "Insufficient dbcache for block verification: start the node with a larger -dbcache, or with fewer blocks (-checkblocks) or a lower level (-checklevel)";

/// The clock may be behind the last block by what a block may be ahead of it, and no more.
fn refuse_a_tip_ahead_of_the_clock(tip_time: Option<u32>) -> Result<(), SyncError> {
    let Some(tip_time) = tip_time else {
        return Ok(());
    };
    let latest_seconds =
        crate::clock::unix_seconds().saturating_add(MAX_FUTURE_BLOCK_TIME_SECONDS.unsigned_abs());
    let tip_seconds = u64::from(tip_time);
    if tip_seconds > latest_seconds {
        crate::log_warning!(
            "The last block is {} seconds ahead of the clock. Once the clock is right, nothing is lost.",
            tip_seconds.saturating_sub(crate::clock::unix_seconds())
        );
        return Err(SyncError::TipAheadOfTheClock);
    }
    Ok(())
}

fn corrupted_blocks_in(
    persistence: &Persistence,
    block: Box<CorruptedBlock>,
    are_blocks_enough: bool,
) -> SyncError {
    SyncError::CorruptedBlocks {
        block,
        way_out: WayPastADamage {
            chain: ChainOnDisk::kept_in(persistence),
            are_blocks_enough,
            keeps_every_block: keeps_every_block(&persistence.storage_directory()),
        },
    }
}

/// The coins that a session starts with.
#[derive(Debug, Clone, Copy)]
struct StartingCoins {
    form: Option<UtxoStateForm>,
    /// Their last block; `None` without coins.
    tip: Option<ChainTip>,
}

/// The storage of blocks beside the state, if persistence is on, which must know the last block of the coins read.
fn open_storage(
    chain: ChainName,
    persistence: Option<&Persistence>,
    options: &SyncOptions,
    coins: StartingCoins,
) -> Result<Option<NodeStorage>, SyncError> {
    let Some(persistence) = persistence else {
        return Ok(None);
    };
    let magic = chain.block_file_magic();
    let directory = persistence.storage_directory();
    // Before anything is made in what may be the place of a disk that is not there.
    refuse_coins_without_blocks(&directory, persistence, coins.tip)?;
    let mut storage = NodeStorage::open_with_encoding(
        &directory,
        magic,
        options.block_file_size.max_bytes(),
        options.block_encoding,
    )
    .map_err(SyncError::Storage)?;
    if let Some(tip) = coins.tip {
        let state_base = read_state_base(persistence).map_err(SyncError::Chainstates)?;
        check_tip_is_stored(&storage, tip, state_base).map_err(|block| {
            let are_blocks_enough = are_blocks_enough(chain, &storage);
            tip_not_stored(persistence, coins.form, tip, block, are_blocks_enough)
        })?;
    }
    load_genesis_block(&mut storage, chain).map_err(SyncError::Storage)?;
    if options.prune.is_none() {
        refuse_blocks_pruned(&storage, persistence)?;
    }
    remember_what_was_asked(&directory, options.prune).map_err(SyncError::Storage)?;
    Ok(Some(storage))
}

/// Coins alone come from a snapshot, whose block is `state_base`. Any others come from blocks: without one in `directory`, it is not theirs.
fn refuse_coins_without_blocks(
    directory: &Path,
    persistence: &Persistence,
    coins_tip: Option<ChainTip>,
) -> Result<(), SyncError> {
    let Some(tip) = coins_tip else {
        return Ok(());
    };
    if tip.height == GENESIS_HEIGHT || !holds_nothing(directory) {
        return Ok(());
    }
    let state_base = read_state_base(persistence).map_err(SyncError::Chainstates)?;
    if state_base == Some(tip.block_hash) {
        return Ok(());
    }
    let block = CorruptedBlock {
        height: tip.height,
        block_hash: tip.block_hash,
        fault: BlockFault::NoBlockAtAll {
            directory: directory.to_path_buf(),
        },
    };
    Err(corrupted_blocks_in(persistence, Box::new(block), false))
}

/// Why the node cannot go on from `tip`, the last block of its coins: those of a form that it left, when it holds others.
fn tip_not_stored(
    persistence: &Persistence,
    form: Option<UtxoStateForm>,
    tip: ChainTip,
    block: Box<CorruptedBlock>,
    are_blocks_enough: bool,
) -> SyncError {
    let left_behind =
        form.and_then(|form| CoinsLeftBehind::beside_others(persistence, form, tip.height));
    match left_behind {
        Some(coins) => SyncError::CoinsLeftBehind(coins),
        None => corrupted_blocks_in(persistence, block, are_blocks_enough),
    }
}

/// A node that keeps every block says so to its peers and to its owner, who then count on blocks that it no longer has.
fn refuse_blocks_pruned(storage: &NodeStorage, persistence: &Persistence) -> Result<(), SyncError> {
    match storage.last_height_without_its_bytes() {
        None => Ok(()),
        Some(last_height) => Err(SyncError::BlocksPruned(BlocksPruned {
            last_height,
            chain: ChainOnDisk::kept_in(persistence),
        })),
    }
}

/// Puts the address index, if the node keeps one, on `state_tip`, the last block of the state, and has
/// `storage` give it each block to come.
fn take_address_index(
    storage: &mut NodeStorage,
    persistence: &Persistence,
    plan: &SessionPlan<'_>,
    state_tip: Option<ChainTip>,
) -> Result<(), SyncError> {
    let Some(publication) = plan.publication.as_ref() else {
        return Ok(());
    };
    let refused = |error: AlignmentError| SyncError::AddressIndex(error.to_string());
    if plan.pending_state.is_some() {
        address_index::refuse_a_snapshot(&publication.chain).map_err(refused)?;
    }
    let Some(index) = publication.chain.address_index() else {
        return Ok(());
    };
    let mut blocks_and_state = vec![
        persistence.storage_directory(),
        persistence.chainstate_directory(),
        persistence.state_file.clone(),
    ];
    // The state is in a directory or in a file.
    blocks_and_state.retain(|path| path.exists());
    address_index::align(&index, storage, state_tip, &blocks_and_state).map_err(refused)?;
    storage.feed_address_index(index);
    Ok(())
}

/// A validator resuming on `checkpoint`, once its tip is found on the peer's chain at its height:
/// the times of every block up to it come from the headers.
fn resume_on<'verifier, Set: UtxoState>(
    checkpoint: Checkpoint<Set>,
    header_chain: &HeaderChain,
    tip: ChainTip,
    verifier: &'verifier dyn InputVerifier,
    context: ResumeContext,
) -> Result<ChainValidator<'verifier, Set>, SyncError> {
    if checkpoint.tip.height > tip.height {
        return Err(SyncError::CheckpointAboveTip {
            checkpoint: checkpoint.tip,
            tip,
        });
    }
    let found = header_chain.hash_at(checkpoint.tip.height);
    if found != Some(checkpoint.tip.block_hash) {
        return Err(SyncError::CheckpointOffChain {
            checkpoint: checkpoint.tip,
            found,
        });
    }
    let earlier_times = block_times_up_to(header_chain, checkpoint.tip.height);
    let validator = ChainValidator::resuming(
        checkpoint.set,
        earlier_times,
        context.chain.rule_chain(),
        verifier,
        context.assembly.pipeline,
    );
    Ok(validator.with_receipt_checks(ReceiptChecks::MerkleRootAndWitnessCommitment))
}

/// What a resumed validator needs beside its state: the chain and how to validate.
#[derive(Debug, Clone, Copy)]
struct ResumeContext {
    chain: ChainName,
    coin_readers: CoinReaders,
    assembly: ValidationOptions,
    coin_writes: CoinWrites,
}

/// How long a round of the download waits for an event while the snapshot still loads beside the
/// headers: the peers' blocks are taken as they come, without turning over every millisecond.
const LOADING_EVENT_WAIT: Duration = Duration::from_millis(100);

/// The validator of a sync: made at the starting point, or once the snapshot loading beside the
/// headers is loaded, the download running meanwhile.
struct ValidatorSlot<'verifier, Set: UtxoState> {
    made: Option<ChainValidator<'verifier, Set>>,
    loading: Option<LoadingSnapshot<'verifier>>,
    /// The base block of the snapshot loaded meanwhile, once loaded.
    loaded_base: Option<ChainTip>,
}

/// A snapshot still loading, and the verifier its validator takes once it is loaded.
struct LoadingSnapshot<'verifier> {
    pending: PendingStateLoad,
    verifier: &'verifier dyn InputVerifier,
}

impl<'verifier, Set: UtxoState> ValidatorSlot<'verifier, Set> {
    /// A slot holding `validator`.
    fn made(validator: ChainValidator<'verifier, Set>) -> ValidatorSlot<'verifier, Set> {
        ValidatorSlot {
            made: Some(validator),
            loading: None,
            loaded_base: None,
        }
    }

    /// A slot whose validator is made once `pending` is loaded, with `verifier`.
    fn loading(
        pending: PendingStateLoad,
        verifier: &'verifier dyn InputVerifier,
    ) -> ValidatorSlot<'verifier, Set> {
        ValidatorSlot {
            made: None,
            loading: Some(LoadingSnapshot { pending, verifier }),
            loaded_base: None,
        }
    }
}

/// What a validator made once the snapshot is loaded resumes on: the state's checkpoint read from
/// the disk then, along the header chain to the tip.
struct StartAfterLoad<'start> {
    chain: ChainName,
    persistence: Option<&'start Persistence>,
    context: ResumeContext,
    header_chain: &'start HeaderChain,
    tip: ChainTip,
}

impl<'start> StartAfterLoad<'start> {
    /// The resumption along `header_chain` to `tip`, in `context`, the state read from
    /// `persistence`.
    fn along(
        header_chain: &'start HeaderChain,
        tip: ChainTip,
        context: ResumeContext,
        persistence: Option<&'start Persistence>,
    ) -> StartAfterLoad<'start> {
        StartAfterLoad {
            chain: context.chain,
            persistence,
            context,
            header_chain,
            tip,
        }
    }
}

/// The blocks of `header_chain` from `first_height` to `tip`, on `chain`'s rules.
fn header_chain_blocks(
    chain: ChainName,
    header_chain: &HeaderChain,
    first_height: u32,
    tip: ChainTip,
) -> Result<HeaderChainBlocks<'_>, SyncError> {
    let block_count = blocks_from_to(first_height, tip.height)?;
    Ok(HeaderChainBlocks {
        chain,
        header_chain,
        network: network_parameters_of(chain),
        first_height,
        block_count,
    })
}

/// The slot's validator: made already, or made once the snapshot loading beside the headers is
/// loaded, `download` tended meanwhile so that its peers send the blocks after the snapshot's base,
/// kept within the memory budget or spilled until the validation takes them.
fn validator_downloading_meanwhile<'slot, 'verifier, Set: UtxoState>(
    slot: &'slot mut ValidatorSlot<'verifier, Set>,
    download: &mut SegmentDownload<'_>,
    start: &StartAfterLoad<'_>,
) -> Result<&'slot mut ChainValidator<'verifier, Set>, SyncError> {
    if let Some(loading) = slot.loading.take() {
        let mut tend_download = || {
            download.tend_for(LOADING_EVENT_WAIT);
            if download.is_stopped() {
                return Err(SyncError::StopRequested);
            }
            Ok(())
        };
        let (made, base) = validator_after_load(&loading, &mut tend_download, start)?;
        download.announce_start_height(base.height);
        crate::log_debug!(
            LogCategory::Bench,
            "[snapshot] {} blocks after the base downloaded and waiting when the validation starts",
            download.waiting_block_count()
        );
        slot.made = Some(made);
        slot.loaded_base = Some(base);
    }
    slot.made.as_mut().ok_or(SyncError::ValidatorNeverMade)
}

/// The validator resuming on the snapshot's state once `loading` is loaded, and the base block the
/// state stands at.
fn validator_after_load<'verifier, Set: UtxoState>(
    loading: &LoadingSnapshot<'verifier>,
    beside_round: &mut dyn FnMut() -> Result<(), SyncError>,
    start: &StartAfterLoad<'_>,
) -> Result<(ChainValidator<'verifier, Set>, ChainTip), SyncError> {
    let wait_start = Instant::now();
    while !loading.pending.is_finished() {
        beside_round()?;
    }
    loading.pending.wait().map_err(SyncError::SnapshotLoad)?;
    crate::log_debug!(
        LogCategory::Bench,
        "[snapshot] the blocks waited {:.3} s for the snapshot loading beside the headers",
        wait_start.elapsed().as_secs_f64()
    );
    let checkpoint =
        checkpoint_after_load::<Set>(&loading.pending, start.chain, start.persistence)?
            .ok_or(SyncError::LoadedStateWithoutCheckpoint)?;
    let base = checkpoint.tip;
    let mut validator = resume_on(
        checkpoint,
        start.header_chain,
        start.tip,
        loading.verifier,
        start.context,
    )?;
    let set = validator.set_mut();
    set.note_header_chain(start.header_chain);
    set.take_coin_writes(start.context.coin_writes);
    set.take_coin_readers(start.context.coin_readers)
        .map_err(SyncError::State)?;
    Ok((validator, base))
}

/// The times of the chain's blocks from the genesis block to `last_height`, from their headers:
/// what BIP68 reads of the blocks before the next batch.
fn block_times_up_to(header_chain: &HeaderChain, last_height: u32) -> BlockTimes {
    let mut times = Vec::new();
    for height in GENESIS_HEIGHT..=last_height {
        let Some(header) = header_chain.header_at(height) else {
            break;
        };
        times.push(header.time);
    }
    BlockTimes::new(GENESIS_HEIGHT, times)
}

/// One sync's peers, and what it counts: kept by [`crate::follow`] once the sync is over.
pub(crate) struct Session<'context> {
    pub(crate) pool: PeerPool,
    pub(crate) request: &'context SyncRequest,
    pub(crate) persistence: Option<&'context Persistence>,
    pub(crate) options: SyncOptions,
    pub(crate) invalid_blocks: InvalidBlocks,
    /// Those that the operator refuses, whatever the rules say of them (`invalidateblock`).
    pub(crate) invalidated_blocks: InvalidatedBlocks,
    pub(crate) refused_blocks: Vec<RefusedBlock>,
    pub(crate) refused_on_receipt: Vec<BlockRefusedOnReceipt>,
    checkpoint_heights: Vec<u32>,
    downloads_started: usize,
    wall_times: SyncWallTimes,
    every_attempt: ValidationTotals,
    pub(crate) storage: Option<NodeStorage>,
    initial_download: InitialDownload,
    pub(crate) announcement_count: usize,
    /// Announcements sent as compact blocks.
    pub(crate) compact_blocks_sent: usize,
    after_sync: AfterSync,
    /// What the peers are served: the active chain, published as it moves.
    pub(crate) served: ServedChain,
    /// What the interfaces read during the sync, published at the same points.
    publication: Option<SyncPublication>,
    /// Block files pruned so far.
    pub(crate) pruned_file_count: usize,
    /// Whether the log says that the sync waits for the wallets.
    has_told_of_the_wallets: bool,
    /// The watch over the state's coins cache, from one batch or block to the next.
    pub(crate) cache_watch: CacheWatch,
    /// The share with the other chainstate, while the history under a snapshot is validated in the
    /// background.
    pub(crate) chainstate_share: Option<ChainstateShare>,
    /// The chain whose header chunks the session's header chain takes once synced
    /// ([`SessionPlan::headers_shared_with`]).
    headers_shared_with: Option<PublishedChain>,
    /// The snapshot loading into the state meanwhile ([`SessionPlan::pending_state`]), until the
    /// starting point waits for it.
    pending_state: Option<PendingStateLoad>,
    /// The base block of the snapshot loaded meanwhile, once loaded: where the sync resumed from.
    loaded_state_base: Option<ChainTip>,
    /// The session's part in the background chainstate's loan ([`loan_role_of`]).
    pub(crate) loan: Option<LoanRole>,
    /// The blocks of the files that the operator gave (`-loadblock`).
    imported_blocks: Arc<ImportedBlocks>,
    /// The peer that gave the end of the header chain of the pass under way; `None` when the chain
    /// held already went that far.
    header_peer: Option<PeerId>,
    /// Where the last pass that ended before its chain did stood.
    last_early_end_height: Option<u32>,
}

/// What the last run of the node left to this one.
#[derive(Debug, Clone, Copy)]
struct LastRun {
    /// The last block of its state.
    resumed_from: Option<ChainTip>,
    /// How many addresses of peers.
    remembered_count: usize,
}

impl LastRun {
    /// The height that the peers are told first.
    fn last_height(self) -> i32 {
        let height = self.resumed_from.map_or(GENESIS_HEIGHT, |tip| tip.height);
        i32::try_from(height).unwrap_or(i32::MAX)
    }
}

impl<'context> Session<'context> {
    /// Asks the DNS seeds, unless they were at once: all of them when the operator wants it at each start, else by turns, as long as the peers that the
    /// node knows do not answer.
    fn begin_with_the_seeds(&mut self, remembered_count: usize) {
        let directions = self.request.peers.directions();
        let is_wanted = directions.dns_seeding != DnsSeeding::Off;
        let are_asked = directions.only.is_none()
            && asks_the_seeds_at_once(&directions, &self.options.dialer, remembered_count);
        if !is_wanted || are_asked || self.borrows_blocks() {
            return;
        }
        let now = Instant::now();
        match directions.dns_seeding {
            DnsSeeding::AlwaysAsked => self.pool.ask_every_dns_seed(now),
            DnsSeeding::Asked | DnsSeeding::Off => self.pool.ask_dns_seeds_by_turns(now),
        }
    }

    /// Step 1: the address book, and the pool that connects to its first peers, announcing the
    /// height of the state the sync starts from.
    fn open(
        request: &'context SyncRequest,
        persistence: Option<&'context Persistence>,
        options: &SyncOptions,
        last_run: LastRun,
        served: ServedChain,
    ) -> Result<Session<'context>, SyncError> {
        let directions = request.peers.directions();
        let remembered_count = last_run.remembered_count;
        let (book, candidate_order) =
            address_book_for(request, &directions, options, remembered_count)?;
        let pool_options = PoolOptions {
            chain: request.chain,
            outbound_peers: options.outbound_peers,
            connect_timeout: options.connect_timeout,
            handshake_timeout: options.handshake_timeout,
            start_height: last_run.last_height(),
        };
        mark_as_asked(&served, options);
        let mut pool = PeerPool::new(pool_options, book, candidate_order);
        if let Some(persistence) = persistence {
            keep_beside_the_state(&mut pool, persistence.state_directory(), options.capture);
        }
        apply_options(&mut pool, options);
        pool.grant(directions.permissions.clone());
        pool.await_the_way_from_tor(directions.onion.asks_tor_for_the_way());
        if let Some(settings) = directions.i2p.clone() {
            pool.go_through_i2p(I2pWay::new(settings));
        }
        pool.serve_from(served.clone());
        direct_pool(&mut pool, directions, candidate_order, options);
        Ok(Session {
            pool,
            request,
            persistence,
            options: *options,
            invalid_blocks: InvalidBlocks::new(),
            invalidated_blocks: InvalidatedBlocks::default(),
            refused_blocks: Vec::new(),
            refused_on_receipt: Vec::new(),
            checkpoint_heights: Vec::new(),
            downloads_started: 0,
            wall_times: SyncWallTimes::default(),
            every_attempt: ValidationTotals::default(),
            storage: None,
            initial_download: InitialDownload::ending_with_a_tip_aged(options.max_tip_age),
            announcement_count: 0,
            compact_blocks_sent: 0,
            after_sync: AfterSync::ShutDown,
            served,
            publication: None,
            pruned_file_count: 0,
            has_told_of_the_wallets: false,
            cache_watch: CacheWatch::new(options.coins_cache),
            chainstate_share: None,
            headers_shared_with: None,
            pending_state: None,
            loaded_state_base: None,
            loan: None,
            imported_blocks: Arc::default(),
            header_peer: None,
            last_early_end_height: None,
        })
    }

    /// What the headers of a chain are measured against before they are kept.
    fn low_work_guard(&self) -> LowWorkGuard {
        self.options.low_work_guard(self.request.chain)
    }

    /// The work below which no chain is trusted: the chain's own, unless the operator says
    /// otherwise.
    pub(crate) fn minimum_chain_work(&self) -> ChainWork {
        self.low_work_guard().minimum_chain_work
    }

    /// Whether the pass that gave `synced` had nobody to ask for the chain, and left the rest to the follower.
    fn asked_nobody<Set>(&self, synced: &SyncedChain<Set>) -> bool {
        synced.peer.is_none() && !self.borrows_blocks()
    }

    /// Whether another pass follows the one that stopped at `tip`, before the end of
    /// `header_chain`, whose next block nobody gave ([`EarlyEnd`]).
    fn goes_on_along_another_chain(&mut self, tip: ChainTip, header_chain: &HeaderChain) -> bool {
        if tip.height >= header_chain.tip_height() {
            return false;
        }
        let has_progressed = self
            .last_early_end_height
            .is_none_or(|last_height| tip.height > last_height);
        self.last_early_end_height = Some(tip.height);
        let ended = EarlyEndedPass {
            has_progressed,
            ..self.pass_ended_at(tip, header_chain)
        };
        ended.needs_another()
    }

    /// The pass that ended at `tip`, before the end of `header_chain`, said to have gone no further than the one before.
    fn pass_ended_at(&self, tip: ChainTip, header_chain: &HeaderChain) -> EarlyEndedPass {
        let far_height = i64::from(tip.height).saturating_add(i64::from(FAR_BEHIND_BLOCKS));
        let is_far_behind = self.pool.block_source_peers().into_iter().any(|peer| {
            self.pool.handshake_of(peer).is_some_and(|handshake| {
                i64::from(handshake.their_version.start_height) >= far_height
            })
        });
        EarlyEndedPass {
            tip_work: work_between(header_chain, GENESIS_HEIGHT, tip.height),
            minimum_work: self.minimum_chain_work(),
            has_progressed: false,
            is_far_behind,
            has_stored_its_last_blocks: self.has_stored_last_blocks_under(tip, header_chain),
        }
    }

    /// Shares `-dbcache` and the prune target with the other chainstate: the cache's bound follows
    /// the share from now on.
    fn probe_memory_after_headers(&self, header_chain: &HeaderChain) {
        let role = self.chainstate_role();
        crate::memory_owners::record_usize(
            MemoryOwner::header_chain_of(role),
            own_header_bytes(role, header_chain.headers()),
        );
        crate::memory_owners::record_usize(
            MemoryOwner::BlockHeights,
            header_chain.block_heights().heap_bytes(),
        );
        if let Some(storage) = self.storage.as_ref() {
            crate::memory_owners::record_usize(
                MemoryOwner::block_index_of(role),
                storage.index().heap_bytes(),
            );
        }
        let step = match role {
            ChainstateRole::Active => format!("headers synced to {}", header_chain.tip_height()),
            ChainstateRole::Background => format!(
                "[background validation] headers taken to {}",
                header_chain.tip_height()
            ),
        };
        crate::memory_owners::log_at(&step);
    }

    /// The background chainstate's storage forgets the entries of its pruned blocks
    /// ([`crate::storage::PrunedEntries::Released`]): the active chainstate's index holds their
    /// headers.
    fn release_background_entries(&mut self) {
        if self.chainstate_role() != ChainstateRole::Background {
            return;
        }
        let Some(storage) = self.storage.as_mut() else {
            return;
        };
        let released_count = storage.release_pruned_entries();
        crate::log_debug!(
            LogCategory::Bench,
            "[background validation] block index: {released_count} entries of pruned blocks left out of memory"
        );
    }

    /// Whether the session borrows its blocks from the active chainstate's peers: it then has no
    /// peer of its own.
    fn borrows_blocks(&self) -> bool {
        self.loan.as_ref().and_then(LoanRole::borrowed).is_some()
    }

    /// Step 2 of a session that borrows its blocks: the headers to the target, taken from the
    /// active chainstate's chain, no peer asked.
    fn borrowed_headers(&mut self, state_tip: ChainTip) -> Result<HeaderChain, SyncError> {
        let headers_start = Instant::now();
        let mut header_chain = self.new_header_chain();
        self.take_shared_headers(&mut header_chain);
        self.open_to_requests(&header_chain, state_tip);
        let target = reached_tip(self.request.target, &header_chain);
        let found = header_chain.hash_at(target.height);
        let is_target_reached = match self.request.target {
            SyncTarget::Tip(tip) => found == Some(tip.block_hash),
            SyncTarget::BestChain => false,
        };
        if !is_target_reached {
            return Err(SyncError::SharedHeadersShort { target, found });
        }
        self.wall_times.headers = self
            .wall_times
            .headers
            .saturating_add(headers_start.elapsed());
        Ok(header_chain)
    }

    fn share_chainstates(&mut self, share: ChainstateShare) {
        self.cache_watch = self.cache_watch.clone().sharing(share.clone());
        self.chainstate_share = Some(share);
    }

    /// The height below which the scripts are skipped, as the conditions give it on the best header
    /// chain ([`crate::assume_valid`]).
    fn assumed_valid_bound(&self, header_chain: &HeaderChain) -> SharedAssumedHeight {
        match self.options.assume_valid {
            AssumeValid::Disabled => SharedAssumedHeight::default(),
            AssumeValid::ChainDefault | AssumeValid::Block(_) => {
                if let Some(share) = &self.chainstate_share
                    && share.role() == ChainstateRole::Background
                {
                    return share.assumed_valid_height();
                }
                let bound = last_assumed_valid_height(
                    header_chain,
                    self.request.chain,
                    self.options.assume_valid,
                    self.minimum_chain_work(),
                );
                SharedAssumedHeight::holding(bound)
            }
        }
    }

    /// The bound below which the node skips scripts on `header_chain`. The active chainstate tells it to the background one: its headers reach the best
    /// header.
    fn share_assumed_valid_bound(&self, header_chain: &HeaderChain) -> SharedAssumedHeight {
        let assumed_height = self.assumed_valid_bound(header_chain);
        let share = self.chainstate_share.as_ref();
        let Some(share) = share.filter(|share| share.role() == ChainstateRole::Active) else {
            return assumed_height;
        };
        let bound = assumed_height.height();
        share.note_assumed_valid_height(bound);
        match bound {
            Some(height) => crate::log_info!("script checks are skipped up to height {height}"),
            None => crate::log_info!("script checks are skipped for no block"),
        }
        assumed_height
    }

    /// Whether the node was out of its initial download at the last new tip, without looking at a
    /// tip again.
    pub(crate) fn was_out_of_initial_download(&self) -> bool {
        self.initial_download.has_left()
    }

    fn resume_context(&self) -> ResumeContext {
        ResumeContext {
            chain: self.request.chain,
            coin_readers: self.options.coin_store.readers,
            assembly: self.options.assembly,
            coin_writes: self.options.coin_writes,
        }
    }

    /// One pass: the headers, the starting point (the state on disk or the genesis block), then
    /// every block to the tip.
    fn attempt<Set: UtxoState>(
        &mut self,
        mut checkpoint: Option<Checkpoint<Set>>,
        verifier: &dyn InputVerifier,
    ) -> Result<Attempt<Set>, SyncError> {
        let state_tip = self.state_tip_of(checkpoint.as_ref());
        let (best_chain, header_peer) = self.headers_of_the_pass(checkpoint.as_mut(), state_tip)?;
        // Nobody to give the blocks of the headers it knows: the follower connects those it has, and takes the others as they come.
        // A snapshot that still loads is waited for all the same: it may be refused.
        let has_nobody_to_ask = !self.borrows_blocks() && header_peer.is_none();
        self.index_headers(&best_chain);
        let own_chain = self.chain_left_later(state_tip, &best_chain);
        let stays_on_its_chain = own_chain.is_some();
        let header_chain = own_chain.unwrap_or(best_chain);
        self.probe_memory_after_headers(&header_chain);
        let end_of_own_blocks = has_nobody_to_ask
            .then(|| self.end_of_own_blocks(state_tip, &header_chain))
            .flatten();
        let planned_tip =
            end_of_own_blocks.unwrap_or_else(|| reached_tip(self.request.target, &header_chain));
        let assumed_height = self.share_assumed_valid_bound(&header_chain);
        let assumed_valid = AssumedValidVerifier::following(verifier, assumed_height);
        let (mut slot, last_validated_height) =
            self.validator_slot(checkpoint, &header_chain, planned_tip, &assumed_valid)?;
        self.publish_served_chain(&header_chain, last_validated_height);
        self.prepare_the_history()?;
        let next_height = last_validated_height
            .checked_add(1)
            .ok_or(SyncError::Download(DownloadError::HeightOverflow))?;
        let leaves_the_rest_to_the_follower = stays_on_its_chain
            || (has_nobody_to_ask && end_of_own_blocks.is_none() && slot.loading.is_none())
            || self.leaves_the_rest_to_pruned_peers(&header_chain, next_height);
        let validated = if leaves_the_rest_to_the_follower {
            self.store_the_files_and_stay_at(&header_chain, last_validated_height)?
        } else {
            self.validate_with_the_files(&mut slot, &header_chain, next_height, planned_tip)?
        };
        let tip = validated.tip;
        let end = self.end_of_attempt(validated)?;
        let validator = self.made_validator(slot, &header_chain, tip)?;
        let finished = validator.finish().map_err(SyncError::Validation)?;
        Ok(Attempt {
            synced: SyncedChain {
                set: finished.set,
                tip,
                peer: header_peer,
                header_count: u64::from(header_chain.tip_height()).saturating_add(1),
                tally: finished.tally,
                stage_times: finished.stage_times,
                batch_count: finished.batch_count,
                dropped_peers: self.pool.dropped_peers().to_vec(),
                refused_blocks: self.refused_blocks.clone(),
                refused_on_receipt: self.refused_on_receipt.clone(),
                resumed_from: None,
                last_assumed_valid_height: assumed_valid.last_assumed_height(),
                assumed_valid_inputs: assumed_valid.assumed_inputs(),
                checkpoint_count: self.checkpoint_heights.len(),
                checkpoint_heights: self.checkpoint_heights.clone(),
                downloads_started: self.downloads_started,
                cache: self.cache_watch.report(),
                announcement_count: self.announcements_made(),
                wall_times: self.wall_times,
                peers: self.pool.peer_summaries(),
            },
            header_chain,
            end,
        })
    }

    /// What the session of a history does before it validates any other block of it; nothing for the active chainstate.
    fn prepare_the_history(&mut self) -> Result<(), SyncError> {
        // Once published: the published records keep the transaction counts.
        self.release_background_entries();
        self.keep_the_history_for_the_indexes()
    }

    /// The chain of most work that the session finds from `state_tip`, and the handshake of the peer that brought its end, if one did:
    /// the coins of `loaded` are told meanwhile.
    fn headers_of_the_pass<Set: UtxoState>(
        &mut self,
        loaded: Option<&mut Checkpoint<Set>>,
        state_tip: ChainTip,
    ) -> Result<(HeaderChain, Option<PeerHandshake>), SyncError> {
        let (mut header_chain, header_peer) = if self.borrows_blocks() {
            (self.borrowed_headers(state_tip)?, None)
        } else {
            let answers = self.answers_before_the_headers(loaded, state_tip);
            self.sync_headers(state_tip, answers)?
        };
        self.share_header_chunks(&mut header_chain);
        Ok((header_chain, header_peer))
    }

    /// Reads where the blocks of the files that the operator gave are (`-loadblock`).
    fn take_blocks_of_files(&mut self) {
        let block_files = self.request.peers.directions().block_files;
        let Some(storage) = self.storage.as_mut().filter(|_| !block_files.is_empty()) else {
            return;
        };
        let imported = ImportedBlocks::of_files(&block_files, self.request.chain, storage);
        self.imported_blocks = Arc::new(imported);
    }

    /// The last block of `header_chain` that the node holds with each one from `state_tip` to it; `None` when it does not hold the next one.
    fn end_of_own_blocks(
        &self,
        state_tip: ChainTip,
        header_chain: &HeaderChain,
    ) -> Option<ChainTip> {
        if header_chain.hash_at(state_tip.height) != Some(state_tip.block_hash) {
            return None;
        }
        let mut end = None;
        for height in state_tip.height.checked_add(1)?..=header_chain.tip_height() {
            let block_hash = header_chain.hash_at(height)?;
            if self.own_place_of(&block_hash).is_none() {
                break;
            }
            end = Some(ChainTip { height, block_hash });
        }
        end
    }

    /// Where the block `block_hash` is when no peer has to give it: in the storage, or in a file of the operator.
    fn own_place_of(&self, block_hash: &BlockHash) -> Option<OwnPlace> {
        let entry = self.storage.as_ref()?.index().entry(block_hash)?;
        let stored = entry.block_position.map(OwnPlace::Stored);
        stored.or_else(|| {
            let imported = self.imported_blocks.place_of(block_hash);
            imported.map(OwnPlace::Imported)
        })
    }

    /// The blocks of `header_chain` from `first_height` to `tip` that no peer has to give.
    fn own_blocks_between(
        &self,
        header_chain: &HeaderChain,
        first_height: u32,
        tip: ChainTip,
    ) -> Option<OwnBlocks> {
        let reader = OwnBlockReader {
            stored: self.storage.as_ref()?.block_reader(),
            imported: Arc::clone(&self.imported_blocks),
        };
        let places = (first_height..=tip.height)
            .map(|height| self.own_place_of(&header_chain.hash_at(height)?))
            .collect();
        OwnBlocks::new(reader, places)
    }

    /// The validator's slot and the height the blocks start after.
    fn validator_slot<'verifier, Set: UtxoState>(
        &mut self,
        checkpoint: Option<Checkpoint<Set>>,
        header_chain: &HeaderChain,
        tip: ChainTip,
        verifier: &'verifier dyn InputVerifier,
    ) -> Result<(ValidatorSlot<'verifier, Set>, u32), SyncError> {
        let is_loading = self
            .pending_state
            .as_ref()
            .is_some_and(|pending| !pending.is_finished());
        if is_loading
            && checkpoint.is_none()
            && let Some(pending) = self.pending_state.take()
        {
            let base_height = pending.base().height;
            return Ok((ValidatorSlot::loading(pending, verifier), base_height));
        }
        let (mut validator, last_validated_height) =
            self.starting_point(checkpoint, header_chain, tip, verifier)?;
        let set = validator.set_mut();
        set.note_header_chain(header_chain);
        set.take_dialer(&self.options.dialer);
        set.take_coin_writes(self.options.coin_writes);
        set.take_coin_readers(self.options.coin_store.readers)
            .map_err(SyncError::State)?;
        Ok((ValidatorSlot::made(validator), last_validated_height))
    }

    /// The slot's validator, made once the snapshot is loaded when no segment made it (a tip at the
    /// snapshot's base): what the sync finishes with.
    fn made_validator<'verifier, Set: UtxoState>(
        &mut self,
        mut slot: ValidatorSlot<'verifier, Set>,
        header_chain: &HeaderChain,
        tip: ChainTip,
    ) -> Result<ChainValidator<'verifier, Set>, SyncError> {
        if let Some(loading) = slot.loading.take() {
            let start =
                StartAfterLoad::along(header_chain, tip, self.resume_context(), self.persistence);
            let mut wait_beside = || {
                thread::sleep(LOADING_EVENT_WAIT);
                Ok(())
            };
            let (made, base) = validator_after_load(&loading, &mut wait_beside, &start)?;
            self.pool.announce_start_height(base.height);
            slot.made = Some(made);
            slot.loaded_base = Some(base);
        }
        if slot.loaded_base.is_some() {
            self.loaded_state_base = slot.loaded_base;
        }
        slot.made.ok_or(SyncError::ValidatorNeverMade)
    }

    /// Step 3: the validator the blocks after the starting point go to, and the height of that
    /// point: the state on disk, taken back to the peers' chain if it left it, or the genesis
    /// block.
    fn starting_point<'verifier, Set: UtxoState>(
        &mut self,
        checkpoint: Option<Checkpoint<Set>>,
        header_chain: &HeaderChain,
        tip: ChainTip,
        verifier: &'verifier dyn InputVerifier,
    ) -> Result<(ChainValidator<'verifier, Set>, u32), SyncError> {
        let checkpoint = self.checkpoint_once_loaded(checkpoint)?;
        let starting_start = Instant::now();
        let checkpoint = if let Some(found) = checkpoint {
            Some(self.rewind_off_chain_checkpoint(found, header_chain)?)
        } else {
            self.forget_spent_coins()?;
            None
        };
        let last_validated_height = checkpoint
            .as_ref()
            .map_or(GENESIS_HEIGHT, |found| found.tip.height);
        let validator = match checkpoint {
            Some(checkpoint) => resume_on(
                checkpoint,
                header_chain,
                tip,
                verifier,
                self.resume_context(),
            )?,
            None => self.start_on_genesis(verifier)?,
        };
        self.wall_times.starting_point = self
            .wall_times
            .starting_point
            .saturating_add(starting_start.elapsed());
        Ok((validator, last_validated_height))
    }

    /// The state's checkpoint, once the snapshot loading meanwhile, if any, is loaded: read from
    /// the disk then, and its height announced to the peers that connect from now on.
    fn checkpoint_once_loaded<Set: UtxoState>(
        &mut self,
        checkpoint: Option<Checkpoint<Set>>,
    ) -> Result<Option<Checkpoint<Set>>, SyncError> {
        let Some(pending) = self.pending_state.take() else {
            return Ok(checkpoint);
        };
        let wait_start = Instant::now();
        pending.wait().map_err(SyncError::SnapshotLoad)?;
        crate::log_debug!(
            LogCategory::Bench,
            "[snapshot] the starting point waited {:.3} s for the snapshot loading beside the headers",
            wait_start.elapsed().as_secs_f64()
        );
        let loaded = checkpoint_after_load::<Set>(&pending, self.request.chain, self.persistence)?;
        if let Some(found) = loaded.as_ref() {
            self.pool.announce_start_height(found.tip.height);
            self.loaded_state_base = Some(found.tip);
        }
        Ok(loaded)
    }

    /// The checkpoint to resume from: `checkpoint` itself when the peers' chain holds its block,
    /// or, when that chain forked below it, the set taken back: to the fork, block by block,
    /// when the storage holds the blocks in between; to a block under it otherwise, with the coins spent since
    /// ([`crate::storage::spent_logs`]).
    fn rewind_off_chain_checkpoint<Set: UtxoState>(
        &mut self,
        checkpoint: Checkpoint<Set>,
        header_chain: &HeaderChain,
    ) -> Result<Checkpoint<Set>, SyncError> {
        let Some(fork) = self.fork_to_go_back_to(checkpoint.tip, header_chain)? else {
            return Ok(checkpoint);
        };
        self.tell_of_a_chain_left(checkpoint.tip, fork, header_chain);
        let (Some(storage), Some(persistence)) = (self.storage.as_mut(), self.persistence) else {
            return Ok(checkpoint);
        };
        let way_back = WayBack {
            storage,
            persistence,
            chain: self.request.chain,
        };
        way_back.go_to(checkpoint, fork)
    }

    /// Where `header_chain` leaves the one of the state, at `state_tip`; `None` when the state stays where it is.
    fn fork_to_go_back_to(
        &mut self,
        state_tip: ChainTip,
        header_chain: &HeaderChain,
    ) -> Result<Option<ChainTip>, SyncError> {
        let (Some(storage), true) = (self.storage.as_mut(), self.persistence.is_some()) else {
            return Ok(None);
        };
        storage
            .settle_spent_logs_at(state_tip)
            .map_err(SyncError::Storage)?;
        let fork = fork_below(state_tip, header_chain, storage).filter(|fork| *fork != state_tip);
        // A chain that stops below the state, as at a tip named below it, is no chain that left the state's: nothing to rewind,
        // `resume_on` refuses, unless it stops under a block refused. One that left it may be shorter and have more work.
        let is_left = |last_shared: &ChainTip| {
            last_shared.height < header_chain.tip_height()
                || self.refuses_one_down_to(state_tip, *last_shared)
        };
        Ok(fork.filter(is_left))
    }

    /// Takes away the coins kept to go back under a state that is no more.
    fn forget_spent_coins(&mut self) -> Result<(), SyncError> {
        match self.storage.as_mut() {
            Some(storage) => storage
                .spent_logs_mut()
                .remove_all()
                .map_err(|error| SyncError::Storage(StorageError::SpentCoins(error))),
            None => Ok(()),
        }
    }

    /// Marks `block_hash` invalid: its headers are refused in this session, and the block index says
    /// it, so that no later start goes on from its branch. A peer that gives its headers again after
    /// a restart has it judged again: a fault of the machine, once, does not cut the node off.
    pub(crate) fn mark_invalid(&mut self, block_hash: &BlockHash) {
        self.invalid_blocks.insert(*block_hash);
        if let Some(storage) = self.storage.as_mut() {
            storage.note_invalid(block_hash);
        }
    }

    /// Reads the blocks that the operator refused before this start, and refuses them again: the
    /// block index is read after, and gives a chain without them.
    fn refuse_what_the_operator_refused(&mut self) -> Result<(), SyncError> {
        let Some(persistence) = self.persistence else {
            return Ok(());
        };
        self.invalidated_blocks = InvalidatedBlocks::read_from(persistence.state_directory())
            .map_err(SyncError::InvalidatedBlocks)?;
        for block_hash in self.invalidated_blocks.iter() {
            self.invalid_blocks.insert_refused_by_order(*block_hash);
            let Some(storage) = self.storage.as_mut() else {
                continue;
            };
            if storage.index().entry(block_hash).is_none() {
                // The list has no checksum: a name that the disk changed reads as well as any other. And a power cut may have
                // kept the order without the header of its block.
                crate::log_warning!(
                    "{INVALIDATED_BLOCKS_FILE_NAME} names the block {block_hash} among those that invalidateblock refused, and this node knows no such block: the file may be damaged. See that getchaintips calls invalid the chain that you refused, or give its block to invalidateblock again; reconsiderblock takes back the order on this name"
                );
            }
            storage.note_refused(block_hash);
        }
        Ok(())
    }

    /// Records the mutated copies found on receipt among the peers left since `dropped_before`:
    /// their senders were left by the download, the blocks were taken from other peers, and none
    /// was marked.
    fn record_mutated_copies(&mut self, dropped_before: u64) {
        let mut mutated_copies = Vec::new();
        for dropped in self.pool.dropped_since(dropped_before) {
            if let DropCause::MutatedBlock(mutated) = &dropped.cause {
                mutated_copies.push(RefusedBlock {
                    block: mutated.clone(),
                    verdict: BlockVerdict::MutatedCopy,
                    sender: Some(dropped.address),
                });
            }
        }
        for mutated_copy in mutated_copies {
            push_recent(&mut self.refused_blocks, mutated_copy);
        }
    }

    /// Every block refused so far, whatever refused it.
    pub(crate) fn refused_block_count(&self) -> usize {
        self.refused_blocks
            .len()
            .saturating_add(self.refused_on_receipt.len())
    }

    /// Keeps the addresses of the peers file: candidates when the node picks its peers, only
    /// remembered for the next peers file when the operator named them.
    fn remember_addresses(&mut self, remembered: &[crate::address::GossipedAddress]) {
        for gossiped in remembered {
            self.pool.remember_gossiped_address(gossiped);
        }
        self.pool.begin_to_tell_of_the_map();
    }

    /// Writes the peers file, at shutdown.
    pub(crate) fn write_peers_file_at_shutdown(&self) -> Result<(), SyncError> {
        let Some(persistence) = self.persistence else {
            return Ok(());
        };
        let magic = self.request.chain.block_file_magic();
        let addresses = self.pool.address_book().records_to_remember();
        write_peers_file(&persistence.peers_file(), magic, &addresses).map_err(SyncError::PeersFile)
    }

    /// Writes the peers file at the end, and the anchors file. A node starts without them: refused, it is told and stops
    /// nothing.
    pub(crate) fn write_peers_file_or_tell(&mut self) {
        if let Err(error) = self.write_peers_file_at_shutdown() {
            crate::log_error!("{error}: the next start looks for peers anew");
        }
        self.write_anchors_file_or_tell();
        self.write_reached_addresses_or_tell();
        self.write_address_sources_or_tell();
    }

    /// Goes on from who told the earlier runs of their addresses; without it, each counts as told by itself.
    fn read_address_sources_or_tell(&mut self) {
        let Some(persistence) = self.persistence else {
            return;
        };
        let path = sources_file_in(persistence.state_directory());
        if let Err(error) = self.pool.address_book_mut().read_sources_from(&path) {
            crate::log_warning!("{} does not read: {error}", path.display());
        }
    }

    /// Writes who told of the addresses of the peers file. The node does without it.
    fn write_address_sources_or_tell(&self) {
        let Some(persistence) = self.persistence else {
            return;
        };
        let path = sources_file_in(persistence.state_directory());
        if let Err(error) = self.pool.address_book().write_sources_to(&path) {
            crate::log_warning!("{} not written: {error}", path.display());
        }
    }

    /// Goes on from the answers of the earlier runs; without them, from none.
    fn read_reached_addresses_or_tell(&mut self) {
        let Some(persistence) = self.persistence else {
            return;
        };
        let path = reached_file_in(persistence.state_directory());
        match ReachedAddresses::read_from(&path) {
            Ok(reached) => *self.pool.address_book_mut().reached_mut() = reached,
            Err(error) => crate::log_warning!("{} does not read: {error}", path.display()),
        }
    }

    /// Writes the answers of the addresses called since the last time. The node does without them.
    pub(crate) fn write_reached_addresses_or_tell(&mut self) {
        let Some(persistence) = self.persistence else {
            return;
        };
        let path = reached_file_in(persistence.state_directory());
        if let Err(error) = self.pool.reached_until_now().write_if_needed(&path) {
            crate::log_warning!("{} not written: {error}", path.display());
        }
    }

    fn write_anchors_file_or_tell(&self) {
        let (Some(persistence), Some(anchors)) = (self.persistence, self.pool.anchors_to_keep())
        else {
            return;
        };
        crate::log_info!(
            "DumpAnchors: Flush {} outbound block-relay-only peer addresses to {ANCHORS_FILE_NAME}",
            anchors.len()
        );
        let magic = self.request.chain.block_file_magic();
        if let Err(error) = write_anchors_file(&persistence.anchors_file(), magic, &anchors) {
            crate::log_error!("anchors file: {error}: the next start calls none of them first");
        }
    }

    /// The peers for blocks alone of before the last stop are called first, when the node picks its peers.
    fn call_the_anchors_first(&mut self) {
        let Some(persistence) = self.persistence else {
            return;
        };
        if !self.pool.picks_its_peers() {
            return;
        }
        let magic = self.request.chain.block_file_magic();
        let anchors =
            take_anchors_file(&persistence.anchors_file(), magic).unwrap_or_else(|error| {
                crate::log_warning!("{error}: no anchor is called");
                Vec::new()
            });
        crate::log_info!(
            "{} block-relay-only anchors will be tried for connections.",
            anchors.len()
        );
        self.pool.call_first(anchors);
    }

    /// The header chain a sync starts from, at the genesis block.
    fn new_header_chain(&self) -> HeaderChain {
        let network = self.request.chain.p2p_network();
        let Some(shared_with) = self.headers_shared_with.as_ref() else {
            return HeaderChain::new(network);
        };
        HeaderChain::with_shared_heights(
            network,
            HeaderBudget::DEFAULT,
            shared_with.block_heights(),
        )
    }

    /// Has `header_chain` take the chunks of headers the chain it shares them with holds the same
    /// (the active chainstate's, for the background one).
    fn share_header_chunks(&self, header_chain: &mut HeaderChain) {
        let Some(shared_with) = self.headers_shared_with.as_ref() else {
            return;
        };
        let active_headers = shared_with.active_headers();
        header_chain.share_header_chunks_of(&active_headers);
    }

    /// Takes the headers up to the target block from the chain the session shares them with (the
    /// active chainstate's, for the background one).
    fn take_shared_headers(&self, header_chain: &mut HeaderChain) {
        let (Some(shared_with), SyncTarget::Tip(tip)) =
            (self.headers_shared_with.as_ref(), self.request.target)
        else {
            return;
        };
        let active_headers = shared_with.active_headers();
        let Ok(target_index) = usize::try_from(tip.height) else {
            return;
        };
        let target_is_shared = active_headers
            .get(target_index)
            .is_some_and(|header| header.block_hash() == tip.block_hash);
        if !target_is_shared {
            return;
        }
        let appended = append_shared_headers(header_chain, &active_headers, target_index);
        if appended.is_err() {
            *header_chain = header_chain.restarted();
        }
    }

    /// The active session's headers from the genesis block through the state's tip to the last one
    /// stored, read from the block index: a node that restarts does not ask its peers for every
    /// header again.
    fn take_stored_headers(
        &self,
        header_chain: &mut HeaderChain,
        state_tip: ChainTip,
    ) -> StoredHeaders {
        let is_seedable = self.chainstate_role() == ChainstateRole::Active
            && header_chain.tip_height() == GENESIS_HEIGHT;
        if !is_seedable {
            return StoredHeaders::Left;
        }
        let Some(storage) = self.storage.as_ref() else {
            return StoredHeaders::Left;
        };
        let started = Instant::now();
        let Some(places) = self.stored_chain_places(storage.index(), &state_tip.block_hash) else {
            return StoredHeaders::Left;
        };
        if places.len() <= 1 {
            // The genesis block alone: nothing was stored.
            return StoredHeaders::Left;
        }
        if let Err(refusal) = append_stored_headers(header_chain, storage.index(), &places) {
            crate::log_warning!(
                "headers: the block index's chain to the state's tip does not append ({refusal}); every header is asked of the peers"
            );
            *header_chain = header_chain.restarted();
            return StoredHeaders::Left;
        }
        crate::log_debug!(
            LogCategory::Bench,
            "headers: {} read from the block index in {:.3} s",
            places.len(),
            started.elapsed().as_secs_f64()
        );
        StoredHeaders::Taken
    }

    /// Listens for the peers of Tor, and asks Tor for the onion service that leads to the node.
    fn be_reached_through_tor(&mut self) -> Result<(), SyncError> {
        let onion = self.request.peers.directions().onion;
        let bound = self
            .pool
            .listen_for_onions(&onion.listening.binds)
            .map_err(SyncError::Listen)?;
        self.pool.name_own_onions(onion.listening.external);
        let (Some(settings), Some(planned)) = (onion.service, onion.listening.target) else {
            return Ok(());
        };
        let target = ServiceTarget {
            service_port: self.request.chain.default_port(),
            address: bound.first().copied().unwrap_or(planned),
        };
        if bound.len() > 1 {
            crate::log_warning!(
                "Several addresses wait for what comes from Tor: the onion address of this node leads to {}.",
                target.address
            );
        }
        self.pool.keep_onion_service(settings, target);
        Ok(())
    }

    /// Step 2: the chain's headers from the genesis block to the tip, and the handshake of the peer
    /// that brought them, if one did, while `answers` are given about the coins.
    fn sync_headers(
        &mut self,
        state_tip: ChainTip,
        answers: Option<AnswersMeanwhile<'_>>,
    ) -> Result<(HeaderChain, Option<PeerHandshake>), SyncError> {
        let headers_start = Instant::now();
        let mut header_chain = self.new_header_chain();
        self.take_shared_headers(&mut header_chain);
        let stored = self.take_stored_headers(&mut header_chain, state_tip);
        let header_rules = ConsensusHeaderRules::for_chain(self.request.chain, NodeClock::System);
        let state_tip_publication = self.publication.as_ref().map(|publication| {
            StateTipPublication::new(
                publication,
                state_tip,
                self.storage.as_ref(),
                prune_mode_of(self.options.prune),
                state_file_of(self.persistence),
            )
        });
        let tip_publication = state_tip_publication
            .as_ref()
            .map(|publication| publication as &dyn HeaderProgress);
        self.serve_the_chain_held(&header_chain, state_tip, tip_publication);
        let header_target = self.header_target_from(&header_chain, state_tip)?;
        let missing_tip = header_target.missing_from(&header_chain);
        let outlook = LoneOutlook::of_chain(
            &header_chain,
            self.request.chain,
            self.minimum_chain_work(),
            self.publication.as_ref(),
        )
        .without_the_header_of(missing_tip, self.pending_state.as_ref())
        .silent_for(self.longest_silence_with(&header_chain, state_tip));
        let start = match way_to_start(&mut self.pool, self.request, outlook) {
            Ok(start) => start,
            Err(header_error) => return Err(self.failed_headers(header_error, &header_chain)),
        };
        check_a_load_that_ended(self.pending_state.as_ref())?;
        let WayToStart::WithHeaders(alone) = start else {
            return Ok(self.alone_with(header_chain));
        };
        let progress = InitialSyncProgress::new(tip_publication);
        let checks = HeaderChecks {
            context_rules: &header_rules,
            invalid_blocks: &self.invalid_blocks,
            low_work: self.low_work_guard(),
            progress: &progress,
            chain_left: stored.chain_left_by_peer(),
        };
        let held_tip = header_chain.tip_hash();
        let timeouts = header_timeouts_of(&self.options, alone);
        let synced = answering_meanwhile(answers, || {
            let pool = &mut self.pool;
            sync_headers_from_pool(pool, &mut header_chain, header_target, timeouts, checks)
        });
        self.end_headers(synced, header_chain, held_tip, headers_start)
    }

    /// What the headers end with: `header_chain`, which `synced` says how it came from `held_tip`, and who gave its end.
    fn end_headers(
        &mut self,
        synced: Result<Option<(HeaderSyncReport, PeerId)>, HeaderSyncError>,
        header_chain: HeaderChain,
        held_tip: BlockHash,
        headers_start: Instant,
    ) -> Result<(HeaderChain, Option<PeerHandshake>), SyncError> {
        let header_peer = match synced {
            Ok(Some((_, header_peer))) => header_peer,
            Ok(None) => return Ok(self.alone_with(header_chain)),
            Err(header_error) => return Err(self.failed_headers(header_error, &header_chain)),
        };
        // Only a peer that gave the last header is known to have the whole chain: when the headers
        // held came from the index, the one that answered may stand below their end.
        self.header_peer = (header_chain.tip_hash() != held_tip).then_some(header_peer);
        let handshake = self.end_of_headers(header_peer, headers_start)?;
        Ok((header_chain, handshake))
    }

    /// The answers about the coins while the headers come: from `loaded`, the state after
    /// `state_tip`, or without a coin after the genesis block, whose own nobody can spend. None
    /// while a snapshot loads: its coins are not there yet.
    fn answers_before_the_headers<'set, Set: UtxoState>(
        &self,
        loaded: Option<&'set mut Checkpoint<Set>>,
        state_tip: ChainTip,
    ) -> Option<AnswersMeanwhile<'set>> {
        if self.pending_state.is_some() {
            return None;
        }
        let requests = self.publication.as_ref()?.requests.clone();
        Some(match loaded {
            Some(found) => AnswersMeanwhile::from_set(requests, &mut found.set, state_tip),
            None => AnswersMeanwhile::without_a_coin(requests, state_tip),
        })
    }

    /// How long nobody may answer before the node goes on with `header_chain`, its blocks being in the state up to `state_tip`
    /// ([`longest_silence_with`]).
    fn longest_silence_with(
        &self,
        header_chain: &HeaderChain,
        state_tip: ChainTip,
    ) -> Option<Duration> {
        let consensus = self.request.chain.parameters().consensus();
        let absence = Absence {
            now_seconds: NodeClock::System.now().seconds(),
            spacing_seconds: consensus.target_spacing_seconds().get(),
        };
        longest_silence_with(header_chain, state_tip, self.minimum_chain_work(), absence)
    }

    /// The headers to go to from `header_chain`, held already.
    fn header_target_from(
        &self,
        header_chain: &HeaderChain,
        state_tip: ChainTip,
    ) -> Result<HeaderTarget, SyncError> {
        if let SyncTarget::Tip(tip) = self.request.target {
            return Ok(HeaderTarget::Tip(tip));
        }
        let block_to_hold = self.block_a_chain_must_hold(header_chain, state_tip)?;
        Ok(block_to_hold.map_or(HeaderTarget::PeerBest, HeaderTarget::PeerBestThrough))
    }

    /// The block without which a chain is none for a node that started from a snapshot, as long as the
    /// history under it is not checked: the coins cannot go back under its base. That of the state
    /// when `header_chain`, held already, does not know the base. `None` for any other node.
    fn block_a_chain_must_hold(
        &self,
        header_chain: &HeaderChain,
        state_tip: ChainTip,
    ) -> Result<Option<ChainTip>, SyncError> {
        if let Some(pending) = &self.pending_state {
            return Ok(Some(pending.base()));
        }
        let Some(persistence) = self.persistence else {
            return Ok(None);
        };
        let base = read_snapshot_marker(persistence).map_err(SyncError::Chainstates)?;
        Ok(base.map(|block_hash| {
            let height = header_chain.height_of(&block_hash);
            height.map_or(state_tip, |height| ChainTip { height, block_hash })
        }))
    }

    /// The end of the headers, which `header_peer` gave the last of: its handshake. `None` for a peer
    /// that called the node: the download asks those it called, and the follower everybody.
    fn end_of_headers(
        &mut self,
        header_peer: PeerId,
        started_at: Instant,
    ) -> Result<Option<PeerHandshake>, SyncError> {
        let Some(handshake) = self.pool.handshake_of(header_peer).cloned() else {
            return Err(last_failure(&self.pool));
        };
        let headers = &mut self.wall_times.headers;
        *headers = headers.saturating_add(started_at.elapsed());
        let kind = self.pool.kind_of(header_peer);
        let is_a_caller = kind.is_some_and(|kind| !kind.is_outbound());
        Ok((!is_a_caller).then_some(handshake))
    }

    /// The sync's error for headers that ended on `header_error`, with `header_chain` held.
    fn failed_headers(
        &mut self,
        header_error: HeaderSyncError,
        header_chain: &HeaderChain,
    ) -> SyncError {
        match header_error {
            HeaderSyncError::NoPeerLeft => last_failure(&self.pool),
            HeaderSyncError::StopRequested => self.stop_with_headers(header_chain),
            other => SyncError::Headers(other),
        }
    }

    /// Step 3, from scratch: the genesis block, downloaded and checked, and the validator started
    /// on it.
    fn start_on_genesis<'verifier, Set: UtxoState>(
        &mut self,
        verifier: &'verifier dyn InputVerifier,
    ) -> Result<ChainValidator<'verifier, Set>, SyncError> {
        let genesis_hash = self.request.chain.p2p_network().genesis_block_hash();
        // Built in: asked of the peers, it waited a minute for each silent one before any block was
        // downloaded.
        let genesis_bytes = genesis_block_bytes(self.request.chain);
        let parameters = self.request.chain.parameters();
        let empty_set = Set::empty_after_genesis(
            self.persistence,
            self.request.chain,
            self.options.assembly.expected_coin_count,
        )
        .map_err(SyncError::State)?;
        let validator = ChainValidator::starting_at_genesis(
            empty_set,
            &genesis_bytes,
            parameters,
            verifier,
            self.options.assembly.pipeline,
        )
        .map_err(SyncError::Validation)?
        .with_receipt_checks(ReceiptChecks::MerkleRootAndWitnessCommitment);
        self.store_genesis(genesis_hash, &genesis_bytes)?;
        Ok(validator)
    }

    /// Adds every header of `header_chain` to the block index, as the node adds each header it
    /// accepts; headers already known are left as they are.
    fn index_headers(&mut self, header_chain: &HeaderChain) {
        if self.chainstate_role() == ChainstateRole::Background {
            return;
        }
        let Some(storage) = self.storage.as_mut() else {
            return;
        };
        let header_count = usize::try_from(header_chain.tip_height()).unwrap_or(0);
        storage.reserve_headers(header_count.saturating_add(1));
        for height in GENESIS_HEIGHT..=header_chain.tip_height() {
            let Some(header) = header_chain.header_at(height) else {
                break;
            };
            storage.add_header(height, *header);
        }
        if let Err(refusal) = storage.place_found_blocks() {
            crate::log_warning!(
                "{refusal}: the blocks found in the files are looked at again at the next start"
            );
        }
        let shared_chunks = storage.share_header_chunks_of(header_chain.headers());
        crate::log_debug!(
            LogCategory::Bench,
            "block index: {shared_chunks} chunks of headers shared with the header chain"
        );
    }

    /// Stores the genesis block, checked, first in the first block file. It has no undo data: its coinbase never enters the set.
    fn store_genesis(
        &mut self,
        genesis_hash: BlockHash,
        genesis_bytes: &[u8],
    ) -> Result<(), SyncError> {
        let Some(storage) = self.storage.as_mut() else {
            return Ok(());
        };
        let genesis = BlockView::decode_exact(genesis_bytes).map_err(|decode_error| {
            SyncError::RefusedOnReceipt(ReceiptRefusal::Undecodable {
                height: GENESIS_HEIGHT,
                decode_error,
            })
        })?;
        let transaction_count = u32::try_from(genesis.transactions.len()).unwrap_or(u32::MAX);
        storage
            .store_block(&genesis_hash, genesis_bytes, transaction_count)
            .map_err(SyncError::Storage)?;
        Ok(())
    }

    /// Steps 4 and 5: the blocks of `block_hashes`, the first at `first_height`, in one download;
    /// the state is written at each checkpoint of the interval while the download goes on.
    fn validate_in_segments<Set: UtxoState>(
        &mut self,
        slot: &mut ValidatorSlot<'_, Set>,
        header_chain: &HeaderChain,
        first_height: u32,
        tip: ChainTip,
    ) -> Result<ValidatedBlocks, SyncError> {
        let mut reached_tip = tip;
        let mut end = SegmentEnd::Reached;
        if first_height <= tip.height {
            let segment = self.validate_segment(slot, header_chain, first_height, tip);
            // Where the sync resumed from holds whatever the segment came to.
            if slot.loaded_base.is_some() {
                self.loaded_state_base = slot.loaded_base;
            }
            let reached = match segment {
                // Stopped while the snapshot loaded: nothing was validated.
                Err(SyncError::StopRequested) => return Err(self.stop_with_everything_written()),
                ended => ended?,
            };
            reached_tip = reached.tip;
            if reached_tip.height >= first_height {
                self.finish_segment(slot, header_chain, first_height, &reached)?;
            }
            end = reached.end;
        }
        match end {
            SegmentEnd::Reached => {}
            SegmentEnd::StoppedBefore => return Err(self.stop_with_everything_written()),
            SegmentEnd::RefusedNext(refusal) => {
                return Ok(ValidatedBlocks {
                    tip: reached_tip,
                    refusal: Some(refusal),
                });
            }
        }
        if reached_tip == tip {
            // The last blocks are stored: they take the state back further than the coins spent do.
            self.forget_spent_coins()?;
        }
        if self.after_sync == AfterSync::ShutDown {
            self.pool.tell_owed_tips_within(OWED_TIPS_PATIENCE);
            self.flush_storage_again_at_the_end()?;
            self.write_peers_file_or_tell();
        }
        Ok(ValidatedBlocks::up_to(reached_tip))
    }

    /// Announces the last block of the segment from `first_height` that `reached` says, and writes
    /// the state there unless its last checkpoint did.
    fn finish_segment<Set: UtxoState>(
        &mut self,
        slot: &mut ValidatorSlot<'_, Set>,
        header_chain: &HeaderChain,
        first_height: u32,
        reached: &SegmentReached,
    ) -> Result<(), SyncError> {
        let tip = reached.tip;
        self.announce_new_tip(header_chain, first_height, tip);
        if reached.last_checkpoint_height != Some(tip.height) {
            let validator = slot.made.as_mut().ok_or(SyncError::ValidatorNeverMade)?;
            self.write_checkpoint(validator, tip)?;
            self.extend_served_chain(header_chain, reached.next_served_height, tip);
        }
        Ok(())
    }

    /// Whether the follower takes the blocks from `next_height` on itself: a few, the node out of
    /// its initial download, and no peer connected but pruned ones, which serve them.
    fn leaves_the_rest_to_pruned_peers(
        &mut self,
        header_chain: &HeaderChain,
        next_height: u32,
    ) -> bool {
        let missing_count = header_chain
            .tip_height()
            .saturating_add(1)
            .saturating_sub(next_height);
        let is_served_by_pruned_peers = (1..RECENT_BLOCKS).contains(&missing_count);
        if !is_served_by_pruned_peers || self.chain_end().is_none() {
            return false;
        }
        let has_full_peer = !self.pool.outbound_block_source_peers().is_empty();
        if has_full_peer || self.pool.block_source_peers().is_empty() {
            return false;
        }
        let validated_height = next_height.saturating_sub(1);
        let Some(tip_header) = header_chain.header_at(validated_height) else {
            return false;
        };
        let tip_time = tip_header.time;
        let tip_work = work_between(header_chain, GENESIS_HEIGHT, validated_height);
        self.has_left_initial_download(tip_time, tip_work)
    }

    /// How the download of a segment may end before its chain does: when the node goes on following
    /// the best chain; a sync that stops at its tip needs every block of it.
    fn chain_end(&self) -> Option<ChainEnd> {
        let goes_on = self.after_sync == AfterSync::KeepFollowing;
        let is_best_chain = self.request.target == SyncTarget::BestChain;
        (goes_on && is_best_chain).then(|| ChainEnd {
            header_peer: self.header_peer,
            early_end: EarlyEnd::default(),
        })
    }

    /// Publishes to the peers the active chain, validated up to `last_validated_height` along
    /// `header_chain`, and the headers beyond it.
    fn publish_served_chain(&self, header_chain: &HeaderChain, last_validated_height: u32) {
        let validated_tip = header_chain.hash_at(last_validated_height);
        if validated_tip.is_some() && self.served.active_tip_hash() == validated_tip {
            // Served since the start: to find where a million blocks are stored takes a second.
            let heights = header_chain.block_heights().clone();
            self.served
                .publish_headers(header_chain.headers().clone(), heights);
        } else {
            self.serve_to_the_peers(header_chain, last_validated_height);
        }
        if let Some(publication) = self.publication.as_ref() {
            publication.publish_start(
                &self.standing(header_chain, last_validated_height),
                &self.pool,
            );
            publication.chain.note_gone_back();
        }
    }

    /// Serves the chain that the node holds, up to `state_tip`, before it asks its peers for more: they may be
    /// away. The interfaces have it by `tip_publication`. A peer that asks first is answered too, and one that is
    /// slow to answer holds nobody else back.
    fn serve_the_chain_held(
        &self,
        header_chain: &HeaderChain,
        state_tip: ChainTip,
        tip_publication: Option<&dyn HeaderProgress>,
    ) {
        if let Some(publication) = tip_publication {
            publication.headers_appended(header_chain);
        }
        if header_chain.hash_at(state_tip.height) == Some(state_tip.block_hash) {
            self.serve_to_the_peers(header_chain, state_tip.height);
        } else {
            self.served.answer_without_the_chain_held();
        }
        self.open_to_requests(header_chain, state_tip);
    }

    fn serve_to_the_peers(&self, header_chain: &HeaderChain, last_validated_height: u32) {
        // The header chain's chunks, shared, not copied: the served chain holds the same headers.
        let headers = header_chain.headers().clone();
        let positions = self.stored_positions(header_chain, GENESIS_HEIGHT, last_validated_height);
        let active_tip_work = work_between(header_chain, GENESIS_HEIGHT, last_validated_height);
        self.served.publish(ActiveChainView {
            headers,
            heights: header_chain.block_heights().clone(),
            positions,
            active_tip_work,
        });
    }

    /// Ends the interfaces' warm-up before the header sync, once the stored headers are read: they
    /// answer the chain up to the state's tip, or the genesis block until the header of that tip is
    /// known ([`StateTipPublication`]). Opened sooner, a node that restarts would say it is at the
    /// genesis block, and its callers would believe in a reorganisation.
    fn open_to_requests(&self, header_chain: &HeaderChain, state_tip: ChainTip) {
        let Some(publication) = self.publication.as_ref() else {
            return;
        };
        if !publication.has_published() {
            let is_tip_known = header_chain.hash_at(state_tip.height) == Some(state_tip.block_hash);
            if is_tip_known {
                publication.publish_chain(&self.standing(header_chain, state_tip.height));
            } else {
                let genesis_chain = HeaderChain::new(self.request.chain.p2p_network());
                publication.publish_chain(&self.standing(&genesis_chain, GENESIS_HEIGHT));
            }
        }
        if !publication.requests.is_attached() {
            publication.take_requests(&self.pool);
        }
    }

    /// The tip of the state the sync starts from: the checkpoint's, else the genesis block.
    fn state_tip_of<Set: UtxoState>(&self, checkpoint: Option<&Checkpoint<Set>>) -> ChainTip {
        if let Some(found) = checkpoint {
            return found.tip;
        }
        if let Some(pending) = self.pending_state.as_ref() {
            return pending.base();
        }
        ChainTip {
            height: GENESIS_HEIGHT,
            block_hash: self.request.chain.p2p_network().genesis_block_hash(),
        }
    }

    /// Where the sync stands, for the interfaces' publication.
    fn standing<'sync>(
        &'sync self,
        header_chain: &'sync HeaderChain,
        last_validated_height: u32,
    ) -> SyncStanding<'sync> {
        SyncStanding {
            header_chain,
            last_validated_height,
            storage: self.storage.as_ref(),
            snapshot: None,
            prune_mode: prune_mode_of(self.options.prune),
            state_file: state_file_of(self.persistence),
        }
    }

    /// Extends the active chain served to the peers by the segment from `first_height` to `tip`,
    /// once it is stored and the storage flushed.
    fn extend_served_chain(&self, header_chain: &HeaderChain, first_height: u32, tip: ChainTip) {
        let positions = self.stored_positions(header_chain, first_height, tip.height);
        let active_tip_work = work_between(header_chain, GENESIS_HEIGHT, tip.height);
        self.served.extend_active_chain(positions, active_tip_work);
        if let Some(publication) = self.publication.as_ref() {
            publication.publish_segment(&self.standing(header_chain, tip.height));
        }
    }

    /// Where the storage holds each block of `header_chain` from `first_height` to `last_height`;
    /// none without a storage.
    fn stored_positions(
        &self,
        header_chain: &HeaderChain,
        first_height: u32,
        last_height: u32,
    ) -> Vec<Option<BlockPosition>> {
        let mut positions = Vec::new();
        for height in first_height..=last_height {
            let position = header_chain.hash_at(height).and_then(|block_hash| {
                let entry = self.storage.as_ref()?.index().entry(&block_hash)?;
                entry.block_position
            });
            positions.push(position);
        }
        positions
    }

    /// Once the node has left its initial download, tells each peer of the blocks of the new tip it
    /// lacks ([`crate::tip_announcement`]).
    fn announce_new_tip(&mut self, header_chain: &HeaderChain, first_height: u32, tip: ChainTip) {
        let Some(tip_header) = header_chain.header_at(tip.height) else {
            return;
        };
        let tip_work = work_between(header_chain, GENESIS_HEIGHT, tip.height);
        let new_blocks = newest_blocks_between(header_chain, first_height, tip.height);
        let known_height_by = |block_hash: BlockHash| header_chain.height_of(&block_hash);
        let tip_facts = TipFacts {
            time_seconds: tip_header.time,
            chain_work: tip_work,
        };
        self.pool.note_tip_time(tip_header.time);
        self.announce_tip(tip_facts, &new_blocks, &known_height_by, None);
    }

    /// Once out of the initial download, tells each peer what it lacks of `new_blocks`, the blocks
    /// of a new tip of `tip_facts`.
    pub(crate) fn announce_tip(
        &mut self,
        tip_facts: TipFacts,
        new_blocks: &[NewBlock],
        known_height_by: &dyn Fn(BlockHash) -> Option<u32>,
        compact: Option<&HeaderAndShortIds>,
    ) {
        if !self.has_left_initial_download(tip_facts.time_seconds, tip_facts.chain_work) {
            return;
        }
        let announced = blocks_to_announce(new_blocks);
        if let Some(tip) = announced.last() {
            let tip_hash = tip.header.block_hash();
            self.pool.owe_tip_to_who_is_connecting(tip_hash);
        }
        for peer in self.pool.all_connected_peers() {
            if self.announce_to(peer, announced, known_height_by, compact) {
                self.announcement_count = self.announcement_count.saturating_add(1);
            }
        }
    }

    /// Whether the node has left its initial download, its tip of time `tip_time` and chain work
    /// `tip_work`.
    pub(crate) fn has_left_initial_download(&mut self, tip_time: u32, tip_work: ChainWork) -> bool {
        let tip_facts = TipFacts {
            time_seconds: tip_time,
            chain_work: tip_work,
        };
        let minimum_chain_work = self.minimum_chain_work();
        let now = NodeClock::System.now();
        let has_left = self
            .initial_download
            .has_left_after(tip_facts, minimum_chain_work, now);
        if has_left
            && let Some(share) = &self.chainstate_share
            && share.role() == ChainstateRole::Active
        {
            // The split of `-dbcache` turns around.
            share.note_active_left_initial_download();
        }
        has_left
    }

    /// The announcements of new blocks sent to peers, those told once they were connected included.
    pub(crate) fn announcements_made(&self) -> usize {
        let told_once_connected = self.pool.owed_tips_told();
        self.announcement_count.saturating_add(told_once_connected)
    }

    /// Sends `peer` what it lacks of `new_blocks`; whether anything was sent.
    fn announce_to(
        &mut self,
        peer: PeerId,
        new_blocks: &[NewBlock],
        known_height_by: &dyn Fn(BlockHash) -> Option<u32>,
        compact: Option<&HeaderAndShortIds>,
    ) -> bool {
        let Some(announcements) = self.pool.announcements_of(peer) else {
            return false;
        };
        let wants_compact_blocks = self
            .pool
            .compact_state_of(peer)
            .is_some_and(|compact_peer| compact_peer.wants_high_bandwidth);
        let wish = if wants_compact_blocks {
            CompactBlockWish::HighBandwidth
        } else {
            CompactBlockWish::NotAsked
        };
        let view = PeerView {
            prefers_headers: announcements.prefers_headers,
            best_known_height: announcements.last_announced_block.and_then(known_height_by),
            best_sent_height: announcements.last_header_sent.and_then(known_height_by),
        };
        let announcement = announcement_with_compact_blocks(&view, wish, new_blocks);
        log_announcement(&announcement, peer);
        let message = match announcement {
            Announcement::Nothing => return false,
            Announcement::CompactBlock(header) => {
                let Some(message) = self.compact_announcement(peer, &header, compact) else {
                    return false;
                };
                message
            }
            Announcement::Headers(headers) => {
                let last_sent = headers.last().map(BlockHeader::block_hash);
                // At most eight headers: always within a message's bounds.
                let Ok(message) = HeadersMessage::new(headers) else {
                    return false;
                };
                if let Some(last_sent) = last_sent {
                    self.pool.record_header_sent(peer, last_sent);
                }
                NetworkMessage::Headers(message)
            }
            Announcement::Inventory(block_hash) => {
                let Some(inventory) = inventory_of_block(block_hash) else {
                    return false;
                };
                inventory
            }
        };
        // A peer gone meanwhile is reported by its own event: nothing was sent to it.
        self.pool.send(peer, message)
    }

    /// The `cmpctblock` for `header`, from its compact form when it is the one known, and the
    /// header recorded as sent.
    fn compact_announcement(
        &mut self,
        peer: PeerId,
        header: &BlockHeader,
        compact: Option<&HeaderAndShortIds>,
    ) -> Option<NetworkMessage> {
        let block_hash = header.block_hash();
        self.pool.record_header_sent(peer, block_hash);
        let matching = compact.filter(|known| known.header.block_hash() == block_hash);
        if let Some(known) = matching
            && let Ok(message) = bip152_message(COMPACT_BLOCK_COMMAND, known.encode())
        {
            self.compact_blocks_sent = self.compact_blocks_sent.saturating_add(1);
            return Some(message);
        }
        HeadersMessage::new(vec![*header])
            .ok()
            .map(NetworkMessage::Headers)
    }

    /// Downloads the blocks of `segment` on a thread, checks each on receipt, validates each batch
    /// as it arrives on the blocks decoded on receipt (the `validation` crate,
    /// `ChainValidator::validate_every_batch_into`), and stores each validated batch with its undo
    /// data.
    fn validate_segment<Set: UtxoState>(
        &mut self,
        slot: &mut ValidatorSlot<'_, Set>,
        header_chain: &HeaderChain,
        first_height: u32,
        tip: ChainTip,
    ) -> Result<SegmentReached, SyncError> {
        self.pool.forget_block_senders();
        let dropped_before = self.pool.dropped_count();
        let role = self.chainstate_role();
        let segment = self.blocks_of_a_segment(header_chain, first_height, tip)?;
        let chain = self.request.chain;
        let checkpoints = segment.checkpoints;
        let early_end = segment.chain_end.as_ref().map(|end| end.early_end.clone());
        let stop = segment.stop.clone();
        let context = self.resume_context();
        let publication = BlocksPublication::along(header_chain, self.publication.as_ref());
        let mut blocks_kept = self.stored_blocks(tip, publication);
        let pruned_as = self.pruned_as(blocks_kept.rule.stored);
        let prune_rule = PruneRule::alone(&self.options, chain, pruned_as)
            .shared_as(self.chainstate_share.as_ref());
        let room =
            RoomForBlocks::under(prune_rule, self.publication.as_ref(), self.storage.as_ref());
        blocks_kept.files = room.as_ref().map(RoomForBlocks::files);
        let bound = CacheBound::of_a_state(self.persistence, &mut self.cache_watch, chain);
        let mut download = segment_download(
            &mut self.pool,
            self.loan.as_ref(),
            segment,
            &self.options,
            self.persistence,
        )?;
        download.measure_memory_as(role);
        let start = StartAfterLoad::along(header_chain, tip, context, self.persistence);
        let validator = validator_downloading_meanwhile(slot, &mut download, &start)?;
        let mut duties = CheckpointDuties {
            header_chain,
            served: &self.served,
            publication: self.publication.as_ref(),
            prune_rule,
            state_file: state_file_of(self.persistence),
            pruned_file_count: &mut self.pruned_file_count,
            most_unread_bytes: self.options.most_unread_bytes,
            has_told_of_the_wallets: &mut self.has_told_of_the_wallets,
            checkpoint_heights: &mut self.checkpoint_heights,
            wall_times: &mut self.wall_times,
            reached: SegmentReached::going_to(tip, first_height),
        };
        let plan = checkpoints.map(|heights| CheckpointPlan {
            heights,
            duties: &mut duties,
        });
        let questions = questions_to(self.publication.as_ref(), role, header_chain, first_height)?;
        let storage =
            ChainstateStorage::with_role(self.storage.take(), role, blocks_kept, questions);
        let kept = KeptState { bound, room };
        let fed_and_stored = feed_and_store(validator, download, storage, kept, plan);
        let reached = duties.reached;
        match self.end_segment(fed_and_stored, dropped_before) {
            Ok(()) => reached.ended_at(header_chain, early_end.as_ref(), &stop),
            Err(error) => reached.ended_by(error, validator, header_chain),
        }
    }

    /// The blocks of `header_chain` from `first_height` to `tip`, and how their download ends.
    fn blocks_of_a_segment<'chain>(
        &self,
        header_chain: &'chain HeaderChain,
        first_height: u32,
        tip: ChainTip,
    ) -> Result<SegmentBlocks<'chain>, SyncError> {
        Ok(SegmentBlocks {
            blocks: header_chain_blocks(self.request.chain, header_chain, first_height, tip)?,
            checkpoints: self.checkpoints_after(first_height),
            chain_end: self.chain_end(),
            own_blocks: self.own_blocks_between(header_chain, first_height, tip),
            stop: self.download_stop(),
        })
    }

    /// Takes back the storage a segment used, and counts what the segment came to; its failure, if
    /// it failed.
    fn end_segment(
        &mut self,
        (fed, storage, stored): FedAndStored,
        dropped_before: u64,
    ) -> Result<(), SyncError> {
        self.storage = storage;
        self.downloads_started = self.downloads_started.saturating_add(1);
        self.record_mutated_copies(dropped_before);
        stored?;
        let feed_times = fed.map_err(|feed_error| sync_error_of_feed(&self.pool, feed_error))?;
        self.add_feed_times(feed_times);
        Ok(())
    }

    /// The heights the state is written at in a segment from `first_height`, when the session keeps
    /// its state.
    fn checkpoints_after(&self, first_height: u32) -> Option<CheckpointHeights> {
        let base_height = first_height.saturating_sub(1);
        self.persistence.map(|persistence| {
            CheckpointHeights::new(persistence.checkpoint_interval_blocks, base_height)
        })
    }

    /// The blocks a sync to `tip` writes: every one, unless the node prunes and keeps no archive, and would delete
    /// them before anybody reads them.
    fn blocks_to_store(&self, tip: ChainTip) -> BlocksToStore {
        let prunes = self.options.prune.is_some_and(|target| !target.is_manual());
        let verified_at_start = self.options.last_blocks_check.block_count;
        let fits_in_memory = (1..=MOST_BLOCKS_HELD_BACK).contains(&verified_at_start);
        if !prunes || self.keeps_an_archive() || !fits_in_memory {
            return BlocksToStore::Every;
        }
        let every_from_height = match self.chainstate_role() {
            ChainstateRole::Active => self.compressed_from_height(tip),
            ChainstateRole::Background => tip.height.saturating_sub(MIN_BLOCKS_TO_KEEP),
        };
        BlocksToStore::StillRead {
            before_each_write: usize::try_from(verified_at_start).unwrap_or(usize::MAX),
            every_from_height,
        }
    }

    /// Whether the node wrote the [`MIN_BLOCKS_TO_KEEP`] blocks up to `reached`, where a sync along `header_chain` ended. How soon it starts to write
    /// depends on their size: the storage alone tells.
    fn has_stored_last_blocks_under(&self, reached: ChainTip, header_chain: &HeaderChain) -> bool {
        let Some(planned_tip) = tip_at(header_chain, header_chain.tip_height()).ok() else {
            return true;
        };
        let chain = self.request.chain;
        let every_up_to_height = prune_after_height(chain, self.options.block_file_size);
        if reached.height <= every_up_to_height
            || self.blocks_to_store(planned_tip) == BlocksToStore::Every
        {
            return true;
        }
        let last_unneeded_height = reached.height.saturating_sub(MIN_BLOCKS_TO_KEEP);
        self.storage
            .as_ref()
            .and_then(NodeStorage::last_height_without_its_bytes)
            .is_none_or(|height| height <= last_unneeded_height)
    }

    /// What a sync to `tip` writes of its blocks and shows in `publication`, and who may ask for more: whoever reads
    /// the chain it publishes. A history is read by the indexes alone before its end.
    fn stored_blocks<'session>(
        &self,
        tip: ChainTip,
        publication: Option<BlocksPublication<'session>>,
    ) -> StoredBlocks<'session> {
        let stored = self.blocks_to_store(tip);
        let rule = match self.chainstate_role() {
            ChainstateRole::Background => StoringRule {
                wanted: self.blocks_wanted(),
                ..StoringRule::alone(stored)
            },
            ChainstateRole::Active => StoringRule {
                stored,
                every_up_to_height: prune_after_height(
                    self.request.chain,
                    self.options.block_file_size,
                ),
                wanted: self.blocks_wanted(),
                left_at_the_tip: self.options.prune.map(|target| LeftAtTheTip {
                    tip_height: tip.height,
                    target_bytes: target.bytes(),
                }),
            },
        };
        StoredBlocks {
            rule,
            compressed_from_height: self.compressed_from_height(tip),
            publication,
            files: None,
        }
    }

    /// What the readers of the published chain ask for; nothing without interfaces.
    fn blocks_wanted(&self) -> BlocksWanted {
        match &self.publication {
            Some(publication) => publication.chain.blocks_wanted().clone(),
            None => BlocksWanted::default(),
        }
    }

    /// The rule a chainstate that writes the blocks of `stored` prunes by: the active one keeps the whole target of its
    /// last blocks, whatever it wrote before them.
    fn pruned_as(&self, stored: BlocksToStore) -> BlocksToStore {
        match self.chainstate_role() {
            ChainstateRole::Active => BlocksToStore::Every,
            ChainstateRole::Background => stored,
        }
    }

    fn keeps_an_archive(&self) -> bool {
        self.storage
            .as_ref()
            .is_some_and(|storage| storage.archive_ledger().is_some())
    }

    /// The first height whose block is compressed in a sync to `tip`: pruning deletes those under it before
    /// the sync ends. An archive keeps some of every height.
    fn compressed_from_height(&self, tip: ChainTip) -> u32 {
        match self.options.prune {
            Some(target) if !self.keeps_an_archive() => {
                first_height_kept(target.bytes(), tip.height)
            }
            Some(_) | None => 0,
        }
    }

    /// The role of the session's chainstate: the active one, unless the session validates the
    /// history in the background.
    fn chainstate_role(&self) -> ChainstateRole {
        self.chainstate_share
            .as_ref()
            .map_or(ChainstateRole::Active, ChainstateShare::role)
    }

    /// Adds a segment's feed times to the sync's; the writes its cache called for count as
    /// checkpoints.
    fn add_feed_times(&mut self, feed_times: FeedTimes) {
        crate::log_debug!(
            LogCategory::Bench,
            "segment: waiting for blocks {:.3} s, validating {:.3} s, storing {:.3} s, writes of the state {:.3} s",
            feed_times.waiting_for_batches.as_secs_f64(),
            feed_times.validating.as_secs_f64(),
            feed_times.storing.as_secs_f64(),
            feed_times.after_batches.as_secs_f64()
        );
        let stages = feed_times.stages;
        crate::log_debug!(
            LogCategory::Bench,
            "segment stages: checks {:.3} s and verifications {:.3} s over every thread; the ordered thread connected {:.3} s, confirmed {:.3} s, freed {:.3} s, helped {:.3} s, waited {:.3} s",
            stages.check.as_secs_f64(),
            stages.verify.as_secs_f64(),
            stages.connect.as_secs_f64(),
            stages.confirm.as_secs_f64(),
            stages.freeing.as_secs_f64(),
            stages.ordered_thread_helping.as_secs_f64(),
            stages.ordered_thread_waiting.as_secs_f64()
        );
        let wall_times = &mut self.wall_times;
        wall_times.waiting_for_blocks = wall_times
            .waiting_for_blocks
            .saturating_add(feed_times.waiting_for_batches);
        wall_times.validating = wall_times.validating.saturating_add(feed_times.validating);
        wall_times.storing = wall_times.storing.saturating_add(feed_times.storing);
        wall_times.checkpoints = wall_times
            .checkpoints
            .saturating_add(feed_times.after_batches);
    }

    /// Makes the stored blocks, undo data and index durable before the state that stands on them is
    /// written: the order, block files first, then the index, then the coins.
    pub(crate) fn flush_storage(&mut self) -> Result<(), SyncError> {
        let Some(storage) = self.storage.as_mut() else {
            return Ok(());
        };
        storage.flush().map_err(SyncError::Storage)?;
        Ok(())
    }

    /// The node flushes everything a second time at shutdown: the current files synced again and a
    /// nearly empty index batch written synced.
    pub(crate) fn flush_storage_again_at_the_end(&mut self) -> Result<(), SyncError> {
        let flushing_start = Instant::now();
        self.flush_storage()?;
        self.wall_times.checkpoints = self
            .wall_times
            .checkpoints
            .saturating_add(flushing_start.elapsed());
        Ok(())
    }

    /// Writes the validator's set as the state after `tip`, when persistence is on.
    fn write_checkpoint<Set: UtxoState>(
        &mut self,
        validator: &mut ChainValidator<'_, Set>,
        tip: ChainTip,
    ) -> Result<(), SyncError> {
        self.write_checkpoint_of(validator.set_mut(), tip, WriteCause::Checkpoint)
    }

    /// Writes `set` as the state after `tip`, when persistence is on, once the storage is durable:
    /// the order; then brings the state's coins cache within its bound.
    pub(crate) fn write_checkpoint_of<Set: UtxoState>(
        &mut self,
        set: &mut Set,
        tip: ChainTip,
        cause: WriteCause,
    ) -> Result<(), SyncError> {
        let Some(persistence) = self.persistence else {
            return Ok(());
        };
        let writing_start = Instant::now();
        if let Some(publication) = &self.publication {
            publication
                .chain
                .note_state_write((tip.block_hash, tip.height));
        }
        self.flush_storage()?;
        let cause = cause_of_write(set, &self.cache_watch, cause);
        set.write_checkpoint(persistence, self.request.chain, tip, cause)
            .map_err(SyncError::State)?;
        let usage_after = set.cache_usage().unwrap_or_default();
        self.cache_watch.record_write(cause, usage_after);
        log_state_written(tip, cause, usage_after, writing_start.elapsed());
        self.prune_after_checkpoint(tip)?;
        self.checkpoint_heights.push(tip.height);
        self.wall_times.checkpoints = self
            .wall_times
            .checkpoints
            .saturating_add(writing_start.elapsed());
        Ok(())
    }
}

impl Session<'_> {
    fn prune_rule_at(&self, tip: ChainTip) -> PruneRule<'_> {
        let stored = self.pruned_as(self.blocks_to_store(tip));
        PruneRule::alone(&self.options, self.request.chain, stored)
            .shared_as(self.chainstate_share.as_ref())
    }

    /// The last block read by whoever holds the pruning.
    fn prune_lock(&self) -> Option<u32> {
        self.publication
            .as_ref()
            .and_then(|publication| publication.chain.prune_lock())
    }

    /// Whether the files are past their target after `tip`, and one of them may go: once the state after it is written. An archive
    /// chooses what stays of its files.
    pub(crate) fn has_a_file_to_prune_at(&self, tip: ChainTip) -> bool {
        let Some(storage) = self.storage.as_ref().filter(|_| !self.keeps_an_archive()) else {
            return false;
        };
        self.prune_rule_at(tip)
            .bounds_at(tip.height, self.prune_lock())
            .is_some_and(|bounds| {
                storage.current_usage_bytes() > bounds.target_bytes
                    && storage
                        .first_file_height()
                        .is_some_and(|height| height <= bounds.last_prunable_height)
            })
    }

    /// Once the state after `tip` is written, prunes the oldest block files past the target, and
    /// forgets where their blocks were.
    fn prune_after_checkpoint(&mut self, tip: ChainTip) -> Result<(), SyncError> {
        let Some(bounds) = self
            .prune_rule_at(tip)
            .bounds_at(tip.height, self.prune_lock())
        else {
            return Ok(());
        };
        let Some(storage) = self.storage.as_mut() else {
            return Ok(());
        };
        let report = storage
            .prune(bounds.target_bytes, bounds.last_prunable_height)
            .map_err(SyncError::Prune)?;
        self.prune_rule_at(tip).note_usage_after(&report);
        let listeners = PruneListeners {
            served: &self.served,
            publication: self.publication.as_ref(),
        };
        record_prune(listeners, &mut self.pruned_file_count, &report, bounds, tip);
        Ok(())
    }
}

/// The blocks of one segment, and the heights its batches close at when the sync keeps its state.
struct SegmentBlocks<'chain> {
    blocks: HeaderChainBlocks<'chain>,
    checkpoints: Option<CheckpointHeights>,
    chain_end: Option<ChainEnd>,
    /// Those that the node holds already.
    own_blocks: Option<OwnBlocks>,
    /// How the download ends when the node stops.
    stop: DownloadStop,
}

/// The download of one segment: from the session's own peers, lending what their budget leaves to
/// the background chainstate when the session is the active one's.
#[expect(
    clippy::large_enum_variant,
    reason = "one download a segment, made once and never copied: boxing it buys nothing"
)]
enum SegmentDownload<'session> {
    Peers(PoolDownload<'session>),
    Borrowed(LentDownload<'session>),
}

impl SegmentDownload<'_> {
    /// Sets the gauges as `role`'s: a borrowed download is the background chainstate's.
    fn measure_memory_as(&mut self, role: ChainstateRole) {
        match self {
            SegmentDownload::Peers(download) => download.measure_memory_as(role),
            SegmentDownload::Borrowed(_) => {}
        }
    }

    /// One round of the download while the snapshot loads: a borrowed download has no peer to tend,
    /// its lender takes the blocks, so it only waits.
    fn tend_for(&mut self, event_wait: Duration) {
        match self {
            SegmentDownload::Peers(download) => download.tend_for(event_wait),
            SegmentDownload::Borrowed(_) => thread::sleep(event_wait),
        }
    }

    /// Announces `height` to the peers that connect from now on: a borrowed download has none.
    fn announce_start_height(&mut self, height: u32) {
        match self {
            SegmentDownload::Peers(download) => download.announce_start_height(height),
            SegmentDownload::Borrowed(_) => {}
        }
    }

    /// Whether the node was asked to stop: the download then ended, what it held kept.
    fn is_stopped(&mut self) -> bool {
        match self {
            SegmentDownload::Peers(download) => download.is_stopped(),
            SegmentDownload::Borrowed(download) => download.is_stopped(),
        }
    }

    /// The blocks received and waiting for the validation.
    fn waiting_block_count(&self) -> usize {
        match self {
            SegmentDownload::Peers(download) => download.waiting_block_count(),
            SegmentDownload::Borrowed(download) => download.waiting_block_count(),
        }
    }
}

impl BatchSource for SegmentDownload<'_> {
    type Error = CheckedDownloadError;

    fn next_batch(&mut self) -> Option<Result<ReceivedBatch, CheckedDownloadError>> {
        match self {
            SegmentDownload::Peers(download) => BatchSource::next_batch(download),
            SegmentDownload::Borrowed(download) => download.next_batch(),
        }
    }

    fn tends_while_waiting(&self) -> bool {
        match self {
            SegmentDownload::Peers(download) => download.tends_while_waiting(),
            SegmentDownload::Borrowed(download) => download.tends_while_waiting(),
        }
    }

    fn tend(&mut self) {
        match self {
            SegmentDownload::Peers(download) => BatchSource::tend(download),
            SegmentDownload::Borrowed(download) => download.tend(),
        }
    }

    fn waker(&self) -> Option<SourceWaker> {
        match self {
            SegmentDownload::Peers(download) => download.waker(),
            SegmentDownload::Borrowed(download) => download.waker(),
        }
    }
}

/// The download of `segment` as the session's part in the loan says: borrowed, for the background
/// chainstate's session.
fn segment_download<'pool>(
    pool: &'pool mut PeerPool,
    loan: Option<&LoanRole>,
    segment: SegmentBlocks<'pool>,
    options: &SyncOptions,
    persistence: Option<&Persistence>,
) -> Result<SegmentDownload<'pool>, SyncError> {
    match loan {
        Some(LoanRole::Borrower(borrowed)) => {
            let download = borrowed_download(borrowed, &segment, options, persistence);
            Ok(SegmentDownload::Borrowed(download))
        }
        Some(LoanRole::Lender(lent)) => {
            let download = continuous_download(pool, segment, options, persistence)?;
            Ok(SegmentDownload::Peers(download.lending_to(lent.clone())))
        }
        None => {
            let download = continuous_download(pool, segment, options, persistence)?;
            Ok(SegmentDownload::Peers(download))
        }
    }
}

/// The background chainstate's download of `segment` through `loan`, its batches within the sync's
/// limits and closed at its checkpoints.
fn borrowed_download<'chain>(
    loan: &LentBlocks,
    segment: &SegmentBlocks<'chain>,
    options: &SyncOptions,
    persistence: Option<&Persistence>,
) -> LentDownload<'chain> {
    let download = LentDownload::along_header_chain(
        loan.clone(),
        segment.blocks,
        options.assembly.batch_limits,
        options.download.batch_room(),
    );
    let download = match segment.checkpoints {
        Some(checkpoints) => download.closing_batches_at(checkpoints),
        None => download,
    };
    let download = match persistence {
        Some(persistence) => download.spilling_in(persistence.state_directory()),
        None => download,
    };
    download.stopping_as(segment.stop.clone())
}

/// The one download of a sync's blocks.
fn continuous_download<'pool>(
    pool: &'pool mut PeerPool,
    segment: SegmentBlocks<'pool>,
    options: &SyncOptions,
    persistence: Option<&Persistence>,
) -> Result<PoolDownload<'pool>, SyncError> {
    let mut download = PoolDownload::along_header_chain(
        pool,
        segment.blocks,
        options.download,
        options.assembly.batch_limits,
    );
    if let Some(chain_end) = segment.chain_end {
        download = download.ending_where_the_peers_do(chain_end);
    }
    let (Some(persistence), Some(checkpoints)) = (persistence, segment.checkpoints) else {
        return Ok(download.stopping_as(segment.stop));
    };
    // The next batch waits in memory, and is not read back from the disk.
    let next_batch_bytes = options.download.batch_memory_bytes().get();
    let spill = BlockSpill::in_directory(persistence.state_directory())
        .map_err(SyncError::Spill)?
        .with_memory_budget_bytes(next_batch_bytes);
    // The spill first: the blocks kept from the last run may pass the memory budget, and its threads read those of the node.
    let download = download
        .closing_batches_at(checkpoints)
        .spilling_to(spill)
        .holding(segment.own_blocks);
    Ok(download.stopping_as(segment.stop))
}

/// What a prune at a checkpoint takes: the target, and the last block that may go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PruneBounds {
    target_bytes: u64,
    last_prunable_height: u32,
}

/// `net` line for what `SendMessages` sends a peer at a new tip ([`announcement_log_line`]).
pub(crate) fn log_announcement(announcement: &Announcement, peer: PeerId) {
    if !crate::logging::is_logging(Some(LogCategory::Net), crate::logging::LogLevel::Debug) {
        return;
    }
    if let Some(line) = announcement_log_line(announcement, peer.number()) {
        crate::log_debug!(LogCategory::Net, "{line}");
    }
}

/// What `SendMessages` writes for `announcement` to peer `peer_number`, in the words; nothing when
/// nothing is sent.
fn announcement_log_line(announcement: &Announcement, peer_number: u64) -> Option<String> {
    match announcement {
        Announcement::Nothing => None,
        Announcement::CompactBlock(header) => Some(format!(
            "SendMessages sending header-and-ids {} to peer={peer_number}",
            header.block_hash()
        )),
        Announcement::Headers(headers) => {
            let first = headers.first()?;
            let last = headers.last()?;
            if headers.len() > 1 {
                return Some(format!(
                    "SendMessages: {} headers, range ({}, {}), to peer={peer_number}",
                    headers.len(),
                    first.block_hash(),
                    last.block_hash()
                ));
            }
            Some(format!(
                "SendMessages: sending header {} to peer={peer_number}",
                first.block_hash()
            ))
        }
        Announcement::Inventory(block_hash) => Some(format!(
            "SendMessages: sending inv peer={peer_number} hash={block_hash}"
        )),
    }
}

/// How far a chainstate prunes at its checkpoints.
#[derive(Clone, Copy)]
struct PruneRule<'session> {
    /// The target of the node.
    target: Option<PruneTarget>,
    /// No prune at or under this height.
    after_height: u32,
    /// The blocks the chainstate writes.
    stored: BlocksToStore,
    /// The most that one batch of them brings.
    batch_bytes: usize,
    /// The other chainstate, which has its part of the target.
    share: Option<&'session ChainstateShare>,
}

impl<'session> PruneRule<'session> {
    /// The rule of a chainstate alone, on `chain`, that writes the blocks `stored`.
    fn alone(
        options: &SyncOptions,
        chain: ChainName,
        stored: BlocksToStore,
    ) -> PruneRule<'session> {
        PruneRule {
            target: options.prune,
            after_height: prune_after_height(chain, options.block_file_size),
            stored,
            batch_bytes: options.assembly.batch_limits.target_bytes,
            share: None,
        }
    }

    /// The same, for a chainstate that shares the target as `share` says.
    const fn shared_as(self, share: Option<&'session ChainstateShare>) -> PruneRule<'session> {
        PruneRule { share, ..self }
    }

    /// The prune a checkpoint at `tip_height` calls for, down to what this chainstate may keep
    /// ([`prune_bounds`]).
    fn bounds_at(&self, tip_height: u32, prune_lock: Option<u32>) -> Option<PruneBounds> {
        let bounds = prune_bounds(self.target, self.after_height, tip_height, prune_lock)?;
        let own_target_bytes = self.own_target_bytes(self.target?);
        Some(PruneBounds {
            target_bytes: self.stored.prune_target_bytes(own_target_bytes),
            ..bounds
        })
    }

    /// The part of `target` that is this chainstate's.
    fn own_target_bytes(&self, target: PruneTarget) -> u64 {
        self.share.map_or(target.bytes(), |share| {
            share.prune_target_bytes(target.bytes())
        })
    }

    /// Tells the other chainstate what the files of this one take after the prune of `report`.
    fn note_usage_after(&self, report: &PruneReport) {
        if let Some(share) = self.share {
            share.note_block_usage(report.usage_after_bytes);
        }
    }
}

/// The prune a checkpoint at `tip_height` calls for: none without a target, at or under the chain's
/// `prune_after_height`, or before any block may go.
fn prune_bounds(
    prune: Option<PruneTarget>,
    prune_after: u32,
    tip_height: u32,
    prune_lock: Option<u32>,
) -> Option<PruneBounds> {
    let target = prune?;
    let last_prunable_height =
        locked_prunable_height(last_prunable_height(tip_height)?, prune_lock)?;
    if tip_height <= prune_after {
        return None;
    }
    Some(PruneBounds {
        target_bytes: target.bytes(),
        last_prunable_height,
    })
}

/// The highest height a prune may reach once an index's lock is taken
pub(crate) fn locked_prunable_height(
    last_prunable_height: u32,
    prune_lock: Option<u32>,
) -> Option<u32> {
    let Some(best_indexed_height) = prune_lock else {
        return Some(last_prunable_height);
    };
    let first_kept_height = best_indexed_height.checked_sub(PRUNE_LOCK_BUFFER)?;
    let below_lock_height = first_kept_height.checked_sub(1)?;
    Some(last_prunable_height.min(below_lock_height))
}

/// What learns of a prune: the chain served to the peers and the interfaces' publication.
#[derive(Clone, Copy)]
struct PruneListeners<'session> {
    served: &'session ServedChain,
    publication: Option<&'session SyncPublication>,
}

/// Takes a prune's `report`: the served chain and the interfaces' publication forget the blocks
/// pruned, the log says it, the count of files pruned grows.
fn record_prune(
    listeners: PruneListeners<'_>,
    pruned_file_count: &mut usize,
    report: &PruneReport,
    bounds: PruneBounds,
    tip: ChainTip,
) {
    listeners
        .served
        .forget_blocks_in_files(&report.pruned_files);
    if let Some(published) = listeners.publication {
        published.forget_pruned_files(&report.pruned_files);
    }
    crate::log_debug!(
        LogCategory::Prune,
        "Prune: target={}MiB, {} blk/rev pairs removed, highest pruned height {:?}, tip {}",
        bounds.target_bytes / MEBIBYTE_BYTES,
        report.pruned_files.len(),
        report.highest_pruned_height,
        tip.height
    );
    *pruned_file_count = pruned_file_count.saturating_add(report.pruned_files.len());
}

/// Where a continuous download stands with its checkpoints: its last block, the first block not yet
/// served and published, and the last checkpoint written, if any.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SegmentReached {
    tip: ChainTip,
    next_served_height: u32,
    last_checkpoint_height: Option<u32>,
    end: SegmentEnd,
}

impl SegmentReached {
    /// A segment that goes from `first_height` to `tip`, nothing served nor written yet.
    fn going_to(tip: ChainTip, first_height: u32) -> SegmentReached {
        SegmentReached {
            tip,
            next_served_height: first_height,
            last_checkpoint_height: None,
            end: SegmentEnd::Reached,
        }
    }

    /// Where the segment ended: its last block, or the one its download ended after, the peers
    /// having no more (`early_end`) or the node stopping (`stop`).
    fn ended_at(
        mut self,
        header_chain: &HeaderChain,
        early_end: Option<&EarlyEnd>,
        stop: &DownloadStop,
    ) -> Result<SegmentReached, SyncError> {
        if let Some(last_height) = early_end.and_then(EarlyEnd::last_height) {
            self.tip = tip_at(header_chain, last_height)?;
        }
        if let Some(last_height) = stop.stopped_at.last_height() {
            self.tip = tip_at(header_chain, last_height)?;
            self.end = SegmentEnd::StoppedBefore;
        }
        Ok(self)
    }

    /// The segment ended before the block that `error` refuses: at the last one in the set of `validator`, along
    /// `header_chain`; `error` itself when no block is to blame.
    fn ended_by<Set: UtxoState>(
        self,
        error: SyncError,
        validator: &ChainValidator<'_, Set>,
        header_chain: &HeaderChain,
    ) -> Result<SegmentReached, SyncError> {
        let refusal = PassRefusal::told_by(error)?;
        Ok(SegmentReached {
            tip: tip_at(header_chain, last_height_of(validator)?)?,
            end: SegmentEnd::RefusedNext(refusal),
            ..self
        })
    }
}

/// How a segment ended.
#[derive(Debug, Clone, PartialEq, Eq)]
enum SegmentEnd {
    /// At its last block, or at the last one its peers have.
    Reached,
    /// Before it: the node stops.
    StoppedBefore,
    /// Before it: the next block breaks a rule.
    RefusedNext(PassRefusal),
}

/// The blocks that a pass validated: up to `tip`, and the refusal of the one after it, if that is what ended the pass.
struct ValidatedBlocks {
    tip: ChainTip,
    refusal: Option<PassRefusal>,
}

impl ValidatedBlocks {
    /// Blocks up to `tip`, none of which was refused.
    fn up_to(tip: ChainTip) -> ValidatedBlocks {
        ValidatedBlocks { tip, refusal: None }
    }
}

/// What a sync does at each checkpoint of its continuous download, the state written: prune, count,
/// serve and publish the blocks stored, with the storage on its thread.
struct CheckpointDuties<'session> {
    header_chain: &'session HeaderChain,
    served: &'session ServedChain,
    publication: Option<&'session SyncPublication>,
    prune_rule: PruneRule<'session>,
    state_file: Option<&'session Path>,
    pruned_file_count: &'session mut usize,
    most_unread_bytes: u64,
    has_told_of_the_wallets: &'session mut bool,
    checkpoint_heights: &'session mut Vec<u32>,
    wall_times: &'session mut SyncWallTimes,
    reached: SegmentReached,
}

impl CheckpointDuties<'_> {
    /// Prunes through the storage thread, as [`Session::prune_after_checkpoint`] does with the
    /// storage at hand.
    fn prune_at(
        &mut self,
        store: &mut ThreadedStore,
        tip: ChainTip,
    ) -> Result<(), CacheFlushError> {
        let prune_lock = self
            .publication
            .and_then(|publication| publication.chain.prune_lock());
        let Some(bounds) = self.prune_rule.bounds_at(tip.height, prune_lock) else {
            return Ok(());
        };
        let blocks_to_come = self.header_chain.tip_height().saturating_sub(tip.height);
        let report = store
            .prune_stored_before(
                bounds.target_bytes,
                bounds.last_prunable_height,
                blocks_to_come,
            )
            .map_err(CacheFlushError::Sink)?
            .map_err(CacheFlushError::Prune)?;
        self.prune_rule.note_usage_after(&report);
        let listeners = PruneListeners {
            served: self.served,
            publication: self.publication,
        };
        record_prune(listeners, self.pruned_file_count, &report, bounds, tip);
        Ok(())
    }

    /// Extends the served chain and publishes the blocks since the last checkpoint, from what the
    /// storage thread holds of them, as [`Session::extend_served_chain`] does with the storage at
    /// hand.
    fn serve_and_publish(
        &mut self,
        store: &mut ThreadedStore,
        tip: ChainTip,
    ) -> Result<(), CacheFlushError> {
        let first_height = self.reached.next_served_height;
        let mut block_hashes = Vec::new();
        for height in first_height..=tip.height {
            if let Some(block_hash) = self.header_chain.hash_at(height) {
                block_hashes.push(block_hash);
            }
        }
        let snapshot = store
            .snapshot(block_hashes.clone())
            .map_err(CacheFlushError::Sink)?;
        let mut positions = Vec::with_capacity(block_hashes.len());
        for block_hash in &block_hashes {
            let entry = snapshot.entries.get(block_hash);
            positions.push(entry.and_then(|entry| entry.block_position));
        }
        let active_tip_work = work_between(self.header_chain, GENESIS_HEIGHT, tip.height);
        self.served.extend_active_chain(positions, active_tip_work);
        if let Some(publication) = self.publication {
            let standing = SyncStanding {
                header_chain: self.header_chain,
                last_validated_height: tip.height,
                storage: None,
                snapshot: Some(&snapshot),
                prune_mode: prune_mode_of(self.prune_rule.target),
                state_file: self.state_file,
            };
            publication.publish_segment(&standing);
        }
        store
            .forget_pruned_entries()
            .map_err(CacheFlushError::Sink)?;
        self.reached.next_served_height = tip.height.saturating_add(1);
        Ok(())
    }
}

impl AfterCheckpoint for CheckpointDuties<'_> {
    fn after_checkpoint(
        &mut self,
        store: &mut ThreadedStore,
        tip: ChainTip,
        writing_start: Instant,
    ) -> Result<(), CacheFlushError> {
        self.prune_at(store, tip)?;
        self.checkpoint_heights.push(tip.height);
        self.wall_times.checkpoints = self
            .wall_times
            .checkpoints
            .saturating_add(writing_start.elapsed());
        self.serve_and_publish(store, tip)?;
        self.reached.last_checkpoint_height = Some(tip.height);
        self.wait_for_the_wallets(store, tip)
    }
}

/// The height under which a chain is never pruned; on regtest with `-fastprune`, 100 instead of
/// 1,000.
pub(crate) fn prune_after_height(chain: ChainName, block_file_size: BlockFileSize) -> u32 {
    let is_fast_regtest = chain.is_regtest() && block_file_size == BlockFileSize::FastPrune;
    if is_fast_regtest {
        return FAST_PRUNE_REGTEST_PRUNE_AFTER_HEIGHT;
    }
    chain.parameters().prune_after_height().value()
}

/// Regtest's, under `-fastprune`.
const FAST_PRUNE_REGTEST_PRUNE_AFTER_HEIGHT: u32 = 100;

/// The last block of the storage's chain ending at `tip` that `header_chain` holds at its height,
/// walked back through the block index.
fn fork_below(
    tip: ChainTip,
    header_chain: &HeaderChain,
    storage: &NodeStorage,
) -> Option<ChainTip> {
    let mut current = tip;
    loop {
        if header_chain.hash_at(current.height) == Some(current.block_hash) {
            return Some(current);
        }
        let entry = storage.index().entry(&current.block_hash)?;
        let parent_height = current.height.checked_sub(1)?;
        current = ChainTip {
            height: parent_height,
            block_hash: entry.header.previous_block_hash,
        };
    }
}

/// The blocks of `header_chain` from `first_height` to `last_height`, at most one more than the
/// node announces at a tip: the newest ones.
fn newest_blocks_between(
    header_chain: &HeaderChain,
    first_height: u32,
    last_height: u32,
) -> Vec<NewBlock> {
    let announced_count = u32::try_from(MAX_BLOCKS_TO_ANNOUNCE).unwrap_or(u32::MAX);
    let first_kept = first_height.max(last_height.saturating_sub(announced_count));
    let mut new_blocks = Vec::new();
    for height in first_kept..=last_height {
        let Some(header) = header_chain.header_at(height) else {
            break;
        };
        new_blocks.push(NewBlock {
            height,
            header: *header,
        });
    }
    new_blocks
}

/// What a segment's feed gave: the validation's times or failure, the storage handed back, and the
/// storage thread's own failure.
type FedAndStored = (
    Result<FeedTimes, FeedError<CheckedDownloadError, CacheFlushError>>,
    Option<NodeStorage>,
    Result<(), SyncError>,
);

/// A chainstate's storage and the chainstate's role, which decides its tip lines
/// ([`crate::tip_line::update_tip_text_of`]).
struct ChainstateStorage<'session> {
    storage: NodeStorage,
    role: ChainstateRole,
    stored: StoredBlocks<'session>,
    /// What is asked of the coins while the blocks are validated.
    questions: Option<CoinQuestions>,
}

/// The questions about the coins that a chainstate of `role` answers, its set standing before the
/// block at `first_height`: nobody asks about those of a history validated behind the chain.
fn questions_to(
    publication: Option<&SyncPublication>,
    role: ChainstateRole,
    header_chain: &HeaderChain,
    first_height: u32,
) -> Result<Option<CoinQuestions>, SyncError> {
    let asked_by = publication.filter(|_| role == ChainstateRole::Active);
    let Some(lane) = asked_by.and_then(|asked_by| asked_by.requests.open_coins_lane()) else {
        return Ok(None);
    };
    let stands_after = tip_at(header_chain, first_height.saturating_sub(1))?;
    Ok(Some(CoinQuestions::new(lane, stands_after)))
}

impl<'session> ChainstateStorage<'session> {
    /// `storage`, if any, as the storage of the chainstate of `role`, which writes the blocks that
    /// `stored` says and answers `questions`.
    fn with_role(
        storage: Option<NodeStorage>,
        role: ChainstateRole,
        stored: StoredBlocks<'session>,
        questions: Option<CoinQuestions>,
    ) -> Option<ChainstateStorage<'session>> {
        let storage = storage?;
        Some(ChainstateStorage {
            storage,
            role,
            stored,
            questions,
        })
    }
}

/// The mean size of the records of recent blocks, several times smaller than they are: what a target of
/// pruning keeps of them is counted with it, so that no block that stays is taken for one that goes.
const LEAST_MEAN_RECORD_BYTES: u64 = 250_000;

/// The lowest height whose block may still be there once the chain reaches `tip_height`, with
/// `target_bytes` for the files.
fn first_height_kept(target_bytes: u64, tip_height: u32) -> u32 {
    let blocks_within_target = target_bytes / LEAST_MEAN_RECORD_BYTES;
    let kept_blocks = u32::try_from(blocks_within_target).unwrap_or(u32::MAX);
    tip_height.saturating_sub(kept_blocks.max(MIN_BLOCKS_TO_KEEP))
}

/// The most blocks a history holds in memory for the next write of its state, some 30 MB of them:
/// `-checkblocks` above it has every block written.
const MOST_BLOCKS_HELD_BACK: u32 = 16;

/// What the spent coins of the blocks validated and not stored yet may take, a batch at a time:
/// past it, the rest of the batch waits for them to be written.
const MOST_SPENT_BYTES_OF_A_BATCH: usize = 256 << 20;

/// What calls for a write of the state between two checkpoints of the plan.
struct KeptState<'watch> {
    bound: Option<CacheBound<'watch>>,
    room: Option<RoomForBlocks<'watch>>,
}

/// Validates every batch of `source` with `validator` while a thread of its own stores each
/// validated batch in `storage` ([`crate::storage_thread`]), and writes the state between two
/// batches when its cache nears `bound` ([`crate::cache_flush`]).
fn feed_and_store<'watch, Set: UtxoState>(
    validator: &mut ChainValidator<'_, Set>,
    source: SegmentDownload<'_>,
    storage: Option<ChainstateStorage<'watch>>,
    KeptState { bound, room }: KeptState<'watch>,
    checkpoints: Option<CheckpointPlan<'watch>>,
) -> FedAndStored {
    let Some(ChainstateStorage {
        storage,
        role,
        stored,
        questions,
    }) = storage
    else {
        let fed = feed_keeping_nothing(validator, source);
        return (fed, None, Ok(()));
    };
    thread::scope(|scope| {
        let rule = stored.rule.clone();
        let (store, storage_thread) = start_storage_thread_of(scope, storage, role, stored);
        let (ordered, duties_thread) = start_duties_thread(scope, checkpoints, &store);
        let mut bounded = BoundedStore::new(store, bound, ordered, rule)
            .answering(questions)
            .within(room);
        let retention = UndoRetention::KeepUpTo {
            spent_bytes: MOST_SPENT_BYTES_OF_A_BATCH,
        };
        let fed = validator.validate_every_batch_into(source, &mut bounded, retention);
        bounded.stop_answering(validator.set());
        // The set goes back whole: its last write is waited for, whatever ended the feed.
        let finished = validator.set_mut().finish_checkpoint();
        // Hanging up lets the threads finish what they were sent, then end.
        drop(bounded);
        let duties_done = end_of_duties(duties_thread);
        let fed = fed_to_the_end(fed, finished, duties_done);
        match storage_thread.join() {
            Ok((handed_back, outcome)) => {
                (fed, Some(handed_back), outcome.map_err(SyncError::Sink))
            }
            Err(lost) => (fed, None, Err(SyncError::StorageThread(lost))),
        }
    })
}

type DutiesThread<'scope> = thread::ScopedJoinHandle<'scope, Result<(), CacheFlushError>>;

/// Starts the thread that prunes, serves and publishes after each checkpoint of `plan`, and gives what
/// orders its work; neither without a plan. Without a thread from the system, the first order finds
/// the way closed.
fn start_duties_thread<'scope, 'plan: 'scope>(
    scope: &'scope thread::Scope<'scope, '_>,
    plan: Option<CheckpointPlan<'plan>>,
    store: &ThreadedStore,
) -> (Option<OrderedCheckpoints>, Option<DutiesThread<'scope>>) {
    let Some(CheckpointPlan { heights, duties }) = plan else {
        return (None, None);
    };
    let (orders, orders_received) = sync_channel(CHECKPOINTS_WAITING);
    let store_end = store.another_end();
    let started = thread::Builder::new()
        .name("b2050-pruning".to_owned())
        .spawn_scoped(scope, move || {
            do_duties_until_hung_up(&orders_received, duties, store_end)
        });
    (Some(OrderedCheckpoints { heights, orders }), started.ok())
}

/// How the duties ended; a thread that stopped without a word is a fault of the node.
fn end_of_duties(thread: Option<DutiesThread<'_>>) -> Result<(), CacheFlushError> {
    match thread {
        Some(running) => running
            .join()
            .unwrap_or(Err(CacheFlushError::DutiesStopped)),
        None => Ok(()),
    }
}

/// How the feed ended, the last write of the state and the duties counted: the first failure is the
/// one told, but a validation that only found the duties gone tells why they went.
fn fed_to_the_end(
    fed: Result<FeedTimes, FeedError<CheckedDownloadError, CacheFlushError>>,
    finished: Result<Option<Duration>, StateError>,
    duties_done: Result<(), CacheFlushError>,
) -> Result<FeedTimes, FeedError<CheckedDownloadError, CacheFlushError>> {
    match (fed, duties_done) {
        (Ok(feed_times), Ok(())) => {
            finished.map_err(|error| FeedError::Store(CacheFlushError::State(error)))?;
            Ok(feed_times)
        }
        (Ok(_) | Err(FeedError::Store(CacheFlushError::DutiesStopped)), Err(duties_error)) => {
            Err(FeedError::Store(duties_error))
        }
        (Err(refusal), duties_done) if tells_of_a_refused_block(&refusal) => {
            // The sync goes on from this set and these files: a write that failed is told first.
            finished.map_err(|error| FeedError::Store(CacheFlushError::State(error)))?;
            duties_done.map_err(FeedError::Store)?;
            Err(refusal)
        }
        (Err(feed_error), _) => Err(feed_error),
    }
}

/// Whether the feed ended on a block that breaks a rule, the blocks before it in the set.
fn tells_of_a_refused_block(feed_error: &FeedError<CheckedDownloadError, CacheFlushError>) -> bool {
    match feed_error {
        FeedError::Validation(ChainError::InvalidBlock(_)) => true,
        FeedError::Source(CheckedDownloadError::Refused(refusal)) => {
            refusal.invalid_block_hash().is_some()
        }
        FeedError::Validation(_)
        | FeedError::Source(CheckedDownloadError::Download(_))
        | FeedError::SourceStopped
        | FeedError::Store(_) => false,
    }
}

/// Validates every batch of `source` with `validator`, keeping no block: a sync without
/// persistence.
fn feed_keeping_nothing<Set: UtxoState>(
    validator: &mut ChainValidator<'_, Set>,
    source: SegmentDownload<'_>,
) -> Result<FeedTimes, FeedError<CheckedDownloadError, CacheFlushError>> {
    validator
        .validate_every_batch_of(source)
        .map_err(feed_error_without_store)
}

/// The feed error of a sync that keeps nothing, in the type of one that keeps its batches.
fn feed_error_without_store(
    feed_error: FeedError<CheckedDownloadError>,
) -> FeedError<CheckedDownloadError, CacheFlushError> {
    match feed_error {
        FeedError::Source(failure) => FeedError::Source(failure),
        FeedError::Validation(assembly_error) => FeedError::Validation(assembly_error),
        FeedError::SourceStopped => FeedError::SourceStopped,
        FeedError::Store(never) => match never {},
    }
}

/// The last block of `segment`, whose first block stands at `first_height`. The blocks from
/// `first_height` to `last_height`, both included.
fn blocks_from_to(first_height: u32, last_height: u32) -> Result<usize, SyncError> {
    let overflow = SyncError::Download(DownloadError::HeightOverflow);
    let blocks_after_first = last_height
        .checked_sub(first_height)
        .ok_or_else(|| overflow.clone())?;
    let block_count = blocks_after_first
        .checked_add(1)
        .ok_or_else(|| overflow.clone())?;
    usize::try_from(block_count).map_err(|_| overflow)
}

/// The block the sync goes to: the named tip, or the header chain's own.
fn reached_tip(target: SyncTarget, header_chain: &HeaderChain) -> ChainTip {
    match target {
        SyncTarget::Tip(tip) => tip,
        SyncTarget::BestChain => ChainTip {
            height: header_chain.tip_height(),
            block_hash: header_chain.tip_hash(),
        },
    }
}

/// The height of the last block in the set of `validator`, whose times start at the genesis block.
fn last_height_of<Set: UtxoState>(validator: &ChainValidator<'_, Set>) -> Result<u32, SyncError> {
    let blocks_after_genesis = validator.block_times().len().saturating_sub(1);
    u32::try_from(blocks_after_genesis)
        .map_err(|_overflow| SyncError::Download(DownloadError::HeightOverflow))
}

/// The block of `header_chain` at `height`.
fn tip_at(header_chain: &HeaderChain, height: u32) -> Result<ChainTip, SyncError> {
    let block_hash = header_chain
        .hash_at(height)
        .ok_or(SyncError::Download(DownloadError::HeightOverflow))?;
    Ok(ChainTip { height, block_hash })
}

fn state_file_of(persistence: Option<&Persistence>) -> Option<&Path> {
    persistence.map(|persistence| persistence.state_file.as_path())
}

/// How long the header sync waits for a message, for the whole of the headers, and before it goes on `alone`.
fn header_timeouts_of<'session>(
    options: &SyncOptions,
    alone: GoingOnAlone<'session>,
) -> HeaderTimeouts<'session> {
    HeaderTimeouts {
        message: options.headers_message_timeout,
        download_base: HEADERS_DOWNLOAD_TIMEOUT_BASE,
        alone,
    }
}

/// How a session starts from the chain it holds.
enum WayToStart<'session> {
    /// At once, without the headers of a peer.
    Alone,
    /// With those of a peer, unless it goes on alone before.
    WithHeaders(GoingOnAlone<'session>),
}

/// What a session that names no peer has to go on.
#[derive(Clone, Copy)]
struct LoneOutlook<'session> {
    /// Whether the operator asks of a chain less work than is known of the one the node follows.
    is_minimum_work_lowered: bool,
    /// Whether the chain held has the work asked.
    has_enough_work: bool,
    /// The last block of the chain held.
    held_tip: BlockHash,
    /// Where the interfaces ask, when some are served.
    requests: Option<&'session LocalRequests>,
    /// The last block of the state, a snapshot's, when the chain held is without its header.
    missing_tip: Option<ChainTip>,
    /// The snapshot that loads meanwhile, if one does.
    pending: Option<&'session PendingStateLoad>,
    /// How long nobody may answer before the node goes on; `None` for as long as it takes.
    longest_silence: Option<Duration>,
}

impl<'session> LoneOutlook<'session> {
    /// The same, `missing_tip` being the block whose header the node waits for, if there is one, while
    /// `pending` loads.
    fn without_the_header_of(
        self,
        missing_tip: Option<ChainTip>,
        pending: Option<&'session PendingStateLoad>,
    ) -> LoneOutlook<'session> {
        LoneOutlook {
            missing_tip,
            pending,
            ..self
        }
    }

    /// The same, for a node that nobody may answer for `longest_silence`.
    fn silent_for(self, longest_silence: Option<Duration>) -> LoneOutlook<'session> {
        LoneOutlook {
            longest_silence,
            ..self
        }
    }

    /// The way to start of a node that does as `without_peers` says while none of its peers answers.
    fn with_headers(self, without_peers: WithoutPeers) -> WayToStart<'session> {
        if let Some(longest_silence) = self.longest_silence {
            crate::log_info!(
                "headers: if no peer gives any, the node goes on with the chain it has, in {} s at the latest",
                longest_silence.as_secs()
            );
        }
        WayToStart::WithHeaders(GoingOnAlone::from_tip(
            self.held_tip,
            self.requests,
            without_peers,
            self.longest_silence,
        ))
    }

    fn of_chain(
        header_chain: &HeaderChain,
        chain: ChainName,
        minimum_chain_work: ChainWork,
        publication: Option<&'session SyncPublication>,
    ) -> LoneOutlook<'session> {
        LoneOutlook {
            is_minimum_work_lowered: minimum_chain_work < chain.minimum_chain_work(),
            has_enough_work: work_of_chain(header_chain) >= minimum_chain_work,
            held_tip: header_chain.tip_hash(),
            requests: publication.map(|publication| &publication.requests),
            missing_tip: None,
            pending: None,
            longest_silence: None,
        }
    }
}

/// How the session starts from the chain it holds. Without the headers of a peer on a chain
/// that somebody must begin, when nobody else is there yet: regtest, a signet or a chain of one's own, or a
/// testnet4 kept private, whose operator lowers its minimum work and connects it to nobody.
///
/// On a network that others follow, a node connected to nobody starts so with a chain that has the work asked: it answers
/// its operator, away from the network, as it would at the tip. With less, it waits for a peer, whose chain it takes
/// quickly, or for a block that somebody gives it. One whose peers are all absent goes on as soon as somebody gives it a
/// block too: a miner found it, and it cannot wait for them. On a chain for tests, asking for work has the same effect. And one that
/// has its chain does not wait for them for ever ([`GoingOnAlone`]).
fn way_to_start<'session>(
    pool: &mut PeerPool,
    request: &SyncRequest,
    outlook: LoneOutlook<'session>,
) -> Result<WayToStart<'session>, HeaderSyncError> {
    let may_begin_the_chain =
        request.peers != PeerSource::ActiveChainstate && request.target == SyncTarget::BestChain;
    let with_a_peer = WayToStart::WithHeaders(GoingOnAlone::never(outlook.held_tip));
    if !may_begin_the_chain {
        return Ok(with_a_peer);
    }
    if let Some(missing_tip) = outlook.missing_tip {
        wait_for_the_header_of_a_snapshot(pool, missing_tip, outlook.pending)?;
        return Ok(with_a_peer);
    }
    let directions = request.peers.directions();
    let is_connected_to_nobody = directions.keeps_to_nobody();
    let names_no_peer =
        (directions.only.is_none() || is_connected_to_nobody) && directions.seed_nodes.is_empty();
    let start = match request.chain {
        ChainName::Regtest | ChainName::TunedRegtest(_) if names_no_peer => WayToStart::Alone,
        ChainName::Regtest | ChainName::TunedRegtest(_) => {
            outlook.with_headers(WithoutPeers::BeginTheChain)
        }
        chain if is_of_ones_own(chain) => {
            let has_no_way_to_a_peer =
                names_no_peer && directions.added.is_empty() && chain.dns_seeds().is_empty();
            if has_no_way_to_a_peer {
                WayToStart::Alone
            } else {
                outlook.with_headers(WithoutPeers::BeginTheChain)
            }
        }
        ChainName::Testnet4
            if outlook.is_minimum_work_lowered && names_no_peer && is_connected_to_nobody =>
        {
            WayToStart::Alone
        }
        ChainName::Mainnet
        | ChainName::Testnet3
        | ChainName::Testnet4
        | ChainName::Signet
        | ChainName::OwnSignet(_)
        | ChainName::Own(_) => {
            let is_kept_alone =
                names_no_peer && is_connected_to_nobody && directions.added.is_empty();
            let is_a_chain_for_tests = is_test_chain(request.chain);
            if is_kept_alone && outlook.has_enough_work {
                WayToStart::Alone
            } else if is_kept_alone && is_a_chain_for_tests {
                outlook.with_headers(WithoutPeers::WaitForACaller(WorkAlone::Given))
            } else if is_kept_alone {
                outlook.with_headers(WithoutPeers::WaitForACaller(WorkAlone::Refused))
            } else if is_a_chain_for_tests && outlook.has_enough_work {
                outlook.with_headers(WithoutPeers::WaitForOneUnlessAskedForWork)
            } else {
                outlook.with_headers(WithoutPeers::WaitForOne)
            }
        }
    };
    Ok(start)
}

/// Whether `chain` was made by its operator: nobody follows it but those who were given it.
fn is_of_ones_own(chain: ChainName) -> bool {
    match chain {
        ChainName::Own(_) => true,
        ChainName::OwnSignet(own_signet) => !own_signet.is_the_default_chain(),
        ChainName::Mainnet
        | ChainName::Testnet3
        | ChainName::Testnet4
        | ChainName::Signet
        | ChainName::Regtest
        | ChainName::TunedRegtest(_) => false,
    }
}

/// The address book of the request: the operator's peers, in their order, or, for a node that knows nobody, the addresses the
/// chain's DNS seeds give, picked at random; behind a proxy, none yet: the pool asks the seeds
/// through it. With `remembered_count` addresses of the last run, the pool asks them later, if need be.
fn address_book_for(
    request: &SyncRequest,
    directions: &PeerDirections,
    options: &SyncOptions,
    remembered_count: usize,
) -> Result<(AddressBook, CandidateOrder), SyncError> {
    // Any port.
    let mut book = AddressBook::new()
        .with_seed_reach(seed_reach_of(request.chain))
        .with_map(directions.map.clone())
        .checked(options.self_checks.address_book);
    book.reach(options.reachable_networks);
    let Some(addresses) = &directions.only else {
        let is_cut_off = options.activity == NetworkActivity::Off;
        if !is_cut_off && asks_the_seeds_at_once(directions, &options.dialer, remembered_count) {
            add_answers_of_dns_seeds(&mut book, request.chain);
        }
        return Ok((book, CandidateOrder::Random));
    };
    book = book.with_stranger_dialing(StrangerDialing::Never);
    for address in addresses {
        book.add_operator_address(*address);
    }
    let has_peers = !directions.keeps_to_nobody() || request.peers == PeerSource::ActiveChainstate;
    if !has_peers && request.target != SyncTarget::BestChain {
        return Err(SyncError::NoPeerAddress);
    }
    Ok((book, CandidateOrder::OperatorFirst))
}

/// Where the seeds of `chain` may be: those of a signet or a chain of one's own are nodes that its operator named, often of
/// one house or one class.
fn seed_reach_of(chain: ChainName) -> SeedReach {
    if is_of_ones_own(chain) {
        SeedReach::PrivateToo
    } else {
        SeedReach::PublicOnly
    }
}

/// Whether the system is asked for the DNS seeds before anything else: they are wanted, no proxy
/// looks the names up, no address of the last run is there to be tried, and no seed node, which is less of a stranger, is to be tried first.
fn asks_the_seeds_at_once(
    directions: &PeerDirections,
    dialer: &Dialer,
    remembered_count: usize,
) -> bool {
    let is_wanted_now = match directions.dns_seeding {
        DnsSeeding::AlwaysAsked => true,
        DnsSeeding::Asked => directions.seed_nodes.is_empty() && remembered_count == 0,
        DnsSeeding::Off => false,
    };
    is_wanted_now && dialer.proxy_for_names().is_none()
}

fn add_answers_of_dns_seeds(book: &mut AddressBook, chain: ChainName) {
    let resolver: Arc<dyn HostResolver + Send + Sync> = Arc::new(SystemResolver);
    for answer in query_dns_seeds_together(chain, &resolver) {
        book.take_answer_of_a_seed(&answer);
    }
}

/// Has `served` tell the peers what the node was asked to be.
fn mark_as_asked(served: &ServedChain, options: &SyncOptions) {
    if options.prune.is_some() {
        served.mark_pruned();
    }
    if options.reconciliation == ReconciliationMode::Offered {
        served.mark_reconciling();
    }
}

/// How `options` have `pool` call and serve its peers.
fn apply_options(pool: &mut PeerPool, options: &SyncOptions) {
    pool.dial_by(&options.dialer);
    pool.limit_upload(options.upload_limit_bytes);
    pool.set_network_active(options.activity == NetworkActivity::Active);
    pool.reach(options.reachable_networks);
    pool.want_onions(options.is_onion_wanted);
    if options.named_peers == NamedPeers::DialledForEver {
        pool.redial_named_peers_for_ever();
    }
    pool.configure_network(options.network);
}

/// The bans of the last run come back from the `directory` of the state, and the messages of the peers go there when they are asked for.
fn keep_beside_the_state(pool: &mut PeerPool, directory: &Path, capture: CaptureMode) {
    pool.keep_bans(BanList::read_from(directory, signed_unix_seconds()));
    if capture == CaptureMode::OnTheDisk {
        pool.capture_messages(MessageCapture::within(directory));
    }
}

/// Hands the pool the peers to add and the nodes to ask for addresses.
fn direct_pool(
    pool: &mut PeerPool,
    directions: PeerDirections,
    candidate_order: CandidateOrder,
    options: &SyncOptions,
) {
    tell_what_the_named_peers_leave_out(pool, &directions);
    let now = Instant::now();
    let has_added_peers = !directions.added.is_empty();
    let are_seeds_asked = directions.dns_seeding != DnsSeeding::Off;
    if are_seeds_asked {
        // Never stop for lack of a reachable peer: the seeds are asked again when the book stays
        // empty (`PeerPool::ask_dns_seeds_again_when_stuck`).
        pool.ask_dns_seeds_again_when_stuck(Box::new(SystemResolver), now);
    } else {
        crate::log_info!("DNS seeding disabled");
    }
    pool.keep_only_peers_by_name(directions.only_by_name);
    pool.keep_added_peers(directions.added);
    if candidate_order != CandidateOrder::Random {
        return;
    }
    let asks_nobody = !are_seeds_asked && directions.seed_nodes.is_empty() && !has_added_peers;
    match options.fixed_seeding {
        FixedSeeding::Off => crate::log_info!("Fixed seeds are disabled"),
        FixedSeeding::WhenNobodyElseGives if asks_nobody => {
            pool.fall_back_on_fixed_seeds(OtherSources::None, now);
        }
        FixedSeeding::WhenNobodyElseGives => {
            pool.fall_back_on_fixed_seeds(OtherSources::Some, now);
        }
    }
    pool.ask_seed_nodes(directions.seed_nodes);
    if !are_seeds_asked {
        pool.wait_for_peers_without_seeds();
    }
}

/// Tells the operator which options do nothing beside `-connect`: the node calls no other than the peers named there, not even to ask for addresses.
fn tell_what_the_named_peers_leave_out(pool: &PeerPool, directions: &PeerDirections) {
    let Some(only) = &directions.only else {
        return;
    };
    let names_somebody = !only.is_empty() || !directions.only_by_name.is_empty();
    if names_somebody && !directions.seed_nodes.is_empty() {
        crate::log_info!("-seednode is ignored when -connect is used");
    }
    if directions.dns_seeding != DnsSeeding::Off && pool.asks_names_of_a_proxy() {
        crate::log_info!("-dnsseed is ignored when -connect is used and -proxy is specified");
    }
}

/// Has `pool` wait for a peer however long it takes, since a node that started from a snapshot can do
/// nothing before one gives it the header of `state_tip`. Stands by until one is there, or until
/// `pending` is loaded.
fn wait_for_the_header_of_a_snapshot(
    pool: &mut PeerPool,
    state_tip: ChainTip,
    pending: Option<&PendingStateLoad>,
) -> Result<(), HeaderSyncError> {
    let ChainTip { height, block_hash } = state_tip;
    crate::log_info!(
        "headers: the node has the coins after block {block_hash} at height {height}, and waits for a peer whose chain holds it"
    );
    pool.wait_for_peers_without_seeds();
    let is_loading = || pending.is_some_and(|pending| !pending.is_finished());
    while is_loading() {
        if has_connected_peer_before(pool, Instant::now() + LOADING_EVENT_WAIT)? {
            break;
        }
    }
    Ok(())
}

/// Says why the snapshot that `pending` loaded was refused, if it was: even when nobody comes to give
/// the headers.
fn check_a_load_that_ended(pending: Option<&PendingStateLoad>) -> Result<(), SyncError> {
    match pending {
        Some(ended) if ended.is_finished() => ended.wait().map_err(SyncError::SnapshotLoad),
        Some(_) | None => Ok(()),
    }
}

/// The sync's error once no peer is left: the last peer's failure.
fn last_failure(pool: &PeerPool) -> SyncError {
    let Some(dropped) = pool.last_dropped_peer() else {
        return SyncError::Download(DownloadError::NoPeerLeft);
    };
    match &dropped.cause {
        DropCause::Connection(ConnectionError::Connect(peer_error)) => {
            SyncError::Connection(peer_error.clone())
        }
        DropCause::Connection(ConnectionError::Handshake(handshake_error)) => {
            SyncError::Handshake(handshake_error.clone())
        }
        DropCause::Link(peer_error) => SyncError::Download(DownloadError::Peer(peer_error.clone())),
        DropCause::Headers(header_error) => SyncError::Headers(header_error.clone()),
        DropCause::Download(download_error) => SyncError::Download(download_error.clone()),
        DropCause::InvalidBlock(invalid) | DropCause::MutatedBlock(invalid) => {
            SyncError::Validation(ChainError::InvalidBlock(invalid.clone()))
        }
        DropCause::BlockRuleBroken(refusal) => SyncError::RefusedOnReceipt(refusal.clone()),
        // Causes of a name that led to another peer, of inbound peers, of compact blocks, of
        // transaction relay, of the follower's care of its peers and of the operator's
        // `disconnectnode`.
        DropCause::Connection(ConnectionError::AlreadyAPeer(_))
        | DropCause::Evicted
        | DropCause::NoTransactionRelaySlot
        | DropCause::InvalidSendCompact { .. }
        | DropCause::InvalidCompactBlock(_)
        | DropCause::TransactionRelay(_)
        | DropCause::OldChain
        | DropCause::OneTooMany
        | DropCause::PingTimeout
        | DropCause::Inactive
        | DropCause::LineFell
        | DropCause::SendBufferFull
        | DropCause::UnfinishedMessage
        | DropCause::OperatorRequest => SyncError::Download(DownloadError::NoPeerLeft),
    }
}

/// The sync's error for a download's failure: the last peer's once none is left.
fn sync_error_of_download(pool: &PeerPool, download_error: DownloadError) -> SyncError {
    match download_error {
        DownloadError::NoPeerLeft => last_failure(pool),
        other_error => SyncError::Download(other_error),
    }
}

/// The sync's error for a download whose copies were checked on receipt.
fn sync_error_of_checked_download(pool: &PeerPool, failure: CheckedDownloadError) -> SyncError {
    match failure {
        CheckedDownloadError::Download(download_error) => {
            sync_error_of_download(pool, download_error)
        }
        CheckedDownloadError::Refused(refusal) => SyncError::RefusedOnReceipt(refusal),
    }
}

/// The sync's error for a feed from the peers.
fn sync_error_of_feed(
    pool: &PeerPool,
    feed_error: FeedError<CheckedDownloadError, CacheFlushError>,
) -> SyncError {
    match feed_error {
        FeedError::Source(failure) => sync_error_of_checked_download(pool, failure),
        FeedError::Validation(assembly_error) => SyncError::Validation(assembly_error),
        FeedError::SourceStopped => SyncError::DownloaderStopped,
        FeedError::Store(CacheFlushError::Sink(sink_error)) => SyncError::Sink(sink_error),
        FeedError::Store(CacheFlushError::State(state_error)) => SyncError::State(state_error),
        FeedError::Store(CacheFlushError::Prune(prune_error)) => SyncError::Prune(prune_error),
        FeedError::Store(CacheFlushError::DutiesStopped) => SyncError::CheckpointThread,
    }
}

/// How many batches of headers are appended between two returns of the copies to the shared chunks:
/// the background chain's own copies then never pass this many headers.
const SHARED_HEADER_BATCHES_PER_RETURN: usize = 64;

/// Appends to `header_chain`, which holds the genesis block, the headers of `shared` from height 1
/// to `last_index`, in batches of a `headers` message, each checked by the chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StoredHeaders {
    /// It holds the stored chain, through the state's tip.
    Taken,
    /// It starts from the genesis block (or the shared headers).
    Left,
}

impl StoredHeaders {
    /// What the pool's sync makes of a peer whose chain leaves the headers held.
    fn chain_left_by_peer(self) -> ChainLeftByPeer {
        match self {
            StoredHeaders::Taken => ChainLeftByPeer::KeepTheOneOfMoreWork,
            StoredHeaders::Left => ChainLeftByPeer::DropPeer,
        }
    }
}

/// Why the stored headers do not seed the header chain.
#[derive(Debug)]
pub(crate) enum StoredHeadersRefusal {
    /// A place of the chain holds no entry.
    MissingEntry { place: u32 },
    /// The header chain refused a batch, as it would refuse a peer's.
    Refused(HeaderChainError),
}

impl fmt::Display for StoredHeadersRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoredHeadersRefusal::MissingEntry { place } => {
                write!(formatter, "no entry at place {place}")
            }
            StoredHeadersRefusal::Refused(error) => write!(formatter, "{error}"),
        }
    }
}

/// Appends the headers at `places` (the genesis block first, already in the chain) in batches of a
/// `headers` message, each checked as a peer's would be.
pub(crate) fn append_stored_headers(
    header_chain: &mut HeaderChain,
    index: &crate::storage::block_index::BlockIndex,
    places: &[u32],
) -> Result<(), StoredHeadersRefusal> {
    let after_genesis = places.get(1..).unwrap_or_default();
    for batch_places in after_genesis.chunks(MAX_HEADERS_PER_MESSAGE) {
        let mut batch = Vec::with_capacity(batch_places.len());
        for place in batch_places {
            let header = index
                .header_at_place(*place)
                .ok_or(StoredHeadersRefusal::MissingEntry { place: *place })?;
            batch.push(*header);
        }
        header_chain
            .append(&batch)
            .map_err(StoredHeadersRefusal::Refused)?;
    }
    Ok(())
}

/// The bytes of `headers` that the chainstate of `role` answers for: the active one's hold the chunks
/// that both share.
fn own_header_bytes(role: ChainstateRole, headers: &ChunkedHeaders) -> usize {
    match role {
        ChainstateRole::Active => headers.heap_bytes(),
        ChainstateRole::Background => headers.unshared_heap_bytes(),
    }
}

fn append_shared_headers(
    header_chain: &mut HeaderChain,
    shared: &ChunkedHeaders,
    last_index: usize,
) -> Result<(), HeaderChainError> {
    let mut next_index = 1_usize;
    let mut batch_count = 0_usize;
    while next_index <= last_index {
        let batch_end = next_index
            .saturating_add(MAX_HEADERS_PER_MESSAGE)
            .min(last_index.saturating_add(1));
        let mut batch = Vec::with_capacity(batch_end.saturating_sub(next_index));
        for index in next_index..batch_end {
            let Some(header) = shared.get(index) else {
                return Err(HeaderChainError::HeightOverflow);
            };
            batch.push(*header);
        }
        header_chain.append(&batch)?;
        next_index = batch_end;
        batch_count = batch_count.saturating_add(1);
        if batch_count.is_multiple_of(SHARED_HEADER_BATCHES_PER_RETURN) {
            header_chain.share_header_chunks_of(shared);
        }
    }
    header_chain.share_header_chunks_of(shared);
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroUsize;

    use bitcoin2050_primitives::{BlockHash, Hash256};
    use bitcoin2050_validation::chain::BatchLimits;
    use bitcoin2050_validation::prepared_set::PreparedSet;

    use super::{
        LEAST_MEAN_RECORD_BYTES, SyncOptions, announcement_log_line, asks_the_seeds_at_once,
        first_height_kept, seed_reach_of,
    };
    use crate::address_book::SeedReach;
    use crate::chain::ChainName;
    use crate::coins_cache::{CoinsCacheBudget, DbCache};
    use crate::dialer::Dialer;
    use crate::paged_state::PagedUtxoState;
    use crate::peer_directions::{DnsSeeding, NodeToDial, PeerDirections};
    use crate::signet_options::SignetOptions;
    use crate::storage::prune::MIN_BLOCKS_TO_KEEP;
    use crate::test_blocks::mined_regtest_headers;
    use crate::tip_announcement::Announcement;

    /// The blocks of a rebuild are known by their bytes alone. Of a state on the disk, a batch is closed before the worst that they may
    /// bring goes beyond its share of the coins cache; a state in memory has no such cache, and keeps the batches it was given.
    #[test]
    fn breaking_no_batch_of_a_rebuild_on_the_disk_outgrows_the_coins_cache() {
        let given = BatchLimits {
            target_bytes: 128 * 1024 * 1024,
            max_blocks: 50_000,
        };
        let mut options = SyncOptions::with_threads(NonZeroUsize::MIN, given);
        options.coins_cache = CoinsCacheBudget::of_dbcache(DbCache::from_mebibytes(4));

        let on_disk = options.for_a_rebuild::<PagedUtxoState>();
        let in_memory = options.for_a_rebuild::<PreparedSet>();

        let within = options.coins_cache.batch_limits_within(given);
        assert!(within.target_bytes < given.target_bytes);
        assert_eq!(on_disk.assembly.batch_limits, within);
        assert_eq!(in_memory.assembly.batch_limits, given);
    }

    /// `-seednode` puts the DNS seeds off, unless they are asked at each start.
    #[test]
    fn inverse_the_seeds_are_put_off_for_a_node_to_ask_unless_always_asked() {
        let port = ChainName::Mainnet.default_port();
        let seed_node = NodeToDial::parse("192.0.2.1", port).unwrap();
        let cases = [
            (DnsSeeding::Asked, false),
            (DnsSeeding::AlwaysAsked, true),
            (DnsSeeding::Off, false),
        ];
        for (dns_seeding, is_asked_at_once) in cases {
            let directions = PeerDirections {
                seed_nodes: vec![seed_node.clone()],
                dns_seeding,
                ..PeerDirections::default()
            };
            let asks = asks_the_seeds_at_once(&directions, &Dialer::default(), 0);
            assert_eq!(asks, is_asked_at_once, "{dns_seeding:?}");
        }
    }

    /// The peers of the last run are tried first: who runs a seed does not learn of each start of the node.
    #[test]
    fn neutral_a_node_that_knows_peers_asks_no_seed_at_its_start() {
        let no_proxy = Dialer::default();
        let cases = [
            (DnsSeeding::Asked, 0, true),
            (DnsSeeding::Asked, 1, false),
            (DnsSeeding::AlwaysAsked, 1, true),
        ];
        for (dns_seeding, remembered_count, is_asked_at_once) in cases {
            let directions = PeerDirections {
                dns_seeding,
                ..PeerDirections::default()
            };
            let asks = asks_the_seeds_at_once(&directions, &no_proxy, remembered_count);
            assert_eq!(asks, is_asked_at_once, "{dns_seeding:?} {remembered_count}");
        }
    }

    /// 550 mebibytes keep the last 2,306 blocks at the most; the least target keeps those that pruning never
    /// touches; no target, or one that is never reached, keeps every block.
    #[test]
    fn derived_the_blocks_that_pruning_leaves_are_the_last_ones() {
        const TIP_HEIGHT: u32 = 981_624;
        let usual_target_bytes = 550 << 20;

        assert_eq!(
            first_height_kept(usual_target_bytes, TIP_HEIGHT),
            TIP_HEIGHT - 2_306
        );
        assert_eq!(
            first_height_kept(LEAST_MEAN_RECORD_BYTES, TIP_HEIGHT),
            TIP_HEIGHT - MIN_BLOCKS_TO_KEEP
        );
        assert_eq!(first_height_kept(u64::MAX, TIP_HEIGHT), 0);
        assert_eq!(first_height_kept(usual_target_bytes, 1_000), 0);
    }

    /// A seed of a network shared with strangers never sends the node to its neighbours, not even one that the operator
    /// gave to the ordinary signet; those of a signet of one's own may.
    #[test]
    fn neutral_the_seeds_of_every_shared_network_stay_public() {
        let nobody: [&str; 0] = [];
        let ordinary_signet = SignetOptions::read(&nobody, &["seed.example.org"]).unwrap();
        let own_signet = SignetOptions::read(&["51"], &nobody).unwrap();

        for chain in ChainName::ALL {
            assert_eq!(seed_reach_of(chain), SeedReach::PublicOnly, "{chain}");
        }
        assert_eq!(
            seed_reach_of(ordinary_signet.chain()),
            SeedReach::PublicOnly
        );
        assert_eq!(seed_reach_of(own_signet.chain()), SeedReach::PrivateToo);
    }

    /// Each announcement gets `SendMessages` line, word for word, and nothing sent gets no line.
    #[test]
    fn derived_announcement_lines_follow_the_wording() {
        let headers = mined_regtest_headers(2, 1);
        let first = headers[0].block_hash();
        let last = headers[1].block_hash();
        let tip = BlockHash::from_hash(Hash256::from_bytes([3; 32]));

        assert_eq!(
            announcement_log_line(&Announcement::CompactBlock(headers[0]), 4),
            Some(format!(
                "SendMessages sending header-and-ids {first} to peer=4"
            ))
        );
        assert_eq!(
            announcement_log_line(&Announcement::Headers(headers.clone()), 4),
            Some(format!(
                "SendMessages: 2 headers, range ({first}, {last}), to peer=4"
            ))
        );
        assert_eq!(
            announcement_log_line(&Announcement::Headers(vec![headers[1]]), 4),
            Some(format!("SendMessages: sending header {last} to peer=4"))
        );
        assert_eq!(
            announcement_log_line(&Announcement::Inventory(tip), 4),
            Some(format!("SendMessages: sending inv peer=4 hash={tip}"))
        );
        assert_eq!(announcement_log_line(&Announcement::Nothing, 4), None);
    }

    mod shared_headers {
        use bitcoin2050_p2p::chunked_headers::ChunkedHeaders;
        use bitcoin2050_p2p::constants::MAX_HEADERS_PER_MESSAGE;
        use bitcoin2050_p2p::header_chain::{HeaderChain, HeaderChainError};
        use bitcoin2050_p2p::network::Network;

        use super::super::{ChainstateRole, append_shared_headers, own_header_bytes};
        use crate::test_blocks::mined_regtest_headers;

        /// The active chain's headers: the genesis block, then `count` mined ones.
        fn shared_chain(count: usize, variant: u8) -> ChunkedHeaders {
            let mut shared = ChunkedHeaders::new();
            shared.push(Network::Regtest.genesis_header());
            for header in mined_regtest_headers(count, variant) {
                shared.push(header);
            }
            shared
        }

        /// The background chain takes the shared headers up to its target, none past it.
        #[test]
        fn passing_the_shared_headers_up_to_the_target_are_taken() {
            let shared = shared_chain(300, 1);
            let mut chain = HeaderChain::new(Network::Regtest);

            append_shared_headers(&mut chain, &shared, 250).unwrap();

            assert_eq!(chain.tip_height(), 250);
            assert_eq!(chain.tip_hash(), shared.get(250).unwrap().block_hash());
        }

        /// A shared header that does not follow the one before is refused by the chain's own
        /// checks, never taken on trust.
        #[test]
        fn breaking_a_shared_header_off_the_chain_is_refused() {
            let mut shared = shared_chain(5, 1);
            let foreign = mined_regtest_headers(5, 2);
            shared.truncate(3);
            shared.push(foreign[3]);

            let refused =
                append_shared_headers(&mut HeaderChain::new(Network::Regtest), &shared, 3);

            assert!(matches!(
                refused,
                Err(HeaderChainError::DoesNotExtendTip { .. })
            ));
        }

        /// A target at the genesis block takes nothing: the chain stays as it was.
        #[test]
        fn neutral_a_target_at_the_genesis_block_takes_nothing() {
            let shared = shared_chain(10, 1);
            let mut chain = HeaderChain::new(Network::Regtest);

            append_shared_headers(&mut chain, &shared, 0).unwrap();

            assert_eq!(chain.tip_height(), 0);
            assert_eq!(chain.stored_header_count(), 1);
        }

        /// The headers taken go back to the shared chunks: the background chain keeps no copy of
        /// what the active chain holds the same.
        #[test]
        fn inverse_the_taken_headers_share_the_active_chunks() {
            let shared = shared_chain(MAX_HEADERS_PER_MESSAGE * 3, 1);
            let mut chain = HeaderChain::new(Network::Regtest);

            append_shared_headers(&mut chain, &shared, MAX_HEADERS_PER_MESSAGE * 3).unwrap();

            assert!(chain.headers().shared_chunk_count(&shared) > 0);
        }

        /// The headers that both chains share are counted once, with the active one's.
        #[test]
        fn derived_the_shared_headers_are_counted_once() {
            let shared = shared_chain(MAX_HEADERS_PER_MESSAGE * 3, 1);
            let mut chain = HeaderChain::new(Network::Regtest);
            append_shared_headers(&mut chain, &shared, MAX_HEADERS_PER_MESSAGE * 3).unwrap();

            let active_bytes = own_header_bytes(ChainstateRole::Active, &shared);
            let background_bytes = own_header_bytes(ChainstateRole::Background, chain.headers());

            assert_eq!(active_bytes, shared.heap_bytes());
            assert!(background_bytes < chain.headers().heap_bytes());
        }

        /// Across several `headers` batches, every height holds the active chain's header.
        #[test]
        fn derived_every_height_across_batches_holds_the_active_header() {
            let last_index = MAX_HEADERS_PER_MESSAGE * 2 + 1;
            let shared = shared_chain(last_index, 1);
            let mut chain = HeaderChain::new(Network::Regtest);

            append_shared_headers(&mut chain, &shared, last_index).unwrap();

            for height in [
                1,
                MAX_HEADERS_PER_MESSAGE,
                MAX_HEADERS_PER_MESSAGE + 1,
                last_index,
            ] {
                let height_u32 = u32::try_from(height).unwrap();
                let hash = chain.hash_at(height_u32).unwrap();
                assert_eq!(hash, shared.get(height).unwrap().block_hash());
            }
        }
    }

    /// How far each chainstate prunes at a checkpoint.
    mod prune_rule {
        use super::super::{PruneBounds, PruneRule};
        use crate::arguments::PruneTarget;
        use crate::blocks_to_store::BlocksToStore;
        use crate::chainstate_share::{ChainstateShare, ChainstatesPhase};
        use crate::coins_cache::{CoinsCacheBudget, MEBIBYTE_BYTES};
        use crate::storage::prune::PruneReport;

        const TARGET_MEBIBYTES: u64 = 4_000;
        const TARGET_BYTES: u64 = TARGET_MEBIBYTES * MEBIBYTE_BYTES;
        const AFTER_HEIGHT: u32 = 100_000;
        const TIP_HEIGHT: u32 = 400_000;
        const LAST_PRUNABLE_HEIGHT: u32 = TIP_HEIGHT - 288;
        const ONLY_BLOCKS_STILL_READ: BlocksToStore = BlocksToStore::StillRead {
            before_each_write: 6,
            every_from_height: 934_712,
        };

        fn rule(stored: BlocksToStore, share: Option<&ChainstateShare>) -> PruneRule<'_> {
            PruneRule {
                target: Some(PruneTarget::new(TARGET_MEBIBYTES).unwrap()),
                after_height: AFTER_HEIGHT,
                stored,
                batch_bytes: 0,
                share,
            }
        }

        fn bounds_to(target_bytes: u64) -> PruneBounds {
            PruneBounds {
                target_bytes,
                last_prunable_height: LAST_PRUNABLE_HEIGHT,
            }
        }

        #[test]
        fn passing_a_chainstate_alone_has_the_whole_target() {
            let alone = rule(BlocksToStore::Every, None);

            let bounds = alone.bounds_at(TIP_HEIGHT, None);
            assert_eq!(bounds, Some(bounds_to(TARGET_BYTES)));
        }

        #[test]
        fn breaking_a_tip_at_the_first_heights_prunes_nothing() {
            let history = rule(ONLY_BLOCKS_STILL_READ, None);

            assert_eq!(history.bounds_at(AFTER_HEIGHT, None), None);
        }

        /// What a history writes before a write of its state is of no use after the next one.
        #[test]
        fn derived_a_history_keeps_none_of_the_blocks_that_nobody_reads_any_more() {
            let history = rule(ONLY_BLOCKS_STILL_READ, None);

            assert_eq!(history.bounds_at(TIP_HEIGHT, None), Some(bounds_to(0)));
        }

        /// Two chainstates never take twice the target, during the download as at its end.
        #[test]
        fn inverse_what_one_chainstate_keeps_is_taken_off_the_part_of_the_other() {
            let total = CoinsCacheBudget::of_bytes(MEBIBYTE_BYTES);
            let phase = ChainstatesPhase::ActiveInInitialDownload;
            let (active, background) = ChainstateShare::pair(total, phase);
            let kept_bytes = 600 * MEBIBYTE_BYTES;

            rule(BlocksToStore::Every, Some(&background)).note_usage_after(&PruneReport {
                usage_after_bytes: kept_bytes,
                ..PruneReport::default()
            });

            let active_rule = rule(BlocksToStore::Every, Some(&active));
            let expected = bounds_to(TARGET_BYTES / 2 - kept_bytes);
            assert_eq!(active_rule.bounds_at(TIP_HEIGHT, None), Some(expected));
        }

        #[test]
        fn neutral_without_a_target_nothing_is_pruned() {
            let kept = PruneRule {
                target: None,
                ..rule(ONLY_BLOCKS_STILL_READ, None)
            };

            assert_eq!(kept.bounds_at(TIP_HEIGHT, None), None);
        }
    }

    mod prune_lock {
        use super::super::locked_prunable_height;
        use crate::block_filter_index::PRUNE_LOCK_BUFFER;

        /// An index far behind the prunable height holds the prune back to its buffer.
        #[test]
        fn passing_an_index_behind_holds_the_prune_below_its_buffer() {
            let limited = locked_prunable_height(5_000, Some(1_000));

            assert_eq!(limited, Some(1_000 - PRUNE_LOCK_BUFFER - 1));
        }

        /// An index too close to the genesis block leaves no block to prune.
        #[test]
        fn breaking_an_index_within_its_buffer_of_the_genesis_block_allows_no_prune() {
            assert_eq!(locked_prunable_height(5_000, Some(PRUNE_LOCK_BUFFER)), None);
        }

        /// Without an index, the prunable height stays as it was.
        #[test]
        fn neutral_no_index_leaves_the_prunable_height_alone() {
            assert_eq!(locked_prunable_height(5_000, None), Some(5_000));
        }

        /// An index ahead of the prunable height changes nothing: the tip's rule is the stricter
        /// one.
        #[test]
        fn inverse_an_index_ahead_leaves_the_tip_rule() {
            assert_eq!(locked_prunable_height(5_000, Some(900_000)), Some(5_000));
        }

        /// The block just under the buffer is the highest prunable one.
        #[test]
        fn derived_the_block_under_the_buffer_is_the_highest_prunable() {
            let lock_height = 2_000;
            let highest = locked_prunable_height(u32::MAX, Some(lock_height)).unwrap();

            assert_eq!(highest + PRUNE_LOCK_BUFFER + 1, lock_height);
        }
    }
}

#[cfg(test)]
mod segment_download_tests {
    use std::num::NonZeroUsize;
    use std::time::Duration;

    use bitcoin2050_primitives::{BlockHash, Hash256};
    use bitcoin2050_validation::chain::{BatchLimits, BatchSource};

    use super::SegmentDownload;
    use crate::address_book::AddressBook;
    use crate::block_download::{
        BlocksToDownload, ContextOnReceipt, DownloadOptions, PoolDownload,
    };
    use crate::chain::ChainName;
    use crate::clock::Instant;
    use crate::peer_pool::{CandidateOrder, PeerEvent, PeerPool, PoolOptions};

    /// The validation wakes a segment, not the download inside it: the start of a batch still
    /// reaches the pool that this download waits on.
    #[test]
    fn derived_the_start_of_a_batch_goes_through_the_segment_to_the_pool() {
        let pool_options = PoolOptions {
            chain: ChainName::Regtest,
            outbound_peers: NonZeroUsize::MIN,
            connect_timeout: Duration::from_secs(1),
            handshake_timeout: Duration::from_secs(1),
            start_height: 0,
        };
        let mut pool = PeerPool::new(
            pool_options,
            AddressBook::new(),
            CandidateOrder::OperatorFirst,
        );
        let blocks = BlocksToDownload {
            chain: ChainName::Regtest,
            block_hashes: vec![BlockHash::from_hash(Hash256::from_bytes([1; 32]))],
            first_height: 1,
            context: ContextOnReceipt::GenesisBlock,
        };
        let options =
            DownloadOptions::new(NonZeroUsize::MIN, NonZeroUsize::MIN, Duration::from_mins(1));
        let limits = BatchLimits {
            target_bytes: 1,
            max_blocks: 1,
        };
        let segment = SegmentDownload::Peers(PoolDownload::new(&mut pool, blocks, options, limits));

        let wake = segment.waker().unwrap();
        wake();
        drop(segment);

        let event = pool.next_event(Instant::now());
        assert!(matches!(event, Some(PeerEvent::BatchStarted)));
    }
}

/// The active session's header chain started from the stored block index at a restart.
#[cfg(test)]
mod early_ended_pass_tests {
    use super::EarlyEndedPass;
    use crate::chain_work::ChainWork;

    const MINIMUM: u128 = 1_000;

    fn pass_ended_at(tip_work: u128) -> EarlyEndedPass {
        EarlyEndedPass {
            tip_work: ChainWork::from_u128(tip_work),
            minimum_work: ChainWork::from_u128(MINIMUM),
            has_progressed: false,
            is_far_behind: false,
            has_stored_its_last_blocks: true,
        }
    }

    /// Among the blocks left out, a follower could not take the last ones back.
    #[test]
    fn derived_a_pass_ended_among_the_blocks_left_out_is_never_the_last() {
        let among_them = EarlyEndedPass {
            has_stored_its_last_blocks: false,
            ..pass_ended_at(MINIMUM)
        };
        assert!(among_them.needs_another());
    }

    /// Only a low peer is left for a moment: the follower would refuse the headers of all others.
    #[test]
    fn breaking_a_pass_ended_under_the_minimum_work_is_never_the_last() {
        assert!(pass_ended_at(MINIMUM - 1).needs_another());
    }

    #[test]
    fn neutral_past_the_minimum_work_the_follower_goes_on() {
        assert!(!pass_ended_at(MINIMUM).needs_another());
        let stuck = EarlyEndedPass {
            is_far_behind: true,
            ..pass_ended_at(MINIMUM)
        };
        assert!(!stuck.needs_another());
        let moving = EarlyEndedPass {
            has_progressed: true,
            ..stuck
        };
        assert!(moving.needs_another());
    }
}

#[cfg(test)]
mod stored_headers_tests {
    use bitcoin2050_p2p::header_chain::{HeaderChain, HeaderChainError};
    use bitcoin2050_p2p::network::Network;

    use super::{StoredHeadersRefusal, append_stored_headers};
    use crate::storage::block_index::BlockIndex;
    use crate::test_blocks::mined_regtest_headers;

    /// An index holding regtest's genesis header and `count` mined headers after it.
    fn stored_index(count: usize) -> (BlockIndex, Vec<bitcoin2050_primitives::BlockHeader>) {
        let mut headers = vec![Network::Regtest.genesis_header()];
        headers.extend(mined_regtest_headers(count, 3));
        let mut index = BlockIndex::default();
        for (height, header) in (0_u32..).zip(&headers) {
            index.add_header(height, *header);
        }
        (index, headers)
    }

    #[test]
    fn passing_the_stored_headers_append_up_to_the_tip() {
        let (index, headers) = stored_index(2_500);
        let tip_hash = headers.last().unwrap().block_hash();
        let places = index.chain_places_to(&tip_hash).unwrap();
        let mut chain = HeaderChain::new(Network::Regtest);

        append_stored_headers(&mut chain, &index, &places).unwrap();

        assert_eq!(chain.tip_height(), 2_500);
        assert_eq!(chain.tip_hash(), tip_hash);
    }

    #[test]
    fn breaking_a_stored_header_without_its_work_is_refused_as_a_peers_would_be() {
        let (_, mut headers) = stored_index(10);
        let mut forged = headers[5];
        forged.bits = 0x1d00_ffff;
        headers[5] = forged;
        let mut index = BlockIndex::default();
        for (height, header) in (0_u32..).zip(&headers).take(6) {
            index.add_header(height, *header);
        }
        let places = index.chain_places_to(&forged.block_hash()).unwrap();
        let mut chain = HeaderChain::new(Network::Regtest);

        let refused = append_stored_headers(&mut chain, &index, &places);

        assert!(matches!(
            refused,
            Err(StoredHeadersRefusal::Refused(
                HeaderChainError::InvalidProofOfWork { height: 5, .. }
            ))
        ));
    }

    #[test]
    fn neutral_a_chain_of_the_genesis_block_alone_appends_nothing() {
        let (index, headers) = stored_index(0);
        let places = index.chain_places_to(&headers[0].block_hash()).unwrap();
        let mut chain = HeaderChain::new(Network::Regtest);

        append_stored_headers(&mut chain, &index, &places).unwrap();

        assert_eq!(chain.tip_height(), 0);
    }

    #[test]
    fn inverse_a_place_without_entry_is_named_in_the_refusal() {
        let (index, _) = stored_index(3);
        let mut chain = HeaderChain::new(Network::Regtest);

        let refused = append_stored_headers(&mut chain, &index, &[0, 1, 99]);

        assert!(matches!(
            refused,
            Err(StoredHeadersRefusal::MissingEntry { place: 99 })
        ));
        assert_eq!(refused.unwrap_err().to_string(), "no entry at place 99");
    }

    #[test]
    fn derived_each_height_of_the_seeded_chain_is_the_stored_header() {
        let (index, headers) = stored_index(300);
        let tip_hash = headers.last().unwrap().block_hash();
        let places = index.chain_places_to(&tip_hash).unwrap();
        let mut chain = HeaderChain::new(Network::Regtest);

        append_stored_headers(&mut chain, &index, &places).unwrap();

        for (height, header) in (0_u32..).zip(&headers) {
            assert_eq!(chain.header_at(height), Some(header));
        }
    }
}

#[cfg(test)]
mod validation_totals_tests {
    use std::time::Duration;

    use bitcoin2050_validation::StageTimes;
    use bitcoin2050_validation::verify::VerificationTally;

    use super::ValidationTotals;

    /// The replays: one more look at the peers' headers, which brings no block, follows the attempt
    /// that validated them all. The report says what both did.
    #[test]
    fn derived_an_attempt_without_a_block_loses_nothing_of_the_one_before() {
        let validated = ValidationTotals {
            tally: VerificationTally {
                verified_inputs: 651_269,
                sigop_cost: 9,
                ..VerificationTally::default()
            },
            stage_times: StageTimes {
                connect: Duration::from_secs(34),
                ordered_thread_waiting: Duration::from_millis(363),
                ..StageTimes::default()
            },
            batch_count: 316,
        };
        let without_a_block = ValidationTotals::default();

        assert_eq!(validated.plus(without_a_block), validated);
        assert_eq!(without_a_block.plus(validated), validated);
        assert_eq!(validated.plus(validated).batch_count, 632);
        assert_eq!(
            validated.plus(validated).stage_times.connect,
            Duration::from_secs(68)
        );
    }
}
