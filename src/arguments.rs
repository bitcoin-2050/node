//! The command line of the node's binary.

use std::collections::BTreeSet;
use std::fmt;
use std::net::SocketAddr;
use std::num::{NonZeroU16, NonZeroU32};
use std::path::{Path, PathBuf};
use std::time::Duration;

use bitcoin2050_consensus::Bip94;
use bitcoin2050_partial_archives::{ArchiveClasses, UnitSize};
use bitcoin2050_primitives::{BlockHash, Hash256};
use bitcoin2050_snapshot::{Network, SnapshotAnchor, UtxoSetHash};
use bitcoin2050_validation::chain::ChainTip;

use crate::archive::plan::PartialArchivePlan;
use crate::chain::ChainName;
use crate::chain_work::{ChainWork, MAX_WORK_HEX_DIGITS};
use crate::coin_store::{CoinReaders, CoinStoreOptions, FilesAtStart};
use crate::coin_writes::CoinWrites;
use crate::coins_cache::DbCache;
use crate::connection_limits::{
    ConnectionLimits, DEFAULT_MAX_CONNECTIONS, MAX_OUTBOUND_FULL_RELAY_CONNECTIONS,
    MOST_OUTBOUND_PEERS_ASKED, MaxConnectionsSetting,
};
use crate::deployment_options::{DeploymentTimes, read_deployment_times};
use crate::dialer::StreamIsolation;
use crate::fixed_seeds::FixedSeeding;
use crate::flow_control::{BufferBounds, buffer_bytes_of};
use crate::i2p::{I2P_KEY_FILE_NAME, I2pReach, I2pSettings};
use crate::last_blocks_check::{CheckLevel, LastBlocksCheck};
use crate::listen_options::{ListenOption, ListenOptionTexts, ListenSettings, read_listen_options};
use crate::local_address::LocalAddressPolicy;
use crate::mempool::arguments::MempoolArguments;
use crate::message_capture::CaptureMode;
use crate::own_chain::OwnChain;
use crate::peer_directions::{AddedPeer, DnsSeeding, NodeToDial, OnionReach, PeerDirections};
use crate::peer_endpoint::{PeerEndpoint, PeerNetwork};
use crate::peer_permissions::{AllowedBind, AllowedNet, PermissionLists, UsualRelaying};
use crate::peer_pool::TransportPolicy;
use crate::proxy_options::{CjdnsPresence, OutboundPlan, OutboundTexts, outbound_plan_of};
use crate::reconciliation::ReconciliationMode;
use crate::reindex::BlockFilesAtStart;
use crate::self_check::{CheckPace, SelfChecks};
use crate::signet_options::SignetOptions;
use crate::snapshot_load::snapshot_network_of;
use crate::state_form::FormChoice;
use crate::storage::block_encoding::BlockEncoding;
use crate::storage::obfuscation::BlockMasking;
use crate::swiftsync::history::SwiftSyncConfig;
use crate::sync::{
    AssumeValid, BlockFileSize, CONNECT_TIMEOUT, CoinsAtStart, HANDSHAKE_TIMEOUT, NetworkActivity,
    PeerSource, SyncTarget,
};
use crate::thread_choice::ThreadChoice;
use crate::tip_announcement::MAX_TIP_AGE;
use crate::tor::service_key::SERVICE_KEY_FILE_NAME;
use crate::tor::{
    ControlAddress, ControlPassword, DEFAULT_CONTROL_ADDRESS, OnionServiceSettings, WayToTor,
};
use crate::tuned_regtest::regtest_with;
use crate::user_agent::OwnUserAgent;

/// The value of `--test` that has regtest keep to the rules of testnet4 on time and difficulty.
pub(crate) const BIP94_TEST_OPTION: &str = "bip94";
/// The digits of the hash of a block.
const BLOCK_HASH_HEX_DIGITS: usize = 64;
/// How many options the node takes.
const OPTION_COUNT: usize = FLAGS.len();

/// The options, by their command line name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OptionName {
    Chain,
    Peer,
    TipHeight,
    TipHash,
    StateFile,
    FollowMinutes,
    StateWriteMinutes,
    Bind,
    Listen,
    MaxConnections,
    /// `--v2transport`.
    V2Transport,
    Proxy,
    ProxyRandomize,
    Onion,
    OnlyNet,
    /// `--i2psam`.
    I2pSam,
    /// `--i2pacceptincoming`.
    I2pAcceptIncoming,
    /// `--cjdnsreachable`.
    CjdnsReachable,
    AddNode,
    SeedNode,
    DnsSeed,
    FixedSeeds,
    Dns,
    NetworkActive,
    PeerBloomFilters,
    /// `--capturemessages`.
    CaptureMessages,
    /// `--txreconciliation`.
    TxReconciliation,
    /// `--asmap`.
    AsMap,
    MaxUploadTarget,
    UserAgentComment,
    /// `--testactivationheight`.
    TestActivationHeight,
    /// `--par`.
    Threads,
    PeerTimeout,
    MockTime,
    /// `--test`.
    Test,
    Whitelist,
    WhiteBind,
    WhitelistRelay,
    WhitelistForceRelay,
    BlocksRoot,
    ListenOnion,
    TorControl,
    TorPassword,
    UtxoState,
    Snapshot,
    Prune,
    /// `--dbbatchsize`.
    DbBatchSize,
    /// `--dbcrashratio`.
    DbCrashRatio,
    /// `--dbcache`.
    DbCache,
    /// `--checkblocks`.
    CheckBlocks,
    /// `--checklevel`.
    CheckLevel,
    PrevoutFetchThreads,
    ForceCompactDb,
    CheckBlockIndex,
    CheckAddrMan,
    Port,
    /// `--externalip`.
    ExternalIp,
    Discover,
    AdvertiseAddress,
    NatPmp,
    /// `--loadblock`.
    LoadBlock,
    /// `--reindex`.
    Reindex,
    ReindexChainstate,
    /// `--fastprune`.
    FastPrune,
    /// `--assumevalid`.
    AssumeValid,
    /// `--minimumchainwork`.
    MinimumChainWork,
    BlockEncoding,
    RegtestSnapshotAnchor,
    /// `--swiftsync-hints`.
    SwiftSyncHints,
    /// `--swiftsync-server`.
    SwiftSyncServer,
    /// `--swiftsync-own-records`.
    SwiftSyncOwnRecords,
    ArchiveClasses,
    ArchiveBudget,
    ArchiveUnitBlocks,
    ArchivePeer,
    ArchiveSource,
    ArchiveRoundSeconds,
    ArchiveRoundBlocks,
    /// `--signetchallenge`.
    SignetChallenge,
    /// `--signetseednode`.
    SignetSeedNode,
    /// `--chainfile`.
    ChainFile,
    OutboundPeers,
    /// `--inboundrelaypercent`.
    InboundRelayPercent,
    /// `--maxtipage`.
    MaxTipAge,
    /// `--timeout`.
    ConnectTimeout,
    MaxReceiveBuffer,
    MaxSendBuffer,
    ForcedDnsSeed,
    BlockMasking,
    DeploymentTimes,
    StopAfterBlockImport,
}

/// Every option, with the word that the command line of the readers has for it.
const FLAGS: [(OptionName, &str); 91] = [
    (OptionName::Chain, "--chain"),
    (OptionName::Peer, "--peer"),
    (OptionName::TipHeight, "--tip-height"),
    (OptionName::TipHash, "--tip-hash"),
    (OptionName::StateFile, "--state-file"),
    (OptionName::FollowMinutes, "--follow-minutes"),
    (OptionName::StateWriteMinutes, "--state-write-minutes"),
    (OptionName::Bind, "--bind"),
    (OptionName::Listen, "--listen"),
    (OptionName::MaxConnections, "--max-connections"),
    (OptionName::V2Transport, "--v2transport"),
    (OptionName::UtxoState, "--utxo-state"),
    (OptionName::Snapshot, "--snapshot"),
    (OptionName::Prune, "--prune"),
    (OptionName::DbCache, "--dbcache"),
    (OptionName::DbBatchSize, "--dbbatchsize"),
    (OptionName::DbCrashRatio, "--dbcrashratio"),
    (OptionName::Port, "--port"),
    (OptionName::ExternalIp, "--externalip"),
    (OptionName::Discover, "--discover"),
    (OptionName::AdvertiseAddress, "--advertise-address"),
    (OptionName::NatPmp, "--natpmp"),
    (OptionName::LoadBlock, "--loadblock"),
    (OptionName::Reindex, "--reindex"),
    (OptionName::ReindexChainstate, "--reindex-chainstate"),
    (OptionName::FastPrune, "--fastprune"),
    (OptionName::BlockEncoding, "--block-encoding"),
    (
        OptionName::RegtestSnapshotAnchor,
        "--regtest-snapshot-anchor",
    ),
    (OptionName::SwiftSyncHints, "--swiftsync-hints"),
    (OptionName::SwiftSyncServer, "--swiftsync-server"),
    (OptionName::SwiftSyncOwnRecords, "--swiftsync-own-records"),
    (OptionName::ArchiveClasses, "--archive-classes"),
    (OptionName::ArchiveBudget, "--archive-budget"),
    (OptionName::ArchiveUnitBlocks, "--archive-unit-blocks"),
    (OptionName::ArchivePeer, "--archive-peer"),
    (OptionName::ArchiveSource, "--archive-source"),
    (OptionName::ArchiveRoundSeconds, "--archive-round-seconds"),
    (OptionName::ArchiveRoundBlocks, "--archive-round-blocks"),
    (OptionName::CheckBlocks, "--checkblocks"),
    (OptionName::CheckLevel, "--checklevel"),
    (OptionName::PrevoutFetchThreads, "--prevoutfetchthreads"),
    (OptionName::ForceCompactDb, "--forcecompactdb"),
    (OptionName::CheckBlockIndex, "--checkblockindex"),
    (OptionName::CheckAddrMan, "--checkaddrman"),
    (OptionName::AssumeValid, "--assumevalid"),
    (OptionName::Proxy, "--proxy"),
    (OptionName::ProxyRandomize, "--proxyrandomize"),
    (OptionName::Onion, "--onion"),
    (OptionName::OnlyNet, "--onlynet"),
    (OptionName::I2pSam, "--i2psam"),
    (OptionName::I2pAcceptIncoming, "--i2pacceptincoming"),
    (OptionName::CjdnsReachable, "--cjdnsreachable"),
    (OptionName::AddNode, "--addnode"),
    (OptionName::SeedNode, "--seednode"),
    (OptionName::DnsSeed, "--dnsseed"),
    (OptionName::FixedSeeds, "--fixedseeds"),
    (OptionName::ListenOnion, "--listenonion"),
    (OptionName::TorControl, "--torcontrol"),
    (OptionName::TorPassword, "--torpassword"),
    (OptionName::SignetChallenge, "--signetchallenge"),
    (OptionName::SignetSeedNode, "--signetseednode"),
    (OptionName::MinimumChainWork, "--minimumchainwork"),
    (OptionName::ChainFile, "--chainfile"),
    (OptionName::Dns, "--dns"),
    (OptionName::NetworkActive, "--networkactive"),
    (OptionName::PeerBloomFilters, "--peerbloomfilters"),
    (OptionName::CaptureMessages, "--capturemessages"),
    (OptionName::TxReconciliation, "--txreconciliation"),
    (OptionName::AsMap, "--asmap"),
    (OptionName::MaxUploadTarget, "--maxuploadtarget"),
    (OptionName::Whitelist, "--whitelist"),
    (OptionName::WhiteBind, "--whitebind"),
    (OptionName::WhitelistRelay, "--whitelistrelay"),
    (OptionName::WhitelistForceRelay, "--whitelistforcerelay"),
    (OptionName::BlocksRoot, "--blocksdir"),
    (OptionName::OutboundPeers, "--outbound-peers"),
    (OptionName::UserAgentComment, "--uacomment"),
    (OptionName::TestActivationHeight, "--testactivationheight"),
    (OptionName::Threads, "--par"),
    (OptionName::PeerTimeout, "--peertimeout"),
    (OptionName::MockTime, "--mocktime"),
    (OptionName::Test, "--test"),
    (OptionName::InboundRelayPercent, "--inboundrelaypercent"),
    (OptionName::MaxTipAge, "--maxtipage"),
    (OptionName::ConnectTimeout, "--timeout"),
    (OptionName::MaxReceiveBuffer, "--maxreceivebuffer"),
    (OptionName::MaxSendBuffer, "--maxsendbuffer"),
    (OptionName::ForcedDnsSeed, "--forcednsseed"),
    (OptionName::BlockMasking, "--blocksxor"),
    (OptionName::DeploymentTimes, "--vbparams"),
    (OptionName::StopAfterBlockImport, "--stopafterblockimport"),
];

impl OptionName {
    /// Every option, in the order of their places.
    pub fn all() -> impl Iterator<Item = OptionName> {
        FLAGS.into_iter().map(|(option, _)| option)
    }

    /// The option as written on the command line.
    #[must_use]
    pub fn flag(self) -> &'static str {
        let mut flags = FLAGS.into_iter();
        let written = flags.find(|(option, _)| *option == self);
        written.map_or("", |(_, flag)| flag)
    }

    fn from_flag(flag: &str) -> Option<OptionName> {
        let mut flags = FLAGS.into_iter();
        let written = flags.find(|(_, known)| *known == flag);
        written.map(|(option, _)| option)
    }

    /// Whether the option may be given several times: `--peer`, `--bind`, `--externalip`,
    /// `--proxy`, `--onlynet`, `--addnode`, `--seednode`, `--swiftsync-server`, `--archive-peer`,
    /// `--archive-source`, `--signetseednode`, `--loadblock`, `--whitelist`, `--whitebind`, `--vbparams`, and
    /// `--signetchallenge`, refused in words of its own.
    const fn is_repeatable(self) -> bool {
        matches!(
            self,
            OptionName::Peer
                | OptionName::Bind
                | OptionName::ExternalIp
                | OptionName::Proxy
                | OptionName::OnlyNet
                | OptionName::AddNode
                | OptionName::SeedNode
                | OptionName::SwiftSyncServer
                | OptionName::ArchivePeer
                | OptionName::ArchiveSource
                | OptionName::SignetChallenge
                | OptionName::SignetSeedNode
                | OptionName::UserAgentComment
                | OptionName::LoadBlock
                | OptionName::TestActivationHeight
                | OptionName::DeploymentTimes
                | OptionName::Test
                | OptionName::Whitelist
                | OptionName::WhiteBind
        )
    }

    /// Its place among the options read.
    fn position(self) -> usize {
        OptionName::all()
            .take_while(|option| *option != self)
            .count()
    }
}

/// Why the command line is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArgumentError {
    /// A word that is no option of the node.
    UnknownOption {
        /// The word.
        given: String,
    },
    /// An option given last, without its value.
    MissingValue { option: OptionName },
    /// An option given twice.
    Repeated { option: OptionName },
    /// A required option not given.
    Missing { option: OptionName },
    /// A value that does not read as the option expects.
    InvalidValue {
        option: OptionName,
        /// The value given.
        value: String,
        /// Why it does not read.
        reason: String,
    },
    /// Options that do not go together, or whose value is refused by a sentence of its own.
    Refused {
        /// The sentence.
        sentence: String,
    },
}

impl fmt::Display for ArgumentError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ArgumentError::UnknownOption { given } => write!(formatter, "unknown option `{given}`"),
            ArgumentError::MissingValue { option } => {
                write!(formatter, "{} needs a value", option.flag())
            }
            ArgumentError::Repeated { option } => {
                write!(formatter, "{} is given twice", option.flag())
            }
            ArgumentError::Missing { option } => write!(formatter, "{} is required", option.flag()),
            ArgumentError::InvalidValue {
                option,
                value,
                reason,
            } => write!(formatter, "{} `{value}`: {reason}", option.flag()),
            ArgumentError::Refused { sentence } => formatter.write_str(sentence),
        }
    }
}

impl std::error::Error for ArgumentError {}

/// A refusal told by its own sentence.
fn refused(error: &dyn fmt::Display) -> ArgumentError {
    ArgumentError::Refused {
        sentence: error.to_string(),
    }
}

/// What the command line asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeArguments {
    /// The chain to sync.
    pub chain: ChainName,
    /// The peers to sync it from.
    pub peers: PeerSource,
    /// The options of the mempool, read by [`crate::mempool::arguments`].
    pub mempool: MempoolArguments,
    /// The peers of `--addnode` and `--seednode` the node cannot read, and goes without.
    pub unread_peers: Vec<UnreadPeer>,
    /// How far to sync.
    pub target: SyncTarget,
    /// Where the set reached is written.
    pub state_file: PathBuf,
    /// Where the directory of the blocks is, when it is not beside the state file.
    pub blocks_root: Option<PathBuf>,
    /// How long to follow the tip once synced, if at all.
    pub follow: Option<FollowSettings>,
    /// Where the UTXO state lives.
    pub utxo_state: UtxoStateForm,
    /// Whether that form was asked for.
    pub utxo_state_choice: FormChoice,
    /// The snapshot of the set the state on disk starts from, at the first start.
    pub snapshot: Option<PathBuf>,
    /// On regtest only, an anchor given in place of the pinned ones (`--regtest-snapshot-anchor`):
    /// the test parameter that lets a snapshot whose file matches it disagree with the history.
    pub regtest_snapshot_anchor: Option<SnapshotAnchor>,
    /// The history under the snapshot validated with `SwiftSync` first, when given.
    pub swiftsync: Option<SwiftSyncConfig>,
    /// The blocks and undo data kept, when pruned.
    pub prune: Option<PruneTarget>,
    /// `-dbcache`, when given; unset, the default for the machine.
    pub dbcache: Option<DbCache>,
    /// How the coins on the disk are written: `--dbbatchsize` and `--dbcrashratio`.
    pub coin_writes: CoinWrites,
    /// `-checkblocks` and `-checklevel`.
    pub last_blocks_check: LastBlocksCheck,
    /// Whether one of them is given.
    pub is_check_asked: bool,
    /// `-prevoutfetchthreads` and `-forcecompactdb`.
    pub coin_store: CoinStoreOptions,
    /// `-checkblockindex` and `-checkaddrman`.
    pub self_checks: SelfChecks,
    /// `-fixedseeds`.
    pub fixed_seeding: FixedSeeding,
    /// `blocks/` directory to rebuild the state from, as `-reindex-chainstate`
    /// ([`crate::reindex`]): no peer, up to the named tip.
    pub reindex_chainstate: Option<PathBuf>,
    /// What the node makes again before it goes on.
    pub made_again: MadeAgainAtStart,
    /// Where to listen, how many connections, which transport.
    pub network: NetworkArguments,
    /// The size of the block files: the usual one, or the small files of `-fastprune`.
    pub block_file_size: BlockFileSize,
    /// Whether the scripts of the old blocks are skipped: `--assumevalid 0` runs them all.
    pub assume_valid: AssumeValid,
    /// How old the last block may be for the node to leave its initial download: `--maxtipage`.
    pub max_tip_age: Duration,
    /// How many threads validate the blocks: `--par`.
    pub threads: ThreadChoice,
    /// The time at which the clock is stopped, in seconds since 1970: `--mocktime`, on regtest only.
    pub time_set_by_hand: Option<u32>,
    /// When miners may signal the soft fork of a test chain: `--vbparams`.
    pub deployment_times: Option<DeploymentTimes>,
    /// The work below which no chain is trusted, when not the chain's own.
    pub minimum_chain_work: Option<ChainWork>,
    /// How a new storage directory writes its records: compact unless asked raw.
    pub block_encoding: BlockEncoding,
    /// Whether the files of the blocks are masked: `--blocksxor`.
    pub block_masking: BlockMasking,
    /// What the node keeps of its history beyond pruning ([`crate::archive`]).
    pub archive: ArchiveArguments,
    /// The peers the archive's keeper samples and fetches from ([`crate::archive::keeper`]).
    pub archive_network: ArchiveNetworkArguments,
}

/// What a node makes again from what it has, before it goes on.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MadeAgainAtStart {
    /// Everything, from the block files: `--reindex`.
    pub block_files: BlockFilesAtStart,
    /// The coins, from the blocks that the index knows: `--reindex-chainstate` without a directory.
    pub coins: CoinsAtStart,
}

/// The peers of the archive's keeper.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveNetworkArguments {
    /// Other nodes of ours to sample (`--archive-peer`).
    pub peers: Vec<SocketAddr>,
    /// Full archives to fetch the kept units from (`--archive-source`).
    pub sources: Vec<SocketAddr>,
    /// Time between two rounds of the keeper.
    pub round_interval: Duration,
    /// Blocks the keeper fetches at most in a round.
    pub blocks_per_round: usize,
}

/// Seconds between two rounds of the archive's keeper, by default: an hour, the scale of Kademlia's
/// republication.
pub const DEFAULT_ARCHIVE_ROUND_SECONDS: u64 = 3_600;
/// Blocks the archive's keeper fetches at most in a round, by default: two standard units, about 8
/// GB of recent blocks an hour at most from the archives.
pub const DEFAULT_ARCHIVE_ROUND_BLOCKS: usize = 4_032;

/// The archive the command line asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArchiveArguments {
    /// A pruned node without archive: what pruning leaves.
    NoArchive,
    /// Every block: the node does not prune (`--prune` absent or 0).
    Full,
    /// The units of `--archive-classes`, within `--archive-budget`.
    Partial(PartialArchivePlan),
    /// One class drawn from the node's secret seed, within `--archive-budget`.
    PartialFromSeed {
        /// The classes the chain is cut into.
        class_count: NonZeroU16,
        /// The blocks of a unit.
        unit_size: UnitSize,
        /// The bytes the kept units may take.
        budget_bytes: u64,
    },
}

/// The word that, after the class count, draws the class from the node's seed.
const SEED_CLASS_WORD: &str = "seed";
/// The class every class count has.
const FIRST_CLASS: u16 = 0;

/// The partial archive's budget by default: 50 GB, in the mebibytes the node counts its disk
/// options in, rounded down so as never to exceed it (47,683.7).
pub const DEFAULT_ARCHIVE_BUDGET_MEBIBYTES: u64 = 47_683;
/// Bytes in a mebibyte.
const MEBIBYTE_BYTES: u64 = 1024 * 1024;

/// The network options of the command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkArguments {
    /// The addresses to listen on; none: no listening.
    pub binds: Vec<SocketAddr>,
    /// How many of them `--bind` named
    pub explicit_bind_count: usize,
    /// The listening port, which the node's own address carries.
    pub listen_port: u16,
    /// How the node learns and gives its own address: `--externalip`, `--discover`,
    /// `--advertise-address`.
    pub local_addresses: LocalAddressPolicy,
    /// The connection slots.
    pub limits: ConnectionLimits,
    /// Whether `--max-connections` was lowered to the highest.
    pub max_connections_setting: MaxConnectionsSetting,
    pub transport: TransportPolicy,
    /// What the node calls itself to its peers, with the comments of `--uacomment`.
    pub user_agent: OwnUserAgent,
    /// How long a peer has to accept the connection that the node opens: `--timeout`.
    pub connect_timeout: Duration,
    /// What is held for one peer: `--maxsendbuffer`, `--maxreceivebuffer`.
    pub buffers: BufferBounds,
    /// How long a new peer has to say who it is: `--peertimeout`.
    pub handshake_timeout: Duration,
    /// How long a peer is not judged by its silence: as long, when that option is given.
    pub silence_grace: Duration,
    /// Whether the node calls and answers others from the start: `--networkactive`.
    pub activity: NetworkActivity,
    /// Whether every peer may give a filter: `--peerbloomfilters`.
    pub takes_filters: bool,
    /// Whether every message exchanged with a peer is kept on the disk: `--capturemessages`.
    pub capture: CaptureMode,
    /// Whether the node offers its peers to reconcile their payments: `--txreconciliation`.
    pub reconciliation: ReconciliationMode,
    /// The file of the networks of the Internet by which the peers are chosen, as written: `--asmap`.
    pub as_map: Option<String>,
    /// The most the node sends in a day, in bytes, 0 for no limit: `--maxuploadtarget`.
    pub upload_limit_bytes: u64,
    /// What the operator lets some peers do.
    pub permissions: PermissionLists,
    /// How the node leaves for its peers: `--proxy`, `--onion`, `--proxyrandomize`, `--onlynet`.
    pub outbound: OutboundPlan,
    /// How the peers of Tor reach the node: `--listenonion`, `--torcontrol`, `--torpassword`, the
    /// `--bind` and the `--externalip` of Tor.
    pub onion: OnionReach,
    /// The way to I2P: `--i2psam`, `--i2pacceptincoming`.
    pub i2p: Option<I2pSettings>,
}

/// Where the UTXO state lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UtxoStateForm {
    /// In memory, written whole to the state file at each checkpoint.
    Memory,
    /// On disk, the `utxo-store` crate's engine beside the state file.
    Disk,
}

impl UtxoStateForm {
    /// The form a chain's state takes by default: on disk, but for regtest, whose chains are short and
    /// made anew.
    #[must_use]
    pub const fn default_for(chain: ChainName) -> UtxoStateForm {
        match chain {
            ChainName::Mainnet
            | ChainName::Testnet3
            | ChainName::Testnet4
            | ChainName::Signet
            | ChainName::OwnSignet(_)
            | ChainName::Own(_) => UtxoStateForm::Disk,
            ChainName::Regtest | ChainName::TunedRegtest(_) => UtxoStateForm::Memory,
        }
    }
}

/// The bytes of blocks and undo data a pruned node keeps at most, beyond the last 288 blocks it
/// always keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PruneTarget {
    /// The most the storage never exceeds when only `pruneblockchain` prunes.
    bytes: u64,
}

/// The smallest prune target, 550 MiB.
pub const MINIMUM_PRUNE_TARGET_MEBIBYTES: u64 = 550;
/// `-prune=0`: no pruning.
const PRUNE_DISABLED_MEBIBYTES: u64 = 0;
/// `-prune=1`: manual pruning, by `pruneblockchain` only (same function).
pub const MANUAL_PRUNE_MEBIBYTES: u64 = 1;
/// Bytes in a mebibyte.
pub(crate) const BYTES_PER_MEBIBYTE: u64 = 1024 * 1024;

impl PruneTarget {
    /// A target of `mebibytes`, refused below the minimum.
    ///
    /// # Errors
    ///
    /// The minimum, when `mebibytes` is below it.
    pub const fn new(mebibytes: u64) -> Result<PruneTarget, u64> {
        if mebibytes < MINIMUM_PRUNE_TARGET_MEBIBYTES {
            return Err(MINIMUM_PRUNE_TARGET_MEBIBYTES);
        }
        Ok(PruneTarget::of_bytes(
            mebibytes.saturating_mul(BYTES_PER_MEBIBYTE),
        ))
    }

    /// A target of `bytes` exactly, below the smallest when a test needs it.
    #[must_use]
    pub const fn of_bytes(bytes: u64) -> PruneTarget {
        PruneTarget { bytes }
    }

    /// Manual pruning: no target, so that automatic pruning never starts.
    #[must_use]
    pub const fn manual() -> PruneTarget {
        PruneTarget::of_bytes(u64::MAX)
    }

    /// Whether only `pruneblockchain` prunes.
    #[must_use]
    pub const fn is_manual(self) -> bool {
        self.bytes == u64::MAX
    }

    /// The target in bytes: the largest there is when manual, so that the storage never exceeds it.
    #[must_use]
    pub const fn bytes(self) -> u64 {
        self.bytes
    }
}

/// How long the node follows the tip, and how often it writes its state meanwhile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FollowSettings {
    /// How long it follows.
    pub duration: Duration,
    /// Between two writes of the state.
    pub state_write_interval: Duration,
    /// Whether it stops as soon as the blocks of its disk are in its chain, whatever that time: `--stopafterblockimport`.
    pub stops_once_the_disk_is_read: bool,
}

/// Seconds in a minute.
const SECONDS_PER_MINUTE: u64 = 60;
/// Between the three fields of `--regtest-snapshot-anchor`.
const ANCHOR_SEPARATOR: char = ':';
/// Minutes between two writes of the state while following, by default: the middle of the 50 to 70.
const DEFAULT_STATE_WRITE_MINUTES: u64 = 60;

/// Reads the command line, program name left out.
///
/// # Errors
///
/// [`ArgumentError`] for the first word or value that does not read, or the first option missing.
pub fn parse_arguments(arguments: &[String]) -> Result<NodeArguments, ArgumentError> {
    let values = values_by_option(arguments)?;
    let mut read = arguments_of(&values)?;
    if optional_switch(&values, OptionName::StopAfterBlockImport)? == Some(true) {
        keep_to_the_disk(&mut read);
    }
    Ok(read)
}

fn arguments_of(values: &OptionValues<'_>) -> Result<NodeArguments, ArgumentError> {
    let chain = chain_given(values)?;
    let permissions = permissions_given(values)?;
    let listening = listen_settings_given(values, chain, &permissions)?;
    let is_service_asked = is_onion_service_asked(values, &listening)?;
    let outbound = outbound_plan_given(values, is_service_asked)?;
    let (peers, unread_peers) = peers_given(values, chain, &outbound)?;
    let target = sync_target(values)?;
    let state_file = PathBuf::from(required_value(values, OptionName::StateFile)?);
    let follow = follow_settings(values, target)?;
    let coin_writes = coin_writes_given(values)?;
    let utxo_state = utxo_state_form(values, chain, coin_writes)?;
    let snapshot = snapshot_path(values, chain, utxo_state)?;
    let utxo_state_choice = utxo_state_choice(values, snapshot.as_deref(), coin_writes);
    let regtest_snapshot_anchor = regtest_snapshot_anchor_given(values, chain, snapshot.as_ref())?;
    let swiftsync = swiftsync_given(values)?;
    let prune = prune_target(values)?;
    let reindex_chainstate = reindex_blocks_directory(values, target)?;
    let hidden_ways = hidden_ways_given(values, &outbound, &listening, &state_file)?;
    let mut network = network_arguments(values, listening, hidden_ways, &outbound)?;
    network.permissions = permissions;
    let archive = archive_arguments(values, chain, prune)?;
    let archive_network = archive_network_arguments(values, &archive)?;
    Ok(NodeArguments {
        chain,
        peers,
        mempool: MempoolArguments::default(),
        unread_peers,
        target,
        state_file,
        blocks_root: optional_value(values, OptionName::BlocksRoot).map(PathBuf::from),
        follow,
        utxo_state,
        utxo_state_choice,
        snapshot,
        regtest_snapshot_anchor,
        swiftsync,
        prune,
        dbcache: dbcache_given(values)?,
        coin_writes,
        last_blocks_check: last_blocks_check_given(values)?,
        is_check_asked: is_check_asked(values),
        coin_store: coin_store_given(values)?,
        self_checks: self_checks_given(values, chain),
        fixed_seeding: fixed_seeding_given(values)?,
        reindex_chainstate,
        made_again: made_again_at_start(values)?,
        network,
        block_file_size: block_file_size_given(values)?,
        assume_valid: assume_valid_given(values)?,
        minimum_chain_work: minimum_chain_work_given(values)?,
        block_encoding: block_encoding_given(values)?,
        block_masking: block_masking_given(values)?,
        archive,
        archive_network,
        threads: threads_given(values)?,
        max_tip_age: max_tip_age_given(values)?,
        time_set_by_hand: time_given(values, chain)?,
        deployment_times: deployment_times_given(values, chain)?,
    })
}

fn block_masking_given(values: &OptionValues<'_>) -> Result<BlockMasking, ArgumentError> {
    Ok(match optional_switch(values, OptionName::BlockMasking)? {
        Some(false) => BlockMasking::Plain,
        Some(true) | None => BlockMasking::Masked,
    })
}

/// `--stopafterblockimport`: the node puts the blocks of its disk in its chain, however little work that chain has, and stops. It calls nobody and nobody
/// calls it: it would wait for the blocks of a peer.
fn keep_to_the_disk(arguments: &mut NodeArguments) {
    arguments.peers = arguments.peers.with_the_files_alone();
    arguments.network.binds.clear();
    arguments.network.onion = OnionReach::default();
    arguments.network.i2p = None;
    arguments.minimum_chain_work = Some(ChainWork::ZERO);
    arguments.follow = Some(FollowSettings {
        duration: Duration::MAX,
        state_write_interval: Duration::from_secs(DEFAULT_STATE_WRITE_MINUTES * SECONDS_PER_MINUTE),
        stops_once_the_disk_is_read: true,
    });
}

/// Whether the form of the state is the operator's choice: a snapshot asks for the disk, and so does a node that stops itself while it writes there.
fn utxo_state_choice(
    values: &OptionValues<'_>,
    snapshot: Option<&Path>,
    coin_writes: CoinWrites,
) -> FormChoice {
    let is_form_given = optional_value(values, OptionName::UtxoState).is_some();
    if is_form_given || snapshot.is_some() || coin_writes.has_crashes() {
        FormChoice::Asked
    } else {
        FormChoice::Default
    }
}

fn block_file_size_given(values: &OptionValues<'_>) -> Result<BlockFileSize, ArgumentError> {
    Ok(match optional_switch(values, OptionName::FastPrune)? {
        Some(true) => BlockFileSize::FastPrune,
        Some(false) | None => BlockFileSize::Standard,
    })
}

fn threads_given(values: &OptionValues<'_>) -> Result<ThreadChoice, ArgumentError> {
    let Some(text) = optional_value(values, OptionName::Threads) else {
        return Ok(ThreadChoice::default());
    };
    let number: i32 = text
        .parse()
        .map_err(|parse_error| invalid_value(OptionName::Threads, text, &parse_error))?;
    Ok(ThreadChoice::of_option(number))
}

fn max_tip_age_given(values: &OptionValues<'_>) -> Result<Duration, ArgumentError> {
    let Some(text) = optional_value(values, OptionName::MaxTipAge) else {
        return Ok(MAX_TIP_AGE);
    };
    let seconds: i64 = text
        .parse()
        .map_err(|parse_error| invalid_value(OptionName::MaxTipAge, text, &parse_error))?;
    Ok(Duration::from_secs(u64::try_from(seconds).unwrap_or(0)))
}

/// `--mocktime`; 0 leaves the clock of the system.
fn time_given(values: &OptionValues<'_>, chain: ChainName) -> Result<Option<u32>, ArgumentError> {
    let Some(text) = optional_value(values, OptionName::MockTime) else {
        return Ok(None);
    };
    if !chain.is_regtest() {
        return Err(invalid_value(OptionName::MockTime, text, &"regtest only"));
    }
    let seconds: u32 = text
        .parse()
        .map_err(|parse_error| invalid_value(OptionName::MockTime, text, &parse_error))?;
    Ok((seconds != crate::clock::FOLLOWS_THE_SYSTEM).then_some(seconds))
}

fn assume_valid_given(values: &OptionValues<'_>) -> Result<AssumeValid, ArgumentError> {
    match optional_value(values, OptionName::AssumeValid) {
        Some("0") => Ok(AssumeValid::Disabled),
        None | Some("1") => Ok(AssumeValid::ChainDefault),
        Some(hash_text) => {
            let block_hash = block_hash_of_operator(hash_text).ok_or_else(|| {
                refused(&format!(
                    "Invalid assumevalid block hash specified ({hash_text}), must be up to {BLOCK_HASH_HEX_DIGITS} hex digits (or 0 to disable)"
                ))
            })?;
            // No block has the hash of zeros, however it is written: none is named.
            if *block_hash.as_hash() == Hash256::ZERO {
                return Ok(AssumeValid::Disabled);
            }
            Ok(AssumeValid::Block(block_hash))
        }
    }
}

/// The hash that an operator writes in hexadecimal, `0x` before it or not: the zeros it starts with may be left out, and
/// nothing at all is the hash of zeros.
fn block_hash_of_operator(text: &str) -> Option<BlockHash> {
    let digits = text.strip_prefix("0x").unwrap_or(text);
    let is_hex = digits.bytes().all(|digit| digit.is_ascii_hexdigit());
    if !is_hex || digits.len() > BLOCK_HASH_HEX_DIGITS {
        return None;
    }
    format!("{digits:0>BLOCK_HASH_HEX_DIGITS$}").parse().ok()
}

fn deployment_times_given(
    values: &OptionValues<'_>,
    chain: ChainName,
) -> Result<Option<DeploymentTimes>, ArgumentError> {
    let given = all_values(values, OptionName::DeploymentTimes);
    if chain == ChainName::Mainnet && !given.is_empty() {
        return Err(refused(&"The -vbparams option may not be used on mainnet."));
    }
    read_deployment_times(given).map_err(|refusal| refused(&refusal))
}

/// The chain of `--chain`: for a signet, the one that its challenge and its seeds name. A chain of
/// one's own is that of `--chainfile`.
fn chain_given(values: &OptionValues<'_>) -> Result<ChainName, ArgumentError> {
    if let Some(path) = optional_value(values, OptionName::ChainFile) {
        let own_chain = OwnChain::read(Path::new(path))
            .map_err(|refusal| invalid_value(OptionName::ChainFile, path, &refusal))?;
        return Ok(own_chain.chain());
    }
    let chain_text = required_value(values, OptionName::Chain)?;
    let named_chain = chain_text
        .parse::<ChainName>()
        .map_err(|unknown| invalid_value(OptionName::Chain, chain_text, &unknown))?;
    let heights = all_values(values, OptionName::TestActivationHeight);
    let test_options = all_values(values, OptionName::Test);
    if named_chain == ChainName::Regtest {
        let bip94 = if test_options.contains(&BIP94_TEST_OPTION) {
            Bip94::Enforced
        } else {
            Bip94::NotEnforced
        };
        return regtest_with(heights, bip94).map_err(|refusal| refused(&refusal));
    }
    if !test_options.is_empty() {
        return Err(refused(&"-test=<option> can only be used with regtest"));
    }
    if !heights.is_empty() {
        let network = if named_chain == ChainName::Mainnet {
            "mainnet"
        } else {
            named_chain.text()
        };
        let sentence = format!("The -testactivationheight option may not be used on {network}.");
        return Err(refused(&sentence));
    }
    if named_chain != ChainName::Signet {
        return Ok(named_chain);
    }
    let challenges = all_values(values, OptionName::SignetChallenge);
    let seeds = all_values(values, OptionName::SignetSeedNode);
    let options = SignetOptions::read(challenges, seeds).map_err(|refusal| refused(&refusal))?;
    Ok(options.chain())
}

/// The keeper's peers and rhythm: only with a partial archive.
fn archive_network_arguments(
    values: &OptionValues<'_>,
    archive: &ArchiveArguments,
) -> Result<ArchiveNetworkArguments, ArgumentError> {
    let peers = archive_addresses(values, OptionName::ArchivePeer, archive)?;
    let sources = archive_addresses(values, OptionName::ArchiveSource, archive)?;
    let round_seconds = match optional_value(values, OptionName::ArchiveRoundSeconds) {
        Some(text) => text.parse::<u64>().map_err(|parse_error| {
            invalid_value(OptionName::ArchiveRoundSeconds, text, &parse_error)
        })?,
        None => DEFAULT_ARCHIVE_ROUND_SECONDS,
    };
    let blocks_per_round = match optional_value(values, OptionName::ArchiveRoundBlocks) {
        Some(text) => text.parse::<usize>().map_err(|parse_error| {
            invalid_value(OptionName::ArchiveRoundBlocks, text, &parse_error)
        })?,
        None => DEFAULT_ARCHIVE_ROUND_BLOCKS,
    };
    Ok(ArchiveNetworkArguments {
        peers,
        sources,
        round_interval: Duration::from_secs(round_seconds),
        blocks_per_round,
    })
}

/// The addresses given to `option`, which needs a partial archive.
fn archive_addresses(
    values: &OptionValues<'_>,
    option: OptionName,
    archive: &ArchiveArguments,
) -> Result<Vec<SocketAddr>, ArgumentError> {
    let mut addresses = Vec::new();
    for text in all_values(values, option) {
        let is_partial = match archive {
            ArchiveArguments::Partial(_) | ArchiveArguments::PartialFromSeed { .. } => true,
            ArchiveArguments::NoArchive | ArchiveArguments::Full => false,
        };
        if !is_partial {
            return Err(invalid_value(option, text, &"needs --archive-classes"));
        }
        let address = text
            .parse::<SocketAddr>()
            .map_err(|parse_error| invalid_value(option, text, &parse_error))?;
        addresses.push(address);
    }
    Ok(addresses)
}

/// `SwiftSync`'s configuration: the hintsfile, at least one BIP-455 server, and the own-records
/// window (0 unless given).
fn swiftsync_given(values: &OptionValues<'_>) -> Result<Option<SwiftSyncConfig>, ArgumentError> {
    let server_texts = values
        .get(OptionName::SwiftSyncServer.position())
        .map_or(&[][..], Vec::as_slice);
    let window_text = optional_value(values, OptionName::SwiftSyncOwnRecords);
    let Some(hints_text) = optional_value(values, OptionName::SwiftSyncHints) else {
        if let Some(server_text) = server_texts.first() {
            let reason = "needs --swiftsync-hints";
            return Err(invalid_value(
                OptionName::SwiftSyncServer,
                server_text,
                &reason,
            ));
        }
        if let Some(window_text) = window_text {
            let reason = "needs --swiftsync-hints";
            return Err(invalid_value(
                OptionName::SwiftSyncOwnRecords,
                window_text,
                &reason,
            ));
        }
        return Ok(None);
    };
    let mut servers = Vec::with_capacity(server_texts.len());
    for server_text in server_texts {
        let address = server_text.parse::<SocketAddr>().map_err(|parse_error| {
            invalid_value(OptionName::SwiftSyncServer, server_text, &parse_error)
        })?;
        servers.push(address);
    }
    if servers.is_empty() {
        let reason = "needs at least one --swiftsync-server";
        return Err(invalid_value(
            OptionName::SwiftSyncHints,
            hints_text,
            &reason,
        ));
    }
    let own_records_window = match window_text {
        Some(text) => text.parse::<u32>().map_err(|parse_error| {
            invalid_value(OptionName::SwiftSyncOwnRecords, text, &parse_error)
        })?,
        None => 0,
    };
    Ok(Some(SwiftSyncConfig {
        hints_file: PathBuf::from(hints_text),
        servers,
        own_records_window,
    }))
}

/// The archive asked for: a partial one with `--archive-classes`, which needs pruning; otherwise a
/// full one when the node does not prune, none when it does.
fn archive_arguments(
    values: &OptionValues<'_>,
    chain: ChainName,
    prune: Option<PruneTarget>,
) -> Result<ArchiveArguments, ArgumentError> {
    let budget_text = optional_value(values, OptionName::ArchiveBudget);
    let unit_text = optional_value(values, OptionName::ArchiveUnitBlocks);
    let Some(classes_text) = optional_value(values, OptionName::ArchiveClasses) else {
        if let Some(text) = budget_text {
            return Err(invalid_value(
                OptionName::ArchiveBudget,
                text,
                &"needs --archive-classes",
            ));
        }
        if let Some(text) = unit_text {
            return Err(invalid_value(
                OptionName::ArchiveUnitBlocks,
                text,
                &"needs --archive-classes",
            ));
        }
        return Ok(match prune {
            None => ArchiveArguments::Full,
            Some(_) => ArchiveArguments::NoArchive,
        });
    };
    if prune.is_none() {
        let reason = "needs --prune: without pruning, every block is kept already";
        return Err(invalid_value(
            OptionName::ArchiveClasses,
            classes_text,
            &reason,
        ));
    }
    let budget_bytes = archive_budget_bytes(budget_text)?;
    let unit_size = archive_unit_size(unit_text, chain)?;
    if let Some((count_text, SEED_CLASS_WORD)) = classes_text.split_once(':') {
        let class_count = count_text.parse::<NonZeroU16>().map_err(|parse_error| {
            invalid_value(OptionName::ArchiveClasses, classes_text, &parse_error)
        })?;
        // The seed draws the class later: any one tells whether there may be so many.
        ArchiveClasses::new(class_count, BTreeSet::from([FIRST_CLASS]))
            .map_err(|refusal| invalid_value(OptionName::ArchiveClasses, classes_text, &refusal))?;
        return Ok(ArchiveArguments::PartialFromSeed {
            class_count,
            unit_size,
            budget_bytes,
        });
    }
    let classes = ArchiveClasses::parse(classes_text)
        .map_err(|refusal| invalid_value(OptionName::ArchiveClasses, classes_text, &refusal))?;
    Ok(ArchiveArguments::Partial(PartialArchivePlan {
        classes,
        unit_size,
        budget_bytes,
    }))
}

/// `--archive-budget` in bytes, or the default.
fn archive_budget_bytes(budget_text: Option<&str>) -> Result<u64, ArgumentError> {
    let Some(text) = budget_text else {
        return Ok(DEFAULT_ARCHIVE_BUDGET_MEBIBYTES.saturating_mul(MEBIBYTE_BYTES));
    };
    let mebibytes = text
        .parse::<u64>()
        .map_err(|parse_error| invalid_value(OptionName::ArchiveBudget, text, &parse_error))?;
    mebibytes
        .checked_mul(MEBIBYTE_BYTES)
        .ok_or_else(|| invalid_value(OptionName::ArchiveBudget, text, &"too large"))
}

/// `--archive-unit-blocks`, on regtest only, or the standard unit.
fn archive_unit_size(unit_text: Option<&str>, chain: ChainName) -> Result<UnitSize, ArgumentError> {
    let Some(text) = unit_text else {
        return Ok(UnitSize::STANDARD);
    };
    if !chain.is_regtest() {
        return Err(invalid_value(
            OptionName::ArchiveUnitBlocks,
            text,
            &"regtest only",
        ));
    }
    let blocks = text
        .parse::<NonZeroU32>()
        .map_err(|parse_error| invalid_value(OptionName::ArchiveUnitBlocks, text, &parse_error))?;
    Ok(UnitSize::of_blocks(blocks))
}

/// The records' encoding of a new storage directory: compact unless `raw` is given.
fn block_encoding_given(values: &OptionValues<'_>) -> Result<BlockEncoding, ArgumentError> {
    let Some(encoding_text) = optional_value(values, OptionName::BlockEncoding) else {
        return Ok(BlockEncoding::Compact);
    };
    match encoding_text {
        "compact" => Ok(BlockEncoding::Compact),
        "raw" => Ok(BlockEncoding::Raw),
        _ => Err(invalid_value(
            OptionName::BlockEncoding,
            encoding_text,
            &"is `compact` or `raw`",
        )),
    }
}

/// The blocks directory of `--reindex-chainstate`, which needs a named tip: `-reindex-chainstate`
/// replays the chain its index knows, the node the chain to the tip it is given.
fn reindex_blocks_directory(
    values: &OptionValues<'_>,
    target: SyncTarget,
) -> Result<Option<PathBuf>, ArgumentError> {
    let given = optional_value(values, OptionName::ReindexChainstate);
    let Some(directory_text) = given.filter(|text| !is_a_switch_value(text)) else {
        return Ok(None);
    };
    if target == SyncTarget::BestChain {
        let reason = "needs --tip-height and --tip-hash";
        return Err(invalid_value(
            OptionName::ReindexChainstate,
            directory_text,
            &reason,
        ));
    }
    if optional_value(values, OptionName::Snapshot).is_some() {
        let reason = "rebuilds from the genesis block: no --snapshot";
        return Err(invalid_value(
            OptionName::ReindexChainstate,
            directory_text,
            &reason,
        ));
    }
    Ok(Some(PathBuf::from(directory_text)))
}

/// `--capturemessages`.
fn capture_mode_given(values: &OptionValues<'_>) -> Result<CaptureMode, ArgumentError> {
    let is_asked = optional_switch(values, OptionName::CaptureMessages)?;
    Ok(match is_asked {
        Some(true) => CaptureMode::OnTheDisk,
        Some(false) | None => CaptureMode::Off,
    })
}

/// `--txreconciliation`.
fn reconciliation_mode_given(
    values: &OptionValues<'_>,
) -> Result<ReconciliationMode, ArgumentError> {
    let is_asked = optional_switch(values, OptionName::TxReconciliation)?;
    Ok(match is_asked {
        Some(true) => ReconciliationMode::Offered,
        Some(false) | None => ReconciliationMode::Off,
    })
}

/// What `-reindex-chainstate` is given alone, or to say no: anything else is a directory.
fn is_a_switch_value(text: &str) -> bool {
    matches!(text, "" | "0" | "1")
}

/// `--reindex` and `--reindex-chainstate` alone.
fn made_again_at_start(values: &OptionValues<'_>) -> Result<MadeAgainAtStart, ArgumentError> {
    let block_files = match optional_switch(values, OptionName::Reindex)? {
        Some(true) => BlockFilesAtStart::ReadAgain,
        Some(false) | None => BlockFilesAtStart::AsIndexed,
    };
    Ok(MadeAgainAtStart {
        block_files,
        coins: coins_at_start(values),
    })
}

/// `--reindex-chainstate` alone: the coins are made again from the blocks of the node itself.
fn coins_at_start(values: &OptionValues<'_>) -> CoinsAtStart {
    match optional_value(values, OptionName::ReindexChainstate) {
        Some("" | "1") => CoinsAtStart::MadeAgain,
        _ => CoinsAtStart::AsLeft,
    }
}

/// `-dbcache`, in mebibytes ([`DbCache::from_mebibytes`]); a value that is not a whole number is
/// refused.
fn dbcache_given(values: &OptionValues<'_>) -> Result<Option<DbCache>, ArgumentError> {
    let mebibytes = whole_number_given(values, OptionName::DbCache)?;
    Ok(mebibytes.map(DbCache::from_mebibytes))
}

/// Whether the line says which of the last blocks are verified at start, or how.
fn is_check_asked(values: &OptionValues<'_>) -> bool {
    let options = [OptionName::CheckBlocks, OptionName::CheckLevel];
    options
        .iter()
        .any(|option| optional_value(values, *option).is_some())
}

/// `-prevoutfetchthreads` and `-forcecompactdb`.
fn coin_store_given(values: &OptionValues<'_>) -> Result<CoinStoreOptions, ArgumentError> {
    let readers = match whole_number_given(values, OptionName::PrevoutFetchThreads)? {
        None => CoinReaders::default(),
        Some(threads) => {
            let count = usize::try_from(threads).map_err(|_below_none| {
                refused(&format_args!(
                    "-prevoutfetchthreads must be non-negative (got {threads}). Use 0 to disable parallel input fetching."
                ))
            })?;
            CoinReaders::of_option(count)
        }
    };
    let files_at_start = match optional_switch(values, OptionName::ForceCompactDb)? {
        Some(true) => FilesAtStart::PutTogether,
        Some(false) | None => FilesAtStart::AsLeft,
    };
    Ok(CoinStoreOptions {
        readers,
        files_at_start,
    })
}

/// `-fixedseeds`, on unless it is turned off.
fn fixed_seeding_given(values: &OptionValues<'_>) -> Result<FixedSeeding, ArgumentError> {
    match optional_switch(values, OptionName::FixedSeeds)? {
        Some(false) => Ok(FixedSeeding::Off),
        Some(true) | None => Ok(FixedSeeding::WhenNobodyElseGives),
    }
}

/// `-checkblockindex`, once at each change when it is given alone, and `-checkaddrman`; what does not read as a number is 0, as other nodes
/// read it.
fn self_checks_given(values: &OptionValues<'_>, chain: ChainName) -> SelfChecks {
    let pace_of = |text: &str| CheckPace::once_in(text.trim().parse().unwrap_or(0));
    let block_index = match optional_value(values, OptionName::CheckBlockIndex) {
        None => CheckPace::usual_on(chain),
        Some("") => CheckPace::AT_EACH_CHANGE,
        Some(text) => pace_of(text),
    };
    SelfChecks {
        block_index,
        address_book: optional_value(values, OptionName::CheckAddrMan)
            .map_or(CheckPace::NEVER, pace_of),
    }
}

/// `-checkblocks` and `-checklevel`, read: whole numbers, a count of 0 or less for every block, a
/// level held between 0 and 4.
fn last_blocks_check_given(values: &OptionValues<'_>) -> Result<LastBlocksCheck, ArgumentError> {
    let mut check = LastBlocksCheck::default();
    if let Some(count) = whole_number_given(values, OptionName::CheckBlocks)? {
        check.block_count = u32::try_from(count.max(0)).unwrap_or(u32::MAX);
    }
    if let Some(level) = whole_number_given(values, OptionName::CheckLevel)? {
        check.level = CheckLevel::of_number(level);
    }
    Ok(check)
}

/// Why the node does not stop itself in writes that it never makes.
const CRASHES_WITHOUT_WRITES: &str = "-dbcrashratio stops the node while it writes its coins to the disk: it cannot be used with -utxo-state=memory";

fn coin_writes_given(values: &OptionValues<'_>) -> Result<CoinWrites, ArgumentError> {
    Ok(CoinWrites::of_options(
        whole_number_given(values, OptionName::DbBatchSize)?,
        whole_number_given(values, OptionName::DbCrashRatio)?,
    ))
}

/// The whole number given to `option`, negative or not.
fn whole_number_given(
    values: &OptionValues<'_>,
    option: OptionName,
) -> Result<Option<i64>, ArgumentError> {
    let Some(text) = optional_value(values, option) else {
        return Ok(None);
    };
    text.parse::<i64>()
        .map(Some)
        .map_err(|parse_error| invalid_value(option, text, &parse_error))
}

/// The form of the state: the one given, or the chain's default.
fn utxo_state_form(
    values: &OptionValues<'_>,
    chain: ChainName,
    coin_writes: CoinWrites,
) -> Result<UtxoStateForm, ArgumentError> {
    let Some(form_text) = optional_value(values, OptionName::UtxoState) else {
        let is_snapshot_given = optional_value(values, OptionName::Snapshot).is_some();
        // Both are of the state on the disk alone: whoever asks for one asks for that state.
        if coin_writes.has_crashes() || is_snapshot_given {
            return Ok(UtxoStateForm::Disk);
        }
        return Ok(UtxoStateForm::default_for(chain));
    };
    match form_text {
        "memory" if coin_writes.has_crashes() => Err(refused(&CRASHES_WITHOUT_WRITES)),
        "memory" => Ok(UtxoStateForm::Memory),
        "disk" => Ok(UtxoStateForm::Disk),
        _ => Err(invalid_value(
            OptionName::UtxoState,
            form_text,
            &"is `memory` or `disk`",
        )),
    }
}

/// The snapshot to start from: on a chain the node pins snapshots of, into the state on disk only.
fn snapshot_path(
    values: &OptionValues<'_>,
    chain: ChainName,
    utxo_state: UtxoStateForm,
) -> Result<Option<PathBuf>, ArgumentError> {
    let Some(snapshot_text) = optional_value(values, OptionName::Snapshot) else {
        return Ok(None);
    };
    let has_pinned_snapshots = snapshot_network_of(chain).is_some();
    if !has_pinned_snapshots || utxo_state != UtxoStateForm::Disk {
        let reason = "snapshots are known for `main`, `testnet4` and `regtest`, loaded into the state on disk (--utxo-state=disk)";
        return Err(invalid_value(OptionName::Snapshot, snapshot_text, &reason));
    }
    Ok(Some(PathBuf::from(snapshot_text)))
}

/// The regtest test anchor, `<height>:<base block hash>:<hash_serialized_3>`, both hashes: regtest
/// only, with a snapshot only.
fn regtest_snapshot_anchor_given(
    values: &OptionValues<'_>,
    chain: ChainName,
    snapshot: Option<&PathBuf>,
) -> Result<Option<SnapshotAnchor>, ArgumentError> {
    let Some(anchor_text) = optional_value(values, OptionName::RegtestSnapshotAnchor) else {
        return Ok(None);
    };
    let refused =
        |reason: &str| invalid_value(OptionName::RegtestSnapshotAnchor, anchor_text, &reason);
    if !chain.is_regtest() {
        return Err(refused("a test parameter of regtest only"));
    }
    if snapshot.is_none() {
        return Err(refused("needs --snapshot"));
    }
    let anchor_format = "is <height>:<base block hash>:<hash_serialized_3>";
    let mut parts = anchor_text.split(ANCHOR_SEPARATOR);
    let (Some(height_text), Some(base_text), Some(hash_text), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(refused(anchor_format));
    };
    let base_height = height_text
        .parse::<u32>()
        .map_err(|_| refused(anchor_format))?;
    let base_block_hash = base_text
        .parse::<BlockHash>()
        .map_err(|_| refused(anchor_format))?;
    let hash_serialized =
        UtxoSetHash::from_display_hex(hash_text).map_err(|_| refused(anchor_format))?;
    Ok(Some(SnapshotAnchor::from_trusted_values(
        Network::Regtest,
        base_height,
        base_block_hash,
        hash_serialized,
    )))
}

/// The prune target, in mebibytes: none at 0, manual at 1, otherwise at least the minimum.
fn prune_target(values: &OptionValues<'_>) -> Result<Option<PruneTarget>, ArgumentError> {
    let Some(prune_text) = optional_value(values, OptionName::Prune) else {
        return Ok(None);
    };
    let mebibytes = prune_text
        .parse::<u64>()
        .map_err(|parse_error| invalid_value(OptionName::Prune, prune_text, &parse_error))?;
    match mebibytes {
        PRUNE_DISABLED_MEBIBYTES => return Ok(None),
        MANUAL_PRUNE_MEBIBYTES => return Ok(Some(PruneTarget::manual())),
        _ => {}
    }
    let target = PruneTarget::new(mebibytes).map_err(|minimum| {
        let reason = format!("at least {minimum} MiB");
        invalid_value(OptionName::Prune, prune_text, &reason)
    })?;
    Ok(Some(target))
}

/// `--max-connections`, or the default.
fn max_connections_given(values: &OptionValues<'_>) -> Result<u32, ArgumentError> {
    match optional_value(values, OptionName::MaxConnections) {
        Some(text) => {
            let number: i64 = text.parse().map_err(|parse_error| {
                invalid_value(OptionName::MaxConnections, text, &parse_error)
            })?;
            u32::try_from(number)
                .map_err(|_negative| refused(&"-maxconnections must be greater or equal than zero"))
        }
        None => Ok(DEFAULT_MAX_CONNECTIONS),
    }
}

/// `limits` with the peers that `--outbound-peers` asks for: those the node picks, of which it picks none when `--peer` names
/// them.
fn with_the_outbound_peers_given(
    limits: ConnectionLimits,
    values: &OptionValues<'_>,
) -> Result<ConnectionLimits, ArgumentError> {
    let Some(text) = optional_value(values, OptionName::OutboundPeers) else {
        return Ok(limits);
    };
    if !all_values(values, OptionName::Peer).is_empty() {
        return Err(refused(&"Cannot set -connect together with -outboundpeers"));
    }
    let wanted = text
        .parse::<u32>()
        .map_err(|parse_error| invalid_value(OptionName::OutboundPeers, text, &parse_error))?;
    if !(MAX_OUTBOUND_FULL_RELAY_CONNECTIONS..=MOST_OUTBOUND_PEERS_ASKED).contains(&wanted) {
        let reason = format!(
            "it goes from {MAX_OUTBOUND_FULL_RELAY_CONNECTIONS} to {MOST_OUTBOUND_PEERS_ASKED}"
        );
        return Err(invalid_value(OptionName::OutboundPeers, text, &reason));
    }
    Ok(limits.with_outbound_full_relay(wanted))
}

/// The listening options, read by [`crate::listen_options`].
fn listen_settings_given(
    values: &OptionValues<'_>,
    chain: ChainName,
    permissions: &PermissionLists,
) -> Result<ListenSettings, ArgumentError> {
    // An address whose callers have permissions is one to listen on.
    let allowed_binds = permissions.binds.iter();
    let allowed_binds: Vec<String> = allowed_binds
        .map(|allowed| allowed.address.to_string())
        .collect();
    let mut binds = all_values(values, OptionName::Bind).to_vec();
    binds.extend(allowed_binds.iter().map(String::as_str));
    let texts = ListenOptionTexts {
        listen: optional_value(values, OptionName::Listen),
        binds: &binds,
        port: optional_value(values, OptionName::Port),
        external_ips: all_values(values, OptionName::ExternalIp),
        discover: optional_value(values, OptionName::Discover),
        advertise_address: optional_value(values, OptionName::AdvertiseAddress),
        port_mapping: optional_value(values, OptionName::NatPmp),
        operator_peer_count: all_values(values, OptionName::Peer).len(),
        max_connections: max_connections_given(values)?,
        is_behind_a_proxy: is_behind_a_proxy(values),
    };
    let listening = read_listen_options(&texts, chain.default_port()).map_err(|refusal| {
        if refusal.is_a_port_out_of_range() {
            let value = &refusal.value;
            return refused(&format_args!("Invalid port specified in -port: '{value}'"));
        }
        invalid_value(option_of(refusal.option), &refusal.value, &refusal.reason)
    })?;
    match listening.address_bound_twice() {
        Some(address) => Err(refused(&format_args!(
            "Duplicate binding configuration for address {address}. Please check your -bind, -bind=...=onion and -whitebind settings."
        ))),
        None => Ok(listening),
    }
}

/// What some peers may do that the others may not: `--whitelist`, `--whitebind`, `--whitelistrelay`,
/// `--whitelistforcerelay`.
fn permissions_given(values: &OptionValues<'_>) -> Result<PermissionLists, ArgumentError> {
    let binds = values_not_taken_back(values, OptionName::WhiteBind);
    if !binds.is_empty() && optional_switch(values, OptionName::Listen)? == Some(false) {
        return Err(refused(
            &"Cannot set -bind or -whitebind together with -listen=0",
        ));
    }
    let usual = UsualRelaying::default();
    let is_relaying = optional_switch(values, OptionName::WhitelistRelay)?;
    let is_relaying_again = optional_switch(values, OptionName::WhitelistForceRelay)?;
    let relaying = UsualRelaying {
        is_relaying: is_relaying.unwrap_or(usual.is_relaying),
        is_relaying_again: is_relaying_again.unwrap_or(usual.is_relaying_again),
    };
    let mut lists = PermissionLists::default();
    for value in values_not_taken_back(values, OptionName::Whitelist) {
        lists
            .nets
            .push(AllowedNet::parse(value, relaying).map_err(|error| refused(&error))?);
    }
    for value in binds {
        lists
            .binds
            .push(AllowedBind::parse(value, relaying).map_err(|error| refused(&error))?);
    }
    Ok(lists)
}

/// The network options (module documentation): the slots and the transport are read here.
fn network_arguments(
    values: &OptionValues<'_>,
    listening: ListenSettings,
    hidden_ways: HiddenWays,
    outbound: &OutboundPlan,
) -> Result<NetworkArguments, ArgumentError> {
    let max_connections = max_connections_given(values)?;
    let (limits, max_connections_setting) = ConnectionLimits::from_max_connections(max_connections);
    let limits = with_the_outbound_peers_given(limits, values)?;
    let limits = match optional_value(values, OptionName::InboundRelayPercent) {
        Some(text) => limits.with_inbound_relay_percent(percent_given(text)?),
        None => limits,
    };
    let transport = match optional_switch(values, OptionName::V2Transport)? {
        Some(false) => TransportPolicy::V1Only,
        Some(true) | None => TransportPolicy::V2Preferred,
    };
    let activity = match optional_switch(values, OptionName::NetworkActive)? {
        Some(false) => NetworkActivity::Off,
        Some(true) | None => NetworkActivity::Active,
    };
    let handshake_timeout = handshake_timeout_given(values)?;
    let mut outbound = *outbound;
    if optional_switch(values, OptionName::Dns)? == Some(false) {
        outbound.dialer.refuse_system_lookups();
    }
    Ok(NetworkArguments {
        activity,
        takes_filters: optional_switch(values, OptionName::PeerBloomFilters)?.unwrap_or(false),
        capture: capture_mode_given(values)?,
        reconciliation: reconciliation_mode_given(values)?,
        as_map: optional_value(values, OptionName::AsMap)
            .filter(|text| *text != "0")
            .map(str::to_owned),
        upload_limit_bytes: upload_limit_given(values)?,
        user_agent: user_agent_with_comments(values)?,
        connect_timeout: connect_timeout_given(values)?,
        buffers: buffers_given(values)?,
        handshake_timeout: handshake_timeout.unwrap_or(HANDSHAKE_TIMEOUT),
        silence_grace: handshake_timeout.unwrap_or_default(),
        permissions: PermissionLists::default(),
        binds: listening.binds,
        explicit_bind_count: listening.explicit_bind_count,
        listen_port: listening.listen_port,
        local_addresses: listening.local_addresses,
        limits,
        max_connections_setting,
        transport,
        outbound,
        onion: OnionReach {
            listening: listening.onion,
            service: hidden_ways.onion_service,
        },
        i2p: hidden_ways.i2p,
    })
}

/// How the peers of the networks that hide where one is reach the node.
struct HiddenWays {
    onion_service: Option<OnionServiceSettings>,
    i2p: Option<I2pSettings>,
}

fn hidden_ways_given(
    values: &OptionValues<'_>,
    outbound: &OutboundPlan,
    listening: &ListenSettings,
    state_file: &Path,
) -> Result<HiddenWays, ArgumentError> {
    let onion_service = is_onion_service_asked(values, listening)?
        .then(|| onion_service_given(values, state_file))
        .transpose()?;
    Ok(HiddenWays {
        onion_service,
        i2p: i2p_settings_given(values, outbound, listening, state_file)?,
    })
}

/// The way to I2P by the bridge that `outbound` has: others may call the node there when it listens, unless `--i2pacceptincoming` says otherwise.
fn i2p_settings_given(
    values: &OptionValues<'_>,
    outbound: &OutboundPlan,
    listening: &ListenSettings,
    state_file: &Path,
) -> Result<Option<I2pSettings>, ArgumentError> {
    let is_listening = listening.onion.target.is_some();
    let is_callable = optional_switch(values, OptionName::I2pAcceptIncoming)?;
    let Some(bridge) = outbound.dialer.proxy_of(PeerNetwork::I2p) else {
        return Ok(None);
    };
    let reach = if is_callable.unwrap_or(is_listening) {
        I2pReach::Callable {
            key_file: state_file.with_file_name(I2P_KEY_FILE_NAME),
        }
    } else {
        I2pReach::CallsAlone
    };
    Ok(Some(I2pSettings {
        bridge: bridge.address,
        reach,
    }))
}

/// `--inboundrelaypercent`: below 0 it is 0, above 100 it is 100.
fn percent_given(text: &str) -> Result<u32, ArgumentError> {
    let percent: i64 = text.parse().map_err(|parse_error| {
        invalid_value(OptionName::InboundRelayPercent, text, &parse_error)
    })?;
    Ok(u32::try_from(percent.max(0)).unwrap_or(u32::MAX))
}

/// `--timeout`, in milliseconds: none at all, or less, is the default.
fn connect_timeout_given(values: &OptionValues<'_>) -> Result<Duration, ArgumentError> {
    let given = whole_number_given(values, OptionName::ConnectTimeout)?;
    let given_ms = given.and_then(|number| u64::try_from(number).ok());
    let some_time_ms = given_ms.filter(|time_ms| *time_ms > 0);
    Ok(some_time_ms.map_or(CONNECT_TIMEOUT, Duration::from_millis))
}

fn buffers_given(values: &OptionValues<'_>) -> Result<BufferBounds, ArgumentError> {
    let usual = BufferBounds::default();
    let send_kilobytes = whole_number_given(values, OptionName::MaxSendBuffer)?;
    let receive_kilobytes = whole_number_given(values, OptionName::MaxReceiveBuffer)?;
    Ok(BufferBounds {
        send_bytes: send_kilobytes.map_or(usual.send_bytes, buffer_bytes_of),
        receive_bytes: receive_kilobytes.map_or(usual.receive_bytes, buffer_bytes_of),
    })
}

fn handshake_timeout_given(values: &OptionValues<'_>) -> Result<Option<Duration>, ArgumentError> {
    let Some(text) = optional_value(values, OptionName::PeerTimeout) else {
        return Ok(None);
    };
    let seconds: i64 = text
        .parse()
        .map_err(|parse_error| invalid_value(OptionName::PeerTimeout, text, &parse_error))?;
    let seconds = u64::try_from(seconds).ok().filter(|seconds| *seconds > 0);
    let seconds = seconds.ok_or_else(|| refused(&"peertimeout must be a positive integer."))?;
    Ok(Some(Duration::from_secs(seconds)))
}

fn user_agent_with_comments(values: &OptionValues<'_>) -> Result<OwnUserAgent, ArgumentError> {
    let comments = values_not_taken_back(values, OptionName::UserAgentComment);
    OwnUserAgent::with_comments(comments).map_err(|refusal| refused(&refusal))
}

fn upload_limit_given(values: &OptionValues<'_>) -> Result<u64, ArgumentError> {
    let Some(value) = optional_value(values, OptionName::MaxUploadTarget) else {
        return Ok(0);
    };
    crate::upload_target::bytes_of(value).ok_or_else(|| ArgumentError::Refused {
        sentence: format!("Unable to parse -maxuploadtarget: '{value}'"),
    })
}

/// Whether the node asks Tor for an onion service: `--listenonion`, on unless the node does not
/// listen.
fn is_onion_service_asked(
    values: &OptionValues<'_>,
    listening: &ListenSettings,
) -> Result<bool, ArgumentError> {
    let is_listening = listening.onion.target.is_some();
    match optional_switch(values, OptionName::ListenOnion)? {
        Some(true) if !is_listening => Err(refused(&SERVICE_WITHOUT_LISTENING)),
        Some(is_asked) => Ok(is_asked),
        None => Ok(is_listening && DEFAULT_LISTEN_ONION),
    }
}

/// The node asks for an onion service by default.
pub const DEFAULT_LISTEN_ONION: bool = true;

/// Why `--listenonion 1` is refused when the node listens to nobody.
const SERVICE_WITHOUT_LISTENING: &str = "Cannot set -listen=0 together with -listenonion=1";

/// How to ask for the service: `--torcontrol`, `--torpassword`, and the key kept beside the state.
fn onion_service_given(
    values: &OptionValues<'_>,
    state_file: &Path,
) -> Result<OnionServiceSettings, ArgumentError> {
    let control_text =
        optional_value(values, OptionName::TorControl).unwrap_or(DEFAULT_CONTROL_ADDRESS);
    let control = ControlAddress::parse(control_text).ok_or_else(|| {
        refused(&format!(
            "Invalid port specified in -torcontrol: '{control_text}'"
        ))
    })?;
    let password_text = optional_value(values, OptionName::TorPassword);
    // `--onion`, whatever it says, takes the place of what Tor would.
    let is_way_given =
        optional_value(values, OptionName::Onion).is_some_and(|text| !text.is_empty());
    Ok(OnionServiceSettings {
        control,
        password: password_text.and_then(ControlPassword::new),
        key_file: state_file.with_file_name(SERVICE_KEY_FILE_NAME),
        way_to_tor: if is_way_given {
            WayToTor::Given
        } else {
            WayToTor::AskedOfTor
        },
    })
}

/// Whether a `--proxy` names one: the node then hides where it is, unless told otherwise.
fn is_behind_a_proxy(values: &OptionValues<'_>) -> bool {
    let proxies = all_values(values, OptionName::Proxy);
    proxies.iter().any(|text| !text.is_empty() && *text != "0")
}

/// How the node leaves for its peers, each connection with credentials of its own unless
/// `--proxyrandomize 0`.
fn outbound_plan_given(
    values: &OptionValues<'_>,
    is_service_asked: bool,
) -> Result<OutboundPlan, ArgumentError> {
    let isolation = match optional_switch(values, OptionName::ProxyRandomize)? {
        Some(false) => StreamIsolation::Off,
        Some(true) | None => StreamIsolation::PerConnection,
    };
    let texts = OutboundTexts {
        proxies: all_values(values, OptionName::Proxy),
        onion: optional_value(values, OptionName::Onion),
        only_networks: all_values(values, OptionName::OnlyNet),
        isolation,
        is_service_asked,
        i2p_bridge: optional_value(values, OptionName::I2pSam),
        cjdns: match optional_switch(values, OptionName::CjdnsReachable)? {
            Some(true) => CjdnsPresence::Present,
            Some(false) | None => CjdnsPresence::Absent,
        },
    };
    outbound_plan_of(&texts).map_err(|error| refused(&error))
}

/// Where the peers come from, and the peers that no host can be, which the node goes without.
fn peers_given(
    values: &OptionValues<'_>,
    chain: ChainName,
    outbound: &OutboundPlan,
) -> Result<(PeerSource, Vec<UnreadPeer>), ArgumentError> {
    let has_cjdns = outbound.reachable.contains(PeerNetwork::Cjdns);
    let (source, only_by_name) = peer_source(values, chain)?;
    let source = match source {
        PeerSource::Operator(addresses) if has_cjdns => PeerSource::Operator(
            addresses
                .into_iter()
                .map(PeerEndpoint::read_with_cjdns)
                .collect(),
        ),
        source => source,
    };
    let dns_seeding = dns_seeding_given(values, outbound)?;
    let mut unread = Vec::new();
    let mut added = Vec::new();
    for text in all_values(values, OptionName::AddNode) {
        match NodeToDial::parse(text, chain.default_port()) {
            Some(node) => added.push(AddedPeer {
                text: (*text).to_owned(),
                node,
            }),
            None => unread.push(UnreadPeer::new(OptionName::AddNode, text)),
        }
    }
    let mut seed_nodes = Vec::new();
    for text in all_values(values, OptionName::SeedNode) {
        match NodeToDial::parse(text, chain.default_port()) {
            Some(seed_node) if has_cjdns => seed_nodes.push(seed_node.read_with_cjdns()),
            Some(seed_node) => seed_nodes.push(seed_node),
            None => unread.push(UnreadPeer::new(OptionName::SeedNode, text)),
        }
    }
    let block_files: Vec<PathBuf> = all_values(values, OptionName::LoadBlock)
        .iter()
        .map(PathBuf::from)
        .collect();
    let says_nothing_more = only_by_name.is_empty()
        && block_files.is_empty()
        && added.is_empty()
        && seed_nodes.is_empty()
        && dns_seeding == source.directions().dns_seeding;
    if says_nothing_more {
        return Ok((source, unread));
    }
    let only = match source {
        PeerSource::Operator(addresses) => Some(addresses),
        PeerSource::DnsSeeds | PeerSource::Directed(_) | PeerSource::ActiveChainstate => None,
    };
    let directions = PeerDirections {
        only,
        only_by_name,
        added,
        seed_nodes,
        dns_seeding,
        onion: OnionReach::default(),
        i2p: None,
        permissions: PermissionLists::default(),
        map: None,
        block_files,
    };
    Ok((PeerSource::Directed(Box::new(directions)), unread))
}

/// `--dnsseed`; by default, the seeds are asked when the node may dial the nodes of the Internet
/// they name, and nobody said which peers to call.
fn dns_seeding_given(
    values: &OptionValues<'_>,
    outbound: &OutboundPlan,
) -> Result<DnsSeeding, ArgumentError> {
    let reaches_the_internet = outbound.reachable.contains(PeerNetwork::Ipv4)
        || outbound.reachable.contains(PeerNetwork::Ipv6);
    let is_asked = optional_switch(values, OptionName::DnsSeed)?;
    let is_forced = optional_switch(values, OptionName::ForcedDnsSeed)? == Some(true);
    let looks_for_peers = reaches_the_internet
        && all_values(values, OptionName::Peer).is_empty()
        && max_connections_given(values)? > 0;
    if is_forced && !is_asked.unwrap_or(looks_for_peers) {
        return Err(refused(&FORCED_WITHOUT_DNS_SEEDS));
    }
    let wanted = if is_forced {
        DnsSeeding::AlwaysAsked
    } else {
        DnsSeeding::Asked
    };
    match is_asked {
        Some(true) if !reaches_the_internet => Err(refused(&DNS_SEEDS_OUT_OF_REACH)),
        Some(true) => Ok(wanted),
        None if looks_for_peers => Ok(wanted),
        Some(false) | None => Ok(DnsSeeding::Off),
    }
}

/// Why `--forcednsseed 1` is refused beside a `--dnsseed 0`, written or not.
const FORCED_WITHOUT_DNS_SEEDS: &str =
    "Cannot set -forcednsseed to true when setting -dnsseed to false.";

/// Why `--dnsseed 1` is refused beside an `--onlynet` that leaves the Internet out.
const DNS_SEEDS_OUT_OF_REACH: &str = "Incompatible options: -dnsseed=1 was explicitly specified, but -onlynet forbids connections to IPv4/IPv6";

/// A peer of an option that the node cannot read, and goes without.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnreadPeer {
    option: OptionName,
    value: String,
}

impl UnreadPeer {
    fn new(option: OptionName, value: &str) -> UnreadPeer {
        UnreadPeer {
            option,
            value: value.to_owned(),
        }
    }
}

impl fmt::Display for UnreadPeer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.value.trim().is_empty() {
            return write!(formatter, "Ignoring empty {} value", self.option.flag());
        }
        write!(
            formatter,
            "{} `{}` is not used: it is neither an address nor an onion service this node can read",
            self.option.flag(),
            self.value
        )
    }
}

/// The command line option of a listening option.
const fn option_of(option: ListenOption) -> OptionName {
    match option {
        ListenOption::Listen => OptionName::Listen,
        ListenOption::Bind => OptionName::Bind,
        ListenOption::Port => OptionName::Port,
        ListenOption::ExternalIp => OptionName::ExternalIp,
        ListenOption::Discover => OptionName::Discover,
        ListenOption::AdvertiseAddress => OptionName::AdvertiseAddress,
        ListenOption::PortMapping => OptionName::NatPmp,
    }
}

/// Every value given to `option`, in order.
fn all_values<'values, 'arguments>(
    values: &'values OptionValues<'arguments>,
    option: OptionName,
) -> &'values [&'arguments str] {
    values.get(option.position()).map_or(&[][..], Vec::as_slice)
}

/// The values given after the last time the option was turned off (`-nowhitelist`), which takes back
/// those before it.
fn values_not_taken_back<'values, 'arguments>(
    values: &'values OptionValues<'arguments>,
    option: OptionName,
) -> &'values [&'arguments str] {
    let given = all_values(values, option);
    let last_refusal = given.iter().rposition(|value| *value == "0");
    last_refusal.map_or(given, |place| given.get(place + 1..).unwrap_or_default())
}

/// An option of value `0` or `1`, if given.
fn optional_switch(
    values: &OptionValues<'_>,
    option: OptionName,
) -> Result<Option<bool>, ArgumentError> {
    let Some(text) = optional_value(values, option) else {
        return Ok(None);
    };
    match text {
        "0" => Ok(Some(false)),
        "1" => Ok(Some(true)),
        _ => Err(invalid_value(option, text, &"is 0 or 1")),
    }
}

/// The follow settings, when `--follow-minutes` is given: only toward the best chain.
fn follow_settings(
    values: &OptionValues<'_>,
    target: SyncTarget,
) -> Result<Option<FollowSettings>, ArgumentError> {
    let Some(follow_text) = optional_value(values, OptionName::FollowMinutes) else {
        if let Some(write_text) = optional_value(values, OptionName::StateWriteMinutes) {
            let reason = "goes with --follow-minutes only";
            return Err(invalid_value(
                OptionName::StateWriteMinutes,
                write_text,
                &reason,
            ));
        }
        return Ok(None);
    };
    if let SyncTarget::Tip(_) = target {
        let reason = "follows the best chain: no --tip-height nor --tip-hash";
        return Err(invalid_value(
            OptionName::FollowMinutes,
            follow_text,
            &reason,
        ));
    }
    let duration = minutes_of(OptionName::FollowMinutes, follow_text)?;
    let state_write_interval = match optional_value(values, OptionName::StateWriteMinutes) {
        Some(write_text) => minutes_of(OptionName::StateWriteMinutes, write_text)?,
        None => Duration::from_secs(DEFAULT_STATE_WRITE_MINUTES * SECONDS_PER_MINUTE),
    };
    Ok(Some(FollowSettings {
        duration,
        state_write_interval,
        stops_once_the_disk_is_read: false,
    }))
}

/// A number of minutes, as a duration.
fn minutes_of(option: OptionName, text: &str) -> Result<Duration, ArgumentError> {
    let minutes = text
        .parse::<u64>()
        .map_err(|parse_error| invalid_value(option, text, &parse_error))?;
    let seconds = minutes
        .checked_mul(SECONDS_PER_MINUTE)
        .ok_or_else(|| invalid_value(option, text, &"too many minutes"))?;
    Ok(Duration::from_secs(seconds))
}

/// The value of an option given at most once, if given.
fn optional_value<'arguments>(
    values: &OptionValues<'arguments>,
    option: OptionName,
) -> Option<&'arguments str> {
    values
        .get(option.position())
        .and_then(|texts| texts.first())
        .copied()
}

/// The work of `--minimumchainwork`, when given.
fn minimum_chain_work_given(values: &OptionValues<'_>) -> Result<Option<ChainWork>, ArgumentError> {
    let Some(work_text) = optional_value(values, OptionName::MinimumChainWork) else {
        return Ok(None);
    };
    let Some(minimum_chain_work) = ChainWork::from_operator_hex(work_text) else {
        let sentence = format!(
            "Invalid minimum work specified ({work_text}), must be up to {MAX_WORK_HEX_DIGITS} hex digits"
        );
        return Err(ArgumentError::Refused { sentence });
    };
    Ok(Some(minimum_chain_work))
}

/// The named tip, or the best chain when neither of its two options is given.
fn sync_target(values: &OptionValues<'_>) -> Result<SyncTarget, ArgumentError> {
    let has_height = values
        .get(OptionName::TipHeight.position())
        .is_some_and(|texts| !texts.is_empty());
    let has_hash = values
        .get(OptionName::TipHash.position())
        .is_some_and(|texts| !texts.is_empty());
    if !has_height && !has_hash {
        return Ok(SyncTarget::BestChain);
    }
    let height_text = required_value(values, OptionName::TipHeight)?;
    let height = height_text
        .parse::<u32>()
        .map_err(|parse_error| invalid_value(OptionName::TipHeight, height_text, &parse_error))?;
    let hash_text = required_value(values, OptionName::TipHash)?;
    let block_hash = hash_text
        .parse::<BlockHash>()
        .map_err(|parse_error| invalid_value(OptionName::TipHash, hash_text, &parse_error))?;
    Ok(SyncTarget::Tip(ChainTip { height, block_hash }))
}

/// `-connect=0`, or `-noconnect`: no connection the node opens by itself, its peers those that
/// connect to it or that `addnode` names.
const NO_CONNECTION: &str = "0";

/// The operator's peers, or the DNS seeds when none is given; and those of them known by the name of
/// their host.
fn peer_source(
    values: &OptionValues<'_>,
    chain: ChainName,
) -> Result<(PeerSource, Vec<AddedPeer>), ArgumentError> {
    let peer_texts = values
        .get(OptionName::Peer.position())
        .map_or(&[][..], Vec::as_slice);
    if peer_texts.is_empty() {
        return Ok((PeerSource::DnsSeeds, Vec::new()));
    }
    let mut addresses = Vec::with_capacity(peer_texts.len());
    let mut by_name = Vec::new();
    for peer_text in peer_texts {
        // Alone, it leaves no peer to dial; beside others, the node tries it in vain and dials
        // them, where the node refused to start.
        if *peer_text == NO_CONNECTION {
            continue;
        }
        let default_port = chain.default_port();
        match (
            PeerEndpoint::parse_with_default_port(peer_text, default_port),
            NodeToDial::parse(peer_text, default_port),
        ) {
            (Ok(address), _) => addresses.push(address),
            (Err(_), Some(node)) => by_name.push(AddedPeer {
                text: (*peer_text).to_owned(),
                node,
            }),
            (Err(parse_error), None) => {
                return Err(invalid_value(OptionName::Peer, peer_text, &parse_error));
            }
        }
    }
    Ok((PeerSource::Operator(addresses), by_name))
}

/// The values given to each option, in [`OptionName::position`] order.
type OptionValues<'arguments> = [Vec<&'arguments str>; OPTION_COUNT];

/// The values of each option, in [`OptionName::position`] order.
fn values_by_option(arguments: &[String]) -> Result<OptionValues<'_>, ArgumentError> {
    // Past 32 entries an array has no `Default`: each list is built empty.
    let mut values: OptionValues<'_> = std::array::from_fn(|_| Vec::new());
    let mut words = arguments.iter();
    while let Some(word) = words.next() {
        let Some(option) = OptionName::from_flag(word) else {
            return Err(ArgumentError::UnknownOption {
                given: word.clone(),
            });
        };
        let Some(value) = words.next() else {
            return Err(ArgumentError::MissingValue { option });
        };
        let Some(slot) = values.get_mut(option.position()) else {
            return Err(ArgumentError::UnknownOption {
                given: word.clone(),
            });
        };
        if !slot.is_empty() && !option.is_repeatable() {
            return Err(ArgumentError::Repeated { option });
        }
        slot.push(value.as_str());
    }
    Ok(values)
}

fn required_value<'arguments>(
    values: &OptionValues<'arguments>,
    option: OptionName,
) -> Result<&'arguments str, ArgumentError> {
    let given = values
        .get(option.position())
        .and_then(|texts| texts.first());
    given.copied().ok_or(ArgumentError::Missing { option })
}

fn invalid_value(option: OptionName, value: &str, reason: &dyn fmt::Display) -> ArgumentError {
    ArgumentError::InvalidValue {
        option,
        value: value.to_owned(),
        reason: reason.to_string(),
    }
}

#[cfg(test)]
#[path = "arguments_refusal_tests.rs"]
mod refusal_tests;

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::path::PathBuf;
    use std::time::Duration;

    use super::{ArgumentError, OptionName, parse_arguments};
    use crate::chain::ChainName;
    use crate::chain_work::ChainWork;
    use crate::coins_cache::DbCache;
    use crate::connection_limits::{ConnectionLimits, MaxConnectionsSetting};
    use crate::last_blocks_check::CheckLevel;
    use crate::peer_pool::TransportPolicy;
    use crate::sync::AssumeValid;
    use crate::sync::{PeerSource, SyncTarget};

    const TIP_HASH: &str = "00000000d02da501a6f3572e81bed75111a4902398a526ee3e1689498e0fe7b6";

    fn words(text: &[&str]) -> Vec<String> {
        text.iter().map(|word| (*word).to_owned()).collect()
    }

    fn complete_line() -> Vec<String> {
        words(&[
            "--chain",
            "testnet4",
            "--peer",
            "127.0.0.1:48433",
            "--tip-height",
            "166861",
            "--tip-hash",
            TIP_HASH,
            "--state-file",
            "/tmp/state.bin",
        ])
    }

    #[test]
    fn passing_a_complete_line_reads_every_option() {
        let arguments = parse_arguments(&complete_line()).unwrap();

        assert_eq!(arguments.chain, ChainName::Testnet4);
        assert_eq!(
            arguments.peers,
            PeerSource::Operator(vec![SocketAddr::from(([127, 0, 0, 1], 48_433)).into()])
        );
        let SyncTarget::Tip(tip) = arguments.target else {
            panic!("a named tip is read as such");
        };
        assert_eq!(tip.height, 166_861);
        assert_eq!(tip.block_hash.to_string(), TIP_HASH);
        assert_eq!(arguments.state_file, PathBuf::from("/tmp/state.bin"));
    }

    /// It would wait for the blocks of a peer, or leave out a chain that has little work yet.
    #[test]
    fn inverse_a_run_that_only_reads_the_disk_has_no_peer() {
        let line = [
            "--chain",
            "main",
            "--state-file",
            "/tmp/state.bin",
            "--peer",
            "192.0.2.1",
            "--listen",
            "1",
            "--bind",
            "127.0.0.1:18555",
            "--stopafterblockimport",
        ];
        let read =
            |switch: &str| parse_arguments(&words(&[&line[..], &[switch]].concat())).unwrap();

        let reads_the_disk = read("1");
        assert_eq!(reads_the_disk.peers, PeerSource::Operator(Vec::new()));
        assert_eq!(reads_the_disk.network.binds, Vec::new());
        assert_eq!(reads_the_disk.minimum_chain_work, Some(ChainWork::ZERO));
        assert!(reads_the_disk.follow.unwrap().stops_once_the_disk_is_read);

        let goes_on = read("0");
        assert_ne!(goes_on.peers, reads_the_disk.peers);
        assert_eq!(goes_on.network.binds.len(), 1);
        assert_eq!(goes_on.follow, None);
    }

    #[test]
    fn breaking_a_missing_option_is_named() {
        let mut line = complete_line();
        line.truncate(8);

        assert_eq!(
            parse_arguments(&line),
            Err(ArgumentError::Missing {
                option: OptionName::StateFile
            })
        );
    }

    #[test]
    fn breaking_an_option_without_its_value_is_named() {
        let mut line = complete_line();
        line.truncate(9);

        assert_eq!(
            parse_arguments(&line),
            Err(ArgumentError::MissingValue {
                option: OptionName::StateFile
            })
        );
    }

    #[test]
    fn breaking_a_repeated_option_is_refused_rather_than_one_value_silently_winning() {
        let mut line = complete_line();
        line.extend(words(&["--chain", "regtest"]));

        assert_eq!(
            parse_arguments(&line),
            Err(ArgumentError::Repeated {
                option: OptionName::Chain
            })
        );
    }

    #[test]
    fn breaking_an_unknown_option_is_named() {
        let mut line = complete_line();
        line.extend(words(&["--assumeinvalid", "0"]));

        assert_eq!(
            parse_arguments(&line),
            Err(ArgumentError::UnknownOption {
                given: "--assumeinvalid".to_owned()
            })
        );
    }

    #[test]
    fn passing_assumevalid_0_runs_every_script() {
        let mut line = complete_line();
        line.extend(words(&["--assumevalid", "0"]));

        assert_eq!(
            parse_arguments(&line).unwrap().assume_valid,
            AssumeValid::Disabled
        );
    }

    fn assumed_valid_by(value: &str) -> Result<AssumeValid, ArgumentError> {
        let mut line = complete_line();
        line.extend(words(&["--assumevalid", value]));
        parse_arguments(&line).map(|arguments| arguments.assume_valid)
    }

    #[test]
    fn passing_assumevalid_names_a_block_by_its_hash() {
        let hash_text = "00000000839a8e6886ab5951d76f411475428afc90947ee320161bbf18eb6048";
        let block_hash: bitcoin2050_primitives::BlockHash = hash_text.parse().unwrap();
        let without_zeros = hash_text.trim_start_matches('0');
        for written in [hash_text, without_zeros, &format!("0x{without_zeros}")] {
            assert_eq!(
                assumed_valid_by(written),
                Ok(AssumeValid::Block(block_hash))
            );
        }
    }

    #[test]
    fn neutral_a_hash_of_zeros_names_no_block() {
        for written in ["0", "", "0x", "00", &"0".repeat(64)] {
            assert_eq!(assumed_valid_by(written), Ok(AssumeValid::Disabled));
        }
        assert_eq!(assumed_valid_by("1"), Ok(AssumeValid::ChainDefault));
    }

    #[test]
    fn breaking_assumevalid_refuses_what_is_no_hash() {
        for written in ["moon", "0xx", &"a".repeat(65)] {
            let refusal = assumed_valid_by(written).unwrap_err().to_string();
            let expected = format!(
                "Invalid assumevalid block hash specified ({written}), must be up to 64 hex digits (or 0 to disable)"
            );
            assert_eq!(refusal, expected);
        }
    }

    /// The minimum work read from a complete line ending with `--minimumchainwork <work_text>`.
    fn minimum_work_read(work_text: &str) -> Result<Option<ChainWork>, ArgumentError> {
        let mut line = complete_line();
        line.extend(words(&["--minimumchainwork", work_text]));
        parse_arguments(&line).map(|arguments| arguments.minimum_chain_work)
    }

    /// The values that nodes check themselves against: zero, and hexadecimal digits after `0x`.
    #[test]
    fn passing_minimumchainwork_reads_hexadecimal_digits() {
        assert_eq!(minimum_work_read("0"), Ok(Some(ChainWork::ZERO)));
        assert_eq!(
            minimum_work_read("0x1234"),
            Ok(Some(ChainWork::from_u128(0x1234)))
        );
    }

    #[test]
    fn breaking_a_minimum_work_that_is_no_hexadecimal_or_too_long_is_refused_by_name() {
        let too_long = "0".repeat(65);
        for refused_text in ["xyz", "-1", too_long.as_str()] {
            let sentence = format!(
                "Invalid minimum work specified ({refused_text}), must be up to 64 hex digits"
            );
            assert_eq!(
                minimum_work_read(refused_text),
                Err(ArgumentError::Refused { sentence })
            );
        }
    }

    #[test]
    fn neutral_without_minimumchainwork_the_chain_keeps_its_own() {
        let arguments = parse_arguments(&complete_line()).unwrap();

        assert_eq!(arguments.minimum_chain_work, None);
    }

    #[test]
    fn neutral_without_assumevalid_the_scripts_of_the_old_blocks_are_skipped() {
        let mut line = complete_line();
        let by_default = parse_arguments(&line).unwrap().assume_valid;
        line.extend(words(&["--assumevalid", "1"]));

        assert_eq!(by_default, AssumeValid::ChainDefault);
        assert_eq!(parse_arguments(&line).unwrap().assume_valid, by_default);
    }

    #[test]
    fn breaking_a_height_past_32_bits_is_refused_with_its_value() {
        let mut line = complete_line();
        line[5] = "4294967296".to_owned();

        let refusal = parse_arguments(&line).unwrap_err();

        assert!(matches!(
            refusal,
            ArgumentError::InvalidValue {
                option: OptionName::TipHeight,
                ref value,
                ..
            } if value == "4294967296"
        ));
    }

    #[test]
    fn breaking_a_short_tip_hash_is_refused() {
        let mut line = complete_line();
        line[7] = "00ff".to_owned();

        assert!(matches!(
            parse_arguments(&line),
            Err(ArgumentError::InvalidValue {
                option: OptionName::TipHash,
                ..
            })
        ));
    }

    #[test]
    fn neutral_the_order_of_the_options_does_not_matter() {
        let line = complete_line();
        let mut reversed_pairs = Vec::new();
        for pair in line.chunks(2).rev() {
            reversed_pairs.extend_from_slice(pair);
        }

        assert_eq!(parse_arguments(&reversed_pairs), parse_arguments(&line));
    }

    /// Each option's position is its own: no two options share a slot.
    #[test]
    fn derived_every_option_has_its_own_slot_and_flag() {
        for (index, option) in OptionName::all().enumerate() {
            assert_eq!(option.position(), index);
            assert_eq!(OptionName::from_flag(option.flag()), Some(option));
        }
    }

    #[test]
    fn inverse_an_error_names_the_option_as_written_on_the_line() {
        let refusal = ArgumentError::Missing {
            option: OptionName::TipHash,
        };

        assert_eq!(refusal.to_string(), "--tip-hash is required");
    }

    #[test]
    fn passing_several_peers_are_kept_in_the_order_given() {
        let mut line = complete_line();
        line.extend(words(&["--peer", "[::1]:48333"]));

        let arguments = parse_arguments(&line).unwrap();

        assert_eq!(
            arguments.peers,
            PeerSource::Operator(vec![
                SocketAddr::from(([127, 0, 0, 1], 48_433)).into(),
                "[::1]:48333".parse().unwrap()
            ])
        );
    }

    /// `-connect=0`: no peer dialled, where no `-connect` at all asks the DNS seeds; beside another
    /// peer, that peer alone.
    #[test]
    fn inverse_connect_0_names_no_peer_and_asks_no_seed() {
        let mut line = complete_line();
        line.splice(3..4, words(&["0"]));
        let alone = parse_arguments(&line).unwrap();
        line.extend(words(&["--peer", "127.0.0.1:48333"]));
        let beside_a_peer = parse_arguments(&line).unwrap();

        assert_eq!(alone.peers, PeerSource::Operator(Vec::new()));
        let named_peer = SocketAddr::from(([127, 0, 0, 1], 48_333));
        assert_eq!(
            beside_a_peer.peers,
            PeerSource::Operator(vec![named_peer.into()])
        );
    }

    #[test]
    fn inverse_without_any_peer_the_dns_seeds_are_asked() {
        let mut line = complete_line();
        line.drain(2..4);

        assert_eq!(parse_arguments(&line).unwrap().peers, PeerSource::DnsSeeds);
    }

    #[test]
    fn neutral_without_a_tip_the_best_chain_is_synced() {
        let mut line = complete_line();
        line.drain(4..8);

        assert_eq!(
            parse_arguments(&line).unwrap().target,
            SyncTarget::BestChain
        );
    }

    #[test]
    fn breaking_a_tip_height_without_its_hash_is_refused() {
        let mut line = complete_line();
        line.drain(6..8);

        assert_eq!(
            parse_arguments(&line),
            Err(ArgumentError::Missing {
                option: OptionName::TipHash
            })
        );
    }

    /// The tip followed for the minutes given, the state written every hour by default.
    #[test]
    fn passing_follow_minutes_toward_the_best_chain_are_read() {
        let line = words(&[
            "--chain",
            "testnet4",
            "--state-file",
            "/tmp/state.bin",
            "--follow-minutes",
            "1440",
        ]);

        let follow = parse_arguments(&line).unwrap().follow.unwrap();

        assert_eq!(follow.duration, Duration::from_hours(24));
        assert_eq!(follow.state_write_interval, Duration::from_hours(1));
    }

    #[test]
    fn breaking_following_toward_a_named_tip_is_refused() {
        let mut line = complete_line();
        line.extend(words(&["--follow-minutes", "10"]));

        assert!(matches!(
            parse_arguments(&line),
            Err(ArgumentError::InvalidValue {
                option: OptionName::FollowMinutes,
                ..
            })
        ));
    }

    /// `--bind` may be given several times: the node listens on each address.
    #[test]
    fn passing_bind_addresses_are_listened_on_with_the_slots_and_v2() {
        let mut line = complete_line();
        line.extend(words(&[
            "--bind",
            "127.0.0.1:18444",
            "--bind",
            "127.0.0.1:18445",
            "--max-connections",
            "125",
        ]));

        let network = parse_arguments(&line).unwrap().network;

        assert_eq!(
            network.binds,
            vec![
                "127.0.0.1:18444".parse::<SocketAddr>().unwrap(),
                "127.0.0.1:18445".parse::<SocketAddr>().unwrap()
            ]
        );
        assert_eq!(network.limits.inbound(), 114);
        assert_eq!(network.transport, TransportPolicy::V2Preferred);
    }

    /// The line of a node that picks its peers itself, with `--outbound-peers`.
    fn line_with_outbound_peers(count: &str) -> Vec<String> {
        let mut line = words(&["--chain", "testnet4", "--state-file", "/tmp/state.bin"]);
        line.extend(words(&["--outbound-peers", count]));
        line
    }

    #[test]
    fn passing_the_outbound_peers_asked_for_are_read_from_eight_to_forty() {
        for (count, wanted) in [("8", 8), ("18", 18), ("40", 40)] {
            let network = parse_arguments(&line_with_outbound_peers(count))
                .unwrap()
                .network;

            assert_eq!(network.limits.outbound_full_relay(), wanted);
            assert_eq!(network.limits.max_connections(), 200);
        }
    }

    #[test]
    fn breaking_too_few_or_too_many_outbound_peers_are_refused() {
        for count in ["7", "41", "0"] {
            let refusal = parse_arguments(&line_with_outbound_peers(count)).unwrap_err();

            let expected = ArgumentError::InvalidValue {
                option: OptionName::OutboundPeers,
                value: count.to_owned(),
                reason: "it goes from 8 to 40".to_owned(),
            };
            assert_eq!(refusal, expected);
        }
        let mut with_named_peers = line_with_outbound_peers("18");
        with_named_peers.extend(words(&["--peer", "127.0.0.1:18444"]));
        let expected = ArgumentError::Refused {
            sentence: "Cannot set -connect together with -outboundpeers".to_owned(),
        };
        assert_eq!(parse_arguments(&with_named_peers), Err(expected));
    }

    #[test]
    fn breaking_listen_0_with_a_bind_is_refused() {
        let mut line = complete_line();
        line.extend(words(&["--bind", "127.0.0.1:18444", "--listen", "0"]));

        assert!(matches!(
            parse_arguments(&line),
            Err(ArgumentError::InvalidValue {
                option: OptionName::Listen,
                ..
            })
        ));
        let mut bad_switch = complete_line();
        bad_switch.extend(words(&["--v2transport", "yes"]));
        assert!(matches!(
            parse_arguments(&bad_switch),
            Err(ArgumentError::InvalidValue {
                option: OptionName::V2Transport,
                ..
            })
        ));
    }

    /// Without network options the node listens nowhere, keeps the default slots and speaks v2.
    #[test]
    fn neutral_without_network_options_the_node_does_not_listen() {
        let network = parse_arguments(&complete_line()).unwrap().network;

        assert_eq!(network.binds, Vec::<SocketAddr>::new());
        assert_eq!(network.limits, ConnectionLimits::default());
        assert_eq!(
            network.max_connections_setting,
            MaxConnectionsSetting::AsGiven
        );
        assert_eq!(network.transport, TransportPolicy::V2Preferred);
    }

    /// `--listen 1` alone listens on every interface on the chain's port (never run on the
    /// development machine: parsed only); `--v2transport 0` turns v2 off.
    #[test]
    fn inverse_listen_without_bind_takes_every_interface_and_v2_can_be_turned_off() {
        let mut line = complete_line();
        line.extend(words(&[
            "--listen",
            "1",
            "--v2transport",
            "0",
            "--max-connections",
            "9999",
        ]));

        let network = parse_arguments(&line).unwrap().network;

        assert_eq!(
            network.binds,
            vec![
                "0.0.0.0:48333".parse::<SocketAddr>().unwrap(),
                "[::]:48333".parse::<SocketAddr>().unwrap()
            ]
        );
        assert_eq!(network.transport, TransportPolicy::V1Only);
        assert_eq!(
            network.max_connections_setting,
            MaxConnectionsSetting::Lowered { given: 9_999 }
        );
    }

    #[test]
    fn neutral_without_follow_minutes_the_node_does_not_follow() {
        let base = words(&["--chain", "testnet4", "--state-file", "/tmp/state.bin"]);
        let mut with_interval_alone = base.clone();
        with_interval_alone.extend(words(&["--state-write-minutes", "5"]));

        assert_eq!(parse_arguments(&base).unwrap().follow, None);
        assert!(matches!(
            parse_arguments(&with_interval_alone),
            Err(ArgumentError::InvalidValue {
                option: OptionName::StateWriteMinutes,
                ..
            })
        ));
    }

    /// The options of the state on disk: the snapshot, the prune target.
    fn mainnet_line(extra: &[&str]) -> Vec<String> {
        let mut line = words(&["--chain", "main", "--state-file", "/data/utxo-set.bin"]);
        line.extend(words(extra));
        line
    }

    #[test]
    fn passing_a_mainnet_line_with_a_snapshot_and_a_prune_target_is_read() {
        let arguments = parse_arguments(&mainnet_line(&[
            "--snapshot",
            "/data/utxo-935000.dat",
            "--prune",
            "550",
        ]))
        .unwrap();

        assert_eq!(arguments.utxo_state, super::UtxoStateForm::Disk);
        assert_eq!(
            arguments.snapshot,
            Some(PathBuf::from("/data/utxo-935000.dat"))
        );
        assert_eq!(
            arguments.prune.map(super::PruneTarget::bytes),
            Some(550 * 1024 * 1024)
        );
    }

    #[test]
    fn breaking_a_prune_target_below_the_minimum_is_refused() {
        let refusal = parse_arguments(&mainnet_line(&["--prune", "549"])).unwrap_err();

        assert_eq!(
            refusal,
            ArgumentError::InvalidValue {
                option: OptionName::Prune,
                value: "549".to_owned(),
                reason: "at least 550 MiB".to_owned(),
            }
        );
    }

    #[test]
    fn breaking_a_snapshot_for_a_state_in_memory_is_refused() {
        let on_testnet4 = words(&[
            "--chain",
            "testnet4",
            "--state-file",
            "/tmp/state.bin",
            "--utxo-state",
            "memory",
            "--snapshot",
            "/tmp/snapshot.dat",
        ]);
        let in_memory = mainnet_line(&["--utxo-state", "memory", "--snapshot", "/tmp/s.dat"]);

        for line in [on_testnet4, in_memory] {
            let refusal = parse_arguments(&line).unwrap_err();
            let ArgumentError::InvalidValue { option, .. } = refusal else {
                panic!("expected the snapshot refused, got {refusal:?}");
            };
            assert_eq!(option, OptionName::Snapshot);
        }
    }

    /// Its state on the disk by default, testnet4 starts from a snapshot as the real network does.
    #[test]
    fn passing_testnet4_takes_a_snapshot_without_a_word_on_the_form() {
        let mut line = complete_line();
        line.extend(words(&["--snapshot", "/tmp/snapshot.dat"]));

        let arguments = parse_arguments(&line).unwrap();

        assert_eq!(arguments.snapshot, Some(PathBuf::from("/tmp/snapshot.dat")));
        assert_eq!(arguments.utxo_state, super::UtxoStateForm::Disk);
    }

    /// Its coins are in memory unless it is asked otherwise, and a snapshot is loaded on the disk.
    #[test]
    fn passing_regtest_takes_a_snapshot_without_a_word_on_the_form() {
        let regtest = ["--chain", "regtest", "--state-file", "/tmp/utxo-set.bin"];
        let with_a_snapshot = [&regtest[..], &["--snapshot", "/tmp/utxos.dat"]].concat();

        let arguments = parse_arguments(&words(&with_a_snapshot)).unwrap();
        let without_one = parse_arguments(&words(&regtest)).unwrap();

        assert_eq!(arguments.snapshot, Some(PathBuf::from("/tmp/utxos.dat")));
        assert_eq!(arguments.utxo_state, super::UtxoStateForm::Disk);
        assert_eq!(without_one.utxo_state, super::UtxoStateForm::Memory);
    }

    /// Without the options, every public chain keeps its state on disk: a test network behaves as the
    /// real one. Testnet4 is not pruned.
    #[test]
    fn neutral_without_the_new_options_each_chain_keeps_its_default_form() {
        let testnet4 = parse_arguments(&complete_line()).unwrap();
        let signet = parse_arguments(&words(&[
            "--chain",
            "signet",
            "--state-file",
            "/data/utxo-set.bin",
        ]))
        .unwrap();

        assert_eq!(testnet4.utxo_state, super::UtxoStateForm::Disk);
        assert_eq!(testnet4.prune, None);
        assert_eq!(testnet4.snapshot, None);
        assert_eq!(signet.utxo_state, super::UtxoStateForm::Disk);
    }

    /// The form given overrides the chain's default, both ways.
    #[test]
    fn inverse_the_form_given_overrides_the_chains_default() {
        let mut testnet4_in_memory = complete_line();
        testnet4_in_memory.extend(words(&["--utxo-state", "memory"]));
        let mainnet_in_memory = mainnet_line(&["--utxo-state", "memory"]);

        assert_eq!(
            parse_arguments(&testnet4_in_memory).unwrap().utxo_state,
            super::UtxoStateForm::Memory
        );
        assert_eq!(
            parse_arguments(&mainnet_in_memory).unwrap().utxo_state,
            super::UtxoStateForm::Memory
        );
    }

    /// `--dbcache` is read: in mebibytes, at least 4.
    #[test]
    fn passing_a_dbcache_is_read_in_mebibytes_with_the_minimum() {
        let given = parse_arguments(&mainnet_line(&["--dbcache", "100"])).unwrap();
        let below_minimum = parse_arguments(&mainnet_line(&["--dbcache", "-1"])).unwrap();

        assert_eq!(given.dbcache, Some(DbCache::from_mebibytes(100)));
        assert_eq!(
            given.dbcache.map(DbCache::total_bytes),
            Some(100 * 1024 * 1024)
        );
        assert_eq!(
            below_minimum.dbcache.map(DbCache::total_bytes),
            Some(4 * 1024 * 1024)
        );
    }

    #[test]
    fn breaking_a_dbcache_that_is_no_whole_number_is_refused() {
        let refusal = parse_arguments(&mainnet_line(&["--dbcache", "450MiB"])).unwrap_err();

        assert_eq!(
            refusal,
            ArgumentError::InvalidValue {
                option: OptionName::DbCache,
                value: "450MiB".to_owned(),
                reason: "invalid digit found in string".to_owned(),
            }
        );
    }

    /// `--checkblocks` and `--checklevel` are read: a count of 0 or less asks for every block, and
    /// the level is held between 0 and 4.
    #[test]
    fn passing_the_check_of_the_last_blocks_is_read() {
        let check_of = |line: &[&str]| {
            parse_arguments(&mainnet_line(line))
                .unwrap()
                .last_blocks_check
        };

        let given = check_of(&["--checkblocks", "20", "--checklevel", "4"]);
        assert_eq!((given.block_count, given.level), (20, CheckLevel::Connect));
        let every_block = check_of(&["--checkblocks", "-3", "--checklevel", "9"]);
        assert_eq!(
            (every_block.block_count, every_block.level),
            (0, CheckLevel::Connect)
        );
        assert_eq!(check_of(&["--checklevel", "-1"]).level, CheckLevel::Read);
    }

    /// The node must make the whole of a check that somebody asked for.
    #[test]
    fn derived_a_check_that_is_asked_for_is_told_from_the_usual_one() {
        let is_asked = |line: &[&str]| {
            let arguments = parse_arguments(&mainnet_line(line));
            arguments.unwrap().is_check_asked
        };

        assert!(is_asked(&["--checkblocks", "6"]));
        assert!(is_asked(&["--checklevel", "3"]));
        assert!(!is_asked(&[]));
    }

    #[test]
    fn breaking_a_check_level_that_is_no_whole_number_is_refused() {
        let refusal = parse_arguments(&mainnet_line(&["--checklevel", "high"])).unwrap_err();

        assert!(matches!(
            refusal,
            ArgumentError::InvalidValue {
                option: OptionName::CheckLevel,
                ..
            }
        ));
    }

    /// The defaults: six blocks, level 3.
    #[test]
    fn neutral_without_the_options_the_check_is_the_default() {
        let check = parse_arguments(&mainnet_line(&[]))
            .unwrap()
            .last_blocks_check;

        assert_eq!(
            (check.block_count, check.level),
            (6, CheckLevel::Disconnect)
        );
    }

    /// Without `--dbcache`, the line names none: the binary takes the default for the machine.
    #[test]
    fn neutral_without_dbcache_the_line_names_no_cache() {
        let arguments = parse_arguments(&mainnet_line(&[])).unwrap();

        assert_eq!(arguments.dbcache, None);
    }

    /// `-prune=1`: manual pruning, whose target is the largest there is, so that automatic pruning
    /// never starts.
    #[test]
    fn passing_prune_one_is_manual_pruning() {
        let arguments = parse_arguments(&mainnet_line(&["--prune", "1"])).unwrap();
        let target = arguments.prune.unwrap();
        assert!(target.is_manual());
        assert_eq!(target.bytes(), u64::MAX);
    }

    /// Between 1 and the minimum, the target is still refused.
    #[test]
    fn breaking_prune_two_is_below_the_minimum() {
        let refusal = parse_arguments(&mainnet_line(&["--prune", "2"])).unwrap_err();
        assert_eq!(
            refusal,
            ArgumentError::InvalidValue {
                option: OptionName::Prune,
                value: "2".to_owned(),
                reason: "at least 550 MiB".to_owned(),
            }
        );
    }

    /// `-prune=0` keeps every block, as without the option; standard block files without
    /// `--fastprune`.
    #[test]
    fn neutral_prune_zero_keeps_every_block() {
        let arguments = parse_arguments(&mainnet_line(&["--prune", "0"])).unwrap();
        assert_eq!(arguments.prune, None);
        assert_eq!(
            arguments.block_file_size,
            crate::sync::BlockFileSize::Standard
        );
    }

    /// `--fastprune 1` asks the small block files, `--fastprune 0` the standard ones.
    #[test]
    fn inverse_fastprune_switches_the_block_file_size() {
        let fast = parse_arguments(&mainnet_line(&["--fastprune", "1"])).unwrap();
        let standard = parse_arguments(&mainnet_line(&["--fastprune", "0"])).unwrap();
        assert_eq!(fast.block_file_size, crate::sync::BlockFileSize::FastPrune);
        assert_eq!(fast.block_file_size.max_bytes(), 0x1_0000);
        assert_eq!(
            standard.block_file_size,
            crate::sync::BlockFileSize::Standard
        );
    }

    /// An automatic target keeps its bytes and is not manual.
    #[test]
    fn derived_an_automatic_target_is_not_manual() {
        let arguments = parse_arguments(&mainnet_line(&["--prune", "550"])).unwrap();
        let target = arguments.prune.unwrap();
        assert!(!target.is_manual());
        assert_eq!(target.bytes(), 550 * 1024 * 1024);
    }

    /// `-reindex-chainstate`: the blocks directory read, toward the tip named.
    #[test]
    fn passing_a_reindex_toward_a_named_tip_reads_its_blocks_directory() {
        let mut line = complete_line();
        line.extend(words(&["--reindex-chainstate", "/data/testnet4/blocks"]));

        let arguments = parse_arguments(&line).unwrap();

        assert_eq!(
            arguments.reindex_chainstate,
            Some(PathBuf::from("/data/testnet4/blocks"))
        );
    }

    /// A rebuild needs the tip to stop at: without one it is refused, not run to an unknown block.
    #[test]
    fn breaking_a_reindex_without_a_named_tip_is_refused() {
        let mut line = complete_line();
        line.drain(4..8);
        line.extend(words(&["--reindex-chainstate", "/data/testnet4/blocks"]));

        assert_eq!(
            parse_arguments(&line),
            Err(ArgumentError::InvalidValue {
                option: OptionName::ReindexChainstate,
                value: "/data/testnet4/blocks".to_owned(),
                reason: "needs --tip-height and --tip-hash".to_owned(),
            })
        );
    }

    /// The rebuild starts from the genesis block and wipes the state: a snapshot loaded first would
    /// be wiped unread.
    #[test]
    fn breaking_a_reindex_with_a_snapshot_is_refused() {
        let line = mainnet_line(&[
            "--tip-height",
            "935000",
            "--tip-hash",
            TIP_HASH,
            "--snapshot",
            "/data/utxo-935000.dat",
            "--reindex-chainstate",
            "/data/blocks",
        ]);

        assert_eq!(
            parse_arguments(&line),
            Err(ArgumentError::InvalidValue {
                option: OptionName::ReindexChainstate,
                value: "/data/blocks".to_owned(),
                reason: "rebuilds from the genesis block: no --snapshot".to_owned(),
            })
        );
    }

    #[test]
    fn neutral_without_reindex_chainstate_the_node_syncs_from_peers() {
        let arguments = parse_arguments(&complete_line()).unwrap();

        assert_eq!(arguments.reindex_chainstate, None);
    }

    /// The options of the background validation: a snapshot on regtest, on disk, with its test
    /// anchor.
    fn regtest_snapshot_line(extra: &[&str]) -> Vec<String> {
        let mut line = words(&[
            "--chain",
            "regtest",
            "--state-file",
            "/tmp/utxo-set.bin",
            "--utxo-state",
            "disk",
            "--snapshot",
            "/tmp/utxos.dat",
        ]);
        line.extend(words(extra));
        line
    }

    /// The base hash and set hash of the regtest snapshot at 299.
    const REGTEST_BASE_HASH: &str =
        "0c552ced4721c249a389eb9b08cb8da261cd46f0e7b5f9d064d48f3113406853";
    const REGTEST_SET_HASH: &str =
        "106b2c56233e378a824cf0d5ff2be42ed32c72f1605c9be288d00942908a40ac";

    #[test]
    fn passing_a_regtest_snapshot_with_its_test_anchor_is_read() {
        let anchor_text = format!("299:{REGTEST_BASE_HASH}:{REGTEST_SET_HASH}");

        let arguments = parse_arguments(&regtest_snapshot_line(&[
            "--regtest-snapshot-anchor",
            &anchor_text,
        ]))
        .unwrap();

        let anchor = arguments.regtest_snapshot_anchor.unwrap();
        assert_eq!(arguments.snapshot, Some(PathBuf::from("/tmp/utxos.dat")));
        assert_eq!(anchor.base_height(), 299);
        assert_eq!(anchor.base_block_hash().to_string(), REGTEST_BASE_HASH);
        assert_eq!(anchor.hash_serialized().to_display_hex(), REGTEST_SET_HASH);
    }

    /// The test anchor is a regtest parameter only, needs a snapshot, and reads its three fields or
    /// nothing.
    #[test]
    fn breaking_a_test_anchor_off_regtest_without_a_snapshot_or_malformed_is_refused() {
        let anchor_text = format!("299:{REGTEST_BASE_HASH}:{REGTEST_SET_HASH}");
        let mut on_mainnet = mainnet_line(&["--snapshot", "/data/utxo-935000.dat"]);
        on_mainnet.extend(words(&["--regtest-snapshot-anchor", &anchor_text]));
        let without_snapshot = words(&[
            "--chain",
            "regtest",
            "--state-file",
            "/tmp/utxo-set.bin",
            "--regtest-snapshot-anchor",
            &anchor_text,
        ]);
        let malformed = regtest_snapshot_line(&["--regtest-snapshot-anchor", "299:not-a-hash"]);

        let reasons: Vec<String> = [on_mainnet, without_snapshot, malformed]
            .iter()
            .map(|line| match parse_arguments(line).unwrap_err() {
                ArgumentError::InvalidValue { option, reason, .. } => {
                    assert_eq!(option, OptionName::RegtestSnapshotAnchor);
                    reason
                }
                other => panic!("expected the anchor refused, got {other:?}"),
            })
            .collect();

        assert_eq!(
            reasons,
            [
                "a test parameter of regtest only",
                "needs --snapshot",
                "is <height>:<base block hash>:<hash_serialized_3>"
            ]
        );
    }

    /// A snapshot of testnet4 into the state on disk is read with no anchor
    #[test]
    fn neutral_testnet4_takes_a_snapshot_on_disk_the_signet_none() {
        let testnet4 = words(&[
            "--chain",
            "testnet4",
            "--state-file",
            "/tmp/state.bin",
            "--utxo-state",
            "disk",
            "--snapshot",
            "/tmp/utxo-90000.dat",
        ]);
        let signet = words(&[
            "--chain",
            "signet",
            "--state-file",
            "/tmp/state.bin",
            "--snapshot",
            "/tmp/utxo.dat",
        ]);

        let read = parse_arguments(&testnet4).unwrap();
        let refused = parse_arguments(&signet).unwrap_err();

        assert_eq!(read.snapshot, Some(PathBuf::from("/tmp/utxo-90000.dat")));
        assert_eq!(read.regtest_snapshot_anchor, None);
        assert!(matches!(
            refused,
            ArgumentError::InvalidValue {
                option: OptionName::Snapshot,
                ..
            }
        ));
    }

    /// The test anchor written back from what was read gives the same anchor.
    #[test]
    fn inverse_the_test_anchor_reads_back_from_its_own_text() {
        let anchor_text = format!("299:{REGTEST_BASE_HASH}:{REGTEST_SET_HASH}");
        let first = parse_arguments(&regtest_snapshot_line(&[
            "--regtest-snapshot-anchor",
            &anchor_text,
        ]))
        .unwrap()
        .regtest_snapshot_anchor
        .unwrap();
        let written = format!(
            "{}:{}:{}",
            first.base_height(),
            first.base_block_hash(),
            first.hash_serialized().to_display_hex()
        );

        let second = parse_arguments(&regtest_snapshot_line(&[
            "--regtest-snapshot-anchor",
            &written,
        ]))
        .unwrap()
        .regtest_snapshot_anchor
        .unwrap();

        assert_eq!(first, second);
    }

    /// `SwiftSync`'s three options, read as given; the own-records window 0 by default.
    #[test]
    fn passing_swiftsync_reads_its_hints_servers_and_window() {
        let line = regtest_snapshot_line(&[
            "--swiftsync-hints",
            "/data/regtest-299.hints",
            "--swiftsync-server",
            "127.0.0.1:39410",
            "--swiftsync-server",
            "127.0.0.1:39411",
            "--swiftsync-own-records",
            "6",
        ]);
        let without_window = regtest_snapshot_line(&[
            "--swiftsync-hints",
            "/data/regtest-299.hints",
            "--swiftsync-server",
            "127.0.0.1:39410",
        ]);

        let read = parse_arguments(&line).unwrap().swiftsync.unwrap();
        let default_window = parse_arguments(&without_window).unwrap().swiftsync.unwrap();

        assert_eq!(read.hints_file, PathBuf::from("/data/regtest-299.hints"));
        assert_eq!(
            read.servers,
            vec![
                "127.0.0.1:39410".parse::<SocketAddr>().unwrap(),
                "127.0.0.1:39411".parse::<SocketAddr>().unwrap()
            ]
        );
        assert_eq!(read.own_records_window, 6);
        assert_eq!(default_window.own_records_window, 0);
    }

    /// A server without hints, or hints without a server, is refused by name.
    #[test]
    fn breaking_swiftsync_options_without_their_companion_are_refused() {
        let server_alone = regtest_snapshot_line(&["--swiftsync-server", "127.0.0.1:39410"]);
        let hints_alone = regtest_snapshot_line(&["--swiftsync-hints", "/data/h"]);

        let server_refusal = parse_arguments(&server_alone).unwrap_err();
        let hints_refusal = parse_arguments(&hints_alone).unwrap_err();

        assert_eq!(
            server_refusal,
            ArgumentError::InvalidValue {
                option: OptionName::SwiftSyncServer,
                value: "127.0.0.1:39410".to_owned(),
                reason: "needs --swiftsync-hints".to_owned(),
            }
        );
        assert_eq!(
            hints_refusal,
            ArgumentError::InvalidValue {
                option: OptionName::SwiftSyncHints,
                value: "/data/h".to_owned(),
                reason: "needs at least one --swiftsync-server".to_owned(),
            }
        );
    }

    /// Without `SwiftSync`'s options, the history is validated as before: no configuration.
    #[test]
    fn neutral_without_swiftsync_options_there_is_no_swiftsync() {
        let read = parse_arguments(&regtest_snapshot_line(&[])).unwrap();

        assert_eq!(read.swiftsync, None);
    }
}
