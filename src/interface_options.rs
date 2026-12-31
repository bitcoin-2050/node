//! The command line of the node's interfaces, named after the options and parsed apart from the
//! sync's ([`crate::arguments`]), which receives the rest.

use std::fmt;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::arguments::PruneTarget;
use crate::coin_store::FilesAtStart;
use crate::fee_estimation::StaleEstimates;
use crate::mempool::arguments::MempoolArguments;
use crate::notify_commands::NotifyCommand;
use crate::old_blocks::OldBlockFetching;
use crate::peer_endpoint::ReachableNetworks;
use crate::rpc::allowed_methods::AllowedMethods;
use crate::rpc::answers::AnswerCheck;
use crate::rpc::auth::COOKIE_FILE_NAME;
use crate::rpc::server::{
    DEFAULT_CONNECTION_COUNT, DEFAULT_SILENCE_LIMIT, DEFAULT_WORK_QUEUE_DEPTH,
    DEFAULT_WORKER_THREADS, RestInterface, SilenceLimit,
};
use crate::sync::SyncTarget;
use crate::system_files::Readers;
use crate::user_agent::OwnUserAgent;
use crate::zmq::{DEFAULT_HIGH_WATER_MARK, PublisherSetting, Topic};

/// What the interface options ask.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct InterfaceOptions {
    /// The RPC port, when served.
    pub rpc_port: Option<u16>,
    /// `--rpcuser`.
    pub rpc_user: Option<String>,
    /// `--rpcpassword`.
    pub rpc_password: Option<String>,
    /// Each `--rpcauth`.
    pub rpc_auths: Vec<String>,
    /// Each `--rpcwhitelist`: see [`InterfaceOptions::allowed_methods`].
    pub rpc_method_lists: Vec<String>,
    /// `--rpcwhitelistdefault`, when given.
    pub restricts_unlisted_users: Option<bool>,
    /// `--bantime`, when given.
    pub default_ban_seconds: Option<i64>,
    /// What the node calls itself, `--uacomment` included, read with the network options.
    pub user_agent: OwnUserAgent,
    /// The networks the node picks its peers on, read with the network options.
    pub reachable_networks: ReachableNetworks,
    /// How old the last block may be for the node to leave its initial download, `--maxtipage`, read with the options of
    /// the chain; `None` for the usual age.
    pub max_tip_age: Option<Duration>,
    /// The threads that validate the blocks, `--par`, read with the options of the validation; `None` for one.
    pub validation_threads: Option<NonZeroUsize>,
    /// Whether the files of the indexes are put together at the start, `--forcecompactdb`, read with the options of the coins.
    pub files_at_start: FilesAtStart,
    /// What the node deletes of its old blocks, `--prune`, as settled with the data directory; `None` when it keeps them all.
    pub prune: Option<PruneTarget>,
    /// Each `--deprecatedrpc`.
    pub deprecated_methods: Vec<String>,
    /// `--rpcdoccheck`.
    pub answer_check: AnswerCheck,
    /// `--signer`.
    pub signer_command: Option<String>,
    /// `--rpccookiefile`.
    pub cookie_file: Option<PathBuf>,
    /// `--rpccookieperms`.
    pub cookie_readers: Readers,
    /// `--rpcthreads`.
    pub worker_threads: Option<usize>,
    /// `--rpcworkqueue`.
    pub work_queue_depth: Option<usize>,
    /// `--rpcmaxconnections`.
    pub rpc_connection_count: Option<u32>,
    /// `--rpcservertimeout`: how long a client may say nothing before its connection is closed.
    pub client_silence_limit: Option<SilenceLimit>,
    /// Each `--rpcallowip`, as given ([`crate::rpc::allow_list`]).
    pub rpc_allow_ips: Vec<String>,
    /// Each `--rpcbind`, as given: listened on only with `--rpcallowip`.
    pub rpc_binds: Vec<String>,
    /// `--rest`.
    pub serves_rest: bool,
    /// `--acceptstalefeeestimates`.
    pub stale_estimates: StaleEstimates,
    /// The options that change nothing without another one that was not given, each with that one.
    pub unused_options: Vec<String>,
    /// Each `--zmqpub…`.
    pub zmq_publishers: Vec<PublisherSetting>,
    /// Each `--ipcbind`, as given: read against the network's data directory when the interfaces
    /// start ([`crate::ipc::address`]).
    pub ipc_binds: Vec<String>,
    /// `--metricsbind`, as given: read when the interfaces start ([`crate::metrics::address`]).
    pub metrics_bind: Option<String>,
    /// The options of the mempool and of the blocks made of it, read by
    /// [`crate::mempool::arguments::split_mempool_arguments`].
    pub mempool: MempoolArguments,
    /// `-blocknotify`, read by [`crate::process_options`].
    pub at_each_block: Option<NotifyCommand>,
    /// `-alertnotify`, read there too.
    pub at_each_warning: Option<NotifyCommand>,
    /// `--txindex`.
    pub transaction_index: IndexSetting,
    /// `--txospenderindex`: which transaction spends each output.
    pub spender_index: IndexSetting,
    /// `--blockfilterindex`: the basic filters (BIP158), the only type the node knows.
    pub block_filter_index: IndexSetting,
    /// `--coinstatsindex`: the statistics of the set of coins after each block.
    pub coin_stats_index: IndexSetting,
    /// `--peerblockfilters`: BIP157's filters served to peers, which needs the index.
    pub peer_block_filters: IndexSetting,
    /// `--addressindex`: where each transaction is, and what each script received and spent
    /// ([`crate::address_index`]).
    pub address_index: IndexSetting,
    /// `--fetcholdblocks`, when given: see [`InterfaceOptions::old_block_fetching`].
    pub fetches_old_blocks: Option<bool>,
    /// `--oldblockspace`, in bytes.
    pub old_block_space_bytes: Option<u64>,
    /// The log's file, when the settings name one (`getrpcinfo`'s `logpath`).
    pub log_path: Option<PathBuf>,
    /// The wallet's options (`--wallet`, `--walletdir`, `--disablewallet`, fees), split by
    /// [`crate::wallet::arguments::split_wallet_arguments`].
    pub wallet: crate::wallet::arguments::WalletArguments,
}

/// Whether an index is kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum IndexSetting {
    /// Not kept: the default.
    #[default]
    Disabled,
    /// Kept.
    Enabled,
}

/// Why the indexes asked cannot start, with the start-up error where the node has one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IndexRefusal {
    /// `-txindex` with `-prune`: the index points into blocks that would be gone.
    TransactionIndexWithPruning,
    /// `-txospenderindex` with `-prune`: for the same reason.
    SpenderIndexWithPruning,
    /// `-peerblockfilters` without `-blockfilterindex`: "Cannot set -peerblockfilters without
    /// -blockfilterindex."
    PeerBlockFiltersWithoutIndex,
    /// `-addressindex` with a named tip: only a node that follows the chain keeps it.
    AddressIndexToANamedTip,
}

impl fmt::Display for IndexRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IndexRefusal::TransactionIndexWithPruning => {
                write!(
                    formatter,
                    "Error: Prune mode is incompatible with -txindex."
                )
            }
            IndexRefusal::SpenderIndexWithPruning => {
                write!(
                    formatter,
                    "Error: Prune mode is incompatible with -txospenderindex."
                )
            }
            IndexRefusal::PeerBlockFiltersWithoutIndex => write!(
                formatter,
                "Error: Cannot set -peerblockfilters without -blockfilterindex."
            ),
            IndexRefusal::AddressIndexToANamedTip => write!(
                formatter,
                "Error: -addressindex is kept by a node that follows the chain, without -tip-height nor -tip-hash."
            ),
        }
    }
}

impl std::error::Error for IndexRefusal {}

/// Why an interface option is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InterfaceOptionError {
    /// An option given last, without its value.
    MissingValue { option: String },
    /// A value that does not read.
    InvalidValue { option: String, value: String },
    /// An address whose port does not read.
    InvalidPort { option: String, value: String },
    /// A block filter that the node does not know.
    UnknownFilterType { name: String },
    /// An RPC server that nobody could call.
    NoRpcConnection,
}

impl fmt::Display for InterfaceOptionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            InterfaceOptionError::MissingValue { option } => {
                write!(formatter, "{option} needs a value")
            }
            InterfaceOptionError::InvalidValue { option, value } => {
                write!(formatter, "{option}: invalid value {value:?}")
            }
            InterfaceOptionError::InvalidPort { option, value } => {
                write!(formatter, "Invalid port specified in {option}: '{value}'")
            }
            InterfaceOptionError::UnknownFilterType { name } => {
                write!(formatter, "Unknown -blockfilterindex value {name}.")
            }
            InterfaceOptionError::NoRpcConnection => formatter.write_str(
                "-rpcmaxconnections must be greater than zero. Use -server=0 to disable HTTP.",
            ),
        }
    }
}

impl std::error::Error for InterfaceOptionError {}

impl InterfaceOptions {
    /// Whether any interface is served.
    #[must_use]
    pub fn is_serving(&self) -> bool {
        self.rpc_port.is_some()
            || !self.zmq_publishers.is_empty()
            || self.at_each_block.is_some()
            || self.at_each_warning.is_some()
    }

    /// Whether something has to run beside the follower: an interface, or the address index, which misses
    /// for good a block it was not given.
    #[must_use]
    pub fn needs_launch(&self) -> bool {
        self.is_serving() || self.address_index == IndexSetting::Enabled
    }

    /// The REST setting.
    #[must_use]
    pub fn rest(&self) -> RestInterface {
        if self.serves_rest {
            RestInterface::Enabled
        } else {
            RestInterface::Disabled
        }
    }

    /// What each user may call.
    #[must_use]
    pub fn allowed_methods(&self) -> AllowedMethods {
        AllowedMethods::of_options(&self.rpc_method_lists, self.restricts_unlisted_users)
    }

    /// The worker threads, the default when not given.
    #[must_use]
    pub fn worker_threads(&self) -> usize {
        self.worker_threads.unwrap_or(DEFAULT_WORKER_THREADS)
    }

    /// The work queue's depth, the default when not given.
    #[must_use]
    pub fn work_queue_depth(&self) -> usize {
        self.work_queue_depth.unwrap_or(DEFAULT_WORK_QUEUE_DEPTH)
    }

    /// The connections served at once, the default when not given.
    #[must_use]
    pub fn rpc_connection_count(&self) -> usize {
        self.rpc_connection_count
            .map_or(DEFAULT_CONNECTION_COUNT, |count| {
                usize::try_from(count).unwrap_or(usize::MAX)
            })
    }

    /// How long a client may say nothing, the default when not given.
    #[must_use]
    pub fn client_silence_limit(&self) -> SilenceLimit {
        self.client_silence_limit.unwrap_or(DEFAULT_SILENCE_LIMIT)
    }

    /// Whether a block the node deleted is asked of its peers when somebody wants it: as
    /// `-fetcholdblocks` says, and by default when the addresses are indexed, whose transactions are
    /// in those blocks.
    #[must_use]
    pub fn old_block_fetching(&self) -> OldBlockFetching {
        let is_indexing_addresses = self.address_index == IndexSetting::Enabled;
        if self.fetches_old_blocks.unwrap_or(is_indexing_addresses) {
            OldBlockFetching::Automatic
        } else {
            OldBlockFetching::ByHand
        }
    }

    /// The disk the old blocks take at most.
    #[must_use]
    pub fn old_block_space_bytes(&self) -> u64 {
        self.old_block_space_bytes
            .unwrap_or(crate::old_blocks::DEFAULT_SPACE_BYTES)
    }

    /// The address index asked, checked against how far the node goes.
    ///
    /// # Errors
    ///
    /// [`IndexRefusal::AddressIndexToANamedTip`].
    pub fn check_address_index(&self, target: SyncTarget) -> Result<(), IndexRefusal> {
        match (self.address_index, target) {
            (IndexSetting::Enabled, SyncTarget::Tip(_)) => {
                Err(IndexRefusal::AddressIndexToANamedTip)
            }
            (IndexSetting::Enabled, SyncTarget::BestChain) | (IndexSetting::Disabled, _) => Ok(()),
        }
    }

    /// The indexes asked, checked against pruning.
    ///
    /// # Errors
    ///
    /// [`IndexRefusal`].
    pub fn check_indexes(&self, prune: Option<PruneTarget>) -> Result<(), IndexRefusal> {
        let serves_filters_without_index = self.peer_block_filters == IndexSetting::Enabled
            && self.block_filter_index == IndexSetting::Disabled;
        if serves_filters_without_index {
            return Err(IndexRefusal::PeerBlockFiltersWithoutIndex);
        }
        let indexes_pruned_transactions =
            self.transaction_index == IndexSetting::Enabled && prune.is_some();
        if indexes_pruned_transactions {
            return Err(IndexRefusal::TransactionIndexWithPruning);
        }
        if self.spender_index == IndexSetting::Enabled && prune.is_some() {
            return Err(IndexRefusal::SpenderIndexWithPruning);
        }
        Ok(())
    }

    /// The cookie's path: the one given, or `.cookie` beside `state_file`.
    #[must_use]
    pub fn cookie_path(&self, state_file: &Path) -> PathBuf {
        if let Some(path) = &self.cookie_file {
            return path.clone();
        }
        let directory = state_file.parent().unwrap_or_else(|| Path::new("."));
        directory.join(COOKIE_FILE_NAME)
    }
}

/// The topic a `--zmqpub…` option names, and whether it is the high-water mark's.
fn zmq_option(flag: &str) -> Option<(Topic, bool)> {
    let rest = flag.strip_prefix("--zmqpub")?;
    for topic in Topic::ALL {
        if rest == topic.name() {
            return Some((topic, false));
        }
        if rest.strip_suffix("hwm") == Some(topic.name()) {
            return Some((topic, true));
        }
    }
    None
}

/// Takes the interface options out of `arguments`; returns them and the rest, in order.
///
/// # Errors
///
/// [`InterfaceOptionError`].
pub fn split_interface_arguments(
    arguments: &[String],
) -> Result<(InterfaceOptions, Vec<String>), InterfaceOptionError> {
    let mut options = InterfaceOptions::default();
    let mut rest = Vec::new();
    let mut high_water_marks: Vec<(Topic, usize, String)> = Vec::new();
    let mut words = arguments.iter();
    while let Some(word) = words.next() {
        if word == "--rest" {
            options.serves_rest = true;
            continue;
        }
        if word == STALE_ESTIMATES_OPTION {
            options.stale_estimates = StaleEstimates::Accepted;
            continue;
        }
        let is_interface_option = word.starts_with("--rpc")
            || word.starts_with("--zmqpub")
            || word == IPC_BIND_OPTION
            || word == DEPRECATED_RPC_OPTION
            || word == SIGNER_OPTION
            || word == BAN_TIME_OPTION
            || word == METRICS_BIND_OPTION
            || INDEX_OPTIONS.contains(&word.as_str());
        if !is_interface_option {
            rest.push(word.clone());
            continue;
        }
        let value = words
            .next()
            .ok_or_else(|| InterfaceOptionError::MissingValue {
                option: word.clone(),
            })?;
        take_option(&mut options, &mut high_water_marks, word, value)?;
    }
    apply_high_water_marks(&mut options, high_water_marks);
    Ok((options, rest))
}

/// `-acceptstalefeeestimates`.
const STALE_ESTIMATES_OPTION: &str = "--acceptstalefeeestimates";
/// `-deprecatedrpc`.
const DEPRECATED_RPC_OPTION: &str = "--deprecatedrpc";
/// `-signer`.
const SIGNER_OPTION: &str = "--signer";
/// `-rpcservertimeout`, in seconds.
const SERVER_TIMEOUT_OPTION: &str = "--rpcservertimeout";
/// `-rpcmaxconnections`.
const RPC_CONNECTIONS_OPTION: &str = "--rpcmaxconnections";
/// `-bantime`.
const BAN_TIME_OPTION: &str = "--bantime";
/// `-ipcbind`.
const IPC_BIND_OPTION: &str = "--ipcbind";
/// `-metricsbind`.
const METRICS_BIND_OPTION: &str = "--metricsbind";
/// `-txindex`.
const TRANSACTION_INDEX_OPTION: &str = "--txindex";
/// `-txospenderindex`.
const SPENDER_INDEX_OPTION: &str = "--txospenderindex";
/// `-blockfilterindex`.
const BLOCK_FILTER_INDEX_OPTION: &str = "--blockfilterindex";
/// `-coinstatsindex`.
const COIN_STATS_INDEX_OPTION: &str = "--coinstatsindex";
/// `-peerblockfilters`.
const PEER_BLOCK_FILTERS_OPTION: &str = "--peerblockfilters";
/// `-addressindex`.
const ADDRESS_INDEX_OPTION: &str = "--addressindex";
/// `-fetcholdblocks`.
const FETCH_OLD_BLOCKS_OPTION: &str = "--fetcholdblocks";
/// `-oldblockspace`, in mebibytes, and the least it may be: a few of the largest blocks.
const OLD_BLOCK_SPACE_OPTION: &str = "--oldblockspace";
const LEAST_OLD_BLOCK_SPACE_MEBIBYTES: u64 = 16;
/// The options about the indexes and the old blocks that this module takes out of the command line.
const INDEX_OPTIONS: [&str; 8] = [
    TRANSACTION_INDEX_OPTION,
    SPENDER_INDEX_OPTION,
    BLOCK_FILTER_INDEX_OPTION,
    COIN_STATS_INDEX_OPTION,
    PEER_BLOCK_FILTERS_OPTION,
    ADDRESS_INDEX_OPTION,
    FETCH_OLD_BLOCKS_OPTION,
    OLD_BLOCK_SPACE_OPTION,
];
const BYTES_PER_MEBIBYTE: u64 = 1024 * 1024;
/// The one filter type the node knows.
const BASIC_FILTER_TYPE_NAME: &str = "basic";

/// `0` or `1`.
fn switch_of(flag: &str, value: &str) -> Result<IndexSetting, InterfaceOptionError> {
    match value {
        "0" => Ok(IndexSetting::Disabled),
        "1" => Ok(IndexSetting::Enabled),
        _ => Err(invalid(flag, value)),
    }
}

/// `-rpcdoccheck`.
fn answer_check_of(flag: &str, value: &str) -> Result<AnswerCheck, InterfaceOptionError> {
    let check = match switch_of(flag, value)? {
        IndexSetting::Enabled => AnswerCheck::Made,
        IndexSetting::Disabled => AnswerCheck::LeftOut,
    };
    Ok(check)
}

/// `-rpccookieperms`: `owner`, `group` or `all`.
fn readers_of(flag: &str, value: &str) -> Result<Readers, InterfaceOptionError> {
    Readers::named(value).ok_or_else(|| invalid(flag, value))
}

/// `-oldblockspace`, read in mebibytes.
fn old_block_space_of(flag: &str, value: &str) -> Result<u64, InterfaceOptionError> {
    let mebibytes: u64 = value.parse().map_err(|_number| invalid(flag, value))?;
    if mebibytes < LEAST_OLD_BLOCK_SPACE_MEBIBYTES {
        return Err(invalid(flag, value));
    }
    mebibytes
        .checked_mul(BYTES_PER_MEBIBYTE)
        .ok_or_else(|| invalid(flag, value))
}

/// `-blockfilterindex`: `1` (or empty) for every type, `0` for none, or a type's name, `basic`
/// being the only one.
fn block_filter_index_of(value: &str) -> Result<IndexSetting, InterfaceOptionError> {
    match value {
        "" | "1" | BASIC_FILTER_TYPE_NAME => Ok(IndexSetting::Enabled),
        "0" => Ok(IndexSetting::Disabled),
        name => Err(InterfaceOptionError::UnknownFilterType {
            name: name.to_owned(),
        }),
    }
}

fn invalid(option: &str, value: &str) -> InterfaceOptionError {
    InterfaceOptionError::InvalidValue {
        option: option.to_owned(),
        value: value.to_owned(),
    }
}

fn is_on(flag: &str, value: &str) -> Result<bool, InterfaceOptionError> {
    Ok(switch_of(flag, value)? == IndexSetting::Enabled)
}

fn take_option(
    options: &mut InterfaceOptions,
    high_water_marks: &mut Vec<(Topic, usize, String)>,
    flag: &str,
    value: &str,
) -> Result<(), InterfaceOptionError> {
    match flag {
        "--rpcport" => {
            options.rpc_port = Some(value.parse().map_err(|_port| invalid(flag, value))?);
        }
        "--rpcuser" => options.rpc_user = Some(value.to_owned()),
        "--rpcpassword" => options.rpc_password = Some(value.to_owned()),
        "--rpcauth" => options.rpc_auths.push(value.to_owned()),
        "--rpcwhitelist" => options.rpc_method_lists.push(value.to_owned()),
        "--rpcwhitelistdefault" => options.restricts_unlisted_users = Some(is_on(flag, value)?),
        "--rpcdoccheck" => options.answer_check = answer_check_of(flag, value)?,
        DEPRECATED_RPC_OPTION => options.deprecated_methods.push(value.to_owned()),
        SERVER_TIMEOUT_OPTION => {
            let seconds = value.parse().map_err(|_number| invalid(flag, value))?;
            options.client_silence_limit = Some(SilenceLimit::of_seconds(seconds));
        }
        BAN_TIME_OPTION => {
            let seconds = value.parse().map_err(|_number| invalid(flag, value))?;
            options.default_ban_seconds = Some(seconds);
        }
        SIGNER_OPTION => options.signer_command = Some(value.to_owned()),
        IPC_BIND_OPTION => options.ipc_binds.push(value.to_owned()),
        METRICS_BIND_OPTION => options.metrics_bind = Some(value.to_owned()),
        "--rpccookiefile" => options.cookie_file = Some(PathBuf::from(value)),
        "--rpccookieperms" => options.cookie_readers = readers_of(flag, value)?,
        "--rpcthreads" => {
            options.worker_threads = Some(value.parse().map_err(|_count| invalid(flag, value))?);
        }
        RPC_CONNECTIONS_OPTION => {
            let count: i64 = value.parse().map_err(|_count| invalid(flag, value))?;
            let count = u32::try_from(count).ok().filter(|count| *count > 0);
            options.rpc_connection_count =
                Some(count.ok_or(InterfaceOptionError::NoRpcConnection)?);
        }
        "--rpcallowip" => options.rpc_allow_ips.push(value.to_owned()),
        "--rpcbind" => options.rpc_binds.push(value.to_owned()),
        "--rpcworkqueue" => {
            options.work_queue_depth = Some(value.parse().map_err(|_count| invalid(flag, value))?);
        }
        _ if INDEX_OPTIONS.contains(&flag) => take_index_option(options, flag, value)?,
        _ => take_zmq_option(options, high_water_marks, flag, value)?,
    }
    Ok(())
}

/// One of the options that start with `--zmqpub`.
fn take_zmq_option(
    options: &mut InterfaceOptions,
    high_water_marks: &mut Vec<(Topic, usize, String)>,
    flag: &str,
    value: &str,
) -> Result<(), InterfaceOptionError> {
    let (topic, is_high_water_mark) = zmq_option(flag).ok_or_else(|| invalid(flag, value))?;
    if is_high_water_mark {
        let mark: i64 = value.parse().map_err(|_count| invalid(flag, value))?;
        // Below zero, the usual one stays.
        let mark = usize::try_from(mark).unwrap_or(DEFAULT_HIGH_WATER_MARK);
        high_water_marks.push((topic, mark, flag.to_owned()));
        return Ok(());
    }
    let invalid_port = |_invalid_port| InterfaceOptionError::InvalidPort {
        option: flag.to_owned(),
        value: value.to_owned(),
    };
    options.zmq_publishers.push(PublisherSetting {
        topic,
        address: value.parse().map_err(invalid_port)?,
        high_water_mark: DEFAULT_HIGH_WATER_MARK,
    });
    Ok(())
}

/// One of [`INDEX_OPTIONS`].
fn take_index_option(
    options: &mut InterfaceOptions,
    flag: &str,
    value: &str,
) -> Result<(), InterfaceOptionError> {
    match flag {
        TRANSACTION_INDEX_OPTION => options.transaction_index = switch_of(flag, value)?,
        SPENDER_INDEX_OPTION => options.spender_index = switch_of(flag, value)?,
        BLOCK_FILTER_INDEX_OPTION => {
            options.block_filter_index = block_filter_index_of(value)?;
        }
        COIN_STATS_INDEX_OPTION => options.coin_stats_index = switch_of(flag, value)?,
        PEER_BLOCK_FILTERS_OPTION => {
            options.peer_block_filters = switch_of(flag, value)?;
        }
        ADDRESS_INDEX_OPTION => options.address_index = switch_of(flag, value)?,
        FETCH_OLD_BLOCKS_OPTION => options.fetches_old_blocks = Some(is_on(flag, value)?),
        OLD_BLOCK_SPACE_OPTION => {
            options.old_block_space_bytes = Some(old_block_space_of(flag, value)?);
        }
        _ => return Err(invalid(flag, value)),
    }
    Ok(())
}

fn apply_high_water_marks(
    options: &mut InterfaceOptions,
    high_water_marks: Vec<(Topic, usize, String)>,
) {
    for (topic, mark, flag) in high_water_marks {
        let mut is_published = false;
        for setting in &mut options.zmq_publishers {
            if setting.topic == topic {
                setting.high_water_mark = mark;
                is_published = true;
            }
        }
        if !is_published {
            let address_flag = flag.trim_end_matches("hwm");
            let told = format!("{flag} changes nothing without {address_flag}");
            options.unused_options.push(told);
        }
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{BlockHash, Hash256};
    use bitcoin2050_validation::chain::ChainTip;

    use super::*;

    fn words(text: &str) -> Vec<String> {
        text.split_whitespace().map(str::to_owned).collect()
    }

    #[test]
    fn passing_interface_options_are_taken_out_and_the_rest_kept_in_order() {
        let (options, rest) = split_interface_arguments(&words(
            "--chain regtest --rpcport 18999 --rest --peer 127.0.0.1:1 --zmqpubrawblock tcp://127.0.0.1:28332 --state-file x",
        ))
        .unwrap();
        assert_eq!(options.rpc_port, Some(18_999));
        assert!(options.serves_rest);
        assert_eq!(options.zmq_publishers.len(), 1);
        assert_eq!(
            rest,
            words("--chain regtest --peer 127.0.0.1:1 --state-file x")
        );
    }

    #[test]
    fn passing_each_ipcbind_is_kept_in_order() {
        let (options, rest) = split_interface_arguments(&words(
            "--ipcbind unix --chain regtest --ipcbind unix:/run/mine.sock",
        ))
        .unwrap();
        assert_eq!(
            options.ipc_binds,
            vec!["unix".to_owned(), "unix:/run/mine.sock".to_owned()]
        );
        assert_eq!(rest, words("--chain regtest"));
    }

    #[test]
    fn breaking_bad_values_are_refused() {
        assert!(matches!(
            split_interface_arguments(&words("--rpcport x")),
            Err(InterfaceOptionError::InvalidValue { .. })
        ));
        assert!(matches!(
            split_interface_arguments(&words("--rpcport")),
            Err(InterfaceOptionError::MissingValue { .. })
        ));
        let without_a_port = split_interface_arguments(&words("--zmqpubrawtx tcp://moon"));
        assert_eq!(
            without_a_port.unwrap_err().to_string(),
            "Invalid port specified in --zmqpubrawtx: 'tcp://moon'"
        );
    }

    #[test]
    fn passing_a_topic_is_published_at_any_address() {
        for address in ["tcp://0.0.0.0:28333", "tcp://*:28333", "tcp://[::1]:28333"] {
            let given = words(&format!("--zmqpubrawtx {address}"));

            let (options, _rest) = split_interface_arguments(&given).unwrap();

            let listed: Vec<String> = options
                .zmq_publishers
                .iter()
                .map(|setting| setting.address.to_string())
                .collect();
            assert_eq!(listed, [address]);
        }
    }

    fn high_water_marks_of(text: &str) -> Vec<usize> {
        let (options, _rest) = split_interface_arguments(&words(text)).unwrap();
        let settings = options.zmq_publishers.iter();
        settings.map(|setting| setting.high_water_mark).collect()
    }

    /// The mark is the topic's: each of its addresses has it, and no other topic's.
    #[test]
    fn derived_a_high_water_mark_applies_to_every_address_of_its_topic() {
        let marks = high_water_marks_of(
            "--zmqpubhashtx tcp://127.0.0.1:1 --zmqpubrawtx tcp://127.0.0.1:1 --zmqpubhashtxhwm 7 --zmqpubhashtx tcp://127.0.0.1:2",
        );

        assert_eq!(marks, [7, DEFAULT_HIGH_WATER_MARK, 7]);
    }

    #[test]
    fn neutral_a_high_water_mark_below_zero_leaves_the_usual_one() {
        let marks = high_water_marks_of("--zmqpubhashtx tcp://127.0.0.1:1 --zmqpubhashtxhwm -5");

        assert_eq!(marks, [DEFAULT_HIGH_WATER_MARK]);
    }

    /// The line of the address was taken out of the file, not that of the mark: nothing is published, and nothing is wrong.
    #[test]
    fn neutral_a_mark_without_the_address_of_its_topic_changes_nothing_and_is_told() {
        let (options, _) = split_interface_arguments(&words("--zmqpubrawtxhwm 5")).unwrap();
        assert_eq!(options.zmq_publishers, []);
        assert_eq!(
            options.unused_options,
            ["--zmqpubrawtxhwm changes nothing without --zmqpubrawtx"]
        );
    }

    #[test]
    fn neutral_without_interface_options_nothing_is_served() {
        let (options, rest) = split_interface_arguments(&words("--chain regtest")).unwrap();
        assert!(!options.is_serving());
        assert_eq!(rest, words("--chain regtest"));
        assert_eq!(options.worker_threads(), DEFAULT_WORKER_THREADS);
    }

    /// A test asks for the check, whatever the node was built for, and an operator may turn it off.
    #[test]
    fn passing_the_check_of_the_answers_is_turned_on_and_off() {
        let check_of = |value: &str| {
            let given = ["--rpcdoccheck", value].map(str::to_owned);
            split_interface_arguments(&given).map(|(options, _rest)| options.answer_check)
        };

        assert_eq!(check_of("1"), Ok(AnswerCheck::Made));
        assert_eq!(check_of("0"), Ok(AnswerCheck::LeftOut));
        assert_eq!(check_of("yes"), Err(invalid("--rpcdoccheck", "yes")));
    }

    #[test]
    fn passing_the_old_blocks_have_their_options() {
        let (options, rest) = split_interface_arguments(&words(
            "--fetcholdblocks 1 --chain regtest --oldblockspace 32",
        ))
        .unwrap();
        assert_eq!(options.old_block_fetching(), OldBlockFetching::Automatic);
        assert_eq!(options.old_block_space_bytes(), 32 * 1024 * 1024);
        assert_eq!(rest, words("--chain regtest"));
    }

    #[test]
    fn breaking_a_space_too_small_for_a_block_is_refused() {
        for value in ["0", "15", "-1", "x", "99999999999999999"] {
            let given = format!("--oldblockspace {value}");
            assert_eq!(
                split_interface_arguments(&words(&given)).unwrap_err(),
                InterfaceOptionError::InvalidValue {
                    option: "--oldblockspace".to_owned(),
                    value: value.to_owned(),
                }
            );
        }
    }

    /// Without any interface, the index still takes each block: one it misses is lost for it.
    #[test]
    fn derived_the_address_index_runs_without_any_interface() {
        let (options, _rest) = split_interface_arguments(&words("--addressindex 1")).unwrap();
        assert!(!options.is_serving());
        assert!(options.needs_launch());
        assert!(!InterfaceOptions::default().needs_launch());
    }

    #[test]
    fn breaking_the_address_index_up_to_a_named_tip_is_refused() {
        let named = SyncTarget::Tip(ChainTip {
            height: 5,
            block_hash: BlockHash::from_hash(Hash256::ZERO),
        });
        let (asked, _rest) = split_interface_arguments(&words("--addressindex 1")).unwrap();
        assert_eq!(
            asked.check_address_index(named),
            Err(IndexRefusal::AddressIndexToANamedTip)
        );
        assert_eq!(asked.check_address_index(SyncTarget::BestChain), Ok(()));
        let without = InterfaceOptions::default();
        assert_eq!(without.check_address_index(named), Ok(()));
    }

    #[test]
    fn neutral_by_default_no_peer_is_asked_for_an_old_block() {
        assert_eq!(
            InterfaceOptions::default().old_block_fetching(),
            OldBlockFetching::ByHand
        );
    }

    /// The addresses' transactions are in the old blocks: their index has them asked for, unless told
    /// otherwise.
    #[test]
    fn derived_the_address_index_has_the_old_blocks_asked_for() {
        let fetching_of = |text: &str| {
            let (options, _rest) = split_interface_arguments(&words(text)).unwrap();
            options.old_block_fetching()
        };
        assert_eq!(fetching_of("--addressindex 1"), OldBlockFetching::Automatic);
        assert_eq!(
            fetching_of("--addressindex 1 --fetcholdblocks 0"),
            OldBlockFetching::ByHand
        );
    }

    /// Told not to, on the line after the one that asks: the last word counts.
    #[test]
    fn derived_the_last_word_on_the_old_blocks_counts() {
        let asked = "--fetcholdblocks 1 --fetcholdblocks 0";
        let (options, _rest) = split_interface_arguments(&words(asked)).unwrap();
        assert_eq!(options.old_block_fetching(), OldBlockFetching::ByHand);
    }

    #[test]
    fn inverse_the_cookie_sits_beside_the_state_file_unless_named() {
        let options = InterfaceOptions::default();
        assert_eq!(
            options.cookie_path(Path::new("/data/utxo-set.bin")),
            PathBuf::from("/data/.cookie")
        );
        let named = InterfaceOptions {
            cookie_file: Some(PathBuf::from("/c")),
            ..InterfaceOptions::default()
        };
        assert_eq!(
            named.cookie_path(Path::new("/data/utxo-set.bin")),
            PathBuf::from("/c")
        );
    }

    #[test]
    fn derived_a_high_water_mark_applies_to_its_topic() {
        let (options, _rest) = split_interface_arguments(&words(
            "--zmqpubhashtx tcp://127.0.0.1:1 --zmqpubhashtxhwm 7",
        ))
        .unwrap();
        assert_eq!(
            options
                .zmq_publishers
                .first()
                .map(|setting| setting.high_water_mark),
            Some(7)
        );
        assert_eq!(
            zmq_option("--zmqpubsequence"),
            Some((Topic::Sequence, false))
        );
    }

    /// `--txindex 1` with `--prune`: the start-up error, word for word.
    #[test]
    fn breaking_a_transaction_index_with_pruning_is_refused() {
        let (options, _) = split_interface_arguments(&words("--txindex 1 --chain main")).unwrap();
        let refusal = options
            .check_indexes(Some(PruneTarget::new(550).unwrap()))
            .unwrap_err();
        assert_eq!(refusal, IndexRefusal::TransactionIndexWithPruning);
        assert_eq!(
            refusal.to_string(),
            "Error: Prune mode is incompatible with -txindex."
        );
    }

    /// `--txindex 1` without pruning is kept.
    #[test]
    fn passing_a_transaction_index_without_pruning_is_kept() {
        let (options, _) = split_interface_arguments(&words("--txindex 1")).unwrap();
        assert_eq!(options.transaction_index, IndexSetting::Enabled);
        assert_eq!(options.check_indexes(None), Ok(()));
    }

    /// `--peerblockfilters 1` is taken out of the command line with the index it needs, nothing
    /// left for the sync's parser, which refused it as unknown before.
    #[test]
    fn breaking_peer_block_filters_on_the_command_line_are_taken_not_left_unknown() {
        let (options, rest) = split_interface_arguments(&words(
            "--blockfilterindex 1 --peerblockfilters 1 --chain regtest",
        ))
        .unwrap();

        assert_eq!(options.peer_block_filters, IndexSetting::Enabled);
        assert_eq!(options.block_filter_index, IndexSetting::Enabled);
        assert_eq!(rest, words("--chain regtest"));
        assert_eq!(options.check_indexes(None), Ok(()));
    }

    /// Without `--txindex`, or with `--txindex 0`, pruning is fine.
    #[test]
    fn neutral_no_transaction_index_lets_the_node_prune() {
        let (options, _) = split_interface_arguments(&words("--txindex 0")).unwrap();
        let prune = Some(PruneTarget::manual());
        assert_eq!(options.check_indexes(prune), Ok(()));
        assert_eq!(InterfaceOptions::default().check_indexes(prune), Ok(()));
    }

    /// `--blockfilterindex` reads the values: `1`, `basic`, `0`; an unknown type is refused.
    #[test]
    fn inverse_the_block_filter_index_switches_on_and_off() {
        for (value, expected) in [
            ("1", IndexSetting::Enabled),
            ("basic", IndexSetting::Enabled),
            ("0", IndexSetting::Disabled),
        ] {
            let line = words(&format!("--blockfilterindex {value} --chain regtest"));
            let (options, rest) = split_interface_arguments(&line).unwrap();
            assert_eq!(options.block_filter_index, expected, "{value}");
            assert_eq!(rest, words("--chain regtest"));
        }
        assert!(split_interface_arguments(&words("--blockfilterindex extended")).is_err());
    }

    /// A filter that the node does not know is named in the message, with the option.
    #[test]
    fn breaking_an_unknown_block_filter_is_named() {
        let refusal = split_interface_arguments(&words("--blockfilterindex extended")).unwrap_err();
        assert_eq!(
            refusal.to_string(),
            "Unknown -blockfilterindex value extended."
        );
    }
}
