//! What the RPC and REST methods read: the published chain, the follower's requests, the mining
//! service and the mempool, the node's facts, and its life cycle.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use crate::ban_list::DEFAULT_BAN_SECONDS;
use crate::chain::ChainName;
use crate::external_signer::SignerProgram;
use crate::fee_estimation::SharedFeeEstimator;
use crate::logging::DEFAULT_LOG_FILE_NAME;
use crate::mempool::service::MempoolClient;
use crate::mining::MiningService;
use crate::old_blocks::waiting_calls::WaitingCalls;
use crate::old_blocks::{OldBlockAsking, OldBlockFetching};
use crate::private_broadcast::PrivateBroadcast;
use crate::rpc::allowed_methods::AllowedMethods;
use crate::rpc::answers::AnswerCheck;
use crate::rpc::methods::control::STOP_METHOD;
use crate::rpc::running_scan::RunningScan;
use crate::rpc::server::DEFAULT_WORKER_THREADS;
use crate::services::chain_view::PublishedChain;
use crate::services::requests::LocalRequests;
use crate::tx_relay::TransactionRelayMode;
use crate::user_agent::OwnUserAgent;

/// The node's warm-up text, before its chain is first published
pub const INITIAL_SYNC_STATUS: &str = "Synchronizing the chain with the peers...";
/// The same once `stop` was called, until the node is gone.
const SHUTDOWN_STATUS: &str = "Shutting down...";

/// A ZMQ publisher, as `getzmqnotifications` lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZmqPublisherFacts {
    /// Its topic's notification name (`pubhashblock`, …).
    pub notification: String,
    pub address: String,
    pub high_water_mark: u64,
}

/// The node's services, for the methods.
pub struct RpcContext {
    /// The chain, as the follower publishes it.
    pub chain: PublishedChain,
    /// The way to the follower.
    pub requests: LocalRequests,
    /// The template path, on the chains it serves.
    pub mining: Option<Arc<MiningService>>,
    /// The mempool: read through its shared lock, written through the node's loop.
    pub mempool: Option<MempoolClient>,
    /// The payments sent without saying where they come from (`-privatebroadcast`).
    pub(crate) private_broadcast: Option<PrivateBroadcast>,
    /// Whose payments the node takes (`-blocksonly`).
    pub(crate) relay_mode: TransactionRelayMode,
    /// When the node started, by the clock that nobody moves: a time set by hand makes it no older.
    pub started_at: Instant,
    pub zmq_publishers: Vec<ZmqPublisherFacts>,
    /// The wallets, unless disabled (`-disablewallet`): the wallet methods then answer "Method not
    /// found".
    pub wallets: Option<Arc<crate::wallet::context::WalletContext>>,
    /// The fee estimators, when the node estimates fees.
    pub fee_estimator: Option<SharedFeeEstimator>,
    /// Set by `stop`.
    stop_requested: Arc<AtomicBool>,
    /// The log's file (`getrpcinfo`'s `logpath`): `debug.log` in the data directory by default.
    pub log_path: PathBuf,
    /// The calls running now (`getrpcinfo`'s `active_commands`).
    pub active_calls: ActiveCalls,
    /// The scan of the coins and the one of the block filters, one of each at a time
    /// (`scantxoutset`, `scanblocks`).
    pub(crate) coin_scan: RunningScan,
    pub(crate) filter_scan: RunningScan,
    /// How long `setban` bans when it is not told, in seconds (`-bantime`).
    pub(crate) default_ban_seconds: i64,
    /// What the node calls itself to its peers.
    pub(crate) user_agent: OwnUserAgent,
    /// What each user may call (`-rpcwhitelist`).
    pub(crate) allowed_methods: AllowedMethods,
    /// The commands on their way out that the settings keep (`-deprecatedrpc`).
    pub(crate) deprecated_methods: BTreeSet<String>,
    /// Whether each answer is held to its description.
    pub(crate) answer_check: AnswerCheck,
    /// Where the node keeps what is of its network, `None` for one that keeps nothing.
    pub(crate) data_directory: Option<PathBuf>,
    /// The file that the mempool is written in, `None` for a node that keeps nothing.
    pub(crate) mempool_file: Option<PathBuf>,
    /// The program that drives the hardware wallets (`-signer`).
    pub(crate) signer_program: Option<SignerProgram>,
    /// Whether a block the node deleted is asked of its peers when a call wants it
    /// (`-fetcholdblocks`).
    pub old_block_asking: OldBlockAsking,
    /// The basic block filter index, when kept (`-blockfilterindex`).
    pub block_filter_index: Option<Arc<crate::block_filter_index::BlockFilterIndex>>,
    /// The transaction index, when kept (`-txindex`).
    pub transaction_index: Option<Arc<crate::transaction_index::TransactionIndex>>,
    /// The index of who spends each output, when the node keeps one (`-txospenderindex`).
    pub spender_index: Option<Arc<crate::transaction_index::TransactionIndex>>,
    /// The statistics of the coins after each block, when kept (`-coinstatsindex`).
    pub coin_stats_index: Option<Arc<crate::coin_stats_index::CoinStatsIndex>>,
}

/// The RPC calls running, in the order they started.
#[derive(Debug, Default)]
pub struct ActiveCalls {
    next_number: AtomicU64,
    running: Mutex<BTreeMap<u64, ActiveCall>>,
}

/// One call running: its method and when it started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActiveCall {
    /// The method's name.
    pub method: &'static str,
    /// When the call started.
    pub started_at: Instant,
}

/// A call's place among the running ones, given up when the call ends (`RPCCommandExecution`).
#[derive(Debug)]
pub struct RunningCall<'calls> {
    calls: &'calls ActiveCalls,
    number: u64,
}

impl Drop for RunningCall<'_> {
    fn drop(&mut self) {
        self.calls.lock().remove(&self.number);
    }
}

impl ActiveCalls {
    /// Records a call of `method`, until the returned guard is dropped.
    pub fn start(&self, method: &'static str) -> RunningCall<'_> {
        let number = self.next_number.fetch_add(1, Ordering::Relaxed);
        let call = ActiveCall {
            method,
            started_at: Instant::now(),
        };
        self.lock().insert(number, call);
        RunningCall {
            calls: self,
            number,
        }
    }

    /// The calls running, in the order they started.
    #[must_use]
    pub fn running(&self) -> Vec<ActiveCall> {
        self.lock().values().copied().collect()
    }

    fn lock(&self) -> MutexGuard<'_, BTreeMap<u64, ActiveCall>> {
        // A call that panicked leaves the record whole: entries are only added or removed.
        self.running.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl std::fmt::Debug for RpcContext {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RpcContext")
            .field("chain", &self.chain.chain())
            .finish_non_exhaustive()
    }
}

impl RpcContext {
    /// The services of a node on `chain`.
    #[must_use]
    pub fn new(
        chain: PublishedChain,
        requests: LocalRequests,
        mining: Option<Arc<MiningService>>,
        mempool: Option<MempoolClient>,
    ) -> RpcContext {
        RpcContext {
            chain,
            requests,
            mining,
            mempool,
            private_broadcast: None,
            relay_mode: TransactionRelayMode::Enabled,
            started_at: Instant::now(),
            zmq_publishers: Vec::new(),
            wallets: None,
            fee_estimator: None,
            stop_requested: Arc::new(AtomicBool::new(false)),
            log_path: PathBuf::from(DEFAULT_LOG_FILE_NAME),
            active_calls: ActiveCalls::default(),
            coin_scan: RunningScan::default(),
            filter_scan: RunningScan::default(),
            default_ban_seconds: DEFAULT_BAN_SECONDS,
            user_agent: OwnUserAgent::default(),
            allowed_methods: AllowedMethods::default(),
            deprecated_methods: BTreeSet::new(),
            answer_check: AnswerCheck::default(),
            data_directory: None,
            mempool_file: None,
            signer_program: None,
            old_block_asking: OldBlockAsking {
                fetching: OldBlockFetching::default(),
                waiting: WaitingCalls::among(DEFAULT_WORKER_THREADS),
            },
            block_filter_index: None,
            transaction_index: None,
            spender_index: None,
            coin_stats_index: None,
        }
    }

    /// Whether the peers may give their payments.
    #[must_use]
    pub fn takes_payments_of_peers(&self) -> bool {
        self.mempool.is_some() && self.relay_mode == TransactionRelayMode::Enabled
    }

    /// The chain followed.
    #[must_use]
    pub fn chain_name(&self) -> ChainName {
        self.chain.chain()
    }

    /// The status while the node cannot answer: before the follower publishes its chain and takes
    /// requests, and once it no longer does because the node stops.
    #[must_use]
    pub fn warmup_status(&self) -> Option<String> {
        let is_ready = self.chain.tip().is_some() && self.requests.is_attached();
        if is_ready {
            return None;
        }
        let status = if self.chain.is_shutting_down() {
            SHUTDOWN_STATUS
        } else {
            INITIAL_SYNC_STATUS
        };
        Some(status.to_owned())
    }

    /// Why `method` is not run now ([`RpcContext::warmup_status`]). `stop` is, while the node goes from one session to another: nobody answers for a moment,
    /// and the node stops all the same.
    #[must_use]
    pub fn why_not_run(&self, method: &str) -> Option<String> {
        let is_stop_kept = method == STOP_METHOD && self.requests.keeps_a_stop();
        if is_stop_kept {
            return None;
        }
        self.warmup_status()
    }

    /// Records that `stop` was called.
    pub fn request_stop(&self) {
        self.stop_requested.store(true, Ordering::Release);
    }

    /// What turns true when `stop` is called, for whoever waits meanwhile.
    #[must_use]
    pub(crate) fn stop_handle(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.stop_requested)
    }

    /// Whether `stop` was called.
    #[must_use]
    pub fn is_stop_requested(&self) -> bool {
        self.stop_requested.load(Ordering::Acquire)
    }

    /// Whether whoever walks the whole set of coins has to leave it, for the node to change its coins for those of a snapshot. The walk has their files open, and
    /// Windows gives no other name to a folder that has an open file; elsewhere, it goes on with these files.
    pub(crate) fn has_to_leave_the_coins(&self) -> bool {
        cfg!(windows) && self.requests.snapshot_switch().is_changing_session()
    }

    /// A context on an empty regtest chain, published with its genesis block and attached to no
    /// follower.
    #[cfg(test)]
    pub(crate) fn for_tests() -> RpcContext {
        let chain = regtest_chain_at_genesis();
        let requests = LocalRequests::new();
        let (events, _receiver) = std::sync::mpsc::channel();
        requests.attach(events);
        let mut context = RpcContext::new(chain, requests, None, None);
        context.fee_estimator =
            Some(crate::fee_estimation::tests_support::estimator_after_three_blocks());
        context
    }

    /// A context on `chain`, already published, whose requests go to `events`.
    #[cfg(test)]
    pub(crate) fn for_tests_on(
        chain: PublishedChain,
        events: std::sync::mpsc::Sender<crate::peer_pool::PeerEvent>,
    ) -> RpcContext {
        let requests = LocalRequests::new();
        requests.attach(events);
        RpcContext::new(chain, requests, None, None)
    }

    /// A context whose active chainstate stands on a snapshot, the background chainstate not started: the state right
    /// after `loadtxoutset`.
    #[cfg(test)]
    pub(crate) fn for_tests_on_snapshot(
        base_height: u32,
    ) -> (
        RpcContext,
        crate::services::chainstates::ChainstatesPublication,
    ) {
        let base = bitcoin2050_validation::chain::ChainTip {
            height: base_height,
            block_hash: regtest_chain_at_genesis().tip().unwrap().block_hash,
        };
        let not_started = PublishedChain::new(ChainName::Regtest, None);
        RpcContext::for_tests_on_snapshot_of(base, not_started)
    }

    /// The same, on a snapshot of the block `base`, the background chainstate showing `background_chain`.
    #[cfg(test)]
    pub(crate) fn for_tests_on_snapshot_of(
        base: bitcoin2050_validation::chain::ChainTip,
        background_chain: PublishedChain,
    ) -> (
        RpcContext,
        crate::services::chainstates::ChainstatesPublication,
    ) {
        use crate::chainstate_share::{ChainstateShare, ChainstatesPhase};
        use crate::coins_cache::{CoinsCacheBudget, DbCache};
        use crate::services::chainstates::{ChainstatesPublication, SnapshotChainstates};

        let context = RpcContext::for_tests();
        let sizes = DbCache::from_mebibytes(450).sizes();
        let (active, _background) = ChainstateShare::pair(
            CoinsCacheBudget::of_bytes(sizes.coins_bytes),
            ChainstatesPhase::ActiveInInitialDownload,
        );
        let publication = ChainstatesPublication::with_snapshot(
            sizes,
            SnapshotChainstates {
                base,
                base_chain_transaction_count: Some(2),
                background_chain,
                resumed_height: 0,
                share: active,
            },
        );
        context.chain.publish_chainstates(publication.clone());
        (context, publication)
    }

    /// A context whose follower has not started.
    #[cfg(test)]
    pub(crate) fn for_tests_in_warmup() -> RpcContext {
        let chain = PublishedChain::new(ChainName::Regtest, None);
        RpcContext::new(chain, LocalRequests::new(), None, None)
    }
}

/// The regtest chain, published at its genesis block: what the test contexts serve.
#[cfg(test)]
pub(crate) fn regtest_chain_at_genesis() -> PublishedChain {
    chain_at_genesis(ChainName::Regtest)
}

/// The chain of `name`, published at its genesis block.
#[cfg(test)]
pub(crate) fn chain_at_genesis(name: ChainName) -> PublishedChain {
    use crate::chain_work::ChainWork;
    use crate::services::chain_view::{ChainEntry, ChainPlace};
    let genesis = name.p2p_network().genesis_header();
    let chain = PublishedChain::new(name, None);
    let entry = ChainEntry {
        block_hash: genesis.block_hash(),
        header: genesis,
        height: 0,
        chain_work: ChainWork::of_bits(genesis.bits),
        transaction_count: 1,
        block_position: None,
        undo_position: None,
        place: ChainPlace::Active,
    };
    chain.publish_all(&[entry], Vec::new());
    chain
}

#[cfg(test)]
mod tests {
    use bitcoin2050_validation::chain::ChainTip;

    use super::{ActiveCalls, RpcContext};
    use crate::snapshot_switch::AskedSwitch;
    use crate::sync::NetworkActivity;

    /// Windows alone cannot move the coins while somebody reads them: elsewhere, a walk of an hour is not lost for a snapshot.
    #[test]
    fn neutral_a_walk_of_the_coins_ends_for_a_snapshot_on_windows_alone() {
        let context = RpcContext::for_tests();
        let base = context.chain.tip().unwrap();
        assert!(!context.has_to_leave_the_coins());
        let loading = context.requests.snapshot_switch().start_loading().unwrap();

        loading.ask(AskedSwitch {
            base: ChainTip {
                height: base.height,
                block_hash: base.block_hash,
            },
            activity: NetworkActivity::Active,
        });

        assert_eq!(context.has_to_leave_the_coins(), cfg!(windows));
        drop(loading);
        assert!(!context.has_to_leave_the_coins());
    }

    /// The calls running are listed in the order they started.
    #[test]
    fn passing_running_calls_are_listed_in_the_order_they_started() {
        let calls = ActiveCalls::default();

        let _first = calls.start("getblockchaininfo");
        let _second = calls.start("getrpcinfo");

        let methods: Vec<&str> = calls.running().iter().map(|call| call.method).collect();
        assert_eq!(methods, ["getblockchaininfo", "getrpcinfo"]);
    }

    /// The other way: a call that ends leaves the list, the others stay.
    #[test]
    fn inverse_a_call_that_ends_leaves_the_running_list() {
        let calls = ActiveCalls::default();
        let first = calls.start("help");
        let _second = calls.start("uptime");

        drop(first);

        let methods: Vec<&str> = calls.running().iter().map(|call| call.method).collect();
        assert_eq!(methods, ["uptime"]);
    }
}
