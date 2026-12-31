//! The node's interfaces started for a run, and stopped after it.

use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::address_index::RunningAddressIndex;
use crate::chain::ChainName;
use crate::chain_work::ChainWork;
use crate::coin_store::FilesAtStart;
use crate::external_signer::SignerProgram;
use crate::fee_estimation::{EstimatorSources, SharedFeeEstimator};
use crate::follow::NodeInterfaces;
use crate::interface_options::{IndexSetting, InterfaceOptions};
use crate::ipc::address::{IpcAddressError, parse_ipc_address};
use crate::ipc::{IpcBindError, IpcServer, IpcServices};
use crate::mempool::Mempool;
use crate::mempool::persistence::MEMPOOL_FILE_NAME;
use crate::mempool::service::{MempoolClient, SharedMempool, mempool_channel};
use crate::mempool_runtime::MempoolRuntime;
use crate::metrics::address::{MetricsAddressError, parse_metrics_address};
use crate::metrics::server::MetricsServer;
use crate::mining::MiningService;
use crate::old_blocks::OldBlockAsking;
use crate::old_blocks::store::OldBlockStore;
use crate::old_blocks::waiting_calls::WaitingCalls;
use crate::private_broadcast::PrivateBroadcast;
use crate::rpc::auth::{AuthSetupError, RpcCredentials};
use crate::rpc::context::RpcContext;
use crate::rpc::server::{ListenRules, RpcBindError, RpcServer, ServerSettings, TakenAddress};
use crate::services::block_command::BlockCommand;
use crate::services::chain_view::PublishedChain;
use crate::services::notifications::ChainNotifications;
use crate::services::requests::LocalRequests;
use crate::services::sync_publication::prune_mode_of;
use crate::tip_announcement::MAX_TIP_AGE;
use crate::transaction_index::{LookedForBy, RunningTransactionIndex, TransactionIndex};
use crate::wallet::context::WalletContext;
use crate::wallet::launch::{start_wallets, want_blocks_of_loaded_wallets};
use crate::wallet::news::{NewsBell, RunningNewsReader};
use crate::wallet::notifications::WalletNotifications;
use crate::wallet::relock::RunningRelocker;
use crate::wallet::resubmission::{RunningResubmitter, WalletResubmitter};
use crate::wallet::unread_blocks::hold_unread_blocks;
use crate::zmq::ZmqPublishers;

/// Why the interfaces did not start.
#[derive(Debug)]
pub enum LaunchError {
    /// The credentials could not be set up.
    Credentials(AuthSetupError),
    /// The RPC port could not be bound.
    RpcBind(RpcBindError),
    /// The wallets could not start.
    Wallet(String),
    /// An `-ipcbind` address is refused.
    IpcAddress(IpcAddressError),
    /// An IPC socket could not be listened on.
    IpcBind(IpcBindError),
    /// The block filter index could not open or start (`-blockfilterindex`).
    BlockFilterIndex(crate::block_filter_index::IndexError),
    /// The statistics of the coins could not be kept (`-coinstatsindex`).
    CoinStatsIndex(crate::coin_stats_index::CoinStatsIndexError),
    /// The transaction index could not open or start (`-txindex`).
    TransactionIndex(crate::transaction_index::TransactionIndexError),
    /// The address index could not open or start (`-addressindex`).
    AddressIndex(crate::address_index::IndexError),
    /// The `-metricsbind` address is refused.
    MetricsAddress(MetricsAddressError),
    /// The `-metricsbind` address could not be listened on.
    MetricsBind(std::io::Error),
    /// An `-rpcallowip` value does not read.
    RpcAllowIp(crate::rpc::allow_list::InvalidSubnet),
    /// An `-rpcbind` value does not read.
    RpcBindAddress(crate::rpc::allow_list::InvalidBind),
}

impl std::fmt::Display for LaunchError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LaunchError::Credentials(error) => write!(formatter, "RPC credentials: {error}"),
            LaunchError::RpcBind(error) => write!(formatter, "RPC port: {error}"),
            LaunchError::Wallet(message) => formatter.write_str(message),
            LaunchError::IpcAddress(error) => write!(formatter, "IPC address: {error}"),
            LaunchError::IpcBind(error) => write!(formatter, "{error}"),
            LaunchError::MetricsAddress(error) => write!(formatter, "{error}"),
            LaunchError::MetricsBind(error) => write!(formatter, "-metricsbind address: {error}"),
            LaunchError::BlockFilterIndex(error) => write!(formatter, "{error}"),
            LaunchError::TransactionIndex(error) => write!(formatter, "{error}"),
            LaunchError::CoinStatsIndex(error) => write!(formatter, "{error}"),
            LaunchError::AddressIndex(error) => write!(formatter, "{error}"),
            // What is written once the HTTP server refused to start.
            LaunchError::RpcAllowIp(error) => write!(
                formatter,
                "{error}\nError: Unable to start HTTP server. See debug log for details."
            ),
            LaunchError::RpcBindAddress(error) => write!(formatter, "{error}"),
        }
    }
}

impl std::error::Error for LaunchError {}

/// The interfaces running beside the follower.
#[derive(Debug)]
pub struct RunningInterfaces {
    server: Option<RpcServer>,
    ipc: Option<IpcServer>,
    /// The thread that gives the measures (`-metricsbind`).
    metrics: Option<MetricsServer>,
    credentials: RpcCredentials,
    /// The RPC server's address, when served.
    pub rpc_address: Option<SocketAddr>,
    /// The ZMQ publishers, when any.
    pub zmq: Option<Arc<ZmqPublishers>>,
    /// The IPC sockets listened on (`-ipcbind`).
    pub ipc_sockets: Vec<PathBuf>,
    /// The block filter index's thread, when kept (`-blockfilterindex`).
    block_filter_index: Option<crate::block_filter_index::RunningIndex>,
    /// The transaction index's thread, when kept (`-txindex`).
    transaction_index: Option<RunningTransactionIndex>,
    spender_index: Option<RunningTransactionIndex>,
    /// The thread of the statistics of the coins, when kept (`-coinstatsindex`).
    coin_stats_index: Option<crate::coin_stats_index::RunningCoinStatsIndex>,
    /// The address index's threads, when kept (`-addressindex`).
    address_index: Option<RunningAddressIndex>,
    /// The thread that gives the wallets' payments to the mempool again.
    wallet_resubmitter: Option<RunningResubmitter>,
    /// The thread that locks the wallets again once their time is up.
    wallet_relocker: Option<RunningRelocker>,
    /// The thread that tells the wallets what the node had to tell them.
    wallet_news: Option<RunningNewsReader>,
    waited_on: WaitedOn,
}

/// What the calls of the interfaces may be waiting on at their stop.
#[derive(Debug)]
struct WaitedOn {
    /// For a new tip.
    chain: PublishedChain,
    /// For an answer of the follower.
    requests: LocalRequests,
}

impl RunningInterfaces {
    /// Stops the server and deletes the cookie it wrote.
    pub fn stop(self) {
        self.waited_on.requests.detach();
        self.waited_on.chain.announce_shutdown();
        if let Some(server) = self.server {
            server.stop();
        }
        if let Some(ipc) = self.ipc {
            ipc.stop();
        }
        if let Some(metrics) = self.metrics {
            metrics.stop();
        }
        if let Some(resubmitter) = self.wallet_resubmitter {
            resubmitter.stop();
        }
        if let Some(relocker) = self.wallet_relocker {
            relocker.stop();
        }
        if let Some(news) = self.wallet_news {
            news.stop();
        }
        if let Some(index) = self.block_filter_index
            && let Err(error) = index.stop()
        {
            crate::log_error!("{error}");
        }
        for index in [self.transaction_index, self.spender_index]
            .into_iter()
            .flatten()
        {
            if let Err(error) = index.stop() {
                crate::log_error!("{error}");
            }
        }
        if let Some(index) = self.coin_stats_index {
            index.stop();
        }
        if let Some(index) = self.address_index {
            index.stop();
        }
        // A cookie already gone is no fault at shutdown.
        self.credentials.delete_cookie().ok();
    }
}

/// What [`launch_interfaces`] started.
#[derive(Debug)]
pub struct LaunchedInterfaces {
    /// The server and the publishers, stopped after the run.
    pub running: RunningInterfaces,
    /// For [`crate::follow::Following::interfaces`].
    pub interfaces: NodeInterfaces,
    /// For [`crate::follow::Following::mempool`].
    pub mempool: MempoolRuntime,
    /// The fee estimators, fed by the mempool runtime, read by `estimatesmartfee` and the wallet.
    /// None when the peers give no payment: there is nothing to learn the fees from.
    pub fee_estimator: Option<SharedFeeEstimator>,
}

/// The credentials the node sets up: a cookie without a password, the user and password otherwise,
/// then every `-rpcauth`.
fn credentials_of(
    options: &InterfaceOptions,
    state_file: &Path,
) -> Result<RpcCredentials, AuthSetupError> {
    let mut credentials = match &options.rpc_password {
        Some(password) if !password.is_empty() => {
            let mut credentials = RpcCredentials::none();
            credentials.add_user_password(options.rpc_user.as_deref().unwrap_or(""), password)?;
            credentials
        }
        Some(_) | None => {
            let path = options.cookie_path(state_file);
            RpcCredentials::with_cookie_read_by(&path, options.cookie_readers)?.0
        }
    };
    for rpcauth in &options.rpc_auths {
        credentials.add_rpcauth(rpcauth)?;
    }
    Ok(credentials)
}

/// The chain that the interfaces show, empty until the node knows it.
fn chain_to_publish(
    options: &InterfaceOptions,
    chain: ChainName,
    minimum_chain_work: ChainWork,
) -> PublishedChain {
    let published = PublishedChain::new(chain, None)
        .trusted_from(minimum_chain_work)
        .recent_within(options.max_tip_age.unwrap_or(MAX_TIP_AGE))
        .telling_warnings_to(options.at_each_warning.clone());
    // Before the indexes open: one that is damaged is not made again from blocks that are gone.
    published.publish_prune_mode(prune_mode_of(options.prune));
    published.publish_branches_to_come();
    published
}

fn mining_service_of(
    options: &InterfaceOptions,
    chain: ChainName,
    mempool: &SharedMempool,
) -> MiningService {
    MiningService::new(chain, Some(mempool.clone()))
        .with_limits(options.mempool.block_limits())
        .telling_fee_rates(options.mempool.fee_rate_log)
        .with_block_version(options.mempool.block_version)
        .sharing_scripts(options.validation_threads.unwrap_or(NonZeroUsize::MIN))
        .leaving_young_payments(options.mempool.young_payments)
}

/// The ZMQ publishers `options` ask for, bound. An address where the node cannot listen does not stop it: the log says why nothing
/// is published.
fn bind_zmq(options: &InterfaceOptions) -> Option<Arc<ZmqPublishers>> {
    if options.zmq_publishers.is_empty() {
        return None;
    }
    match ZmqPublishers::bind(&options.zmq_publishers) {
        Ok(publishers) => {
            for warning in publishers.warnings() {
                crate::log_warning!("{warning}");
            }
            Some(Arc::new(publishers))
        }
        Err(refusal) => {
            crate::log_warning!("{refusal}");
            None
        }
    }
}

/// The fee estimators kept beside the state (`<data directory>/fees/`), reading the node's mempool
/// and published chain; what their files said is logged.
fn open_fee_estimator(
    options: &InterfaceOptions,
    state_file: &Path,
    services: &SharedServices,
) -> Option<SharedFeeEstimator> {
    if options.mempool.is_for_blocks_alone {
        return None;
    }
    let data_directory = state_file.parent().unwrap_or_else(|| Path::new("."));
    let sources = EstimatorSources {
        mempool: services.shared_mempool.clone(),
        chain: services.published.clone(),
    };
    let (fee_estimator, notes) =
        SharedFeeEstimator::open(data_directory, options.stale_estimates, sources);
    for note in notes {
        crate::log_info!("estimatefee: {note}");
    }
    Some(fee_estimator)
}

/// The wallets' subscriber to the chain and mempool events, when the node runs wallets.
fn wallet_subscriber(
    wallets: Option<&Arc<WalletContext>>,
    services: &SharedServices,
) -> Option<Arc<dyn ChainNotifications>> {
    let wallets = wallets?;
    let subscriber = WalletNotifications::new(Arc::clone(wallets), services.published.clone());
    let bell = Arc::clone(&services.wallet_bell);
    Some(Arc::new(
        subscriber.reading_mempool(services.shared_mempool.clone(), bell),
    ))
}

/// What the interfaces share: the chain the follower publishes, its requests, the mempool and the
/// mining service.
struct SharedServices {
    published: PublishedChain,
    requests: LocalRequests,
    shared_mempool: SharedMempool,
    mempool_client: MempoolClient,
    /// The payments sent without saying where they come from, when the operator wants them so.
    private_broadcast: Option<PrivateBroadcast>,
    mining: Arc<MiningService>,
    /// Rung when there is news for the wallets.
    wallet_bell: Arc<NewsBell>,
}

/// Starts the interfaces `options` ask for `chain`, before the sync, so that the RPC answers its
/// warm-up while the node syncs; returns them and what the follower needs.
///
/// # Errors
///
/// [`LaunchError`].
pub fn launch_interfaces(
    options: &InterfaceOptions,
    chain: ChainName,
    minimum_chain_work: ChainWork,
    state_file: &Path,
) -> Result<LaunchedInterfaces, LaunchError> {
    let requests = LocalRequests::new();
    let published =
        chain_to_publish(options, chain, minimum_chain_work).stopped_through(requests.clone());
    let shared_mempool = SharedMempool::new(Mempool::new(options.mempool.options));
    let (mempool_client, mempool_requests) = mempool_channel(shared_mempool.clone());
    let mempool_client = mempool_client.waking(requests.clone());
    let mining = Arc::new(mining_service_of(options, chain, &shared_mempool));
    let services = SharedServices {
        published,
        requests,
        shared_mempool,
        mempool_client,
        private_broadcast: options.mempool.private_broadcast(),
        mining,
        wallet_bell: Arc::default(),
    };
    let zmq = bind_zmq(options);
    let fee_estimator = open_fee_estimator(options, state_file, &services);
    let mut notifications = notifications_of(options, zmq.as_ref());
    open_old_blocks(options, state_file, &services.published);
    let mut running = start_indexes(options, state_file, &services, zmq.clone())?;
    let inputs = ContextInputs {
        options,
        chain,
        state_file,
        services: &services,
        zmq: zmq.as_deref(),
        fee_estimator: fee_estimator.as_ref(),
        block_filter_index: running.block_filter_index.as_ref(),
        transaction_index: running.transaction_index.as_ref(),
        spender_index: running.spender_index.as_ref(),
        coin_stats_index: running.coin_stats_index.as_ref(),
    };
    let context = optional_rpc_context(&inputs, &mut notifications)?;
    start_wallet_threads(&mut running, context.as_deref(), &services)?;
    if let (Some(port), Some(context)) = (options.rpc_port, context.as_ref()) {
        start_rpc_server(&mut running, options, state_file, port, Arc::clone(context))?;
    }
    if let (Some(address), Some(context)) = (&options.metrics_bind, context.as_ref()) {
        running.metrics = Some(start_metrics_server(address, Arc::clone(context))?);
    }
    start_ipc_server(&mut running, options, state_file, &services, context)?;
    let interfaces = NodeInterfaces {
        chain: services.published,
        requests: services.requests,
        mining: Some(services.mining),
        notifications,
    };
    let mempool = MempoolRuntime::new(services.shared_mempool, Some(mempool_requests))
        .sending_privately(services.private_broadcast)
        .keeping(options.mempool.file)
        .relaying(options.mempool.relay_settings())
        .with_fee_estimator(fee_estimator.clone());
    Ok(LaunchedInterfaces {
        running,
        interfaces,
        mempool,
        fee_estimator,
    })
}

/// The indexes `options` ask for, started, and no server yet.
fn start_indexes(
    options: &InterfaceOptions,
    state_file: &Path,
    services: &SharedServices,
    zmq: Option<Arc<ZmqPublishers>>,
) -> Result<RunningInterfaces, LaunchError> {
    let chain = &services.published;
    Ok(RunningInterfaces {
        server: None,
        ipc: None,
        metrics: None,
        credentials: RpcCredentials::none(),
        rpc_address: None,
        zmq,
        ipc_sockets: Vec::new(),
        block_filter_index: start_block_filter_index(options, state_file, chain)?,
        transaction_index: start_transaction_index(
            (options.transaction_index, options.files_at_start),
            LookedForBy::Identifier,
            state_file,
            chain,
        )?,
        spender_index: start_transaction_index(
            (options.spender_index, options.files_at_start),
            LookedForBy::SpentOutput,
            state_file,
            chain,
        )?,
        coin_stats_index: start_coin_stats_index(options, state_file, chain)?,
        address_index: start_address_index(options, state_file, chain)?,
        wallet_resubmitter: None,
        wallet_relocker: None,
        wallet_news: None,
        waited_on: WaitedOn {
            chain: chain.clone(),
            requests: services.requests.clone(),
        },
    })
}

/// Who is told of each block, before the interfaces that start later.
fn notifications_of(
    options: &InterfaceOptions,
    publishers: Option<&Arc<ZmqPublishers>>,
) -> Vec<Arc<dyn ChainNotifications>> {
    let mut notifications: Vec<Arc<dyn ChainNotifications>> = Vec::new();
    if let Some(publishers) = publishers {
        notifications.push(Arc::clone(publishers) as Arc<dyn ChainNotifications>);
    }
    if let Some(command) = &options.at_each_block {
        notifications.push(Arc::new(BlockCommand(command.clone())));
    }
    notifications
}

/// What works for the wallets beside the calls, when the node runs wallets.
fn start_wallet_threads(
    running: &mut RunningInterfaces,
    context: Option<&RpcContext>,
    services: &SharedServices,
) -> Result<(), LaunchError> {
    running.wallet_resubmitter = start_wallet_resubmitter(context, services)?;
    running.wallet_relocker = start_wallet_relocker(context)?;
    running.wallet_news = start_wallet_news(context, services)?;
    Ok(())
}

/// The thread that gives the wallets' payments to the mempool again, when the node runs wallets.
fn start_wallet_resubmitter(
    context: Option<&RpcContext>,
    services: &SharedServices,
) -> Result<Option<RunningResubmitter>, LaunchError> {
    let Some(wallets) = context.and_then(|context| context.wallets.clone()) else {
        return Ok(None);
    };
    let resubmitter = WalletResubmitter {
        wallets,
        chain: services.published.clone(),
        mempool: services.mempool_client.clone(),
    };
    let running = resubmitter.start().map_err(|error| {
        LaunchError::Wallet(format!("wallet: the resubmission thread: {error}"))
    })?;
    Ok(Some(running))
}

/// The thread that locks the wallets again, when the node runs wallets.
fn start_wallet_relocker(
    context: Option<&RpcContext>,
) -> Result<Option<RunningRelocker>, LaunchError> {
    let Some(wallets) = context.and_then(|context| context.wallets.clone()) else {
        return Ok(None);
    };
    let running = RunningRelocker::start(wallets)
        .map_err(|error| LaunchError::Wallet(format!("wallet: the relock thread: {error}")))?;
    Ok(Some(running))
}

/// The thread that tells the wallets the news, when the node runs wallets.
fn start_wallet_news(
    context: Option<&RpcContext>,
    services: &SharedServices,
) -> Result<Option<RunningNewsReader>, LaunchError> {
    let Some(wallets) = context.and_then(|context| context.wallets.clone()) else {
        return Ok(None);
    };
    let running = RunningNewsReader::start(wallets, Arc::clone(&services.wallet_bell))
        .map_err(|error| LaunchError::Wallet(format!("wallet: the thread of the news: {error}")))?;
    Ok(Some(running))
}

/// The old blocks that peers give again are kept beside the state. The node needs none of them: when their folder does not open, it goes on without.
fn open_old_blocks(options: &InterfaceOptions, state_file: &Path, published: &PublishedChain) {
    match OldBlockStore::open(state_file, options.old_block_space_bytes()) {
        Ok(old_blocks) => published.set_old_blocks(Arc::new(old_blocks)),
        Err(error) => crate::log_warning!(
            "old blocks: {error}. None is read nor kept there until the node may open this folder"
        ),
    }
}

/// The basic block filter index with its thread, beside the state, when `-blockfilterindex` asks
/// for it.
fn start_block_filter_index(
    options: &InterfaceOptions,
    state_file: &Path,
    published: &PublishedChain,
) -> Result<Option<crate::block_filter_index::RunningIndex>, LaunchError> {
    match options.block_filter_index {
        IndexSetting::Disabled => Ok(None),
        IndexSetting::Enabled => {
            let directory = crate::block_filter_index::index_directory_beside(state_file);
            let running =
                crate::block_filter_index::RunningIndex::start(&directory, published.clone())
                    .map_err(LaunchError::BlockFilterIndex)?;
            published.publish_block_filters(Arc::clone(&running.index));
            if options.peer_block_filters == IndexSetting::Enabled {
                published.publish_peer_block_filters(Arc::clone(&running.index));
            }
            Ok(Some(running))
        }
    }
}

/// An index of the transactions with its thread, beside the state, when its option asks for it, its files put together first when that is
/// asked too.
fn start_transaction_index(
    (setting, files_at_start): (IndexSetting, FilesAtStart),
    looked_for_by: LookedForBy,
    state_file: &Path,
    published: &PublishedChain,
) -> Result<Option<RunningTransactionIndex>, LaunchError> {
    if setting == IndexSetting::Disabled {
        return Ok(None);
    }
    let directory = looked_for_by.directory_beside(state_file);
    let index = TransactionIndex::open(&directory)
        .map_err(LaunchError::TransactionIndex)?
        .finding_by(looked_for_by);
    if files_at_start == FilesAtStart::PutTogether {
        index
            .put_files_together()
            .map_err(LaunchError::TransactionIndex)?;
    }
    let running = RunningTransactionIndex::following(index, published.clone())
        .map_err(LaunchError::TransactionIndex)?;
    Ok(Some(running))
}

/// The statistics of the coins after each block, with their thread, beside the state, when `-coinstatsindex` asks for
/// them.
fn start_coin_stats_index(
    options: &InterfaceOptions,
    state_file: &Path,
    published: &PublishedChain,
) -> Result<Option<crate::coin_stats_index::RunningCoinStatsIndex>, LaunchError> {
    match options.coin_stats_index {
        IndexSetting::Disabled => Ok(None),
        IndexSetting::Enabled => {
            let directory = crate::coin_stats_index::index_directory_beside(state_file);
            let running = crate::coin_stats_index::RunningCoinStatsIndex::start(
                &directory,
                published.clone(),
            )
            .map_err(LaunchError::CoinStatsIndex)?;
            Ok(Some(running))
        }
    }
}

/// The address index with its threads, beside the state, when `-addressindex` asks for it: given to
/// `published`, where whoever connects the blocks finds it.
fn start_address_index(
    options: &InterfaceOptions,
    state_file: &Path,
    published: &PublishedChain,
) -> Result<Option<RunningAddressIndex>, LaunchError> {
    match options.address_index {
        IndexSetting::Disabled => Ok(None),
        IndexSetting::Enabled => {
            let directory = crate::address_index::directory_beside(state_file);
            let running = RunningAddressIndex::start(&directory, published.clone())
                .map_err(LaunchError::AddressIndex)?;
            published.set_address_index(Arc::clone(&running.index));
            if options.files_at_start == FilesAtStart::PutTogether {
                // Beside the blocks that come: its own thread does it.
                running.index.tidy_at_the_tip();
            }
            Ok(Some(running))
        }
    }
}

/// What the RPC context is built from: the options, the services and those started beside it.
struct ContextInputs<'inputs> {
    options: &'inputs InterfaceOptions,
    chain: ChainName,
    state_file: &'inputs Path,
    services: &'inputs SharedServices,
    zmq: Option<&'inputs ZmqPublishers>,
    fee_estimator: Option<&'inputs SharedFeeEstimator>,
    block_filter_index: Option<&'inputs crate::block_filter_index::RunningIndex>,
    transaction_index: Option<&'inputs RunningTransactionIndex>,
    spender_index: Option<&'inputs RunningTransactionIndex>,
    coin_stats_index: Option<&'inputs crate::coin_stats_index::RunningCoinStatsIndex>,
}

/// The thread that gives the node's measures at `address`.
fn start_metrics_server(
    address: &str,
    context: Arc<RpcContext>,
) -> Result<MetricsServer, LaunchError> {
    let address = parse_metrics_address(address).map_err(LaunchError::MetricsAddress)?;
    let server = MetricsServer::start(address, context).map_err(LaunchError::MetricsBind)?;
    crate::log_info!(
        "The node's measures are at http://{}/metrics",
        server.local_address()
    );
    Ok(server)
}

/// The RPC context, when the RPC server, the measures or the IPC interface serve it: [`rpc_context_of`] with the
/// fee estimators and the block filter index attached.
fn optional_rpc_context(
    inputs: &ContextInputs<'_>,
    notifications: &mut Vec<Arc<dyn ChainNotifications>>,
) -> Result<Option<Arc<RpcContext>>, LaunchError> {
    let options = inputs.options;
    let wants_rpc_context = options.rpc_port.is_some()
        || options.metrics_bind.is_some()
        || !options.ipc_binds.is_empty();
    if !wants_rpc_context {
        return Ok(None);
    }
    let mut context = rpc_context_of(
        options,
        inputs.chain,
        inputs.state_file,
        inputs.services,
        inputs.zmq,
    )?;
    notifications.extend(wallet_subscriber(context.wallets.as_ref(), inputs.services));
    context.fee_estimator = inputs.fee_estimator.cloned();
    context.block_filter_index = inputs
        .block_filter_index
        .map(|running| Arc::clone(&running.index));
    context.transaction_index = inputs
        .transaction_index
        .map(|running| Arc::clone(&running.index));
    context.spender_index = inputs
        .spender_index
        .map(|running| Arc::clone(&running.index));
    context.coin_stats_index = inputs
        .coin_stats_index
        .map(|running| Arc::clone(&running.index));
    Ok(Some(Arc::new(context)))
}

/// The RPC methods' context: the chain, the requests, the mining service, the mempool, the ZMQ
/// publishers' facts, the wallets and the log's path.
fn rpc_context_of(
    options: &InterfaceOptions,
    chain: ChainName,
    state_file: &Path,
    services: &SharedServices,
    zmq: Option<&ZmqPublishers>,
) -> Result<RpcContext, LaunchError> {
    let mut context = RpcContext::new(
        services.published.clone(),
        services.requests.clone(),
        Some(Arc::clone(&services.mining)),
        Some(services.mempool_client.clone()),
    );
    context.relay_mode = options.mempool.relay_mode();
    context
        .private_broadcast
        .clone_from(&services.private_broadcast);
    context.zmq_publishers = zmq.map_or_else(Vec::new, ZmqPublishers::facts);
    context.wallets =
        start_wallets(&options.wallet, chain, state_file).map_err(LaunchError::Wallet)?;
    if let Some(wallets) = &context.wallets {
        want_blocks_of_loaded_wallets(wallets, &services.published);
        hold_unread_blocks(wallets, &services.published);
    }
    context.log_path = log_path_of(options, state_file);
    context.allowed_methods = options.allowed_methods();
    context.default_ban_seconds = options
        .default_ban_seconds
        .unwrap_or(context.default_ban_seconds);
    context.user_agent = options.user_agent;
    context.deprecated_methods = options.deprecated_methods.iter().cloned().collect();
    context.answer_check = options.answer_check;
    context.data_directory = state_file.parent().map(Path::to_path_buf);
    context.mempool_file = Some(state_file.with_file_name(MEMPOOL_FILE_NAME));
    let signer_command = options.signer_command.as_deref();
    context.signer_program = signer_command.and_then(|command| {
        SignerProgram::new(command, context.chain_name(), context.stop_handle())
    });
    context.old_block_asking = OldBlockAsking {
        fetching: options.old_block_fetching(),
        waiting: WaitingCalls::among(options.worker_threads()),
    };
    Ok(context)
}

/// The RPC and REST server on `port`, with the credentials the node sets up.
fn start_rpc_server(
    running: &mut RunningInterfaces,
    options: &InterfaceOptions,
    state_file: &Path,
    port: u16,
    context: Arc<RpcContext>,
) -> Result<(), LaunchError> {
    let settings = ServerSettings {
        worker_threads: options.worker_threads(),
        work_queue_depth: options.work_queue_depth(),
        connection_count: options.rpc_connection_count(),
        silence_limit: options.client_silence_limit(),
        ..ServerSettings::with_port(port, options.rest())
    };
    let rules = listen_rules_of(options, port)?;
    let bound = RpcServer::bind_with(settings, rules).map_err(LaunchError::RpcBind)?;
    let credentials = credentials_of(options, state_file).map_err(LaunchError::Credentials)?;
    let server = bound.start(credentials.clone(), context);
    running.rpc_address = Some(server.local_address());
    running.server = Some(server);
    running.credentials = credentials;
    Ok(())
}

/// Where the RPC server listens and whom it lets in, from `-rpcbind` and `-rpcallowip`.
fn listen_rules_of(options: &InterfaceOptions, port: u16) -> Result<ListenRules, LaunchError> {
    if !options.rpc_binds.is_empty() && options.rpc_allow_ips.is_empty() {
        crate::log_warning!(
            "-rpcbind is left aside: without -rpcallowip, the RPC only answers this machine"
        );
    }
    let allow_list = crate::rpc::allow_list::AllowList::with_allowed(
        &options.rpc_allow_ips,
        options.reachable_networks,
    )
    .map_err(LaunchError::RpcAllowIp)?;
    let addresses =
        crate::rpc::allow_list::bind_addresses(port, &options.rpc_binds, &options.rpc_allow_ips)
            .map_err(LaunchError::RpcBindAddress)?;
    for warning in addresses
        .iter()
        .copied()
        .filter_map(crate::rpc::allow_list::warning_about)
    {
        crate::log_warning!("{warning}");
    }
    let are_named =
        crate::rpc::allow_list::names_its_addresses(&options.rpc_binds, &options.rpc_allow_ips);
    Ok(ListenRules {
        addresses,
        taken: if are_named {
            TakenAddress::LeftOut
        } else {
            TakenAddress::Refused
        },
        allow_list,
    })
}

/// The IPC server on every `-ipcbind` address, paths read against the network's data directory (the
/// state file's).
fn start_ipc_server(
    running: &mut RunningInterfaces,
    options: &InterfaceOptions,
    state_file: &Path,
    services: &SharedServices,
    context: Option<Arc<RpcContext>>,
) -> Result<(), LaunchError> {
    if options.ipc_binds.is_empty() {
        return Ok(());
    }
    let data_directory = state_file.parent().unwrap_or_else(|| Path::new("."));
    let mut addresses = Vec::with_capacity(options.ipc_binds.len());
    for address in &options.ipc_binds {
        addresses
            .push(parse_ipc_address(address, data_directory).map_err(LaunchError::IpcAddress)?);
    }
    let ipc_services = Arc::new(IpcServices {
        chain: services.published.clone(),
        requests: services.requests.clone(),
        mining: Arc::clone(&services.mining),
        mempool: Some(services.shared_mempool.clone()),
        rpc: context,
    });
    let server = IpcServer::bind(&addresses, &ipc_services).map_err(LaunchError::IpcBind)?;
    running.ipc_sockets = server.socket_paths();
    running.ipc = Some(server);
    Ok(())
}

/// The log's file: the one the settings name, else `debug.log` beside the state, in the data
/// directory.
fn log_path_of(options: &InterfaceOptions, state_file: &Path) -> PathBuf {
    if let Some(log_path) = &options.log_path {
        return log_path.clone();
    }
    let data_directory = state_file.parent().unwrap_or_else(|| Path::new("."));
    data_directory.join(crate::logging::DEFAULT_LOG_FILE_NAME)
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;

    use bitcoin2050_primitives::{BlockHash, Hash256};

    use super::launch_interfaces;
    use crate::chain::ChainName;
    use crate::chain_work::ChainWork;
    use crate::interface_options::InterfaceOptions;

    const PATIENCE: Duration = Duration::from_secs(30);

    /// The node stops before a follower ever ran, on a full disk or a refused snapshot; a call
    /// waits for a new tip, which nothing will bring. The stop answers it.
    #[test]
    fn breaking_a_stop_without_a_follower_wakes_a_call_that_waits_for_a_tip() {
        let directory = crate::test_folders::own_folder()
            .join(format!("node-launch-{}-stop", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let state_file = directory.join("utxo-set.bin");
        let options = InterfaceOptions::default();
        let launched =
            launch_interfaces(&options, ChainName::Regtest, ChainWork::ZERO, &state_file).unwrap();
        let chain = launched.interfaces.chain.clone();
        let (waiting, is_waiting) = mpsc::channel();
        let (answer, answered) = mpsc::channel();
        let caller = thread::spawn(move || {
            waiting.send(()).unwrap();
            let no_block = BlockHash::from_hash(Hash256::ZERO);
            answer
                .send(chain.wait_tip_changed(&no_block, None))
                .unwrap();
        });
        is_waiting.recv_timeout(PATIENCE).unwrap();

        launched.running.stop();

        assert_eq!(answered.recv_timeout(PATIENCE), Ok(None));
        caller.join().unwrap();
        assert!(!launched.interfaces.requests.is_attached());
        std::fs::remove_dir_all(&directory).ok();
    }
}
