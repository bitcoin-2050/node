//! The node.

#[cfg(test)]
#[path = "../test_folders.rs"]
mod test_folders;

use std::collections::BTreeMap;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use bitcoin2050::allocator_settings::restart_with_settings;
use bitcoin2050::archive::fetching::FetchSettings;
use bitcoin2050::archive::keeper::{
    ArchiveKeeper, KeeperSettings, KeeperSetup, apply_recorded_extra_class, spawn_archive_keeper,
};
use bitcoin2050::archive::layout::{
    HistoryStorageFormat, archive_choice_file, archive_directory, archive_limit_file,
    archive_plan_file, archive_seed_file, history_at_start, seed_class_plan,
};
use bitcoin2050::archive::ledger::ArchiveLedger;
use bitcoin2050::archive::plan::PartialArchivePlan;
use bitcoin2050::archive::plan_kept::keep_the_plan_of;
use bitcoin2050::archive::sampling::SamplingSettings;
use bitcoin2050::archive::seed::{extra_class_draw_of_seed, read_or_create_seed};
use bitcoin2050::archive::served_history::{ArchiveMode, HistoryValidity, ServedHistory};
use bitcoin2050::arguments::{
    ArchiveArguments, ArchiveNetworkArguments, FollowSettings, MINIMUM_PRUNE_TARGET_MEBIBYTES,
    MadeAgainAtStart, NetworkArguments, NodeArguments, UtxoStateForm, parse_arguments,
};
use bitcoin2050::as_map::AsMap;
use bitcoin2050::background::{ThisProcess, forget_the_starts_cut_short, leave_the_terminal};
use bitcoin2050::background_validation::{
    BackgroundExtras, BackgroundRemoval, BackgroundSetup, ChainstatesStart,
    HistoryBlocksOnValidation, StartingChainstates, fatal_error_message,
    open_chainstates_overlapping, spawn_background_validation_keeping, stop_background_validation,
};
use bitcoin2050::chain::ChainName;
use bitcoin2050::chain_work::LowWorkGuard;
use bitcoin2050::chainstate_share::{ChainstateRole, ChainstateShare, ChainstatesPhase};
use bitcoin2050::clock::Instant;
use bitcoin2050::coins_cache::{
    CacheReport, CacheSizes, CoinsCacheBudget, DbCache, MEBIBYTE_BYTES,
};
use bitcoin2050::connection_limits::{MAX_OUTBOUND_FULL_RELAY_CONNECTIONS, MaxConnectionsSetting};
use bitcoin2050::data_directory_lock::{DataDirectoryLock, refuse_links_to_nowhere};
use bitcoin2050::dialer::Dialer;
use bitcoin2050::engine_report::log_engine_report;
use bitcoin2050::fee_estimation::StaleEstimates;
use bitcoin2050::file_descriptors::{
    ConnectionsAllowed, DEFAULT_MAX_HTTP_CONNECTIONS, DescriptorNeeds, RpcServer, SocketWaiting,
    advice_on, check_rpc_clients, connections_within, counted_descriptors,
    raise_file_descriptor_limit,
};
use bitcoin2050::follow::{
    DEFAULT_STATE_WRITE_INTERVAL, FollowError, FollowOptions, FollowReport, FollowSetup,
    FollowUntil, Following, NodeInterfaces, sync_and_follow_with_local_addresses,
};
use bitcoin2050::handshake::shown_user_agent;
use bitcoin2050::history_counts::transactions_up_to;
use bitcoin2050::interface_options::{InterfaceOptions, split_interface_arguments};
use bitcoin2050::logging::{self, Logger};
use bitcoin2050::machine_memory::machine_total_ram_bytes;
use bitcoin2050::mempool::arguments::{MempoolArguments, split_mempool_arguments};
use bitcoin2050::mempool::options::MempoolOptions;
use bitcoin2050::mempool_runtime::{EventLogging, MempoolRuntime};
use bitcoin2050::mining::parameters::choose_deployment_times;
use bitcoin2050::notify_commands::{NotifyCommand, Told};
use bitcoin2050::paged_state::PagedUtxoState;
use bitcoin2050::peer_endpoint::ReachableNetworks;
use bitcoin2050::peer_pool::{MOST_PRIVATE_LINKS, NetworkSettings, PeerSummary};
use bitcoin2050::pending_state::PendingStateLoad;
use bitcoin2050::pid_file::PidFile;
use bitcoin2050::private_broadcast;
use bitcoin2050::process_options::{Background, ProcessOptions, split_process_arguments};
use bitcoin2050::random::NodeRandom;
use bitcoin2050::refusal_text::refusal_text;
use bitcoin2050::reindex::{
    ASK_FOR_A_REBUILD, BlockFilesAtStart, ReindexRequest, ReindexedChain, reindex_chainstate,
    start_from_the_block_files,
};
use bitcoin2050::rpc::json::hex_string;
use bitcoin2050::services::chain_view::{PublishedChain, TipWaitEnd};
use bitcoin2050::services::chainstates::{
    ChainstatesPublication, HistoryValidation, SnapshotChainstates,
};
use bitcoin2050::services::launch::{LaunchedInterfaces, RunningInterfaces, launch_interfaces};
use bitcoin2050::services::requests::LocalRequests;
use bitcoin2050::settings::data_directory::{CONFIG_FILE_NAME, Platform};
use bitcoin2050::settings::registry::in_the_options_names;
use bitcoin2050::settings::{
    ConfigFileUse, DAEMON_NAME, NodeSettings, Pruning, SettingsSources, help_text_of,
    read_settings, version_text_of,
};
use bitcoin2050::shutdown::{ShutdownAction, StopSignals, answer_stop_signal, stop_once_at};
use bitcoin2050::snapshot_chainstates::{finish_exchange, invalidate_snapshot_chainstate};
use bitcoin2050::snapshot_switch::{
    AskedSwitch, EndedSession, NotChanged, SwitchPlace, change_places,
};
use bitcoin2050::state::UtxoState;
use bitcoin2050::state_form::{FORMER_FORM_FILE_NAME, FormNotice, starting_form_in};
use bitcoin2050::storage::every_block::{
    MOST_BYTES_WHEN_PRUNED_BY_DEFAULT, last_target_mebibytes, was_kept_whole,
};
use bitcoin2050::storage::obfuscation::{BlockMasking, leave_blocks_plain};
use bitcoin2050::swiftsync::history::SwiftSyncConfig;
use bitcoin2050::sync::{
    CoinsAtStart, Listening, NamedPeers, PeerSource, Persistence, SyncError, SyncOptions,
    SyncRequest, SyncSetup, SyncTarget, SyncedChain, sync_with_state_keeping_history,
};
use bitcoin2050::tools::version::AUTHOR_LINE;
use bitcoin2050::unfinished_state::data_directory_of;
use bitcoin2050::wallet::arguments::split_wallet_arguments;
use bitcoin2050::wallet::context::{make_wallets_directory_at_first, opens_a_wallet_at_the_start};
use bitcoin2050::witness_rules::{BlocksAtStart, check_blocks_were_judged};
use bitcoin2050::{log_error, log_info, log_warning};
use bitcoin2050_partial_archives::ChoiceRules;
use bitcoin2050_utxo_store::UtxoStore;
use bitcoin2050_validation::chain::BatchLimits;
use bitcoin2050_validation::prepared_set::PreparedSet;
use bitcoin2050_validation::{ScriptVerifier, StageTimes, VerifierCounts};

/// Bytes in a mebibyte.
const BYTES_PER_MEBIBYTE: usize = 1024 * 1024;
/// Bytes of blocks per batch, at most two batches in memory.
const BATCH_TARGET_BYTES: usize = 128 * BYTES_PER_MEBIBYTE;
/// Blocks per batch at most, for the early chain whose blocks are nearly empty.
const BATCH_MAX_BLOCKS: usize = 50_000;
/// Blocks in flight in the validation's pipeline past the last confirmed one.
const PIPELINE_WINDOW_BLOCKS: NonZeroUsize = match NonZeroUsize::new(256) {
    Some(window_blocks) => window_blocks,
    None => NonZeroUsize::MIN,
};
/// Blocks validated between two writes of the state: testnet4's 166,861 blocks make nine
/// checkpoints, the tip included, each a second or less once the set is large.
const CHECKPOINT_INTERVAL_BLOCKS: NonZeroUsize = match NonZeroUsize::new(20_000) {
    Some(interval_blocks) => interval_blocks,
    None => NonZeroUsize::MIN,
};
/// Blocks validated between two checkpoints of the state on disk, at most: its coins cache is
/// written before, once it nears its bound (`--dbcache`, [`bitcoin2050::coins_cache`]).
const DISK_CHECKPOINT_INTERVAL_BLOCKS: NonZeroUsize = match NonZeroUsize::new(250) {
    Some(interval_blocks) => interval_blocks,
    None => NonZeroUsize::MIN,
};
/// The bytes of blocks past which the state on disk is written at the next checkpoint however long
/// the last write took.
const DISK_CHECKPOINT_HEAVY_BYTES: u64 = 2 * 128 * 1024 * 1024;
/// How long the node follows the best chain without `-follow-minutes`: until it is stopped, in
/// practice.
const FOLLOW_UNTIL_STOPPED: Duration = Duration::from_hours(100 * 365 * 24);
/// The build's profile.
const BUILD_PROFILE: &str = if cfg!(debug_assertions) {
    "debug"
} else {
    "release"
};
/// The exit status after a signal during the catch-up: a stop asked for, not a fault.
const EXIT_STATUS_STOPPED_BY_SIGNAL: i32 = 0;

fn main() -> ExitCode {
    bitcoin2050::process_setup::setup_environment();
    run_daemon(DAEMON_NAME)
}

/// The start-up error: `Error: ` and the message, unless the message says so itself, or asks the operator for something: programs look for a question as
/// it is.
fn standard_error_text(message: &str) -> String {
    if message.starts_with(ERROR_PREFIX) || message.ends_with(ASK_FOR_A_REBUILD) {
        return message.to_owned();
    }
    format!("{ERROR_PREFIX}{message}")
}

/// What is written before each message.
const ERROR_PREFIX: &str = "Error: ";

/// The daemon, named `program_name` in `-version` and `-help`, once the process's environment is
/// set up; `bitcoin2050-node` runs it too, for any command line but `-ipcfd`'s.
pub(crate) fn run_daemon(program_name: &str) -> ExitCode {
    if let Err(failure) = restart_with_settings() {
        log_warning!("the node runs with the system's allocator as it is: {failure}");
    }
    let exit_code = match run(program_name) {
        Ok(exit_code) => exit_code,
        Err(failure) => {
            let message = match advice_on(&failure) {
                Some(advice) => format!("{failure}. {advice}"),
                None => failure,
            };
            // The log may not be open: the standard error always says it.
            log_error!("{message}");
            logging::print_error_line(&standard_error_text(&message));
            ExitCode::FAILURE
        }
    };
    // The log's writer thread may still hold the last lines.
    logging::flush();
    exit_code
}

fn run(program_name: &str) -> Result<ExitCode, String> {
    let command_line: Vec<String> = std::env::args().skip(1).collect();
    let home_directory = bitcoin2050::settings::data_directory::home_directory();
    let settings = read_settings(&SettingsSources {
        command_line: &command_line,
        home_directory: home_directory.as_deref(),
        platform: Platform::current(),
    })
    .map_err(|error| error.told_at_the_start())?;
    if settings.is_version_asked {
        print!("{}", version_text_of(program_name));
        return Ok(ExitCode::SUCCESS);
    }
    if settings.is_help_asked {
        print!("{}", help_text_of(program_name));
        return Ok(ExitCode::SUCCESS);
    }
    let (process, node_words) = split_process_arguments(&settings.words)
        .map_err(|error| in_the_options_names(&error.to_string()))?;
    let this_process = ThisProcess::from_environment();
    let told = what_the_operator_must_hear(&settings, &node_words);
    if this_process == ThisProcess::First {
        for left_out in &settings.includes_left_out {
            logging::print_error_line(&format!("warning: {left_out}"));
        }
        for warning in &told {
            logging::print_error_line(&format!("Warning: {warning}"));
        }
    }
    if process.background() != Background::Never && this_process == ThisProcess::First {
        // Here, the operator still reads what is wrong with an option.
        read_options(&node_words, &settings)?;
        return go_to_the_background(process.background(), &settings);
    }
    run_here(&settings, &node_words, process, this_process, &told).map(|()| ExitCode::SUCCESS)
}

/// The options that may do something else than what their writer meant: told where the node is started, and in its log.
fn what_the_operator_must_hear(settings: &NodeSettings, node_words: &[String]) -> Vec<String> {
    let mut told = settings.misleading_values.clone();
    // Options of the wallets that do not read are refused with the others, a little later.
    let Ok((mut wallet_arguments, _)) = split_wallet_arguments(node_words) else {
        return told;
    };
    wallet_arguments
        .settings_file
        .clone_from(&settings.settings_file);
    let Ok(wallet_options) = wallet_arguments.options() else {
        return told;
    };
    told.extend(wallet_options.warnings());
    if opens_a_wallet_at_the_start(&wallet_arguments, &settings.network_directory) {
        told.extend(wallet_options.high_fee_warnings());
    }
    // Options refused say so by themselves, a little later.
    if let Ok((_, arguments)) = read_options(node_words, settings)
        && arguments.mempool.is_sending_privately
    {
        let warning = private_broadcast::start::warning_of(&arguments.network);
        told.extend(warning.map(str::to_owned));
    }
    told
}

/// Starts the node again apart from the terminal, and ends this one.
fn go_to_the_background(
    background: Background,
    settings: &NodeSettings,
) -> Result<ExitCode, String> {
    if cfg!(windows) {
        return Err("-daemon is not supported on this operating system".to_owned());
    }
    let directory = &settings.network_directory;
    create_directory(directory)?;
    leave_the_terminal(background, directory)
        .map_err(|error| format!("starting in the background: {error}"))
}

/// The options of the interfaces and those of the synchronisation.
fn read_options(
    node_words: &[String],
    settings: &NodeSettings,
) -> Result<(InterfaceOptions, NodeArguments), String> {
    let (wallet_arguments, other_words) =
        split_wallet_arguments(node_words).map_err(|error| in_the_options_names(&error))?;
    let (mempool, other_words) = split_mempool_arguments(&other_words)
        .map_err(|error| in_the_options_names(&error.to_string()))?;
    let (mut interface_options, sync_line) = split_interface_arguments(&other_words)
        .map_err(|error| in_the_options_names(&error.to_string()))?;
    interface_options.wallet = wallet_arguments;
    interface_options
        .wallet
        .settings_file
        .clone_from(&settings.settings_file);
    interface_options.log_path.clone_from(&settings.log.file);
    let mut arguments =
        parse_arguments(&sync_line).map_err(|error| in_the_options_names(&error.to_string()))?;
    let mempool = mempool.checked_as_usual_on(arguments.chain);
    interface_options.mempool = mempool;
    if arguments.chain == ChainName::Mainnet && !mempool.options.requires_standard() {
        return Err(in_the_options_names(
            "acceptnonstdtxn is not currently supported for main chain",
        ));
    }
    let accepts_stale_estimates = interface_options.stale_estimates == StaleEstimates::Accepted;
    if accepts_stale_estimates && !arguments.chain.is_regtest() {
        return Err(format!(
            "acceptstalefeeestimates is not supported on {} chain.",
            arguments.chain
        ));
    }
    if mempool.is_sending_privately {
        private_broadcast::start::check(&arguments.network, &arguments.peers)
            .map_err(|refusal| refusal.to_string())?;
    }
    arguments.mempool = mempool;
    interface_options.user_agent = arguments.network.user_agent;
    interface_options.reachable_networks = arguments.network.outbound.reachable;
    interface_options.max_tip_age = Some(arguments.max_tip_age);
    interface_options.validation_threads = Some(arguments.threads.count_on(core_count()));
    interface_options.files_at_start = arguments.coin_store.files_at_start;
    Ok((interface_options, arguments))
}

/// Runs the node in this process.
fn run_here(
    settings: &NodeSettings,
    node_words: &[String],
    process: ProcessOptions,
    this_process: ThisProcess,
    told: &[String],
) -> Result<(), String> {
    // Held to the end of the run, taken before anything there is read, written or removed: another node may live there.
    create_directory(&settings.network_directory)?;
    let mut held_directories = HeldDirectories::default();
    held_directories.hold(&settings.network_directory)?;
    start_log(settings)?;
    report_settings(settings, told);
    forget_the_starts_cut_short(&settings.network_directory);
    let (mut interface_options, mut arguments) = read_options(node_words, settings)?;
    interface_options
        .at_each_block
        .clone_from(&process.at_each_block);
    interface_options
        .at_each_warning
        .clone_from(&process.at_each_warning);
    settle_the_test_chain(&arguments);
    tell_of_a_chain_that_ends(arguments.chain);
    for unused_option in &interface_options.unused_options {
        log_warning!("{}", in_the_options_names(unused_option));
    }
    for unread_peer in &arguments.unread_peers {
        log_warning!("{}", in_the_options_names(&unread_peer.to_string()));
    }
    fit_connections_to_file_descriptors(
        &mut arguments.network,
        &interface_options,
        &arguments.mempool,
    )?;
    make_wallets_directory_at_first(&settings.network_directory)?;
    create_parent_directory(&arguments.state_file)?;
    held_directories.hold_those_of(&persistence_of(&arguments))?;
    // Before anything looks at the coins: a snapshot may have been taking their place when the node stopped.
    finish_exchange(&persistence_of(&arguments)).map_err(|error| error.to_string())?;
    begin_small_files(settings, &arguments)?;
    settle_utxo_state(&mut arguments)?;
    settle_pruning(&settings.pruning, &mut arguments);
    let milestones = Milestones {
        this_process,
        pid_file: process.pid_file(&settings.network_directory),
        at_startup: process.at_startup,
        at_shutdown: process.at_shutdown,
        last_height: process.last_height,
    };
    interface_options.prune = arguments.prune;
    interface_options
        .check_indexes(arguments.prune)
        .and_then(|()| interface_options.check_address_index(arguments.target))
        .map_err(|refusal| refusal.to_string())?;
    check_coins_made_again(arguments.made_again.coins, &settings.pruning)?;
    make_everything_again_if_asked(&arguments)?;
    check_the_blocks_were_judged(&arguments)?;
    let launched = launch_requested(&interface_options, &arguments)?;
    if arguments.target == SyncTarget::BestChain {
        arguments.follow.get_or_insert(FollowSettings {
            duration: FOLLOW_UNTIL_STOPPED,
            state_write_interval: DEFAULT_STATE_WRITE_INTERVAL,
            stops_once_the_disk_is_read: false,
        });
    }
    run_every_session(&mut arguments, launched, &milestones)
}

/// Runs the node to its end: in one session, or in two when a snapshot is loaded on the way ([`bitcoin2050::snapshot_switch`]).
fn run_every_session(
    arguments: &mut NodeArguments,
    launched: Option<LaunchedInterfaces>,
    milestones: &Milestones,
) -> Result<(), String> {
    // As long as the run.
    let _pid_file = milestones.tell_running()?;
    let mut parts = NodeParts::at_the_start(launched, arguments);
    loop {
        let end = match arguments.utxo_state {
            UtxoStateForm::Memory => {
                run_with_state::<PreparedSet>(arguments, &mut parts, milestones)
            }
            UtxoStateForm::Disk => {
                run_with_state::<PagedUtxoState>(arguments, &mut parts, milestones)
            }
        }?;
        match end {
            SessionEnd::Stopped => return end_of_the_run(&parts.interfaces.chain),
            SessionEnd::LeftForASnapshot(asked) => {
                let ready = put_the_snapshot_in_place(asked, arguments, &parts.interfaces);
                if ready.is_err() || parts.interfaces.requests.is_stop_asked() {
                    parts.stop(milestones);
                    return ready.and_then(|()| end_of_the_run(&parts.interfaces.chain));
                }
            }
        }
    }
}

/// What the program leaves with once everything is written: a failure when an index stopped the node ([`bitcoin2050::index_end`]).
fn end_of_the_run(chain: &PublishedChain) -> Result<(), String> {
    match chain.why_the_node_stops() {
        Some(reason) => Err(fatal_error_message(&reason)),
        None => Ok(()),
    }
}

/// Tells whoever follows a chain that comes to its end which one takes its place.
fn tell_of_a_chain_that_ends(chain: ChainName) {
    if chain == ChainName::Testnet3 {
        log_info!(
            "Warning: Support for testnet3 is deprecated and will be removed in an upcoming release. Consider switching to testnet4."
        );
    }
}

/// How a session of the node ends.
enum SessionEnd {
    Stopped,
    /// Another one starts, on this snapshot.
    LeftForASnapshot(AskedSwitch),
}

/// What goes on from one session of the node to the next: the calls are answered by the same server.
struct NodeParts {
    running: Option<RunningInterfaces>,
    interfaces: NodeInterfaces,
    /// The mempool of the first session; the next one takes it from the one before.
    mempool: Option<MempoolRuntime>,
}

impl NodeParts {
    fn at_the_start(launched: Option<LaunchedInterfaces>, arguments: &NodeArguments) -> NodeParts {
        match launched {
            Some(launched) => NodeParts {
                running: Some(launched.running),
                interfaces: launched.interfaces,
                mempool: Some(launched.mempool),
            },
            None => NodeParts {
                running: None,
                interfaces: interfaces_without_server(arguments.chain),
                mempool: Some(
                    MempoolRuntime::with_options(arguments.mempool.options)
                        .keeping(arguments.mempool.file)
                        .relaying(arguments.mempool.relay_settings()),
                ),
            },
        }
    }

    /// What the session that ended left its chain for; without it, or when the session failed, the node stops. Looked at once: a stop that is asked later is
    /// obeyed between the two sessions.
    fn stop_unless_left_for_a_snapshot(
        &mut self,
        has_ended_well: bool,
        milestones: &Milestones,
    ) -> Option<AskedSwitch> {
        let left_for = snapshot_left_for(&self.interfaces).filter(|_asked| has_ended_well);
        if left_for.is_none() {
            self.stop(milestones);
        }
        left_for
    }

    /// Tells whoever waits for it that the node stops, then answers nobody any more.
    fn stop(&mut self, milestones: &Milestones) {
        milestones.tell_stopping();
        if let Some(running) = self.running.take() {
            running.stop();
        }
    }
}

/// Puts the snapshot that was loaded in the place of the chainstate, and `arguments` as the next session needs them; the command that waits is told. A node
/// asked to stop meanwhile keeps its coins: its next start removes what was loaded.
///
/// # Errors
///
/// The disk left the files between the two: no session may open on them, and the next start finishes.
fn put_the_snapshot_in_place(
    asked: AskedSwitch,
    arguments: &mut NodeArguments,
    interfaces: &NodeInterfaces,
) -> Result<(), String> {
    let switch = interfaces.requests.snapshot_switch();
    let is_stopping = || interfaces.requests.is_stop_asked();
    // Nothing is loaded where no place was given.
    let Some(place) = switch.place().filter(|_place| !is_stopping()) else {
        return Ok(());
    };
    let options = sync_options_of(arguments, thread_count_of(arguments));
    let ended = EndedSession {
        chain: arguments.chain,
        coins: arguments.utxo_state,
        options: &options,
        verifier: &ScriptVerifier::new(),
        is_stopping: &is_stopping,
    };
    let (told, ready) = match change_places(&place, &ended, asked.base) {
        Ok(()) => {
            arguments.utxo_state = UtxoStateForm::Disk;
            (Ok(()), Ok(()))
        }
        Err(NotChanged::AsBefore(reason)) => (Err(reason), Ok(())),
        Err(NotChanged::HalfWay(reason)) => (Err(reason.clone()), Err(reason)),
    };
    arguments.network.activity = asked.activity;
    // What the first session made again is made.
    arguments.made_again = MadeAgainAtStart::default();
    switch.tell_end(told);
    ready
}

/// What the operator of a chain for tests may choose of its time, and of what its miners signal.
fn settle_the_test_chain(arguments: &NodeArguments) {
    if arguments.chain.is_regtest() {
        bitcoin2050::clock::let_it_be_moved();
    }
    if let Some(times) = &arguments.deployment_times {
        log_info!("{times}");
        choose_deployment_times(arguments.chain, times);
    }
    if let Some(seconds) = arguments.time_set_by_hand {
        bitcoin2050::clock::set_by_hand(seconds);
    }
}

/// The files that a node has from its first start: its settings, and the key of its blocks when it is to mask nothing.
fn begin_small_files(settings: &NodeSettings, arguments: &NodeArguments) -> Result<(), String> {
    let persistence = persistence_of(arguments);
    settings
        .settings_file
        .begin_in(&data_directory_of(&persistence))?;
    if arguments.block_masking == BlockMasking::Plain {
        leave_blocks_plain(&persistence.storage_directory())
            .map_err(|refusal| refusal.to_string())?;
    }
    Ok(())
}

/// `-reindex`: before anything opens what it makes again.
fn make_everything_again_if_asked(arguments: &NodeArguments) -> Result<(), String> {
    if arguments.made_again.block_files == BlockFilesAtStart::AsIndexed {
        return Ok(());
    }
    start_from_the_block_files(arguments.chain, &persistence_of(arguments))
        .map_err(|refusal| format!("-reindex: {refusal}"))
}

/// The blocks of a chain for tests whose rules were moved under them.
fn check_the_blocks_were_judged(arguments: &NodeArguments) -> Result<(), String> {
    let blocks = if arguments.made_again == MadeAgainAtStart::default() {
        BlocksAtStart::AsLeft
    } else {
        BlocksAtStart::ValidatedAgain
    };
    check_blocks_were_judged(arguments.chain, &persistence_of(arguments), blocks)
}

/// Who is told that the node runs, that it is ready, and that it stops.
struct Milestones {
    this_process: ThisProcess,
    /// Where the number of the process is written, unless the operator wants none.
    pid_file: Option<PathBuf>,
    at_startup: Option<NotifyCommand>,
    at_shutdown: Vec<NotifyCommand>,
    /// The height at which the node stops by itself.
    last_height: Option<u32>,
}

impl Milestones {
    /// Writes the number of the process, once the data directory is its own.
    fn tell_running(&self) -> Result<Option<PidFile>, String> {
        let written = self.pid_file.as_deref().map(PidFile::write_at).transpose();
        written.map_err(|error| error.to_string())
    }

    /// The node is ready once it answers what its chain is; it never is if it stops before.
    fn tell_ready_once_open(&self, chain: &PublishedChain) {
        let waited = chain.wait_for_tip_unless(None, None, &|| false);
        if waited.ended_by == TipWaitEnd::Moved {
            self.tell_ready();
        }
    }

    fn tell_ready(&self) {
        self.this_process.say_ready();
        if let Some(command) = &self.at_startup {
            command.run_apart(Told::Nothing);
        }
    }

    /// Runs the commands all together, and waits for the end of each.
    fn tell_stopping(&self) {
        std::thread::scope(|scope| {
            for command in &self.at_shutdown {
                scope.spawn(|| command.run(Told::Nothing));
            }
        });
    }
}

/// The form of the state settled with the data directory: a node goes on with the coins it has
/// ([`bitcoin2050::state_form`]).
fn settle_utxo_state(arguments: &mut NodeArguments) -> Result<(), String> {
    let starting = starting_form_in(
        &persistence_of(arguments),
        arguments.utxo_state,
        arguments.utxo_state_choice,
    )
    .map_err(|error| format!("{FORMER_FORM_FILE_NAME}: {error}"))?;
    arguments.utxo_state = starting.form;
    match starting.notice {
        None => {}
        Some(notice @ FormNotice::KeptAsFound(_)) => log_info!("{notice}"),
        Some(notice @ FormNotice::BackOn(_)) => {
            log_info!("{}", in_the_options_names(&notice.to_string()));
        }
        Some(notice @ FormNotice::StartsAgainIn(_)) => {
            log_warning!("{}", in_the_options_names(&notice.to_string()));
        }
    }
    Ok(())
}

/// What becomes of the old blocks, settled with the data directory when nobody said it, and told ([`bitcoin2050::storage::every_block`]).
fn settle_pruning(pruning: &Pruning, arguments: &mut NodeArguments) {
    let keeps_no_archive = arguments.archive == ArchiveArguments::NoArchive;
    let is_said_by_nobody = *pruning == Pruning::PrunedByDefault;
    let directory = persistence_of(arguments).storage_directory();
    let is_kept_whole = is_said_by_nobody
        && keeps_no_archive
        && was_kept_whole(
            &directory,
            arguments.chain.block_file_magic(),
            MOST_BYTES_WHEN_PRUNED_BY_DEFAULT,
        );
    let mut settled = pruning;
    if is_kept_whole {
        arguments.prune = None;
        arguments.archive = ArchiveArguments::Full;
        settled = &Pruning::KeptAsFound;
    }
    if let Some(notice) = settled.notice() {
        log_info!("{notice}");
    }
    let last_target = last_target_mebibytes(&directory)
        .filter(|mebibytes| is_said_by_nobody && *mebibytes > MINIMUM_PRUNE_TARGET_MEBIBYTES);
    if let Some(mebibytes) = last_target {
        log_warning!(
            "This node was last started with -prune={mebibytes}, and nobody says it now: its blocks beyond {MINIMUM_PRUNE_TARGET_MEBIBYTES} MiB are about to be deleted. To keep as many as before, stop it and start it again with -prune={mebibytes}"
        );
    }
}

/// The coins are made again from every block of the chain: a node told to delete the old ones cannot.
fn check_coins_made_again(coins: CoinsAtStart, pruning: &Pruning) -> Result<(), String> {
    if coins == CoinsAtStart::MadeAgain && pruning.is_asked() {
        return Err(
            "Prune mode is incompatible with -reindex-chainstate. Use full -reindex instead."
                .to_owned(),
        );
    }
    Ok(())
}

/// The start-up check of the file descriptors ([`bitcoin2050::file_descriptors`]).
fn fit_connections_to_file_descriptors(
    network: &mut NetworkArguments,
    interface_options: &InterfaceOptions,
    mempool: &MempoolArguments,
) -> Result<(), String> {
    let needs = DescriptorNeeds {
        listen_address_count: network.explicit_bind_count,
        rpc_server: if interface_options.is_serving() {
            RpcServer::Serving
        } else {
            RpcServer::Off
        },
        rpc_client_count: interface_options
            .rpc_connection_count
            .map_or(DEFAULT_MAX_HTTP_CONNECTIONS, u64::from),
        max_connections: network.limits.max_connections(),
        private_link_count: if mempool.is_sending_privately {
            MOST_PRIVATE_LINKS
        } else {
            0
        },
    };
    let soft_limit = raise_file_descriptor_limit(needs.total_with_an_rpc_crowd());
    let left_for_sockets = needs.left_beside_coin_files(soft_limit);
    let available = counted_descriptors(left_for_sockets, SocketWaiting::of_this_system());
    check_rpc_clients(available, &needs).map_err(|refusal| refusal.to_string())?;
    let allowed = connections_within(available, needs).map_err(|refusal| refusal.to_string())?;
    if let ConnectionsAllowed::Reduced { asked, kept } = allowed {
        logging::warn_at_the_start(&format!(
            "Reducing -maxconnections from {asked} to {kept}, because of system limitations ({available} file descriptors)."
        ));
        let had_inbound_places = network.limits.inbound() > 0;
        network.limits = network.limits.within(kept);
        if had_inbound_places && network.limits.inbound() == 0 {
            log_warning!(
                "No other node can connect to this one: the system allows it too few open files. It asks for {} (`ulimit -n`, or LimitNOFILE in a systemd service).",
                needs.total_with_coin_files()
            );
        }
    }
    Ok(())
}

/// Opens the log the settings ask for and installs it, then writes who wrote the node, before
/// anything else, and the first lines.
fn start_log(settings: &NodeSettings) -> Result<(), String> {
    if let Some(file) = &settings.log.file {
        create_parent_directory(file)?;
    }
    let logger =
        Logger::open_in_background(settings.log.clone()).map_err(|error| error.to_string())?;
    logging::install(logger).map_err(|error| error.to_string())?;
    log_info!("{AUTHOR_LINE}");
    // Written before a line that goes straight to the standard output or error.
    logging::flush();
    log_info!(
        "bitcoin2050d version {} ({} build)",
        env!("CARGO_PKG_VERSION"),
        BUILD_PROFILE
    );
    if let Some(file) = &settings.log.file {
        log_info!("Log file: {}", file.display());
    }
    Ok(())
}

/// Where the settings come from and what they found that was not applied.
fn report_settings(settings: &NodeSettings, told: &[String]) {
    let config_text = match &settings.config_file {
        ConfigFileUse::Read(path) => format!("{} read", path.display()),
        ConfigFileUse::Absent(path) => format!("{} absent", path.display()),
        ConfigFileUse::Unwanted(_) => "left aside by -noconf".to_owned(),
    };
    log_info!(
        "settings: network {}, data directory {}, configuration file {config_text}",
        settings.chain,
        settings.network_directory.display()
    );
    if let ConfigFileUse::Unwanted(data_directory) = &settings.config_file
        && data_directory.join(CONFIG_FILE_NAME).exists()
    {
        log_info!(
            "Data directory \"{}\" contains a \"{CONFIG_FILE_NAME}\" file which is explicitly ignored using -noconf.",
            data_directory.display()
        );
    }
    report_signet(settings.chain);
    report_own_chain(settings.chain);
    for warning in settings.warnings.iter().chain(told) {
        log_warning!("{warning}");
    }
    for line in &settings.argument_lines {
        log_info!("{line}");
    }
}

/// Which signet the node follows, when it follows one: several share its name.
fn report_signet(chain: ChainName) {
    let Some(challenge) = chain.parameters().signet_challenge() else {
        return;
    };
    log_info!("Signet with challenge {}", hex_string(challenge));
    log_info!(
        "Signet derived magic (message start): {}",
        hex_string(&chain.parameters().message_start())
    );
    if matches!(chain, ChainName::OwnSignet(_)) {
        log_info!("This signet is a test network of your own: its coins are worth nothing");
    }
}

/// Which chain of one's own the node follows, when it follows one: the four bytes tell apart two of the same name.
fn report_own_chain(chain: ChainName) {
    let ChainName::Own(own_chain) = chain else {
        return;
    };
    let parameters = own_chain.parameters();
    log_info!(
        "Chain of your own: {}, first block {}, message start {}",
        own_chain.name(),
        parameters.genesis_block_hash(),
        hex_string(&parameters.message_start())
    );
    log_info!("This chain is yours alone: its coins are worth nothing");
}

/// The directory of `file`, created at the first start.
fn create_parent_directory(file: &Path) -> Result<(), String> {
    let Some(directory) = file.parent() else {
        return Ok(());
    };
    if directory.as_os_str().is_empty() {
        return Ok(());
    }
    create_directory(directory)
}

fn create_directory(directory: &Path) -> Result<(), String> {
    refuse_links_to_nowhere(&[directory.to_path_buf()]).map_err(|error| error.to_string())?;
    std::fs::create_dir_all(directory)
        .map_err(|error| format!("creating {}: {error}", directory.display()))
}

/// The interfaces `options` ask for, started before the sync so that the RPC answers its warm-up
/// meanwhile; `None` when none is asked.
fn launch_requested(
    options: &InterfaceOptions,
    arguments: &NodeArguments,
) -> Result<Option<LaunchedInterfaces>, String> {
    if !options.needs_launch() {
        return Ok(None);
    }
    let minimum_chain_work = arguments
        .minimum_chain_work
        .unwrap_or_else(|| arguments.chain.minimum_chain_work());
    let launched = launch_interfaces(
        options,
        arguments.chain,
        minimum_chain_work,
        &arguments.state_file,
    )
    .map_err(|error| error.to_string())?;
    let publishers = launched.running.zmq.as_ref();
    let topic_count = publishers.map_or(0, |publishers| publishers.facts().len());
    log_info!(
        "interfaces: RPC at {:?}, {topic_count} ZMQ topics",
        launched.running.rpc_address
    );
    Ok(Some(launched))
}

/// The chainstates on disk put in order ([`bitcoin2050::background_validation::open_chainstates`]).
fn open_chainstates_of<Set: UtxoState>(
    arguments: &NodeArguments,
    persistence: &Persistence,
    archive: &ArchiveMode,
) -> Result<(StartingChainstates, Option<PendingStateLoad>), String> {
    let start = ChainstatesStart {
        persistence,
        chain: arguments.chain,
        snapshot: arguments.snapshot.as_deref(),
        regtest_anchor: arguments.regtest_snapshot_anchor.as_ref(),
        is_reindex: arguments.reindex_chainstate.is_some(),
    };
    let history_blocks = match archive {
        ArchiveMode::NoArchive => HistoryBlocksOnValidation::Removed,
        ArchiveMode::Full | ArchiveMode::Partial(_) => HistoryBlocksOnValidation::Kept,
    };
    open_chainstates_overlapping::<Set>(&start, history_blocks).map_err(|error| error.to_string())
}

/// What the node keeps of its history ([`bitcoin2050::archive`]): a partial archive's ledger is
/// opened on its limit file, beside the state.
fn archive_mode_of(
    arguments: &NodeArguments,
    persistence: &Persistence,
) -> Result<ArchiveMode, String> {
    match &arguments.archive {
        ArchiveArguments::NoArchive => Ok(ArchiveMode::NoArchive),
        ArchiveArguments::Full => Ok(ArchiveMode::Full),
        ArchiveArguments::Partial(plan) => partial_mode_of(persistence, plan.clone()),
        ArchiveArguments::PartialFromSeed {
            class_count,
            unit_size,
            budget_bytes,
        } => {
            let plan = seed_class_plan(persistence, *class_count, *unit_size, *budget_bytes)
                .map_err(|error| error.to_string())?;
            partial_mode_of(persistence, plan)
        }
    }
}

/// A partial archive of `plan`, its ledger opened on its limit file.
fn partial_mode_of(
    persistence: &Persistence,
    plan: PartialArchivePlan,
) -> Result<ArchiveMode, String> {
    log_info!(
        "archive: a partial archive of {} (units of {} blocks), within {} bytes",
        plan.classes,
        plan.unit_size.blocks(),
        plan.budget_bytes
    );
    keep_the_plan_of(&archive_plan_file(persistence), &plan).map_err(|error| error.to_string())?;
    let ledger = ArchiveLedger::open(&archive_limit_file(persistence), plan)
        .map_err(|error| error.to_string())?;
    // Before `archive/` is opened and pruned to the plan: the blocks fetched for an extra class an
    // earlier run chose stay.
    let extra = apply_recorded_extra_class(&ledger, &archive_choice_file(persistence))
        .map_err(|error| error.to_string())?;
    if let Some(class) = extra {
        log_info!("archive: the keeper's extra class {class}, chosen in an earlier run");
    }
    Ok(ArchiveMode::Partial(ledger))
}

/// Blocks it asks at once, then stores and flushes together.
const ARCHIVE_FETCH_BATCH_BLOCKS: usize = 16;
/// Blocks it asks in each class a peer announces.
const ARCHIVE_SAMPLES_PER_CLASS: usize = 4;
/// How long its connections, handshakes, blocks and batches may take.
const ARCHIVE_TIMEOUT: Duration = Duration::from_secs(60);

/// How the keeper of `chain`'s archive samples its peers and fetches from them.
fn keeper_settings(chain: ChainName, archive_network: &ArchiveNetworkArguments) -> KeeperSettings {
    let (network, rule_chain) = (chain.p2p_network(), chain.rule_chain());
    KeeperSettings {
        round_interval: archive_network.round_interval,
        sampling: SamplingSettings {
            network,
            chain: rule_chain,
            timeout: ARCHIVE_TIMEOUT,
            block_timeout: ARCHIVE_TIMEOUT,
            samples_per_class: ARCHIVE_SAMPLES_PER_CLASS,
        },
        rules: ChoiceRules::default(),
        fetch: FetchSettings {
            network,
            chain: rule_chain,
            timeout: ARCHIVE_TIMEOUT,
            batch_blocks: ARCHIVE_FETCH_BATCH_BLOCKS,
            max_blocks_per_round: archive_network.blocks_per_round,
        },
    }
}

/// The archive's keeper ([`bitcoin2050::archive::keeper`]), when the node keeps a partial archive
/// whose history is validated at start and the operator named peers to sample or full archives to
/// fetch from.
fn start_archive_keeper(
    started: &StartedSync<'_>,
    starting: &StartingChainstates,
    interfaces: &NodeInterfaces,
) -> Result<(), String> {
    let archive_network = started.archive_network;
    let has_peers = !archive_network.peers.is_empty() || !archive_network.sources.is_empty();
    if !has_peers || started.served_history.archive_ledger().is_none() {
        return Ok(());
    }
    if !matches!(starting, StartingChainstates::Single) {
        log_info!(
            "archive: the keeper starts at the next start, once the history's blocks are in archive/"
        );
        return Ok(());
    }
    let chain = started.request.chain;
    let seed = read_or_create_seed(&archive_seed_file(started.persistence))
        .map_err(|error| error.to_string())?;
    let setup = KeeperSetup {
        history: started.served_history.clone(),
        trusted: Arc::new(interfaces.chain.clone()),
        archive_directory: archive_directory(started.persistence),
        format: HistoryStorageFormat {
            magic: chain.block_file_magic(),
            max_block_file_size_bytes: started.options.block_file_size.max_bytes(),
            encoding: started.options.block_encoding,
        },
        choice_file: archive_choice_file(started.persistence),
        extra_class_draw: extra_class_draw_of_seed(&seed),
        samplers: archive_network.peers.clone(),
        sources: archive_network.sources.clone(),
        settings: keeper_settings(chain, archive_network),
    };
    // A peer must not foresee which blocks it will be asked for.
    let random = NodeRandom::from_system()
        .map_err(|error| format!("starting the archive keeper: {error}"))?;
    let keeper = ArchiveKeeper::open(setup, random)
        .map_err(|error| error.to_string())?
        .dialing_by(&started.options.dialer);
    spawn_archive_keeper(keeper)
        .map_err(|error| format!("starting the archive keeper: {error}"))?;
    log_info!(
        "archive: the keeper samples {} peers and fetches from {} full archives, every {} s",
        archive_network.peers.len(),
        archive_network.sources.len(),
        archive_network.round_interval.as_secs()
    );
    Ok(())
}

/// The chainstates put in order ([`open_chainstates_of`]), and what the node serves of its history
/// from the start ([`served_history_of`]), as its archive says.
fn open_chainstates_and_history<Set: UtxoState>(
    arguments: &NodeArguments,
    persistence: &Persistence,
) -> Result<(StartingChainstates, ServedHistory, Option<PendingStateLoad>), String> {
    let archive = archive_mode_of(arguments, persistence)?;
    let (starting, pending_state) = open_chainstates_of::<Set>(arguments, persistence, &archive)?;
    let served_history = served_history_of(arguments, persistence, &archive, &starting)?;
    Ok((starting, served_history, pending_state))
}

/// What the node serves of its history from the start: validated unless the history under a
/// snapshot awaits its validation, `archive/` served once it is.
fn served_history_of(
    arguments: &NodeArguments,
    persistence: &Persistence,
    archive: &ArchiveMode,
    starting: &StartingChainstates,
) -> Result<ServedHistory, String> {
    let validity = match starting {
        StartingChainstates::Single => HistoryValidity::Validated,
        StartingChainstates::UnvalidatedSnapshot { .. } => {
            HistoryValidity::AwaitingBackgroundValidation
        }
    };
    let format = storage_format_of(arguments);
    history_at_start(persistence, format, archive, validity).map_err(|error| error.to_string())
}

/// What the node starts: the chain, its peers and target, its threads, its state, and its network.
fn report_start(
    request: &SyncRequest,
    persistence: &Persistence,
    thread_count: NonZeroUsize,
    network: &NetworkArguments,
) {
    log_info!(
        "bitcoin2050d: {} from {}, target {:?}, {thread_count} threads, state in {}",
        request.chain,
        request.peers,
        request.target,
        persistence.state_file.display()
    );
    report_network(network);
}

/// Where the state lives and how often it is written: every 20,000 blocks in memory, every 1,000 on
/// disk.
fn persistence_of(arguments: &NodeArguments) -> Persistence {
    let (checkpoint_interval_blocks, checkpoint_heavy_bytes) = match arguments.utxo_state {
        UtxoStateForm::Memory => (CHECKPOINT_INTERVAL_BLOCKS, 0),
        UtxoStateForm::Disk => (DISK_CHECKPOINT_INTERVAL_BLOCKS, DISK_CHECKPOINT_HEAVY_BYTES),
    };
    Persistence {
        state_file: arguments.state_file.clone(),
        blocks_root: arguments.blocks_root.clone(),
        checkpoint_interval_blocks,
        checkpoint_heavy_bytes,
    }
}

/// The directory of every index, beside the state.
const INDEXES_DIRECTORY: &str = "indexes";

/// The locks of the directories of this node: that of its network, and those of its state and of its blocks when they are elsewhere. Two
/// nodes must not write in one of them.
#[derive(Default)]
struct HeldDirectories(BTreeMap<PathBuf, DataDirectoryLock>);

impl HeldDirectories {
    fn hold_those_of(&mut self, persistence: &Persistence) -> Result<(), String> {
        self.hold(&data_directory_of(persistence))?;
        if let Some(blocks_root) = &persistence.blocks_root {
            self.hold(blocks_root)?;
        }
        let folders = [
            persistence.chainstate_directory(),
            persistence.storage_directory(),
            data_directory_of(persistence).join(INDEXES_DIRECTORY),
        ];
        refuse_links_to_nowhere(&folders).map_err(|error| error.to_string())
    }

    /// Takes `directory`, unless this node holds it already, by this name or another.
    fn hold(&mut self, directory: &Path) -> Result<(), String> {
        create_directory(directory)?;
        let real_path = directory
            .canonicalize()
            .map_err(|error| format!("{}: {error}", directory.display()))?;
        if self.0.contains_key(&real_path) {
            return Ok(());
        }
        let lock = DataDirectoryLock::acquire(directory).map_err(|error| error.to_string())?;
        self.0.insert(real_path, lock);
        Ok(())
    }
}

fn request_of(arguments: &NodeArguments) -> Result<SyncRequest, String> {
    let directions = arguments.peers.clone();
    let mut peers = directions
        .reached_through(arguments.network.onion.clone())
        .and_through_i2p(arguments.network.i2p.clone())
        .with_permissions(arguments.network.permissions.clone());
    if let Some(map) = map_of_the_networks(arguments)? {
        peers = peers.grouped_by(map);
    }
    Ok(SyncRequest {
        chain: arguments.chain,
        peers,
        target: arguments.target,
    })
}

/// The map that `-asmap` names, read and checked; without one, the addresses are grouped by their ranges.
fn map_of_the_networks(arguments: &NodeArguments) -> Result<Option<AsMap>, String> {
    let Some(asked) = &arguments.network.as_map else {
        log_info!("Using /16 prefix for IP bucketing");
        return Ok(None);
    };
    let network_directory = arguments.state_file.parent().unwrap_or(Path::new(""));
    let map = AsMap::asked_by(asked, network_directory).map_err(|error| error.to_string())?;
    log_info!(
        "Using asmap version {} for IP bucketing",
        map.version_text()
    );
    Ok(Some(map))
}

/// The threads that validate the blocks here, the operator told when they are fewer than `-par` asks for.
fn thread_count_of(arguments: &NodeArguments) -> NonZeroUsize {
    let core_count = core_count();
    if let Some(notice) = arguments.threads.notice_on(core_count) {
        log_warning!("{notice}");
    }
    arguments.threads.count_on(core_count)
}

fn core_count() -> NonZeroUsize {
    std::thread::available_parallelism().unwrap_or(NonZeroUsize::MIN)
}

fn run_with_state<Set: UtxoState + Send + 'static>(
    arguments: &NodeArguments,
    parts: &mut NodeParts,
    milestones: &Milestones,
) -> Result<SessionEnd, String> {
    let thread_count = thread_count_of(arguments);
    let persistence = persistence_of(arguments);
    let (starting, served_history, pending_state) =
        open_chainstates_and_history::<Set>(arguments, &persistence)?;
    let options = sync_options_of(arguments, thread_count);
    if arguments.reindex_chainstate.is_some() {
        return run_reindex::<Set>(arguments, &persistence, &options).map(|()| SessionEnd::Stopped);
    }
    let request = request_of(arguments)?;
    report_start(&request, &persistence, thread_count, &arguments.network);
    if let Some(follow) = arguments.follow {
        serve_snapshots(arguments, &persistence, &served_history, &parts.interfaces);
        let verifier = ScriptVerifier::new();
        let sync_start = Instant::now();
        let started = StartedSync {
            request: &request,
            persistence: &persistence,
            verifier: &verifier,
            options,
            served_history: &served_history,
            archive_network: &arguments.archive_network,
            milestones,
        };
        let chainstates = StartedChainstates {
            starting,
            pending_state,
            cache_sizes: dbcache_of(arguments.dbcache).0.sizes(),
            swiftsync: arguments.swiftsync.clone(),
        };
        let end =
            follow_until_stopped::<Set>(&started, follow, &arguments.network, parts, chainstates)?;
        let followed = match end {
            FollowEnd::LeftForASnapshot(asked) => return Ok(SessionEnd::LeftForASnapshot(asked)),
            FollowEnd::StoppedBeforeTheTip => {
                log_info!(
                    "stopped before the tip: the next start goes on from the blocks validated"
                );
                return Ok(SessionEnd::Stopped);
            }
            FollowEnd::Followed(followed) => followed,
        };
        report_follow(&followed, sync_start.elapsed().as_secs_f64());
        log_engine_report(
            ChainstateRole::Active,
            followed.set.engine_report().as_ref(),
        );
        return Ok(SessionEnd::Stopped);
    }
    let setup = SyncSetup {
        listening: listening_of(&arguments.network, &arguments.mempool.options),
        served_history,
        pending_state,
    };
    sync_then_stop::<Set>(&request, &persistence, &options, &setup).map(|()| SessionEnd::Stopped)
}

/// What the session that ended left its chain for; `None` when the node stops.
fn snapshot_left_for(interfaces: &NodeInterfaces) -> Option<AskedSwitch> {
    let requests = &interfaces.requests;
    let is_leaving = requests.is_leaving_for_a_snapshot();
    requests.snapshot_switch().asked().filter(|_| is_leaving)
}

/// Lets `loadtxoutset` load a snapshot in the place of what is in `persistence`. The keeper of a partial archive holds its files to the end of the run:
/// such a node takes a snapshot at its first start alone.
fn serve_snapshots(
    arguments: &NodeArguments,
    persistence: &Persistence,
    served_history: &ServedHistory,
    interfaces: &NodeInterfaces,
) {
    if served_history.archive_ledger().is_some() {
        return;
    }
    interfaces.requests.snapshot_switch().serve(SwitchPlace {
        persistence: persistence.clone(),
        blocks: storage_format_of(arguments),
        trusted: arguments.regtest_snapshot_anchor,
    });
}

fn storage_format_of(arguments: &NodeArguments) -> HistoryStorageFormat {
    HistoryStorageFormat {
        magic: arguments.chain.block_file_magic(),
        max_block_file_size_bytes: arguments.block_file_size.max_bytes(),
        encoding: arguments.block_encoding,
    }
}

/// A sync to its tip, without following it: no follower ever takes a request, and a signal ends the
/// process at once.
fn sync_then_stop<Set: UtxoState>(
    request: &SyncRequest,
    persistence: &Persistence,
    options: &SyncOptions,
    setup: &SyncSetup,
) -> Result<(), String> {
    let nobody_follows = PublishedChain::new(request.chain, None);
    watch_shutdown_signals(LocalRequests::new(), nobody_follows)?;
    let verifier = ScriptVerifier::new();
    let sync_start = Instant::now();
    let synced = sync_with_state_keeping_history::<Set>(
        request,
        Some(persistence),
        &verifier,
        *options,
        setup,
    )
    .map_err(|error| error.to_string())?;
    let sync_seconds = sync_start.elapsed().as_secs_f64();
    report_sync(&synced, verifier.counts(), sync_seconds);
    log_engine_report(ChainstateRole::Active, synced.set.engine_report().as_ref());
    Ok(())
}

/// `-reindex-chainstate`: the state rebuilt from the block files up to the named tip
/// ([`bitcoin2050::reindex`]), with the sync's validation options and coins cache bound.
fn run_reindex<Set: UtxoState>(
    arguments: &NodeArguments,
    persistence: &Persistence,
    options: &SyncOptions,
) -> Result<(), String> {
    let (Some(blocks_directory), SyncTarget::Tip(tip)) =
        (arguments.reindex_chainstate.clone(), arguments.target)
    else {
        return Err("-reindex-chainstate needs -tip-height and -tip-hash".to_owned());
    };
    let request = ReindexRequest {
        chain: arguments.chain,
        blocks_directory,
        tip,
    };
    println!(
        "bitcoin2050d: reindex-chainstate of {} from {} to {} (height {}), every script run, state in {}",
        request.chain,
        request.blocks_directory.display(),
        tip.block_hash,
        tip.height,
        persistence.state_file.display()
    );
    let verifier = ScriptVerifier::new();
    let reindex_start = Instant::now();
    let reindex_options = options.for_a_rebuild::<Set>();
    let rebuilt = reindex_chainstate::<Set>(&request, persistence, &verifier, reindex_options)
        .map_err(|error| error.to_string())?;
    report_reindex(&rebuilt, verifier.counts(), reindex_start.elapsed());
    Ok(())
}

fn report_reindex<Set>(rebuilt: &ReindexedChain<Set>, counts: VerifierCounts, elapsed: Duration) {
    println!(
        "reindexed in {:.3} s: {} blocks, {} headers off the chain, {} batches; {} inputs verified, {} in their usual form and {} by the script interpreter; {} without a verdict",
        elapsed.as_secs_f64(),
        rebuilt.chain_block_count,
        rebuilt.off_chain_header_count,
        rebuilt.batch_count,
        rebuilt.tally.verified_inputs,
        counts.direct_inputs,
        counts.interpreted_inputs,
        rebuilt.tally.uncovered_inputs
    );
    let wall = rebuilt.wall_times;
    println!(
        "wall time: wiping {:.3} s, planning {:.3} s, waiting for blocks {:.3} s, validating {:.3} s, writes on the bound {:.3} s (outside the validation), shutdown {:.3} s",
        wall.wiping.as_secs_f64(),
        wall.planning.as_secs_f64(),
        wall.waiting_for_blocks.as_secs_f64(),
        wall.validating.as_secs_f64(),
        wall.writes_on_bound.as_secs_f64(),
        wall.shutdown.as_secs_f64()
    );
    report_cache(&rebuilt.cache);
}

/// What a sync starts with.
#[derive(Clone, Copy)]
struct StartedSync<'sync> {
    request: &'sync SyncRequest,
    persistence: &'sync Persistence,
    verifier: &'sync ScriptVerifier,
    options: SyncOptions,
    /// What the node keeps and serves of its history ([`bitcoin2050::archive`]).
    served_history: &'sync ServedHistory,
    /// The peers the archive's keeper samples and fetches from.
    archive_network: &'sync ArchiveNetworkArguments,
    milestones: &'sync Milestones,
}

/// The chainstates the node starts with ([`bitcoin2050::background_validation`]), and the split of
/// `-dbcache` that `getchainstates` shows.
struct StartedChainstates {
    starting: StartingChainstates,
    /// The snapshot loading beside the headers, if any ([`bitcoin2050::pending_state`]).
    pending_state: Option<PendingStateLoad>,
    cache_sizes: CacheSizes,
    /// `SwiftSync` for the history under the snapshot, when the operator asked for it.
    swiftsync: Option<SwiftSyncConfig>,
}

/// How a session that follows the chain ends.
enum FollowEnd<Set> {
    /// Once at the tip.
    Followed(Box<FollowReport<Set>>),
    StoppedBeforeTheTip,
    /// Another one starts, on this snapshot.
    LeftForASnapshot(AskedSwitch),
}

/// The sync, then the tip followed as `follow` says, answering the interfaces of `parts` or, without a server, the stop signals only. The interfaces are
/// stopped at the end, unless another session follows.
fn follow_until_stopped<Set: UtxoState + Send + 'static>(
    started: &StartedSync<'_>,
    follow: FollowSettings,
    network: &NetworkArguments,
    parts: &mut NodeParts,
    chainstates: StartedChainstates,
) -> Result<FollowEnd<Set>, String> {
    let interfaces = parts.interfaces.clone();
    let first_mempool = parts.mempool.take();
    let place = match &first_mempool {
        Some(_) => SessionPlace::First,
        None => SessionPlace::AfterAnother,
    };
    if place == SessionPlace::First {
        watch_what_stops_the_node(&interfaces, started.milestones)?;
        start_archive_keeper(started, &chainstates.starting, &interfaces)?;
    }
    let mempool = first_mempool
        .or_else(|| interfaces.requests.snapshot_switch().take_mempool())
        .ok_or("the session before left no mempool")?;
    if place == SessionPlace::First {
        report_script_cache(&mempool);
    }
    let pending_state = chainstates.pending_state.clone();
    let running_chainstates = start_chainstates::<Set>(started, chainstates, &interfaces)?;
    let publication = running_chainstates.publication;
    interfaces.chain.publish_chainstates(publication.clone());
    let setup = FollowSetup {
        following: following_of(follow, network, interfaces, mempool),
        local_addresses: network.local_addresses.clone(),
        chainstate_share: running_chainstates.active_share.clone(),
        served_history: started.served_history.clone(),
        pending_state,
    };
    let followed = follow_telling_when_ready::<Set>(started, setup, &parts.interfaces, place);
    let followed = match followed {
        Ok(report) => Ok(Some(report)),
        Err(FollowError::Sync(SyncError::StopRequested)) => Ok(None),
        Err(error) => Err(error.to_string()),
    };
    let left_for = parts.stop_unless_left_for_a_snapshot(followed.is_ok(), started.milestones);
    if let (Some(share), Some(thread)) = (
        &running_chainstates.active_share,
        running_chainstates.background_thread,
    ) {
        stop_background_validation(share, thread);
    }
    if let HistoryValidation::Invalid { message } = publication.validation() {
        // The snapshot's engine is closed before its directory is set aside.
        drop(followed);
        let invalid = invalidate_snapshot_chainstate(started.persistence)
            .map_err(|error| fatal_error_message(&format!("{message}\n{error}")))?;
        log_info!(
            "[snapshot] the invalid snapshot chainstate is left in {}",
            invalid.display()
        );
        return Err(fatal_error_message(&message));
    }
    let followed = followed?;
    Ok(match (left_for, followed) {
        (Some(asked), _followed) => FollowEnd::LeftForASnapshot(asked),
        (None, Some(report)) => FollowEnd::Followed(Box::new(report)),
        (None, None) => FollowEnd::StoppedBeforeTheTip,
    })
}

/// Where a session comes in the run of the node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionPlace {
    First,
    AfterAnother,
}

/// The sync, then the tip followed as `setup` says; who waits for the node is told once the chain that `interfaces` read is there, the first time.
fn follow_telling_when_ready<Set: UtxoState + Send + 'static>(
    started: &StartedSync<'_>,
    setup: FollowSetup,
    interfaces: &NodeInterfaces,
    place: SessionPlace,
) -> Result<FollowReport<Set>, FollowError> {
    std::thread::scope(|scope| {
        if place == SessionPlace::First {
            scope.spawn(|| started.milestones.tell_ready_once_open(&interfaces.chain));
        }
        let followed = sync_and_follow_with_local_addresses::<Set>(
            started.request,
            started.persistence,
            started.verifier,
            started.options,
            setup,
        );
        // A node that ends before it was ready is waited for no more. The next session is waited for.
        if !interfaces.requests.is_leaving_for_a_snapshot() {
            interfaces.chain.announce_shutdown();
        }
        followed
    })
}

/// The chainstates of a node that runs.
struct RunningChainstates {
    /// What the interfaces read of them.
    publication: ChainstatesPublication,
    /// The active chainstate's share, while the history under a snapshot is validated.
    active_share: Option<ChainstateShare>,
    /// The background chainstate's thread, then.
    background_thread: Option<JoinHandle<HistoryValidation>>,
}

impl RunningChainstates {
    /// The active chainstate alone.
    fn single(cache_sizes: CacheSizes) -> RunningChainstates {
        RunningChainstates {
            publication: ChainstatesPublication::single(cache_sizes),
            active_share: None,
            background_thread: None,
        }
    }
}

/// Starts the chainstates: with a snapshot not validated yet, the background one on its thread.
fn start_chainstates<Set: UtxoState + Send + 'static>(
    started: &StartedSync<'_>,
    chainstates: StartedChainstates,
    interfaces: &NodeInterfaces,
) -> Result<RunningChainstates, String> {
    let swiftsync = chainstates
        .swiftsync
        .filter(|_config| is_history_free_for_swiftsync(&started.options, &interfaces.chain));
    let StartingChainstates::UnvalidatedSnapshot {
        target,
        background,
        resumed_height,
    } = chainstates.starting
    else {
        return Ok(RunningChainstates::single(chainstates.cache_sizes));
    };
    let chain = started.request.chain;
    let (active_share, background_share) = ChainstateShare::pair(
        started.options.coins_cache,
        ChainstatesPhase::ActiveInInitialDownload,
    );
    // The background chainstate's blocks are the active chain's up to the snapshot.
    let background_chain = interfaces.chain.history_chain();
    let publication = ChainstatesPublication::with_snapshot(
        chainstates.cache_sizes,
        SnapshotChainstates {
            base: target.base,
            base_chain_transaction_count: target.base_chain_transaction_count,
            background_chain: background_chain.clone(),
            resumed_height,
            share: active_share.clone(),
        },
    );
    tell_where_the_history_resumes(&publication, &background, resumed_height);
    let setup = BackgroundSetup {
        chain,
        // The active chainstate's peers.
        peers: PeerSource::ActiveChainstate,
        persistence: background,
        options: started.options,
        share: background_share,
        target,
        chainstates: publication.clone(),
        background_chain,
        active_chain: interfaces.chain.clone(),
        stop_requests: interfaces.requests.clone(),
        resumed_height,
    };
    log_info!(
        "[snapshot] the snapshot at {} (height {}) is not validated yet: its history is validated in the background from height {resumed_height}, through the active chainstate's peers, as soon as its headers hold the base",
        target.base.block_hash,
        target.base.height
    );
    let extras = BackgroundExtras {
        swiftsync,
        history: started.served_history.clone(),
        removal: BackgroundRemoval::under(started.served_history),
    };
    report_swiftsync(extras.swiftsync.as_ref());
    let background_thread =
        spawn_background_validation_keeping::<Set, _>(setup, extras, ScriptVerifier::new())
            .map_err(|error| format!("starting the background chainstate: {error}"))?;
    Ok(RunningChainstates {
        publication,
        active_share: Some(active_share),
        background_thread: Some(background_thread),
    })
}

/// Tells `publication` how many transactions the history of `background` has up to `resumed_height`: its own session says it later, once it opened its files.
fn tell_where_the_history_resumes(
    publication: &ChainstatesPublication,
    background: &Persistence,
    resumed_height: u32,
) {
    if resumed_height == 0 {
        return;
    }
    match transactions_up_to(&background.storage_directory(), resumed_height) {
        Ok(transaction_count) => publication.tell_resumed_transactions(transaction_count),
        Err(error) => log_warning!(
            "[snapshot] the progress of the history is not known before its validation goes on: {error}"
        ),
    }
}

/// Whether nobody reads the history before `SwiftSync` ends. What the servers told it is judged there alone, and the index of a node that prunes reads each block
/// before it is deleted: it would keep what one of them told wrongly.
fn is_history_free_for_swiftsync(options: &SyncOptions, chain: &PublishedChain) -> bool {
    let is_read_as_it_goes = options.prune.is_some() && chain.is_read_by_an_index();
    if is_read_as_it_goes {
        log_info!(
            "[swiftsync] left aside: an index reads each block of the history before this node deletes it"
        );
    }
    !is_read_as_it_goes
}

/// What `SwiftSync` the background chainstate tries first, if any.
fn report_swiftsync(swiftsync: Option<&SwiftSyncConfig>) {
    let Some(config) = swiftsync else {
        return;
    };
    log_info!(
        "[swiftsync] the history is validated with SwiftSync first, hints {}, {} BIP-455 server(s), own records of {} blocks",
        config.hints_file.display(),
        config.servers.len(),
        config.own_records_window
    );
}

/// The sync's options from the command line.
fn sync_options_of(arguments: &NodeArguments, thread_count: NonZeroUsize) -> SyncOptions {
    let coins_cache = coins_cache_of(arguments.dbcache, arguments.utxo_state);
    let batch_limits = BatchLimits {
        target_bytes: BATCH_TARGET_BYTES,
        max_blocks: BATCH_MAX_BLOCKS,
    };
    let mut options = SyncOptions::with_threads(thread_count, batch_limits);
    options.coins_cache = coins_cache;
    options.coin_writes = arguments.coin_writes;
    match arguments.utxo_state {
        UtxoStateForm::Memory => {}
        UtxoStateForm::Disk => {
            let most_growth_bytes = coins_cache.most_batch_growth_bytes();
            options.download = options
                .download
                .with_batch_coin_growth_bytes(most_growth_bytes);
        }
    }
    options.assembly.pipeline.window_blocks = PIPELINE_WINDOW_BLOCKS;
    options.named_peers = match arguments.target {
        SyncTarget::BestChain => NamedPeers::DialledForEver,
        SyncTarget::Tip(_) => NamedPeers::DialledOnce,
    };
    // Every peer that the operator names is called, however many: only those that the node picks are counted.
    if let Some(named_count) = NonZeroUsize::new(arguments.peers.named_address_count()) {
        options.outbound_peers = options.outbound_peers.max(named_count);
    }
    options.prune = arguments.prune;
    options.block_file_size = arguments.block_file_size;
    options.assume_valid = arguments.assume_valid;
    options.coins_at_start = arguments.made_again.coins;
    options.max_tip_age = arguments.max_tip_age;
    options.low_work = arguments.minimum_chain_work.map(|minimum_chain_work| {
        LowWorkGuard::for_chain(arguments.chain).with_minimum(minimum_chain_work)
    });
    options.block_encoding = arguments.block_encoding;
    options.last_blocks_check = arguments.last_blocks_check;
    options.is_check_asked = arguments.is_check_asked;
    options.coin_store = arguments.coin_store;
    options.self_checks = arguments.self_checks;
    options.fixed_seeding = arguments.fixed_seeding;
    options.network = NetworkSettings {
        limits: arguments.network.limits,
        transport: arguments.network.transport,
        user_agent: arguments.network.user_agent,
        silence_grace: arguments.network.silence_grace,
        takes_filters: arguments.network.takes_filters,
        buffers: arguments.network.buffers,
        transaction_send_rate: arguments.mempool.transaction_send_rate,
    };
    options.connect_timeout = arguments.network.connect_timeout;
    options.handshake_timeout = arguments.network.handshake_timeout;
    options.activity = arguments.network.activity;
    options.upload_limit_bytes = arguments.network.upload_limit_bytes;
    options.capture = arguments.network.capture;
    options.reconciliation = arguments.network.reconciliation;
    options.dialer = arguments.network.outbound.dialer;
    options.reachable_networks = arguments.network.outbound.reachable;
    options.is_onion_wanted = arguments.network.outbound.is_onion_wanted;
    options
}

/// `--dbcache` given, or the default for this machine, and where it comes from.
fn dbcache_of(given: Option<DbCache>) -> (DbCache, String) {
    if let Some(given) = given {
        return (given, "given".to_owned());
    }
    let total_ram_bytes = machine_total_ram_bytes();
    let ram_text = total_ram_bytes.map_or_else(
        || "an unknown memory".to_owned(),
        |bytes| format!("{} MiB of memory", bytes / MEBIBYTE_BYTES),
    );
    let default = DbCache::by_ram(total_ram_bytes);
    (default, format!("the default for {ram_text}"))
}

/// The bound of the state's coins cache and its engine's resident memory together: the coins share
/// of `--dbcache` given, or of the default for this machine.
fn coins_cache_of(given: Option<DbCache>, utxo_state: UtxoStateForm) -> CoinsCacheBudget {
    let (dbcache, source) = dbcache_of(given);
    let warning = machine_total_ram_bytes().and_then(|bytes| dbcache.oversized_warning(bytes));
    if let Some(warning) = warning {
        logging::warn_at_the_start(&warning);
    }
    let coins_cache = CoinsCacheBudget::of_dbcache(dbcache);
    match utxo_state {
        UtxoStateForm::Disk => log_info!(
            "dbcache {} MiB ({source}): the coins cache of the state on disk and its engine's resident memory are bound to {} MiB together",
            dbcache.total_bytes() / MEBIBYTE_BYTES,
            coins_cache.bytes() / MEBIBYTE_BYTES
        ),
        UtxoStateForm::Memory => log_info!(
            "dbcache {} MiB ({source}): no bound, the state is kept whole in memory",
            dbcache.total_bytes() / MEBIBYTE_BYTES
        ),
    }
    coins_cache
}

/// What became of the coins cache: its writes on the bound and its peak.
fn report_cache(cache: &CacheReport) {
    log_info!(
        "coins cache: bound {} bytes with the engine's resident memory, plus the unused part of the mempool's {} bytes, {} writes on the bound, peak {} bytes estimated, largest growth over one batch {} bytes; engine resident at most {} bytes, coins and engine together at most {} bytes",
        cache.bound_bytes,
        cache.lent_mempool_limit_bytes,
        cache.writes_on_bound,
        cache.peak_usage_bytes,
        cache.largest_batch_growth_bytes,
        cache.engine_resident_peak_bytes,
        cache.peak_with_engine_bytes
    );
}

/// The follower's side of the interfaces when no server runs (`-server=0`, no ZMQ): the requests
/// still reach it, so that a signal stops it cleanly.
fn interfaces_without_server(chain: ChainName) -> NodeInterfaces {
    NodeInterfaces {
        chain: PublishedChain::new(chain, None),
        requests: LocalRequests::new(),
        mining: None,
        notifications: Vec::new(),
    }
}

/// Stops the node when the system asks for it ([`bitcoin2050::shutdown`]).
fn watch_shutdown_signals(requests: LocalRequests, chain: PublishedChain) -> Result<(), String> {
    let signals = StopSignals::watch()
        .map_err(|error| format!("watching the signals that stop the node: {error}"))?;
    std::thread::Builder::new()
        .name("shutdown-signals".to_owned())
        .spawn(move || {
            signals.answer_each(|signal| act_on_stop_signal(&requests, &chain, signal));
        })
        .map(drop)
        .map_err(|error| format!("starting the signal thread: {error}"))
}

/// Stops the node when the system asks for it, or once its chain has a new block at the height its operator gave
/// ([`stop_once_at`]).
fn watch_what_stops_the_node(
    interfaces: &NodeInterfaces,
    milestones: &Milestones,
) -> Result<(), String> {
    let (requests, chain) = (interfaces.requests.clone(), interfaces.chain.clone());
    watch_shutdown_signals(requests.clone(), chain.clone())?;
    let Some(height) = milestones.last_height else {
        return Ok(());
    };
    std::thread::Builder::new()
        .name("last-height".to_owned())
        .spawn(move || stop_once_at(height, &requests, &chain))
        .map(drop)
        .map_err(|error| format!("starting the thread that watches the height: {error}"))
}

/// What one of these signals does.
fn act_on_stop_signal(requests: &LocalRequests, chain: &PublishedChain, signal: i32) {
    match answer_stop_signal(requests) {
        ShutdownAction::StopRequested => {
            // At once: the follower may be waiting for a wallet that reads old blocks.
            chain.announce_shutdown();
            log_info!("signal {signal}: stopping cleanly, what the node holds is written");
        }
        ShutdownAction::ExitNow => {
            log_info!(
                "signal {signal} before the sync: exiting now; the state on disk stands at its last write, and the next start resumes from it"
            );
            logging::flush();
            std::process::exit(EXIT_STATUS_STOPPED_BY_SIGNAL);
        }
        ShutdownAction::AlreadyStopping => log_info!("signal {signal}: already stopping"),
    }
}

/// How the node follows the tip as `follow` says: with a mempool, from which compact blocks are rebuilt unless
/// `-blocksonly` leaves it nearly empty.
fn following_of(
    follow: FollowSettings,
    network: &NetworkArguments,
    interfaces: NodeInterfaces,
    mut mempool: MempoolRuntime,
) -> Following {
    mempool.set_logging(EventLogging::Lines);
    Following {
        follow: FollowOptions {
            until: if follow.stops_once_the_disk_is_read {
                FollowUntil::DiskRead
            } else {
                FollowUntil::Elapsed(follow.duration)
            },
            state_write_interval: follow.state_write_interval,
        },
        mempool: Some(mempool),
        binds: network.binds.clone(),
        interfaces: Some(interfaces),
    }
}

/// What the payments whose scripts passed may take, and how many of them that is.
fn report_script_cache(mempool: &MempoolRuntime) {
    const BYTES_PER_MEBIBYTE: usize = 1 << 20;
    let held = mempool.shared().read();
    log_info!(
        "Using {} MiB for the script execution cache, able to store {} elements",
        held.options().script_cache_bytes / BYTES_PER_MEBIBYTE,
        held.script_cache().capacity_entries()
    );
}

/// Where a sync without following listens, as `network` says
fn listening_of<'node>(
    network: &'node NetworkArguments,
    mempool: &MempoolOptions,
) -> Listening<'node> {
    Listening {
        binds: &network.binds,
        local_addresses: network.local_addresses.clone(),
        // The node runs its mempool once synced, empty during the sync: its limit is lent to the
        // coins cache meanwhile, as the node lends it.
        lent_mempool_limit_bytes: mempool.max_size_bytes,
    }
}

/// The networks the node picks its peers on, as the log tells them at start.
fn networks_line(reachable: ReachableNetworks) -> String {
    if reachable == ReachableNetworks::none() {
        return String::from("peers picked on: none, until Tor says the way to the onion services");
    }
    format!("peers picked on: {reachable}")
}

/// The network the node runs with: its slots, its transport, where it listens.
fn report_network(network: &NetworkArguments) {
    log_info!(
        "connections: {}; transport {:?}",
        network.limits,
        network.transport
    );
    if let MaxConnectionsSetting::Lowered { given } = network.max_connections_setting {
        log_info!(
            "--max-connections {given} lowered to {}, the highest",
            network.limits.max_connections()
        );
    }
    let (called, wanted) = (
        network.limits.outbound_full_relay(),
        network.limits.outbound_full_relay_wanted(),
    );
    if wanted > called.max(MAX_OUTBOUND_FULL_RELAY_CONNECTIONS) {
        log_warning!(
            "-outboundpeers={wanted} lowered to {called}: {} connections at most leave no more",
            network.limits.max_connections()
        );
    }
    let outbound = &network.outbound;
    if outbound.dialer != Dialer::direct() {
        log_info!("proxies: {}", outbound.dialer);
    }
    if outbound.reachable != ReachableNetworks::default() {
        log_info!("{}", networks_line(outbound.reachable));
    }
    if network.binds.is_empty() {
        log_info!("not listening");
    } else {
        log_info!(
            "listening on {:?} (port {}); discovery {:?}, own address advertised {:?}",
            network.binds,
            network.listen_port,
            network.local_addresses.discovery,
            network.local_addresses.advertisement
        );
    }
}

/// The peers connected at the end, and what became of compact blocks and inbound connections.
fn report_peers<Set>(followed: &FollowReport<Set>) {
    let inbound = followed.inbound;
    log_info!(
        "inbound connections: {} accepted, {} refused, {} evicted",
        inbound.accepted,
        inbound.refused,
        inbound.evicted
    );
    let compact = followed.compact;
    log_info!(
        "compact blocks: {} received, {} rebuilt at once, {} after getblocktxn ({} transactions asked), {} fell back to the whole block, {} ignored; {} sent",
        compact.received,
        compact.rebuilt_at_once,
        compact.rebuilt_after_request,
        compact.transactions_requested,
        compact.fell_back_to_whole_block,
        compact.ignored,
        followed.compact_blocks_sent
    );
    report_peer_summaries(&followed.peers);
}

/// One line per connected peer: its kind, its transport, its compact-block state.
fn report_peer_summaries(peers: &[PeerSummary]) {
    for summary in peers {
        let handshake = &summary.handshake;
        let user_agent = shown_user_agent(&handshake.their_version.user_agent);
        let session_id = handshake
            .session_id
            .map_or_else(|| "none".to_owned(), |session| session.to_hex());
        log_info!(
            "peer {} {} {:?} {user_agent} transport {:?} (retried in v1: {}) session {session_id}; compact: provides {}, asked us high bandwidth {}, our announcer {}; min ping {:?}",
            summary.peer.number(),
            summary.address,
            summary.kind,
            handshake.transport,
            handshake.retried_in_v1,
            summary.compact.provides_compact_blocks,
            summary.compact.wants_high_bandwidth,
            summary.compact.is_our_announcer,
            summary.min_ping
        );
    }
}

fn report_follow<Set: UtxoStore>(followed: &FollowReport<Set>, total_seconds: f64) {
    report_peers(followed);
    report_cache(&followed.cache);
    log_info!(
        "followed from {} (height {}) to {} (height {}) in {total_seconds:.0} s: {} blocks connected, {} reorganisations, {} states written, {} announcements",
        followed.initial_tip.block_hash,
        followed.initial_tip.height,
        followed.tip.block_hash,
        followed.tip.height,
        followed.connected_block_count,
        followed.reorganisations.len(),
        followed.state_write_count,
        followed.announcement_count
    );
    for reorganisation in &followed.reorganisations {
        log_info!(
            "reorganisation from {} (height {}) at fork height {}: {} blocks disconnected",
            reorganisation.old_tip.block_hash,
            reorganisation.old_tip.height,
            reorganisation.fork_height,
            reorganisation.disconnected.len()
        );
    }
    for refused in &followed.refused_blocks {
        log_info!(
            "refused block {} at height {} ({:?}, sent by {:?}): {}",
            refused.block.block_hash,
            refused.block.height,
            refused.verdict,
            refused.sender,
            refusal_text(&refused.block.error)
        );
    }
    for dropped in &followed.dropped_peers {
        log_info!(
            "left {} ({:?}): {}",
            dropped.address,
            dropped.discouragement,
            dropped.cause
        );
    }
    log_info!(
        "final state: {} coins at {} (height {})",
        followed.set.coin_count(),
        followed.tip.block_hash,
        followed.tip.height
    );
}

/// Where the sync started and which scripts it skipped below the assumed-valid block.
fn report_starting_point<Set: UtxoStore>(synced: &SyncedChain<Set>) {
    match synced.last_assumed_valid_height {
        Some(height) => log_info!(
            "scripts not run up to height {height}, below the assumed-valid block: {} inputs",
            synced.assumed_valid_inputs
        ),
        None => log_info!("every script run: no block below the assumed-valid block"),
    }
    match synced.resumed_from {
        Some(checkpoint) => log_info!(
            "resumed from the state at {} (height {})",
            checkpoint.block_hash,
            checkpoint.height
        ),
        None => log_info!("started from the genesis block"),
    }
}

/// The blocks refused and the peers left during the sync, one line each.
fn report_refusals<Set>(synced: &SyncedChain<Set>) {
    for refused in &synced.refused_blocks {
        log_info!(
            "refused block {} at height {} ({:?}, sent by {:?}): {}",
            refused.block.block_hash,
            refused.block.height,
            refused.verdict,
            refused.sender,
            refusal_text(&refused.block.error)
        );
    }
    for dropped in &synced.dropped_peers {
        log_info!(
            "left {} ({:?}): {}",
            dropped.address,
            dropped.discouragement,
            dropped.cause
        );
    }
}

/// Where the validation's time went: the check and verify times add up every thread's, the others
/// are the ordered thread's own.
fn report_stages(stages: &StageTimes) {
    log_info!(
        "validation stages: checks {:.3} s and verifications {:.3} s over every thread; the ordered thread connected {:.3} s, confirmed {:.3} s, freed {:.3} s, helped {:.3} s, waited {:.3} s",
        stages.check.as_secs_f64(),
        stages.verify.as_secs_f64(),
        stages.connect.as_secs_f64(),
        stages.confirm.as_secs_f64(),
        stages.freeing.as_secs_f64(),
        stages.ordered_thread_helping.as_secs_f64(),
        stages.ordered_thread_waiting.as_secs_f64()
    );
}

fn report_sync<Set: UtxoStore>(
    synced: &SyncedChain<Set>,
    counts: VerifierCounts,
    sync_seconds: f64,
) {
    match &synced.peer {
        Some(handshake) => {
            let user_agent = shown_user_agent(&handshake.their_version.user_agent);
            log_info!(
                "headers from {user_agent}, protocol {}; {} headers; {} peers left",
                handshake.their_version.protocol_version,
                synced.header_count,
                synced.dropped_peers.len()
            );
        }
        None => log_info!(
            "headers from the active chainstate; {} headers; {} peers left",
            synced.header_count,
            synced.dropped_peers.len()
        ),
    }
    report_refusals(synced);
    report_starting_point(synced);
    log_info!(
        "synced in {sync_seconds:.3} s, {} batches: {} inputs verified, {} in their usual form and {} by the script interpreter; {} without a verdict",
        synced.batch_count,
        synced.tally.verified_inputs,
        counts.direct_inputs,
        counts.interpreted_inputs,
        synced.tally.uncovered_inputs
    );
    let wall = synced.wall_times;
    log_info!(
        "wall time: handshake {:.3} s, headers {:.3} s, starting point {:.3} s, waiting for blocks {:.3} s, validating {:.3} s, storing blocks and undo data {:.3} s, {} checkpoints with their storage flushes {:.3} s",
        wall.handshake.as_secs_f64(),
        wall.headers.as_secs_f64(),
        wall.starting_point.as_secs_f64(),
        wall.waiting_for_blocks.as_secs_f64(),
        wall.validating.as_secs_f64(),
        wall.storing.as_secs_f64(),
        synced.checkpoint_count,
        wall.checkpoints.as_secs_f64()
    );
    report_stages(&synced.stage_times);
    report_peer_summaries(&synced.peers);
    report_cache(&synced.cache);
    log_info!(
        "final state: {} coins at {} (height {})",
        synced.set.coin_count(),
        synced.tip.block_hash,
        synced.tip.height
    );
}

#[cfg(test)]
mod tests {
    use super::{ERROR_PREFIX, Milestones, standard_error_text, sync_options_of};
    use bitcoin2050::arguments::parse_arguments;
    use bitcoin2050::background::ThisProcess;
    use bitcoin2050::chain::ChainName;
    use bitcoin2050::chain_work::ChainWork;
    use bitcoin2050::rpc::allow_list::Subnet;
    use bitcoin2050::services::chain_view::{ChainEntry, ChainPlace, PublishedChain};
    use bitcoin2050::services::launch::LaunchError;
    use std::num::NonZeroUsize;
    use std::path::PathBuf;
    use std::time::Duration;

    /// The pool of the peers is given what the options say of the connections.
    #[test]
    fn derived_the_options_of_the_connections_reach_the_peers() {
        let line = "--chain regtest --state-file state.bin --timeout 700 --maxsendbuffer 7 --maxreceivebuffer 9";
        let words: Vec<String> = line.split_whitespace().map(str::to_owned).collect();
        let arguments = parse_arguments(&words).unwrap();

        let options = sync_options_of(&arguments, NonZeroUsize::MIN);

        assert_eq!(options.connect_timeout, Duration::from_millis(700));
        assert_eq!(options.network.buffers.send_bytes, 7_000);
        assert_eq!(options.network.buffers.receive_bytes, 9_000);
    }

    /// Long enough to see that nobody is told.
    const A_WHILE: Duration = Duration::from_millis(100);

    /// A node started in the background, and the file where whoever started it reads that it is ready.
    fn started_in_the_background(name: &str) -> (Milestones, PathBuf) {
        let file_name = format!("ready-{}-{name}", std::process::id());
        let news_file = super::test_folders::own_folder().join(file_name);
        std::fs::remove_file(&news_file).ok();
        let milestones = Milestones {
            this_process: ThisProcess::Copy {
                news_file: Some(news_file.clone()),
            },
            pid_file: None,
            at_startup: None,
            at_shutdown: Vec::new(),
            last_height: None,
        };
        (milestones, news_file)
    }

    #[test]
    fn passing_a_node_is_said_to_be_ready_once_its_chain_is_there() {
        let (milestones, news_file) = started_in_the_background("answers");
        let chain = PublishedChain::new(ChainName::Regtest, None);
        let header = ChainName::Regtest.p2p_network().genesis_header();
        let first_block = ChainEntry {
            block_hash: header.block_hash(),
            header,
            height: 0,
            chain_work: ChainWork::ZERO,
            transaction_count: 1,
            block_position: None,
            undo_position: None,
            place: ChainPlace::Active,
        };

        let is_said_before = std::thread::scope(|scope| {
            scope.spawn(|| milestones.tell_ready_once_open(&chain));
            std::thread::sleep(A_WHILE);
            let is_said_before = news_file.exists();
            chain.publish_all(&[first_block], Vec::new());
            is_said_before
        });

        assert!(!is_said_before);
        assert!(news_file.exists());
        std::fs::remove_file(&news_file).unwrap();
    }

    #[test]
    fn breaking_a_node_that_stops_before_it_answers_is_never_said_to_be_ready() {
        let (milestones, news_file) = started_in_the_background("stops");
        let chain = PublishedChain::new(ChainName::Regtest, None);
        chain.announce_shutdown();

        milestones.tell_ready_once_open(&chain);

        assert!(!news_file.exists());
    }

    #[test]
    fn passing_a_start_up_error_is_written_after_the_prefix() {
        assert_eq!(
            standard_error_text("Cannot obtain a lock on directory"),
            "Error: Cannot obtain a lock on directory"
        );
    }

    #[test]
    fn breaking_a_bad_rpcallowip_writes_the_two_errors() {
        let Err(invalid) = Subnet::parse("999.1.2.3/40") else {
            panic!("a bad subnet must be refused");
        };
        let message = LaunchError::RpcAllowIp(invalid).to_string();

        let lines: Vec<String> = standard_error_text(&message)
            .lines()
            .map(str::to_owned)
            .collect();

        assert_eq!(lines.len(), 2);
        assert!(
            lines[0].starts_with("Error: Invalid -rpcallowip subnet specification: 999.1.2.3/40.")
        );
        assert_eq!(
            lines[1],
            "Error: Unable to start HTTP server. See debug log for details."
        );
    }

    /// The word alone is no prefix: a program that reads the errors of the node finds each after the same one.
    #[test]
    fn breaking_a_message_that_begins_with_the_word_has_its_prefix_all_the_same() {
        assert_eq!(
            standard_error_text("Error reading configuration file: parse error on line 3"),
            "Error: Error reading configuration file: parse error on line 3"
        );
    }

    #[test]
    fn neutral_a_message_that_has_its_prefix_keeps_one() {
        let with_it = "Error: Prune mode is incompatible with -txindex.";

        assert_eq!(standard_error_text(with_it), with_it);
    }

    #[test]
    fn inverse_writing_twice_adds_the_prefix_once() {
        let once = standard_error_text("disk full");

        assert_eq!(standard_error_text(&once), once);
    }

    #[test]
    fn derived_the_prefix_is_error_and_a_colon() {
        assert_eq!(ERROR_PREFIX, "Error: ");
        assert_eq!(standard_error_text(""), "Error: ");
    }
}
