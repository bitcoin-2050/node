//! The history under a snapshot validated in the background.

use std::fmt;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use bitcoin2050_primitives::BlockHash;
use bitcoin2050_snapshot::{SnapshotAnchor, UtxoSetHash, pinned_anchor};
use bitcoin2050_validation::chain::{ChainError, ChainTip};
use bitcoin2050_validation::verify::InputVerifier;

use crate::archive::layout::{
    ArchiveLayoutError, HistoryStorageFormat, open_history_blocks, preserve_history_blocks,
};
use crate::archive::served_history::ServedHistory;
use crate::chain::ChainName;
use crate::chainstate_share::{BackgroundStart, ChainstateRole, ChainstateShare, ChainstatesPhase};
use crate::clock::Instant;
use crate::engine_report::log_engine_report;
use crate::history_counts::{HistoryCounts, history_counts_file};
use crate::local_address::LocalAddressPolicy;
use crate::misbehaviour::{BlockVerdict, verdict_of};
use crate::paged_state::PagedUtxoState;
use crate::pending_state::{LoadedState, PendingStateLoad};
use crate::services::chain_view::PublishedChain;
use crate::services::chainstates::{ChainstatesPublication, HistoryValidation};
use crate::services::requests::{LocalRequest, LocalRequests, RequestFailure};
use crate::services::sync_publication::{HeadersBeyondTip, SyncPublication};
use crate::settings::CLIENT_NAME;
use crate::snapshot_chainstates::{
    ChainstatesError, ChainstatesOnDisk, active_persistence, background_persistence,
    has_invalid_snapshot_chainstate, inspect_chainstates, invalid_chainstate_directory,
    invalidate_snapshot_chainstate, is_history_being_read, note_history_being_validated,
    promote_background_chainstate, remove_background_chainstate,
};
use crate::snapshot_load::{
    SnapshotLoadError, load_snapshot_keeping_state, pinned_anchor_of, snapshot_network_of,
    utxo_state_hash_until_stop,
};
use crate::state::{StateError, UtxoState, paged_checkpoint_of};
use crate::swiftsync::history::{
    AttemptFault, SwiftSyncConfig, promote_final_set, remove_attempt, swiftsync_directory,
    swiftsync_persistence,
};
use crate::swiftsync::plan::{SwiftSyncPlan, write_plan};
use crate::swiftsync::state::SwiftSyncState;
use crate::sync::{
    AfterSync, PeerSource, Persistence, SessionPlan, SyncError, SyncOptions, SyncRequest,
    SyncTarget, sync_keeping_session,
};
use crate::system_files;
use crate::thread_priority::go_behind_the_others;
use crate::unfinished_state::{UnfinishedStateError, remove_unfinished_state};

/// Who the message tells the operator to report to
const BUG_REPORT_RECIPIENT: &str = "the Bitcoin 2050 developers";

/// How long the background thread waits before it looks again whether the active chainstate caught
/// up: the wake-up comes at once anyway ([`ChainstateShare::wait_for_background_start`]).
const CATCH_UP_WAIT: Duration = Duration::from_secs(60);

/// How long the background session pauses after a failure of its peers before it tries again
const RETRY_PAUSE: Duration = Duration::from_secs(30);

/// How long the background thread waits before it looks again whether the active chainstate's
/// headers hold the snapshot's base; a change of phase wakes it at once.
const BASE_HEADERS_WAIT: Duration = Duration::from_secs(1);

/// How long the background thread waits before it asks again a follower not started yet to stop,
/// after an invalid verdict.
const STOP_RETRY_PAUSE: Duration = Duration::from_secs(1);

/// What the node says when the snapshot fails to validate at a start.
pub const STARTUP_VALIDATION_FAILURE: &str = "The snapshot of the coins is not what the blocks say. Start the node again to validate them all, or load another snapshot.";

/// The snapshot the background chainstate validates: its base block and the hash its set must have
/// there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotTarget {
    /// The base block.
    pub base: ChainTip,
    /// `hash_serialized_3` of the set at the base block.
    pub hash_serialized: UtxoSetHash,
    /// The chain's transactions up to the base block included, when pinned.
    pub base_chain_transaction_count: Option<u64>,
}

impl SnapshotTarget {
    /// The target of `anchor`.
    #[must_use]
    pub fn of_anchor(anchor: &SnapshotAnchor) -> SnapshotTarget {
        SnapshotTarget {
            base: ChainTip {
                height: anchor.base_height(),
                block_hash: anchor.base_block_hash(),
            },
            hash_serialized: anchor.hash_serialized(),
            base_chain_transaction_count: anchor.chain_transaction_count(),
        }
    }
}

/// Why the history could not be validated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackgroundError {
    /// No anchor names the snapshot's base block: the fatal error at start.
    AnchorNotFound {
        /// The base block.
        base_block_hash: String,
    },
    /// The background set could not be hashed.
    Hash(String),
    /// The node stops before the sets were compared: the next start compares them.
    StoppedBeforeTheVerdict,
    /// The background session failed for good.
    Sync(SyncError),
}

impl fmt::Display for BackgroundError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BackgroundError::AnchorNotFound { base_block_hash } => write!(
                formatter,
                "Assumeutxo data not found for the given blockhash '{base_block_hash}'."
            ),
            BackgroundError::Hash(description) => {
                write!(
                    formatter,
                    "[snapshot] hashing the background set: {description}"
                )
            }
            BackgroundError::StoppedBeforeTheVerdict => formatter.write_str(
                "[snapshot] the node stops before the sets are compared: the next start compares them",
            ),
            BackgroundError::Sync(sync_error) => {
                write!(formatter, "[snapshot] background validation: {sync_error}")
            }
        }
    }
}

impl std::error::Error for BackgroundError {}

/// The anchor of the snapshot whose base block is `base_block_hash`: the one the node pins for
/// `chain`, or on regtest the test anchor given, when it names that block.
///
/// # Errors
///
/// [`BackgroundError::AnchorNotFound`], with the message.
pub fn anchor_for_base(
    chain: ChainName,
    base_block_hash: &BlockHash,
    regtest_anchor: Option<&SnapshotAnchor>,
) -> Result<SnapshotAnchor, BackgroundError> {
    let given = regtest_anchor.filter(|anchor| anchor.base_block_hash() == *base_block_hash);
    if let Some(anchor) = given {
        return Ok(*anchor);
    }
    snapshot_network_of(chain)
        .and_then(|network| pinned_anchor(network, base_block_hash))
        .ok_or_else(|| BackgroundError::AnchorNotFound {
            base_block_hash: base_block_hash.to_string(),
        })
}

/// What the comparison at the base block found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotVerdict {
    /// The background set hashes to the anchor.
    Validated {
        /// The hash, the anchor's.
        hash_serialized: UtxoSetHash,
    },
    /// It does not.
    HashMismatch {
        /// The background set's hash.
        actual: UtxoSetHash,
        /// The anchor's.
        expected: UtxoSetHash,
    },
}

/// `hash_serialized_3` of `set`, the background chainstate's set at the base block, compared with
/// the target's, unless `is_stopping` says meanwhile that the node stops.
///
/// # Errors
///
/// [`BackgroundError::Hash`] when the set cannot be walked or hashed,
/// [`BackgroundError::StoppedBeforeTheVerdict`] when the node stops.
pub fn compare_at_base<Set: UtxoState>(
    set: &Set,
    target: &SnapshotTarget,
    is_stopping: &dyn Fn() -> bool,
) -> Result<SnapshotVerdict, BackgroundError> {
    crate::log_info!(
        "[snapshot] every block before the snapshot is validated: hashing the coins that they give, for some minutes, to compare them"
    );
    let hashed = utxo_state_hash_until_stop(set, is_stopping)
        .map_err(|error| BackgroundError::Hash(error.to_string()))?;
    let actual = hashed.ok_or(BackgroundError::StoppedBeforeTheVerdict)?;
    if actual == target.hash_serialized {
        return Ok(SnapshotVerdict::Validated {
            hash_serialized: actual,
        });
    }
    Ok(SnapshotVerdict::HashMismatch {
        actual,
        expected: target.hash_serialized,
    })
}

/// The message for a snapshot the history does not confirm, with the node's name and report
/// recipient.
#[must_use]
pub fn invalid_snapshot_message(snapshot_tip_height: u32, validated_height: u32) -> String {
    format!(
        "The coins of the snapshot are not those that the blocks give. The machine is faulty, or this program is, or somebody changed it to take a false snapshot. {CLIENT_NAME} stops and leaves aside all that it built on the snapshot: the chain goes back from height {snapshot_tip_height} to {validated_height}, and the next start goes on from there. Please tell {BUG_REPORT_RECIPIENT}, and say where the snapshot came from. Its files stay on the disk, for who looks for the cause."
    )
}

/// What the binary writes as it stops on a fatal error: the log is `debug.log`.
#[must_use]
pub fn fatal_error_message(message: &str) -> String {
    format!("A fatal internal error occurred, see debug.log for details: {message}")
}

/// Logs `verdict`, and gives the message of an invalid snapshot.
#[must_use]
pub fn log_verdict(
    verdict: &SnapshotVerdict,
    target: &SnapshotTarget,
    snapshot_tip_height: u32,
) -> Option<String> {
    match verdict {
        SnapshotVerdict::Validated { .. } => {
            crate::log_info!(
                "[snapshot] snapshot beginning at {} has been fully validated",
                target.base.block_hash
            );
            None
        }
        SnapshotVerdict::HashMismatch { actual, expected } => {
            crate::log_warning!(
                "[snapshot] hash mismatch: actual={}, expected={}",
                actual.to_display_hex(),
                expected.to_display_hex()
            );
            let message = invalid_snapshot_message(snapshot_tip_height, target.base.height);
            crate::log_error!("[snapshot] !!! {message}");
            crate::log_error!(
                "[snapshot] back to the chain validated block by block; the node stops"
            );
            Some(message)
        }
    }
}

/// Everything the background session needs.
#[derive(Debug, Clone)]
pub struct BackgroundSetup {
    /// The chain and where its peers come from; the target is set to the base block.
    pub chain: ChainName,
    /// Where the peers come from: the active chainstate's, through the share's loan, or peers of
    /// its own.
    pub peers: PeerSource,
    /// The background chainstate's persistence
    /// ([`crate::snapshot_chainstates::background_persistence`]).
    pub persistence: Persistence,
    /// The sync's options: the active chainstate's, the scripts' bound set from the best header
    /// when the session starts.
    pub options: SyncOptions,
    /// The background chainstate's handle on what the two share.
    pub share: ChainstateShare,
    /// The snapshot validated.
    pub target: SnapshotTarget,
    /// What the interfaces read: the verdict is set there.
    pub chainstates: ChainstatesPublication,
    /// The background chainstate's chain, published by its session.
    pub background_chain: PublishedChain,
    /// The active chainstate's published chain: its height goes into the message.
    pub active_chain: PublishedChain,
    /// The follower's requests: an invalid snapshot stops it, as by `stop`.
    pub stop_requests: LocalRequests,
    /// Where the background chainstate stood at start (0: the genesis block).
    pub resumed_height: u32,
}

/// Starts the background chainstate on a thread of its own, which waits for the active chainstate
/// to catch up, validates the history to the base block, compares the sets, publishes the verdict
/// and, on an invalid snapshot, stops the follower.
///
/// # Errors
///
/// The thread could not be started.
pub fn spawn_background_validation<Set, Verifier>(
    setup: BackgroundSetup,
    verifier: Verifier,
) -> std::io::Result<JoinHandle<HistoryValidation>>
where
    Set: UtxoState + Send + 'static,
    Verifier: InputVerifier + Send + 'static,
{
    let extras = BackgroundExtras::default();
    spawn_background_thread::<Set, Verifier>(setup, extras, verifier)
}

/// [`spawn_background_validation`], the history first validated with `SwiftSync` as `swiftsync`
/// says.
///
/// # Errors
///
/// The thread could not be started.
pub fn spawn_background_validation_with_swiftsync<Set, Verifier>(
    setup: BackgroundSetup,
    swiftsync: SwiftSyncConfig,
    verifier: Verifier,
) -> std::io::Result<JoinHandle<HistoryValidation>>
where
    Set: UtxoState + Send + 'static,
    Verifier: InputVerifier + Send + 'static,
{
    let extras = BackgroundExtras {
        swiftsync: Some(swiftsync),
        ..BackgroundExtras::default()
    };
    spawn_background_thread::<Set, Verifier>(setup, extras, verifier)
}

/// What a background chainstate may do beyond the ordered validation: `SwiftSync` first, and keep
/// the history as the node's archive says.
#[derive(Debug, Clone, Default)]
pub struct BackgroundExtras {
    /// `SwiftSync`'s configuration, if the history is to be tried with it first.
    pub swiftsync: Option<SwiftSyncConfig>,
    /// What the node keeps and serves of its history ([`crate::archive`]).
    pub history: ServedHistory,
    /// When its files go once it validated the snapshot.
    pub removal: BackgroundRemoval,
}

/// When the files of a background chainstate go once it validated the snapshot: nothing reads them
/// any more, unless the node keeps its history.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BackgroundRemoval {
    /// At the next start, which moves what the node keeps of them first.
    #[default]
    AtTheNextStart,
    /// At once: gigabytes given back to the disk, and nothing to count again at the next start.
    AtOnce,
}

impl BackgroundRemoval {
    /// What fits a node that keeps `history`, or none.
    #[must_use]
    pub fn under(history: &ServedHistory) -> BackgroundRemoval {
        if history.keeps_history() {
            return BackgroundRemoval::AtTheNextStart;
        }
        BackgroundRemoval::AtOnce
    }
}

fn spawn_background_thread<Set, Verifier>(
    setup: BackgroundSetup,
    extras: BackgroundExtras,
    verifier: Verifier,
) -> std::io::Result<JoinHandle<HistoryValidation>>
where
    Set: UtxoState + Send + 'static,
    Verifier: InputVerifier + Send + 'static,
{
    thread::Builder::new()
        .name("background-chainstate".to_owned())
        .spawn(move || {
            go_behind_the_others();
            run_background_validation::<Set>(&setup, &extras, &verifier)
        })
}

/// [`spawn_background_validation`] with `extras`.
///
/// # Errors
///
/// The thread could not be started.
pub fn spawn_background_validation_keeping<Set, Verifier>(
    setup: BackgroundSetup,
    extras: BackgroundExtras,
    verifier: Verifier,
) -> std::io::Result<JoinHandle<HistoryValidation>>
where
    Set: UtxoState + Send + 'static,
    Verifier: InputVerifier + Send + 'static,
{
    spawn_background_thread::<Set, Verifier>(setup, extras, verifier)
}

/// How long the node waits for its background chainstate to stop: the batch it validates, then a
/// write of its state.
const BACKGROUND_STOP_PATIENCE: Duration = Duration::from_mins(2);
/// How often the node looks whether it stopped.
const BACKGROUND_STOP_POLL: Duration = Duration::from_millis(20);

/// Stops the background chainstate run by `thread`, which shares with `active_share`, and waits for
/// it to write what it holds.
pub fn stop_background_validation(
    active_share: &ChainstateShare,
    thread: JoinHandle<HistoryValidation>,
) {
    active_share.loan().ask_borrower_to_stop();
    let deadline = Instant::now() + BACKGROUND_STOP_PATIENCE;
    while !thread.is_finished() {
        if Instant::now() >= deadline {
            crate::log_warning!(
                "[snapshot] background validation did not stop within {} s: its state stands at its last write",
                BACKGROUND_STOP_PATIENCE.as_secs()
            );
            return;
        }
        thread::sleep(BACKGROUND_STOP_POLL);
    }
    if thread.join().is_err() {
        crate::log_error!("[snapshot] the background validation's thread panicked");
    }
}

/// The background thread's whole work ([`spawn_background_validation_keeping`]).
fn run_background_validation<Set: UtxoState>(
    setup: &BackgroundSetup,
    extras: &BackgroundExtras,
    verifier: &dyn InputVerifier,
) -> HistoryValidation {
    let swiftsync = extras.swiftsync.as_ref();
    let history = &extras.history;
    let may_start = match setup.peers {
        PeerSource::ActiveChainstate => wait_for_base_headers(setup),
        PeerSource::Operator(_) | PeerSource::DnsSeeds | PeerSource::Directed(_) => {
            wait_for_active_catch_up(&setup.share)
        }
    };
    if !may_start {
        return HistoryValidation::Pending;
    }
    crate::log_info!(
        "[snapshot] validating the history under the snapshot in the background, from height {} to {} (height {}), in {}",
        setup.resumed_height,
        setup.target.base.block_hash,
        setup.target.base.height,
        setup.persistence.chainstate_directory().display()
    );
    crate::memory_owners::log_at("[background validation] start");
    let validation_start = Instant::now();
    let outcome = validate_history::<Set>(setup, swiftsync, verifier, history);
    // Nothing more is borrowed: the lenders stop lending, and blocks still in flight are dropped as
    // they arrive.
    setup.share.loan().close();
    crate::memory_owners::forget_chainstate(ChainstateRole::Background);
    let validation = match outcome {
        Ok(validation) => validation,
        Err(error) if is_an_ordinary_stop(&error) => {
            crate::log_info!(
                "[snapshot] background validation stopped with the node; the next start goes on from where it stands"
            );
            return HistoryValidation::Pending;
        }
        Err(error) => {
            crate::log_error!("{error}");
            verdict_on_failure(setup, &error)
        }
    };
    crate::log_info!(
        "[snapshot] background validation ended in {:.1} s: {validation:?}",
        validation_start.elapsed().as_secs_f64()
    );
    crate::memory_owners::log_at("[background validation] end");
    act_on_validation(setup, &validation, history);
    if validation == HistoryValidation::Validated && extras.removal == BackgroundRemoval::AtOnce {
        remove_validated_background(setup);
    }
    validation
}

/// The files of the background chainstate removed. What cannot be is left to the next start.
fn remove_validated_background(setup: &BackgroundSetup) {
    let Some(active) = active_persistence(&setup.persistence) else {
        return;
    };
    if let Err(error) = remove_background_chainstate(&active) {
        crate::log_error!("[snapshot] {error}; the next start tries again");
    }
}

/// Whether the history stopped only because the node does: it goes on at the next start, and
/// nothing is wrong.
fn is_an_ordinary_stop(error: &BackgroundError) -> bool {
    match error {
        BackgroundError::StoppedBeforeTheVerdict
        | BackgroundError::Sync(SyncError::StopRequested) => true,
        BackgroundError::Sync(_)
        | BackgroundError::Hash(_)
        | BackgroundError::AnchorNotFound { .. } => false,
    }
}

/// Waits until the active chainstate's published headers hold the snapshot's base at its height,
/// which the background session takes its headers from.
fn wait_for_base_headers(setup: &BackgroundSetup) -> bool {
    let base = setup.target.base;
    loop {
        let is_needed = setup.share.phase() != ChainstatesPhase::SingleChainstate;
        if !is_needed || setup.share.loan().is_stop_asked() {
            return false;
        }
        if active_headers_hold(&setup.active_chain, base) {
            return true;
        }
        setup.share.wait_for_phase_change(BASE_HEADERS_WAIT);
    }
}

/// Whether `active_chain`'s headers hold `block` at its height.
fn active_headers_hold(active_chain: &PublishedChain, block: ChainTip) -> bool {
    let Ok(index) = usize::try_from(block.height) else {
        return false;
    };
    active_chain
        .active_headers()
        .get(index)
        .is_some_and(|header| header.block_hash() == block.block_hash)
}

/// Waits until the active chainstate caught up; `false` when the background chainstate is no longer
/// needed (a single chainstate again), or the node stops.
fn wait_for_active_catch_up(share: &ChainstateShare) -> bool {
    loop {
        if share.loan().is_stop_asked() {
            return false;
        }
        match share.wait_for_background_start(CATCH_UP_WAIT) {
            BackgroundStart::Waiting => {}
            BackgroundStart::Start => return true,
            BackgroundStart::NotNeeded => return false,
        }
    }
}

/// The history validated with `SwiftSync` first when configured and the background chainstate has
/// no ordered progress to resume.
fn validate_history<Set: UtxoState>(
    setup: &BackgroundSetup,
    swiftsync: Option<&SwiftSyncConfig>,
    verifier: &dyn InputVerifier,
    history: &ServedHistory,
) -> Result<HistoryValidation, BackgroundError> {
    if let Some(config) = swiftsync
        && swiftsync_validates_history(setup, config, verifier, history)
    {
        let verdict = SnapshotVerdict::Validated {
            hash_serialized: setup.target.hash_serialized,
        };
        let snapshot_tip_height = active_tip_height_of(setup);
        let message = log_verdict(&verdict, &setup.target, snapshot_tip_height);
        return Ok(validation_of(message));
    }
    let synced_set = sync_to_base::<Set>(setup, &setup.persistence, verifier, history)?;
    log_engine_report(
        ChainstateRole::Background,
        synced_set.engine_report().as_ref(),
    );
    let is_stopping = || setup.share.loan().is_stop_asked();
    let verdict = compare_at_base(&synced_set, &setup.target, &is_stopping)?;
    let snapshot_tip_height = active_tip_height_of(setup);
    let message = log_verdict(&verdict, &setup.target, snapshot_tip_height);
    Ok(validation_of(message))
}

/// The active chainstate's height, for the message.
fn active_tip_height_of(setup: &BackgroundSetup) -> u32 {
    setup
        .active_chain
        .tip()
        .map_or(setup.target.base.height, |tip| tip.height)
}

/// What a failure of the background session says of the history: a block of it breaks a rule, so
/// the snapshot stands on an invalid chain and the node stops, as on a set that contradicts it.
fn verdict_on_failure(setup: &BackgroundSetup, error: &BackgroundError) -> HistoryValidation {
    let Some(invalid_height) = invalid_block_height(error) else {
        return HistoryValidation::Stopped {
            reason: error.to_string(),
        };
    };
    let validated_height = invalid_height.saturating_sub(1);
    HistoryValidation::Invalid {
        message: invalid_snapshot_message(active_tip_height_of(setup), validated_height),
    }
}

/// The height of the block of the history `error` refuses for a rule; `None` for any other failure,
/// a mutated copy of a valid block included.
fn invalid_block_height(error: &BackgroundError) -> Option<u32> {
    let BackgroundError::Sync(sync_error) = error else {
        return None;
    };
    match sync_error {
        SyncError::Validation(ChainError::InvalidBlock(invalid)) => {
            (verdict_of(invalid) == BlockVerdict::Invalid).then_some(invalid.height)
        }
        SyncError::RefusedOnReceipt(refusal) => refusal.invalid_block_height(),
        SyncError::Validation(_)
        | SyncError::NoPeerAddress
        | SyncError::Connection(_)
        | SyncError::Handshake(_)
        | SyncError::Headers(_)
        | SyncError::Download(_)
        | SyncError::DownloaderStopped
        | SyncError::SharedHeadersShort { .. }
        | SyncError::State(_)
        | SyncError::Storage(_)
        | SyncError::Sink(_)
        | SyncError::PeersFile(_)
        | SyncError::Disconnect(_)
        | SyncError::StorageThread(_)
        | SyncError::CheckpointThread
        | SyncError::Prune(_)
        | SyncError::CheckpointAboveTip { .. }
        | SyncError::CheckpointOffChain { .. }
        | SyncError::Listen(_)
        | SyncError::Spill(_)
        | SyncError::SnapshotLoad(_)
        | SyncError::CoinsNotMadeAgain(_)
        | SyncError::LoadedStateWithoutCheckpoint
        | SyncError::ValidatorNeverMade
        | SyncError::StopRequested
        | SyncError::CorruptedBlocks { .. }
        | SyncError::NoRoomToVerify
        | SyncError::TipAheadOfTheClock
        | SyncError::NothingKeptUnder(_)
        | SyncError::AddressIndex(_)
        | SyncError::Chainstates(_)
        | SyncError::InvalidatedBlocks(_)
        | SyncError::BlocksPruned(_)
        | SyncError::CoinsLeftBehind(_) => None,
    }
}

fn validation_of(message: Option<String>) -> HistoryValidation {
    match message {
        None => HistoryValidation::Validated,
        Some(message) => HistoryValidation::Invalid { message },
    }
}

/// Whether one `SwiftSync` attempt validated the history; its fault logged and its files removed
/// when not.
fn swiftsync_validates_history(
    setup: &BackgroundSetup,
    config: &SwiftSyncConfig,
    verifier: &dyn InputVerifier,
    history: &ServedHistory,
) -> bool {
    if setup.resumed_height > 0 {
        crate::log_info!(
            "[swiftsync] the ordered validation resumes from height {}: no SwiftSync attempt",
            setup.resumed_height
        );
        return false;
    }
    let attempt_start = Instant::now();
    let attempted = attempt_swiftsync(setup, config, verifier, history);
    forget_attempt_in_archive(setup, history);
    let elapsed_seconds = attempt_start.elapsed().as_secs_f64();
    let Err(fault) = attempted else {
        crate::log_info!(
            "[swiftsync] history to height {} validated with SwiftSync in {elapsed_seconds:.1} s",
            setup.target.base.height
        );
        return true;
    };
    crate::log_warning!(
        "[swiftsync] attempt not concluded after {elapsed_seconds:.1} s ({fault}): the ordered validation takes the history over from the genesis block"
    );
    if let Err(removal) = remove_attempt(&setup.persistence) {
        crate::log_warning!("[swiftsync] {removal}");
    }
    false
}

/// One `SwiftSync` attempt ([`crate::swiftsync::history`]).
fn attempt_swiftsync(
    setup: &BackgroundSetup,
    config: &SwiftSyncConfig,
    verifier: &dyn InputVerifier,
    history: &ServedHistory,
) -> Result<(), AttemptFault> {
    let background = &setup.persistence;
    remove_attempt(background)?;
    let directory = swiftsync_directory(background);
    std::fs::create_dir_all(&directory).map_err(|error| {
        AttemptFault::Files(format!("{}: {}", directory.display(), error.kind()))
    })?;
    let plan = SwiftSyncPlan {
        hints_file: config.hints_file.clone(),
        base: setup.target.base,
        own_records_window: config.own_records_window,
        servers: config.servers.clone(),
    };
    write_plan(&directory, &plan).map_err(|error| AttemptFault::Files(error.to_string()))?;
    let attempt = swiftsync_persistence(background);
    // The attempt keeps the archive's units as the ordered session would: its blocks become the
    // background chainstate's when it concludes (`promote_final_set`).
    let state = sync_to_base::<SwiftSyncState>(setup, &attempt, verifier, history)
        .map_err(|error| AttemptFault::Session(error.to_string()))?;
    let final_set = state
        .conclude()
        .map_err(|fault| AttemptFault::NotConcluded(fault.to_string()))?;
    // A stop waits for this verdict, a minute or two: an attempt left without one is never resumed,
    // and the whole history would start again.
    let never_stops = || false;
    let verdict = compare_at_base(&final_set, &setup.target, &never_stops)
        .map_err(|error| AttemptFault::NotConcluded(error.to_string()))?;
    drop(final_set);
    if let SnapshotVerdict::HashMismatch { actual, expected } = verdict {
        return Err(AttemptFault::HashMismatch { actual, expected });
    }
    promote_final_set(background)
}

/// The archive's budget no longer counts the attempt's directory: concluded, its blocks moved to
/// the background chainstate's; not concluded, removed.
fn forget_attempt_in_archive(setup: &BackgroundSetup, history: &ServedHistory) {
    let Some(ledger) = history.archive_ledger() else {
        return;
    };
    let attempt_blocks = swiftsync_persistence(&setup.persistence).storage_directory();
    ledger.forget_directory(&attempt_blocks);
}

/// Runs a background session into `persistence` until it reaches the base block, trying again after
/// a failure of its peers; gives the set at the base block.
fn sync_to_base<Set: UtxoState>(
    setup: &BackgroundSetup,
    persistence: &Persistence,
    verifier: &dyn InputVerifier,
    history: &ServedHistory,
) -> Result<Set, BackgroundError> {
    let request = SyncRequest {
        chain: setup.chain,
        peers: setup.peers.clone(),
        target: SyncTarget::Tip(setup.target.base),
    };
    let options = setup.options;
    let plan = SessionPlan {
        after_sync: AfterSync::ShutDown,
        binds: &[],
        local_addresses: LocalAddressPolicy::default(),
        publication: Some(SyncPublication {
            chain: setup.background_chain.clone(),
            requests: LocalRequests::new(),
            headers_beyond_tip: HeadersBeyondTip::Left,
            chainstate: ChainstateRole::Background,
        }),
        chainstate_share: Some(setup.share.clone()),
        // The historical chainstate has no mempool: no headroom lent.
        lent_mempool_limit_bytes: 0,
        served_history: history.for_background_session(),
        headers_shared_with: Some(setup.active_chain.clone()),
        pending_state: None,
    };
    loop {
        match sync_keeping_session::<Set>(&request, Some(persistence), verifier, &options, &plan) {
            Ok((synced, _header_chain, _session)) => return Ok(synced.set),
            Err(_) if setup.share.loan().is_stop_asked() => {
                return Err(BackgroundError::Sync(SyncError::StopRequested));
            }
            Err(error) if is_peer_failure(&error) => {
                crate::log_warning!(
                    "[snapshot] background validation: {error}; trying again in {} s",
                    RETRY_PAUSE.as_secs()
                );
                thread::sleep(RETRY_PAUSE);
            }
            Err(error) => return Err(BackgroundError::Sync(error)),
        }
    }
}

/// Whether `error` comes from the peers, and another attempt may succeed.
fn is_peer_failure(error: &SyncError) -> bool {
    match error {
        SyncError::NoPeerAddress
        | SyncError::Connection(_)
        | SyncError::Handshake(_)
        | SyncError::Headers(_)
        | SyncError::Download(_)
        | SyncError::DownloaderStopped
        | SyncError::SharedHeadersShort { .. } => true,
        SyncError::Validation(_)
        | SyncError::State(_)
        | SyncError::Storage(_)
        | SyncError::Sink(_)
        | SyncError::RefusedOnReceipt(_)
        | SyncError::PeersFile(_)
        | SyncError::Disconnect(_)
        | SyncError::StorageThread(_)
        | SyncError::CheckpointThread
        | SyncError::Prune(_)
        | SyncError::CheckpointAboveTip { .. }
        | SyncError::CheckpointOffChain { .. }
        | SyncError::Listen(_)
        | SyncError::Spill(_)
        | SyncError::SnapshotLoad(_)
        | SyncError::CoinsNotMadeAgain(_)
        | SyncError::LoadedStateWithoutCheckpoint
        | SyncError::ValidatorNeverMade
        | SyncError::StopRequested
        | SyncError::CorruptedBlocks { .. }
        | SyncError::NoRoomToVerify
        | SyncError::TipAheadOfTheClock
        | SyncError::NothingKeptUnder(_)
        | SyncError::AddressIndex(_)
        | SyncError::Chainstates(_)
        | SyncError::InvalidatedBlocks(_)
        | SyncError::BlocksPruned(_)
        | SyncError::CoinsLeftBehind(_) => false,
    }
}

/// After the verdict: the whole share back to the active chainstate when validated (the background
/// session is over), and the history served when the node keeps it.
///
/// The node says that its history is validated once it answers for it: said before, its old blocks
/// had no transactions for a moment.
fn act_on_validation(
    setup: &BackgroundSetup,
    validation: &HistoryValidation,
    history: &ServedHistory,
) {
    match validation {
        HistoryValidation::Validated => {
            setup.share.set_phase(ChainstatesPhase::SingleChainstate);
            keep_history_counts(setup, history);
            serve_validated_history(setup, history);
            setup.chainstates.set_validation(validation.clone());
        }
        HistoryValidation::Invalid { .. } => {
            setup.chainstates.set_validation(validation.clone());
            ask_follower_to_stop(&setup.stop_requests);
        }
        HistoryValidation::Pending | HistoryValidation::Stopped { .. } => {
            setup.chainstates.set_validation(validation.clone());
        }
    }
}

/// Asks the follower to stop, as by `stop`, after an invalid verdict; a verdict reached during the
/// active chainstate's catch-up, which has no stopping point, waits for the follower to start.
fn ask_follower_to_stop(stop_requests: &LocalRequests) {
    let mut has_logged_wait = false;
    loop {
        match stop_requests.send(LocalRequest::Stop) {
            Ok(()) | Err(RequestFailure::ShutDown) => return,
            Err(RequestFailure::WarmingUp) => {
                if !has_logged_wait {
                    crate::log_error!(
                        "[snapshot] the active chainstate is still catching up: the follower is asked to stop as soon as it starts"
                    );
                    has_logged_wait = true;
                }
                thread::sleep(STOP_RETRY_PAUSE);
            }
        }
    }
}

/// The counts of the history's transactions, written beside the active state before its index goes with
/// its blocks. Without them the node goes on: its old blocks only say nothing of their transactions.
fn keep_history_counts(setup: &BackgroundSetup, history: &ServedHistory) {
    let Some(active) = active_persistence(&setup.persistence) else {
        return;
    };
    let file = history_counts_file(&active);
    let storage_directory = setup.persistence.storage_directory();
    let kept = HistoryCounts::of_index(&storage_directory, setup.target.base)
        .and_then(|counts| counts.write(&file));
    match kept {
        Ok(()) => history.count_from(file),
        Err(error) => crate::log_warning!(
            "[snapshot] the transactions of the old blocks are not counted: {error}"
        ),
    }
}

/// The history validated: served from the background chainstate's blocks when the node keeps it.
fn serve_validated_history(setup: &BackgroundSetup, history: &ServedHistory) {
    let format = HistoryStorageFormat {
        magic: setup.chain.block_file_magic(),
        max_block_file_size_bytes: setup.options.block_file_size.max_bytes(),
        encoding: setup.options.block_encoding,
    };
    let directory = setup.persistence.storage_directory();
    match open_history_blocks(&directory, format, &history.mode()) {
        Ok(blocks) => {
            history.attach_validated(blocks);
            // The sync gives it too, but may start after the end of a short history.
            setup.active_chain.set_history(history.clone());
            setup.active_chain.learn_counts_of_the_history();
        }
        Err(error) => {
            crate::log_error!("{error}; the history is not served");
            history.attach_validated(None);
        }
    }
}

/// What the node does with the background chainstate's blocks once the history is validated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HistoryBlocksOnValidation {
    /// Removed with the rest of `background/`.
    Removed,
    /// Kept in `archive/` ([`crate::archive::layout`]): the node keeps its history.
    Kept,
}

/// What the node starts with, once the chainstates on disk are put in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartingChainstates {
    /// One chainstate: no snapshot, or a snapshot validated in an earlier run.
    Single,
    /// The active chainstate stands on a snapshot not validated yet: the background chainstate
    /// resumes from `resumed_height` (0: the genesis block).
    UnvalidatedSnapshot {
        /// The snapshot validated.
        target: SnapshotTarget,
        /// The background chainstate's persistence.
        background: Persistence,
        /// Where the background chainstate stands.
        resumed_height: u32,
    },
}

/// What the start of the node asks of the chainstates.
#[derive(Debug, Clone, Copy)]
pub struct ChainstatesStart<'start> {
    /// The active chainstate's persistence.
    pub persistence: &'start Persistence,
    pub chain: ChainName,
    /// The snapshot to load at the first start, if any (`-snapshot`).
    pub snapshot: Option<&'start std::path::Path>,
    /// On regtest, the test anchor given (`-regtest-snapshot-anchor`).
    pub regtest_anchor: Option<&'start SnapshotAnchor>,
    /// Whether the state is rebuilt from block files (`-reindex-chainstate`).
    pub is_reindex: bool,
}

/// Why the chainstates could not be put in order at start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainstatesStartError {
    /// The chainstates' files could not be read or moved.
    Files(ChainstatesError),
    /// A chainstate an earlier run did not finish creating could not be removed.
    UnfinishedState(UnfinishedStateError),
    /// The snapshot could not be loaded.
    Snapshot(SnapshotLoadError),
    /// The history could not be checked.
    Background(BackgroundError),
    /// A state could not be read.
    State(StateError),
    /// The background chainstate reached the base block in an earlier run, and its set does not
    /// hash to the anchor.
    InvalidSnapshot { message: String },
    /// The validated history's blocks could not be kept in `archive/`.
    Archive(ArchiveLayoutError),
    /// The thread loading the snapshot did not start ([`crate::pending_state`]).
    LoadThread {
        /// The system's kind of failure.
        kind: std::io::ErrorKind,
    },
}

impl fmt::Display for ChainstatesStartError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ChainstatesStartError::Files(files_error) => write!(formatter, "{files_error}"),
            ChainstatesStartError::UnfinishedState(state_error) => {
                write!(formatter, "{state_error}")
            }
            ChainstatesStartError::Snapshot(load_error) => {
                write!(formatter, "snapshot: {load_error}")
            }
            ChainstatesStartError::Background(background_error) => {
                write!(formatter, "{background_error}")
            }
            ChainstatesStartError::State(state_error) => write!(formatter, "{state_error}"),
            ChainstatesStartError::InvalidSnapshot { message } => write!(
                formatter,
                "{}\n{STARTUP_VALIDATION_FAILURE}",
                fatal_error_message(message)
            ),
            ChainstatesStartError::Archive(layout_error) => write!(formatter, "{layout_error}"),
            ChainstatesStartError::LoadThread { kind } => {
                write!(
                    formatter,
                    "the snapshot load's thread did not start: {kind}"
                )
            }
        }
    }
}

impl std::error::Error for ChainstatesStartError {}

/// Puts the chainstates on disk in order at start: the background chainstate promoted after an
/// invalid snapshot.
///
/// # Errors
///
/// [`ChainstatesStartError`]: the first step that failed.
pub fn open_chainstates<Set: UtxoState>(
    start: &ChainstatesStart<'_>,
) -> Result<StartingChainstates, ChainstatesStartError> {
    open_chainstates_keeping::<Set>(start, HistoryBlocksOnValidation::Removed)
}

/// [`open_chainstates`], the background chainstate's blocks kept in `archive/` rather than removed
/// when the history was validated in an earlier run and the node keeps its history
/// ([`crate::archive::layout::preserve_history_blocks`]).
///
/// # Errors
///
/// [`ChainstatesStartError`]: the first step that failed.
pub fn open_chainstates_keeping<Set: UtxoState>(
    start: &ChainstatesStart<'_>,
    history_blocks: HistoryBlocksOnValidation,
) -> Result<StartingChainstates, ChainstatesStartError> {
    let persistence = start.persistence;
    remove_unfinished_states(persistence)?;
    let layout = inspect_chainstates(persistence).map_err(ChainstatesStartError::Files)?;
    if layout == ChainstatesOnDisk::AfterInvalidSnapshot {
        crate::log_info!(
            "[snapshot] the snapshot was found invalid: resuming from the background chainstate, without any snapshot data"
        );
        promote_background_chainstate(persistence).map_err(ChainstatesStartError::Files)?;
    }
    if start.is_reindex {
        // What says that a snapshot is not validated goes with its coins, once there is a chain to make others from.
        return Ok(StartingChainstates::Single);
    }
    load_snapshot_at_first_start(start)?;
    chainstates_after_load::<Set>(start, history_blocks)
}

/// The chainstates on disk once the snapshot of a first start, if any, is loaded.
fn chainstates_after_load<Set: UtxoState>(
    start: &ChainstatesStart<'_>,
    history_blocks: HistoryBlocksOnValidation,
) -> Result<StartingChainstates, ChainstatesStartError> {
    let persistence = start.persistence;
    let layout_after_load =
        inspect_chainstates(persistence).map_err(ChainstatesStartError::Files)?;
    let ChainstatesOnDisk::UnvalidatedSnapshot { base_block_hash } = layout_after_load else {
        return Ok(StartingChainstates::Single);
    };
    let anchor = anchor_for_base(start.chain, &base_block_hash, start.regtest_anchor)
        .map_err(ChainstatesStartError::Background)?;
    let target = SnapshotTarget::of_anchor(&anchor);
    resume_or_conclude::<Set>(start, target, history_blocks)
}

/// [`open_chainstates_keeping`], the snapshot of a first start loading on its own thread while the
/// session connects and syncs its headers ([`crate::pending_state`]).
///
/// # Errors
///
/// [`ChainstatesStartError`]: the first step that failed before the load's thread; the load's own
/// failure comes from [`PendingStateLoad::wait`], with the same message.
pub fn open_chainstates_overlapping<Set: UtxoState>(
    start: &ChainstatesStart<'_>,
    history_blocks: HistoryBlocksOnValidation,
) -> Result<(StartingChainstates, Option<PendingStateLoad>), ChainstatesStartError> {
    remove_unfinished_states(start.persistence)?;
    let layout = inspect_chainstates(start.persistence).map_err(ChainstatesStartError::Files)?;
    let is_plain_start = !start.is_reindex && layout != ChainstatesOnDisk::AfterInvalidSnapshot;
    let snapshot = snapshot_to_load(start).filter(|_| is_plain_start);
    let Some(snapshot) = snapshot else {
        let starting = open_chainstates_keeping::<Set>(start, history_blocks)?;
        return Ok((starting, None));
    };
    let (anchor, anchor_source) =
        anchor_of_snapshot(start, snapshot).map_err(ChainstatesStartError::Snapshot)?;
    let pending = start_snapshot_load(start, snapshot, anchor, anchor_source)?;
    let target = SnapshotTarget::of_anchor(&anchor);
    let starting = resume_or_conclude::<Set>(start, target, history_blocks)?;
    Ok((starting, Some(pending)))
}

/// Removes the chainstates, the active and the background one, whose creation an earlier run was
/// killed in: this start creates them again. Before any load starts.
fn remove_unfinished_states(persistence: &Persistence) -> Result<(), ChainstatesStartError> {
    for chainstate in [persistence.clone(), background_persistence(persistence)] {
        remove_unfinished_state(&chainstate).map_err(ChainstatesStartError::UnfinishedState)?;
    }
    Ok(())
}

/// The load of `snapshot` against `anchor` started on its own thread.
fn start_snapshot_load(
    start: &ChainstatesStart<'_>,
    snapshot: &std::path::Path,
    anchor: SnapshotAnchor,
    anchor_source: &'static str,
) -> Result<PendingStateLoad, ChainstatesStartError> {
    let base = ChainTip {
        height: anchor.base_height(),
        block_hash: anchor.base_block_hash(),
    };
    let snapshot_path = snapshot.to_path_buf();
    let persistence = start.persistence.clone();
    let chain = start.chain;
    let load = move || {
        let state = load_and_report(&snapshot_path, &persistence, chain, &anchor, anchor_source)
            .map_err(|error| ChainstatesStartError::Snapshot(error).to_string())?;
        // Handed over open: the session takes it as it stands rather than opening it again.
        Ok(Some(LoadedState::new(paged_checkpoint_of(state, chain))))
    };
    PendingStateLoad::start(base, load)
        .map_err(|error| ChainstatesStartError::LoadThread { kind: error.kind() })
}

/// The snapshot to load at this start: the one given, when the data directory holds no state yet,
/// nor an invalid snapshot's chainstate.
fn snapshot_to_load<'start>(start: &ChainstatesStart<'start>) -> Option<&'start std::path::Path> {
    let snapshot = start.snapshot?;
    let persistence = start.persistence;
    let chainstate = persistence.chainstate_directory();
    let has_state = system_files::holds_anything(&chainstate).unwrap_or(false);
    if has_state {
        crate::log_info!(
            "a state exists in {}: the snapshot is not loaded again",
            persistence.chainstate_directory().display()
        );
        return None;
    }
    if has_invalid_snapshot_chainstate(persistence) {
        crate::log_warning!(
            "[snapshot] an invalid snapshot chainstate is on disk ({}): the snapshot is not loaded; remove that directory to load one",
            invalid_chainstate_directory(persistence).display()
        );
        return None;
    }
    Some(snapshot)
}

/// The anchor `snapshot` is loaded against, and its name in the log: the regtest test anchor given,
/// else the one the node pins for the file's base block.
fn anchor_of_snapshot(
    start: &ChainstatesStart<'_>,
    snapshot: &std::path::Path,
) -> Result<(SnapshotAnchor, &'static str), SnapshotLoadError> {
    if let Some(anchor) = start.regtest_anchor {
        return Ok((*anchor, "the regtest test anchor's"));
    }
    let anchor = pinned_anchor_of(snapshot, start.chain)?;
    Ok((anchor, "the value expected"))
}

/// The snapshot loaded when one is given and the data directory holds no state yet, nor an invalid
/// snapshot's chainstate.
fn load_snapshot_at_first_start(start: &ChainstatesStart<'_>) -> Result<(), ChainstatesStartError> {
    let Some(snapshot) = snapshot_to_load(start) else {
        return Ok(());
    };
    let (anchor, anchor_source) =
        anchor_of_snapshot(start, snapshot).map_err(ChainstatesStartError::Snapshot)?;
    let state = load_and_report(
        snapshot,
        start.persistence,
        start.chain,
        &anchor,
        anchor_source,
    )
    .map_err(ChainstatesStartError::Snapshot)?;
    // Closed here: the start reads the chainstates on disk next.
    drop(state);
    Ok(())
}

/// Loads `snapshot` against `anchor`, writes what it gave, and hands over the state it opened.
fn load_and_report(
    snapshot: &std::path::Path,
    persistence: &Persistence,
    chain: ChainName,
    anchor: &SnapshotAnchor,
    anchor_source: &str,
) -> Result<PagedUtxoState, SnapshotLoadError> {
    let load_start = Instant::now();
    let (loaded, state) = load_snapshot_keeping_state(snapshot, persistence, chain, anchor)?;
    // Tools read the load time from this line: its words do not change.
    crate::log_info!(
        "snapshot loaded in {:.1} s: {} coins after {} (height {}), hash_serialized_3 {}, {anchor_source}",
        load_start.elapsed().as_secs_f64(),
        loaded.coin_count,
        loaded.base.block_hash,
        loaded.base.height,
        loaded.hash_serialized.to_display_hex()
    );
    crate::log_info!(
        "[snapshot] successfully activated snapshot {}",
        loaded.base.block_hash
    );
    Ok(state)
}

/// The background chainstate as it stands: to resume, or, at the base block already, to compare
/// once more and conclude. One whose blocks an index has still to read is resumed even there: to
/// conclude deletes them, and its session waits for the index first.
fn resume_or_conclude<Set: UtxoState>(
    start: &ChainstatesStart<'_>,
    target: SnapshotTarget,
    history_blocks: HistoryBlocksOnValidation,
) -> Result<StartingChainstates, ChainstatesStartError> {
    note_history_being_validated(start.persistence, &target.base.block_hash)
        .map_err(ChainstatesStartError::Files)?;
    let background = background_persistence(start.persistence);
    let checkpoint =
        Set::read_checkpoint(&background, start.chain).map_err(ChainstatesStartError::State)?;
    let Some(checkpoint) = checkpoint else {
        return Ok(StartingChainstates::UnvalidatedSnapshot {
            target,
            background,
            resumed_height: 0,
        });
    };
    let is_still_read = is_history_being_read(&background).map_err(ChainstatesStartError::Files)?;
    if checkpoint.tip != target.base || is_still_read {
        return Ok(StartingChainstates::UnvalidatedSnapshot {
            target,
            background,
            resumed_height: checkpoint.tip.height,
        });
    }
    // Before the sync starts, a stop signal ends the process at once (`crate::shutdown`).
    let never_stops = || false;
    let verdict = compare_at_base(&checkpoint.set, &target, &never_stops)
        .map_err(ChainstatesStartError::Background)?;
    drop(checkpoint);
    let snapshot_tip_height = active_tip_height::<Set>(start)?;
    match log_verdict(&verdict, &target, snapshot_tip_height) {
        None => {
            if history_blocks == HistoryBlocksOnValidation::Kept {
                preserve_history_blocks(start.persistence)
                    .map_err(ChainstatesStartError::Archive)?;
            }
            crate::log_info!(
                "[snapshot] cleaning up unneeded background chainstate, then reinitializing"
            );
            remove_background_chainstate(start.persistence)
                .map_err(ChainstatesStartError::Files)?;
            Ok(StartingChainstates::Single)
        }
        Some(message) => {
            invalidate_snapshot_chainstate(start.persistence)
                .map_err(ChainstatesStartError::Files)?;
            Err(ChainstatesStartError::InvalidSnapshot { message })
        }
    }
}

/// The active chainstate's height, for the message: the snapshot's base when it holds no state.
fn active_tip_height<Set: UtxoState>(
    start: &ChainstatesStart<'_>,
) -> Result<u32, ChainstatesStartError> {
    let checkpoint = Set::read_checkpoint(start.persistence, start.chain)
        .map_err(ChainstatesStartError::State)?;
    Ok(checkpoint.map_or(0, |found| found.tip.height))
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{BlockHash, Hash256};
    use bitcoin2050_snapshot::{Network, SnapshotAnchor, UtxoSetHash, pinned_anchors};

    use super::{
        BackgroundError, anchor_for_base, fatal_error_message, invalid_snapshot_message,
        is_an_ordinary_stop,
    };
    use crate::chain::ChainName;
    use crate::sync::SyncError;

    /// The message, word for word, with the node's name: the heights in their places.
    #[test]
    fn derived_the_invalid_snapshot_message_names_the_node() {
        let message = invalid_snapshot_message(400, 299);

        assert_eq!(
            message,
            "The coins of the snapshot are not those that the blocks give. The machine is faulty, or this program is, or somebody changed it to take a false snapshot. Bitcoin 2050 stops and leaves aside all that it built on the snapshot: the chain goes back from height 400 to 299, and the next start goes on from there. Please tell the Bitcoin 2050 developers, and say where the snapshot came from. Its files stay on the disk, for who looks for the cause."
        );
        assert_eq!(
            fatal_error_message("x"),
            "A fatal internal error occurred, see debug.log for details: x"
        );
    }

    /// A node stopped during the comparison is no failure of the history; a set that cannot be
    /// hashed, or a session that ended for another reason, is.
    #[test]
    fn neutral_a_node_that_stops_is_no_failure_of_the_history() {
        let stopped = SyncError::StopRequested;
        let failed = SyncError::NoPeerAddress;
        let unreadable = BackgroundError::Hash("a page does not read".to_owned());

        assert!(is_an_ordinary_stop(
            &BackgroundError::StoppedBeforeTheVerdict
        ));
        assert!(is_an_ordinary_stop(&BackgroundError::Sync(stopped)));
        assert!(!is_an_ordinary_stop(&BackgroundError::Sync(failed)));
        assert!(!is_an_ordinary_stop(&unreadable));
    }

    /// A pinned regtest base block finds the anchor; a test anchor naming another block is not
    /// taken for it.
    #[test]
    fn passing_a_pinned_base_block_finds_its_anchor() {
        let pinned = pinned_anchors(Network::Regtest)[2];
        let other_test_anchor = SnapshotAnchor::from_trusted_values(
            Network::Regtest,
            7,
            BlockHash::from_hash(Hash256::from_bytes([9; 32])),
            pinned.hash_serialized(),
        );

        let found = anchor_for_base(
            ChainName::Regtest,
            &pinned.base_block_hash(),
            Some(&other_test_anchor),
        );

        assert_eq!(found, Ok(pinned));
    }

    /// A base block no anchor names is refused with the message.
    #[test]
    fn breaking_an_unknown_base_block_is_refused_with_the_message() {
        let unknown = BlockHash::from_hash(Hash256::from_bytes([1; 32]));

        let refused = anchor_for_base(ChainName::Mainnet, &unknown, None).unwrap_err();

        assert_eq!(
            refused,
            BackgroundError::AnchorNotFound {
                base_block_hash: unknown.to_string()
            }
        );
        assert_eq!(
            refused.to_string(),
            format!("Assumeutxo data not found for the given blockhash '{unknown}'.")
        );
    }

    /// The test anchor counts only for the block it names.
    #[test]
    fn inverse_a_test_anchor_names_its_own_base_block() {
        let base = BlockHash::from_hash(Hash256::from_bytes([5; 32]));
        let forged_hash = UtxoSetHash::from_hash(Hash256::from_bytes([6; 32]));
        let test_anchor =
            SnapshotAnchor::from_trusted_values(Network::Regtest, 299, base, forged_hash);

        let found = anchor_for_base(ChainName::Regtest, &base, Some(&test_anchor)).unwrap();

        assert_eq!(found.hash_serialized(), forged_hash);
    }

    /// The signet has no pinned snapshot: no anchor, whatever the block.
    #[test]
    fn neutral_the_signet_has_no_anchor() {
        let base = pinned_anchors(Network::Regtest)[0].base_block_hash();

        assert!(anchor_for_base(ChainName::Signet, &base, None).is_err());
    }
}
