//! The archive's keeper: on a thread of its own, each round samples the other nodes of ours the
//! operator named ([`crate::archive::sampling`]), counts the verified holders of each class
//! ([`crate::archive::replication`]), adds or changes the node's extra class as option D says,
//! fetches the blocks of its kept units it lacks from a full archive ([`crate::archive::fetching`])
//! into `archive/`, prunes there what the plan no longer keeps, and serves what it holds
//! ([`ServedHistory`]).

use std::collections::BTreeSet;
use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use bitcoin2050_partial_archives::{
    ArchiveClasses, ChoiceRules, ClassHolders, ClassesError, ExtraClass, ExtraDecision, Situation,
    decide_extra_class,
};

use crate::archive::fetching::{
    FetchError, FetchReport, FetchSettings, fetch_heights, missing_heights,
};
use crate::archive::history_blocks::HistoryBlocks;
use crate::archive::layout::HistoryStorageFormat;
use crate::archive::ledger::{ArchiveLedger, ArchiveLedgerError};
use crate::archive::negotiated::feature_message_of;
use crate::archive::plan::PartialArchivePlan;
use crate::archive::replication::{
    ChoiceFileError, count_verified_holders, read_choice, write_choice,
};
use crate::archive::sampling::{
    HolderSample, SamplingSettings, TrustedChain, deepest_limited_height, sample_holder_through,
};
use crate::archive::served_history::{HistoryValidity, ServedHistory};
use crate::dialer::{Destination, Dialer};
use crate::random::NodeRandom;
use crate::storage::prune::PruneError;
use crate::storage::{NodeStorage, StorageError};

/// How the keeper works.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct KeeperSettings {
    /// Time between two rounds.
    pub round_interval: Duration,
    /// How each peer is sampled.
    pub sampling: SamplingSettings,
    /// How the extra class is chosen.
    pub rules: ChoiceRules,
    /// How blocks are fetched.
    pub fetch: FetchSettings,
}

/// What the keeper works with.
pub struct KeeperSetup {
    /// What the node keeps and serves of its history: a partial archive.
    pub history: ServedHistory,
    /// The node's own chain.
    pub trusted: Arc<dyn TrustedChain + Send + Sync>,
    /// `archive/`, where fetched blocks go.
    pub archive_directory: PathBuf,
    /// How its blocks are written.
    pub format: HistoryStorageFormat,
    /// `archive.choice`, where the extra class is written.
    pub choice_file: PathBuf,
    /// The number of this node, the same at every start, that sets its choice apart from those of the nodes that count
    /// the same holders ([`extra_class_draw_of_seed`](crate::archive::seed::extra_class_draw_of_seed)).
    pub extra_class_draw: u64,
    /// Other nodes of ours to sample.
    pub samplers: Vec<SocketAddr>,
    /// Full archives to fetch blocks from.
    pub sources: Vec<SocketAddr>,
    /// How the keeper works.
    pub settings: KeeperSettings,
}

/// What one round did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoundReport {
    /// Peers sampled.
    pub sampled: usize,
    /// The verified holders of each class, when any peer was sampled.
    pub holders: Option<ClassHolders>,
    /// What became of the extra class.
    pub decision: ExtraDecision,
    /// What the fetch did.
    pub fetch: FetchReport,
    /// Blocks `archive/` serves after the round.
    pub served_blocks: usize,
}

/// Why a round stopped.
#[derive(Debug)]
pub enum KeeperError {
    /// The node keeps no partial archive.
    NoPartialArchive,
    /// `archive/` refused.
    Storage(StorageError),
    /// The choice file could not be read or written.
    Choice(ChoiceFileError),
    /// The plan with the extra class is refused.
    Plan(ClassesError),
    /// The archive's limit file could not be read.
    Ledger(ArchiveLedgerError),
    /// What the plan no longer keeps could not be pruned.
    Prune(PruneError),
    /// No full archive served the missing blocks.
    Fetch(FetchError),
}

impl fmt::Display for KeeperError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeeperError::NoPartialArchive => {
                formatter.write_str("archive keeper: no partial archive")
            }
            KeeperError::Storage(error) => write!(formatter, "archive keeper: {error}"),
            KeeperError::Choice(error) => write!(formatter, "archive keeper: {error}"),
            KeeperError::Plan(error) => write!(formatter, "archive keeper: {error}"),
            KeeperError::Ledger(error) => write!(formatter, "archive keeper: {error}"),
            KeeperError::Prune(error) => write!(formatter, "archive keeper: {error}"),
            KeeperError::Fetch(error) => write!(formatter, "archive keeper: {error}"),
        }
    }
}

impl std::error::Error for KeeperError {}

/// The keeper, its `archive/` open.
pub struct ArchiveKeeper {
    setup: KeeperSetup,
    ledger: ArchiveLedger,
    /// The classes of the operator's plan, without the extra class.
    plan_classes: BTreeSet<u16>,
    storage: NodeStorage,
    random: NodeRandom,
    dialer: Dialer,
}

/// The storage of `archive/`, created when absent, which keeps the units of `ledger`.
fn open_archive_storage(
    setup: &KeeperSetup,
    ledger: &ArchiveLedger,
) -> Result<NodeStorage, KeeperError> {
    let mut storage = NodeStorage::open_with_encoding(
        &setup.archive_directory,
        setup.format.magic,
        setup.format.max_block_file_size_bytes,
        setup.format.encoding,
    )
    .map_err(KeeperError::Storage)?;
    storage.keep_archive_units(ledger.clone());
    Ok(storage)
}

impl ArchiveKeeper {
    /// The keeper of `setup`: `archive/` opened (created when absent), keeping the plan's units,
    /// and the extra class written by an earlier run added to the plan.
    ///
    /// # Errors
    ///
    /// [`KeeperError`]: no partial archive, `archive/`, the choice file or the plan refused.
    pub fn open(setup: KeeperSetup, random: NodeRandom) -> Result<ArchiveKeeper, KeeperError> {
        let ledger = setup
            .history
            .archive_ledger()
            .ok_or(KeeperError::NoPartialArchive)?;
        let plan_classes = ledger.base_plan().classes.kept().clone();
        let storage = open_archive_storage(&setup, &ledger)?;
        let keeper = ArchiveKeeper {
            setup,
            ledger,
            plan_classes,
            storage,
            random,
            dialer: Dialer::direct(),
        };
        apply_recorded_extra_class(&keeper.ledger, &keeper.setup.choice_file)?;
        Ok(keeper)
    }

    /// The same keeper, which reaches its peers by `dialer`.
    #[must_use]
    pub fn dialing_by(self, dialer: &Dialer) -> ArchiveKeeper {
        ArchiveKeeper {
            dialer: *dialer,
            ..self
        }
    }

    /// Whether a round has something to work from: the history is validated, and the node's chain,
    /// published once the node has loaded it, has a tip.
    fn is_ready(&self) -> bool {
        let is_validated = self.setup.history.validity() == HistoryValidity::Validated;
        is_validated && self.setup.trusted.tip_height().is_some()
    }

    /// One round at `now_unix_seconds` (module documentation); before the node's chain has a tip, a
    /// round does nothing and says so with an empty report.
    ///
    /// # Errors
    ///
    /// [`KeeperError`]: the first fault; what was stored before it stays.
    pub fn run_round(&mut self, now_unix_seconds: u64) -> Result<RoundReport, KeeperError> {
        if self.setup.trusted.tip_height().is_none() {
            return Ok(RoundReport {
                sampled: 0,
                holders: None,
                decision: ExtraDecision::Keep,
                fetch: FetchReport::default(),
                served_blocks: 0,
            });
        }
        if self.storage.is_refusing_writes() {
            // The disk refused a round before: what it holds is read again.
            self.storage = open_archive_storage(&self.setup, &self.ledger)?;
        }
        let samples = self.sample_peers();
        let holders = if samples.is_empty() {
            None
        } else {
            Some(count_verified_holders(&self.ledger.plan(), &samples))
        };
        let decision = match &holders {
            Some(counted) => self.decide_and_record(counted, now_unix_seconds)?,
            None => ExtraDecision::Keep,
        };
        let fetch = self.fetch_missing()?;
        self.storage
            .prune_up_to(u32::MAX)
            .map_err(KeeperError::Prune)?;
        let served_blocks = self.serve_held_blocks();
        Ok(RoundReport {
            sampled: samples.len(),
            holders,
            decision,
            fetch,
            served_blocks,
        })
    }

    /// Each peer named sampled; a peer that cannot be reached is left out of the round.
    fn sample_peers(&mut self) -> Vec<HolderSample> {
        let Some(announcement) = self.setup.history.announcement() else {
            return Vec::new();
        };
        let Some(our_feature) = feature_message_of(&announcement) else {
            return Vec::new();
        };
        let mut samples = Vec::new();
        for address in &self.setup.samplers {
            let holder = Destination {
                dialer: &self.dialer,
                address: *address,
            };
            let outcome = sample_holder_through(
                holder,
                &our_feature,
                self.setup.trusted.as_ref(),
                &self.setup.settings.sampling,
                &mut self.random,
            );
            match outcome {
                // A peer none of whose classes could be asked a block yet (the chain still short of
                // BIP159's window) tells nothing: it is left out, rather than counted as holding
                // nothing.
                Ok(sample) if sample.classes.iter().all(|class| class.asked == 0) => {}
                Ok(sample) => samples.push(sample),
                Err(error) => crate::log_warning!("archive: {address}: {error}"),
            }
        }
        samples
    }

    /// The extra class decided from `holders`, written before anything is fetched for it, and added
    /// to the plan.
    fn decide_and_record(
        &mut self,
        holders: &ClassHolders,
        now_unix_seconds: u64,
    ) -> Result<ExtraDecision, KeeperError> {
        let current = read_choice(&self.setup.choice_file).map_err(KeeperError::Choice)?;
        let situation = Situation {
            holders,
            own_classes: &self.plan_classes,
            // Any ordinary node of the network gives the blocks of any class.
            not_found: &BTreeSet::new(),
            extra: current,
            has_room_for_extra: self.ledger.has_room_for_a_class(),
            now_unix_seconds,
            drawn: self.setup.extra_class_draw,
        };
        let decision = decide_extra_class(&situation, &self.setup.settings.rules);
        let chosen = match decision {
            ExtraDecision::Keep => return Ok(decision),
            ExtraDecision::Adopt { class } | ExtraDecision::Switch { taken: class, .. } => class,
        };
        let extra = ExtraClass {
            class: chosen,
            since_unix_seconds: now_unix_seconds,
        };
        write_choice(&self.setup.choice_file, extra).map_err(KeeperError::Choice)?;
        self.apply_extra_class(Some(chosen))?;
        crate::log_info!("archive: extra class {decision:?}, holders {holders:?}");
        Ok(decision)
    }

    /// The ledger's plan becomes the operator's classes and `extra`.
    fn apply_extra_class(&self, extra: Option<u16>) -> Result<(), KeeperError> {
        replace_plan_with_extra(&self.ledger, extra)
    }

    /// The blocks of the kept units `archive/` and the active storage lack, deeper than BIP159's
    /// window, fetched from the first full archive that serves them.
    fn fetch_missing(&mut self) -> Result<FetchReport, KeeperError> {
        let Some(tip_height) = self.setup.trusted.tip_height() else {
            return Ok(FetchReport::default());
        };
        let last_height = deepest_limited_height(tip_height);
        let missing = missing_heights(
            &self.storage,
            self.setup.trusted.as_ref(),
            &self.ledger,
            last_height,
        );
        let nothing_fetched = FetchReport {
            fetched: 0,
            remaining: missing.len(),
        };
        if missing.is_empty() {
            return Ok(nothing_fetched);
        }
        let mut last_error = None;
        for source in &self.setup.sources {
            let archive = Destination {
                dialer: &self.dialer,
                address: *source,
            };
            let fetched = fetch_heights(
                archive,
                &mut self.storage,
                self.setup.trusted.as_ref(),
                &missing,
                &self.setup.settings.fetch,
            );
            match fetched {
                Ok(report) => return Ok(report),
                Err(error) => {
                    crate::log_warning!("archive: fetching from {source}: {error}");
                    last_error = Some(error);
                }
            }
        }
        match last_error {
            Some(error) => Err(KeeperError::Fetch(error)),
            // No full archive named: the blocks stay missing until one is.
            None => Ok(nothing_fetched),
        }
    }

    /// What `archive/` holds of the kept units, served from now on.
    fn serve_held_blocks(&self) -> usize {
        let ledger = &self.ledger;
        let positions = self
            .storage
            .stored_positions(&|height| ledger.keeps_height(height));
        let served_blocks = positions.len();
        let blocks = HistoryBlocks::new(self.storage.block_reader(), positions);
        self.setup.history.attach_validated(Some(blocks));
        served_blocks
    }
}

/// Adds to `ledger`'s plan the extra class an earlier run wrote to `choice_file`, if any.
///
/// # Errors
///
/// [`KeeperError`]: the choice file does not read, or the plan with the class is refused.
pub fn apply_recorded_extra_class(
    ledger: &ArchiveLedger,
    choice_file: &std::path::Path,
) -> Result<Option<u16>, KeeperError> {
    let recorded = read_choice(choice_file).map_err(KeeperError::Choice)?;
    let Some(extra) = recorded else {
        return Ok(None);
    };
    replace_plan_with_extra(ledger, Some(extra.class))?;
    Ok(Some(extra.class))
}

/// `ledger`'s plan becomes the operator's classes and `extra`.
fn replace_plan_with_extra(ledger: &ArchiveLedger, extra: Option<u16>) -> Result<(), KeeperError> {
    let base = ledger.base_plan();
    let mut classes = base.classes.kept().clone();
    if let Some(class) = extra {
        classes.insert(class);
    }
    let kept =
        ArchiveClasses::new(base.classes.class_count(), classes).map_err(KeeperError::Plan)?;
    let plan = PartialArchivePlan {
        classes: kept,
        ..base
    };
    ledger.replace_plan(plan).map_err(KeeperError::Ledger)
}

/// Starts `keeper` on a thread of its own, one round per interval once the history is validated,
/// for the life of the node.
///
/// # Errors
///
/// The thread could not be started.
pub fn spawn_archive_keeper(keeper: ArchiveKeeper) -> std::io::Result<JoinHandle<()>> {
    thread::Builder::new()
        .name("archive-keeper".to_owned())
        .spawn(move || run_keeper(keeper))
}

fn run_keeper(mut keeper: ArchiveKeeper) {
    let interval = keeper.setup.settings.round_interval;
    loop {
        if keeper.is_ready() {
            match keeper.run_round(unix_seconds_now()) {
                Ok(report) => crate::log_info!(
                    "archive: round: {} peers sampled, extra class {:?}, {} blocks fetched, {} missing, {} served",
                    report.sampled,
                    report.decision,
                    report.fetch.fetched,
                    report.fetch.remaining,
                    report.served_blocks
                ),
                Err(error) => crate::log_warning!("{error}"),
            }
        }
        thread::sleep(interval);
    }
}

/// Seconds since the Unix epoch; zero before it.
fn unix_seconds_now() -> u64 {
    crate::clock::unix_seconds()
}
