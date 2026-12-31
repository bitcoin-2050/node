//! What fee rate confirms a transaction within a number of blocks, learned from the mempool and from
//! the blocks that confirmed it.

pub mod block_policy;
pub mod buckets;
pub mod confirm_stats;
pub mod file;
#[cfg(test)]
mod files_tests;
#[cfg(test)]
mod horizons_tests;
#[cfg(test)]
mod known_estimates_tests;
pub mod mempool_policy;
pub mod template_source;
#[cfg(test)]
mod tests;
#[cfg(test)]
pub(crate) mod tests_support;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime};

use bitcoin2050_primitives::{BlockHash, Txid};
use bitcoin2050_utxo_store::held_files;

use crate::logging::LogCategory;
use crate::mempool::fee_rate::FeeRate;
use crate::mempool::service::SharedMempool;
use crate::services::chain_view::PublishedChain;
use crate::system_files::is_there;
use block_policy::{BlockPolicyEstimator, EstimateMode, Horizon};
use confirm_stats::EstimationResult;
use mempool_policy::{MempoolEstimateRequest, MempoolPolicyEstimator, MinedBlockStats};

/// The directory of the estimators' files under the data directory.
const FEES_DIRECTORY_NAME: &str = "fees";
/// The block policy file.
const BLOCK_POLICY_FILE_NAME: &str = "block_policy_estimates.dat";
/// The file the node migrates from.
const LEGACY_FILE_NAME: &str = "fee_estimates.dat";
/// The mempool estimator's file.
const MEMPOOL_ESTIMATOR_FILE_NAME: &str = "mempool_policy_estimator.dat";
/// A block policy file older than this is not read (`MAX_FILE_AGE`, 60 hours).
const MAX_FILE_AGE: Duration = Duration::from_hours(60);
/// How often the files are written.
pub const FEE_FLUSH_INTERVAL: Duration = Duration::from_hours(1);

/// Which estimator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeeRateEstimatorKind {
    /// The manager's combination.
    Auto,
    /// The block policy estimator.
    BlockPolicy,
    /// The mempool policy estimator.
    MempoolPolicy,
}

impl FeeRateEstimatorKind {
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            FeeRateEstimatorKind::Auto => "auto",
            FeeRateEstimatorKind::BlockPolicy => "block_policy",
            FeeRateEstimatorKind::MempoolPolicy => "mempool_policy",
        }
    }

    /// The estimator the name gives, case ignored.
    #[must_use]
    pub fn from_name(name: &str) -> Option<FeeRateEstimatorKind> {
        let normalized = name.to_ascii_lowercase();
        match normalized.as_str() {
            "auto" => Some(FeeRateEstimatorKind::Auto),
            "block_policy" => Some(FeeRateEstimatorKind::BlockPolicy),
            "mempool_policy" => Some(FeeRateEstimatorKind::MempoolPolicy),
            _ => None,
        }
    }
}

/// An estimate (`FeeRateEstimation`): the estimator that gave it, the fee rate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FeeRateEstimation {
    /// Which estimator answered.
    pub estimator: FeeRateEstimatorKind,
    /// The fee rate, as [`FeeRate::sats_per_kilo_vbyte`] gives it and [`FeeRate::fee_for`] applies
    /// it.
    pub fee_rate: FeeRate,
    /// The target in blocks the estimate is for.
    pub returned_target_blocks: u32,
}

/// No estimate: the zero estimation naming the estimator and the target, and the reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeeRateEstimationFailure {
    /// The zero estimation.
    pub estimation: FeeRateEstimation,
    /// The reason, as `estimatesmartfee` lists it in `errors`.
    pub reason: String,
}

impl FeeRateEstimationFailure {
    #[must_use]
    pub fn new(
        estimator: FeeRateEstimatorKind,
        returned_target_blocks: u32,
        reason: &str,
    ) -> FeeRateEstimationFailure {
        FeeRateEstimationFailure {
            estimation: FeeRateEstimation {
                estimator,
                fee_rate: FeeRate::ZERO,
                returned_target_blocks,
            },
            reason: reason.to_owned(),
        }
    }
}

/// Whether the mempool's fee limits applied to a transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MempoolLimits {
    /// They applied.
    Applied,
    /// Bypassed: back from a disconnected block.
    Bypassed,
}

/// How a transaction was submitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubmissionKind {
    /// Alone.
    Single,
    /// Within a package.
    Package,
}

/// Whether the chain was current for fee estimation: out of the initial download, a tip at most
/// three hours old, at most one header ahead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainCurrency {
    Current,
    Behind,
}

/// Whether a transaction spends a mempool transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MempoolParents {
    /// None of its inputs.
    None,
    /// At least one.
    Some,
}

/// How a transaction entered the mempool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdmissionFacts {
    /// Whether the fee limits applied.
    pub limits: MempoolLimits,
    /// How it was submitted.
    pub submission: SubmissionKind,
    /// Whether the chain was current.
    pub chain: ChainCurrency,
    /// Whether it has mempool parents.
    pub parents: MempoolParents,
}

/// A transaction that entered the mempool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NewTransactionInfo {
    pub txid: Txid,
    /// Its fee (the fee paid, not a prioritised one).
    pub fee_sats: i64,
    /// Its virtual size, signature operations counted.
    pub vsize_vbytes: i64,
    /// The tip's height when it entered.
    pub entry_height: u32,
    /// How it entered.
    pub admission: AdmissionFacts,
}

impl NewTransactionInfo {
    /// Whether its fee rate says what a miner was offered: no parent waits, no limit was lifted.
    #[must_use]
    pub fn is_valid_for_fee_estimation(&self) -> bool {
        let facts = self.admission;
        facts.limits == MempoolLimits::Applied
            && facts.submission == SubmissionKind::Single
            && facts.chain == ChainCurrency::Current
            && facts.parents == MempoolParents::None
    }
}

/// A transaction a block confirmed out of the mempool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RemovedTransactionInfo {
    pub txid: Txid,
    pub fee_sats: i64,
    /// Its virtual size.
    pub vsize_vbytes: i64,
    /// The tip's height when it entered.
    pub entry_height: u32,
    /// Its weight (BIP141), for the mempool estimator's window.
    pub weight_units: u64,
}

/// The block a mempool's removal is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectedBlockFacts {
    /// Its hash.
    pub block_hash: BlockHash,
    pub height: u32,
    /// The weight of its transactions, the coinbase excluded.
    pub weight_without_coinbase_units: u64,
}

/// The estimators and where they are kept.
#[derive(Debug)]
struct FeeEstimators {
    block_policy: BlockPolicyEstimator,
    mempool_policy: MempoolPolicyEstimator,
    /// Whether the node tried to load `mempool.dat`.
    is_mempool_load_tried: bool,
    /// The `fees/` directory, when the node keeps files.
    directory: Option<PathBuf>,
}

/// What the mempool estimator needs of the chain and the mempool at a request: given by whoever
/// holds them (the RPC threads, from the published chain and the shared mempool).
pub trait TemplateFeeRates {
    /// The active tip.
    fn tip(&self) -> Option<BlockHash>;
    /// The fee rate of each chunk a template on the tip would take, in its order, or `None` when no
    /// template can be built.
    fn chunk_fee_rates(&self) -> Option<Vec<FeeRate>>;
    /// The higher of the minimum relay rate and the mempool's minimum.
    fn floor(&self) -> FeeRate;
    /// The clock, in seconds.
    fn now_seconds(&self) -> i64;
}

/// The estimators, shared by the follower that feeds them and every reader, with the node's mempool
/// and published chain the mempool estimator reads.
#[derive(Debug, Clone)]
pub struct SharedFeeEstimator {
    estimators: Arc<Mutex<FeeEstimators>>,
    sources: Option<EstimatorSources>,
}

/// No mempool to read: the mempool estimator builds no template.
struct NoTemplate;

impl TemplateFeeRates for NoTemplate {
    fn tip(&self) -> Option<BlockHash> {
        None
    }

    fn chunk_fee_rates(&self) -> Option<Vec<FeeRate>> {
        None
    }

    fn floor(&self) -> FeeRate {
        FeeRate::ZERO
    }

    fn now_seconds(&self) -> i64 {
        crate::mining::clock_now().seconds()
    }
}

/// The node's mempool and published chain, read at each mempool estimate.
#[derive(Debug, Clone)]
pub struct EstimatorSources {
    pub mempool: SharedMempool,
    /// The chain the follower publishes.
    pub chain: PublishedChain,
}

impl SharedFeeEstimator {
    /// Estimators with no data and no files, reading `sources` when given.
    #[must_use]
    pub fn in_memory(sources: Option<EstimatorSources>) -> SharedFeeEstimator {
        SharedFeeEstimator::with(
            FeeEstimators {
                block_policy: BlockPolicyEstimator::new(),
                mempool_policy: MempoolPolicyEstimator::default(),
                is_mempool_load_tried: false,
                directory: None,
            },
            sources,
        )
    }

    fn with(estimators: FeeEstimators, sources: Option<EstimatorSources>) -> SharedFeeEstimator {
        SharedFeeEstimator {
            estimators: Arc::new(Mutex::new(estimators)),
            sources,
        }
    }

    fn lock(&self) -> MutexGuard<'_, FeeEstimators> {
        // A thread that panicked under the lock leaves counts at worst half updated; the estimates
        // stay estimates.
        self.estimators
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Estimators kept in `<data_directory>/fees/`.
    #[must_use]
    pub fn open(
        data_directory: &Path,
        accept_stale: StaleEstimates,
        sources: EstimatorSources,
    ) -> (SharedFeeEstimator, Vec<String>) {
        let directory = data_directory.join(FEES_DIRECTORY_NAME);
        let mut notes = Vec::new();
        migrate_legacy_file(data_directory, &directory, &mut notes);
        let block_policy = read_block_policy(
            &directory.join(BLOCK_POLICY_FILE_NAME),
            accept_stale,
            &mut notes,
        );
        let estimators = FeeEstimators {
            block_policy,
            mempool_policy: MempoolPolicyEstimator::default(),
            is_mempool_load_tried: false,
            directory: Some(directory),
        };
        (SharedFeeEstimator::with(estimators, Some(sources)), notes)
    }
}

/// Whether a block policy file older than 60 hours is read (`-acceptstalefeeestimates`, regtest
/// only).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum StaleEstimates {
    /// Refused, as by default.
    #[default]
    Refused,
    /// Read anyway.
    Accepted,
}

fn migrate_legacy_file(data_directory: &Path, directory: &Path, notes: &mut Vec<String>) {
    let legacy = data_directory.join(LEGACY_FILE_NAME);
    if !legacy.exists() {
        return;
    }
    let current = directory.join(BLOCK_POLICY_FILE_NAME);
    let has_current = match is_there(&current) {
        Ok(has_current) => has_current,
        Err(refusal) => {
            // Either of the two could be lost for the other.
            notes.push(format!(
                "The old file of the estimates of fees, {}, stays there: {refusal}.",
                legacy.display()
            ));
            return;
        }
    };
    if has_current {
        match held_files::remove_file(&legacy) {
            Ok(()) => notes.push(format!(
                "The old file of the estimates of fees, {}, is removed.",
                legacy.display()
            )),
            Err(error) => notes.push(format!(
                "The old file of the estimates of fees, {}, stays there: {error}.",
                legacy.display()
            )),
        }
        return;
    }
    let moved =
        std::fs::create_dir_all(directory).and_then(|()| held_files::rename(&legacy, &current));
    match moved {
        Ok(()) => notes.push(format!(
            "The estimates of fees go from {} to {}.",
            legacy.display(),
            current.display()
        )),
        Err(error) => notes.push(format!(
            "The estimates of fees do not go from {} to {}: {error}. They start again from nothing.",
            legacy.display(),
            current.display()
        )),
    }
}

fn read_block_policy(
    path: &Path,
    accept_stale: StaleEstimates,
    notes: &mut Vec<String>,
) -> BlockPolicyEstimator {
    let Ok(bytes) = held_files::read(path) else {
        notes.push(format!("{} is not found. Continue anyway.", path.display()));
        return BlockPolicyEstimator::new();
    };
    let age = std::fs::metadata(path)
        .and_then(|metadata| metadata.modified())
        .ok()
        .and_then(|modified| SystemTime::now().duration_since(modified).ok())
        .unwrap_or_default();
    if age > MAX_FILE_AGE && accept_stale == StaleEstimates::Refused {
        notes.push(format!(
            "Fee estimation file {} too old (age={} > 60 hours) and will not be used to avoid serving stale estimates.",
            path.display(),
            age.as_secs() / 3_600
        ));
        return BlockPolicyEstimator::new();
    }
    match file::decode_block_policy_file(&bytes) {
        Ok(parts) => BlockPolicyEstimator::from_file_parts(parts),
        Err(error) => {
            notes.push(format!(
                "{error}: the estimates of fees of {} are left aside, and start again from nothing.",
                path.display()
            ));
            BlockPolicyEstimator::new()
        }
    }
}

/// The feeding, from the follower.
impl SharedFeeEstimator {
    /// Tells the estimators that a transaction entered the mempool.
    pub fn transaction_added(&self, transaction: &NewTransactionInfo) {
        self.lock().block_policy.process_transaction(transaction);
    }

    /// A transaction left the mempool, for every reason but a block.
    pub fn transaction_removed(&self, txid: &Txid) {
        self.lock().block_policy.remove_transaction(txid);
    }

    /// Both estimators learn the block.
    pub fn block_connected(&self, block: ConnectedBlockFacts, removed: &[RemovedTransactionInfo]) {
        let mut removed_weight_units: u64 = 0;
        for transaction in removed {
            removed_weight_units = removed_weight_units.saturating_add(transaction.weight_units);
        }
        let mut estimators = self.lock();
        estimators.block_policy.process_block(block.height, removed);
        let stats = MinedBlockStats {
            height: u64::from(block.height),
            removed_weight_units,
            block_weight_units: block.weight_without_coinbase_units,
        };
        estimators
            .mempool_policy
            .block_connected(stats, block.block_hash);
    }

    /// The node tried to load `mempool.dat`; when the load failed or there was no file, the mempool
    /// estimator's window is dropped.
    pub fn mempool_load_tried(&self, outcome: MempoolLoadOutcome) {
        let mut estimators = self.lock();
        estimators.is_mempool_load_tried = true;
        if outcome == MempoolLoadOutcome::NotLoaded {
            estimators.mempool_policy.mempool_load_failed();
        }
    }

    /// The mempool estimator's file read back, kept only when it ends at the active tip; what was
    /// refused is reported.
    #[must_use]
    pub fn mempool_estimator_file_checked(
        &self,
        active_tip_height: u32,
        active_tip: &BlockHash,
    ) -> Option<String> {
        let mut estimators = self.lock();
        let path = estimators
            .directory
            .as_ref()?
            .join(MEMPOOL_ESTIMATOR_FILE_NAME);
        let bytes = held_files::read(&path).ok()?;
        let (blocks, tip) = match file::decode_mempool_estimator_file(&bytes) {
            Ok(read) => read,
            Err(error) => return Some(format!("mempool_policy: {error}; ignoring file")),
        };
        if let Some(last) = blocks.last()
            && (last.height != u64::from(active_tip_height) || tip != *active_tip)
        {
            return Some(format!(
                "mempool_policy: the file stops at the block {} {tip}, and the chain is at {active_tip_height} {active_tip}: it is left aside",
                last.height
            ));
        }
        estimators.mempool_policy = MempoolPolicyEstimator::from_file_parts(blocks, tip);
        None
    }

    /// Both files written, every hour.
    ///
    /// # Errors
    ///
    /// The file system's error, which the node logs and goes on.
    pub fn flush(&self) -> std::io::Result<()> {
        let estimators = self.lock();
        write_files(&estimators)
    }

    /// The tracked transactions counted as unconfirmed, then both files.
    ///
    /// # Errors
    ///
    /// The file system's error.
    pub fn shutdown_flush(&self) -> std::io::Result<()> {
        let mut estimators = self.lock();
        estimators.block_policy.flush_unconfirmed();
        write_files(&estimators)
    }
}

/// Whether `mempool.dat` loaded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MempoolLoadOutcome {
    /// It did.
    Loaded,
    /// It failed, or there was none.
    NotLoaded,
}

fn write_files(estimators: &FeeEstimators) -> std::io::Result<()> {
    let Some(directory) = estimators.directory.as_ref() else {
        return Ok(());
    };
    std::fs::create_dir_all(directory)?;
    let block_policy = &estimators.block_policy;
    let (historical_first, historical_best) = block_policy.heights_to_write();
    let parts = block_policy::BlockPolicyFileParts {
        best_seen_height: block_policy.best_seen_height,
        historical_first,
        historical_best,
        buckets: block_policy.buckets.clone(),
        medium: block_policy.medium.clone(),
        short: block_policy.short.clone(),
        long: block_policy.long.clone(),
    };
    let block_policy_path = directory.join(BLOCK_POLICY_FILE_NAME);
    held_files::write(&block_policy_path, file::encode_block_policy_file(&parts))?;
    crate::log_debug!(
        LogCategory::EstimateFee,
        "Flushed fee estimates to {}.",
        block_policy_path.display()
    );
    let mempool_policy = &estimators.mempool_policy;
    let mempool_bytes = file::encode_mempool_estimator_file(
        &mempool_policy.mined_blocks,
        &mempool_policy.mined_blocks_tip,
    );
    let mempool_policy_path = directory.join(MEMPOOL_ESTIMATOR_FILE_NAME);
    held_files::write(&mempool_policy_path, mempool_bytes)?;
    crate::log_debug!(
        LogCategory::EstimateFee,
        "mempool_policy: mined-block stats flushed to {}.",
        mempool_policy_path.display()
    );
    Ok(())
}

/// The readings, for `estimatesmartfee`, `estimaterawfee` and the wallet.
impl SharedFeeEstimator {
    /// The block policy's estimate, lowered to the mempool's when it answers lower.
    ///
    /// # Errors
    ///
    /// [`FeeRateEstimationFailure`] when the block policy has none.
    pub fn fee_rate_estimate(
        &self,
        target_blocks: u32,
        mode: EstimateMode,
    ) -> Result<FeeRateEstimation, FeeRateEstimationFailure> {
        self.fee_rate_estimate_from(FeeRateEstimatorKind::Auto, target_blocks, mode)
    }

    /// One estimator only, or the manager's combination.
    ///
    /// # Errors
    ///
    /// [`FeeRateEstimationFailure`].
    pub fn fee_rate_estimate_from(
        &self,
        estimator: FeeRateEstimatorKind,
        target_blocks: u32,
        mode: EstimateMode,
    ) -> Result<FeeRateEstimation, FeeRateEstimationFailure> {
        match &self.sources {
            Some(sources) => {
                let template = template_source::PublishedTemplateFeeRates {
                    chain: &sources.chain,
                    mempool: &sources.mempool,
                };
                self.estimate_with(estimator, target_blocks, mode, &template)
            }
            None => self.estimate_with(estimator, target_blocks, mode, &NoTemplate),
        }
    }

    /// The estimate of `estimator`, the mempool estimator reading `template`.
    ///
    /// # Errors
    ///
    /// [`FeeRateEstimationFailure`].
    pub fn estimate_with(
        &self,
        estimator: FeeRateEstimatorKind,
        target_blocks: u32,
        mode: EstimateMode,
        template: &dyn TemplateFeeRates,
    ) -> Result<FeeRateEstimation, FeeRateEstimationFailure> {
        match estimator {
            FeeRateEstimatorKind::Auto => self.combined_estimate(target_blocks, mode, template),
            FeeRateEstimatorKind::BlockPolicy => self
                .lock()
                .block_policy
                .estimate_fee_rate(target_blocks, mode),
            FeeRateEstimatorKind::MempoolPolicy => self.mempool_estimate(mode, template),
        }
    }

    fn combined_estimate(
        &self,
        target_blocks: u32,
        mode: EstimateMode,
        template: &dyn TemplateFeeRates,
    ) -> Result<FeeRateEstimation, FeeRateEstimationFailure> {
        let block_estimate = self
            .lock()
            .block_policy
            .estimate_fee_rate(target_blocks, mode)?;
        let Ok(mempool_estimate) = self.mempool_estimate(mode, template) else {
            return Ok(block_estimate);
        };
        // The lower of the two, the blocks' when they are equal.
        if mempool_estimate.fee_rate < block_estimate.fee_rate {
            return Ok(mempool_estimate);
        }
        Ok(block_estimate)
    }

    /// The mempool's minimum fee rate now, at least the minimum relay rate, for
    /// `estimatesmartfee`'s answer; `None` without a mempool.
    #[must_use]
    pub fn minimum_fee_rate(&self) -> Option<FeeRate> {
        let sources = self.sources.as_ref()?;
        let now_seconds = crate::mining::clock_now().seconds();
        Some(sources.mempool.read().summary(now_seconds).minimum_fee_rate)
    }

    fn mempool_estimate(
        &self,
        mode: EstimateMode,
        template: &dyn TemplateFeeRates,
    ) -> Result<FeeRateEstimation, FeeRateEstimationFailure> {
        let unbuilt = || {
            FeeRateEstimationFailure::new(
                FeeRateEstimatorKind::MempoolPolicy,
                mempool_policy::MEMPOOL_ESTIMATOR_MAX_TARGET,
                "mempool_policy: Failed to create block template for fee rate estimation",
            )
        };
        let tip = template.tip().ok_or_else(unbuilt)?;
        let now_seconds = template.now_seconds();
        let is_mempool_load_tried = {
            let estimators = self.lock();
            let early = estimators.mempool_policy.early_answer(
                estimators.is_mempool_load_tried,
                &tip,
                now_seconds,
                mode,
            );
            if let Some(answer) = early {
                return answer;
            }
            estimators.is_mempool_load_tried
        };
        // The template is built without the estimators' lock.
        let chunk_fee_rates = template.chunk_fee_rates().ok_or_else(unbuilt)?;
        let request = MempoolEstimateRequest {
            is_mempool_load_tried,
            tip,
            now_seconds,
            chunk_fee_rates: &chunk_fee_rates,
            floor: template.floor(),
        };
        self.lock().mempool_policy.estimate_fee_rate(&request, mode)
    }

    /// The larger of the two estimators', 1,008.
    #[must_use]
    pub fn maximum_target_blocks(&self) -> u32 {
        let block_maximum = self.lock().block_policy.maximum_target();
        block_maximum.max(mempool_policy::MEMPOOL_ESTIMATOR_MAX_TARGET)
    }

    /// The raw estimate of the block policy estimator, in sat/kvB (0 for none).
    #[must_use]
    pub fn estimate_raw_fee(
        &self,
        target_blocks: u32,
        threshold: f64,
        horizon: Horizon,
    ) -> (i64, EstimationResult) {
        self.lock()
            .block_policy
            .estimate_raw_fee(target_blocks, threshold, horizon)
    }

    /// The highest target the block policy estimator follows.
    #[must_use]
    pub fn highest_target_tracked(&self, horizon: Horizon) -> u32 {
        self.lock().block_policy.highest_target_tracked(horizon)
    }

    /// The mempool estimator's window, oldest first.
    #[must_use]
    pub fn mined_blocks(&self) -> Vec<MinedBlockStats> {
        self.lock().mempool_policy.mined_blocks().to_vec()
    }
}
