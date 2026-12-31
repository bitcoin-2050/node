//! The block policy estimator: what past blocks say of the fee a transaction needs.

use std::collections::HashMap;

use bitcoin2050_primitives::Txid;

use super::buckets::FeeRateBuckets;
use super::confirm_stats::{ConfirmStats, EstimationResult, MedianQuery, TrackedRemoval};
use super::{
    FeeRateEstimation, FeeRateEstimationFailure, FeeRateEstimatorKind, NewTransactionInfo,
    RemovedTransactionInfo,
};
use crate::mempool::fee_rate::FeeRate;

/// Periods and resolution of each horizon.
const SHORT_BLOCK_PERIODS: usize = 12;
const SHORT_SCALE: u32 = 1;
const MEDIUM_BLOCK_PERIODS: usize = 24;
const MEDIUM_SCALE: u32 = 2;
const LONG_BLOCK_PERIODS: usize = 42;
const LONG_SCALE: u32 = 24;
/// How old the file's history may be, in blocks, and still count.
const OLDEST_ESTIMATE_HISTORY_BLOCKS: u32 = 6 * 1_008;
/// The decay per block of each horizon (`SHORT_DECAY`, `LONG_DECAY`).
const SHORT_DECAY: f64 = 0.962;
const MEDIUM_DECAY: f64 = 0.9952;
const LONG_DECAY: f64 = 0.99931;
/// The success thresholds at half, full and double the target.
const HALF_SUCCESS_PERCENT: f64 = 0.6;
const SUCCESS_PERCENT: f64 = 0.85;
/// Also `estimaterawfee`'s default threshold.
pub const DOUBLE_SUCCESS_PERCENT: f64 = 0.95;
/// Transactions per block a bucket range needs.
const SUFFICIENT_FEE_TRANSACTIONS: f64 = 0.1;
const SUFFICIENT_TRANSACTIONS_SHORT: f64 = 0.5;
/// The error when no estimate is found.
const INSUFFICIENT_DATA: &str = "Insufficient data or no feerate found";

/// A time horizon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Horizon {
    /// About 12 blocks, at a resolution of one.
    Short,
    /// About 48 blocks, by twos.
    Medium,
    /// About 1,008 blocks, by 24.
    Long,
}

impl Horizon {
    /// The three, from the shortest to the longest.
    pub const ALL: [Horizon; 3] = [Horizon::Short, Horizon::Medium, Horizon::Long];

    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Horizon::Short => "short",
            Horizon::Medium => "medium",
            Horizon::Long => "long",
        }
    }
}

/// Why the estimator gave its answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EstimateReason {
    /// No estimate.
    None,
    /// Half the target at 60 %.
    HalfEstimate,
    /// The target at 85 %.
    FullEstimate,
    /// Double the target at 95 %.
    DoubleEstimate,
    /// Double the target at 95 % on the longer horizons too.
    Conservative,
}

/// How the estimate was reached.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FeeCalculation {
    /// The estimate's details.
    pub estimation: EstimationResult,
    /// Why.
    pub reason: EstimateReason,
    /// The target asked.
    pub desired_target: u32,
    /// The target answered for.
    pub returned_target: u32,
    /// The best height seen.
    pub best_height: u32,
}

/// A transaction tracked while in the mempool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TrackedTransaction {
    entry_height: u32,
    bucket: usize,
}

/// Block policy estimator.
#[derive(Debug, Clone, PartialEq)]
pub struct BlockPolicyEstimator {
    pub(super) best_seen_height: u32,
    pub(super) first_recorded_height: u32,
    pub(super) historical_first: u32,
    pub(super) historical_best: u32,
    tracked: HashMap<Txid, TrackedTransaction>,
    pub(super) buckets: FeeRateBuckets,
    pub(super) medium: ConfirmStats,
    pub(super) short: ConfirmStats,
    pub(super) long: ConfirmStats,
}

impl Default for BlockPolicyEstimator {
    fn default() -> Self {
        BlockPolicyEstimator::new()
    }
}

impl BlockPolicyEstimator {
    /// An estimator with the buckets and no data.
    #[must_use]
    pub fn new() -> BlockPolicyEstimator {
        let buckets = FeeRateBuckets::standard();
        let count = buckets.len();
        BlockPolicyEstimator {
            best_seen_height: 0,
            first_recorded_height: 0,
            historical_first: 0,
            historical_best: 0,
            tracked: HashMap::new(),
            buckets,
            medium: ConfirmStats::new(count, MEDIUM_BLOCK_PERIODS, MEDIUM_DECAY, MEDIUM_SCALE),
            short: ConfirmStats::new(count, SHORT_BLOCK_PERIODS, SHORT_DECAY, SHORT_SCALE),
            long: ConfirmStats::new(count, LONG_BLOCK_PERIODS, LONG_DECAY, LONG_SCALE),
        }
    }

    /// The estimator read from a file: its heights, buckets and horizons; nothing tracked in the
    /// mempool.
    #[must_use]
    pub(super) fn from_file_parts(parts: BlockPolicyFileParts) -> BlockPolicyEstimator {
        BlockPolicyEstimator {
            best_seen_height: parts.best_seen_height,
            first_recorded_height: 0,
            historical_first: parts.historical_first,
            historical_best: parts.historical_best,
            tracked: HashMap::new(),
            buckets: parts.buckets,
            medium: parts.medium,
            short: parts.short,
            long: parts.long,
        }
    }

    /// A transaction entered the mempool; it is tracked if it entered at the best height seen and
    /// counts for fee estimation.
    pub fn process_transaction(&mut self, transaction: &NewTransactionInfo) {
        if self.tracked.contains_key(&transaction.txid) {
            return;
        }
        if transaction.entry_height != self.best_seen_height {
            return;
        }
        if !transaction.is_valid_for_fee_estimation() {
            return;
        }
        let fee_rate = per_kilo_vbyte_of(transaction.fee_sats, transaction.vsize_vbytes);
        let bucket = self
            .medium
            .new_transaction(transaction.entry_height, fee_rate, &self.buckets);
        self.short
            .new_transaction(transaction.entry_height, fee_rate, &self.buckets);
        self.long
            .new_transaction(transaction.entry_height, fee_rate, &self.buckets);
        self.tracked.insert(
            transaction.txid,
            TrackedTransaction {
                entry_height: transaction.entry_height,
                bucket,
            },
        );
    }

    /// A transaction left the mempool other than by a block.
    pub fn remove_transaction(&mut self, txid: &Txid) -> bool {
        self.remove_tracked(txid, TrackedRemoval::Unconfirmed)
    }

    fn remove_tracked(&mut self, txid: &Txid, removal: TrackedRemoval) -> bool {
        let Some(tracked) = self.tracked.remove(txid) else {
            return false;
        };
        for stats in [&mut self.medium, &mut self.short, &mut self.long] {
            stats.remove_transaction(
                tracked.entry_height,
                self.best_seen_height,
                tracked.bucket,
                removal,
            );
        }
        true
    }

    /// The block at `height` confirmed `removed`, the mempool's transactions it held. A height not
    /// above the best seen is ignored.
    pub fn process_block(&mut self, height: u32, removed: &[RemovedTransactionInfo]) {
        if height <= self.best_seen_height {
            return;
        }
        self.best_seen_height = height;
        for stats in [&mut self.medium, &mut self.short, &mut self.long] {
            stats.clear_current(height);
            stats.update_moving_averages();
        }
        let mut counted: u32 = 0;
        for transaction in removed {
            if self.process_block_transaction(height, transaction) {
                counted = counted.saturating_add(1);
            }
        }
        if self.first_recorded_height == 0 && counted > 0 {
            self.first_recorded_height = self.best_seen_height;
        }
    }

    /// One transaction of the block, if it was tracked.
    fn process_block_transaction(
        &mut self,
        height: u32,
        transaction: &RemovedTransactionInfo,
    ) -> bool {
        if !self.remove_tracked(&transaction.txid, TrackedRemoval::InBlock) {
            return false;
        }
        let blocks_to_confirm = i64::from(height) - i64::from(transaction.entry_height);
        if blocks_to_confirm <= 0 {
            return false;
        }
        let fee_rate = per_kilo_vbyte_of(transaction.fee_sats, transaction.vsize_vbytes);
        for stats in [&mut self.medium, &mut self.short, &mut self.long] {
            stats.record(blocks_to_confirm, fee_rate, &self.buckets);
        }
        true
    }

    /// Every tracked transaction counted as leaving unconfirmed, at shutdown.
    pub fn flush_unconfirmed(&mut self) {
        let txids: Vec<Txid> = self.tracked.keys().copied().collect();
        for txid in txids {
            self.remove_tracked(&txid, TrackedRemoval::Unconfirmed);
        }
    }

    /// The statistics of `horizon`.
    fn stats_of(&self, horizon: Horizon) -> &ConfirmStats {
        match horizon {
            Horizon::Short => &self.short,
            Horizon::Medium => &self.medium,
            Horizon::Long => &self.long,
        }
    }

    /// The farthest target, in blocks, that `horizon` can answer for.
    #[must_use]
    pub fn highest_target_tracked(&self, horizon: Horizon) -> u32 {
        self.stats_of(horizon).max_confirms()
    }

    /// The long horizon's, 1,008.
    #[must_use]
    pub fn maximum_target(&self) -> u32 {
        self.highest_target_tracked(Horizon::Long)
    }

    /// The median rate of `horizon` at `success_threshold`, in sat/kvB, 0 when none; with its
    /// details.
    #[must_use]
    pub fn estimate_raw_fee(
        &self,
        target: u32,
        success_threshold: f64,
        horizon: Horizon,
    ) -> (i64, EstimationResult) {
        let stats = self.stats_of(horizon);
        let sufficient = match horizon {
            Horizon::Short => SUFFICIENT_TRANSACTIONS_SHORT,
            Horizon::Medium | Horizon::Long => SUFFICIENT_FEE_TRANSACTIONS,
        };
        if target == 0 || target > stats.max_confirms() || success_threshold > 1.0 {
            return (0, EstimationResult::UNSET);
        }
        let (median, result) = stats.estimate_median(
            &MedianQuery {
                target,
                sufficient_transactions: sufficient,
                success_threshold,
                best_seen_height: self.best_seen_height,
            },
            &self.buckets,
        );
        if median < 0.0 {
            return (0, result);
        }
        (rounded_rate(median), result)
    }

    /// `BlockSpan`: the blocks since the first one that recorded data.
    fn block_span(&self) -> u32 {
        if self.first_recorded_height == 0 {
            return 0;
        }
        self.best_seen_height
            .saturating_sub(self.first_recorded_height)
    }

    /// The file's span, unless too old.
    fn historical_block_span(&self) -> u32 {
        if self.historical_first == 0 {
            return 0;
        }
        // The node subtracts unsigned heights here; a best height below the file's wraps to a large
        // age and the history is dropped.
        let age = self.best_seen_height.wrapping_sub(self.historical_best);
        if age > OLDEST_ESTIMATE_HISTORY_BLOCKS {
            return 0;
        }
        self.historical_best.saturating_sub(self.historical_first)
    }

    /// Half the span of the data, at most the long horizon's targets.
    #[must_use]
    pub fn max_usable_estimate(&self) -> u32 {
        let span = self.block_span().max(self.historical_block_span());
        self.long.max_confirms().min(span / 2)
    }

    /// The heights the file records: the current span when it covers more than half the historical
    /// one, else the historical one.
    #[must_use]
    pub(super) fn heights_to_write(&self) -> (u32, u32) {
        if self.block_span() > self.historical_block_span() / 2 {
            (self.first_recorded_height, self.best_seen_height)
        } else {
            (self.historical_first, self.historical_best)
        }
    }
}

/// What a file gives back.
#[derive(Debug, Clone, PartialEq)]
pub struct BlockPolicyFileParts {
    pub best_seen_height: u32,
    /// The recorded span's first height.
    pub historical_first: u32,
    /// The recorded span's last height.
    pub historical_best: u32,
    pub buckets: FeeRateBuckets,
    /// The medium horizon.
    pub medium: ConfirmStats,
    /// The short horizon.
    pub short: ConfirmStats,
    /// The long horizon.
    pub long: ConfirmStats,
}

/// The smart estimate.
impl BlockPolicyEstimator {
    /// The estimate at `target` from the shortest horizon that tracks it; with
    /// `check_shorter_horizon`, a lower one from a shorter horizon's longest target wins.
    fn estimate_combined_fee(
        &self,
        target: u32,
        success_threshold: f64,
        check_shorter_horizon: bool,
    ) -> (f64, EstimationResult) {
        if target < 1 || target > self.long.max_confirms() {
            return (-1.0, EstimationResult::UNSET);
        }
        let (mut estimate, mut result) =
            self.estimate_at_shortest_horizon(target, success_threshold);
        if !check_shorter_horizon {
            return (estimate, result);
        }
        for (horizon, sufficient) in [
            (Horizon::Medium, SUFFICIENT_FEE_TRANSACTIONS),
            (Horizon::Short, SUFFICIENT_TRANSACTIONS_SHORT),
        ] {
            let stats = self.stats_of(horizon);
            if target <= stats.max_confirms() {
                continue;
            }
            let (shorter, shorter_result) = stats.estimate_median(
                &MedianQuery {
                    target: stats.max_confirms(),
                    sufficient_transactions: sufficient,
                    success_threshold,
                    best_seen_height: self.best_seen_height,
                },
                &self.buckets,
            );
            #[expect(
                clippy::float_cmp,
                reason = "-1 is an exact sentinel (`estimate == -1`)"
            )]
            let has_no_estimate = estimate == -1.0;
            if shorter > 0.0 && (has_no_estimate || shorter < estimate) {
                estimate = shorter;
                result = shorter_result;
            }
        }
        (estimate, result)
    }

    fn estimate_at_shortest_horizon(
        &self,
        target: u32,
        success_threshold: f64,
    ) -> (f64, EstimationResult) {
        let (stats, sufficient) = if target <= self.short.max_confirms() {
            (&self.short, SUFFICIENT_TRANSACTIONS_SHORT)
        } else if target <= self.medium.max_confirms() {
            (&self.medium, SUFFICIENT_FEE_TRANSACTIONS)
        } else {
            (&self.long, SUFFICIENT_FEE_TRANSACTIONS)
        };
        stats.estimate_median(
            &MedianQuery {
                target,
                sufficient_transactions: sufficient,
                success_threshold,
                best_seen_height: self.best_seen_height,
            },
            &self.buckets,
        )
    }

    /// 95 % at `double_target` on the medium horizon, and on the long one when higher.
    fn estimate_conservative_fee(&self, double_target: u32) -> (f64, EstimationResult) {
        let mut estimate = -1.0;
        let mut result = EstimationResult::UNSET;
        if double_target <= self.short.max_confirms() {
            (estimate, result) = self.medium.estimate_median(
                &MedianQuery {
                    target: double_target,
                    sufficient_transactions: SUFFICIENT_FEE_TRANSACTIONS,
                    success_threshold: DOUBLE_SUCCESS_PERCENT,
                    best_seen_height: self.best_seen_height,
                },
                &self.buckets,
            );
        }
        if double_target <= self.medium.max_confirms() {
            let (long_estimate, long_result) = self.long.estimate_median(
                &MedianQuery {
                    target: double_target,
                    sufficient_transactions: SUFFICIENT_FEE_TRANSACTIONS,
                    success_threshold: DOUBLE_SUCCESS_PERCENT,
                    best_seen_height: self.best_seen_height,
                },
                &self.buckets,
            );
            if long_estimate > estimate {
                estimate = long_estimate;
                result = long_result;
            }
        }
        (estimate, result)
    }

    /// The highest of 60 % at half the target, 85 % at the target and 95 % at twice the target, the
    /// target raised to 2 and capped at what the data allows.
    #[must_use]
    pub fn estimate_smart_fee(&self, target: u32, mode: EstimateMode) -> (i64, FeeCalculation) {
        let mut calculation = FeeCalculation {
            estimation: EstimationResult::UNSET,
            reason: EstimateReason::None,
            desired_target: target,
            returned_target: target,
            best_height: self.best_seen_height,
        };
        if target == 0 || target > self.long.max_confirms() {
            return (0, calculation);
        }
        let target = target.max(2).min(self.max_usable_estimate());
        calculation.returned_target = target;
        if target <= 1 {
            return (0, calculation);
        }
        let median = self.highest_of_three_estimates(target, mode, &mut calculation);
        if median < 0.0 {
            return (0, calculation);
        }
        (rounded_rate(median), calculation)
    }

    fn highest_of_three_estimates(
        &self,
        target: u32,
        mode: EstimateMode,
        calculation: &mut FeeCalculation,
    ) -> f64 {
        let (half, half_result) =
            self.estimate_combined_fee(target / 2, HALF_SUCCESS_PERCENT, true);
        calculation.estimation = half_result;
        calculation.reason = EstimateReason::HalfEstimate;
        let mut median = half;
        let (actual, actual_result) = self.estimate_combined_fee(target, SUCCESS_PERCENT, true);
        if actual > median {
            median = actual;
            calculation.estimation = actual_result;
            calculation.reason = EstimateReason::FullEstimate;
        }
        let is_conservative = mode == EstimateMode::Conservative;
        let double_target = target.saturating_mul(2);
        let (double, double_result) =
            self.estimate_combined_fee(double_target, DOUBLE_SUCCESS_PERCENT, !is_conservative);
        if double > median {
            median = double;
            calculation.estimation = double_result;
            calculation.reason = EstimateReason::DoubleEstimate;
        }
        #[expect(clippy::float_cmp, reason = "-1 is an exact sentinel (`median == -1`)")]
        let has_no_estimate = median == -1.0;
        if is_conservative || has_no_estimate {
            let (conservative, conservative_result) = self.estimate_conservative_fee(double_target);
            if conservative > median {
                median = conservative;
                calculation.estimation = conservative_result;
                calculation.reason = EstimateReason::Conservative;
            }
        }
        median
    }

    /// The smart estimate, or the error with the target answered for.
    ///
    /// # Errors
    ///
    /// [`FeeRateEstimationFailure`] when no fee rate is found.
    pub fn estimate_fee_rate(
        &self,
        target: u32,
        mode: EstimateMode,
    ) -> Result<FeeRateEstimation, FeeRateEstimationFailure> {
        let (per_kilo_vbyte, calculation) = self.estimate_smart_fee(target, mode);
        if per_kilo_vbyte == 0 {
            return Err(FeeRateEstimationFailure::new(
                FeeRateEstimatorKind::BlockPolicy,
                calculation.returned_target,
                INSUFFICIENT_DATA,
            ));
        }
        Ok(FeeRateEstimation {
            estimator: FeeRateEstimatorKind::BlockPolicy,
            fee_rate: FeeRate::per_kilo_vbyte(per_kilo_vbyte),
            returned_target_blocks: calculation.returned_target,
        })
    }
}

/// Whether an estimate may be conservative (`bool conservative`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EstimateMode {
    /// `economical` (and `unset`).
    Economical,
    Conservative,
}

/// The fee rate a transaction is filed under, as a `double`.
#[expect(clippy::cast_precision_loss, reason = "rates stay far below 2^53")]
fn per_kilo_vbyte_of(fee_sats: i64, vsize_vbytes: i64) -> f64 {
    FeeRate::from_fee_and_size(fee_sats, vsize_vbytes).sats_per_kilo_vbyte() as f64
}

/// `llround(median)`: the nearest integer, halves away from zero, saturated.
#[expect(
    clippy::cast_possible_truncation,
    reason = "llround: the rounded value saturates at the bounds of i64, as `as` does"
)]
fn rounded_rate(median: f64) -> i64 {
    median.round() as i64
}
