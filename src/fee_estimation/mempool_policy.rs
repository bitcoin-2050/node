//! The mempool policy estimator: what the next block of the mempool would ask.

use bitcoin2050_primitives::BlockHash;
use bitcoin2050_primitives::constants::{MAX_BLOCK_WEIGHT_UNITS, WITNESS_SCALE_FACTOR};

use super::block_policy::EstimateMode;
use super::{FeeRateEstimation, FeeRateEstimationFailure, FeeRateEstimatorKind};
use crate::mempool::fee_rate::FeeRate;

/// The target this estimator answers for.
pub const MEMPOOL_ESTIMATOR_MAX_TARGET: u32 = 2;
/// How long an estimate is reused on the same tip, in seconds.
const CACHE_LIFE_SECONDS: i64 = 7;
/// The blocks the health check looks at (`MEMPOOL_HEALTH_WINDOW_BLOCKS`).
pub const MEMPOOL_HEALTH_WINDOW_BLOCKS: usize = 6;
/// The share of the window's weight the mempool must have held
/// (`MEMPOOL_REPRESENTATION_THRESHOLD`).
const MEMPOOL_REPRESENTATION_THRESHOLD: f64 = 0.75;
/// A block's default weight limit, also the least weight the window must carry for its ratio to
/// mean anything.
const DEFAULT_BLOCK_MAX_WEIGHT_UNITS: u64 = MAX_BLOCK_WEIGHT_UNITS;
/// The estimator's name in its errors.
const ESTIMATOR_NAME: &str = "mempool_policy";

/// What one mined block showed of the mempool (`MinedBlockStats`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MinedBlockStats {
    /// The block's height.
    pub height: u64,
    /// The weight of the mempool's transactions it confirmed.
    pub removed_weight_units: u64,
    /// The weight of its transactions, the coinbase excluded.
    pub block_weight_units: u64,
}

/// The mempool's health over the window (`MempoolHealth`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MempoolHealth {
    /// The mined blocks show the mempool well enough.
    Healthy,
    /// Fewer than six blocks seen.
    InsufficientData,
    /// The mempool held too little of what was mined.
    LowCoverage,
}

/// Two estimates kept for the same tip.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CachedEstimate {
    conservative: FeeRate,
    economical: FeeRate,
    tip: BlockHash,
    computed_at_seconds: i64,
}

/// The 50th and 75th percentiles of a template's chunks (`Percentiles`); `None` when the chunks do
/// not fill that much of a block.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Percentiles {
    /// At half the block's weight.
    pub median: Option<FeeRate>,
    /// At three quarters of it.
    pub third_quartile: Option<FeeRate>,
}

/// Mempool policy estimator.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct MempoolPolicyEstimator {
    pub(super) mined_blocks: Vec<MinedBlockStats>,
    pub(super) mined_blocks_tip: BlockHash,
    cache: Option<CachedEstimate>,
}

impl MempoolPolicyEstimator {
    /// The estimator read from its file.
    #[must_use]
    pub(super) fn from_file_parts(
        mined_blocks: Vec<MinedBlockStats>,
        tip: BlockHash,
    ) -> MempoolPolicyEstimator {
        MempoolPolicyEstimator {
            mined_blocks,
            mined_blocks_tip: tip,
            cache: None,
        }
    }

    /// The blocks of the window, oldest first.
    #[must_use]
    pub fn mined_blocks(&self) -> &[MinedBlockStats] {
        &self.mined_blocks
    }

    /// The block `block_hash` at `height` weighed `block_weight_units` without its coinbase, of
    /// which the mempool held `removed_weight_units`.
    pub fn block_connected(&mut self, stats: MinedBlockStats, block_hash: BlockHash) {
        add_mined_block_stats(&mut self.mined_blocks, stats);
        self.mined_blocks_tip = block_hash;
        self.cache = None;
    }

    /// The window is dropped.
    pub fn mempool_load_failed(&mut self) {
        self.mined_blocks.clear();
    }

    /// Whether the last blocks were filled from this mempool, or with transactions it never held.
    #[must_use]
    pub fn health(&self) -> MempoolHealth {
        if self.mined_blocks.len() < MEMPOOL_HEALTH_WINDOW_BLOCKS {
            return MempoolHealth::InsufficientData;
        }
        let mut total_block_weight: u64 = 0;
        let mut total_removed_weight: u64 = 0;
        for block in &self.mined_blocks {
            total_block_weight = total_block_weight.saturating_add(block.block_weight_units);
            total_removed_weight = total_removed_weight.saturating_add(block.removed_weight_units);
        }
        if total_block_weight < DEFAULT_BLOCK_MAX_WEIGHT_UNITS {
            return MempoolHealth::Healthy;
        }
        #[expect(clippy::cast_precision_loss, reason = "a ratio of two weights")]
        let ratio = total_removed_weight as f64 / total_block_weight as f64;
        if ratio >= MEMPOOL_REPRESENTATION_THRESHOLD {
            MempoolHealth::Healthy
        } else {
            MempoolHealth::LowCoverage
        }
    }

    /// The estimate kept for `tip`, when computed less than seven seconds before `now`.
    fn cached_for(&self, tip: &BlockHash, now_seconds: i64, mode: EstimateMode) -> Option<FeeRate> {
        let cached = self.cache?;
        let is_stale = cached
            .computed_at_seconds
            .saturating_add(CACHE_LIFE_SECONDS)
            < now_seconds;
        if is_stale || cached.tip != *tip {
            return None;
        }
        Some(match mode {
            EstimateMode::Conservative => cached.conservative,
            EstimateMode::Economical => cached.economical,
        })
    }

    /// The answer given before building a template: an error while the mempool is not loaded or not
    /// healthy, or the estimate kept for `tip`; `None` when a template is needed.
    #[must_use]
    pub fn early_answer(
        &self,
        is_mempool_load_tried: bool,
        tip: &BlockHash,
        now_seconds: i64,
        mode: EstimateMode,
    ) -> Option<Result<FeeRateEstimation, FeeRateEstimationFailure>> {
        if !is_mempool_load_tried {
            return Some(Err(failure(
                "Mempool not loaded yet, no fee rate estimate available",
            )));
        }
        match self.health() {
            MempoolHealth::Healthy => {}
            MempoolHealth::InsufficientData => {
                return Some(Err(failure(
                    "Not enough recent block data for fee rate estimation",
                )));
            }
            MempoolHealth::LowCoverage => {
                return Some(Err(failure(
                    "Mempool is unreliable for fee rate estimation",
                )));
            }
        }
        let cached = self.cached_for(tip, now_seconds, mode)?;
        Some(Ok(estimation(cached)))
    }

    /// The early answer, or the percentile of a fresh template on the tip, `chunk_fee_rates` in the
    /// template's order, a percentile the chunks cannot reach answered by `floor`, the higher of
    /// the minimum relay rate and the mempool's minimum.
    ///
    /// # Errors
    ///
    /// [`FeeRateEstimationFailure`]: the mempool not loaded yet, or not healthy.
    pub fn estimate_fee_rate(
        &mut self,
        request: &MempoolEstimateRequest<'_>,
        mode: EstimateMode,
    ) -> Result<FeeRateEstimation, FeeRateEstimationFailure> {
        let early = self.early_answer(
            request.is_mempool_load_tried,
            &request.tip,
            request.now_seconds,
            mode,
        );
        if let Some(answer) = early {
            return answer;
        }
        let mut sorted = request.chunk_fee_rates.to_vec();
        // The rounding of weight up to virtual bytes may break the template's order slightly:
        // sorted again, highest rate first.
        sorted.sort_by(|left, right| right.cmp(left));
        let percentiles = max_weight_percentiles(&sorted);
        let conservative = percentiles.median.unwrap_or(request.floor);
        let economical = percentiles.third_quartile.unwrap_or(request.floor);
        self.cache = Some(CachedEstimate {
            conservative,
            economical,
            tip: request.tip,
            computed_at_seconds: request.now_seconds,
        });
        let chosen = match mode {
            EstimateMode::Conservative => conservative,
            EstimateMode::Economical => economical,
        };
        Ok(estimation(chosen))
    }
}

/// What the mempool estimator reads besides its window.
#[derive(Debug, Clone, Copy)]
pub struct MempoolEstimateRequest<'request> {
    /// Whether the node tried to load `mempool.dat`.
    pub is_mempool_load_tried: bool,
    /// The active tip.
    pub tip: BlockHash,
    /// The clock, in seconds.
    pub now_seconds: i64,
    /// The fee rate of each chunk a template on the tip takes, in its order.
    pub chunk_fee_rates: &'request [FeeRate],
    /// The higher of the minimum relay rate and the mempool's minimum.
    pub floor: FeeRate,
}

fn estimation(fee_rate: FeeRate) -> FeeRateEstimation {
    FeeRateEstimation {
        estimator: FeeRateEstimatorKind::MempoolPolicy,
        fee_rate,
        returned_target_blocks: MEMPOOL_ESTIMATOR_MAX_TARGET,
    }
}

fn failure(reason: &str) -> FeeRateEstimationFailure {
    FeeRateEstimationFailure::new(
        FeeRateEstimatorKind::MempoolPolicy,
        MEMPOOL_ESTIMATOR_MAX_TARGET,
        &format!("{ESTIMATOR_NAME}: {reason}"),
    )
}

/// Walking the chunks, best first, the first whose cumulated weight reaches half the block, and
/// three quarters of it.
#[must_use]
pub fn max_weight_percentiles(chunk_fee_rates: &[FeeRate]) -> Percentiles {
    let block_weight = i64::try_from(DEFAULT_BLOCK_MAX_WEIGHT_UNITS).unwrap_or(i64::MAX);
    let median_weight = block_weight / 2;
    let third_quartile_weight = block_weight * 3 / 4;
    let mut percentiles = Percentiles::default();
    let mut accumulated_weight: i64 = 0;
    for fee_rate in chunk_fee_rates {
        let chunk_weight = fee_rate
            .size_vbytes()
            .saturating_mul(WITNESS_SCALE_FACTOR.cast_signed());
        accumulated_weight = accumulated_weight.saturating_add(chunk_weight);
        if accumulated_weight >= median_weight && percentiles.median.is_none() {
            percentiles.median = Some(*fee_rate);
        }
        if accumulated_weight >= third_quartile_weight && percentiles.third_quartile.is_none() {
            percentiles.third_quartile = Some(*fee_rate);
            break;
        }
    }
    percentiles
}

/// A block at or below a tracked height drops those from it on; a gap drops the window; the window
/// keeps six blocks.
fn add_mined_block_stats(mined_blocks: &mut Vec<MinedBlockStats>, stats: MinedBlockStats) {
    let first_stale = mined_blocks
        .iter()
        .position(|block| block.height >= stats.height)
        .unwrap_or(mined_blocks.len());
    mined_blocks.truncate(first_stale);
    let is_after_a_gap = mined_blocks
        .last()
        .is_some_and(|last| last.height.saturating_add(1) != stats.height);
    if is_after_a_gap {
        mined_blocks.clear();
    }
    if mined_blocks.len() == MEMPOOL_HEALTH_WINDOW_BLOCKS {
        mined_blocks.remove(0);
    }
    mined_blocks.push(stats);
}
