//! One time horizon of the block policy estimator.

use super::buckets::FeeRateBuckets;

/// Counts of one bucket range, as `estimaterawfee` reports them.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct EstimatorBucket {
    /// The lower bound of the range, exclusive (`start`); -1 when unset.
    pub start: f64,
    /// The upper bound of the range, inclusive (`end`); -1 when unset.
    pub end: f64,
    /// Transactions confirmed within the target.
    pub within_target: f64,
    /// Transactions confirmed at all.
    pub total_confirmed: f64,
    /// Transactions still in the mempool after the target.
    pub in_mempool: f64,
    /// Transactions that left the mempool unconfirmed after the target.
    pub left_mempool: f64,
}

impl EstimatorBucket {
    /// The default bucket: bounds -1, counts zero.
    pub const UNSET: EstimatorBucket = EstimatorBucket {
        start: -1.0,
        end: -1.0,
        within_target: 0.0,
        total_confirmed: 0.0,
        in_mempool: 0.0,
        left_mempool: 0.0,
    };
}

/// What an estimate found (`EstimationResult`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct EstimationResult {
    /// The lowest range that met the threshold.
    pub pass: EstimatorBucket,
    /// The highest range that failed it.
    pub fail: EstimatorBucket,
    /// The horizon's decay.
    pub decay: f64,
    /// The horizon's resolution, in blocks.
    pub scale: u32,
}

impl EstimationResult {
    /// The default result.
    pub const UNSET: EstimationResult = EstimationResult {
        pass: EstimatorBucket::UNSET,
        fail: EstimatorBucket::UNSET,
        decay: 0.0,
        scale: 0,
    };
}

/// One horizon's statistics.
#[derive(Debug, Clone, PartialEq)]
pub struct ConfirmStats {
    /// The moving average of transactions per bucket.
    pub(super) transaction_count_average: Vec<f64>,
    /// Confirmed within `Y + 1` periods, bucket `X`.
    pub(super) confirmed_average: Vec<Vec<f64>>,
    /// Left the mempool unconfirmed after `Y + 1` periods.
    pub(super) failed_average: Vec<Vec<f64>>,
    /// The moving average of the fee rates summed per bucket.
    pub(super) fee_rate_average: Vec<f64>,
    /// The decay of the moving averages per block (`decay`).
    pub(super) decay: f64,
    /// Blocks per period (`scale`).
    pub(super) scale: u32,
    /// In the mempool, entered at a height `≡ Y` modulo the buffer.
    unconfirmed: Vec<Vec<i32>>,
    /// Unconfirmed for longer than the buffer covers.
    old_unconfirmed: Vec<i32>,
    /// Whether any of the averages is not zero.
    has_averages: bool,
}

/// What a file keeps of a horizon, in the file's order.
#[derive(Debug, Clone, PartialEq)]
pub struct StoredAverages {
    pub decay: f64,
    pub scale: u32,
    pub fee_rate_average: Vec<f64>,
    pub transaction_count_average: Vec<f64>,
    pub confirmed_average: Vec<Vec<f64>>,
    pub failed_average: Vec<Vec<f64>>,
}

impl StoredAverages {
    /// Whether any of them is not zero.
    fn has_any(&self) -> bool {
        let of_the_buckets = [&self.fee_rate_average, &self.transaction_count_average];
        let of_the_periods = self.confirmed_average.iter().chain(&self.failed_average);
        let mut rows = of_the_buckets.into_iter().chain(of_the_periods);
        rows.any(|row| row.iter().any(|value| *value != 0.0))
    }
}

/// What the median is asked of.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MedianQuery {
    /// The confirmation target, in blocks.
    pub target: u32,
    /// Transactions per block a bucket range needs.
    pub sufficient_transactions: f64,
    /// The share confirmed within the target a range needs.
    pub success_threshold: f64,
    /// The best height seen.
    pub best_seen_height: u32,
}

/// The counters of the bucket range being summed in [`ConfirmStats::estimate_median`].
#[derive(Debug, Clone, Copy, Default)]
struct RangeCounters {
    confirmed_within: f64,
    total: f64,
    extra: i32,
    failed: f64,
    /// Transactions added since the last test of a range.
    partial: f64,
}

impl RangeCounters {
    fn as_bucket(self, start: f64, end: f64) -> EstimatorBucket {
        EstimatorBucket {
            start,
            end,
            within_target: self.confirmed_within,
            total_confirmed: self.total,
            in_mempool: f64::from(self.extra),
            left_mempool: self.failed,
        }
    }
}

impl ConfirmStats {
    /// A horizon tracking `period_count` periods of `scale` blocks over `bucket_count` buckets,
    /// every average zero.
    #[must_use]
    pub fn new(bucket_count: usize, period_count: usize, decay: f64, scale: u32) -> ConfirmStats {
        let mut stats = ConfirmStats {
            transaction_count_average: vec![0.0; bucket_count],
            confirmed_average: vec![vec![0.0; bucket_count]; period_count],
            failed_average: vec![vec![0.0; bucket_count]; period_count],
            fee_rate_average: vec![0.0; bucket_count],
            decay,
            scale,
            unconfirmed: Vec::new(),
            old_unconfirmed: Vec::new(),
            has_averages: false,
        };
        stats.resize_in_memory_counters(bucket_count);
        stats
    }

    /// A horizon read from a file, its averages given, its mempool counters empty.
    #[must_use]
    pub(super) fn from_averages(averages: StoredAverages) -> ConfirmStats {
        let bucket_count = averages.fee_rate_average.len();
        let has_averages = averages.has_any();
        let mut stats = ConfirmStats {
            transaction_count_average: averages.transaction_count_average,
            confirmed_average: averages.confirmed_average,
            failed_average: averages.failed_average,
            fee_rate_average: averages.fee_rate_average,
            decay: averages.decay,
            scale: averages.scale,
            unconfirmed: Vec::new(),
            old_unconfirmed: Vec::new(),
            has_averages,
        };
        stats.resize_in_memory_counters(bucket_count);
        stats
    }

    /// One row of the buffer per confirmation tracked.
    fn resize_in_memory_counters(&mut self, bucket_count: usize) {
        let rows = usize::try_from(self.max_confirms()).unwrap_or(0);
        self.unconfirmed = vec![vec![0; bucket_count]; rows];
        self.old_unconfirmed = vec![0; bucket_count];
    }

    /// The most confirmations tracked: `scale × periods`.
    #[must_use]
    pub fn max_confirms(&self) -> u32 {
        let periods = u32::try_from(self.confirmed_average.len()).unwrap_or(u32::MAX);
        self.scale.saturating_mul(periods)
    }

    /// The buffer's row of `height`.
    fn row_of(&self, height: u32) -> usize {
        let rows = u32::try_from(self.unconfirmed.len())
            .unwrap_or(u32::MAX)
            .max(1);
        usize::try_from(height % rows).unwrap_or(0)
    }

    /// The row of the new height moves into the old counters.
    pub fn clear_current(&mut self, height: u32) {
        let row = self.row_of(height);
        let Some(current) = self.unconfirmed.get_mut(row) else {
            return;
        };
        for (old, count) in self.old_unconfirmed.iter_mut().zip(current.iter_mut()) {
            *old = old.saturating_add(*count);
            *count = 0;
        }
    }

    /// `Record`: a transaction of `fee_rate` (sat/kvB) confirmed after `blocks_to_confirm` blocks,
    /// 1-based.
    pub fn record(&mut self, blocks_to_confirm: i64, fee_rate: f64, buckets: &FeeRateBuckets) {
        if blocks_to_confirm < 1 {
            return;
        }
        let scale = i64::from(self.scale);
        let periods_to_confirm = (blocks_to_confirm + scale - 1) / scale;
        self.has_averages = true;
        let bucket = buckets.index_of(fee_rate);
        let first_period =
            usize::try_from(periods_to_confirm.saturating_sub(1)).unwrap_or(usize::MAX);
        for row in self.confirmed_average.iter_mut().skip(first_period) {
            if let Some(count) = row.get_mut(bucket) {
                *count += 1.0;
            }
        }
        if let Some(count) = self.transaction_count_average.get_mut(bucket) {
            *count += 1.0;
        }
        if let Some(sum) = self.fee_rate_average.get_mut(bucket) {
            *sum += fee_rate;
        }
    }

    /// Every average decayed once. Zero stays zero: before the first payment recorded, there is nothing to go through, and the
    /// node connects thousands of blocks then.
    pub fn update_moving_averages(&mut self) {
        if !self.has_averages {
            return;
        }
        let decay = self.decay;
        for row in self
            .confirmed_average
            .iter_mut()
            .chain(self.failed_average.iter_mut())
        {
            for value in row.iter_mut() {
                *value *= decay;
            }
        }
        for value in self
            .fee_rate_average
            .iter_mut()
            .chain(self.transaction_count_average.iter_mut())
        {
            *value *= decay;
        }
    }

    /// A transaction of `fee_rate` entered at `height`; its bucket.
    pub fn new_transaction(
        &mut self,
        height: u32,
        fee_rate: f64,
        buckets: &FeeRateBuckets,
    ) -> usize {
        let bucket = buckets.index_of(fee_rate);
        let row = self.row_of(height);
        if let Some(count) = self
            .unconfirmed
            .get_mut(row)
            .and_then(|counts| counts.get_mut(bucket))
        {
            *count = count.saturating_add(1);
        }
        bucket
    }

    /// A transaction that entered at `entry_height` into `bucket` leaves the mempool, the best
    /// height seen being `best_seen_height` (not yet the new block's).
    pub fn remove_transaction(
        &mut self,
        entry_height: u32,
        best_seen_height: u32,
        bucket: usize,
        removal: TrackedRemoval,
    ) {
        let blocks_ago = if best_seen_height == 0 {
            0
        } else {
            i64::from(best_seen_height) - i64::from(entry_height)
        };
        if blocks_ago < 0 {
            return;
        }
        let rows = i64::try_from(self.unconfirmed.len()).unwrap_or(i64::MAX);
        if blocks_ago >= rows {
            if let Some(old) = self.old_unconfirmed.get_mut(bucket)
                && *old > 0
            {
                *old -= 1;
            }
        } else {
            let row = self.row_of(entry_height);
            if let Some(count) = self
                .unconfirmed
                .get_mut(row)
                .and_then(|counts| counts.get_mut(bucket))
                && *count > 0
            {
                *count -= 1;
            }
        }
        self.count_failure(blocks_ago, bucket, removal);
    }

    /// A transaction that left unconfirmed after a whole period fails every period it waited.
    fn count_failure(&mut self, blocks_ago: i64, bucket: usize, removal: TrackedRemoval) {
        let scale = i64::from(self.scale);
        if removal == TrackedRemoval::InBlock || blocks_ago < scale {
            return;
        }
        self.has_averages = true;
        let periods_ago = usize::try_from(blocks_ago / scale).unwrap_or(usize::MAX);
        for row in self.failed_average.iter_mut().take(periods_ago) {
            if let Some(count) = row.get_mut(bucket) {
                *count += 1.0;
            }
        }
    }

    /// The median fee rate of the lowest bucket range whose transactions were confirmed within the
    /// target at the threshold at least, ranges grouped until each holds enough transactions per
    /// block.
    #[must_use]
    pub fn estimate_median(
        &self,
        query: &MedianQuery,
        buckets: &FeeRateBuckets,
    ) -> (f64, EstimationResult) {
        let walk = self.walk_buckets(query, buckets);
        let range_transactions = self.range_transaction_sum(&walk);
        let median = self.median_of(&walk, range_transactions);
        let mut pass = walk.pass;
        if walk.found_answer && range_transactions != 0.0 {
            let (start, end) = buckets.range_bounds(walk.best_near, walk.best_far);
            pass.start = start;
            pass.end = end;
        }
        let result = EstimationResult {
            pass,
            fail: walk.fail,
            decay: self.decay,
            scale: self.scale,
        };
        (median, result)
    }
}

/// Why a tracked transaction left the mempool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrackedRemoval {
    /// Confirmed by a block.
    InBlock,
    /// Gone otherwise (evicted, replaced, expired, flushed at shutdown).
    Unconfirmed,
}

/// What the walk from the highest bucket down found, and where it stands.
struct BucketWalk {
    found_answer: bool,
    best_near: usize,
    best_far: usize,
    pass: EstimatorBucket,
    fail: EstimatorBucket,
    near: usize,
    far: usize,
    is_new_range: bool,
    is_passing: bool,
    counters: RangeCounters,
}

impl ConfirmStats {
    /// The walk over the buckets, highest fee rate first.
    fn walk_buckets(&self, query: &MedianQuery, buckets: &FeeRateBuckets) -> BucketWalk {
        let period_row = self.period_row(query.target);
        let highest = self.transaction_count_average.len().saturating_sub(1);
        let mut walk = BucketWalk {
            found_answer: false,
            best_near: highest,
            best_far: highest,
            pass: EstimatorBucket::UNSET,
            fail: EstimatorBucket::UNSET,
            near: highest,
            far: highest,
            is_new_range: true,
            is_passing: true,
            counters: RangeCounters::default(),
        };
        for bucket in (0..=highest).rev() {
            if walk.is_new_range {
                walk.near = bucket;
                walk.is_new_range = false;
            }
            walk.far = bucket;
            self.add_bucket(&mut walk.counters, period_row, bucket, query);
            if walk.counters.partial < query.sufficient_transactions / (1.0 - self.decay) {
                continue;
            }
            walk.counters.partial = 0.0;
            test_range(&mut walk, query.success_threshold, buckets);
        }
        if walk.is_passing && !walk.is_new_range {
            let (start, end) = buckets.range_bounds(walk.near, walk.far);
            walk.fail = walk.counters.as_bucket(start, end);
        }
        walk
    }

    /// The row and the failures for `target`.
    fn period_row(&self, target: u32) -> usize {
        let scale = self.scale.max(1);
        let period_target = target.div_ceil(scale);
        usize::try_from(period_target.saturating_sub(1)).unwrap_or(usize::MAX)
    }

    /// One bucket added to the range: its confirmations, counts, failures, and the transactions
    /// still in the mempool for the target or more.
    fn add_bucket(
        &self,
        counters: &mut RangeCounters,
        period_row: usize,
        bucket: usize,
        query: &MedianQuery,
    ) {
        let value_at = |rows: &[Vec<f64>]| {
            rows.get(period_row)
                .and_then(|row| row.get(bucket))
                .copied()
                .unwrap_or(0.0)
        };
        let count = self
            .transaction_count_average
            .get(bucket)
            .copied()
            .unwrap_or(0.0);
        counters.confirmed_within += value_at(&self.confirmed_average);
        counters.partial += count;
        counters.total += count;
        counters.failed += value_at(&self.failed_average);
        counters.extra = counters
            .extra
            .wrapping_add(self.waiting_since(bucket, query));
    }

    /// The transactions of `bucket` in the mempool for the target or more, the oldest counted
    /// apart.
    fn waiting_since(&self, bucket: usize, query: &MedianQuery) -> i32 {
        let rows = u32::try_from(self.unconfirmed.len())
            .unwrap_or(u32::MAX)
            .max(1);
        let mut waiting: i32 = 0;
        for confirmations in query.target..self.max_confirms() {
            // The node subtracts unsigned 32-bit heights: a low height wraps, then takes the
            // remainder.
            let row = query.best_seen_height.wrapping_sub(confirmations) % rows;
            let in_row = self
                .unconfirmed
                .get(usize::try_from(row).unwrap_or(0))
                .and_then(|counts| counts.get(bucket))
                .copied()
                .unwrap_or(0);
            waiting = waiting.wrapping_add(in_row);
        }
        let old = self.old_unconfirmed.get(bucket).copied().unwrap_or(0);
        waiting.wrapping_add(old)
    }

    /// The transactions of the best range, by their moving averages.
    fn range_transaction_sum(&self, walk: &BucketWalk) -> f64 {
        let low = walk.best_near.min(walk.best_far);
        let high = walk.best_near.max(walk.best_far);
        let mut transaction_sum = 0.0_f64;
        for bucket in low..=high {
            transaction_sum += self
                .transaction_count_average
                .get(bucket)
                .copied()
                .unwrap_or(0.0);
        }
        transaction_sum
    }

    /// The median of the best range: the average fee rate of the bucket holding its middle
    /// transaction.
    fn median_of(&self, walk: &BucketWalk, range_transactions: f64) -> f64 {
        if !walk.found_answer || range_transactions == 0.0 {
            return -1.0;
        }
        let low = walk.best_near.min(walk.best_far);
        let high = walk.best_near.max(walk.best_far);
        let mut remaining = range_transactions / 2.0;
        for bucket in low..=high {
            let count = self
                .transaction_count_average
                .get(bucket)
                .copied()
                .unwrap_or(0.0);
            if count < remaining {
                remaining -= count;
                continue;
            }
            let sum = self.fee_rate_average.get(bucket).copied().unwrap_or(0.0);
            return sum / count;
        }
        -1.0
    }
}

/// A range with enough transactions tested against the threshold: a failure keeps summing into the
/// next buckets, a success starts a new range.
fn test_range(walk: &mut BucketWalk, success_threshold: f64, buckets: &FeeRateBuckets) {
    let counters = walk.counters;
    let denominator = counters.total + counters.failed + f64::from(counters.extra);
    let success = counters.confirmed_within / denominator;
    if success < success_threshold {
        if walk.is_passing {
            let (start, end) = buckets.range_bounds(walk.near, walk.far);
            walk.fail = counters.as_bucket(start, end);
            walk.is_passing = false;
        }
        return;
    }
    walk.fail = EstimatorBucket::UNSET;
    walk.found_answer = true;
    walk.is_passing = true;
    walk.pass = EstimatorBucket {
        start: walk.pass.start,
        end: walk.pass.end,
        ..counters.as_bucket(0.0, 0.0)
    };
    walk.counters = RangeCounters::default();
    walk.best_near = walk.near;
    walk.best_far = walk.far;
    walk.is_new_range = true;
}

#[cfg(test)]
mod tests {
    use super::*;

    const DECAY: f64 = 0.962;
    const SCALE: u32 = 2;
    const PERIOD_COUNT: usize = 24;
    const FEE_RATE: f64 = 5_000.0;

    fn buckets() -> FeeRateBuckets {
        FeeRateBuckets::standard()
    }

    fn empty() -> ConfirmStats {
        ConfirmStats::new(buckets().len(), PERIOD_COUNT, DECAY, SCALE)
    }

    fn averages_of(stats: &ConfirmStats) -> StoredAverages {
        StoredAverages {
            decay: stats.decay,
            scale: stats.scale,
            fee_rate_average: stats.fee_rate_average.clone(),
            transaction_count_average: stats.transaction_count_average.clone(),
            confirmed_average: stats.confirmed_average.clone(),
            failed_average: stats.failed_average.clone(),
        }
    }

    #[test]
    fn passing_an_average_recorded_decays_at_each_block() {
        let mut stats = empty();
        stats.record(1, FEE_RATE, &buckets());
        let before: f64 = stats.fee_rate_average.iter().sum();

        stats.update_moving_averages();
        stats.update_moving_averages();

        let after: f64 = stats.fee_rate_average.iter().sum();
        assert!((after - before * DECAY * DECAY).abs() < 1e-9);
    }

    /// What was never confirmed counts too: a payment that waited, then left.
    #[test]
    fn breaking_a_failure_alone_is_an_average_that_decays() {
        let mut stats = empty();
        stats.remove_transaction(10, 40, 3, TrackedRemoval::Unconfirmed);
        let failed = stats.failed_average[0][3];
        assert!(failed > 0.0);

        stats.update_moving_averages();

        assert!((stats.failed_average[0][3] - failed * DECAY).abs() < 1e-12);
    }

    /// Nothing recorded, nothing to go through: the averages are what they would be all the same.
    #[test]
    fn neutral_averages_of_zero_are_the_same_whether_gone_through_or_not() {
        let mut passed_over = empty();
        let mut gone_through = empty();
        gone_through.has_averages = true;
        for _ in 0..5 {
            passed_over.update_moving_averages();
            gone_through.update_moving_averages();
        }
        assert_eq!(averages_of(&passed_over), averages_of(&gone_through));

        for stats in [&mut passed_over, &mut gone_through] {
            stats.record(3, FEE_RATE, &buckets());
            stats.update_moving_averages();
        }

        assert_eq!(passed_over, gone_through);
    }

    #[test]
    fn inverse_averages_read_back_decay_as_those_they_were_written_from() {
        let mut written = empty();
        written.record(3, FEE_RATE, &buckets());
        let mut read = ConfirmStats::from_averages(averages_of(&written));

        written.update_moving_averages();
        read.update_moving_averages();

        assert_eq!(read, written);
    }

    #[test]
    fn derived_a_file_of_zeros_is_read_as_a_horizon_without_averages() {
        assert_eq!(ConfirmStats::from_averages(averages_of(&empty())), empty());
    }
}
