//! The fee-rate buckets of the block policy estimator: their upper bounds, in satoshis per 1,000
//! virtual bytes, from 100 up by 5 % to 10,000,000, then one bucket for the rest.

/// The lowest bucket's upper bound.
const MIN_BUCKET_FEE_RATE: f64 = 100.0;
/// The highest finite bound.
const MAX_BUCKET_FEE_RATE: f64 = 1e7;
/// The ratio between two bounds (`FEE_SPACING`).
const FEE_SPACING: f64 = 1.05;
/// The bound of the last bucket.
pub const INFINITE_FEE_RATE: f64 = 1e99;

/// The buckets: the bounds in their order, and the lookup by bound.
#[derive(Debug, Clone, PartialEq)]
pub struct FeeRateBuckets {
    /// The upper bound of each bucket, inclusive, in the order of the statistics.
    bounds: Vec<f64>,
    /// Each distinct bound with the position it maps to, ordered by bound: a bound given twice maps
    /// to its last position.
    lookup: Vec<(f64, usize)>,
}

impl FeeRateBuckets {
    /// The default buckets.
    #[must_use]
    pub fn standard() -> FeeRateBuckets {
        let mut bounds = Vec::new();
        let mut bound = MIN_BUCKET_FEE_RATE;
        while bound <= MAX_BUCKET_FEE_RATE {
            bounds.push(bound);
            bound *= FEE_SPACING;
        }
        bounds.push(INFINITE_FEE_RATE);
        FeeRateBuckets::from_bounds(bounds)
    }

    /// Buckets of `bounds`, as read from a file.
    #[must_use]
    pub fn from_bounds(bounds: Vec<f64>) -> FeeRateBuckets {
        let mut lookup: Vec<(f64, usize)> = Vec::with_capacity(bounds.len());
        for (position, bound) in bounds.iter().copied().enumerate() {
            match lookup
                .iter_mut()
                .find(|(known, _)| known.total_cmp(&bound).is_eq())
            {
                Some(entry) => entry.1 = position,
                None => lookup.push((bound, position)),
            }
        }
        lookup.sort_by(|left, right| left.0.total_cmp(&right.0));
        FeeRateBuckets { bounds, lookup }
    }

    /// The bounds, in the statistics' order.
    #[must_use]
    pub fn bounds(&self) -> &[f64] {
        &self.bounds
    }

    /// How many buckets.
    #[must_use]
    pub fn len(&self) -> usize {
        self.bounds.len()
    }

    /// Whether there is none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bounds.is_empty()
    }

    /// The bucket of `fee_rate`: the first bound, by value, at least `fee_rate`.
    #[must_use]
    pub fn index_of(&self, fee_rate: f64) -> usize {
        let first_at_least = self
            .lookup
            .partition_point(|(bound, _)| bound.total_cmp(&fee_rate).is_lt());
        match self.lookup.get(first_at_least) {
            Some((_, position)) => *position,
            None => self.bounds.len().saturating_sub(1),
        }
    }

    /// The range of the buckets between `near` and `far`: the bound below the lower one (0 for the
    /// first bucket), and the bound of the upper one.
    #[must_use]
    pub fn range_bounds(&self, near: usize, far: usize) -> (f64, f64) {
        let low = near.min(far);
        let high = near.max(far);
        let start = match low.checked_sub(1) {
            Some(below) => self.bounds.get(below).copied().unwrap_or(0.0),
            None => 0.0,
        };
        let end = self.bounds.get(high).copied().unwrap_or(0.0);
        (start, end)
    }
}
