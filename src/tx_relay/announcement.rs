//! When and at what pace the node announces transactions, and the fee filter it sends.

use std::collections::BTreeSet;
use std::time::Duration;

use bitcoin2050_block_template::identifier_tables::IdentifierSet;
use bitcoin2050_primitives::Wtxid;

use super::random::RelayRandom;
use crate::clock::Instant;

/// Transactions announced per second to the peers that dialled us: `-txsendrate`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransactionSendRate(u32);

impl TransactionSendRate {
    #[must_use]
    pub const fn per_second(per_second: u32) -> TransactionSendRate {
        TransactionSendRate(per_second)
    }

    #[must_use]
    pub const fn value(self) -> u32 {
        self.0
    }
}

impl Default for TransactionSendRate {
    fn default() -> TransactionSendRate {
        TransactionSendRate(14)
    }
}

/// The mean time between two announcements to the peers that dialled us.
pub const INBOUND_INVENTORY_BROADCAST_INTERVAL: Duration = Duration::from_secs(5);
/// The mean time between two announcements to a peer we dialled.
pub const OUTBOUND_INVENTORY_BROADCAST_INTERVAL: Duration = Duration::from_secs(2);
/// How often the transactions still to announce are looked at again.
pub const INVENTORY_BUCKET_CHECK_DELAY: Duration = Duration::from_millis(100);
/// `INVENTORY_BUCKET_BACKLOG_CAPACITY`: the backlog's capacity kept once emptied.
const INVENTORY_BUCKET_BACKLOG_CAPACITY: usize = 300;
/// 12 MB at start, 50 MB at most, 20 kB a second.
const SIZE_BUCKET_INITIAL_BYTES: f64 = 12_000_000.0;
const SIZE_BUCKET_CAP_BYTES: f64 = 50_000_000.0;
const SIZE_BUCKET_REFILL_BYTES_PER_SECOND: f64 = 20_000.0;
/// The count bucket holds 30 seconds' worth.
const COUNT_BUCKET_SECONDS: f64 = 30.0;
/// The floor of the size bucket in `decrement` (`-50e3`).
const SIZE_BUCKET_FLOOR_BYTES: f64 = -50_000.0;
/// The mean time between two fee filters sent to a peer.
pub const AVERAGE_FEE_FILTER_BROADCAST_INTERVAL: Duration = Duration::from_secs(600);
/// The longest wait once the fee asked has changed a lot.
pub const MAX_FEE_FILTER_CHANGE_DELAY: Duration = Duration::from_secs(300);
const MAX_FILTER_FEE_RATE: f64 = 1e7;
const FEE_FILTER_SPACING: f64 = 1.1;
/// The rounder keeps the bucket below the rate two times out of three (`rand32() % 3`).
const ROUND_DOWN_ODDS: u64 = 3;

/// A rate limiter: tokens added at `rate` a second up to `cap`, removed by
/// [`TokenBucket::decrement`]. The first refill only sets the clock.
#[derive(Debug, Clone)]
pub struct TokenBucket {
    rate_per_second: f64,
    cap: f64,
    value: f64,
    last_updated: Option<Instant>,
}

impl TokenBucket {
    /// A bucket of `value` tokens, at most `cap`, refilled at `rate_per_second`.
    #[must_use]
    pub fn new(rate_per_second: f64, value: f64, cap: f64) -> TokenBucket {
        TokenBucket {
            rate_per_second,
            cap,
            value: value.min(cap),
            last_updated: None,
        }
    }

    /// `increment`: the tokens earned since the last call.
    pub fn increment(&mut self, now: Instant) {
        if let Some(last) = self.last_updated
            && now > last
            && self.value < self.cap
        {
            let earned = self.rate_per_second * now.duration_since(last).as_secs_f64();
            self.value = self.cap.min(self.value + earned);
        }
        if self.last_updated.is_none_or(|last| now > last) {
            self.last_updated = Some(now);
        }
    }

    /// `decrement`: takes `amount`; whether the balance stays above `floor`.
    pub fn decrement(&mut self, amount: f64, floor: f64) -> bool {
        self.value -= amount;
        self.value > floor
    }

    /// The balance.
    #[must_use]
    pub fn value(&self) -> f64 {
        self.value
    }
}

/// What a bucket holds now.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct InventoryBucketInfo {
    /// Transactions waiting to be announced (`backlog`).
    pub backlog_count: usize,
    /// Tokens left per transaction (`count_tok`).
    pub count_tokens: f64,
    /// Tokens left per byte (`size_tok`).
    pub size_tokens: f64,
}

/// What `getnetworkinfo` shows of the announcement pacing: the rate and both buckets.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RelayPacing {
    /// Transactions announced per second (`tx_send_rate`).
    pub transaction_send_rate: TransactionSendRate,
    /// The inbound peers' bucket.
    pub inbound: InventoryBucketInfo,
    /// The outbound peers' bucket: the ratio of the two intervals.
    pub outbound: InventoryBucketInfo,
}

impl RelayPacing {
    /// The pacing of a relay that has announced nothing yet: buckets as they start, as during the
    /// initial sync, when the relay does not run.
    #[must_use]
    pub fn at_start(transaction_send_rate: TransactionSendRate) -> RelayPacing {
        RelayPacing {
            transaction_send_rate,
            inbound: InventoryBucket::inbound(transaction_send_rate).info(),
            outbound: InventoryBucket::outbound(transaction_send_rate).info(),
        }
    }
}

/// The announcements waiting, and the two buckets that pace them.
#[derive(Debug, Clone)]
pub struct InventoryBucket {
    count_floor: f64,
    backlog: IdentifierSet<Wtxid>,
    size_bucket: TokenBucket,
    count_bucket: TokenBucket,
}

impl InventoryBucket {
    /// A bucket announcing `rate` transactions a second, sped up by `multiplier`.
    #[must_use]
    pub fn new(rate: f64, multiplier: f64) -> InventoryBucket {
        let interval_seconds = INBOUND_INVENTORY_BROADCAST_INTERVAL.as_secs_f64();
        let count_capacity = rate * COUNT_BUCKET_SECONDS;
        InventoryBucket {
            count_floor: -rate * interval_seconds,
            backlog: IdentifierSet::default(),
            size_bucket: TokenBucket::new(
                SIZE_BUCKET_REFILL_BYTES_PER_SECOND * multiplier,
                SIZE_BUCKET_INITIAL_BYTES,
                SIZE_BUCKET_CAP_BYTES,
            ),
            count_bucket: TokenBucket::new(rate * multiplier, count_capacity, count_capacity),
        }
    }

    /// The inbound peers' bucket (multiplier one).
    #[must_use]
    pub fn inbound(rate: TransactionSendRate) -> InventoryBucket {
        InventoryBucket::new(rate.value().into(), 1.0)
    }

    /// The outbound peers' bucket: the ratio of the two intervals.
    #[must_use]
    pub fn outbound(rate: TransactionSendRate) -> InventoryBucket {
        let multiplier = INBOUND_INVENTORY_BROADCAST_INTERVAL.as_secs_f64()
            / OUTBOUND_INVENTORY_BROADCAST_INTERVAL.as_secs_f64();
        InventoryBucket::new(rate.value().into(), multiplier)
    }

    /// What `getnetworkinfo` shows of it.
    #[must_use]
    pub fn info(&self) -> InventoryBucketInfo {
        InventoryBucketInfo {
            backlog_count: self.backlog.len(),
            count_tokens: self.count_bucket.value(),
            size_tokens: self.size_bucket.value(),
        }
    }

    /// Adds a transaction to announce.
    pub fn push(&mut self, wtxid: Wtxid) {
        self.backlog.insert(wtxid);
    }

    /// `increment` of both buckets.
    pub fn refill(&mut self, now: Instant) {
        self.size_bucket.increment(now);
        self.count_bucket.increment(now);
    }

    /// `avail`: something waits and both buckets have tokens.
    #[must_use]
    pub fn is_available(&self) -> bool {
        !self.backlog.is_empty()
            && self.size_bucket.value() > 0.0
            && self.count_bucket.value() > 0.0
    }

    /// How many to sort this time: the count bucket's balance above its floor.
    #[must_use]
    pub fn count_to_take(&self) -> usize {
        let available = (self.count_bucket.value() - self.count_floor).max(0.0);
        #[expect(
            clippy::cast_possible_truncation,
            reason = "bounded by the bucket's capacity"
        )]
        #[expect(clippy::cast_sign_loss, reason = "clamped at zero above")]
        let count = available as usize;
        count
    }

    /// The backlog, for the caller to take the best of it.
    pub fn backlog_mut(&mut self) -> &mut IdentifierSet<Wtxid> {
        &mut self.backlog
    }

    /// Of `best`, taken out of the backlog and sorted best first, each with its size: those that go while tokens last, the others
    /// back to the backlog.
    pub fn take_while_tokens_last(&mut self, best: Vec<(Wtxid, u64)>) -> Vec<Wtxid> {
        let mut taken = Vec::new();
        let mut has_tokens = true;
        for (wtxid, size_bytes) in best {
            if !has_tokens {
                self.backlog.insert(wtxid);
                continue;
            }
            taken.push(wtxid);
            #[expect(
                clippy::cast_precision_loss,
                reason = "a transaction's size fits a double"
            )]
            let size = size_bytes as f64;
            let has_size_tokens = self.size_bucket.decrement(size, SIZE_BUCKET_FLOOR_BYTES);
            let has_count_tokens = self.count_bucket.decrement(1.0, self.count_floor);
            has_tokens = has_size_tokens && has_count_tokens;
        }
        if self.backlog.is_empty() {
            self.backlog.shrink_to(INVENTORY_BUCKET_BACKLOG_CAPACITY);
        }
        taken
    }

    /// Empties the backlog, when no peer of this side is connected.
    pub fn clear_backlog(&mut self) {
        self.backlog.clear();
    }

    /// How many transactions wait.
    #[must_use]
    pub fn backlog_len(&self) -> usize {
        self.backlog.len()
    }
}

/// `FeeFilterRounder`: rates quantized on a geometric ladder, rounded down two times out of three,
/// to hide the exact minimum.
#[derive(Debug, Clone)]
pub struct FeeFilterRounder {
    /// The ladder's rungs, in satoshis per 1,000 virtual bytes, as whole numbers.
    rungs: BTreeSet<RungKey>,
}

/// A rung of the ladder: the double's bits, which order as the doubles do for the non-negative
/// values of the ladder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct RungKey(u64);

impl RungKey {
    fn of_rate(rate: f64) -> RungKey {
        RungKey(rate.to_bits())
    }

    fn rate(self) -> f64 {
        f64::from_bits(self.0)
    }
}

impl FeeFilterRounder {
    /// The ladder for the minimum incremental rate `min_incremental_sats_per_kilo_vbyte`: zero,
    /// then from half that rate up by 10 % steps to 10^7.
    #[must_use]
    pub fn new(min_incremental_sats_per_kilo_vbyte: i64) -> FeeFilterRounder {
        let mut rungs = BTreeSet::new();
        rungs.insert(RungKey::of_rate(0.0));
        let minimum = (min_incremental_sats_per_kilo_vbyte / 2).max(1);
        #[expect(clippy::cast_precision_loss, reason = "a small fee rate fits a double")]
        let mut boundary = minimum as f64;
        while boundary <= MAX_FILTER_FEE_RATE {
            rungs.insert(RungKey::of_rate(boundary));
            boundary *= FEE_FILTER_SPACING;
        }
        FeeFilterRounder { rungs }
    }

    /// `round`: the first rung at or above `rate`, or the one below it two times out of three, or
    /// always below past the top. A rate below zero is zero.
    pub fn round(&self, rate_sats_per_kilo_vbyte: i64, random: &mut RelayRandom) -> i64 {
        #[expect(clippy::cast_precision_loss, reason = "a comparison between doubles")]
        let rate = rate_sats_per_kilo_vbyte.max(0) as f64;
        let at_or_above = self.rungs.range(RungKey::of_rate(rate)..).next().copied();
        let below = self
            .rungs
            .range(..RungKey::of_rate(rate))
            .next_back()
            .copied();
        let chosen = match (at_or_above, below) {
            (None, Some(below)) => below,
            (Some(_), Some(below)) if random.below(ROUND_DOWN_ODDS) != 0 => below,
            (Some(above), _) => above,
            (None, None) => RungKey::of_rate(0.0),
        };
        #[expect(clippy::cast_possible_truncation, reason = "an amount from a double")]
        let rounded = chosen.rate() as i64;
        rounded
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use bitcoin2050_primitives::{Hash256, Wtxid};

    use super::{FeeFilterRounder, InventoryBucket, TokenBucket};
    use crate::clock::Instant;
    use crate::tx_relay::random::RelayRandom;

    fn wtxid(byte: u8) -> Wtxid {
        Wtxid::from_hash(Hash256::from_bytes([byte; 32]))
    }

    #[test]
    fn passing_a_bucket_refills_at_its_rate_up_to_its_cap() {
        let start = Instant::now();
        let mut bucket = TokenBucket::new(2.0, 0.0, 5.0);
        bucket.increment(start);
        bucket.increment(start + Duration::from_secs(1));
        assert!((bucket.value() - 2.0).abs() < 1e-9);
        bucket.increment(start + Duration::from_secs(10));

        assert!((bucket.value() - 5.0).abs() < 1e-9);
    }

    #[test]
    fn breaking_an_empty_count_bucket_stops_the_announcements() {
        let mut bucket = InventoryBucket::new(1.0, 1.0);
        let best: Vec<(Wtxid, u64)> = (0..40).map(|byte| (wtxid(byte), 100)).collect();
        let taken = bucket.take_while_tokens_last(best);

        assert!(taken.len() < 40);
        assert_eq!(taken.len() + bucket.backlog_len(), 40);
    }

    #[test]
    fn neutral_the_first_refill_only_sets_the_clock() {
        let mut bucket = TokenBucket::new(2.0, 1.0, 5.0);
        bucket.increment(Instant::now());

        assert!((bucket.value() - 1.0).abs() < 1e-9);
    }

    #[test]
    fn inverse_the_rounder_never_rounds_above_the_next_rung() {
        let rounder = FeeFilterRounder::new(100);
        let mut random = RelayRandom::seeded(5);
        for _ in 0..100 {
            let quantized_rate = rounder.round(1_000, &mut random);
            assert!((900..=1_100).contains(&quantized_rate), "{quantized_rate}");
        }
    }

    /// The two rungs around 1,000, nothing below zero, and the highest rung: those that nodes round to.
    #[test]
    fn passing_a_rate_is_rounded_to_the_known_rungs() {
        let rounder = FeeFilterRounder::new(1_000);
        let mut random = RelayRandom::seeded(1);
        let mut drawn = std::collections::BTreeSet::new();
        for _ in 0..100 {
            drawn.insert(rounder.round(1_000, &mut random));
        }
        assert_eq!(Vec::from_iter(drawn), [974, 1_071]);
        assert_eq!(rounder.round(0, &mut random), 0);
        assert_eq!(rounder.round(-1, &mut random), 0);
        let highest = bitcoin2050_primitives::constants::MAX_MONEY_SATS;
        assert_eq!(rounder.round(highest, &mut random), 9_170_997);
    }

    #[test]
    fn derived_the_top_of_the_ladder_is_below_ten_million() {
        let rounder = FeeFilterRounder::new(100);
        let mut random = RelayRandom::seeded(5);

        assert!(rounder.round(i64::MAX / 1_000, &mut random) <= 10_000_000);
        assert_eq!(rounder.round(0, &mut random), 0);
    }
}
