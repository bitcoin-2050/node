//! The long run of blocks, the health of a mempool and the estimates that nodes check their estimators with.
//! Where these values come from is in the `NOTICE` file at the root.

use bitcoin2050_primitives::{BlockHash, Hash256, Txid};

use super::block_policy::{BlockPolicyEstimator, EstimateMode, Horizon};
use super::mempool_policy::{
    MempoolEstimateRequest, MempoolHealth, MempoolPolicyEstimator, MinedBlockStats,
    max_weight_percentiles,
};
use super::tests_support::tracked_transaction;
use super::{FeeRate, NewTransactionInfo, RemovedTransactionInfo};

/// The fee of the cheapest payments; the others pay two to ten times as much.
const BASE_FEE_SATS: i64 = 2_000;
const FEE_LEVEL_COUNT: usize = 10;
const PAYMENTS_OF_EACH_FEE: usize = 4;
/// A payment of one input, whose script is 128 bytes, and one empty output.
const PAYMENT_VBYTES: i64 = 188;
/// What a payment of the base fee pays: 2,000 satoshis for 188 virtual bytes.
const BASE_RATE_SATS_PER_KVB: i64 = 10_638;
/// How far from the expected rate an estimate may be.
const TOLERANCE_SATS_PER_KVB: i64 = 100;
const SUCCESS_THRESHOLD: f64 = 0.95;

/// An estimator that sees ten fees at each block, and what still waits of each.
struct Market {
    estimator: BlockPolicyEstimator,
    waiting: [Vec<NewTransactionInfo>; FEE_LEVEL_COUNT],
    height: u32,
    payment_count: u32,
}

impl Market {
    fn new() -> Market {
        Market {
            estimator: BlockPolicyEstimator::new(),
            waiting: Default::default(),
            height: 0,
            payment_count: 0,
        }
    }

    /// Four payments of each fee enter the mempool.
    fn enter(&mut self) {
        for (level, waiting) in self.waiting.iter_mut().enumerate() {
            let fee_sats = BASE_FEE_SATS * i64::try_from(level + 1).unwrap();
            for _ in 0..PAYMENTS_OF_EACH_FEE {
                self.payment_count += 1;
                let mut txid = [0; 32];
                txid[..4].copy_from_slice(&self.payment_count.to_le_bytes());
                let mut payment = tracked_transaction(0, fee_sats, self.height);
                payment.txid = Txid::from_hash(Hash256::from_bytes(txid));
                payment.vsize_vbytes = PAYMENT_VBYTES;
                self.estimator.process_transaction(&payment);
                waiting.push(payment);
            }
        }
    }

    /// The next block takes everything that waits at the `level_count` highest fees.
    fn mine_highest(&mut self, level_count: usize) {
        let first_level = FEE_LEVEL_COUNT - level_count;
        let mut removed = Vec::new();
        for waiting in &mut self.waiting[first_level..] {
            for payment in waiting.drain(..) {
                removed.push(RemovedTransactionInfo {
                    txid: payment.txid,
                    fee_sats: payment.fee_sats,
                    vsize_vbytes: payment.vsize_vbytes,
                    entry_height: payment.entry_height,
                    weight_units: 800,
                });
            }
        }
        self.height += 1;
        self.estimator.process_block(self.height, &removed);
    }

    fn rate(&self, target: u32) -> i64 {
        let (rate, _) = self
            .estimator
            .estimate_raw_fee(target, SUCCESS_THRESHOLD, Horizon::Medium);
        rate
    }

    fn rates(&self) -> Vec<(u32, i64)> {
        (2..10).map(|target| (target, self.rate(target))).collect()
    }
}

fn is_near(rate: i64, expected: i64) -> bool {
    (rate - expected).abs() < TOLERANCE_SATS_PER_KVB
}

/// The first two hundred blocks: the highest fee is in all of them, the next in nine of ten, and the lowest in one of ten.
fn market_after_two_hundred_blocks() -> Market {
    let mut market = Market::new();
    while market.height < 200 {
        market.enter();
        let level_count = usize::try_from(market.height % 10).unwrap() + 1;
        market.mine_highest(level_count);
        if market.height == 3 {
            // Three buckets together have enough payments: 97 of 100 were in the next two blocks.
            let rate = market.rate(2);
            assert!(is_near(rate, 9 * BASE_RATE_SATS_PER_KVB), "{rate}");
        }
    }
    market
}

#[test]
fn passing_the_estimates_follow_how_often_each_fee_is_mined() {
    let market = market_after_two_hundred_blocks();

    let rates = market.rates();
    for pair in rates.windows(2) {
        assert!(pair[1].1 <= pair[0].1, "{rates:?}");
    }
    for (target, rate) in &rates {
        if target % 2 == 0 {
            let expected = i64::from(11 - target) * BASE_RATE_SATS_PER_KVB;
            assert!(is_near(*rate, expected), "{target}: {rate}");
        }
    }
}

#[test]
fn neutral_fifty_empty_blocks_leave_the_estimates_as_they_were() {
    let mut market = market_after_two_hundred_blocks();
    let before = market.rates();

    while market.height < 250 {
        market.mine_highest(0);
    }

    for ((target, rate), (_, rate_before)) in market.rates().iter().zip(&before) {
        assert!(is_near(*rate, *rate_before), "{target}: {rate}");
    }
}

/// Payments that wait never bring an estimate down, nor does the block that takes them all; four hundred blocks that take everything do.
#[test]
fn inverse_the_estimates_come_down_once_every_block_takes_every_payment() {
    let mut market = market_after_two_hundred_blocks();
    let before = market.rates();
    while market.height < 250 {
        market.mine_highest(0);
    }

    while market.height < 265 {
        market.enter();
        market.mine_highest(0);
    }
    let while_waiting = market.rates();
    market.mine_highest(FEE_LEVEL_COUNT);
    for rates in [while_waiting, market.rates()] {
        for ((target, rate), (_, rate_before)) in rates.iter().zip(&before) {
            let is_kept = *rate == 0 || *rate > rate_before - TOLERANCE_SATS_PER_KVB;
            assert!(is_kept, "{target}: {rate} after {rate_before}");
        }
    }

    while market.height < 665 {
        market.enter();
        market.mine_highest(FEE_LEVEL_COUNT);
    }
    // At nine blocks, the first estimate was the lowest fee already.
    for ((target, rate), (_, rate_before)) in market.rates().iter().zip(&before).take(7) {
        let is_lower = *rate < rate_before - TOLERANCE_SATS_PER_KVB;
        assert!(is_lower, "{target}: {rate} after {rate_before}");
    }
}

const BLOCK_WEIGHT_UNITS: u64 = 4_000_000;
/// Half a block.
const HALF_BLOCK_UNITS: u64 = BLOCK_WEIGHT_UNITS / 2;
const PAYMENT_WEIGHT_UNITS: u64 = 800;
const RANDOM_PAYMENT_VBYTES: i64 = 200;
const NOW_SECONDS: i64 = 1_000_000;
/// One second more than an estimate is kept.
const PAST_THE_CACHE_SECONDS: i64 = 8;

fn block_hash_of(height: u64) -> BlockHash {
    let mut bytes = [0; 32];
    bytes[..8].copy_from_slice(&height.to_le_bytes());
    BlockHash::from_hash(Hash256::from_bytes(bytes))
}

/// The blocks an estimator sees, each on the one before.
struct Window {
    estimator: MempoolPolicyEstimator,
    height: u64,
}

impl Window {
    fn new() -> Window {
        Window {
            estimator: MempoolPolicyEstimator::default(),
            height: 100,
        }
    }

    /// The next block, of which the mempool had `removed_weight_units`: what the estimator says of the mempool then.
    fn after(&mut self, removed_weight_units: u64, block_weight_units: u64) -> MempoolHealth {
        let stats = MinedBlockStats {
            height: self.height,
            removed_weight_units,
            block_weight_units,
        };
        self.estimator
            .block_connected(stats, block_hash_of(self.height));
        self.height += 1;
        self.estimator.health()
    }

    fn after_a_full_match(&mut self) -> MempoolHealth {
        self.after(HALF_BLOCK_UNITS, HALF_BLOCK_UNITS)
    }

    fn after_half_a_match(&mut self) -> MempoolHealth {
        self.after(HALF_BLOCK_UNITS / 2, HALF_BLOCK_UNITS)
    }
}

/// An estimator that has seen six blocks made of its mempool.
fn healthy_window() -> Window {
    let mut window = Window::new();
    for _ in 1..6 {
        assert_eq!(window.after_a_full_match(), MempoolHealth::InsufficientData);
    }
    assert_eq!(window.after_a_full_match(), MempoolHealth::Healthy);
    window
}

/// Six blocks that weigh less than one together say nothing against the mempool.
#[test]
fn neutral_blocks_nearly_empty_do_not_make_a_mempool_unhealthy() {
    let mut window = Window::new();
    for _ in 1..6 {
        assert_eq!(window.after(0, 0), MempoolHealth::InsufficientData);
    }
    assert_eq!(window.after(500, 1_000), MempoolHealth::Healthy);
}

#[test]
fn breaking_a_mempool_that_misses_a_quarter_of_the_blocks_is_unhealthy_until_it_has_them_again() {
    let mut window = healthy_window();
    assert_eq!(window.after_half_a_match(), MempoolHealth::Healthy);
    assert_eq!(window.after(0, 0), MempoolHealth::Healthy);
    assert_eq!(window.after_half_a_match(), MempoolHealth::Healthy);
    assert_eq!(window.after_half_a_match(), MempoolHealth::LowCoverage);

    assert_eq!(window.after_a_full_match(), MempoolHealth::LowCoverage);
    assert_eq!(window.after_a_full_match(), MempoolHealth::LowCoverage);
    assert_eq!(window.after_a_full_match(), MempoolHealth::Healthy);
}

/// Another last block takes the place of the one before; two blocks taken back leave five; and blocks not seen empty the window.
#[test]
fn inverse_blocks_taken_back_or_not_seen_leave_the_window() {
    let mut window = healthy_window();
    window.height -= 1;
    assert_eq!(window.after_a_full_match(), MempoolHealth::Healthy);

    window.height -= 2;
    assert_eq!(window.after_a_full_match(), MempoolHealth::InsufficientData);
    assert_eq!(window.after_a_full_match(), MempoolHealth::Healthy);

    window.height += 3;
    for _ in 1..6 {
        assert_eq!(window.after_a_full_match(), MempoolHealth::InsufficientData);
    }
    assert_eq!(window.after_a_full_match(), MempoolHealth::Healthy);
}

/// Half of a block is filled at one hundred satoshis for each virtual byte, three quarters at fifty.
#[test]
fn derived_the_percentiles_are_those_of_half_a_block_and_of_three_quarters() {
    let tenth_vbytes = i64::try_from(BLOCK_WEIGHT_UNITS / 4 / 10).unwrap();
    let rate_of = |sats_per_vbyte: i64| {
        FeeRate::from_fee_and_size(sats_per_vbyte * tenth_vbytes, tenth_vbytes)
    };
    let mut chunks = Vec::new();
    assert_eq!(max_weight_percentiles(&chunks).median, None);
    assert_eq!(max_weight_percentiles(&chunks).third_quartile, None);
    for (sats_per_vbyte, count) in [(500, 3), (100, 2), (50, 2)] {
        chunks.extend(std::iter::repeat_n(rate_of(sats_per_vbyte), count));
    }

    for unfinished in [&chunks[..6], &chunks[..7]] {
        let percentiles = max_weight_percentiles(unfinished);
        assert_eq!(percentiles.median, Some(rate_of(100)));
        assert_eq!(percentiles.third_quartile, None);
    }
    chunks.extend([rate_of(50), rate_of(10), rate_of(10)]);
    let percentiles = max_weight_percentiles(&chunks);
    assert_eq!(percentiles.median, Some(rate_of(100)));
    assert_eq!(percentiles.third_quartile, Some(rate_of(50)));
}

/// The payments of a mempool, each a chunk of its own, and the clock.
struct FilledMempool {
    estimator: MempoolPolicyEstimator,
    chunks: Vec<FeeRate>,
    now_seconds: i64,
    tip: BlockHash,
}

impl FilledMempool {
    /// Payments of `fee_sats` enter until they weigh more than `percent` of a block with the others.
    fn fill_past(&mut self, percent: u64, fee_sats: i64) {
        let wanted_units = BLOCK_WEIGHT_UNITS * percent / 100;
        let rate = rate_of_payment(fee_sats);
        while u64::try_from(self.chunks.len()).unwrap() * PAYMENT_WEIGHT_UNITS <= wanted_units {
            self.chunks.push(rate);
        }
    }

    /// The conservative estimate and the economical one.
    fn estimates(&mut self) -> [FeeRate; 2] {
        let request = MempoolEstimateRequest {
            is_mempool_load_tried: true,
            tip: self.tip,
            now_seconds: self.now_seconds,
            chunk_fee_rates: &self.chunks,
            floor: floor(),
        };
        [EstimateMode::Conservative, EstimateMode::Economical].map(|mode| {
            let estimation = self.estimator.estimate_fee_rate(&request, mode).unwrap();
            assert_eq!(estimation.returned_target_blocks, 2);
            estimation.fee_rate
        })
    }

    fn estimates_once_the_cache_is_old(&mut self) -> [FeeRate; 2] {
        self.now_seconds += PAST_THE_CACHE_SECONDS;
        self.estimates()
    }
}

fn floor() -> FeeRate {
    FeeRate::per_kilo_vbyte(100)
}

fn rate_of_payment(fee_sats: i64) -> FeeRate {
    FeeRate::from_fee_and_size(fee_sats, RANDOM_PAYMENT_VBYTES)
}

/// A mempool that cannot fill half of a block gives no more than the floor. An estimate is kept for seven seconds, on the same tip.
#[test]
fn passing_the_estimates_follow_a_mempool_that_fills() {
    const LOW_FEE_SATS: i64 = 333;
    const MEDIUM_FEE_SATS: i64 = 10_000;
    const HIGH_FEE_SATS: i64 = 100_000;
    const VERY_HIGH_FEE_SATS: i64 = 1_000_000;
    let mut mempool = FilledMempool {
        estimator: healthy_window().estimator,
        chunks: Vec::new(),
        now_seconds: NOW_SECONDS,
        tip: block_hash_of(1),
    };
    assert_eq!(mempool.estimates(), [floor(), floor()]);

    mempool.fill_past(25, HIGH_FEE_SATS);
    assert_eq!(
        mempool.estimates_once_the_cache_is_old(),
        [floor(), floor()]
    );

    mempool.fill_past(50, MEDIUM_FEE_SATS);
    assert_eq!(
        mempool.estimates_once_the_cache_is_old(),
        [rate_of_payment(MEDIUM_FEE_SATS), floor()]
    );

    mempool.fill_past(75, LOW_FEE_SATS);
    let filled = [
        rate_of_payment(MEDIUM_FEE_SATS),
        rate_of_payment(LOW_FEE_SATS),
    ];
    assert_eq!(mempool.estimates_once_the_cache_is_old(), filled);

    mempool.fill_past(105, VERY_HIGH_FEE_SATS);
    assert_eq!(mempool.estimates(), filled);
    let refreshed = [
        rate_of_payment(HIGH_FEE_SATS),
        rate_of_payment(MEDIUM_FEE_SATS),
    ];
    assert_eq!(mempool.estimates_once_the_cache_is_old(), refreshed);

    mempool.chunks.clear();
    assert_eq!(mempool.estimates(), refreshed);
    mempool.tip = block_hash_of(2);
    assert_eq!(mempool.estimates(), [floor(), floor()]);
}
