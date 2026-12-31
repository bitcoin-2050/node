//! What the block policy answers when its horizons disagree: rates that change, and payments that
//! wait.

use bitcoin2050_primitives::{Hash256, Txid};

use super::block_policy::{BlockPolicyEstimator, EstimateMode, EstimateReason, Horizon};
use super::tests_support::tracked_transaction;
use super::{NewTransactionInfo, RemovedTransactionInfo};

/// 10,000 satoshis for 200 virtual bytes: 50 sat/vB; and 1,000 for as many: 5 sat/vB.
const HIGH_FEE_SATS: i64 = 10_000;
const LOW_FEE_SATS: i64 = 1_000;
const HIGH_RATE_SATS_PER_KVB: i64 = 50_000;
const LOW_RATE_SATS_PER_KVB: i64 = 5_000;

/// An estimator fed block after block, each payment with its own txid.
struct Fed {
    estimator: BlockPolicyEstimator,
    height: u32,
    payment_count: u32,
}

impl Fed {
    fn new() -> Fed {
        Fed {
            estimator: BlockPolicyEstimator::new(),
            height: 0,
            payment_count: 0,
        }
    }

    /// `count` payments of `fee_sats` enter the mempool now.
    fn enter(&mut self, count: u32, fee_sats: i64) -> Vec<NewTransactionInfo> {
        let mut entered = Vec::new();
        for _ in 0..count {
            self.payment_count += 1;
            let mut txid = [0; 32];
            txid[..4].copy_from_slice(&self.payment_count.to_le_bytes());
            let mut payment = tracked_transaction(0, fee_sats, self.height);
            payment.txid = Txid::from_hash(Hash256::from_bytes(txid));
            self.estimator.process_transaction(&payment);
            entered.push(payment);
        }
        entered
    }

    /// The next block, which confirms `payments`.
    fn mine(&mut self, payments: &[NewTransactionInfo]) {
        self.height += 1;
        let removed: Vec<RemovedTransactionInfo> = payments
            .iter()
            .map(|payment| RemovedTransactionInfo {
                txid: payment.txid,
                fee_sats: payment.fee_sats,
                vsize_vbytes: payment.vsize_vbytes,
                entry_height: payment.entry_height,
                weight_units: 800,
            })
            .collect();
        self.estimator.process_block(self.height, &removed);
    }

    /// `block_count` blocks that each confirm the ten payments of `fee_sats` entered just before.
    fn mine_blocks_at(&mut self, block_count: u32, fee_sats: i64) {
        for _ in 0..block_count {
            let payments = self.enter(10, fee_sats);
            self.mine(&payments);
        }
    }

    fn rate_and_reason(&self, target: u32, mode: EstimateMode) -> (i64, EstimateReason) {
        let (rate, calculation) = self.estimator.estimate_smart_fee(target, mode);
        (rate, calculation.reason)
    }
}

/// 200 blocks at 50 sat/vB, then ten at 5 sat/vB: the long horizon has not seen enough of the new
/// rate, the shorter ones have.
fn estimator_whose_rates_fell() -> Fed {
    let mut fed = Fed::new();
    fed.mine_blocks_at(200, HIGH_FEE_SATS);
    fed.mine_blocks_at(10, LOW_FEE_SATS);
    fed
}

/// The economical answer follows the recent rate; the conservative one keeps the rate the long
/// horizon still asks for.
#[test]
fn passing_the_conservative_answer_keeps_the_rate_of_the_long_memory() {
    let fed = estimator_whose_rates_fell();

    assert_eq!(
        fed.rate_and_reason(2, EstimateMode::Economical),
        (LOW_RATE_SATS_PER_KVB, EstimateReason::HalfEstimate)
    );
    assert_eq!(
        fed.rate_and_reason(2, EstimateMode::Conservative),
        (HIGH_RATE_SATS_PER_KVB, EstimateReason::Conservative)
    );
}

/// A far target, which only the long horizon follows: a lower rate of a shorter horizon wins,
/// except for the conservative answer at twice the target.
#[test]
fn passing_a_far_target_takes_the_lower_rate_of_a_shorter_horizon() {
    let fed = estimator_whose_rates_fell();
    let (long_rate, _) = fed.estimator.estimate_raw_fee(100, 0.85, Horizon::Long);

    assert_eq!(long_rate, HIGH_RATE_SATS_PER_KVB);
    assert_eq!(
        fed.rate_and_reason(100, EstimateMode::Economical),
        (LOW_RATE_SATS_PER_KVB, EstimateReason::HalfEstimate)
    );
    assert_eq!(
        fed.rate_and_reason(100, EstimateMode::Conservative),
        (HIGH_RATE_SATS_PER_KVB, EstimateReason::DoubleEstimate)
    );
}

/// Seven cheap payments of ten confirm in the next block, the others five blocks later: enough at
/// half the target (60 %), not at the target (85 %).
#[test]
fn derived_payments_that_wait_raise_the_answer_at_the_target() {
    let mut fed = Fed::new();
    let mut waiting: Vec<Vec<NewTransactionInfo>> = Vec::new();
    for _ in 0..60 {
        let mut confirmed = fed.enter(10, HIGH_FEE_SATS);
        let mut cheap = fed.enter(10, LOW_FEE_SATS);
        waiting.push(cheap.split_off(7));
        confirmed.append(&mut cheap);
        if waiting.len() > 5 {
            confirmed.append(&mut waiting.remove(0));
        }
        fed.mine(&confirmed);
    }

    assert_eq!(
        fed.rate_and_reason(2, EstimateMode::Economical),
        (HIGH_RATE_SATS_PER_KVB, EstimateReason::FullEstimate)
    );
}

/// No target, one past the farthest, a success above all, or no data: no rate.
#[test]
fn breaking_a_question_without_an_answer_gives_no_rate() {
    let fed = estimator_whose_rates_fell();
    let raw = |target: u32, success: f64| {
        let (rate, _) = fed
            .estimator
            .estimate_raw_fee(target, success, Horizon::Short);
        rate
    };

    assert_eq!(
        fed.estimator
            .estimate_smart_fee(0, EstimateMode::Economical)
            .0,
        0
    );
    assert_eq!(
        fed.estimator
            .estimate_smart_fee(1_009, EstimateMode::Economical)
            .0,
        0
    );
    assert_eq!(raw(12, 0.95), LOW_RATE_SATS_PER_KVB);
    assert_eq!(raw(13, 0.95), 0);
    assert_eq!(raw(0, 0.95), 0);
    assert_eq!(raw(1, 1.1), 0);
    let nothing_seen = BlockPolicyEstimator::new();
    assert_eq!(
        nothing_seen
            .estimate_smart_fee(6, EstimateMode::Conservative)
            .0,
        0
    );
}

/// A payment that leaves the mempool without a block is forgotten, once.
#[test]
fn inverse_a_payment_that_leaves_is_no_longer_followed() {
    let mut fed = Fed::new();
    fed.mine(&[]);
    let before = fed.estimator.clone();
    let payment = fed.enter(1, LOW_FEE_SATS).remove(0);

    assert!(fed.estimator.remove_transaction(&payment.txid));
    assert!(!fed.estimator.remove_transaction(&payment.txid));
    assert_eq!(fed.estimator, before);
}
