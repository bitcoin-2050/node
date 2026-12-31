//! Tests of the fee estimators, each expectation traced by hand from the code.

use bitcoin2050_primitives::{BlockHash, Hash256};

use super::block_policy::{BlockPolicyEstimator, BlockPolicyFileParts, EstimateMode, Horizon};
use super::buckets::{FeeRateBuckets, INFINITE_FEE_RATE};
use super::file::{
    EstimatesFileError, decode_block_policy_file, decode_double, decode_mempool_estimator_file,
    encode_block_policy_file, encode_double, encode_mempool_estimator_file,
};
use super::mempool_policy::{MempoolHealth, MinedBlockStats, max_weight_percentiles};
use super::tests_support::{connect, tracked_transaction};
use super::*;

/// 2,000 satoshis for 200 virtual bytes: 10,000 sat/kvB, 10 sat/vB.
const FEE_SATS: i64 = 2_000;
const FEE_RATE_SATS_PER_KILO_VBYTE: i64 = 10_000;

/// Ten blocks, each confirming the ten transactions that entered at the block before: every
/// transaction confirmed in one block.
fn estimator_with_ten_blocks() -> SharedFeeEstimator {
    let estimator = SharedFeeEstimator::in_memory(None);
    let mut byte: u8 = 0;
    for height in 1..=10_u32 {
        let mut entered = Vec::new();
        for _ in 0..10 {
            byte = byte.wrapping_add(1);
            let mut transaction = tracked_transaction(byte, FEE_SATS, height - 1);
            transaction.txid = Txid::from_hash(Hash256::from_bytes([
                byte,
                u8::try_from(height).unwrap(),
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
            ]));
            estimator.transaction_added(&transaction);
            entered.push(transaction);
        }
        connect(&estimator, height, &entered);
    }
    estimator
}

/// A template source with given chunks and floor.
struct FixedTemplate {
    chunks: Vec<FeeRate>,
    floor: FeeRate,
}

impl TemplateFeeRates for FixedTemplate {
    fn tip(&self) -> Option<BlockHash> {
        Some(BlockHash::from_hash(Hash256::from_bytes([10; 32])))
    }

    fn chunk_fee_rates(&self) -> Option<Vec<FeeRate>> {
        Some(self.chunks.clone())
    }

    fn floor(&self) -> FeeRate {
        self.floor
    }

    fn now_seconds(&self) -> i64 {
        1_000_000
    }
}

#[test]
fn passing_transactions_confirmed_in_one_block_give_their_rate_at_target_two() {
    let estimator = estimator_with_ten_blocks();
    let estimate = estimator
        .estimate_with(
            FeeRateEstimatorKind::BlockPolicy,
            2,
            EstimateMode::Economical,
            &NoTemplate,
        )
        .unwrap();
    assert_eq!(
        estimate.fee_rate.sats_per_kilo_vbyte(),
        FEE_RATE_SATS_PER_KILO_VBYTE
    );
    assert_eq!(estimate.returned_target_blocks, 2);
    assert_eq!(estimate.estimator, FeeRateEstimatorKind::BlockPolicy);
}

#[test]
fn passing_the_long_horizon_lacks_data_after_ten_blocks() {
    // Ten blocks of ten transactions leave about 99.7 in the long horizon's average, under the 0.1
    // / (1 - 0.99931) = 144.9 a range needs: no raw estimate there.
    let estimator = estimator_with_ten_blocks();
    let (short_rate, _) = estimator.estimate_raw_fee(1, 0.95, Horizon::Short);
    let (long_rate, long_result) = estimator.estimate_raw_fee(24, 0.95, Horizon::Long);
    assert_eq!(short_rate, FEE_RATE_SATS_PER_KILO_VBYTE);
    assert_eq!(long_rate, 0);
    assert_eq!(long_result.scale, 24);
}

#[test]
fn breaking_without_data_the_block_policy_has_no_estimate() {
    let estimator = SharedFeeEstimator::in_memory(None);
    let failure = estimator
        .estimate_with(
            FeeRateEstimatorKind::Auto,
            6,
            EstimateMode::Economical,
            &NoTemplate,
        )
        .unwrap_err();
    assert_eq!(failure.reason, "Insufficient data or no feerate found");
    assert_eq!(
        failure.estimation.estimator,
        FeeRateEstimatorKind::BlockPolicy
    );
    assert_eq!(failure.estimation.returned_target_blocks, 0);
    let beyond = estimator
        .estimate_with(
            FeeRateEstimatorKind::BlockPolicy,
            1_009,
            EstimateMode::Economical,
            &NoTemplate,
        )
        .unwrap_err();
    assert_eq!(beyond.estimation.returned_target_blocks, 1_009);
}

#[test]
fn breaking_the_mempool_estimator_refuses_before_loading_and_without_six_blocks() {
    let estimator = estimator_with_ten_blocks();
    let template = FixedTemplate {
        chunks: Vec::new(),
        floor: FeeRate::per_kilo_vbyte(1_000),
    };
    let not_loaded = estimator
        .estimate_with(
            FeeRateEstimatorKind::MempoolPolicy,
            2,
            EstimateMode::Economical,
            &template,
        )
        .unwrap_err();
    assert_eq!(
        not_loaded.reason,
        "mempool_policy: Mempool not loaded yet, no fee rate estimate available"
    );
    estimator.mempool_load_tried(MempoolLoadOutcome::NotLoaded);
    let no_window = estimator
        .estimate_with(
            FeeRateEstimatorKind::MempoolPolicy,
            2,
            EstimateMode::Economical,
            &template,
        )
        .unwrap_err();
    assert_eq!(
        no_window.reason,
        "mempool_policy: Not enough recent block data for fee rate estimation"
    );
    assert_eq!(no_window.estimation.returned_target_blocks, 2);
}

#[test]
fn breaking_damaged_files_are_refused_with_the_reason() {
    let mut bytes = encode_block_policy_file(&parts_of(&BlockPolicyEstimator::new()));
    bytes[0..4].copy_from_slice(&309_901_i32.to_le_bytes());
    assert_eq!(
        decode_block_policy_file(&bytes),
        Err(EstimatesFileError::Version(
            "File version (309901) too high to be read.".to_owned()
        ))
    );
    bytes[0..4].copy_from_slice(&149_900_i32.to_le_bytes());
    assert_eq!(
        decode_block_policy_file(&bytes),
        Err(EstimatesFileError::Version(
            "File version (149900) incompatible: Too old to be read".to_owned()
        ))
    );
    let truncated = encode_block_policy_file(&parts_of(&BlockPolicyEstimator::new()));
    assert_eq!(
        decode_block_policy_file(&truncated[..truncated.len() - 1]),
        Err(EstimatesFileError::Truncated)
    );
    let mut inverted = truncated.clone();
    inverted[8..12].copy_from_slice(&5_u32.to_le_bytes());
    assert_eq!(
        decode_block_policy_file(&inverted),
        Err(EstimatesFileError::Corrupt(
            "the file is damaged: its first, its last and its best block are in no order"
        ))
    );
}

#[test]
fn breaking_a_file_with_one_bucket_or_a_decay_of_one_is_refused() {
    let mut one_bucket = 309_900_i32.to_le_bytes().to_vec();
    one_bucket.extend_from_slice(&[0; 12]);
    one_bucket.push(1);
    one_bucket.extend_from_slice(&encode_double(100.0).to_le_bytes());
    assert_eq!(
        decode_block_policy_file(&one_bucket),
        Err(EstimatesFileError::Corrupt(
            "the file is damaged: it has less than 2 ranges of fee rates, or more than 1000"
        ))
    );
    let mut parts = parts_of(&BlockPolicyEstimator::new());
    parts.medium.decay = 1.0;
    assert_eq!(
        decode_block_policy_file(&encode_block_policy_file(&parts)),
        Err(EstimatesFileError::Corrupt(
            "the file is damaged: the past counts for all or for nothing"
        ))
    );
}

/// The parts the file of `estimator` holds.
fn parts_of(estimator: &BlockPolicyEstimator) -> BlockPolicyFileParts {
    let (historical_first, historical_best) = estimator.heights_to_write();
    BlockPolicyFileParts {
        best_seen_height: estimator.best_seen_height,
        historical_first,
        historical_best,
        buckets: estimator.buckets.clone(),
        medium: estimator.medium.clone(),
        short: estimator.short.clone(),
        long: estimator.long.clone(),
    }
}

#[test]
fn neutral_transactions_that_do_not_count_leave_the_estimates_unchanged() {
    let reference = estimator_with_ten_blocks();
    let estimator = estimator_with_ten_blocks();
    let mut in_package = tracked_transaction(200, 50_000, 10);
    in_package.admission.submission = SubmissionKind::Package;
    let mut with_parent = tracked_transaction(201, 50_000, 10);
    with_parent.admission.parents = MempoolParents::Some;
    let mut behind = tracked_transaction(202, 50_000, 10);
    behind.admission.chain = ChainCurrency::Behind;
    let mut bypassed = tracked_transaction(203, 50_000, 10);
    bypassed.admission.limits = MempoolLimits::Bypassed;
    for transaction in [in_package, with_parent, behind, bypassed] {
        assert!(!transaction.is_valid_for_fee_estimation());
        estimator.transaction_added(&transaction);
    }
    connect(&estimator, 11, &[in_package, with_parent, behind, bypassed]);
    connect(&reference, 11, &[]);
    for target in [2, 6, 12] {
        let left = estimator.estimate_with(
            FeeRateEstimatorKind::BlockPolicy,
            target,
            EstimateMode::Economical,
            &NoTemplate,
        );
        let right = reference.estimate_with(
            FeeRateEstimatorKind::BlockPolicy,
            target,
            EstimateMode::Economical,
            &NoTemplate,
        );
        assert_eq!(left, right);
    }
}

#[test]
fn inverse_the_block_policy_file_reads_back_to_the_same_bytes() {
    let estimator = estimator_with_ten_blocks();
    let parts = parts_of(&estimator.lock().block_policy);
    let bytes = encode_block_policy_file(&parts);
    let decoded = decode_block_policy_file(&bytes).unwrap();
    assert_eq!(encode_block_policy_file(&decoded), bytes);
    let read_back = BlockPolicyEstimator::from_file_parts(decoded);
    let (rate, _) = read_back.estimate_raw_fee(1, 0.95, Horizon::Short);
    assert_eq!(rate, FEE_RATE_SATS_PER_KILO_VBYTE);
}

#[test]
fn inverse_the_mempool_estimator_file_reads_back_and_a_gap_is_refused() {
    let blocks: Vec<MinedBlockStats> = (5..11)
        .map(|height| MinedBlockStats {
            height,
            removed_weight_units: 3_000_000,
            block_weight_units: 3_900_000,
        })
        .collect();
    let tip = BlockHash::from_hash(Hash256::from_bytes([4; 32]));
    let bytes = encode_mempool_estimator_file(&blocks, &tip);
    assert_eq!(
        decode_mempool_estimator_file(&bytes),
        Ok((blocks.clone(), tip))
    );
    let mut gapped = blocks;
    gapped[3].height = 20;
    let gapped_bytes = encode_mempool_estimator_file(&gapped, &tip);
    assert_eq!(
        decode_mempool_estimator_file(&gapped_bytes),
        Err(EstimatesFileError::Corrupt(
            "Non-consecutive block heights read"
        ))
    );
}

#[test]
fn inverse_a_block_at_or_below_the_best_height_is_ignored() {
    let estimator = estimator_with_ten_blocks();
    let before = parts_of(&estimator.lock().block_policy);
    connect(&estimator, 10, &[]);
    connect(&estimator, 3, &[]);
    assert_eq!(parts_of(&estimator.lock().block_policy), before);
}

#[test]
fn derived_the_buckets_go_from_100_by_five_percent() {
    let buckets = FeeRateBuckets::standard();
    let bounds = buckets.bounds();
    assert_eq!(bounds.first(), Some(&100.0));
    assert_eq!(bounds.last(), Some(&INFINITE_FEE_RATE));
    // ⌊ln(10^5) / ln(1.05)⌋ + 1 finite bounds, then the infinite one.
    assert_eq!(bounds.len(), 237);
    assert!(bounds.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(buckets.index_of(100.0), 0);
    assert_eq!(buckets.index_of(100.5), 1);
    assert_eq!(buckets.index_of(1e12), 236);
}

#[test]
fn derived_doubles_are_written_with_the_digits_that_count() {
    assert_eq!(encode_double(0.962), 0.962_f64.to_bits());
    assert_eq!(encode_double(f64::NAN), 0x7ff8_0000_0000_0000);
    assert!(decode_double(0xfff8_0000_0000_0001).is_nan());
    assert_eq!(decode_double(encode_double(-2.5)), -2.5);
}

#[test]
fn derived_percentiles_are_read_at_half_and_three_quarters_of_the_block() {
    // Four chunks of 250,000 virtual bytes (1,000,000 weight units each).
    let chunks = [
        FeeRate::from_fee_and_size(5_000_000, 250_000),
        FeeRate::from_fee_and_size(2_500_000, 250_000),
        FeeRate::from_fee_and_size(1_000_000, 250_000),
        FeeRate::from_fee_and_size(250_000, 250_000),
    ];
    let percentiles = max_weight_percentiles(&chunks);
    assert_eq!(percentiles.median, Some(chunks[1]));
    assert_eq!(percentiles.third_quartile, Some(chunks[2]));
    let half_full = max_weight_percentiles(&chunks[..2]);
    assert_eq!(half_full.median, Some(chunks[1]));
    assert_eq!(half_full.third_quartile, None);
}

#[test]
fn derived_the_combined_estimate_takes_the_lower_mempool_rate() {
    let estimator = estimator_with_ten_blocks();
    estimator.mempool_load_tried(MempoolLoadOutcome::Loaded);
    for height in 11..=16_u32 {
        let facts = ConnectedBlockFacts {
            block_hash: BlockHash::from_hash(Hash256::from_bytes(
                [u8::try_from(height).unwrap(); 32],
            )),
            height,
            weight_without_coinbase_units: 1_000,
        };
        estimator.block_connected(facts, &[]);
    }
    // Six blocks of 1,000 units: under one block's weight, the window is healthy.
    assert_eq!(
        estimator.lock().mempool_policy.health(),
        MempoolHealth::Healthy
    );
    let template = FixedTemplate {
        chunks: vec![FeeRate::from_fee_and_size(4_000_000, 1_000_000)],
        floor: FeeRate::per_kilo_vbyte(1_000),
    };
    let combined = estimator
        .estimate_with(
            FeeRateEstimatorKind::Auto,
            2,
            EstimateMode::Economical,
            &template,
        )
        .unwrap();
    assert_eq!(combined.estimator, FeeRateEstimatorKind::MempoolPolicy);
    assert_eq!(combined.fee_rate.sats_per_kilo_vbyte(), 4_000);
    assert_eq!(combined.returned_target_blocks, 2);
}
