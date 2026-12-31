//! The fee rate of a transaction the wallet builds: the rate asked, else the estimate for the
//! confirmation target, else the fallback rate.

use crate::mempool::fee_rate::FeeRate;
use crate::wallet::options::WalletOptions;

/// Why the wallet chose its fee rate (`FeeReason`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeeReason {
    /// The fee estimator's rate.
    FeeRateEstimator,
    /// The mempool's minimum, above the estimate.
    MempoolMinimum,
    /// The rate the caller gave.
    UserSpecified,
    /// The wallet's fallback rate, without an estimate (`FALLBACK`).
    Fallback,
    /// The wallet's or the relay's minimum, above the rest (`REQUIRED`).
    Required,
}

impl FeeReason {
    /// The text of the reason.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            FeeReason::FeeRateEstimator => "Fee Rate Estimator",
            FeeReason::MempoolMinimum => "Mempool Min Fee",
            FeeReason::UserSpecified => "User Specified Fee",
            FeeReason::Fallback => "Fallback fee",
            FeeReason::Required => "Minimum Required Fee",
        }
    }
}

/// How a fee estimate is asked (`FeeEstimateMode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FeeEstimateMode {
    /// Economical when the transaction signals replacement, conservative otherwise.
    #[default]
    Unset,
    Economical,
    Conservative,
}

/// What the node tells the wallet about fees.
pub trait WalletFeeSource {
    /// The estimate for `target_blocks`, conservative or economical, with the target it answered
    /// for; `None` when the estimator has no answer.
    fn fee_estimate(&self, target_blocks: u32, is_conservative: bool) -> Option<FeeEstimate>;

    /// The largest target the estimator answers.
    fn maximum_target_blocks(&self) -> u32;

    /// The mempool's minimum fee rate now.
    fn mempool_minimum_fee_rate(&self) -> FeeRate;

    /// The minimum relay rate (`-minrelaytxfee`).
    fn relay_minimum_fee_rate(&self) -> FeeRate;

    /// The rate dust is judged at (`-dustrelayfee`).
    fn relay_dust_fee_rate(&self) -> FeeRate;
}

/// An estimate and the target it answered for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FeeEstimate {
    /// The rate.
    pub fee_rate: FeeRate,
    /// The target the estimator could answer, which may exceed the one asked.
    pub returned_target_blocks: u32,
}

/// What the caller asked of the fee.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FeeControl {
    /// A rate asked.
    pub fee_rate: Option<FeeRate>,
    /// Whether the asked rate goes below the minimums.
    pub overrides_minimum: bool,
    /// A confirmation target asked.
    pub confirm_target_blocks: Option<u32>,
    /// Whether the transaction signals replacement, when asked.
    pub signals_replacement: Option<bool>,
    /// The estimate mode asked.
    pub estimate_mode: FeeEstimateMode,
}

/// The rate chosen, why, and the target the estimate answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MinimumFeeRate {
    /// The rate.
    pub fee_rate: FeeRate,
    /// Why.
    pub reason: FeeReason,
    /// The estimator's target, when the estimator chose.
    pub returned_target_blocks: Option<u32>,
}

/// The larger of two rates.
fn larger(first: FeeRate, second: FeeRate) -> FeeRate {
    if second > first { second } else { first }
}

/// The smaller of two rates.
fn smaller(first: FeeRate, second: FeeRate) -> FeeRate {
    if second < first { second } else { first }
}

/// The lowest rate the wallet ever pays: its own minimum and the relay's.
#[must_use]
pub fn required_fee_rate(options: &WalletOptions, source: &dyn WalletFeeSource) -> FeeRate {
    let wallet_minimum = FeeRate::per_kilo_vbyte(options.min_tx_fee_sats_per_kvb);
    larger(wallet_minimum, source.relay_minimum_fee_rate())
}

/// The fee rate of a new transaction.
#[must_use]
pub fn minimum_fee_rate(
    options: &WalletOptions,
    control: &FeeControl,
    source: &dyn WalletFeeSource,
) -> MinimumFeeRate {
    let required = required_fee_rate(options, source);
    if let Some(asked) = control.fee_rate {
        if !control.overrides_minimum && required > asked {
            return chosen(required, FeeReason::Required, None);
        }
        return chosen(asked, FeeReason::UserSpecified, None);
    }
    let estimated = estimated_or_fallback(options, control, source);
    if estimated.reason == FeeReason::Fallback && estimated.fee_rate.sats_per_kilo_vbyte() == 0 {
        return estimated;
    }
    let mut result = estimated;
    let mempool_minimum = source.mempool_minimum_fee_rate();
    if result.fee_rate < mempool_minimum {
        result = chosen(mempool_minimum, FeeReason::MempoolMinimum, None);
    }
    if required > result.fee_rate {
        return chosen(required, FeeReason::Required, None);
    }
    result
}

/// The estimate for the target, or the fallback rate when the estimator has none.
fn estimated_or_fallback(
    options: &WalletOptions,
    control: &FeeControl,
    source: &dyn WalletFeeSource,
) -> MinimumFeeRate {
    let target_blocks = control
        .confirm_target_blocks
        .unwrap_or(options.confirm_target);
    let signals_replacement = control.signals_replacement.unwrap_or(options.signals_rbf);
    let is_conservative = match control.estimate_mode {
        FeeEstimateMode::Conservative => true,
        FeeEstimateMode::Economical => false,
        FeeEstimateMode::Unset => !signals_replacement,
    };
    match source.fee_estimate(target_blocks, is_conservative) {
        Some(estimate) if estimate.fee_rate.sats_per_kilo_vbyte() != 0 => chosen(
            estimate.fee_rate,
            FeeReason::FeeRateEstimator,
            Some(estimate.returned_target_blocks),
        ),
        Some(_) | None => chosen(
            FeeRate::per_kilo_vbyte(options.fallback_fee_sats_per_kvb),
            FeeReason::Fallback,
            None,
        ),
    }
}

const fn chosen(
    fee_rate: FeeRate,
    reason: FeeReason,
    returned_target_blocks: Option<u32>,
) -> MinimumFeeRate {
    MinimumFeeRate {
        fee_rate,
        reason,
        returned_target_blocks,
    }
}

/// The rate below which change is not worth making.
#[must_use]
pub fn discard_fee_rate(options: &WalletOptions, source: &dyn WalletFeeSource) -> FeeRate {
    let wallet_discard = FeeRate::per_kilo_vbyte(options.discard_fee_sats_per_kvb);
    let longest = source.fee_estimate(source.maximum_target_blocks(), false);
    let discard = match longest {
        Some(estimate) if estimate.fee_rate.sats_per_kilo_vbyte() != 0 => {
            smaller(estimate.fee_rate, wallet_discard)
        }
        Some(_) | None => wallet_discard,
    };
    larger(discard, source.relay_dust_fee_rate())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A node whose estimator gives `estimate_sats_per_kvb` (0 for none).
    struct FixedFees {
        estimate_sats_per_kvb: i64,
        mempool_minimum_sats_per_kvb: i64,
    }

    impl WalletFeeSource for FixedFees {
        fn fee_estimate(&self, target_blocks: u32, _is_conservative: bool) -> Option<FeeEstimate> {
            (self.estimate_sats_per_kvb != 0).then_some(FeeEstimate {
                fee_rate: FeeRate::per_kilo_vbyte(self.estimate_sats_per_kvb),
                returned_target_blocks: target_blocks,
            })
        }
        fn maximum_target_blocks(&self) -> u32 {
            1_008
        }
        fn mempool_minimum_fee_rate(&self) -> FeeRate {
            FeeRate::per_kilo_vbyte(self.mempool_minimum_sats_per_kvb)
        }
        fn relay_minimum_fee_rate(&self) -> FeeRate {
            FeeRate::per_kilo_vbyte(100)
        }
        fn relay_dust_fee_rate(&self) -> FeeRate {
            FeeRate::per_kilo_vbyte(3_000)
        }
    }

    fn fees(estimate_sats_per_kvb: i64) -> FixedFees {
        FixedFees {
            estimate_sats_per_kvb,
            mempool_minimum_sats_per_kvb: 100,
        }
    }

    #[test]
    fn passing_the_estimate_is_used_with_its_target() {
        let chosen = minimum_fee_rate(
            &WalletOptions::default(),
            &FeeControl::default(),
            &fees(25_000),
        );

        assert_eq!(chosen.fee_rate, FeeRate::per_kilo_vbyte(25_000));
        assert_eq!(chosen.reason, FeeReason::FeeRateEstimator);
        assert_eq!(chosen.returned_target_blocks, Some(6));
    }

    #[test]
    fn breaking_no_estimate_and_no_fallback_gives_a_zero_fallback_rate() {
        let chosen = minimum_fee_rate(&WalletOptions::default(), &FeeControl::default(), &fees(0));

        assert_eq!(chosen.reason, FeeReason::Fallback);
        assert_eq!(chosen.fee_rate.sats_per_kilo_vbyte(), 0);
    }

    #[test]
    fn neutral_an_asked_rate_above_the_minimums_is_kept_as_asked() {
        let control = FeeControl {
            fee_rate: Some(FeeRate::per_kilo_vbyte(5_000)),
            ..FeeControl::default()
        };

        let chosen = minimum_fee_rate(&WalletOptions::default(), &control, &fees(90_000));

        assert_eq!(chosen.fee_rate, FeeRate::per_kilo_vbyte(5_000));
        assert_eq!(chosen.reason, FeeReason::UserSpecified);
    }

    #[test]
    fn inverse_a_low_asked_rate_is_raised_to_the_required_one_unless_it_overrides() {
        let low = FeeControl {
            fee_rate: Some(FeeRate::per_kilo_vbyte(200)),
            ..FeeControl::default()
        };
        let overriding = FeeControl {
            overrides_minimum: true,
            ..low
        };

        let raised = minimum_fee_rate(&WalletOptions::default(), &low, &fees(0));
        let kept = minimum_fee_rate(&WalletOptions::default(), &overriding, &fees(0));

        assert_eq!(raised.fee_rate, FeeRate::per_kilo_vbyte(1_000));
        assert_eq!(raised.reason, FeeReason::Required);
        assert_eq!(kept.fee_rate, FeeRate::per_kilo_vbyte(200));
    }

    #[test]
    fn derived_the_discard_rate_lies_between_the_dust_rate_and_the_wallets_rate() {
        let options = WalletOptions::default();

        assert_eq!(
            discard_fee_rate(&options, &fees(0)),
            FeeRate::per_kilo_vbyte(10_000)
        );
        assert_eq!(
            discard_fee_rate(&options, &fees(5_000)),
            FeeRate::per_kilo_vbyte(5_000)
        );
        assert_eq!(
            discard_fee_rate(&options, &fees(1_000)),
            FeeRate::per_kilo_vbyte(3_000)
        );
        let busy_mempool = FixedFees {
            estimate_sats_per_kvb: 1_500,
            mempool_minimum_sats_per_kvb: 2_000,
        };
        let chosen = minimum_fee_rate(&options, &FeeControl::default(), &busy_mempool);
        assert_eq!(chosen.reason, FeeReason::MempoolMinimum);
    }
}
