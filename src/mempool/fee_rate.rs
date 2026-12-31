//! Fee rates: an exact fraction of satoshis over virtual bytes, so that every comparison is exact
//! and every fee derived from a rate is rounded: up for a fee to pay, down for the rate per 1,000
//! virtual bytes.

use std::cmp::Ordering;
use std::fmt;

/// Virtual bytes in the unit rates are quoted in.
pub const VBYTES_PER_KILO_VBYTE: i64 = 1_000;

/// A fee rate: `fee_sats` satoshis for `size_vbytes` virtual bytes, kept as the exact fraction. A
/// size of zero is the empty rate, worth nothing.
#[derive(Debug, Clone, Copy, Default)]
pub struct FeeRate {
    fee_sats: i64,
    size_vbytes: i64,
}

impl FeeRate {
    /// The empty rate, zero satoshis for zero bytes.
    pub const ZERO: FeeRate = FeeRate {
        fee_sats: 0,
        size_vbytes: 0,
    };

    /// `sats_per_kilo_vbyte` satoshis per 1,000 virtual bytes.
    #[must_use]
    pub const fn per_kilo_vbyte(sats_per_kilo_vbyte: i64) -> FeeRate {
        FeeRate {
            fee_sats: sats_per_kilo_vbyte,
            size_vbytes: VBYTES_PER_KILO_VBYTE,
        }
    }

    /// `fee_sats` for `size_vbytes`: a size of zero or less gives the empty rate.
    #[must_use]
    pub const fn from_fee_and_size(fee_sats: i64, size_vbytes: i64) -> FeeRate {
        if size_vbytes <= 0 {
            return FeeRate::ZERO;
        }
        FeeRate {
            fee_sats,
            size_vbytes,
        }
    }

    /// The fraction's numerator.
    #[must_use]
    pub const fn fee_sats(self) -> i64 {
        self.fee_sats
    }

    /// The fraction's denominator, zero for the empty rate.
    #[must_use]
    pub const fn size_vbytes(self) -> i64 {
        self.size_vbytes
    }

    /// The fee for `size_vbytes` at this rate, rounded up, with the one quirk: a negative rate that
    /// rounds to zero on a non-empty size gives -1.
    #[must_use]
    pub fn fee_for(self, size_vbytes: i64) -> i64 {
        if self.size_vbytes == 0 {
            return 0;
        }
        let fee_sats = self.evaluate(size_vbytes, Rounding::TowardPlusInfinity);
        if fee_sats == 0 && size_vbytes != 0 && self.fee_sats < 0 {
            return -1;
        }
        fee_sats
    }

    /// The rate in satoshis per 1,000 virtual bytes, rounded down.
    #[must_use]
    pub fn sats_per_kilo_vbyte(self) -> i64 {
        if self.size_vbytes == 0 {
            return 0;
        }
        self.evaluate(VBYTES_PER_KILO_VBYTE, Rounding::TowardMinusInfinity)
    }

    /// Both rates taken per 1,000 virtual bytes, rounded down, then added.
    #[must_use]
    pub fn plus_per_kilo(self, other: FeeRate) -> FeeRate {
        let sum = self
            .sats_per_kilo_vbyte()
            .saturating_add(other.sats_per_kilo_vbyte());
        FeeRate::per_kilo_vbyte(sum)
    }

    /// The fee at another size, rounded toward minus or plus infinity; saturates at the bounds of
    /// `i64`.
    fn evaluate(self, at_size_vbytes: i64, rounding: Rounding) -> i64 {
        let numerator = i128::from(self.fee_sats) * i128::from(at_size_vbytes);
        let denominator = i128::from(self.size_vbytes);
        let quotient = match rounding {
            Rounding::TowardMinusInfinity => numerator.div_euclid(denominator),
            Rounding::TowardPlusInfinity => {
                let floor = numerator.div_euclid(denominator);
                if numerator.rem_euclid(denominator) == 0 {
                    floor
                } else {
                    floor.saturating_add(1)
                }
            }
        };
        saturate_to_i64(quotient)
    }
}

/// `value` within the bounds of `i64`, clamped at the nearer bound.
fn saturate_to_i64(value: i128) -> i64 {
    let clamped = value.clamp(i128::from(i64::MIN), i128::from(i64::MAX));
    i64::try_from(clamped).unwrap_or(i64::MAX)
}

/// Which way an exact division is rounded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rounding {
    TowardMinusInfinity,
    TowardPlusInfinity,
}

impl PartialEq for FeeRate {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for FeeRate {}

impl PartialOrd for FeeRate {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for FeeRate {
    /// By ratio: `a/b <=> c/d` as `a×d <=> c×b`. The rate of nothing, zero over zero, is equal to
    /// every other: never put it in a sorted collection.
    fn cmp(&self, other: &Self) -> Ordering {
        let left = i128::from(self.fee_sats) * i128::from(other.size_vbytes);
        let right = i128::from(other.fee_sats) * i128::from(self.size_vbytes);
        left.cmp(&right)
    }
}

impl FeeRate {
    /// The rate as text, `BTC/kvB` with eight decimals.
    #[must_use]
    pub fn text(&self) -> String {
        let per_kilo_vbyte = self.sats_per_kilo_vbyte();
        let sign = if per_kilo_vbyte < 0 { "-" } else { "" };
        let coin = bitcoin2050_primitives::constants::COIN_SATS;
        let whole = (per_kilo_vbyte / coin).unsigned_abs();
        let fraction = (per_kilo_vbyte % coin).unsigned_abs();
        format!("{sign}{whole}.{fraction:08} BTC/kvB")
    }
}

impl fmt::Display for FeeRate {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} sat/kvB", self.sats_per_kilo_vbyte())
    }
}

#[cfg(test)]
mod tests {
    use super::{FeeRate, Rounding};

    #[test]
    fn passing_the_minimum_relay_rate_charges_one_satoshi_per_ten_vbytes_rounded_up() {
        let minimum_relay = FeeRate::per_kilo_vbyte(100);

        assert_eq!(minimum_relay.fee_for(110), 11);
        assert_eq!(minimum_relay.fee_for(111), 12);
    }

    #[test]
    fn breaking_a_negative_rate_rounding_to_zero_gives_minus_one() {
        let negative = FeeRate::from_fee_and_size(-1, 1_000_000);

        assert_eq!(negative.fee_for(10), -1);
    }

    #[test]
    fn neutral_the_empty_rate_charges_nothing_whatever_the_size() {
        assert_eq!(FeeRate::from_fee_and_size(500, 0).fee_for(1_000), 0);
        assert_eq!(FeeRate::ZERO.sats_per_kilo_vbyte(), 0);
    }

    #[test]
    fn inverse_the_rate_per_kilo_rounds_down_where_the_fee_rounds_up() {
        let rate = FeeRate::from_fee_and_size(1_001, 1_000_000);

        assert_eq!(rate.sats_per_kilo_vbyte(), 1);
        assert_eq!(rate.fee_for(1_000), 2);
    }

    #[test]
    fn derived_rates_compare_as_exact_fractions() {
        assert_eq!(
            FeeRate::from_fee_and_size(1, 3),
            FeeRate::from_fee_and_size(2, 6)
        );
        assert!(FeeRate::from_fee_and_size(1, 3) > FeeRate::from_fee_and_size(333, 1_000));
        assert!(FeeRate::from_fee_and_size(-5, 1) < FeeRate::per_kilo_vbyte(0));
        // The empty rate (0/0) compares equal to any rate.
        assert_eq!(FeeRate::from_fee_and_size(-5, 1), FeeRate::ZERO);
    }

    #[test]
    fn derived_adding_two_rates_adds_their_rounded_rates_per_kilo() {
        let removed = FeeRate::from_fee_and_size(1_500, 1_001);
        let incremental = FeeRate::per_kilo_vbyte(100);

        assert_eq!(
            removed.plus_per_kilo(incremental),
            FeeRate::per_kilo_vbyte(1_598)
        );
    }

    const FEE_FRACTION_COUNT: usize = 61;

    /// A fee for a size, evaluated at another size, rounded down and up: up to the products that pass 64 bits.
    #[test]
    fn derived_every_known_fraction_gives_its_fee_at_each_size() {
        let json = include_str!("../../tests/data/reference/fee_fractions.json");
        let rows: Vec<(i64, i64, i64, String, i64)> = serde_json::from_str(json).unwrap();
        assert_eq!(rows.len(), FEE_FRACTION_COUNT);
        for (fee_sats, size_vbytes, at_size_vbytes, direction, expected) in rows {
            let rounding = match direction.as_str() {
                "Down" => Rounding::TowardMinusInfinity,
                "Up" => Rounding::TowardPlusInfinity,
                other => panic!("{other} is no direction"),
            };
            let rate = FeeRate::from_fee_and_size(fee_sats, size_vbytes);
            let fee = rate.evaluate(at_size_vbytes, rounding);
            assert_eq!(
                fee, expected,
                "{fee_sats}/{size_vbytes} at {at_size_vbytes} {direction}"
            );
        }
    }
}
