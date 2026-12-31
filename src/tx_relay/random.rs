//! The relay's randomness: when to announce, whom to ask first, and the rounding of the fee filter.

use std::time::Duration;

/// The increment (Steele, Lea and Flood, 2014): the golden ratio in 64 bits.
const SPLIT_MIX_INCREMENT: u64 = 0x9e37_79b9_7f4a_7c15;
/// The two mixing multipliers.
const SPLIT_MIX_MULTIPLIER_ONE: u64 = 0xbf58_476d_1ce4_e5b9;
const SPLIT_MIX_MULTIPLIER_TWO: u64 = 0x94d0_49bb_1331_11eb;
/// The bits of a double's mantissa, the precision of a uniform draw in `[0, 1)`.
const MANTISSA_BITS: u32 = 53;

/// A generator of 64-bit values.
#[derive(Debug, Clone)]
pub struct RelayRandom {
    state: u64,
}

impl RelayRandom {
    /// A generator seeded from the operating system, or from the clock if it gives none.
    #[must_use]
    pub fn from_entropy() -> RelayRandom {
        let mut seed_bytes = [0_u8; 8];
        if getrandom::fill(&mut seed_bytes).is_err() {
            // Without the operating system's randomness, the clock's nanoseconds still differ from
            // one start to the next, which is all the timers need.
            let nanoseconds = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            seed_bytes = u64::try_from(nanoseconds % u128::from(u64::MAX))
                .unwrap_or(1)
                .to_le_bytes();
        }
        RelayRandom::seeded(u64::from_le_bytes(seed_bytes))
    }

    /// A generator replaying `seed`.
    #[must_use]
    pub fn seeded(seed: u64) -> RelayRandom {
        RelayRandom { state: seed }
    }

    /// The next 64 bits.
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(SPLIT_MIX_INCREMENT);
        let mut mixed = self.state;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(SPLIT_MIX_MULTIPLIER_ONE);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(SPLIT_MIX_MULTIPLIER_TWO);
        mixed ^ (mixed >> 31)
    }

    /// A value in `0..bound`, `0` for a bound of zero.
    pub fn below(&mut self, bound: u64) -> u64 {
        if bound == 0 {
            return 0;
        }
        self.next_u64() % bound
    }

    /// A duration drawn from the exponential distribution of mean `mean` (`-ln(1 - u) × mean`).
    pub fn exponential_duration(&mut self, mean: Duration) -> Duration {
        let top_bits = self.next_u64() >> (64 - MANTISSA_BITS);
        #[expect(clippy::cast_precision_loss, reason = "53 bits fit a double exactly")]
        let uniform = top_bits as f64 / (1_u64 << MANTISSA_BITS) as f64;
        let factor = -(-uniform).ln_1p();
        Duration::from_secs_f64(mean.as_secs_f64() * factor)
    }

    /// A duration uniform in `[0, bound)` (`randrange` of microseconds).
    pub fn uniform_duration(&mut self, bound: Duration) -> Duration {
        let bound_micros = u64::try_from(bound.as_micros()).unwrap_or(u64::MAX);
        Duration::from_micros(self.below(bound_micros))
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::RelayRandom;

    #[test]
    fn passing_the_same_seed_replays_the_same_values() {
        let mut first = RelayRandom::seeded(42);
        let mut second = RelayRandom::seeded(42);

        assert_eq!(first.next_u64(), second.next_u64());
        assert_eq!(first.next_u64(), second.next_u64());
    }

    #[test]
    fn breaking_a_zero_bound_gives_zero_instead_of_dividing_by_it() {
        assert_eq!(RelayRandom::seeded(1).below(0), 0);
    }

    #[test]
    fn neutral_values_stay_below_their_bound() {
        let mut random = RelayRandom::seeded(7);
        for _ in 0..1_000 {
            assert!(random.below(3) < 3);
        }
    }

    #[test]
    fn inverse_two_seeds_give_two_sequences() {
        assert_ne!(
            RelayRandom::seeded(1).next_u64(),
            RelayRandom::seeded(2).next_u64()
        );
    }

    #[test]
    fn derived_exponential_draws_average_their_mean() {
        let mut random = RelayRandom::seeded(2_050);
        let mean = Duration::from_secs(2);
        let draws = 20_000_u32;
        let mut total = Duration::ZERO;
        for _ in 0..draws {
            total += random.exponential_duration(mean);
        }
        let average_seconds = total.as_secs_f64() / f64::from(draws);
        assert!((average_seconds - 2.0).abs() < 0.1, "{average_seconds}");
    }
}
