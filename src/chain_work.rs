//! The work a header proves, and the floor below which a chain's headers are kept only up to a
//! budget: the node's defence against a peer that streams endless headers of little work.

use bitcoin2050_consensus::U256;
use bitcoin2050_p2p::header_chain::HeaderChain;
use bitcoin2050_primitives::{BlockHash, BlockHeader};

use crate::chain::ChainName;
use crate::header_message_ends::known_message_ends;

/// The work of a chain. 128 bits hold any real chain's work: mainnet's is near 2^96, and a single
/// header's reaches 2^128 only for a target below 2^128, a difficulty no chain has.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainWork(u128);

impl ChainWork {
    /// No work.
    pub const ZERO: ChainWork = ChainWork(0);

    /// The work `value`.
    #[must_use]
    pub const fn from_u128(value: u128) -> ChainWork {
        ChainWork(value)
    }

    /// The work an operator writes in hexadecimal, `0x` before it or not: at most
    /// [`MAX_WORK_HEX_DIGITS`] digits, saturating past 128 bits; `None` for anything else.
    #[must_use]
    pub fn from_operator_hex(text: &str) -> Option<ChainWork> {
        let digits = text.strip_prefix("0x").unwrap_or(text);
        let is_hexadecimal = digits.bytes().all(|digit| digit.is_ascii_hexdigit());
        if digits.len() > MAX_WORK_HEX_DIGITS || !is_hexadecimal {
            return None;
        }
        let significant_digits = digits.trim_start_matches('0');
        if significant_digits.is_empty() {
            return Some(ChainWork::ZERO);
        }
        if significant_digits.len() > HELD_WORK_HEX_DIGITS {
            return Some(ChainWork(u128::MAX));
        }
        u128::from_str_radix(significant_digits, 16)
            .ok()
            .map(ChainWork)
    }

    /// The work as a number.
    #[must_use]
    pub const fn as_u128(self) -> u128 {
        self.0
    }

    /// Both works together, saturating.
    #[must_use]
    pub const fn saturating_add(self, other: ChainWork) -> ChainWork {
        ChainWork(self.0.saturating_add(other.0))
    }

    /// The work a header of compact target `bits` proves.
    #[must_use]
    pub fn of_bits(bits: u32) -> ChainWork {
        let exponent = bits >> COMPACT_MANTISSA_BITS;
        let mantissa = bits & COMPACT_MANTISSA_MASK;
        let is_negative = mantissa & COMPACT_SIGN_BIT != 0;
        if mantissa == 0 || is_negative {
            return ChainWork::ZERO;
        }
        let Some(target_shift_bits) = exponent.checked_sub(COMPACT_EXPONENT_OFFSET) else {
            return ChainWork(u128::MAX);
        };
        let quotient_exponent = 256_u32.saturating_sub(target_shift_bits.saturating_mul(8));
        if quotient_exponent >= u128::BITS {
            return ChainWork(u128::MAX);
        }
        ChainWork((1_u128 << quotient_exponent) / u128::from(mantissa))
    }
}

/// The bits of a compact target's mantissa, below its exponent byte.
const COMPACT_MANTISSA_BITS: u32 = 24;
/// The mantissa's mask.
const COMPACT_MANTISSA_MASK: u32 = (1 << COMPACT_MANTISSA_BITS) - 1;
/// The mantissa's sign bit.
const COMPACT_SIGN_BIT: u32 = 0x0080_0000;
/// The exponent counts bytes from the mantissa's own three.
const COMPACT_EXPONENT_OFFSET: u32 = 3;

/// The height of the block whose work is testnet4's minimum
#[cfg(test)]
const TESTNET4_MINIMUM_WORK_HEIGHT: usize = 151_604;
/// How many times the minimum-work height the budget holds, so that a chain that grows past it
/// while the node syncs still fits.
const LOW_WORK_BUDGET_MARGIN: usize = 2;
/// Bytes of the work's high half, which no real chain's work reaches.
const HIGH_HALF_BYTES: usize = 16;
/// The most hexadecimal digits a work is written with: 256 bits.
pub const MAX_WORK_HEX_DIGITS: usize = 64;
/// Hexadecimal digits of the 128 bits a [`ChainWork`] holds.
const HELD_WORK_HEX_DIGITS: usize = 32;

/// A 256-bit work as the node's 128-bit counter, saturating: no chain's minimum work reaches 2^128
/// (`consensus` checks it for every chain the node follows).
fn chain_work_of(work: U256) -> ChainWork {
    let bytes = work.to_big_endian_bytes();
    let (high_half, low_half) = bytes.split_at(HIGH_HALF_BYTES);
    let has_high_bits = high_half.iter().any(|byte| *byte != 0);
    let Ok(low_bytes) = <[u8; HIGH_HALF_BYTES]>::try_from(low_half) else {
        return ChainWork(u128::MAX);
    };
    if has_high_bits {
        return ChainWork(u128::MAX);
    }
    ChainWork(u128::from_be_bytes(low_bytes))
}

impl ChainName {
    /// The work below which the chain's headers are not trusted (zero on regtest), from the chain's
    /// parameters.
    #[must_use]
    pub fn minimum_chain_work(self) -> ChainWork {
        chain_work_of(self.parameters().minimum_chain_work())
    }

    /// The most headers kept while their chain is below the minimum work: twice the height of the
    /// assumed-valid block, whose work is the minimum; no bound without one (regtest).
    #[must_use]
    pub fn low_work_header_budget(self) -> usize {
        let Some(assumed_valid) = self.parameters().assumed_valid_block() else {
            return usize::MAX;
        };
        let height = usize::try_from(assumed_valid.height.value()).unwrap_or(usize::MAX);
        height.saturating_mul(LOW_WORK_BUDGET_MARGIN)
    }
}

/// The floor of work and the budget of headers below it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LowWorkGuard {
    /// The work a chain needs before its headers are kept without bound.
    pub minimum_chain_work: ChainWork,
    /// The most headers kept below it.
    pub budget_headers: usize,
    /// Where the messages of headers end on the chain expected, as far as it is known before
    /// ([`known_message_ends`]): what to ask for next, never what to believe.
    pub known_message_ends: &'static [BlockHash],
}

impl LowWorkGuard {
    /// The chain's own floor and budget.
    #[must_use]
    pub fn for_chain(chain: ChainName) -> LowWorkGuard {
        LowWorkGuard {
            minimum_chain_work: chain.minimum_chain_work(),
            budget_headers: chain.low_work_header_budget(),
            known_message_ends: known_message_ends(chain),
        }
    }

    /// The same budget, under the floor `minimum_chain_work`.
    #[must_use]
    pub fn with_minimum(self, minimum_chain_work: ChainWork) -> LowWorkGuard {
        LowWorkGuard {
            minimum_chain_work,
            ..self
        }
    }

    /// No floor: every chain has enough work.
    pub const NONE: LowWorkGuard = LowWorkGuard {
        minimum_chain_work: ChainWork::ZERO,
        budget_headers: usize::MAX,
        known_message_ends: &[],
    };
}

/// The work of every header of `chain`, the genesis block's included, as the tree of headers counts it: a minimum asked by the operator
/// is reached at the same block as on any other node.
#[must_use]
pub fn work_of_chain(chain: &HeaderChain) -> ChainWork {
    work_between(chain, 0, chain.tip_height())
}

/// The work of the headers of `chain` from `first_height` to `last_height`.
#[must_use]
pub fn work_between(chain: &HeaderChain, first_height: u32, last_height: u32) -> ChainWork {
    let mut total = ChainWork::ZERO;
    for height in first_height..=last_height {
        let Some(header) = chain.header_at(height) else {
            break;
        };
        total = total.saturating_add(work_of_header(header));
    }
    total
}

fn work_of_header(header: &BlockHeader) -> ChainWork {
    ChainWork::of_bits(header.bits)
}

#[cfg(test)]
mod tests {
    use super::{ChainWork, LowWorkGuard, TESTNET4_MINIMUM_WORK_HEIGHT};
    use crate::chain::ChainName;

    /// The work of a difficulty-1 header.
    const DIFFICULTY_ONE_WORK: u128 = 4_295_032_833;

    #[test]
    fn passing_a_difficulty_one_header_proves_the_known_work() {
        assert_eq!(
            ChainWork::of_bits(0x1d00_ffff).as_u128(),
            DIFFICULTY_ONE_WORK
        );
    }

    #[test]
    fn passing_a_regtest_header_proves_two() {
        assert_eq!(ChainWork::of_bits(0x207f_ffff).as_u128(), 2);
    }

    #[test]
    fn breaking_a_negative_or_zero_target_proves_no_work() {
        assert_eq!(ChainWork::of_bits(0x1d80_ffff), ChainWork::ZERO);
        assert_eq!(ChainWork::of_bits(0x1d00_0000), ChainWork::ZERO);
    }

    #[test]
    fn neutral_regtest_has_no_floor() {
        assert_eq!(
            LowWorkGuard::for_chain(ChainName::Regtest).minimum_chain_work,
            ChainWork::ZERO
        );
    }

    /// A work written in hexadecimal reads back, with the zeros before it or without.
    #[test]
    fn inverse_a_work_written_in_hexadecimal_reads_back() {
        let work = ChainName::Testnet4.minimum_chain_work();
        let short_text = format!("{:x}", work.as_u128());
        let full_text = format!("0x{:064x}", work.as_u128());

        assert_eq!(ChainWork::from_operator_hex(&short_text), Some(work));
        assert_eq!(ChainWork::from_operator_hex(&full_text), Some(work));
    }

    /// The texts that nodes take for a number of 256 bits, and those they refuse: 64 digits at most, `0x` once, and no space.
    #[test]
    fn breaking_every_known_number_in_hexadecimal_is_read_or_refused() {
        let known = [
            ("", 0),
            ("0x", 0),
            ("0", 0),
            ("00", 0),
            ("1", 1),
            ("0x10", 0x10),
            ("10", 0x10),
            ("0xFf", 0xff),
            ("Ff", 0xff),
        ];
        for (text, value) in known {
            let expected = Some(ChainWork::from_u128(value));
            assert_eq!(ChainWork::from_operator_hex(text), expected, "{text:?}");
        }
        let longest = "0123456789abcdef0123456789abcdef0123456789ABDCEF0123456789ABCDEF";
        let with_prefix = format!("0x{longest}");
        for text in [longest, &with_prefix] {
            let most = Some(ChainWork::from_u128(u128::MAX));
            assert_eq!(ChainWork::from_operator_hex(text), most);
        }

        let mut refused: Vec<String> = ["0x0 ", " 0x0", "0x 0", " ", "0x0ga", "x0", "0x0x00"]
            .map(str::to_owned)
            .into();
        refused.push(format!("{longest}0"));
        for end in ["a", " ", "z"] {
            refused.push(format!("{with_prefix}{end}"));
        }
        for text in refused {
            assert_eq!(ChainWork::from_operator_hex(&text), None, "{text:?}");
        }
    }

    /// Another floor changes the floor alone; a work past 128 bits stays above every chain's.
    #[test]
    fn derived_another_minimum_keeps_the_budget_and_saturates() {
        let chain_guard = LowWorkGuard::for_chain(ChainName::Testnet4);
        let lowered = chain_guard.with_minimum(ChainWork::ZERO);
        let past_128_bits = format!("1{}", "0".repeat(32));

        assert_eq!(lowered.minimum_chain_work, ChainWork::ZERO);
        assert_eq!(lowered.budget_headers, chain_guard.budget_headers);
        assert_eq!(
            ChainWork::from_operator_hex(&past_128_bits),
            Some(ChainWork::from_u128(u128::MAX))
        );
    }

    /// Halving the target doubles the work: the other direction of the same quotient.
    #[test]
    fn inverse_a_target_half_as_large_proves_twice_the_work() {
        let work = ChainWork::of_bits(0x1d00_ffff).as_u128();
        let half_target_work = ChainWork::of_bits(0x1c7f_ff80).as_u128();

        assert_eq!(half_target_work, 2 * work);
    }

    /// Testnet4's budget lets its honest chain reach the minimum work, and the minimum is above
    /// what all minimum-difficulty headers since its genesis block could prove.
    #[test]
    fn derived_testnet4s_budget_and_floor_fit_its_chain() {
        let guard = LowWorkGuard::for_chain(ChainName::Testnet4);
        let twenty_minute_headers_since_genesis: u128 = 3 * 24 * 365 * 3;

        assert!(guard.budget_headers > TESTNET4_MINIMUM_WORK_HEIGHT);
        assert!(
            guard.minimum_chain_work.as_u128()
                > twenty_minute_headers_since_genesis * DIFFICULTY_ONE_WORK
        );
    }

    /// The minimum work read from the `consensus` crate's parameters is the one the node writes for
    /// testnet4, and the budget is twice its assumed-valid height.
    #[test]
    fn derived_the_floor_and_budget_come_from_the_chain_parameters() {
        assert_eq!(
            ChainName::Testnet4.minimum_chain_work().as_u128(),
            0x0e34_6a55_8455_ade8_eca9
        );
        assert_eq!(
            ChainName::Mainnet.minimum_chain_work().as_u128(),
            0x0001_45ec_036a_cc5b_a740_052a_f1a0
        );
        let testnet4_height = ChainName::Testnet4
            .parameters()
            .assumed_valid_block()
            .unwrap()
            .height
            .value();
        assert_eq!(
            usize::try_from(testnet4_height).unwrap(),
            TESTNET4_MINIMUM_WORK_HEIGHT
        );
        assert_eq!(ChainName::Regtest.low_work_header_budget(), usize::MAX);
    }

    #[test]
    fn breaking_a_work_past_128_bits_saturates_instead_of_wrapping() {
        let mut bytes = [0_u8; 32];
        bytes[15] = 1;
        let work = super::chain_work_of(bitcoin2050_consensus::U256::from_big_endian_bytes(bytes));
        assert_eq!(work.as_u128(), u128::MAX);
    }
}
