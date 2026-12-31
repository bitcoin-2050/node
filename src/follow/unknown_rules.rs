//! The rules that miners signal and put in force (BIP9), and that this node does not know: what it takes for a good block may
//! not be one for the others any more. The operator is told, and looks for a newer version.

use bitcoin2050_primitives::BlockHash;

use crate::active_chain::ActiveChain;
use crate::chain::ChainName;

/// The version bits looked at, from the lowest: the higher ones are left to the miners (BIP320), or were used by devices as
/// they liked.
const WATCHED_BIT_COUNT: usize = 5;
const TOP_BITS: u32 = 0x2000_0000;
const TOP_BITS_MASK: u32 = 0xe000_0000;
/// Nine blocks out of ten in a period of the main chain, as for the last rule put in force this way (BIP341).
const MAINNET_THRESHOLD_BLOCKS: u32 = 1_815;
/// The last rule known here that was signalled was in force from block 709,632: one period later, nobody signals it any more.
const MAINNET_FIRST_WATCHED_HEIGHT: u32 = 711_648;
/// The same on testnet3, where that rule was in force from block 2,011,968.
const TESTNET3_FIRST_WATCHED_HEIGHT: u32 = 2_013_984;

/// How far a rule is, for the blocks after a period.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum RuleState {
    #[default]
    Signalled,
    /// Enough blocks signalled it: it is in force after one more period.
    LockedIn,
    InForce,
}

impl RuleState {
    fn after_a_period(self, has_enough_signals: bool) -> RuleState {
        match self {
            RuleState::Signalled if has_enough_signals => RuleState::LockedIn,
            RuleState::Signalled => RuleState::Signalled,
            RuleState::LockedIn | RuleState::InForce => RuleState::InForce,
        }
    }
}

/// How a chain counts the signals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Counting {
    period_blocks: u32,
    threshold_blocks: u32,
    first_watched_height: u32,
}

impl Counting {
    fn of_chain(chain: ChainName) -> Counting {
        let network = chain.parameters().consensus();
        let period_blocks = network.difficulty_adjustment_interval_blocks().get();
        if chain == ChainName::Mainnet {
            return Counting {
                period_blocks,
                threshold_blocks: MAINNET_THRESHOLD_BLOCKS,
                first_watched_height: MAINNET_FIRST_WATCHED_HEIGHT,
            };
        }
        let first_watched_height = if chain == ChainName::Testnet3 {
            TESTNET3_FIRST_WATCHED_HEIGHT
        } else {
            0
        };
        Counting {
            period_blocks,
            // Three blocks out of four, as BIP9 suggests for the chains made for tests.
            threshold_blocks: period_blocks.saturating_mul(3) / 4,
            first_watched_height,
        }
    }
}

/// What the whole periods of the chain say, each read once.
#[derive(Debug)]
pub(super) struct UnknownRules {
    counting: Counting,
    states: [RuleState; WATCHED_BIT_COUNT],
    /// The periods read, from the first of the chain, and the last block of the last one: should it leave the chain, all is
    /// read again.
    periods_read: u32,
    last_block_read: Option<BlockHash>,
}

impl UnknownRules {
    pub(super) fn of_chain(chain: ChainName) -> UnknownRules {
        UnknownRules::counted_by(Counting::of_chain(chain))
    }

    fn counted_by(counting: Counting) -> UnknownRules {
        UnknownRules {
            counting,
            states: [RuleState::default(); WATCHED_BIT_COUNT],
            periods_read: 0,
            last_block_read: None,
        }
    }

    /// The bits of the rules in force for the block after the tip of `active`.
    pub(super) fn in_force_after(&mut self, active: &ActiveChain) -> Vec<u8> {
        self.start_again_on_another_branch(active);
        let block_count = active
            .tip()
            .map_or(0, |_| active.tip_height().saturating_add(1));
        while self
            .first_height_unread()
            .saturating_add(self.counting.period_blocks)
            <= block_count
        {
            self.read_the_next_period(active);
        }
        let bits = (0..).zip(self.states);
        bits.filter(|(_, state)| *state == RuleState::InForce)
            .map(|(bit, _)| bit)
            .collect()
    }

    fn first_height_unread(&self) -> u32 {
        self.periods_read
            .saturating_mul(self.counting.period_blocks)
    }

    fn start_again_on_another_branch(&mut self, active: &ActiveChain) {
        let Some(last_height_read) = self.first_height_unread().checked_sub(1) else {
            return;
        };
        if active.hash_at(last_height_read) != self.last_block_read {
            *self = UnknownRules::counted_by(self.counting);
        }
    }

    fn read_the_next_period(&mut self, active: &ActiveChain) {
        let first_height = self.first_height_unread();
        let past_height = first_height.saturating_add(self.counting.period_blocks);
        // Nobody signals in the first period of a chain: the vote opens at its end.
        let is_watched = first_height > 0 && first_height >= self.counting.first_watched_height;
        let signal_counts = if is_watched {
            count_signals(active, first_height..past_height)
        } else {
            [0; WATCHED_BIT_COUNT]
        };
        for (state, signal_count) in self.states.iter_mut().zip(signal_counts) {
            *state = state.after_a_period(signal_count >= self.counting.threshold_blocks);
        }
        self.periods_read = self.periods_read.saturating_add(1);
        self.last_block_read = active.hash_at(past_height.saturating_sub(1));
    }
}

/// How many of the blocks of `heights` signal each bit.
fn count_signals(active: &ActiveChain, heights: std::ops::Range<u32>) -> [u32; WATCHED_BIT_COUNT] {
    let mut counts = [0_u32; WATCHED_BIT_COUNT];
    for header in heights.filter_map(|height| active.header_at(height)) {
        let version = header.version.cast_unsigned();
        if version & TOP_BITS_MASK != TOP_BITS {
            continue;
        }
        for (bit, count) in counts.iter_mut().enumerate() {
            *count = count.saturating_add(version >> bit & 1);
        }
    }
    counts
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{BlockHeader, Hash256, MerkleRoot};

    use super::*;

    const COUNTING: Counting = Counting {
        period_blocks: 10,
        threshold_blocks: 8,
        first_watched_height: 0,
    };
    const NOTHING: i32 = 0x2000_0000;
    const THIRD_BIT: i32 = 0x2000_0008;

    /// Adds one period of blocks, `signal_count` of them with `version`.
    fn add_period(chain: &mut ActiveChain, version: i32, signal_count: usize) {
        for position in 0..10 {
            let previous_block_hash = chain
                .tip()
                .map_or(BlockHash::from_hash(Hash256::ZERO), |tip| tip.block_hash);
            chain.push(BlockHeader {
                version: if position < signal_count {
                    version
                } else {
                    NOTHING
                },
                previous_block_hash,
                merkle_root: MerkleRoot::from_hash(Hash256::ZERO),
                time: chain.tip_height(),
                bits: 0x207f_ffff,
                nonce: 0,
            });
        }
    }

    fn chain_of(periods: &[(i32, usize)]) -> ActiveChain {
        let mut chain = ActiveChain::default();
        add_period(&mut chain, NOTHING, 0);
        for (version, signal_count) in periods {
            add_period(&mut chain, *version, *signal_count);
        }
        chain
    }

    #[test]
    fn passing_a_rule_is_in_force_one_period_after_enough_signals() {
        let mut rules = UnknownRules::counted_by(COUNTING);
        let mut chain = chain_of(&[(THIRD_BIT, 8)]);
        assert_eq!(rules.in_force_after(&chain), [0_u8; 0]);

        add_period(&mut chain, NOTHING, 0);

        assert_eq!(rules.in_force_after(&chain), [3]);
        add_period(&mut chain, NOTHING, 0);
        assert_eq!(rules.in_force_after(&chain), [3]);
    }

    /// One signal short, a signal without the top bits, and a bit that nobody watches.
    #[test]
    fn breaking_what_is_no_signal_puts_nothing_in_force() {
        const WITHOUT_THE_TOP_BITS: i32 = 0x0000_0008;
        const UNWATCHED_BIT: i32 = 0x2000_0020;
        for (version, signal_count) in [
            (THIRD_BIT, 7),
            (WITHOUT_THE_TOP_BITS, 10),
            (UNWATCHED_BIT, 10),
        ] {
            let chain = chain_of(&[(version, signal_count), (NOTHING, 0)]);
            let mut rules = UnknownRules::counted_by(COUNTING);
            assert_eq!(rules.in_force_after(&chain), [0_u8; 0], "{version:#x}");
        }
    }

    /// The signals of the rules known here, before the first height watched, say nothing.
    #[test]
    fn neutral_the_signals_of_known_rules_are_passed_over() {
        let chain = chain_of(&[(THIRD_BIT, 10), (NOTHING, 0)]);
        let watched_later = Counting {
            first_watched_height: 20,
            ..COUNTING
        };
        let mut rules = UnknownRules::counted_by(watched_later);
        assert_eq!(rules.in_force_after(&chain), [0_u8; 0]);
    }

    /// The branch that signalled is left for another, which did not.
    #[test]
    fn inverse_a_branch_left_takes_its_rules_with_it() {
        let mut rules = UnknownRules::counted_by(COUNTING);
        let signalling = chain_of(&[(THIRD_BIT, 10), (NOTHING, 0)]);
        assert_eq!(rules.in_force_after(&signalling), [3]);

        let silent = chain_of(&[(NOTHING, 0), (NOTHING, 0), (NOTHING, 0)]);

        assert_eq!(rules.in_force_after(&silent), [0_u8; 0]);
    }

    /// Read block after block, or all at once: the same rules.
    #[test]
    fn derived_the_order_of_reading_changes_nothing() {
        let periods = [(THIRD_BIT, 9), (THIRD_BIT, 2), (NOTHING, 0)];
        let mut step_by_step = UnknownRules::counted_by(COUNTING);
        for count in 0..periods.len() {
            step_by_step.in_force_after(&chain_of(&periods[..count]));
        }
        let whole = chain_of(&periods);

        let mut at_once = UnknownRules::counted_by(COUNTING);

        assert_eq!(
            step_by_step.in_force_after(&whole),
            at_once.in_force_after(&whole)
        );
        assert_eq!(at_once.in_force_after(&whole), [3]);
    }

    #[test]
    fn derived_each_chain_counts_over_its_own_periods() {
        let main = Counting::of_chain(ChainName::Mainnet);
        assert_eq!((main.period_blocks, main.threshold_blocks), (2_016, 1_815));
        assert_eq!(main.first_watched_height % main.period_blocks, 0);
        let regtest = Counting::of_chain(ChainName::Regtest);
        assert_eq!(
            (regtest.period_blocks, regtest.threshold_blocks),
            (144, 108)
        );
    }

    /// On the two chains whose miners signalled a rule known here, from one period after it was in force; on the others, from the first block.
    #[test]
    fn derived_each_chain_is_watched_from_a_height_of_its_own() {
        let first_watched = |chain| Counting::of_chain(chain).first_watched_height;

        assert_eq!(first_watched(ChainName::Mainnet), 711_648);
        assert_eq!(first_watched(ChainName::Testnet3), 2_013_984);
        for chain in [ChainName::Testnet4, ChainName::Signet, ChainName::Regtest] {
            assert_eq!(first_watched(chain), 0, "{chain:?}");
        }
    }
}
