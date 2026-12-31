//! The header rules of the `consensus` crate behind the node's seam, [`HeaderContextCheck`].

use bitcoin2050_consensus::{
    AncestorHeader, BlockHeight, HeaderAncestry, HeaderCheckError, HeaderContext,
    NetworkParameters, UnixTimeSeconds, check_header,
};
use bitcoin2050_p2p::header_chain::HeaderChain;
use bitcoin2050_primitives::BlockHeader;

use crate::branch_ancestry::BranchAncestry;
use crate::chain::ChainName;
use crate::header_sync::{HeaderContextCheck, HeaderContextRefusal, VerdictPermanence};

/// The clock the future-time rule reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeClock {
    /// The operating system's clock, unless a test set another time ([`crate::clock`]).
    System,
    /// A fixed time, for tests that must not depend on the clock.
    Fixed(UnixTimeSeconds),
}

impl NodeClock {
    /// The time now. A system clock before the Unix epoch reads as the epoch: every header then
    /// looks ahead of it, which refuses headers for a while rather than accepting any.
    #[must_use]
    pub fn now(self) -> UnixTimeSeconds {
        match self {
            NodeClock::System => UnixTimeSeconds::new(crate::clock::signed_unix_seconds()),
            NodeClock::Fixed(time) => time,
        }
    }
}

/// Every header rule of the `consensus` crate, for one chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConsensusHeaderRules {
    network: &'static NetworkParameters,
    clock: NodeClock,
}

impl ConsensusHeaderRules {
    /// The rules of `chain`, the future-time rule reading `clock`.
    #[must_use]
    pub const fn for_chain(chain: ChainName, clock: NodeClock) -> ConsensusHeaderRules {
        ConsensusHeaderRules {
            network: network_parameters_of(chain),
            clock,
        }
    }
}

/// The `consensus` crate's parameters of `chain`.
#[must_use]
pub const fn network_parameters_of(chain: ChainName) -> &'static NetworkParameters {
    chain.parameters().consensus()
}

/// The header chain as the rules read it: by height, in constant time.
pub(crate) struct ChainAncestry<'chain> {
    /// The chain read.
    pub(crate) chain: &'chain HeaderChain,
}

impl HeaderAncestry for ChainAncestry<'_> {
    fn header_at(&self, height: BlockHeight) -> Option<AncestorHeader> {
        let header = self.chain.header_at(height.value())?;
        Some(AncestorHeader::from_header(header))
    }
}

impl HeaderContextCheck for ConsensusHeaderRules {
    fn check_next_header(
        &self,
        chain: &HeaderChain,
        header: &BlockHeader,
    ) -> Result<(), HeaderContextRefusal> {
        let ancestry = ChainAncestry { chain };
        let context = HeaderContext {
            network: self.network,
            parent_height: BlockHeight::new(chain.tip_height()),
            ancestry: &ancestry,
            current_time: self.clock.now(),
        };
        check_header(header, &context).map_err(refusal_of)
    }
}

impl ConsensusHeaderRules {
    /// Every header rule on `header`, whose parent is the last header of `ancestry`: a header of a
    /// branch that may fork from the active chain, while the node follows the tip
    /// ([`crate::follow`]).
    ///
    /// # Errors
    ///
    /// [`HeaderContextRefusal`]: the rule broken, with its permanence.
    pub fn check_header_along(
        &self,
        ancestry: &BranchAncestry<'_>,
        header: &BlockHeader,
    ) -> Result<(), HeaderContextRefusal> {
        let context = HeaderContext {
            network: self.network,
            parent_height: BlockHeight::new(ancestry.last_height()),
            ancestry,
            current_time: self.clock.now(),
        };
        check_header(header, &context).map_err(refusal_of)
    }
}

/// The seam's refusal for the crate's verdict.
fn refusal_of(check_error: HeaderCheckError) -> HeaderContextRefusal {
    match check_error {
        HeaderCheckError::Invalid(violation) => {
            let permanence = if violation.is_deterministic() {
                VerdictPermanence::Permanent
            } else {
                VerdictPermanence::MayChangeWithTime
            };
            HeaderContextRefusal::RuleBroken {
                rule_identifier: violation.rule().identifier,
                reason: violation.reject_reason(),
                permanence,
            }
        }
        HeaderCheckError::Context(context_error) => HeaderContextRefusal::NoVerdict(context_error),
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_consensus::UnixTimeSeconds;
    use bitcoin2050_p2p::header_chain::HeaderChain;
    use bitcoin2050_p2p::network::Network;
    use bitcoin2050_primitives::{BlockHeader, ByteReader};

    use super::{ConsensusHeaderRules, NodeClock};
    use crate::chain::ChainName;
    use crate::header_sync::{HeaderContextCheck, HeaderContextRefusal, VerdictPermanence};

    /// Testnet4's block 1, as the dataset holds it (`consensus/tests/data/testnet4-sample.txt`,
    /// `first-block`).
    const TESTNET4_BLOCK_1_HEADER_HEX: &str = "0000002043f08bdab050e35b567c864b91f47f50ae725ae2de53bcfbbaf284da000000005c78b286f0d46ba2b8b104b6f7aec904fa0e93259e5637aaaac87d59b89d9c6160d63866ffff001da680f8ad";

    /// Long after block 1 (May 2024).
    const TODAY: UnixTimeSeconds = UnixTimeSeconds::new(1_766_000_000);

    fn testnet4_block_1() -> BlockHeader {
        let mut header_bytes = Vec::new();
        for pair in TESTNET4_BLOCK_1_HEADER_HEX.as_bytes().chunks(2) {
            let digits = std::str::from_utf8(pair).unwrap();
            header_bytes.push(u8::from_str_radix(digits, 16).unwrap());
        }
        BlockHeader::decode(&mut ByteReader::new(&header_bytes)).unwrap()
    }

    fn rules_today() -> ConsensusHeaderRules {
        ConsensusHeaderRules::for_chain(ChainName::Testnet4, NodeClock::Fixed(TODAY))
    }

    #[test]
    fn passing_testnet4_block_1_passes_every_header_rule() {
        let chain = HeaderChain::new(Network::Testnet4);

        assert_eq!(
            rules_today().check_next_header(&chain, &testnet4_block_1()),
            Ok(())
        );
    }

    #[test]
    fn breaking_block_1_with_another_time_fails_its_proof_of_work_first() {
        let chain = HeaderChain::new(Network::Testnet4);
        let mut altered = testnet4_block_1();
        altered.time = altered.time.wrapping_add(1);

        let refusal = rules_today().check_next_header(&chain, &altered);

        assert_eq!(
            refusal,
            Err(HeaderContextRefusal::RuleBroken {
                rule_identifier: "CONSENSUS-HEADER-005",
                reason: "high-hash".to_owned(),
                permanence: VerdictPermanence::Permanent,
            })
        );
    }

    /// Seen from a clock set three hours before block 1 was mined, the header is too far ahead: a
    /// verdict that changes with time, never a permanent one.
    #[test]
    fn breaking_a_header_ahead_of_the_clock_is_refused_for_now_only() {
        let chain = HeaderChain::new(Network::Testnet4);
        let header = testnet4_block_1();
        let three_hours_before = i64::from(header.time) - 3 * 3_600;
        let early_clock = NodeClock::Fixed(UnixTimeSeconds::new(three_hours_before));
        let rules = ConsensusHeaderRules::for_chain(ChainName::Testnet4, early_clock);

        assert_eq!(
            rules.check_next_header(&chain, &header),
            Err(HeaderContextRefusal::RuleBroken {
                rule_identifier: "CONSENSUS-HEADER-009",
                reason: "time-too-new".to_owned(),
                permanence: VerdictPermanence::MayChangeWithTime,
            })
        );
    }

    #[test]
    fn neutral_the_clock_does_not_change_the_verdict_on_a_past_header() {
        let chain = HeaderChain::new(Network::Testnet4);
        let later_clock = NodeClock::Fixed(UnixTimeSeconds::new(4_000_000_000));
        let later_rules = ConsensusHeaderRules::for_chain(ChainName::Testnet4, later_clock);

        assert_eq!(
            later_rules.check_next_header(&chain, &testnet4_block_1()),
            rules_today().check_next_header(&chain, &testnet4_block_1())
        );
    }

    /// The same header on another chain's rules: testnet4's block 1 does not follow regtest's
    /// genesis block in difficulty.
    #[test]
    fn inverse_testnet4_block_1_is_refused_by_regtests_rules() {
        let chain = HeaderChain::new(Network::Regtest);
        let regtest_rules =
            ConsensusHeaderRules::for_chain(ChainName::Regtest, NodeClock::Fixed(TODAY));

        let refusal = regtest_rules.check_next_header(&chain, &testnet4_block_1());

        assert!(matches!(
            refusal,
            Err(HeaderContextRefusal::RuleBroken {
                permanence: VerdictPermanence::Permanent,
                ..
            })
        ));
    }

    #[test]
    fn derived_the_system_clock_reads_after_the_testnet4_genesis_block() {
        let testnet4_genesis_time = i64::from(Network::Testnet4.genesis_header().time);

        assert!(NodeClock::System.now().seconds() > testnet4_genesis_time);
    }
}
