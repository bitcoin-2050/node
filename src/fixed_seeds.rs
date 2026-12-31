//! The addresses written in the program, for the day when nobody else gives the node any (`-fixedseeds`): nodes that ours connected to by
//! themselves in the days before the list was made, one for each range of the Internet.

use crate::chain::ChainName;
use crate::peer_endpoint::PeerEndpoint;

/// One address and its port on each line.
const OF_THE_MAIN_NETWORK: &str = include_str!("fixed_seeds/main.txt");

/// Whether they are used.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum FixedSeeding {
    #[default]
    Off,
    /// When a network that the node reaches has no address, a minute after the start: at once when nobody else is asked for any.
    WhenNobodyElseGives,
}

/// Those of `chain`; none for a network whose nodes ours do not follow.
#[must_use]
pub fn fixed_seeds_of(chain: ChainName) -> Vec<PeerEndpoint> {
    if chain != ChainName::Mainnet {
        return Vec::new();
    }
    let lines = OF_THE_MAIN_NETWORK.lines();
    lines.filter_map(|line| line.parse().ok()).collect()
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn passing_each_line_of_the_list_is_an_address() {
        let line_count = OF_THE_MAIN_NETWORK.lines().count();
        assert_eq!(fixed_seeds_of(ChainName::Mainnet).len(), line_count);
        assert!(line_count >= 100, "{line_count}");
    }

    /// Nobody holds a part of the list with machines of one place, and a node dials none of its neighbours.
    #[test]
    fn breaking_no_two_addresses_are_of_one_range_and_none_is_private() {
        let mut ranges = HashSet::new();
        for address in fixed_seeds_of(ChainName::Mainnet) {
            assert!(address.host().is_routable(), "{address}");
            assert!(ranges.insert(address.host().net_group()), "{address}");
        }
    }

    #[test]
    fn neutral_a_network_that_ours_do_not_follow_has_none() {
        for chain in [ChainName::Testnet4, ChainName::Signet, ChainName::Regtest] {
            assert_eq!(fixed_seeds_of(chain).len(), 0, "{chain}");
        }
    }

    #[test]
    fn derived_each_address_has_the_usual_port() {
        let port = ChainName::Mainnet.default_port();
        for address in fixed_seeds_of(ChainName::Mainnet) {
            assert_eq!(address.port(), port, "{address}");
        }
    }
}
