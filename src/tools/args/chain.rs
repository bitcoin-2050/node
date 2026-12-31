//! The network that `-chain` names.

use crate::chain::ChainName;

/// The network that `name` names: `main`, `test`, `testnet4`, `signet` or `regtest`.
pub(super) fn chain_named(name: &[u8]) -> Option<ChainName> {
    ChainName::ALL
        .into_iter()
        .find(|chain| name == chain.text().as_bytes())
}

#[cfg(test)]
mod tests {
    use super::chain_named;
    use crate::chain::ChainName;
    use crate::settings::data_directory::{default_rpc_port, network_subdirectory};

    #[test]
    fn passing_every_name_reads() {
        for (name, port) in [
            ("main", 8_332),
            ("test", 18_332),
            ("testnet4", 48_332),
            ("signet", 38_332),
            ("regtest", 18_443),
        ] {
            let chain = chain_named(name.as_bytes()).unwrap();
            assert_eq!(default_rpc_port(chain), port, "{name}");
        }
    }

    #[test]
    fn breaking_an_unknown_name_reads_as_none() {
        assert_eq!(chain_named(b"testnet"), None);
        assert_eq!(chain_named(b"Main"), None);
        assert_eq!(chain_named(b""), None);
    }

    #[test]
    fn neutral_the_main_network_has_no_subdirectory() {
        assert_eq!(network_subdirectory(ChainName::Mainnet), None);
    }

    #[test]
    fn inverse_a_name_reads_back_to_its_network() {
        for chain in ChainName::ALL {
            assert_eq!(chain_named(chain.text().as_bytes()), Some(chain));
        }
    }

    #[test]
    fn derived_the_subdirectories_are_as_expected() {
        assert_eq!(network_subdirectory(ChainName::Testnet3), Some("testnet3"));
        assert_eq!(network_subdirectory(ChainName::Regtest), Some("regtest"));
    }
}
