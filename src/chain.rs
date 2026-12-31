//! The chains the node follows, and what each layer needs to know of them: the network the peers
//! speak (the `p2p` crate) and the parameters the validation applies (the `validation` crate).

use std::fmt;
use std::str::FromStr;

use bitcoin2050_block_files::NetworkMagic;
use bitcoin2050_consensus::{ChainParameters, Network};
use bitcoin2050_p2p::network::Network as PeerNetwork;

use crate::own_chain::OwnChain;
use crate::signet_options::OwnSignet;
use crate::tuned_regtest::TunedRegtest;

/// A chain the node can follow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChainName {
    /// The main network.
    Mainnet,
    /// Testnet3, the public test chain of before testnet4.
    Testnet3,
    /// Testnet4 (BIP94), the public test chain.
    Testnet4,
    /// The default signet.
    Signet,
    /// Regression test: a private chain, for the tests.
    Regtest,
    /// Regtest under rules that start at chosen heights (`-testactivationheight`).
    TunedRegtest(TunedRegtest),
    /// Another signet than the default one, which its challenge names.
    OwnSignet(OwnSignet),
    /// A chain of one's own, which its file describes.
    Own(OwnChain),
}

impl ChainName {
    /// Every chain that a name alone is enough to follow.
    pub const ALL: [ChainName; 5] = [
        ChainName::Mainnet,
        ChainName::Testnet3,
        ChainName::Testnet4,
        ChainName::Signet,
        ChainName::Regtest,
    ];

    /// The name on the command line.
    #[must_use]
    pub const fn text(self) -> &'static str {
        match self {
            ChainName::Mainnet => "main",
            ChainName::Testnet3 => "test",
            ChainName::Testnet4 => "testnet4",
            ChainName::Signet | ChainName::OwnSignet(_) => "signet",
            ChainName::Regtest | ChainName::TunedRegtest(_) => "regtest",
            ChainName::Own(own_chain) => own_chain.name(),
        }
    }

    /// The chain's parameters beyond its consensus rules, the (the `consensus` crate's
    /// [`ChainParameters`]).
    #[must_use]
    pub const fn parameters(self) -> &'static ChainParameters {
        match self {
            ChainName::Mainnet => &ChainParameters::MAINNET,
            ChainName::Testnet3 => &ChainParameters::TESTNET3,
            ChainName::Testnet4 => &ChainParameters::TESTNET4,
            ChainName::Signet => &ChainParameters::SIGNET,
            ChainName::Regtest => &ChainParameters::REGTEST,
            ChainName::TunedRegtest(tuned) => tuned.parameters(),
            ChainName::OwnSignet(own_signet) => own_signet.parameters(),
            ChainName::Own(own_chain) => own_chain.parameters(),
        }
    }

    /// The network the peers of this chain speak: magic bytes, genesis header and proof-of-work
    /// limit.
    #[must_use]
    pub const fn p2p_network(self) -> PeerNetwork {
        match self {
            ChainName::Mainnet => PeerNetwork::Mainnet,
            ChainName::Testnet3 => PeerNetwork::Testnet3,
            ChainName::Testnet4 => PeerNetwork::Testnet4,
            ChainName::Signet => PeerNetwork::Signet,
            ChainName::Regtest | ChainName::TunedRegtest(_) => PeerNetwork::Regtest,
            ChainName::OwnSignet(own_signet) => PeerNetwork::Own(own_signet.peer_network()),
            ChainName::Own(own_chain) => PeerNetwork::Own(own_chain.peer_network()),
        }
    }

    /// Whether it is regtest, under its usual rules or others: the only chain where the options made for tests hold.
    #[must_use]
    pub const fn is_regtest(self) -> bool {
        matches!(self, ChainName::Regtest | ChainName::TunedRegtest(_))
    }

    /// Whether it is a signet (BIP325): each block carries a solution of the challenge.
    #[must_use]
    pub const fn is_signet(self) -> bool {
        self.parameters().signet_challenge().is_some()
    }

    /// The rules the validation applies on this chain.
    #[must_use]
    pub const fn rule_chain(self) -> Network {
        match self {
            ChainName::Mainnet => Network::Mainnet,
            ChainName::Testnet3 => Network::Testnet3,
            ChainName::Testnet4 => Network::Testnet4,
            ChainName::Signet | ChainName::OwnSignet(_) => Network::Signet,
            ChainName::Regtest => Network::Regtest,
            ChainName::TunedRegtest(tuned) => tuned.parameters().network(),
            ChainName::Own(own_chain) => own_chain.parameters().network(),
        }
    }

    /// The bytes that open each record of this chain's block files.
    #[must_use]
    pub fn block_file_magic(self) -> NetworkMagic {
        NetworkMagic::from_bytes(self.parameters().message_start())
    }
}

impl fmt::Display for ChainName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.text())
    }
}

/// A chain name the node does not follow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownChain {
    /// The name given.
    pub given: String,
}

impl fmt::Display for UnknownChain {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "unknown chain `{}`: the node follows main, test, testnet4, signet and regtest",
            self.given
        )
    }
}

impl std::error::Error for UnknownChain {}

impl FromStr for ChainName {
    type Err = UnknownChain;

    fn from_str(text: &str) -> Result<ChainName, UnknownChain> {
        for chain in ChainName::ALL {
            if chain.text() == text {
                return Ok(chain);
            }
        }
        Err(UnknownChain {
            given: text.to_owned(),
        })
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_block_files::NetworkMagic;
    use bitcoin2050_consensus::Network;

    use super::{ChainName, UnknownChain};

    #[test]
    fn passing_each_chain_reads_back_from_its_name() {
        for chain in ChainName::ALL {
            assert_eq!(chain.text().parse::<ChainName>(), Ok(chain));
        }
    }

    /// The mainnet is followed, with its own parameters.
    #[test]
    fn breaking_a_chain_the_node_does_not_follow_is_named_in_the_refusal() {
        assert_eq!(
            "testnet3".parse::<ChainName>(),
            Err(UnknownChain {
                given: "testnet3".to_owned()
            })
        );
        assert_eq!(
            "mainnet".parse::<ChainName>(),
            Err(UnknownChain {
                given: "mainnet".to_owned()
            })
        );
    }

    #[test]
    fn neutral_a_name_is_matched_exactly_without_case_folding() {
        assert!("Testnet4".parse::<ChainName>().is_err());
        assert!(" testnet4".parse::<ChainName>().is_err());
    }

    /// The parameters of a chain, copied here by hand: a wrong constant in the crate cannot agree
    /// with them.
    #[test]
    fn derived_the_testnet4_parameters_are_the_known_ones() {
        let parameters = ChainName::Testnet4.parameters();

        assert_eq!(parameters.network(), Network::Testnet4);
        assert_eq!(parameters.message_start(), [0x1c, 0x16, 0x3f, 0x28]);
        assert_eq!(
            parameters.genesis_block_hash().to_string(),
            "00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043"
        );
    }

    /// Its name on the command line is not that of its directory.
    #[test]
    fn derived_the_testnet3_parameters_are_the_known_ones() {
        let parameters = ChainName::Testnet3.parameters();

        assert_eq!("test".parse::<ChainName>(), Ok(ChainName::Testnet3));
        assert_eq!(parameters.network(), Network::Testnet3);
        assert_eq!(ChainName::Testnet3.rule_chain(), Network::Testnet3);
        assert_eq!(parameters.message_start(), [0x0b, 0x11, 0x09, 0x07]);
        assert_eq!(
            ChainName::Testnet3.block_file_magic(),
            NetworkMagic::TESTNET3
        );
        assert_eq!(
            parameters.genesis_block_hash().to_string(),
            "000000000933ea01ad0ee984209779baaec3ced90fa3f408719526f8d77f4943"
        );
    }

    #[test]
    fn derived_regtest_parameters_carry_its_magic_and_its_rules() {
        let parameters = ChainName::Regtest.parameters();

        assert_eq!(ChainName::Regtest.block_file_magic(), NetworkMagic::REGTEST);
        assert_eq!(parameters.network(), Network::Regtest);
        assert_eq!(
            parameters.genesis_block_hash().to_string(),
            "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"
        );
    }

    #[test]
    fn inverse_the_display_of_a_chain_is_its_command_line_name() {
        for chain in ChainName::ALL {
            assert_eq!(chain.to_string().parse::<ChainName>(), Ok(chain));
        }
    }

    /// The layers read one chain: the peers' network, the block files and the consensus parameters
    /// agree on the magic and the genesis block.
    #[test]
    fn derived_every_layer_agrees_on_each_chains_magic_and_genesis_block() {
        for chain in ChainName::ALL {
            let parameters = chain.parameters();
            assert_eq!(
                chain.p2p_network().magic().as_bytes(),
                &parameters.message_start(),
                "{chain}"
            );
            assert_eq!(
                chain.p2p_network().genesis_block_hash(),
                parameters.genesis_block_hash(),
                "{chain}"
            );
            assert_eq!(
                chain.block_file_magic().as_bytes(),
                &parameters.message_start(),
                "{chain}"
            );
        }
    }

    #[test]
    fn passing_mainnet_and_signet_read_back_from_the_names() {
        assert_eq!("main".parse::<ChainName>(), Ok(ChainName::Mainnet));
        assert_eq!("signet".parse::<ChainName>(), Ok(ChainName::Signet));
        assert_eq!(ChainName::Mainnet.rule_chain(), Network::Mainnet);
        assert_eq!(ChainName::Signet.rule_chain(), Network::Signet);
    }
}
