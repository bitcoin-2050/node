//! The rules a template follows on each chain: the consensus parameters, and the BIP9 deployments
//! miners may signal.

use std::sync::OnceLock;

use bitcoin2050_block_template::versionbits::{
    Bip9Deployment, DeploymentStart, REGTEST_TEST_DUMMY,
};
use bitcoin2050_consensus::NetworkParameters;

use crate::chain::ChainName;
use crate::deployment_options::DeploymentTimes;
use crate::header_rules::network_parameters_of;

/// What a template follows on one chain.
#[derive(Debug, Clone, Copy)]
pub struct TemplateParameters {
    /// The consensus parameters of the network.
    pub network: &'static NetworkParameters,
    /// The soft forks its miners may signal (BIP9).
    pub deployments: &'static [Bip9Deployment],
}

/// The version bit of `testdummy`, the only BIP9 deployment in 32.1.
const TEST_DUMMY_BIT: u8 = 28;
/// A period of 2,016 blocks, and the 1,815 (90 %) or 1,512 (75 %) signalling blocks the node sets
/// for `testdummy`.
const MAINNET_PERIOD_BLOCKS: u32 = 2_016;
const NINETY_PERCENT_OF_A_PERIOD_BLOCKS: u32 = 1_815;
const SEVENTY_FIVE_PERCENT_OF_A_PERIOD_BLOCKS: u32 = 1_512;

/// `testdummy`, never started, so never signalled, on the mainnet and the signet (90 %).
const NEVER_ACTIVE_TEST_DUMMY_NINETY_PERCENT: Bip9Deployment = Bip9Deployment {
    name: "testdummy",
    bit: TEST_DUMMY_BIT,
    start: DeploymentStart::Never,
    timeout_median_time: i64::MAX,
    min_activation_height: 0,
    threshold_blocks: NINETY_PERCENT_OF_A_PERIOD_BLOCKS,
    period_blocks: MAINNET_PERIOD_BLOCKS,
    is_gbt_optional_rule: true,
};

/// The same on testnet4, at 75 %.
const NEVER_ACTIVE_TEST_DUMMY_SEVENTY_FIVE_PERCENT: Bip9Deployment = Bip9Deployment {
    threshold_blocks: SEVENTY_FIVE_PERCENT_OF_A_PERIOD_BLOCKS,
    ..NEVER_ACTIVE_TEST_DUMMY_NINETY_PERCENT
};

const MAINNET_DEPLOYMENTS: [Bip9Deployment; 1] = [NEVER_ACTIVE_TEST_DUMMY_NINETY_PERCENT];
const TESTNET_DEPLOYMENTS: [Bip9Deployment; 1] = [NEVER_ACTIVE_TEST_DUMMY_SEVENTY_FIVE_PERCENT];
const SIGNET_DEPLOYMENTS: [Bip9Deployment; 1] = [NEVER_ACTIVE_TEST_DUMMY_NINETY_PERCENT];
const REGTEST_DEPLOYMENTS: [Bip9Deployment; 1] = [REGTEST_TEST_DUMMY];

/// The template rules of `chain`.
#[must_use]
pub fn template_parameters(chain: ChainName) -> TemplateParameters {
    TemplateParameters {
        network: network_parameters_of(chain),
        deployments: deployments_of(chain),
    }
}

/// The deployment with the times that the operator chose, for the one chain that this program follows from its start to its end.
static WITH_CHOSEN_TIMES: OnceLock<[Bip9Deployment; 1]> = OnceLock::new();

/// Has miners signal the deployment of `chain` at `times` (`-vbparams`): to say once, when the node starts.
pub fn choose_deployment_times(chain: ChainName, times: &DeploymentTimes) {
    let deployment = with_times(usual_deployment_of(chain), times);
    // Said twice, the first counts: blocks may already have been made with it.
    WITH_CHOSEN_TIMES.set([deployment]).ok();
}

const fn usual_deployment_of(chain: ChainName) -> Bip9Deployment {
    let [deployment] = usual_deployments_of(chain);
    *deployment
}

fn with_times(usual: Bip9Deployment, times: &DeploymentTimes) -> Bip9Deployment {
    Bip9Deployment {
        start: times.starts(),
        timeout_median_time: times.timeout,
        min_activation_height: times.first_active_height(),
        ..usual
    }
}

/// The deployment that miners may signal on `chain`, if it has one that may start.
#[must_use]
pub fn enabled_deployment_of(chain: ChainName) -> Option<Bip9Deployment> {
    let may_start = |deployment: &&Bip9Deployment| deployment.start != DeploymentStart::Never;
    deployments_of(chain).iter().find(may_start).copied()
}

fn deployments_of(chain: ChainName) -> &'static [Bip9Deployment] {
    WITH_CHOSEN_TIMES
        .get()
        .unwrap_or_else(|| usual_deployments_of(chain))
}

const fn usual_deployments_of(chain: ChainName) -> &'static [Bip9Deployment; 1] {
    match chain {
        ChainName::Mainnet => &MAINNET_DEPLOYMENTS,
        ChainName::Testnet3 | ChainName::Testnet4 => &TESTNET_DEPLOYMENTS,
        ChainName::Signet | ChainName::OwnSignet(_) | ChainName::Own(_) => &SIGNET_DEPLOYMENTS,
        ChainName::Regtest | ChainName::TunedRegtest(_) => &REGTEST_DEPLOYMENTS,
    }
}

/// Whether `chain` is a test chain: `getblocktemplate` asks a connected, synced node only on the
/// mainnet.
#[must_use]
pub fn is_test_chain(chain: ChainName) -> bool {
    match chain {
        ChainName::Mainnet => false,
        ChainName::Testnet3
        | ChainName::Testnet4
        | ChainName::Signet
        | ChainName::Regtest
        | ChainName::TunedRegtest(_)
        | ChainName::OwnSignet(_)
        | ChainName::Own(_) => true,
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_block_template::versionbits::DeploymentState;
    use bitcoin2050_consensus::{Bip30Check, BlockHeight, bip30_check};

    use super::*;

    /// `BIP34_IMPLIES_BIP30_LIMIT`: from there on, the mainnet checks BIP30 again.
    const MAINNET_BIP30_AGAIN_FROM_HEIGHT: u32 = 1_983_702;

    #[test]
    fn passing_every_chain_has_template_rules() {
        for chain in ChainName::ALL {
            let parameters = template_parameters(chain);
            assert_eq!(parameters.network.network(), chain.rule_chain());
            assert_eq!(parameters.deployments.len(), 1);
        }
    }

    #[test]
    fn breaking_testdummy_never_starts_outside_regtest() {
        for chain in [ChainName::Mainnet, ChainName::Testnet4, ChainName::Signet] {
            let deployment = template_parameters(chain).deployments[0];
            assert_eq!(deployment.start, DeploymentStart::Never);
        }
        let regtest = template_parameters(ChainName::Regtest).deployments[0];
        assert_eq!(regtest.start, DeploymentStart::AtMedianTime(0));
        assert_ne!(DeploymentState::Failed, DeploymentState::Started);
    }

    #[test]
    fn neutral_bip30_is_checked_in_every_block_of_the_test_chains() {
        for chain in [ChainName::Testnet4, ChainName::Signet, ChainName::Regtest] {
            let network = template_parameters(chain).network;
            for height in [1, 170_000] {
                let check = bip30_check(BlockHeight::new(height), network);
                assert_eq!(check, Bip30Check::Checked);
            }
        }
    }

    #[test]
    fn inverse_the_mainnet_skips_bip30_until_its_limit() {
        let network = template_parameters(ChainName::Mainnet).network;
        let below = bip30_check(BlockHeight::new(980_000), network);
        assert_ne!(below, Bip30Check::Checked);
        let from_limit = bip30_check(BlockHeight::new(MAINNET_BIP30_AGAIN_FROM_HEIGHT), network);
        assert_eq!(from_limit, Bip30Check::Checked);
    }

    #[test]
    fn derived_only_the_mainnet_is_not_a_test_chain() {
        let test_chains: Vec<ChainName> = ChainName::ALL
            .into_iter()
            .filter(|chain| is_test_chain(*chain))
            .collect();
        assert_eq!(
            test_chains,
            vec![
                ChainName::Testnet3,
                ChainName::Testnet4,
                ChainName::Signet,
                ChainName::Regtest
            ]
        );
        assert_eq!(
            template_parameters(ChainName::Testnet4).deployments[0].threshold_blocks,
            SEVENTY_FIVE_PERCENT_OF_A_PERIOD_BLOCKS
        );
    }
}
