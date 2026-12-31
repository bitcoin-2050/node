//! The numbers that the programs of others count on, written out: changed here, they would change on both sides of every other test at once, and only
//! the others would no longer be understood.

use bitcoin2050::address_relay::MAX_ADDRESSES_TO_SEND;
use bitcoin2050::bloom_filter::FILTER_SERVICE;
use bitcoin2050::chain::ChainName;
use bitcoin2050::fee_estimation::mempool_policy::MEMPOOL_ESTIMATOR_MAX_TARGET;
use bitcoin2050::mempool::options::DEFAULT_WALLET_PACKAGE_LIMITS;
use bitcoin2050::mining::parameters::template_parameters;

/// A light wallet looks for this bit (BIP 111), and an `addr` message of more addresses than this ends the connection.
#[test]
fn derived_what_the_peers_read_is_written_as_they_read_it() {
    assert_eq!(FILTER_SERVICE.bits(), 0b100);
    assert_eq!(MAX_ADDRESSES_TO_SEND, 1_000);
}

/// The blocks of a period of 2,016 that must signal a new rule: 90 %, and 75 % on testnet4.
#[test]
fn derived_a_rule_locks_in_with_the_blocks_that_the_others_ask() {
    let thresholds = [ChainName::Mainnet, ChainName::Signet, ChainName::Testnet4].map(|chain| {
        let deployments = template_parameters(chain).deployments;
        let blocks = deployments.iter().map(|rule| rule.threshold_blocks);
        blocks.collect::<Vec<u32>>()
    });

    assert_eq!(thresholds, [vec![1_815], vec![1_815], vec![1_512]]);
}

/// The other nodes take no longer chain of payments that wait than twenty-five, and the mempool alone says no price further than two blocks.
#[test]
fn derived_what_a_wallet_counts_on_is_what_the_others_do() {
    assert_eq!(DEFAULT_WALLET_PACKAGE_LIMITS, (25, 25));
    assert_eq!(MEMPOOL_ESTIMATOR_MAX_TARGET, 2);
}
