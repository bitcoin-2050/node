//! A template that is no valid block: the words of its refusal are those every node gives a block for the rule, and name the
//! payment at fault.

use bitcoin2050_block_template::ValidityError;
use bitcoin2050_consensus::UnixTimeSeconds;
use bitcoin2050_primitives::Transaction;
use bitcoin2050_validation::prepared_set::PreparedSet;

use super::after_block_tests::{TIP_HEIGHT, regtest_chain};
use super::node_chain::NodeTemplateChain;
use super::proposal::invalid_template;
use super::{MiningError, MiningService};
use crate::chain::ChainName;
use crate::mempool::Mempool;
use crate::mempool::options::MempoolOptions;
use crate::mempool::service::SharedMempool;
use crate::test_mempool::{
    NOW_SECONDS, TEST_COIN_VALUE_SATS, TestChain, accept, add_coinbase_coin, confirmed_outpoint,
    spending,
};

const HIGH_FEE_SATS: u64 = 5_000;
const LOW_FEE_SATS: u64 = 1_000;

fn paying(outpoint: bitcoin2050_primitives::OutPoint, fee_sats: u64) -> Transaction {
    spending(&[outpoint], &[TEST_COIN_VALUE_SATS - fee_sats])
}

/// What a service whose mempool holds `payments`, taken on `coins`, says when a template is asked for on a lower chain.
fn refusal_on_the_lower_chain(coins: &TestChain, payments: &[Transaction]) -> Option<MiningError> {
    let mut mempool = Mempool::new(MempoolOptions::default());
    for payment in payments {
        accept(&mut mempool, coins, payment).unwrap();
    }
    let service = MiningService::new(ChainName::Regtest, Some(SharedMempool::new(mempool)));
    let active = regtest_chain();
    let set = PreparedSet::with_capacity(0);
    let chain = NodeTemplateChain::new(service.parameters(), &active, &set);
    service
        .refresh_template(&chain, UnixTimeSeconds::new(NOW_SECONDS))
        .err()
}

/// The second payment spends a reward that is not old enough on this chain: it is the one named, and not the first.
#[test]
fn breaking_a_payment_that_the_next_block_cannot_hold_is_named() {
    const DEPTH: u32 = 51;
    let mut coins = TestChain::with_coins(1);
    let reward = add_coinbase_coin(&mut coins, 0, TIP_HEIGHT + 1 - DEPTH);
    let good = paying(confirmed_outpoint(0), HIGH_FEE_SATS);
    let too_early = paying(reward, LOW_FEE_SATS);

    let refusal = refusal_on_the_lower_chain(&coins, &[good, too_early.clone()]);

    let expected = format!(
        "TestBlockValidity failed: bad-txns-premature-spend-of-coinbase, tried to spend coinbase at depth {DEPTH} in transaction {}",
        too_early.identifiers().txid
    );
    assert_eq!(refusal, Some(MiningError::Template(expected)));
}

#[test]
fn neutral_payments_that_the_next_block_can_hold_have_no_refusal() {
    let coins = TestChain::with_coins(2);
    let payments = [0, 1].map(|index| paying(confirmed_outpoint(index), HIGH_FEE_SATS));

    assert_eq!(refusal_on_the_lower_chain(&coins, &payments), None);
}

#[test]
fn derived_every_refusal_says_the_reason_then_its_detail_if_it_has_one() {
    let payment = paying(confirmed_outpoint(0), HIGH_FEE_SATS);
    let txid = payment.identifiers().txid;
    let refusals = [
        (
            ValidityError::Weight,
            None,
            "bad-blk-weight, ContextualCheckBlock : weight limit failed".to_owned(),
        ),
        (
            ValidityError::SigopCost,
            None,
            "bad-blk-sigops, too many sigops".to_owned(),
        ),
        (
            ValidityError::NonFinal { position: 1 },
            Some(&payment),
            "bad-txns-nonfinal, non-final transaction".to_owned(),
        ),
        (
            ValidityError::MissingInput {
                position: 1,
                outpoint: confirmed_outpoint(0),
            },
            Some(&payment),
            format!(
                "bad-txns-inputs-missingorspent, CheckTxInputs: inputs missing/spent in transaction {txid}"
            ),
        ),
        (
            ValidityError::NotOnTip,
            None,
            "inconclusive-not-best-prevblk".to_owned(),
        ),
        (
            ValidityError::ChainContext,
            None,
            "the chain state lacks an ancestor".to_owned(),
        ),
    ];

    for (error, refused, words) in refusals {
        let expected = format!("TestBlockValidity failed: {words}");
        assert_eq!(
            invalid_template(&error, refused),
            MiningError::Template(expected)
        );
    }
}
