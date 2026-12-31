//! The refusals of the relay policy that no other test reaches, each by its exact reason and with the bound it stands on.

use bitcoin2050_primitives::{SerializedAmount, Transaction, TransactionOutput, Witness};

use super::Mempool;
use super::accept::{AcceptArguments, AcceptFailure, Accepted, ReplacementPolicy};
use super::fee_rate::FeeRate;
use super::options::{MempoolOptions, Standardness};
use super::reject::RejectReason;
use crate::test_mempool::{
    FEE_SATS, NOW_SECONDS, TEST_COIN_VALUE_SATS, TestChain, accept, bytes_of, confirmed_outpoint,
    context_on, spending, witness_script_hash_output,
};

/// Counted for twenty signatures where no number of keys stands before it.
const OP_CHECKMULTISIG: u8 = 0xae;
const OP_RETURN: u8 = 0x6a;
const OP_FALSE: u8 = 0x00;
const OP_TRUE: u8 = 0x51;
const OP_IF: u8 = 0x63;
const OP_ENDIF: u8 = 0x68;
const OP_DROP: u8 = 0x75;

fn payment() -> Transaction {
    spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - FEE_SATS])
}

/// A chain with `count` coins that the witness script `script` locks.
fn chain_locked_by(script: &[u8], count: u8) -> TestChain {
    let mut chain = TestChain::with_coins(count);
    for coin in chain.coins.values_mut() {
        coin.script_pubkey = witness_script_hash_output(script);
    }
    chain
}

fn refusal_of(outcome: Result<Accepted, AcceptFailure>) -> Option<RejectReason> {
    match outcome {
        Ok(_) => None,
        Err(AcceptFailure::Rejected(rejection)) => Some(rejection.reason),
        Err(AcceptFailure::Fault(fault)) => panic!("fault: {fault:?}"),
    }
}

/// What an empty mempool says of `transaction`.
fn judged(chain: &TestChain, transaction: &Transaction) -> Option<RejectReason> {
    let mut mempool = Mempool::new(MempoolOptions::default());
    refusal_of(accept(&mut mempool, chain, transaction))
}

fn accept_with(mempool: &mut Mempool, arguments: &AcceptArguments) -> Option<RejectReason> {
    let chain = TestChain::with_coins(1);
    let transaction = payment();
    let bytes = bytes_of(&transaction);
    refusal_of(mempool.accept_transaction(transaction, bytes, context_on(&chain), arguments))
}

/// Dust is let through only by a transaction that pays nothing, for its child to spend it.
#[test]
fn breaking_dust_beside_a_fee_is_refused() {
    let chain = TestChain::with_coins(1);
    let rest = TEST_COIN_VALUE_SATS - FEE_SATS - 100;
    let with_dust = spending(&[confirmed_outpoint(0)], &[rest, 100]);

    assert_eq!(judged(&chain, &with_dust), Some(RejectReason::DustWithFee));
    assert_eq!(judged(&chain, &payment()), None);
}

/// A payment from a coin that asks for one item, whatever it holds: `OP_DROP OP_TRUE`.
fn payment_with_an_item_of(size: usize) -> (TestChain, Transaction) {
    let script = vec![OP_DROP, OP_TRUE];
    let chain = chain_locked_by(&script, 1);
    let mut transaction = payment();
    transaction.inputs[0].witness = Witness::from_items(vec![vec![1; size], script]);
    (chain, transaction)
}

/// An item of a witness takes eighty bytes at most.
#[test]
fn breaking_a_witness_item_past_eighty_bytes_is_refused() {
    let (chain, too_long) = payment_with_an_item_of(81);
    assert_eq!(
        judged(&chain, &too_long),
        Some(RejectReason::NonStandardWitness)
    );

    let (chain_of_the_longest, longest) = payment_with_an_item_of(80);
    assert_eq!(judged(&chain_of_the_longest, &longest), None);
}

/// Sixteen thousand signature operations are the most. Each coin here counts for 3,980 of them, in a branch that is never run.
#[test]
fn breaking_too_many_signature_operations_are_refused() {
    const OPERATIONS_OF_A_COIN: usize = 199;
    let mut script = vec![OP_FALSE, OP_IF];
    script.extend([OP_CHECKMULTISIG; OPERATIONS_OF_A_COIN]);
    script.extend([OP_ENDIF, OP_TRUE]);
    let spending_coins = |count: u8| {
        let chain = chain_locked_by(&script, count);
        let spent: Vec<_> = (0..count).map(confirmed_outpoint).collect();
        // The rest pays for the size, which counts them too.
        let mut transaction = spending(&spent, &[1_000]);
        for input in &mut transaction.inputs {
            input.witness = Witness::from_items(vec![script.clone()]);
        }
        judged(&chain, &transaction)
    };

    let too_many = RejectReason::TooManySigops { sigop_cost: 19_900 };
    assert_eq!(spending_coins(5), Some(too_many));
    assert_eq!(spending_coins(4), None);
}

/// Four times its bytes without the witness, past the weight of a whole block.
#[test]
fn breaking_a_transaction_that_no_block_could_hold_is_refused() {
    let chain = TestChain::with_coins(1);
    let mut transaction = payment();
    let mut script = vec![OP_TRUE; 1_000_000];
    script[0] = OP_RETURN;
    transaction.outputs.push(TransactionOutput {
        value: SerializedAmount(0),
        script_pubkey: script.into(),
    });

    assert_eq!(judged(&chain, &transaction), Some(RejectReason::Oversize));
}

/// Where a replacement is not allowed, whatever the fee, the first to come stays.
#[test]
fn breaking_a_replacement_where_none_is_allowed_is_refused() {
    let chain = TestChain::with_coins(1);
    let mut mempool = Mempool::new(MempoolOptions::default());
    let first = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - 300]);
    accept(&mut mempool, &chain, &first).unwrap();
    let no_replacement = AcceptArguments {
        replacement: ReplacementPolicy::Disallowed,
        ..AcceptArguments::single(NOW_SECONDS)
    };

    let refused = accept_with(&mut mempool, &no_replacement);

    assert_eq!(refused, Some(RejectReason::ReplacementDisallowed));
    assert!(mempool.contains_txid(&first.identifiers().txid));
    let allowed = accept_with(&mut mempool, &AcceptArguments::single(NOW_SECONDS));
    assert_eq!(allowed, None);
}

/// The fee that a client says it will not go past.
#[test]
fn breaking_a_fee_past_what_the_client_allows_is_refused() {
    let with_most = |sats_per_kilo_vbyte: i64| AcceptArguments {
        client_max_fee_rate: Some(FeeRate::per_kilo_vbyte(sats_per_kilo_vbyte)),
        ..AcceptArguments::single(NOW_SECONDS)
    };
    let mut mempool = Mempool::new(MempoolOptions::default());

    // A thousand satoshis for 96 bytes: 10,417 for a thousand.
    let refused = accept_with(&mut mempool, &with_most(10_000));

    assert_eq!(refused, Some(RejectReason::MaxFeeRateExceeded));
    assert_eq!(mempool.len(), 0);
    assert_eq!(accept_with(&mut mempool, &with_most(11_000)), None);
}

/// What the mempool refuses for its policy alone, it takes when it is told to: no rule of the blocks forbids it.
#[test]
fn neutral_a_witness_that_is_not_standard_is_taken_where_the_standard_is_not_asked_for() {
    let (chain, transaction) = payment_with_an_item_of(81);
    let mut mempool = Mempool::new(MempoolOptions {
        standardness: Standardness::NotRequired,
        ..MempoolOptions::default()
    });

    assert_eq!(refusal_of(accept(&mut mempool, &chain, &transaction)), None);
}
