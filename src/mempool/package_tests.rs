//! Packages: what makes one, and when a parent and the child that pays for it take the place of a payment already held.

use bitcoin2050_primitives::OutPoint;

use super::*;
use crate::mempool::options::MempoolOptions;
use crate::test_mempool::{
    TEST_COIN_VALUE_SATS, TestChain, accept, bytes_of, confirmed_outpoint, context_on, output_of,
    spending,
};

fn package_of(transactions: &[&Transaction]) -> Vec<PackageTransaction> {
    transactions
        .iter()
        .map(|transaction| PackageTransaction {
            transaction: (*transaction).clone(),
            raw_bytes: bytes_of(transaction),
        })
        .collect()
}

fn spend_with_fee(spent: OutPoint, coin_sats: u64, fee_sats: u64) -> Transaction {
    spending(&[spent], &[coin_sats - fee_sats])
}

/// A mempool that holds `held`, on a chain of eight coins, then the verdict on `package`.
fn verdict_beside(held: &[&Transaction], package: &[&Transaction]) -> (Mempool, PackageResult) {
    let chain = TestChain::with_coins(8);
    let mut mempool = Mempool::new(MempoolOptions::default());
    for transaction in held {
        accept(&mut mempool, &chain, transaction).unwrap();
    }
    let verdict = mempool.accept_package(&package_of(package), context_on(&chain), None);
    (mempool, verdict.unwrap())
}

fn is_held(mempool: &Mempool, transaction: &Transaction) -> bool {
    mempool.entry(&transaction.identifiers().txid).is_some()
}

/// The refusal of `package` beside `held`, which stays.
fn refusal_beside(held: &[&Transaction], package: &[&Transaction]) -> PackageError {
    let (mempool, verdict) = verdict_beside(held, package);
    for transaction in held {
        assert!(is_held(&mempool, transaction), "what was held stays");
    }
    assert_eq!(mempool.len(), held.len());
    verdict.package_error.unwrap()
}

/// Alone, the parent pays too little to replace what is held; its child pays for both.
#[test]
fn passing_a_child_pays_for_its_parent_to_replace_another_payment() {
    let held = spend_with_fee(confirmed_outpoint(0), TEST_COIN_VALUE_SATS, 1_000);
    let parent = spend_with_fee(confirmed_outpoint(0), TEST_COIN_VALUE_SATS, 500);
    let child = spend_with_fee(output_of(&parent, 0), TEST_COIN_VALUE_SATS - 500, 20_000);
    let (mempool, verdict) = verdict_beside(&[&held], &[&parent, &child]);
    assert_eq!(verdict.package_error, None);
    assert!(is_held(&mempool, &parent) && is_held(&mempool, &child));
    assert!(!is_held(&mempool, &held));
}

#[test]
fn breaking_a_package_that_pays_no_more_than_what_it_replaces_is_refused() {
    let held = spend_with_fee(confirmed_outpoint(0), TEST_COIN_VALUE_SATS, 30_000);
    let parent = spend_with_fee(confirmed_outpoint(0), TEST_COIN_VALUE_SATS, 500);
    let child = spend_with_fee(output_of(&parent, 0), TEST_COIN_VALUE_SATS - 500, 20_000);
    let refusal = refusal_beside(&[&held], &[&parent, &child]);
    let text = refusal.state_text();
    let expected = "package RBF failed: insufficient anti-DoS fees, rejecting replacement ";
    assert!(text.starts_with(expected), "{text}");
    assert_eq!(refusal.class(), PackageErrorClass::Policy);
}

/// A parent worth more than the package does not need its child: the child would only weigh on it.
#[test]
fn breaking_a_child_that_lowers_the_rate_of_its_parent_replaces_nothing() {
    let held = spend_with_fee(confirmed_outpoint(0), TEST_COIN_VALUE_SATS, 10_000);
    let parent = spend_with_fee(confirmed_outpoint(0), TEST_COIN_VALUE_SATS, 5_000);
    let child = spending(&[output_of(&parent, 0)], &[2_900; 30]);
    let refusal = refusal_beside(&[&held], &[&parent, &child]);
    let text = refusal.state_text();
    let expected = "package RBF failed: package feerate is less than or equal to parent feerate, package feerate ";
    assert!(text.starts_with(expected), "{text}");
}

/// Only one parent and one child replace: neither three together, nor a pair that spends what is held.
#[test]
fn breaking_only_a_parent_and_its_child_alone_replace_a_payment() {
    let held = spend_with_fee(confirmed_outpoint(0), TEST_COIN_VALUE_SATS, 1_000);
    let first = spend_with_fee(confirmed_outpoint(0), TEST_COIN_VALUE_SATS, 0);
    let second = spend_with_fee(confirmed_outpoint(1), TEST_COIN_VALUE_SATS, 0);
    let child = spending(
        &[output_of(&first, 0), output_of(&second, 0)],
        &[TEST_COIN_VALUE_SATS],
    );
    assert_eq!(
        refusal_beside(&[&held], &[&first, &second, &child]).state_text(),
        "package RBF failed: package must be 1-parent-1-child"
    );

    let other = spend_with_fee(confirmed_outpoint(2), TEST_COIN_VALUE_SATS, 1_000);
    let parent = spending(
        &[confirmed_outpoint(0), output_of(&other, 0)],
        &[2 * TEST_COIN_VALUE_SATS - 1_000],
    );
    let child_of_two = spend_with_fee(
        output_of(&parent, 0),
        2 * TEST_COIN_VALUE_SATS - 1_000,
        50_000,
    );
    assert_eq!(
        refusal_beside(&[&held, &other], &[&parent, &child_of_two]).state_text(),
        "package RBF failed: new transaction cannot have mempool ancestors"
    );
}

#[test]
fn breaking_transactions_that_make_no_package_are_refused_before_any_is_judged() {
    let parent = spend_with_fee(confirmed_outpoint(0), TEST_COIN_VALUE_SATS, 1_000);
    let rival = spend_with_fee(confirmed_outpoint(0), TEST_COIN_VALUE_SATS, 2_000);
    let stranger = spend_with_fee(confirmed_outpoint(1), TEST_COIN_VALUE_SATS, 1_000);
    // Two of them weigh a little more than a package may: 202,100 units each.
    let heavy = [2, 3].map(|coin| spending(&[confirmed_outpoint(coin)], &[330; 1_174]));
    for (package, reason) in [
        ([&parent, &parent], "package-contains-duplicates"),
        ([&parent, &rival], "conflict-in-package"),
        ([&parent, &stranger], "package-not-child-with-parents"),
        ([&heavy[0], &heavy[1]], "package-too-large"),
    ] {
        let refusal = refusal_beside(&[], &package);
        assert_eq!(refusal.state_text(), reason);
        assert_eq!(refusal.class(), PackageErrorClass::Policy);
    }
    let nothing = Mempool::new(MempoolOptions::default()).accept_package(
        &[],
        context_on(&TestChain::with_coins(1)),
        None,
    );
    assert!(matches!(nothing, Err(MempoolFault::EmptyPackage)));
}

/// What is held already counts as given: the rest of the package is judged with it.
#[test]
fn neutral_a_parent_already_held_is_not_judged_again() {
    let parent = spend_with_fee(confirmed_outpoint(0), TEST_COIN_VALUE_SATS, 1_000);
    let child = spend_with_fee(output_of(&parent, 0), TEST_COIN_VALUE_SATS - 1_000, 1_000);
    let mut other_witness = parent.clone();
    other_witness.inputs[0].witness = bitcoin2050_primitives::Witness::from_items(vec![vec![0x52]]);
    let held_witness_id = parent.identifiers().wtxid;

    let (_, verdict) = verdict_beside(&[&parent], &[&parent, &child]);
    assert_eq!(verdict.package_error, None);
    let result = &verdict.results[&held_witness_id];
    assert!(matches!(
        result,
        PackageTransactionResult::AlreadyInMempool {
            fee_sats: 1_000,
            ..
        }
    ));
    let (_, of_another) = verdict_beside(&[&parent], &[&other_witness, &child]);
    let other_result = &of_another.results[&other_witness.identifiers().wtxid];
    assert!(matches!(
        other_result,
        PackageTransactionResult::DifferentWitnessInMempool { held_wtxid } if *held_wtxid == held_witness_id
    ));
}

/// The reasons nobody meets in these tests keep the words that wallets know.
#[test]
fn derived_every_refusal_has_its_class_and_its_words() {
    let txid = spend_with_fee(confirmed_outpoint(0), TEST_COIN_VALUE_SATS, 1)
        .identifiers()
        .txid;
    let after_policy = PackageError::ConsensusScriptsAfterPolicy { txid };
    let bug = format!("BUG! PolicyScriptChecks succeeded but ConsensusScriptChecks failed: {txid}");
    assert_eq!(after_policy.state_text(), bug);
    assert_eq!(after_policy.class(), PackageErrorClass::MempoolError);
    assert_eq!(
        PackageError::TooLargeCluster.state_text(),
        "too-large-cluster"
    );
    assert_eq!(
        PackageError::TooLargeCluster.class(),
        PackageErrorClass::Policy
    );
}
