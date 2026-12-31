//! The rules of version 3 payments, one by one, alone and in a package: a payment and one child, small, and nothing of
//! another version between them.

use super::*;
use crate::mempool::options::MempoolOptions;
use crate::test_mempool::{
    TEST_COIN_VALUE_SATS, TestChain, accept, confirmed_outpoint, output_of, spending,
};

/// The same spend, in version 3.
fn truc(spent: &[bitcoin2050_primitives::OutPoint], output_values: &[u64]) -> Transaction {
    let mut transaction = spending(spent, output_values);
    transaction.version = TRUC_VERSION;
    transaction
}

/// What the checks are told of `transaction`, said to be of `vsize_vbytes`.
fn candidate(transaction: &Transaction, vsize_vbytes: u64) -> TrucCandidate<'_> {
    let identifiers = transaction.identifiers();
    TrucCandidate {
        transaction,
        txid: identifiers.txid,
        wtxid: identifiers.wtxid,
        vsize_vbytes,
    }
}

fn named(transaction: &Transaction) -> String {
    let identifiers = transaction.identifiers();
    format!("tx {} (wtxid={})", identifiers.txid, identifiers.wtxid)
}

fn txid_of(transaction: &Transaction) -> Txid {
    transaction.identifiers().txid
}

/// A mempool that holds `transactions`, each accepted in turn.
fn mempool_with(transactions: &[&Transaction]) -> Mempool {
    let chain = TestChain::with_coins(8);
    let mut mempool = Mempool::new(MempoolOptions::default());
    for transaction in transactions {
        accept(&mut mempool, &chain, transaction).unwrap();
    }
    mempool
}

/// Alone, a payment of version 3 with the parents it has in `mempool`.
fn check_alone(
    mempool: &Mempool,
    transaction: &Transaction,
    vsize_vbytes: u64,
    parents: &[&Transaction],
) -> Result<(), TrucViolation> {
    let parents: Vec<Txid> = parents.iter().map(|parent| txid_of(parent)).collect();
    let checked = candidate(transaction, vsize_vbytes);
    mempool.check_truc_single(checked, &parents, &BTreeSet::new())
}

fn refused_for(detail: String) -> Result<(), TrucViolation> {
    Err(TrucViolation::refused(detail))
}

#[test]
fn passing_a_parent_and_its_small_child_keep_the_rules() {
    let parent = truc(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - 1_000]);
    let child = truc(&[output_of(&parent, 0)], &[TEST_COIN_VALUE_SATS - 2_000]);
    let mempool = mempool_with(&[&parent]);
    assert_eq!(check_alone(&mempool, &parent, 10_000, &[]), Ok(()));
    assert_eq!(check_alone(&mempool, &child, 1_000, &[&parent]), Ok(()));
}

#[test]
fn breaking_a_payment_one_byte_too_large_is_refused_with_both_sizes() {
    let parent = truc(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - 1_000]);
    let child = truc(&[output_of(&parent, 0)], &[TEST_COIN_VALUE_SATS - 2_000]);
    let mempool = mempool_with(&[&parent]);
    let parent_named = named(&parent);
    let detail = format!("version=3 {parent_named} is too big: 10001 > 10000 virtual bytes");
    let refused = check_alone(&mempool, &parent, 10_001, &[]);
    assert_eq!(refused, refused_for(detail));
    let child_named = named(&child);
    let detail_of_the_child =
        format!("version=3 child {child_named} is too big: 1001 > 1000 virtual bytes");
    let child_refused = check_alone(&mempool, &child, 1_001, &[&parent]);
    assert_eq!(child_refused, refused_for(detail_of_the_child));
}

/// Version 3 is a promise about the whole family: neither side may be of another version.
#[test]
fn inverse_neither_version_spends_the_other() {
    for (parent_version, child_version, spender, spent) in [
        (2, 3, "version=3", "non-version=3"),
        (3, 2, "non-version=3", "version=3"),
    ] {
        let mut parent = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - 1_000]);
        parent.version = parent_version;
        let mut child = spending(&[output_of(&parent, 0)], &[TEST_COIN_VALUE_SATS - 2_000]);
        child.version = child_version;
        let mempool = mempool_with(&[&parent]);
        let detail = format!(
            "{spender} {} cannot spend from {spent} {}",
            named(&child),
            named(&parent)
        );
        let alone = check_alone(&mempool, &child, 200, &[&parent]);
        assert_eq!(alone, refused_for(detail.clone()));

        let in_a_package = [candidate(&parent, 200), candidate(&child, 200)];
        let checked = mempool_with(&[]).check_truc_in_package(in_a_package[1], &in_a_package, &[]);
        assert_eq!(checked, Err(detail));
    }
}

/// A child has one parent, and that parent has none.
#[test]
fn breaking_a_family_of_three_is_refused() {
    let first = truc(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - 1_000]);
    let second = truc(&[confirmed_outpoint(1)], &[TEST_COIN_VALUE_SATS - 1_000]);
    let child = truc(&[output_of(&first, 0)], &[TEST_COIN_VALUE_SATS - 2_000]);
    let grandchild = truc(&[output_of(&child, 0)], &[TEST_COIN_VALUE_SATS - 3_000]);
    let of_two = truc(
        &[output_of(&first, 0), output_of(&second, 0)],
        &[TEST_COIN_VALUE_SATS],
    );
    let mempool = mempool_with(&[&first, &second, &child]);
    for (transaction, parents) in [
        (&grandchild, vec![&child]),
        (&of_two, vec![&first, &second]),
    ] {
        let detail = format!("{} would have too many ancestors", named(transaction));
        let alone = check_alone(&mempool, transaction, 200, &parents);
        assert_eq!(alone, refused_for(detail.clone()));
        let parents: Vec<Txid> = parents.into_iter().map(txid_of).collect();
        let checked = candidate(transaction, 200);
        let in_a_package = mempool.check_truc_in_package(checked, &[checked], &parents);
        assert_eq!(in_a_package, Err(detail));
    }
}

/// A second child is one too many; the first may leave for it, unless it is replaced already.
#[test]
fn breaking_a_second_child_is_refused_and_names_the_first() {
    let parent = truc(&[confirmed_outpoint(0)], &[49_000, 50_000]);
    let first = truc(&[output_of(&parent, 0)], &[48_000]);
    let second = truc(&[output_of(&parent, 1)], &[49_000]);
    let mempool = mempool_with(&[&parent, &first]);
    let detail = format!("{} would exceed descendant count limit", named(&parent));
    let expected = TrucViolation {
        detail: detail.clone(),
        evictable_sibling: Some(txid_of(&first)),
    };
    let checked = candidate(&second, 200);
    let parents = [txid_of(&parent)];
    let alone = mempool.check_truc_single(checked, &parents, &BTreeSet::new());
    assert_eq!(alone, Err(expected));
    let replacing_the_first = BTreeSet::from([txid_of(&first)]);
    let replaced = mempool.check_truc_single(checked, &parents, &replacing_the_first);
    assert_eq!(replaced, Ok(()));
    let in_a_package = mempool.check_truc_in_package(checked, &[checked], &parents);
    assert_eq!(in_a_package, Err(detail));
}

#[test]
fn breaking_a_package_of_two_children_or_of_a_grandchild_is_refused() {
    let mempool = mempool_with(&[]);
    let parent = truc(&[confirmed_outpoint(0)], &[49_000, 50_000]);
    let first = truc(&[output_of(&parent, 0)], &[48_000]);
    let second = truc(&[output_of(&parent, 1)], &[49_000]);
    let two_children = [&parent, &first, &second].map(|member| candidate(member, 200));
    let checked = mempool.check_truc_in_package(two_children[1], &two_children, &[]);
    let detail = format!("{} would exceed descendant count limit", named(&parent));
    assert_eq!(checked, Err(detail));

    let grandchild = truc(&[output_of(&first, 0)], &[47_000]);
    let three_generations = [&parent, &first, &grandchild].map(|member| candidate(member, 200));
    let grandchild_checked =
        mempool.check_truc_in_package(three_generations[1], &three_generations, &[]);
    let ancestors_detail = format!("{} would have too many ancestors", named(&grandchild));
    assert_eq!(grandchild_checked, Err(ancestors_detail));
}

/// The sizes are the same in a package, and a payment without a parent has one limit only.
#[test]
fn neutral_the_sizes_allowed_are_the_same_in_a_package() {
    let mempool = mempool_with(&[]);
    let parent = truc(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - 1_000]);
    let child = truc(&[output_of(&parent, 0)], &[TEST_COIN_VALUE_SATS - 2_000]);
    let check = |parent_vbytes: u64, child_vbytes: u64, position: usize| {
        let package = [
            candidate(&parent, parent_vbytes),
            candidate(&child, child_vbytes),
        ];
        mempool.check_truc_in_package(package[position], &package, &[])
    };
    assert_eq!(check(10_000, 1_000, 0), Ok(()));
    assert_eq!(check(10_000, 1_000, 1), Ok(()));
    let too_large = format!(
        "version=3 {} is too big: 10001 > 10000 virtual bytes",
        named(&parent)
    );
    assert_eq!(check(10_001, 1_000, 0), Err(too_large));
    let child_too_large = format!(
        "version=3 child {} is too big: 1001 > 1000 virtual bytes",
        named(&child)
    );
    assert_eq!(check(10_000, 1_001, 1), Err(child_too_large));
}

/// The rules bind those who chose them: other payments have as many children as the mempool allows.
#[test]
fn derived_payments_of_other_versions_are_not_held_to_these_rules() {
    let parent = spending(&[confirmed_outpoint(0)], &[49_000, 50_000]);
    let first = spending(&[output_of(&parent, 0)], &[48_000]);
    let second = spending(&[output_of(&parent, 1)], &[49_000]);
    let mempool = mempool_with(&[&parent, &first]);
    assert_eq!(check_alone(&mempool, &second, 50_000, &[&parent]), Ok(()));
    let package = [&parent, &first, &second].map(|member| candidate(member, 50_000));
    for member in package {
        assert_eq!(mempool.check_truc_in_package(member, &package, &[]), Ok(()));
    }
}
